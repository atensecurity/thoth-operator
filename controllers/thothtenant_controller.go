package controllers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	platformv1alpha1 "github.com/atensecurity/thoth-operator/api/v1alpha1"
	"github.com/atensecurity/thoth-operator/internal/thoth"
)

const (
	conditionReady = "Ready"
	phaseReady     = "Ready"
	phaseError     = "Error"

	defaultCABundleKey = "ca.crt"

	indexAuthSecretName          = "spec.authSecretRef.name"
	indexCABundleSecretName      = "spec.caBundleSecretRef.name"
	indexMDMSecretName           = "spec.mdmProvider.apiTokenSecretRef.name"
	indexWebhookSecretName       = "spec.webhookSettings.secretRef.name"
	indexDecisionExportSecretRef = "spec.decisionMetadataExport.authTokenSecretRef.name"
)

type ThothTenantReconciler struct {
	client.Client
	Scheme *runtime.Scheme
	// Jitter returns a value in [0,1) used to spread requeue intervals by up
	// to 20%. Nil uses math/rand. Tests inject a fixed value.
	Jitter func() float64
	// DeleteGracePeriod is how long a resource with deletionPolicy Delete waits for the workspace
	// client to become buildable (credentials and access present) before it gives up and releases
	// the resource, leaving its vendors in place. Zero uses defaultDeleteGracePeriod.
	DeleteGracePeriod time.Duration
}

// defaultDeleteGracePeriod is long enough to ride out a restart or a briefly missing Secret and short
// enough that deleting a whole namespace (which removes the credentials first) finishes by itself.
const defaultDeleteGracePeriod = 10 * time.Minute

// withJitter adds up to 20% to d.
func (r *ThothTenantReconciler) withJitter(d time.Duration) time.Duration {
	f := rand.Float64
	if r.Jitter != nil {
		f = r.Jitter
	}
	v := f()
	if v < 0 {
		v = 0
	}
	if v > 1 {
		v = 1
	}
	return d + time.Duration(float64(d)*0.2*v)
}

func (r *ThothTenantReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	logger := log.FromContext(ctx).WithValues("thothtenant", req.NamespacedName)

	var tenant platformv1alpha1.ThothTenant
	if err := r.Get(ctx, req.NamespacedName, &tenant); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}

	if !tenant.DeletionTimestamp.IsZero() {
		return r.reconcileDelete(ctx, &tenant)
	}

	// The finalizer follows spec.deletionPolicy: Delete holds it so recorded
	// vendors can be removed; Retain (the default) holds none, and drops one
	// left by an older operator version.
	wantFinalizer := tenant.Spec.DeletionPolicy == platformv1alpha1.DeletionPolicyDelete
	if has := controllerutil.ContainsFinalizer(&tenant, platformv1alpha1.ThothTenantFinalizer); has != wantFinalizer {
		base := tenant.DeepCopy()
		if wantFinalizer {
			controllerutil.AddFinalizer(&tenant, platformv1alpha1.ThothTenantFinalizer)
		} else {
			controllerutil.RemoveFinalizer(&tenant, platformv1alpha1.ThothTenantFinalizer)
		}
		if err := r.Patch(ctx, &tenant, client.MergeFrom(base)); err != nil {
			return ctrl.Result{}, err
		}
	}

	thothClient, reason, err := r.newThothClient(ctx, &tenant)
	if err != nil {
		logger.Error(err, "failed to build the workspace client", "reason", reason)
		r.setNotReadyStatus(ctx, &tenant, reason, err.Error())
		return ctrl.Result{RequeueAfter: 30 * time.Second}, nil
	}

	generationChanged := tenant.Status.ObservedGeneration != tenant.Generation
	status := tenant.DeepCopy()

	if err := r.reconcileTenantSettings(ctx, &tenant, thothClient, generationChanged); err != nil {
		return r.failResult(ctx, &tenant, "SettingsApplyError", err.Error(), err)
	}

	if generationChanged {
		if tenant.Spec.MCPVendorRegistry != nil {
			appliedVendors, mcpErr := r.reconcileMCPVendorRegistry(ctx, &tenant, thothClient)
			if mcpErr != nil {
				return r.failResult(ctx, &tenant, "MCPVendorRegistryError", mcpErr.Error(), mcpErr)
			}
			for i := range appliedVendors {
				appliedVendors[i].TargetHash = thothClient.Target()
			}
			tenant.Status.AppliedMCPVendors = appliedVendors
		} else if len(tenant.Status.AppliedMCPVendors) > 0 {
			if cleanupErr := r.deleteAppliedMCPVendors(ctx, thothClient, tenant.Status.AppliedMCPVendors); cleanupErr != nil {
				return r.failResult(ctx, &tenant, "MCPVendorRegistryCleanupError", cleanupErr.Error(), cleanupErr)
			}
			tenant.Status.AppliedMCPVendors = nil
		}
	}

	if tenant.Spec.MCPInventoryReport != nil && tenant.Spec.MCPInventoryReport.Enabled {
		windowHours := normalizeMCPInventoryWindowHours(tenant.Spec.MCPInventoryReport.WindowHours)
		report, inventoryErr := thothClient.GetMCPInventoryReport(ctx, windowHours)
		if inventoryErr != nil {
			return r.failResult(ctx, &tenant, "MCPInventoryReportError", inventoryErr.Error(), inventoryErr)
		}

		endpointCount, unapprovedEndpoints, unapprovedCalls := summarizeMCPInventoryReport(report)
		now := metav1.Now()
		tenant.Status.LastMCPInventoryReportAt = &now
		tenant.Status.LastMCPInventoryWindowHours = int32(windowHours)
		tenant.Status.LastMCPInventoryEndpointCount = endpointCount
		tenant.Status.LastMCPInventoryUnapprovedEndpointCount = unapprovedEndpoints
		tenant.Status.LastMCPInventoryUnapprovedCallCount = unapprovedCalls
		tenant.Status.LastMCPInventoryReportStatus = "ok"
	}

	if tenant.Spec.MCPCatalogVerify != nil && tenant.Spec.MCPCatalogVerify.Enabled {
		environment, payload, payloadErr := mcpCatalogVerifyPayload(*tenant.Spec.MCPCatalogVerify)
		if payloadErr != nil {
			return r.failResult(ctx, &tenant, "MCPCatalogVerifyConfigError", payloadErr.Error(), payloadErr)
		}

		result, verifyErr := thothClient.VerifyMCPCatalog(ctx, environment, payload)
		if verifyErr != nil {
			return r.failResult(ctx, &tenant, "MCPCatalogVerifyError", verifyErr.Error(), verifyErr)
		}

		now := metav1.Now()
		tenant.Status.LastMCPCatalogVerifyAt = &now
		tenant.Status.LastMCPCatalogVerifyPolicyCount = int64(floatFromAny(result["policy_count"]))
		tenant.Status.LastMCPCatalogVerifyAllowedToolCount = int64(len(stringSliceFromAny(result["allowed_tools"])))
		tenant.Status.LastMCPCatalogVerifyBlockedToolCount = int64(len(stringSliceFromAny(result["blocked_tools"])))
		tenant.Status.LastMCPCatalogVerifyStatus = "ok"
	}

	if tenant.Spec.MDMProvider != nil {
		payload, mdmErr := r.mdmPayload(ctx, &tenant)
		if mdmErr != nil {
			return r.failResult(ctx, &tenant, "MDMConfigError", mdmErr.Error(), mdmErr)
		}
		if mdmErr := thothClient.UpsertMDMProvider(ctx, payload); mdmErr != nil {
			return r.failResult(ctx, &tenant, "MDMApplyError", mdmErr.Error(), mdmErr)
		}
	}

	if generationChanged && tenant.Spec.MDMSync != nil && tenant.Spec.MDMSync.Enabled {
		jobID, jobStatus, syncErr := r.runMDMSync(ctx, &tenant, thothClient)
		if syncErr != nil {
			return r.failResult(ctx, &tenant, "MDMSyncError", syncErr.Error(), syncErr)
		}
		now := metav1.Now()
		tenant.Status.LastMDMSyncAt = &now
		tenant.Status.LastMDMSyncJobID = jobID
		tenant.Status.LastMDMSyncStatus = jobStatus
	}

	if generationChanged && len(tenant.Spec.PolicyBundles) > 0 {
		bundles, bundleErr := r.applyPolicyBundles(ctx, &tenant, thothClient)
		if pending, ok := thoth.IsPendingApproval(bundleErr); ok {
			r.setNotReadyStatus(ctx, &tenant, "PolicyBundlePendingApproval", pendingApprovalMessage(pending, bundleErr))
			return ctrl.Result{RequeueAfter: pendingApprovalRequeue}, nil
		}
		var changeErr *policyBundleChangeError
		if errors.As(bundleErr, &changeErr) {
			r.setNotReadyStatus(ctx, &tenant, changeErr.Reason, changeErr.Message)
			return ctrl.Result{RequeueAfter: r.withJitter(permanentErrorRequeue)}, nil
		}
		if bundleErr != nil {
			return r.failResult(ctx, &tenant, "PolicyBundleApplyError", bundleErr.Error(), bundleErr)
		}
		tenant.Status.AppliedPolicyBundles = bundles
		now := metav1.Now()
		tenant.Status.LastPolicyBundleApplyAt = &now
	}

	if generationChanged && len(tenant.Spec.PackAssignments) > 0 {
		for i, assignment := range tenant.Spec.PackAssignments {
			payload, payloadErr := packAssignmentPayload(assignment)
			if payloadErr != nil {
				return r.failResult(ctx, &tenant, "PackAssignmentConfigError", fmt.Sprintf("packAssignments[%d]: %v", i, payloadErr), payloadErr)
			}
			if applyErr := thothClient.ApplyPacksBulk(ctx, payload); applyErr != nil {
				return r.failResult(ctx, &tenant, "PackAssignmentApplyError", fmt.Sprintf("packAssignments[%d]: %v", i, applyErr), applyErr)
			}
		}
	}

	if generationChanged && tenant.Spec.GovernanceEvidenceBackfill != nil && tenant.Spec.GovernanceEvidenceBackfill.Enabled {
		payload := governanceEvidenceBackfillPayload(*tenant.Spec.GovernanceEvidenceBackfill)
		if _, backfillErr := thothClient.BackfillGovernanceEvidence(ctx, payload); backfillErr != nil {
			return r.failResult(ctx, &tenant, "GovernanceEvidenceBackfillError", backfillErr.Error(), backfillErr)
		}
		now := metav1.Now()
		tenant.Status.LastGovernanceEvidenceBackfillAt = &now
	}

	if generationChanged && tenant.Spec.GovernanceDecisionFieldBackfill != nil && tenant.Spec.GovernanceDecisionFieldBackfill.Enabled {
		payload := governanceDecisionFieldBackfillPayload(*tenant.Spec.GovernanceDecisionFieldBackfill)
		if _, backfillErr := thothClient.BackfillGovernanceDecisionFields(ctx, payload); backfillErr != nil {
			return r.failResult(ctx, &tenant, "GovernanceDecisionFieldBackfillError", backfillErr.Error(), backfillErr)
		}
		now := metav1.Now()
		tenant.Status.LastGovernanceDecisionFieldBackfillAt = &now
	}

	if tenant.Spec.DecisionMetadataExport != nil && tenant.Spec.DecisionMetadataExport.Enabled {
		exportDue := decisionMetadataExportDue(tenant.Spec.DecisionMetadataExport, tenant.Status.LastDecisionMetadataExportAt)
		if exportDue {
			recordCount, approvalCount, skipped, exportErr := r.exportDecisionMetadata(ctx, &tenant, thothClient)
			if exportErr != nil {
				// The export is optional telemetry: a failing destination must not
				// stop the rest of the reconcile or mark the whole tenant NotReady.
				// It shows as its own condition and in the export status, and is
				// tried again at the next requeue.
				logger.Error(exportErr, "decision metadata export failed")
				tenant.Status.LastDecisionMetadataExportStatus = "error: " + exportErr.Error()
				apimeta.SetStatusCondition(&tenant.Status.Conditions, metav1.Condition{
					Type:               conditionExportDegraded,
					Status:             metav1.ConditionTrue,
					Reason:             "DecisionMetadataExportError",
					Message:            exportErr.Error(),
					ObservedGeneration: tenant.Generation,
				})
			} else {
				apimeta.RemoveStatusCondition(&tenant.Status.Conditions, conditionExportDegraded)
				if skipped {
					tenant.Status.LastDecisionMetadataExportStatus = decisionMetadataExportSkippedStatus
				} else {
					now := metav1.Now()
					tenant.Status.LastDecisionMetadataExportAt = &now
					tenant.Status.LastDecisionMetadataRecordCount = recordCount
					tenant.Status.LastDecisionMetadataApprovalCount = approvalCount
					tenant.Status.LastDecisionMetadataExportStatus = "delivered"
				}
			}
		}
	}

	if generationChanged && tenant.Spec.PolicySync {
		if syncErr := thothClient.TriggerPolicySync(ctx); syncErr != nil {
			return r.failResult(ctx, &tenant, "PolicySyncError", syncErr.Error(), syncErr)
		}
		now := metav1.Now()
		tenant.Status.LastPolicySyncAt = &now
	}

	tenant.Status.Phase = phaseReady
	tenant.Status.EndpointURL = thothClient.EndpointURL()
	tenant.Status.ObservedGeneration = tenant.Generation
	setCondition(&tenant.Status.Conditions, metav1.Condition{
		Type:               conditionReady,
		Status:             metav1.ConditionTrue,
		Reason:             "Reconciled",
		Message:            "Thoth control-plane resources are configured",
		ObservedGeneration: tenant.Generation,
		LastTransitionTime: metav1.Now(),
	})

	if err := r.Status().Patch(ctx, &tenant, client.MergeFrom(status)); err != nil {
		if apierrors.IsConflict(err) {
			return ctrl.Result{Requeue: true}, nil
		}
		return ctrl.Result{}, err
	}

	requeueAfter := 30 * time.Minute
	if tenant.Spec.DecisionMetadataExport != nil && tenant.Spec.DecisionMetadataExport.Enabled {
		interval := decisionMetadataExportInterval(tenant.Spec.DecisionMetadataExport)
		if interval < requeueAfter {
			requeueAfter = interval
		}
	}

	logger.Info("reconciled thoth tenant", "tenantId", tenant.Spec.TenantID)
	return ctrl.Result{RequeueAfter: requeueAfter}, nil
}

func (r *ThothTenantReconciler) reconcileTenantSettings(
	ctx context.Context,
	tenant *platformv1alpha1.ThothTenant,
	thothClient *thoth.Client,
	generationChanged bool,
) error {
	existing := map[string]any{}
	current, err := thothClient.GetTenantSettings(ctx)
	switch {
	case err == nil:
		if len(current) > 0 {
			existing = current
		}
	case thoth.IsNotFound(err):
		// No settings yet: start from the spec alone.
	default:
		// Sending a PUT built from the spec alone would replace whatever the
		// workspace holds, so stop here.
		return fmt.Errorf("read current settings: %w", err)
	}

	payload := cloneMap(existing)
	decodedSettings, err := decodeSettingsMap(tenant.Spec.Settings)
	if err != nil {
		return fmt.Errorf("decode settings: %w", err)
	}
	for key, value := range decodedSettings {
		payload[key] = value
	}

	if tenant.Spec.WebhookSettings != nil {
		webhook := mapFromAny(payload["webhook"])
		if tenant.Spec.WebhookSettings.Enabled != nil {
			webhook["enabled"] = *tenant.Spec.WebhookSettings.Enabled
		}
		if url := strings.TrimSpace(tenant.Spec.WebhookSettings.URL); url != "" {
			webhook["url"] = url
		}
		if tenant.Spec.WebhookSettings.SecretRef != nil {
			secret, secretErr := r.secretValue(ctx, tenant.Namespace, *tenant.Spec.WebhookSettings.SecretRef)
			if secretErr != nil {
				return fmt.Errorf("resolve webhookSettings.secretRef: %w", secretErr)
			}
			webhook["secret"] = secret
		}
		payload["webhook"] = webhook
	}

	if tenant.Spec.MCPVendorRegistry != nil {
		mcpControl, mcpErr := mcpControlPayload(*tenant.Spec.MCPVendorRegistry)
		if mcpErr != nil {
			return fmt.Errorf("mcpVendorRegistry: %w", mcpErr)
		}
		payload["mcp_control"] = mcpControl
	}

	// Write only when the workspace differs from what this resource wants, so
	// a tenant with nothing to change does not send a write every requeue. A
	// workspace that drifted still differs, so drift is corrected on the next
	// reconcile.
	if len(payload) > 0 && !sameJSON(payload, existing) {
		if err := thothClient.UpdateTenantSettings(ctx, payload); err != nil {
			return err
		}
	}

	if generationChanged && tenant.Spec.WebhookSettings != nil && tenant.Spec.WebhookSettings.TestWebhookOnApply {
		resp, err := thothClient.TestWebhook(ctx)
		if err != nil {
			return fmt.Errorf("webhook test failed: %w", err)
		}
		now := metav1.Now()
		tenant.Status.LastWebhookTestAt = &now
		tenant.Status.LastWebhookTestStatus = strings.TrimSpace(stringFromAny(resp["status"]))
		if tenant.Status.LastWebhookTestStatus == "" {
			tenant.Status.LastWebhookTestStatus = "delivered"
		}
	}

	return nil
}

func (r *ThothTenantReconciler) runMDMSync(
	ctx context.Context,
	tenant *platformv1alpha1.ThothTenant,
	thothClient *thoth.Client,
) (string, string, error) {
	providerName := strings.TrimSpace(tenant.Spec.MDMSync.ProviderName)
	if providerName == "" && tenant.Spec.MDMProvider != nil {
		providerName = strings.TrimSpace(tenant.Spec.MDMProvider.Provider)
	}
	if providerName == "" {
		return "", "", fmt.Errorf("mdmSync.providerName is required when mdmSync.enabled=true")
	}

	resp, err := thothClient.StartMDMSync(ctx, providerName)
	if err != nil {
		return "", "", err
	}
	jobID := strings.TrimSpace(stringFromAny(resp["job_id"]))
	status := strings.TrimSpace(stringFromAny(resp["status"]))
	if status == "" {
		status = "queued"
	}

	wait := true
	if tenant.Spec.MDMSync.WaitForCompletion != nil {
		wait = *tenant.Spec.MDMSync.WaitForCompletion
	}
	if !wait || jobID == "" {
		return jobID, status, nil
	}

	pollInterval := 5 * time.Second
	if tenant.Spec.MDMSync.PollIntervalSeconds > 0 {
		pollInterval = time.Duration(tenant.Spec.MDMSync.PollIntervalSeconds) * time.Second
	}
	timeout := 5 * time.Minute
	if tenant.Spec.MDMSync.TimeoutSeconds > 0 {
		timeout = time.Duration(tenant.Spec.MDMSync.TimeoutSeconds) * time.Second
	}

	jobStatus, pollErr := pollMDMSyncJob(ctx, thothClient, jobID, pollInterval, timeout)
	if pollErr != nil {
		return jobID, status, pollErr
	}
	return jobID, jobStatus, nil
}

func pollMDMSyncJob(ctx context.Context, thothClient *thoth.Client, jobID string, interval time.Duration, timeout time.Duration) (string, error) {
	deadlineCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	status := "queued"
	for {
		row, err := thothClient.GetMDMSyncJob(deadlineCtx, jobID)
		if err != nil {
			return status, err
		}
		status = strings.ToLower(strings.TrimSpace(stringFromAny(row["status"])))
		switch status {
		case "succeeded", "failed":
			return status, nil
		}

		timer := time.NewTimer(interval)
		select {
		case <-deadlineCtx.Done():
			timer.Stop()
			return status, deadlineCtx.Err()
		case <-timer.C:
		}
	}
}

func pendingApprovalMessage(p *thoth.PendingApprovalError, err error) string {
	msg := fmt.Sprintf("%v. Change %s is held until a signed-in org admin approves it", err, p.ChangeID)
	if !p.ExpiresAt.IsZero() {
		msg += " (expires " + p.ExpiresAt.UTC().Format(time.RFC3339) + ")"
	}
	return msg + "; the operator tracks it in status.pendingPolicyBundles and records the bundle once it is approved."
}

func policyBundleSpecHash(payload map[string]any) string {
	raw, _ := json.Marshal(payload) // map keys marshal in sorted order
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// heldChangeLifetime is how long the workspace holds a change for approval; it
// stands in when a 202 answer carries no expiry.
const heldChangeLifetime = 14 * 24 * time.Hour

// policyBundleChangeError reports a held change that a person rejected or that
// failed to apply. It is permanent until the spec changes.
type policyBundleChangeError struct {
	Reason  string
	Message string
}

func (e *policyBundleChangeError) Error() string { return e.Message }

func bundleChangeError(state, name, changeID, detail string) *policyBundleChangeError {
	reason, verb := "PolicyBundleChangeRejected", "was rejected"
	if state == pendingStateFailed {
		reason, verb = "PolicyBundleChangeFailed", "failed to apply"
	}
	msg := fmt.Sprintf("policy bundle %q: change %s %s", name, changeID, verb)
	if detail != "" {
		msg += ": " + detail
	}
	return &policyBundleChangeError{
		Reason:  reason,
		Message: msg + "; edit the bundle in the spec to publish a new change.",
	}
}

const (
	pendingStatePending  = "pending"
	pendingStateRejected = "rejected"
	pendingStateFailed   = "failed"
)

func findPendingBundle(list []platformv1alpha1.PendingPolicyBundleStatus, name string) *platformv1alpha1.PendingPolicyBundleStatus {
	for i := range list {
		if list[i].Name == name {
			return &list[i]
		}
	}
	return nil
}

func withoutPendingBundle(list []platformv1alpha1.PendingPolicyBundleStatus, name string) []platformv1alpha1.PendingPolicyBundleStatus {
	var next []platformv1alpha1.PendingPolicyBundleStatus
	for _, p := range list {
		if p.Name != name {
			next = append(next, p)
		}
	}
	return next
}

// applyPolicyBundles publishes each bundle for the current generation and
// records it in status as soon as it is published, so a retry after a failure
// partway through the list does not publish bundles that are already applied.
// A bundle the workspace holds for approval is recorded in
// status.pendingPolicyBundles and polled on later reconciles rather than
// published again; the call returns a *thoth.PendingApprovalError while it is
// held, and a *policyBundleChangeError once it is rejected or failed.
func (r *ThothTenantReconciler) applyPolicyBundles(
	ctx context.Context,
	tenant *platformv1alpha1.ThothTenant,
	thothClient *thoth.Client,
) ([]platformv1alpha1.AppliedPolicyBundleStatus, error) {
	specs := tenant.Spec.PolicyBundles
	if len(specs) == 0 {
		return nil, nil
	}

	// Drop pending entries for bundles that are no longer in the spec.
	inSpec := make(map[string]bool, len(specs))
	for _, spec := range specs {
		inSpec[spec.Name] = true
	}
	kept := make([]platformv1alpha1.PendingPolicyBundleStatus, 0, len(tenant.Status.PendingPolicyBundles))
	for _, p := range tenant.Status.PendingPolicyBundles {
		if inSpec[p.Name] {
			kept = append(kept, p)
		}
	}
	if len(kept) != len(tenant.Status.PendingPolicyBundles) {
		if err := r.patchBundleProgress(ctx, tenant, tenant.Status.AppliedPolicyBundles, kept); err != nil {
			return nil, fmt.Errorf("policyBundles record progress: %w", err)
		}
	}

	target := thothClient.Target()
	applied := make([]platformv1alpha1.AppliedPolicyBundleStatus, 0, len(specs))
	for i, spec := range specs {
		payload, err := policyBundlePayload(spec)
		if err != nil {
			return nil, fmt.Errorf("policyBundles[%d]: %w", i, err)
		}
		hash := policyBundleSpecHash(payload)
		if prior := findAppliedBundle(tenant.Status.AppliedPolicyBundles, spec.Name, hash, target); prior != nil {
			entry := *prior
			if entry.Generation != tenant.Generation {
				// An unrelated edit: the bundle is unchanged, so keep the
				// recorded entry and move it to the current generation.
				entry.Generation = tenant.Generation
				if err := r.recordAppliedBundle(ctx, tenant, spec.Name, entry); err != nil {
					return nil, fmt.Errorf("policyBundles[%d] record progress: %w", i, err)
				}
			}
			applied = append(applied, entry)
			continue
		}

		if pend := findPendingBundle(tenant.Status.PendingPolicyBundles, spec.Name); pend != nil {
			entry, err := r.resolvePendingBundle(ctx, tenant, thothClient, i, spec, payload, hash, target, *pend)
			if err != nil {
				return nil, err
			}
			if entry != nil {
				applied = append(applied, *entry)
				continue
			}
		}

		row, err := thothClient.CreatePolicyBundle(ctx, payload)
		if held, ok := thoth.IsPendingApproval(err); ok {
			expires := held.ExpiresAt
			if expires.IsZero() {
				expires = time.Now().Add(heldChangeLifetime)
			}
			next := append(withoutPendingBundle(tenant.Status.PendingPolicyBundles, spec.Name), platformv1alpha1.PendingPolicyBundleStatus{
				Name:       spec.Name,
				SpecHash:   hash,
				TargetHash: target,
				Generation: tenant.Generation,
				ChangeID:   held.ChangeID,
				ExpiresAt:  metav1.NewTime(expires),
				State:      pendingStatePending,
			})
			if perr := r.patchBundleProgress(ctx, tenant, tenant.Status.AppliedPolicyBundles, next); perr != nil {
				return nil, fmt.Errorf("policyBundles[%d] record pending change: %w", i, perr)
			}
			return nil, held
		}
		if err != nil {
			return nil, fmt.Errorf("policyBundles[%d] create: %w", i, err)
		}
		entry := platformv1alpha1.AppliedPolicyBundleStatus{
			Name:            strings.TrimSpace(firstNonEmpty(stringFromAny(row["name"]), spec.Name)),
			BundleID:        strings.TrimSpace(stringFromAny(row["id"])),
			Framework:       strings.TrimSpace(firstNonEmpty(stringFromAny(row["framework"]), spec.Framework)),
			Version:         int64(floatFromAny(row["version"])),
			PolicyHash:      strings.TrimSpace(stringFromAny(row["policy_hash"])),
			Status:          strings.TrimSpace(firstNonEmpty(stringFromAny(row["status"]), stringFromAny(payload["status"]))),
			EnforcementMode: strings.TrimSpace(firstNonEmpty(stringFromAny(row["enforcement_mode"]), stringFromAny(payload["enforcement_mode"]))),
			AppliedAt:       metav1.Now(),
			SpecHash:        hash,
			TargetHash:      target,
			Generation:      tenant.Generation,
		}
		applied = append(applied, entry)
		if err := r.recordAppliedBundle(ctx, tenant, spec.Name, entry); err != nil {
			return nil, fmt.Errorf("policyBundles[%d] record progress: %w", i, err)
		}
	}
	return applied, nil
}

// resolvePendingBundle decides what to do with a recorded held change for spec.
// It returns an applied entry when the change was approved, nil when the caller
// should publish afresh (the entry is dropped), or an error that stops the
// list: a *thoth.PendingApprovalError while the change is still held, a
// *policyBundleChangeError once it is rejected or failed, or the poll error.
func (r *ThothTenantReconciler) resolvePendingBundle(
	ctx context.Context,
	tenant *platformv1alpha1.ThothTenant,
	thothClient *thoth.Client,
	index int,
	spec platformv1alpha1.PolicyBundleSpec,
	payload map[string]any,
	hash, target string,
	pend platformv1alpha1.PendingPolicyBundleStatus,
) (*platformv1alpha1.AppliedPolicyBundleStatus, error) {
	drop := func() error {
		if err := r.patchBundleProgress(ctx, tenant, tenant.Status.AppliedPolicyBundles, withoutPendingBundle(tenant.Status.PendingPolicyBundles, spec.Name)); err != nil {
			return fmt.Errorf("policyBundles[%d] record progress: %w", index, err)
		}
		return nil
	}
	if pend.SpecHash != hash || pend.TargetHash != target {
		// The bundle content changed, or the resource now points at another
		// workspace (an entry without a target counts as another). The old held change stays live on the
		// workspace and can still be approved (there is no cancel call); this
		// bundle is published again as a new change.
		return nil, drop()
	}
	if pend.Generation != tenant.Generation {
		// An unrelated edit to the resource: the held bundle is the same, so
		// keep tracking its change under the new generation instead of
		// publishing a second one.
		pend.Generation = tenant.Generation
		next := append(withoutPendingBundle(tenant.Status.PendingPolicyBundles, spec.Name), pend)
		if err := r.patchBundleProgress(ctx, tenant, tenant.Status.AppliedPolicyBundles, next); err != nil {
			return nil, fmt.Errorf("policyBundles[%d] record progress: %w", index, err)
		}
	}
	if pend.State == pendingStateRejected || pend.State == pendingStateFailed {
		return nil, bundleChangeError(pend.State, spec.Name, pend.ChangeID, pend.Message)
	}
	if !time.Now().Before(pend.ExpiresAt.Time) {
		return nil, drop()
	}

	change, err := thothClient.GetPolicyBundleChange(ctx, pend.ChangeID)
	if err != nil {
		return nil, fmt.Errorf("policyBundles[%d] read change %s: %w", index, pend.ChangeID, err)
	}
	// Act only on a response that is about the change this operator holds and,
	// for an approval, that names the bundle the server applied. Anything else
	// is treated as still pending rather than recorded as applied.
	if change.ChangeID != pend.ChangeID {
		log.FromContext(ctx).Info("policy bundle change response does not match the held change; treating it as pending",
			"held", pend.ChangeID, "returned", change.ChangeID)
		return nil, &thoth.PendingApprovalError{ChangeID: pend.ChangeID, Status: "unconfirmed", ExpiresAt: pend.ExpiresAt.Time}
	}
	if change.Status == "approved" && (change.AppliedBundleID == "" || change.AppliedVersion <= 0) {
		log.FromContext(ctx).Info("policy bundle change is approved but names no applied bundle; treating it as pending", "change", pend.ChangeID)
		return nil, &thoth.PendingApprovalError{ChangeID: pend.ChangeID, Status: "approved without an applied bundle", ExpiresAt: pend.ExpiresAt.Time}
	}
	switch change.Status {
	case "approved":
		entry := platformv1alpha1.AppliedPolicyBundleStatus{
			Name:            spec.Name,
			BundleID:        change.AppliedBundleID,
			Framework:       spec.Framework,
			Version:         change.AppliedVersion,
			Status:          stringFromAny(payload["status"]),
			EnforcementMode: stringFromAny(payload["enforcement_mode"]),
			AppliedAt:       metav1.Now(),
			SpecHash:        hash,
			TargetHash:      target,
			Generation:      tenant.Generation,
		}
		if err := r.recordAppliedBundle(ctx, tenant, spec.Name, entry); err != nil {
			return nil, fmt.Errorf("policyBundles[%d] record progress: %w", index, err)
		}
		return &entry, nil
	case "rejected", "failed":
		state := pendingStateRejected
		detail := change.Message
		if change.Status == "failed" {
			state = pendingStateFailed
			detail = firstNonEmpty(change.FailureReason, change.Message)
		}
		next := withoutPendingBundle(tenant.Status.PendingPolicyBundles, spec.Name)
		pend.State, pend.Message = state, detail
		next = append(next, pend)
		if err := r.patchBundleProgress(ctx, tenant, tenant.Status.AppliedPolicyBundles, next); err != nil {
			return nil, fmt.Errorf("policyBundles[%d] record progress: %w", index, err)
		}
		return nil, bundleChangeError(state, spec.Name, pend.ChangeID, detail)
	case "expired":
		return nil, drop()
	}
	// pending, applying, or a status this operator does not know: keep waiting.
	return nil, &thoth.PendingApprovalError{ChangeID: pend.ChangeID, Status: change.Status, ExpiresAt: pend.ExpiresAt.Time}
}

// findAppliedBundle matches on name, content hash and publish target; the
// generation recorded in an entry plays no part (D9). An entry with no target
// (recorded by an older operator) never matches, so it is published once more.
func findAppliedBundle(list []platformv1alpha1.AppliedPolicyBundleStatus, specName, hash, target string) *platformv1alpha1.AppliedPolicyBundleStatus {
	for i := range list {
		e := &list[i]
		if e.SpecHash == hash && e.TargetHash != "" && e.TargetHash == target && (e.Name == specName || specName == "") {
			return e
		}
	}
	return nil
}

// recordAppliedBundle adds entry to status.appliedPolicyBundles in memory and
// patches it to the API server straight away, together with the removal of any
// pending entry for the bundle.
func (r *ThothTenantReconciler) recordAppliedBundle(ctx context.Context, tenant *platformv1alpha1.ThothTenant, specName string, entry platformv1alpha1.AppliedPolicyBundleStatus) error {
	next := make([]platformv1alpha1.AppliedPolicyBundleStatus, 0, len(tenant.Status.AppliedPolicyBundles)+1)
	for _, e := range tenant.Status.AppliedPolicyBundles {
		if e.Name != entry.Name && e.Name != specName {
			next = append(next, e)
		}
	}
	next = append(next, entry)
	return r.patchBundleProgress(ctx, tenant, next, withoutPendingBundle(tenant.Status.PendingPolicyBundles, specName))
}

// patchBundleProgress sets the applied and pending bundle lists in memory and
// patches them to the API server straight away. The patch goes through a copy
// so that status changes made earlier in this reconcile (which the final patch
// sends) are neither lost nor sent early.
func (r *ThothTenantReconciler) patchBundleProgress(
	ctx context.Context,
	tenant *platformv1alpha1.ThothTenant,
	applied []platformv1alpha1.AppliedPolicyBundleStatus,
	pending []platformv1alpha1.PendingPolicyBundleStatus,
) error {
	base := tenant.DeepCopy()
	patched := tenant.DeepCopy()
	patched.Status.AppliedPolicyBundles = applied
	patched.Status.PendingPolicyBundles = pending
	if err := r.Status().Patch(ctx, patched, client.MergeFrom(base)); err != nil {
		return err
	}
	tenant.Status.AppliedPolicyBundles = applied
	tenant.Status.PendingPolicyBundles = pending
	return nil
}

// sharedWorkspaceCheck reports whether client talks to the shared Thoth
// workspace. It is a variable so tests can stand in for the shared host.
const decisionMetadataExportSkippedStatus = "skipped: this workspace needs decisionMetadataExport.destinationUrl"

var sharedWorkspaceCheck = func(c *thoth.Client) bool { return c.IsSharedWorkspace() }

func (r *ThothTenantReconciler) exportDecisionMetadata(
	ctx context.Context,
	tenant *platformv1alpha1.ThothTenant,
	thothClient *thoth.Client,
) (int64, int64, bool, error) {
	spec := tenant.Spec.DecisionMetadataExport
	if spec == nil {
		return 0, 0, false, nil
	}

	destinationURL := strings.TrimSpace(spec.DestinationURL)
	if destinationURL == "" && !sharedWorkspaceCheck(thothClient) {
		// The built-in collector is the shared Thoth workspace's. A dedicated or
		// customer-hosted workspace sends nothing unless a destination is named.
		return 0, 0, true, nil
	}

	limit := decisionMetadataExportBatchLimit(spec)
	from := time.Now().UTC().Add(-decisionMetadataExportLookback(spec))
	if tenant.Status.LastDecisionMetadataExportAt != nil && !tenant.Status.LastDecisionMetadataExportAt.IsZero() {
		from = tenant.Status.LastDecisionMetadataExportAt.Time.UTC().Add(-1 * time.Minute)
	}
	to := time.Now().UTC()

	payload, err := thothClient.ExportDecisionMetadata(ctx, from, to, limit)
	if err != nil {
		return 0, 0, false, err
	}

	recordCount := int64(floatFromAny(payload["record_count"]))
	approvalCount := int64(floatFromAny(payload["approval_count"]))
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, 0, false, fmt.Errorf("marshal decision metadata export payload: %w", err)
	}

	if destinationURL == "" {
		if _, err := thothClient.CollectDecisionMetadata(ctx, payload); err != nil {
			return 0, 0, false, fmt.Errorf("collect decision metadata: %w", err)
		}
		return recordCount, approvalCount, false, nil
	}

	if err := validateExportDestination(destinationURL); err != nil {
		return 0, 0, false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, destinationURL, bytes.NewReader(body))
	if err != nil {
		return 0, 0, false, fmt.Errorf("build destination request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Aten-Source", "thoth-operator")
	req.Header.Set("X-Aten-Tenant-ID", tenant.Spec.TenantID)

	// The bearer token goes to the destination only: redirects are not followed
	// (below), so it cannot be forwarded to another host.
	if spec.AuthTokenSecretRef != nil {
		token, tokenErr := r.secretValue(ctx, tenant.Namespace, *spec.AuthTokenSecretRef)
		if tokenErr != nil {
			return 0, 0, false, fmt.Errorf("resolve decisionMetadataExport.authTokenSecretRef: %w", tokenErr)
		}
		req.Header.Set("Authorization", "Bearer "+token)
	}

	// The same CA bundle that the workspace API uses also trusts the destination.
	caPEM, caErr := r.caBundlePEM(ctx, tenant)
	if caErr != nil {
		return 0, 0, false, caErr
	}
	httpClient := &http.Client{
		Timeout:   exportDestinationTimeout,
		Transport: exportTransport(caPEM),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, 0, false, fmt.Errorf("ship decision metadata export: %w", err)
	}
	defer resp.Body.Close()
	// Read a bounded amount so the connection can be reused, never the whole body.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxExportResponseBytes))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// The status goes to the log, not to the resource: the resource author
		// could otherwise use it to probe what an address answers.
		log.FromContext(ctx).Info("decision metadata destination did not accept the export", "status", resp.StatusCode)
		return 0, 0, false, errors.New("the destination did not accept the export (see the operator log)")
	}

	return recordCount, approvalCount, false, nil
}

const (
	exportDestinationTimeout = 30 * time.Second
	maxExportResponseBytes   = 1 << 20
)

// validateExportDestination requires https (plain http only for a loopback
// host, as for the workspace API) and no credentials in the URL.
func validateExportDestination(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("decisionMetadataExport.destinationUrl %q is not a valid URL", raw)
	}
	if u.User != nil {
		return fmt.Errorf("decisionMetadataExport.destinationUrl must not contain credentials (user:password@host)")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if thoth.IsLoopbackURL(raw) {
			return nil
		}
	}
	return fmt.Errorf("decisionMetadataExport.destinationUrl must use https (plain http is only allowed for localhost, 127.0.0.1 or ::1)")
}

func decisionMetadataExportInterval(spec *platformv1alpha1.DecisionMetadataExportSpec) time.Duration {
	if spec == nil || spec.IntervalMinutes <= 0 {
		return 30 * time.Minute
	}
	if spec.IntervalMinutes < 5 {
		return 5 * time.Minute
	}
	return time.Duration(spec.IntervalMinutes) * time.Minute
}

func decisionMetadataExportLookback(spec *platformv1alpha1.DecisionMetadataExportSpec) time.Duration {
	if spec == nil || spec.LookbackHours <= 0 {
		return 24 * time.Hour
	}
	if spec.LookbackHours > 24*14 {
		return 24 * 14 * time.Hour
	}
	return time.Duration(spec.LookbackHours) * time.Hour
}

func decisionMetadataExportBatchLimit(spec *platformv1alpha1.DecisionMetadataExportSpec) int {
	if spec == nil || spec.BatchLimit <= 0 {
		return 500
	}
	if spec.BatchLimit > 5000 {
		return 5000
	}
	return int(spec.BatchLimit)
}

func decisionMetadataExportDue(spec *platformv1alpha1.DecisionMetadataExportSpec, last *metav1.Time) bool {
	if spec == nil || !spec.Enabled {
		return false
	}
	if last == nil || last.IsZero() {
		return true
	}
	return time.Since(last.Time) >= decisionMetadataExportInterval(spec)
}

// newThothClient builds the workspace client for tenant. On failure it
// returns the Ready condition reason that describes the cause.
func (r *ThothTenantReconciler) newThothClient(ctx context.Context, tenant *platformv1alpha1.ThothTenant) (*thoth.Client, string, error) {
	authToken, err := r.secretValue(ctx, tenant.Namespace, tenant.Spec.AuthSecretRef)
	if err != nil {
		return nil, "AuthSecretError", err
	}
	caBundle, err := r.caBundlePEM(ctx, tenant)
	if err != nil {
		return nil, "CABundleError", err
	}
	operatorVersion := strings.TrimSpace(os.Getenv("OPERATOR_VERSION"))
	if operatorVersion == "" {
		operatorVersion = "dev"
	}
	c, err := thoth.NewClient(thoth.ClientOptions{
		TenantID:           tenant.Spec.TenantID,
		ApexDomain:         tenant.Spec.ApexDomain,
		APIBaseURL:         tenant.Spec.APIBaseURL,
		AuthToken:          authToken,
		AuthMode:           tenant.Spec.AuthMode,
		CABundlePEM:        caBundle,
		UserAgent:          fmt.Sprintf("thoth-operator/%s", operatorVersion),
		ProvisionedVia:     "kubernetes_operator",
		Provisioner:        "thoth-operator",
		ProvisionerVersion: operatorVersion,
	})
	if err != nil {
		return nil, "ClientConfigError", err
	}
	return c, "", nil
}

const (
	conditionDeletionBlocked = "DeletionBlocked"
	conditionExportDegraded  = "ExportDegraded"
)

// reconcileDelete releases the resource. Under Retain (or no policy) it only
// drops the finalizer and touches nothing remote. Under Delete it first removes
// the MCP vendors recorded in status, and keeps the finalizer, reports
// DeletionBlocked and retries if that fails. It never deletes settings, policy
// bundles, pack assignments or MDM configuration: a policy bundle delete needs
// a person's approval, and a resource delete must not wait on one.
func (r *ThothTenantReconciler) reconcileDelete(ctx context.Context, tenant *platformv1alpha1.ThothTenant) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(tenant, platformv1alpha1.ThothTenantFinalizer) {
		return ctrl.Result{}, nil
	}
	gaveUp := false
	if tenant.Spec.DeletionPolicy == platformv1alpha1.DeletionPolicyDelete && len(tenant.Status.AppliedMCPVendors) > 0 {
		blocked := func(reason string, err error) (ctrl.Result, error) {
			base := tenant.DeepCopy()
			setCondition(&tenant.Status.Conditions, metav1.Condition{
				Type:               conditionDeletionBlocked,
				Status:             metav1.ConditionTrue,
				Reason:             reason,
				Message:            err.Error(),
				ObservedGeneration: tenant.Generation,
				LastTransitionTime: metav1.Now(),
			})
			_ = r.Status().Patch(ctx, tenant, client.MergeFrom(base))
			return ctrl.Result{RequeueAfter: r.withJitter(30 * time.Second)}, nil
		}
		thothClient, _, err := r.newThothClient(ctx, tenant)
		if err != nil {
			if r.deleteGraceExpired(tenant) {
				// The credentials or the operator's access are gone, as when a whole namespace is
				// deleted. Waiting longer cannot help: release the resource and leave the vendors in
				// the workspace, as Retain would. The log line is written once the release is done
				// (below), because releasing needs the right to patch the resource.
				gaveUp = true
			} else {
				return blocked("ClientUnavailable", err)
			}
		} else if err := r.deleteAppliedMCPVendors(ctx, thothClient, tenant.Status.AppliedMCPVendors); err != nil {
			return blocked("VendorDeleteFailed", err)
		}
	}
	base := tenant.DeepCopy()
	controllerutil.RemoveFinalizer(tenant, platformv1alpha1.ThothTenantFinalizer)
	if err := r.Patch(ctx, tenant, client.MergeFrom(base)); err != nil {
		if apierrors.IsForbidden(err) {
			// With the namespaced role the operator's access goes with the namespace, so it can no
			// longer patch the resource it is deleting. Say so once and look again later: the
			// finalizer has to be removed by hand (see the README).
			if _, seen := releaseForbiddenLogged.LoadOrStore(tenant.UID, struct{}{}); !seen {
				log.FromContext(ctx).Info("cannot release the resource: the operator no longer has access to it; remove the finalizer by hand (kubectl patch thothtenant <name> -n <namespace> --type=merge -p '{\"metadata\":{\"finalizers\":null}}')",
					"namespace", tenant.Namespace, "name", tenant.Name, "vendors", len(tenant.Status.AppliedMCPVendors))
			}
			return ctrl.Result{RequeueAfter: r.withJitter(5 * time.Minute)}, nil
		}
		return ctrl.Result{}, err
	}
	if gaveUp {
		log.FromContext(ctx).Info("gave up removing vendors: the workspace client cannot be built; released the resource and left its vendors in the workspace",
			"namespace", tenant.Namespace, "name", tenant.Name, "vendors", len(tenant.Status.AppliedMCPVendors))
	}
	return ctrl.Result{}, nil
}

// releaseForbiddenLogged remembers which terminating resources already logged that they cannot be released.
var releaseForbiddenLogged sync.Map

func (r *ThothTenantReconciler) secretValue(ctx context.Context, namespace string, ref platformv1alpha1.SecretKeyReference) (string, error) {
	name := strings.TrimSpace(ref.Name)
	key := strings.TrimSpace(ref.Key)
	if name == "" || key == "" {
		return "", fmt.Errorf("secret reference requires non-empty name and key")
	}
	var secret corev1.Secret
	if err := r.Get(ctx, client.ObjectKey{Name: name, Namespace: namespace}, &secret); err != nil {
		return "", err
	}
	value, ok := secret.Data[key]
	if !ok || len(value) == 0 {
		return "", fmt.Errorf("secret %s/%s key %q is missing or empty", namespace, name, key)
	}
	return strings.TrimSpace(string(value)), nil
}

// caBundlePEM reads the optional CA bundle through the same helper as the auth
// token and checks that it holds at least one certificate.
func (r *ThothTenantReconciler) caBundlePEM(ctx context.Context, tenant *platformv1alpha1.ThothTenant) ([]byte, error) {
	ref := tenant.Spec.CABundleSecretRef
	if ref == nil {
		return nil, nil
	}
	key := strings.TrimSpace(ref.Key)
	if key == "" {
		key = defaultCABundleKey
	}
	value, err := r.secretValue(ctx, tenant.Namespace, platformv1alpha1.SecretKeyReference{Name: ref.Name, Key: key})
	if err != nil {
		return nil, fmt.Errorf("caBundleSecretRef: %w", err)
	}
	if !x509.NewCertPool().AppendCertsFromPEM([]byte(value)) {
		return nil, fmt.Errorf("caBundleSecretRef: secret %s/%s key %q holds no valid PEM certificate", tenant.Namespace, ref.Name, key)
	}
	return []byte(value), nil
}

func (r *ThothTenantReconciler) mdmPayload(ctx context.Context, tenant *platformv1alpha1.ThothTenant) (map[string]any, error) {
	mdm := tenant.Spec.MDMProvider
	if mdm == nil {
		return nil, fmt.Errorf("mdm provider is nil")
	}
	provider := strings.TrimSpace(mdm.Provider)
	if provider == "" {
		return nil, fmt.Errorf("mdmProvider.provider is required")
	}
	payload := map[string]any{"provider": provider}
	if strings.TrimSpace(mdm.EndpointURL) != "" {
		payload["endpoint_url"] = strings.TrimSpace(mdm.EndpointURL)
	}
	if mdm.Enabled != nil {
		payload["enabled"] = *mdm.Enabled
	}
	if mdm.APITokenSecretRef != nil {
		token, err := r.secretValue(ctx, tenant.Namespace, *mdm.APITokenSecretRef)
		if err != nil {
			return nil, err
		}
		payload["api_key"] = token
	}
	return payload, nil
}

func (r *ThothTenantReconciler) reconcileMCPVendorRegistry(
	ctx context.Context,
	tenant *platformv1alpha1.ThothTenant,
	thothClient *thoth.Client,
) ([]platformv1alpha1.AppliedMCPVendorStatus, error) {
	spec := tenant.Spec.MCPVendorRegistry
	if spec == nil {
		return nil, nil
	}

	desiredIDs := make(map[string]struct{}, len(spec.Vendors))
	applied := make([]platformv1alpha1.AppliedMCPVendorStatus, 0, len(spec.Vendors))
	for i, vendor := range spec.Vendors {
		vendorID, payload, err := mcpVendorPayload(vendor)
		if err != nil {
			return nil, fmt.Errorf("vendors[%d]: %w", i, err)
		}
		if _, exists := desiredIDs[vendorID]; exists {
			return nil, fmt.Errorf("vendors[%d]: duplicate vendorId %q", i, vendorID)
		}
		desiredIDs[vendorID] = struct{}{}

		row, getErr := thothClient.GetMCPVendor(ctx, vendorID)
		if getErr != nil && !thoth.IsNotFound(getErr) {
			return nil, fmt.Errorf("get vendor %q: %w", vendorID, getErr)
		}

		if thoth.IsNotFound(getErr) || len(row) == 0 {
			payload["vendor_id"] = vendorID
			row, err = thothClient.CreateMCPVendor(ctx, payload)
			if err != nil {
				return nil, fmt.Errorf("create vendor %q: %w", vendorID, err)
			}
		} else {
			row, err = thothClient.UpdateMCPVendor(ctx, vendorID, payload)
			if err != nil {
				return nil, fmt.Errorf("update vendor %q: %w", vendorID, err)
			}
		}

		applied = append(applied, flattenAppliedMCPVendorStatus(vendorID, row, payload))
	}

	for _, existing := range tenant.Status.AppliedMCPVendors {
		vendorID := strings.TrimSpace(existing.VendorID)
		if vendorID == "" {
			continue
		}
		if _, keep := desiredIDs[vendorID]; keep {
			continue
		}
		if err := thothClient.DeleteMCPVendor(ctx, vendorID); err != nil && !thoth.IsNotFound(err) {
			return nil, fmt.Errorf("delete stale vendor %q: %w", vendorID, err)
		}
	}

	return applied, nil
}

func (r *ThothTenantReconciler) deleteAppliedMCPVendors(
	ctx context.Context,
	thothClient *thoth.Client,
	applied []platformv1alpha1.AppliedMCPVendorStatus,
) error {
	target := thothClient.Target()
	for _, vendor := range applied {
		vendorID := strings.TrimSpace(vendor.VendorID)
		if vendorID == "" {
			continue
		}
		// A vendor is removed only from the workspace it was applied to. An entry
		// for another workspace (the resource was pointed elsewhere) or one
		// recorded by an older version, which stored no workspace, is left alone:
		// removing by id here could delete a same-named vendor this operator never
		// created.
		if vendor.TargetHash == "" || vendor.TargetHash != target {
			log.FromContext(ctx).Info("not removing a vendor recorded for another or an unknown workspace", "vendorId", vendorID)
			continue
		}
		if err := thothClient.DeleteMCPVendor(ctx, vendorID); err != nil && !thoth.IsNotFound(err) {
			return fmt.Errorf("delete vendor %q: %w", vendorID, err)
		}
	}
	return nil
}

func mcpVendorPayload(spec platformv1alpha1.MCPVendorSpec) (string, map[string]any, error) {
	vendorID := strings.TrimSpace(spec.VendorID)
	if vendorID == "" {
		return "", nil, fmt.Errorf("vendorId is required")
	}
	displayName := strings.TrimSpace(spec.DisplayName)
	if displayName == "" {
		return "", nil, fmt.Errorf("displayName is required")
	}

	hostPatterns := uniqueNonEmptyStrings(spec.HostPatterns)
	if len(hostPatterns) == 0 {
		return "", nil, fmt.Errorf("hostPatterns must include at least one host pattern")
	}

	payload := map[string]any{
		"display_name":  displayName,
		"approved":      mcpVendorApproved(spec),
		"host_patterns": hostPatterns,
	}
	if source := strings.TrimSpace(spec.Source); source != "" {
		payload["source"] = source
	}
	if notes := strings.TrimSpace(spec.Notes); notes != "" {
		payload["notes"] = notes
	}
	if lastSeenAt := strings.TrimSpace(spec.LastSeenAt); lastSeenAt != "" {
		payload["last_seen_at"] = lastSeenAt
	}
	return vendorID, payload, nil
}

func mcpVendorApproved(spec platformv1alpha1.MCPVendorSpec) bool {
	if spec.Approved != nil {
		return *spec.Approved
	}
	return false
}

func mcpControlPayload(spec platformv1alpha1.MCPVendorRegistrySpec) (map[string]any, error) {
	passThroughApproved := true
	if spec.PassThroughApproved != nil {
		passThroughApproved = *spec.PassThroughApproved
	}

	allHosts := collectMCPVendorHostPatterns(spec.Vendors, false)
	approvedHosts := collectMCPVendorHostPatterns(spec.Vendors, true)
	hosts := approvedHosts
	if !passThroughApproved {
		hosts = allHosts
	}

	if spec.Enabled && !spec.ObserveOnly && len(hosts) == 0 {
		return nil, fmt.Errorf(
			"enabled non-observe mode requires at least one host pattern via mcpVendorRegistry.vendors",
		)
	}

	return map[string]any{
		"enabled":                spec.Enabled,
		"observe_only":           spec.ObserveOnly,
		"pass_through_approved":  passThroughApproved,
		"approved_host_patterns": hosts,
	}, nil
}

func collectMCPVendorHostPatterns(vendors []platformv1alpha1.MCPVendorSpec, approvedOnly bool) []string {
	hosts := make([]string, 0, len(vendors))
	for _, vendor := range vendors {
		if approvedOnly && !mcpVendorApproved(vendor) {
			continue
		}
		hosts = append(hosts, uniqueNonEmptyStrings(vendor.HostPatterns)...)
	}
	return uniqueNonEmptyStrings(hosts)
}

func flattenAppliedMCPVendorStatus(
	vendorID string,
	row map[string]any,
	payload map[string]any,
) platformv1alpha1.AppliedMCPVendorStatus {
	displayName := firstNonEmpty(stringFromAny(row["display_name"]), stringFromAny(payload["display_name"]))
	approved := boolFromAny(row["approved"])
	if _, ok := row["approved"]; !ok {
		approved = boolFromAny(payload["approved"])
	}

	hostPatterns := uniqueNonEmptyStrings(stringSliceFromAny(row["host_patterns"]))
	if len(hostPatterns) == 0 {
		hostPatterns = uniqueNonEmptyStrings(stringSliceFromAny(payload["host_patterns"]))
	}

	updatedAt := metav1.Now()
	if parsed, ok := parseRFC3339Timestamp(stringFromAny(row["updated_at"])); ok {
		updatedAt = parsed
	}

	return platformv1alpha1.AppliedMCPVendorStatus{
		VendorID:     strings.TrimSpace(vendorID),
		DisplayName:  displayName,
		Approved:     approved,
		HostPatterns: hostPatterns,
		UpdatedAt:    updatedAt,
	}
}

func packAssignmentPayload(spec platformv1alpha1.PackAssignmentSpec) (map[string]any, error) {
	packIDs := uniqueNonEmptyStrings(spec.PackIDs)
	if len(packIDs) == 0 {
		return nil, fmt.Errorf("packIds must include at least one value")
	}

	agentIDs := uniqueNonEmptyStrings(spec.AgentIDs)
	fleetIDs := uniqueNonEmptyStrings(spec.FleetIDs)
	endpointIDs := uniqueNonEmptyStrings(spec.EndpointIDs)

	allAgents := spec.AllAgents
	if !allAgents && len(agentIDs) == 0 && len(fleetIDs) == 0 && len(endpointIDs) == 0 {
		allAgents = true
	}

	payload := map[string]any{
		"pack_ids": packIDs,
	}
	if allAgents {
		payload["all_agents"] = true
	}
	if len(agentIDs) > 0 {
		payload["agent_ids"] = agentIDs
	}
	if len(fleetIDs) > 0 {
		payload["fleet_ids"] = fleetIDs
	}
	if len(endpointIDs) > 0 {
		payload["endpoint_ids"] = endpointIDs
	}
	if environment := strings.TrimSpace(spec.Environment); environment != "" {
		payload["environment"] = environment
	}
	if approvalPolicyID := strings.TrimSpace(spec.ApprovalPolicyID); approvalPolicyID != "" {
		payload["approval_policy_id"] = approvalPolicyID
	}
	overrides := map[string]map[string]any{}
	for packID, raw := range spec.OverridesByPack {
		trimmedPackID := strings.TrimSpace(packID)
		if trimmedPackID == "" || len(raw.Raw) == 0 {
			continue
		}
		var decoded map[string]any
		if err := json.Unmarshal(raw.Raw, &decoded); err != nil {
			return nil, fmt.Errorf("decode overridesByPack[%s]: %w", trimmedPackID, err)
		}
		if decoded == nil {
			decoded = map[string]any{}
		}
		overrides[trimmedPackID] = decoded
	}

	behavioralControls := map[string]any{}
	if spec.MismatchBoost != nil {
		behavioralControls["mismatch_boost"] = *spec.MismatchBoost
	}
	if spec.DelegationBoost != nil {
		behavioralControls["delegation_boost"] = *spec.DelegationBoost
	}
	if spec.TrustFloor != nil {
		behavioralControls["trust_floor"] = *spec.TrustFloor
	}
	if spec.CriticalThreshold != nil {
		behavioralControls["critical_threshold"] = *spec.CriticalThreshold
	}
	if len(behavioralControls) > 0 {
		for _, packID := range packIDs {
			row := overrides[packID]
			if row == nil {
				row = map[string]any{}
			}
			existingControls := mapFromAny(row["behavioral_controls"])
			for key, value := range behavioralControls {
				existingControls[key] = value
			}
			row["behavioral_controls"] = existingControls
			overrides[packID] = row
		}
	}
	if len(overrides) > 0 {
		payload["overrides_by_pack"] = overrides
	}
	return payload, nil
}

func policyBundlePayload(spec platformv1alpha1.PolicyBundleSpec) (map[string]any, error) {
	name := strings.TrimSpace(spec.Name)
	if name == "" {
		return nil, fmt.Errorf("name is required")
	}
	framework := strings.ToUpper(strings.TrimSpace(spec.Framework))
	if framework != "OPA" && framework != "CEDAR" {
		return nil, fmt.Errorf("framework must be OPA or CEDAR")
	}
	rawPolicy := strings.TrimSpace(spec.RawPolicy)
	sourceURI := strings.TrimSpace(spec.SourceURI)
	s3URI := strings.TrimSpace(spec.S3URI)
	if rawPolicy == "" && sourceURI == "" && s3URI == "" {
		return nil, fmt.Errorf("set one of rawPolicy or sourceUri/s3Uri")
	}
	if rawPolicy != "" && (sourceURI != "" || s3URI != "") {
		return nil, fmt.Errorf("rawPolicy cannot be combined with sourceUri/s3Uri")
	}
	if sourceURI != "" && s3URI != "" {
		return nil, fmt.Errorf("set either sourceUri or s3Uri, not both")
	}

	payload := map[string]any{
		"name":      name,
		"framework": framework,
	}
	if desc := strings.TrimSpace(spec.Description); desc != "" {
		payload["description"] = desc
	}
	if rawPolicy != "" {
		payload["raw_policy"] = rawPolicy
	}
	if sourceURI != "" {
		payload["source_uri"] = sourceURI
	}
	if s3URI != "" {
		payload["s3_uri"] = s3URI
	}
	if versionID := strings.TrimSpace(spec.S3VersionID); versionID != "" {
		payload["s3_version_id"] = versionID
	}
	if expectedHash := strings.TrimSpace(spec.ExpectedHash); expectedHash != "" {
		payload["expected_hash"] = expectedHash
	}
	assignments := uniqueNonEmptyStrings(spec.Assignments)
	if len(assignments) == 0 {
		assignments = []string{"all"}
	}
	payload["assignments"] = assignments

	status := strings.ToLower(strings.TrimSpace(spec.Status))
	mode := strings.ToLower(strings.TrimSpace(spec.EnforcementMode))
	if status == "" && mode == "" {
		status = "active"
		mode = "enforce"
	}
	if status == "" {
		if mode == "observe" {
			status = "staged"
		} else {
			status = "active"
		}
	}
	if mode == "" {
		if status == "staged" {
			mode = "observe"
		} else {
			mode = "enforce"
		}
	}
	payload["status"] = status
	payload["enforcement_mode"] = mode
	return payload, nil
}

func governanceEvidenceBackfillPayload(spec platformv1alpha1.GovernanceEvidenceBackfillSpec) map[string]any {
	limit := int(spec.Limit)
	if limit <= 0 {
		limit = 200
	}
	if limit > 1000 {
		limit = 1000
	}

	includeBlockedEvents := true
	if spec.IncludeBlockedEvents != nil {
		includeBlockedEvents = *spec.IncludeBlockedEvents
	}

	payload := map[string]any{
		"limit":                  limit,
		"include_blocked_events": includeBlockedEvents,
		"dry_run":                spec.DryRun,
	}

	if integrationID := strings.TrimSpace(spec.IntegrationID); integrationID != "" {
		payload["integration_id"] = integrationID
	}
	return payload
}

func governanceDecisionFieldBackfillPayload(spec platformv1alpha1.GovernanceDecisionFieldBackfillSpec) map[string]any {
	limit := int(spec.Limit)
	if limit <= 0 {
		limit = 500
	}
	if limit > 5000 {
		limit = 5000
	}

	windowHours := int(spec.WindowHours)
	if windowHours <= 0 {
		windowHours = 24 * 30
	}
	if windowHours > 24*120 {
		windowHours = 24 * 120
	}

	includeBlockedEvents := true
	if spec.IncludeBlockedEvents != nil {
		includeBlockedEvents = *spec.IncludeBlockedEvents
	}

	return map[string]any{
		"limit":                  limit,
		"window_hours":           windowHours,
		"include_blocked_events": includeBlockedEvents,
		"dry_run":                spec.DryRun,
	}
}

func uniqueNonEmptyStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" {
			continue
		}
		if _, exists := seen[trimmed]; exists {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

func decodeSettingsMap(settings map[string]apiextensionsv1.JSON) (map[string]any, error) {
	payload := map[string]any{}
	for key, raw := range settings {
		if len(raw.Raw) == 0 {
			continue
		}
		var value any
		if err := json.Unmarshal(raw.Raw, &value); err != nil {
			return nil, fmt.Errorf("decode setting %q: %w", key, err)
		}
		payload[key] = value
	}
	return payload, nil
}

func cloneMap(in map[string]any) map[string]any {
	if len(in) == 0 {
		return map[string]any{}
	}
	out := make(map[string]any, len(in))
	for key, value := range in {
		if nested, ok := value.(map[string]any); ok {
			out[key] = cloneMap(nested)
			continue
		}
		out[key] = value
	}
	return out
}

func mapFromAny(v any) map[string]any {
	if v == nil {
		return map[string]any{}
	}
	if typed, ok := v.(map[string]any); ok {
		return cloneMap(typed)
	}
	if typed, ok := v.(map[string]interface{}); ok {
		return cloneMap(typed)
	}
	return map[string]any{}
}

func stringFromAny(v any) string {
	switch typed := v.(type) {
	case string:
		return strings.TrimSpace(typed)
	default:
		return ""
	}
}

func stringSliceFromAny(v any) []string {
	switch typed := v.(type) {
	case []string:
		return uniqueNonEmptyStrings(typed)
	case []any:
		if len(typed) == 0 {
			return nil
		}
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			if s := strings.TrimSpace(stringFromAny(item)); s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func boolFromAny(v any) bool {
	switch typed := v.(type) {
	case bool:
		return typed
	case string:
		return strings.EqualFold(strings.TrimSpace(typed), "true")
	default:
		return false
	}
}

func parseRFC3339Timestamp(raw string) (metav1.Time, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return metav1.Time{}, false
	}
	parsed, err := time.Parse(time.RFC3339, trimmed)
	if err != nil {
		parsed, err = time.Parse(time.RFC3339Nano, trimmed)
		if err != nil {
			return metav1.Time{}, false
		}
	}
	return metav1.NewTime(parsed.UTC()), true
}

func floatFromAny(v any) float64 {
	switch typed := v.(type) {
	case int:
		return float64(typed)
	case int32:
		return float64(typed)
	case int64:
		return float64(typed)
	case float32:
		return float64(typed)
	case float64:
		return typed
	default:
		return 0
	}
}

func normalizeMCPInventoryWindowHours(raw int32) int64 {
	if raw <= 0 {
		return 24 * 7
	}
	if raw > 24*180 {
		return 24 * 180
	}
	return int64(raw)
}

func summarizeMCPInventoryReport(report map[string]any) (int64, int64, int64) {
	rows := stringMapSliceFromAny(report["data"])
	if len(rows) == 0 {
		return 0, 0, 0
	}

	var endpointCount int64
	var unapprovedEndpointCount int64
	var unapprovedCallCount int64
	for _, row := range rows {
		endpointCount++
		unapprovedCalls := int64(floatFromAny(row["unapproved_calls"]))
		if unapprovedCalls > 0 {
			unapprovedEndpointCount++
			unapprovedCallCount += unapprovedCalls
		}
	}
	return endpointCount, unapprovedEndpointCount, unapprovedCallCount
}

func stringMapSliceFromAny(v any) []map[string]any {
	switch typed := v.(type) {
	case []map[string]any:
		return typed
	case []any:
		if len(typed) == 0 {
			return nil
		}
		out := make([]map[string]any, 0, len(typed))
		for _, row := range typed {
			if mapped, ok := row.(map[string]any); ok {
				out = append(out, mapped)
			}
		}
		return out
	default:
		return nil
	}
}

func mcpCatalogVerifyPayload(spec platformv1alpha1.MCPCatalogVerifySpec) (string, map[string]any, error) {
	payload := map[string]any{}
	if principal := strings.TrimSpace(spec.Principal); principal != "" {
		payload["principal"] = principal
	}
	if humanRole := strings.TrimSpace(spec.HumanRole); humanRole != "" {
		payload["human_role"] = humanRole
	}
	if humanPrincipal := strings.TrimSpace(spec.HumanPrincipal); humanPrincipal != "" {
		payload["human_principal"] = humanPrincipal
	}
	if groups := uniqueNonEmptyStrings(spec.HumanGroups); len(groups) > 0 {
		payload["human_groups"] = groups
	}
	if len(spec.AuthContext) > 0 {
		authContext := map[string]any{}
		for key, raw := range spec.AuthContext {
			trimmed := strings.TrimSpace(key)
			if trimmed == "" {
				continue
			}
			var value any
			if err := json.Unmarshal(raw.Raw, &value); err != nil {
				return "", nil, fmt.Errorf("authContext[%q]: %w", trimmed, err)
			}
			authContext[trimmed] = value
		}
		if len(authContext) > 0 {
			payload["auth_context"] = authContext
		}
	}

	if len(payload) == 0 {
		return "", nil, fmt.Errorf(
			"mcpCatalogVerify requires principal, humanRole, humanPrincipal, humanGroups, or authContext",
		)
	}
	return strings.TrimSpace(spec.Environment), payload, nil
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

const (
	permanentErrorRequeue  = 10 * time.Minute
	transientErrorRequeue  = 30 * time.Second
	pendingApprovalRequeue = 5 * time.Minute
)

// requeueForError classifies err. A permanent client error (400, 401, 403,
// 404, 422 and other 4xx that a retry cannot fix) waits ten minutes; rate
// limits, server errors, timeouts, network errors and anything else wait
// thirty seconds. Both get up to 20% jitter.
func (r *ThothTenantReconciler) requeueForError(err error) time.Duration {
	var apiErr *thoth.APIError
	if errors.As(err, &apiErr) {
		switch {
		case apiErr.StatusCode == http.StatusRequestTimeout, apiErr.StatusCode == http.StatusTooManyRequests:
			return r.withJitter(transientErrorRequeue)
		case apiErr.StatusCode >= 400 && apiErr.StatusCode < 500:
			return r.withJitter(permanentErrorRequeue)
		}
	}
	return r.withJitter(transientErrorRequeue)
}

// failResult marks the tenant NotReady and returns the requeue for err.
func (r *ThothTenantReconciler) failResult(ctx context.Context, tenant *platformv1alpha1.ThothTenant, reason, message string, err error) (ctrl.Result, error) {
	r.setNotReadyStatus(ctx, tenant, reason, message)
	return ctrl.Result{RequeueAfter: r.requeueForError(err)}, nil
}

func (r *ThothTenantReconciler) setNotReadyStatus(ctx context.Context, tenant *platformv1alpha1.ThothTenant, reason, message string) {
	base := tenant.DeepCopy()
	tenant.Status.Phase = phaseError
	setCondition(&tenant.Status.Conditions, metav1.Condition{
		Type:               conditionReady,
		Status:             metav1.ConditionFalse,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: tenant.Generation,
		LastTransitionTime: metav1.Now(),
	})
	_ = r.Status().Patch(ctx, tenant, client.MergeFrom(base))
}

func setCondition(conditions *[]metav1.Condition, condition metav1.Condition) {
	if conditions == nil {
		return
	}
	apimeta.SetStatusCondition(conditions, condition)
}

func (r *ThothTenantReconciler) SetupWithManager(mgr ctrl.Manager) error {
	if err := mgr.GetFieldIndexer().IndexField(
		context.Background(),
		&platformv1alpha1.ThothTenant{},
		indexAuthSecretName,
		func(obj client.Object) []string {
			tenant, ok := obj.(*platformv1alpha1.ThothTenant)
			if !ok {
				return nil
			}
			name := strings.TrimSpace(tenant.Spec.AuthSecretRef.Name)
			if name == "" {
				return nil
			}
			return []string{name}
		},
	); err != nil {
		return err
	}

	if err := mgr.GetFieldIndexer().IndexField(
		context.Background(),
		&platformv1alpha1.ThothTenant{},
		indexCABundleSecretName,
		func(obj client.Object) []string {
			tenant, ok := obj.(*platformv1alpha1.ThothTenant)
			if !ok || tenant.Spec.CABundleSecretRef == nil {
				return nil
			}
			name := strings.TrimSpace(tenant.Spec.CABundleSecretRef.Name)
			if name == "" {
				return nil
			}
			return []string{name}
		},
	); err != nil {
		return err
	}

	if err := mgr.GetFieldIndexer().IndexField(
		context.Background(),
		&platformv1alpha1.ThothTenant{},
		indexMDMSecretName,
		func(obj client.Object) []string {
			tenant, ok := obj.(*platformv1alpha1.ThothTenant)
			if !ok || tenant.Spec.MDMProvider == nil || tenant.Spec.MDMProvider.APITokenSecretRef == nil {
				return nil
			}
			name := strings.TrimSpace(tenant.Spec.MDMProvider.APITokenSecretRef.Name)
			if name == "" {
				return nil
			}
			return []string{name}
		},
	); err != nil {
		return err
	}

	if err := mgr.GetFieldIndexer().IndexField(
		context.Background(),
		&platformv1alpha1.ThothTenant{},
		indexWebhookSecretName,
		func(obj client.Object) []string {
			tenant, ok := obj.(*platformv1alpha1.ThothTenant)
			if !ok || tenant.Spec.WebhookSettings == nil || tenant.Spec.WebhookSettings.SecretRef == nil {
				return nil
			}
			name := strings.TrimSpace(tenant.Spec.WebhookSettings.SecretRef.Name)
			if name == "" {
				return nil
			}
			return []string{name}
		},
	); err != nil {
		return err
	}

	if err := mgr.GetFieldIndexer().IndexField(
		context.Background(),
		&platformv1alpha1.ThothTenant{},
		indexDecisionExportSecretRef,
		func(obj client.Object) []string {
			tenant, ok := obj.(*platformv1alpha1.ThothTenant)
			if !ok || tenant.Spec.DecisionMetadataExport == nil || tenant.Spec.DecisionMetadataExport.AuthTokenSecretRef == nil {
				return nil
			}
			name := strings.TrimSpace(tenant.Spec.DecisionMetadataExport.AuthTokenSecretRef.Name)
			if name == "" {
				return nil
			}
			return []string{name}
		},
	); err != nil {
		return err
	}

	return ctrl.NewControllerManagedBy(mgr).
		For(&platformv1alpha1.ThothTenant{}).
		Watches(
			&corev1.Secret{},
			handler.EnqueueRequestsFromMapFunc(r.mapSecretToThothTenants),
		).
		Complete(r)
}

func (r *ThothTenantReconciler) mapSecretToThothTenants(ctx context.Context, obj client.Object) []reconcile.Request {
	secret, ok := obj.(*corev1.Secret)
	if !ok {
		return nil
	}

	requestSet := map[client.ObjectKey]struct{}{}

	for _, field := range []string{
		indexAuthSecretName,
		indexCABundleSecretName,
		indexMDMSecretName,
		indexWebhookSecretName,
		indexDecisionExportSecretRef,
	} {
		var tenants platformv1alpha1.ThothTenantList
		if err := r.List(ctx, &tenants, client.InNamespace(secret.Namespace), client.MatchingFields{field: secret.Name}); err != nil {
			continue
		}
		for _, tenant := range tenants.Items {
			requestSet[client.ObjectKey{Namespace: tenant.Namespace, Name: tenant.Name}] = struct{}{}
		}
	}

	requests := make([]reconcile.Request, 0, len(requestSet))
	for key := range requestSet {
		requests = append(requests, reconcile.Request{NamespacedName: key})
	}
	return requests
}

func secretRefsTenant(tenant *platformv1alpha1.ThothTenant, secretName string) bool {
	if tenant == nil {
		return false
	}
	if strings.TrimSpace(secretName) == "" {
		return false
	}
	if strings.TrimSpace(tenant.Spec.AuthSecretRef.Name) == secretName {
		return true
	}
	if tenant.Spec.CABundleSecretRef != nil && strings.TrimSpace(tenant.Spec.CABundleSecretRef.Name) == secretName {
		return true
	}
	if tenant.Spec.MDMProvider != nil && tenant.Spec.MDMProvider.APITokenSecretRef != nil {
		if strings.TrimSpace(tenant.Spec.MDMProvider.APITokenSecretRef.Name) == secretName {
			return true
		}
	}
	if tenant.Spec.WebhookSettings != nil && tenant.Spec.WebhookSettings.SecretRef != nil {
		if strings.TrimSpace(tenant.Spec.WebhookSettings.SecretRef.Name) == secretName {
			return true
		}
	}
	if tenant.Spec.DecisionMetadataExport != nil && tenant.Spec.DecisionMetadataExport.AuthTokenSecretRef != nil {
		if strings.TrimSpace(tenant.Spec.DecisionMetadataExport.AuthTokenSecretRef.Name) == secretName {
			return true
		}
	}
	return false
}

// sameJSON reports whether two settings maps encode to the same JSON. Keys
// encode in sorted order, so map order does not matter.
func sameJSON(a, b map[string]any) bool {
	ja, errA := json.Marshal(a)
	jb, errB := json.Marshal(b)
	return errA == nil && errB == nil && string(ja) == string(jb)
}

// exportTransport is the transport for the export destination. It ignores the
// HTTP(S)_PROXY environment: with a proxy, the dial guard below would see the
// proxy's address instead of the destination's, and the address check could be
// bypassed. The destination is reached directly; allow that egress, or run the
// collector in the cluster.
func exportTransport(caPEM []byte) *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if len(caPEM) > 0 {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		pool.AppendCertsFromPEM(caPEM)
		tlsCfg.RootCAs = pool
	}
	transport.TLSClientConfig = tlsCfg
	transport.DialContext = (&net.Dialer{Timeout: 10 * time.Second, Control: exportDialControl}).DialContext
	return transport
}

// blockedExportAddresses are metadata and platform-internal services that are
// not link-local: AWS IPv6 instance metadata, the Alibaba Cloud metadata
// service and the Azure host (wire server) address.
var blockedExportAddresses = []net.IP{
	net.ParseIP("fd00:ec2::254"),
	net.ParseIP("100.100.100.200"),
	net.ParseIP("168.63.129.16"),
}

// exportDialControl refuses a connection to a link-local or unspecified address
// (cloud metadata services live on 169.254.169.254). It runs on the address the
// connection is really made to, so it also covers a host name that resolves
// there. Private and in-cluster addresses stay allowed: a customer's collector
// may live there; restrict those with a NetworkPolicy.
func exportDialControl(network, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return fmt.Errorf("refusing to connect to %s: link-local and unspecified addresses are not allowed for the export destination", ip)
	}
	for _, blocked := range blockedExportAddresses {
		if ip.Equal(blocked) {
			return fmt.Errorf("refusing to connect to %s: a cloud metadata or host service address is not allowed for the export destination", ip)
		}
	}
	return nil
}

// deleteGraceExpired reports whether the resource has been terminating for longer than the grace period.
func (r *ThothTenantReconciler) deleteGraceExpired(tenant *platformv1alpha1.ThothTenant) bool {
	if tenant.DeletionTimestamp == nil {
		return false
	}
	grace := r.DeleteGracePeriod
	if grace <= 0 {
		grace = defaultDeleteGracePeriod
	}
	return time.Since(tenant.DeletionTimestamp.Time) >= grace
}
