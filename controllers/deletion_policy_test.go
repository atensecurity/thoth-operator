package controllers

import (
	"context"
	"errors"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"

	platformv1alpha1 "github.com/atensecurity/thoth-operator/api/v1alpha1"
	"github.com/atensecurity/thoth-operator/internal/thoth"
)

const (
	pVendor1 = "/acme/thoth/mcp/vendors/v1"
	pVendor2 = "/acme/thoth/mcp/vendors/v2"
)

func hasFinalizer(tn *platformv1alpha1.ThothTenant) bool {
	for _, f := range tn.Finalizers {
		if f == platformv1alpha1.ThothTenantFinalizer {
			return true
		}
	}
	return false
}

// deletionEnv creates a tenant with the given policy and finalizer state, two
// recorded vendors, and (when deleting) a deletion timestamp.
func deletionEnv(t *testing.T, policy platformv1alpha1.DeletionPolicy, finalizer, deleting bool) *reconcileEnv {
	t.Helper()
	return deletionEnvSince(t, policy, finalizer, deleting, 0)
}

// deletionEnvSince is deletionEnv with the deletion timestamp that long ago.
func deletionEnvSince(t *testing.T, policy platformv1alpha1.DeletionPolicy, finalizer, deleting bool, since time.Duration) *reconcileEnv {
	t.Helper()
	tn := tenantObj("main", "")
	tn.Spec.DeletionPolicy = policy
	if finalizer {
		tn.Finalizers = []string{platformv1alpha1.ThothTenantFinalizer}
	}
	if deleting {
		at := metav1.NewTime(time.Now().Add(-since))
		tn.DeletionTimestamp = &at
	}
	tn.Status.AppliedMCPVendors = []platformv1alpha1.AppliedMCPVendorStatus{{VendorID: "v1"}, {VendorID: "v2"}}
	e := newReconcileEnv(t, tn, authSecretObj())
	cur := e.get("main")
	cur.Spec.APIBaseURL = e.api.URL
	if err := e.c.Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	// The vendors were applied to this workspace.
	api, err := thoth.NewClient(thoth.ClientOptions{TenantID: testTenant, APIBaseURL: e.api.URL, AuthToken: "x"})
	if err != nil {
		t.Fatal(err)
	}
	cur = e.get("main")
	for i := range cur.Status.AppliedMCPVendors {
		cur.Status.AppliedMCPVendors[i].TargetHash = api.Target()
	}
	if err := e.c.Status().Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	return e
}

func goneOrFinalizerless(t *testing.T, e *reconcileEnv) bool {
	t.Helper()
	out := &platformv1alpha1.ThothTenant{}
	err := e.c.Get(context.Background(), client.ObjectKey{Namespace: testNS, Name: "main"}, out)
	if apierrors.IsNotFound(err) {
		return true
	}
	if err != nil {
		t.Fatal(err)
	}
	return !hasFinalizer(out)
}

func TestDeletionPolicyDefaultAddsNoFinalizer(t *testing.T) {
	e := newReconcileEnv(t, authSecretObj())
	if err := e.c.Create(context.Background(), tenantObj("main", e.api.URL)); err != nil {
		t.Fatal(err)
	}
	e.mustReconcile("main")
	if got := e.get("main"); hasFinalizer(got) {
		t.Fatalf("finalizer added under the default policy: %v", got.Finalizers)
	}
}

func TestDeletionPolicyRetainRemovesLegacyFinalizer(t *testing.T) {
	e := deletionEnv(t, "", true, false)
	e.mustReconcile("main")
	if got := e.get("main"); hasFinalizer(got) {
		t.Fatalf("legacy finalizer kept: %v", got.Finalizers)
	}
}

func TestDeletionPolicyDeleteAddsFinalizer(t *testing.T) {
	e := deletionEnv(t, platformv1alpha1.DeletionPolicyDelete, false, false)
	e.mustReconcile("main")
	if got := e.get("main"); !hasFinalizer(got) {
		t.Fatalf("finalizer not added under Delete: %v", got.Finalizers)
	}
}

func TestDeletionPolicySwitchDeleteToRetainRemovesFinalizer(t *testing.T) {
	e := deletionEnv(t, platformv1alpha1.DeletionPolicyDelete, true, false)
	cur := e.get("main")
	cur.Spec.DeletionPolicy = platformv1alpha1.DeletionPolicyRetain
	if err := e.c.Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	e.mustReconcile("main")
	if got := e.get("main"); hasFinalizer(got) {
		t.Fatalf("finalizer kept after switching to Retain: %v", got.Finalizers)
	}
}

func TestDeletionPolicyRetainDeleteMakesNoRemoteCalls(t *testing.T) {
	e := deletionEnv(t, platformv1alpha1.DeletionPolicyRetain, true, true)
	e.mustReconcile("main")
	if reqs := e.api.Requests(); len(reqs) != 0 {
		t.Fatalf("Retain delete made remote calls: %v", methodPaths(reqs))
	}
	if !goneOrFinalizerless(t, e) {
		t.Fatalf("finalizer still present")
	}
}

func TestDeletionPolicyDeleteRemovesVendorsThenFinalizer(t *testing.T) {
	e := deletionEnv(t, platformv1alpha1.DeletionPolicyDelete, true, true)
	e.api.On("DELETE", pVendor1, govResponse{Status: 204})
	e.api.On("DELETE", pVendor2, govResponse{Status: 204})
	res, err := e.reconcile("main")
	if err != nil || res.RequeueAfter != 0 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if e.api.Count("DELETE", pVendor1) != 1 || e.api.Count("DELETE", pVendor2) != 1 {
		t.Fatalf("calls = %v", methodPaths(e.api.Requests()))
	}
	if n := len(e.api.Requests()); n != 2 {
		t.Fatalf("Delete policy made calls beyond the two vendor deletes: %v", methodPaths(e.api.Requests()))
	}
	if !goneOrFinalizerless(t, e) {
		t.Fatalf("finalizer still present")
	}
}

func TestDeletionPolicyDeleteFailureKeepsFinalizerAndReportsBlocked(t *testing.T) {
	e := deletionEnv(t, platformv1alpha1.DeletionPolicyDelete, true, true)
	e.api.On("DELETE", pVendor1, govResponse{Status: 500, Body: map[string]any{"error": "boom"}})
	e.api.On("DELETE", pVendor2, govResponse{Status: 204})
	res := e.mustReconcile("main")
	inRange(t, res.RequeueAfter, 30*time.Second)
	got := e.get("main")
	if !hasFinalizer(got) {
		t.Fatalf("finalizer removed after a failed vendor delete")
	}
	var found *metav1.Condition
	for i := range got.Status.Conditions {
		if got.Status.Conditions[i].Type == "DeletionBlocked" {
			found = &got.Status.Conditions[i]
		}
	}
	if found == nil || found.Status != metav1.ConditionTrue || found.Reason != "VendorDeleteFailed" {
		t.Fatalf("conditions = %+v", got.Status.Conditions)
	}
	// Recovery: the next attempt succeeds and the resource goes.
	e.api.On("DELETE", pVendor1, govResponse{Status: 204})
	e.mustReconcile("main")
	if !goneOrFinalizerless(t, e) {
		t.Fatalf("finalizer still present after recovery")
	}
}

// A vendor recorded for one workspace is never removed from another: if the
// resource was pointed at a different workspace before the delete, the same
// vendor id there may be a vendor this operator did not create.
func TestDeletionPolicyDeleteDoesNotRemoveVendorsRecordedForAnotherWorkspace(t *testing.T) {
	e := deletionEnv(t, platformv1alpha1.DeletionPolicyDelete, true, true)
	cur := e.get("main")
	other, err := thoth.NewClient(thoth.ClientOptions{TenantID: testTenant, APIBaseURL: "https://old-workspace.example.com", AuthToken: "x"})
	if err != nil {
		t.Fatal(err)
	}
	for i := range cur.Status.AppliedMCPVendors {
		cur.Status.AppliedMCPVendors[i].TargetHash = other.Target()
	}
	if err := e.c.Status().Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	e.api.On("DELETE", pVendor1, govResponse{Status: 204})
	e.api.On("DELETE", pVendor2, govResponse{Status: 204})
	if _, err := e.reconcile("main"); err != nil {
		t.Fatal(err)
	}
	if n := e.api.Count("DELETE", pVendor1) + e.api.Count("DELETE", pVendor2); n != 0 {
		t.Fatalf("vendors recorded for another workspace were deleted here: %v", methodPaths(e.api.Requests()))
	}
	if !goneOrFinalizerless(t, e) {
		t.Fatalf("the finalizer must still be released")
	}
}

// Vendors recorded by an older version have no workspace on record: not removed.
func TestDeletionPolicyDeleteLeavesVendorsWithNoRecordedWorkspace(t *testing.T) {
	e := deletionEnv(t, platformv1alpha1.DeletionPolicyDelete, true, true)
	cur := e.get("main")
	for i := range cur.Status.AppliedMCPVendors {
		cur.Status.AppliedMCPVendors[i].TargetHash = ""
	}
	if err := e.c.Status().Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	if _, err := e.reconcile("main"); err != nil {
		t.Fatal(err)
	}
	if n := e.api.Count("DELETE", pVendor1) + e.api.Count("DELETE", pVendor2); n != 0 {
		t.Fatalf("legacy vendor entries were deleted: %v", methodPaths(e.api.Requests()))
	}
}

// When the credentials are gone (a namespace delete removes the Secret first) the resource waits for the
// grace period and then releases itself, leaving the vendors in the workspace.
func TestDeletionPolicyDeleteGivesUpWhenTheClientCannotBeBuiltAfterTheGracePeriod(t *testing.T) {
	for _, tc := range []struct {
		name        string
		terminating time.Duration
		released    bool
	}{
		{"inside the grace period it stays blocked", 2 * time.Minute, false},
		{"after the grace period it is released", 11 * time.Minute, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := deletionEnvSince(t, platformv1alpha1.DeletionPolicyDelete, true, true, tc.terminating)
			// The credential Secret is gone.
			if err := e.c.Delete(context.Background(), authSecretObj()); err != nil {
				t.Fatal(err)
			}
			e.api.On("DELETE", pVendor1, govResponse{Status: 204})
			e.api.On("DELETE", pVendor2, govResponse{Status: 204})
			res, err := e.reconcile("main")
			if err != nil {
				t.Fatal(err)
			}
			if n := e.api.Count("DELETE", pVendor1) + e.api.Count("DELETE", pVendor2); n != 0 {
				t.Fatalf("vendors were deleted without a client: %v", methodPaths(e.api.Requests()))
			}
			if tc.released {
				if res.RequeueAfter != 0 || !goneOrFinalizerless(t, e) {
					t.Fatalf("expected the resource to be released: res=%+v", res)
				}
				return
			}
			if res.RequeueAfter == 0 || goneOrFinalizerless(t, e) {
				t.Fatalf("expected the resource to stay blocked: res=%+v", res)
			}
		})
	}
}

func TestDeletionPolicyDeleteGraceStillWaitsOnAFailingWorkspace(t *testing.T) {
	// The client can be built but the workspace refuses the delete: that stays strict, however long it lasts.
	e := deletionEnvSince(t, platformv1alpha1.DeletionPolicyDelete, true, true, time.Hour)
	e.api.On("DELETE", pVendor1, govResponse{Status: 500})
	res, err := e.reconcile("main")
	if err != nil {
		t.Fatal(err)
	}
	if res.RequeueAfter == 0 || goneOrFinalizerless(t, e) {
		t.Fatalf("a failing workspace must keep the finalizer: res=%+v", res)
	}
}

// forbiddenPatchClient answers a patch of a ThothTenant with 403, as when the operator's namespaced role
// has been deleted along with its namespace.
type forbiddenPatchClient struct{ client.Client }

func (f forbiddenPatchClient) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
	if _, ok := obj.(*platformv1alpha1.ThothTenant); ok {
		return apierrors.NewForbidden(schema.GroupResource{Group: "platform.atensecurity.com", Resource: "thothtenants"}, obj.GetName(), errors.New("the namespaced role is gone"))
	}
	return f.Client.Patch(ctx, obj, patch, opts...)
}

// After the grace period the release needs the right to patch the resource. With the namespaced role that
// right goes with the namespace, so the reconcile must not return an error on every retry (and log it
// each time): it backs off and the finalizer is removed by hand.
func TestDeletionPolicyDeleteReleaseThatIsForbiddenBacksOffWithoutAnError(t *testing.T) {
	e := deletionEnvSince(t, platformv1alpha1.DeletionPolicyDelete, true, true, 11*time.Minute)
	if err := e.c.Delete(context.Background(), authSecretObj()); err != nil {
		t.Fatal(err)
	}
	e.r.Client = forbiddenPatchClient{Client: e.c}
	for i := 0; i < 3; i++ {
		res, err := e.reconcile("main")
		if err != nil {
			t.Fatalf("reconcile %d returned an error: %v", i+1, err)
		}
		if res.RequeueAfter < 5*time.Minute {
			t.Fatalf("reconcile %d requeue = %v, want at least 5m", i+1, res.RequeueAfter)
		}
	}
	if n := e.api.Count("DELETE", pVendor1) + e.api.Count("DELETE", pVendor2); n != 0 {
		t.Fatalf("vendors were deleted without a client: %v", methodPaths(e.api.Requests()))
	}
	if goneOrFinalizerless(t, e) {
		t.Fatal("the finalizer cannot have been removed when the patch is forbidden")
	}
}
