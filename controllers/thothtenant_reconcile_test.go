package controllers

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	platformv1alpha1 "github.com/atensecurity/thoth-operator/api/v1alpha1"
)

const (
	testNS      = "tenants"
	testTenant  = "acme"
	authSecName = "thoth-admin"
	// authSentinel starts with "thoth_" so the client sends it as X-Api-Key.
	authSentinel    = "thoth_SENTINEL_auth_9f8e7d6c5b4a"
	webhookSentinel = "whsec_SENTINEL_webhook_1a2b3c4d"
	mdmSentinel     = "mdm_SENTINEL_token_77aa88bb"
)

// Paths the operator calls on the govapi for tenant "acme".
const (
	pSettings   = "/acme/thoth/settings"
	pWebhook    = "/acme/thoth/settings/webhook/test"
	pMDMUpsert  = "/acme/thoth/mdm/providers"
	pInventory  = "/acme/thoth/mcp/inventory/report"
	pCatalog    = "/acme/thoth/mcp/catalog/verify"
	pBundles    = "/acme/thoth/policy-bundles"
	pPacks      = "/acme/thoth/packs/apply"
	pEvidence   = "/acme/governance/evidence/thoth/backfill"
	pDecFields  = "/acme/thoth/governance/backfill-decision-fields"
	pPolicySync = "/acme/thoth/policies/sync"
	pMDMSync    = "/acme/thoth/mdm/providers/jamf/sync"
	pMDMJob     = "/acme/thoth/mdm/sync-jobs/job-1"
)

type reconcileEnv struct {
	t   *testing.T
	api *fakeGovAPI
	c   client.Client
	r   *ThothTenantReconciler
}

func newScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	if err := platformv1alpha1.AddToScheme(s); err != nil {
		t.Fatal(err)
	}
	return s
}

func newReconcileEnv(t *testing.T, objs ...client.Object) *reconcileEnv {
	t.Helper()
	t.Setenv("OPERATOR_VERSION", "9.9.9-test")
	c := fake.NewClientBuilder().
		WithScheme(newScheme(t)).
		WithStatusSubresource(&platformv1alpha1.ThothTenant{}).
		WithObjects(objs...).
		Build()
	return &reconcileEnv{
		t:   t,
		api: newFakeGovAPI(t),
		c:   c,
		r:   &ThothTenantReconciler{Client: c, Scheme: c.Scheme()},
	}
}

func secretObj(name string, data map[string]string) *corev1.Secret {
	s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNS}, Data: map[string][]byte{}}
	for k, v := range data {
		s.Data[k] = []byte(v)
	}
	return s
}

func authSecretObj() *corev1.Secret {
	return secretObj(authSecName, map[string]string{"token": authSentinel})
}

// tenantObj returns a tenant pointing at apiURL with generation 1.
func tenantObj(name, apiURL string) *platformv1alpha1.ThothTenant {
	return &platformv1alpha1.ThothTenant{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testNS, Generation: 1},
		Spec: platformv1alpha1.ThothTenantSpec{
			TenantID:      testTenant,
			APIBaseURL:    apiURL,
			AuthSecretRef: platformv1alpha1.SecretKeyReference{Name: authSecName, Key: "token"},
			Settings: map[string]apiextensionsv1.JSON{
				"approvalMode": {Raw: []byte(`"step_up"`)},
			},
		},
	}
}

func rawJSON(s string) apiextensionsv1.JSON { return apiextensionsv1.JSON{Raw: []byte(s)} }

// fullTenant exercises every generation-gated and every-reconcile call.
func fullTenant(name, apiURL string) *platformv1alpha1.ThothTenant {
	tn := tenantObj(name, apiURL)
	tn.Spec.WebhookSettings = &platformv1alpha1.WebhookSettingsSpec{
		URL:       "https://hooks.example.com/thoth",
		SecretRef: &platformv1alpha1.SecretKeyReference{Name: "webhook", Key: "secret"},
	}
	tn.Spec.MDMProvider = &platformv1alpha1.MDMProviderSpec{
		Provider:          "jamf",
		EndpointURL:       "https://jamf.example.com",
		APITokenSecretRef: &platformv1alpha1.SecretKeyReference{Name: "mdm", Key: "token"},
	}
	tn.Spec.MCPInventoryReport = &platformv1alpha1.MCPInventoryReportSpec{Enabled: true, WindowHours: 24}
	tn.Spec.MCPCatalogVerify = &platformv1alpha1.MCPCatalogVerifySpec{Enabled: true, Principal: "agent-1"}
	tn.Spec.PolicyBundles = []platformv1alpha1.PolicyBundleSpec{
		{Name: "one", Framework: "OPA", RawPolicy: "package one"},
		{Name: "two", Framework: "CEDAR", RawPolicy: "permit(principal, action, resource);"},
	}
	tn.Spec.PackAssignments = []platformv1alpha1.PackAssignmentSpec{{PackIDs: []string{"pack-a"}}}
	tn.Spec.GovernanceEvidenceBackfill = &platformv1alpha1.GovernanceEvidenceBackfillSpec{Enabled: true}
	tn.Spec.GovernanceDecisionFieldBackfill = &platformv1alpha1.GovernanceDecisionFieldBackfillSpec{Enabled: true}
	tn.Spec.PolicySync = true
	return tn
}

func fullEnv(t *testing.T) (*reconcileEnv, *platformv1alpha1.ThothTenant) {
	tn := fullTenant("main", "")
	e := newReconcileEnv(t, tn, authSecretObj(),
		secretObj("webhook", map[string]string{"secret": webhookSentinel}),
		secretObj("mdm", map[string]string{"token": mdmSentinel}))
	tn.Spec.APIBaseURL = e.api.URL
	e.update(tn)
	e.api.OnSequence("POST", pBundles,
		govResponse{Status: 201, Body: map[string]any{"id": "b-1", "name": "one", "version": 1, "status": "active"}},
		govResponse{Status: 201, Body: map[string]any{"id": "b-2", "name": "two", "version": 1, "status": "active"}})
	return e, tn
}

func (e *reconcileEnv) update(tn *platformv1alpha1.ThothTenant) {
	e.t.Helper()
	cur := &platformv1alpha1.ThothTenant{}
	if err := e.c.Get(context.Background(), client.ObjectKeyFromObject(tn), cur); err != nil {
		e.t.Fatal(err)
	}
	cur.Spec = tn.Spec
	cur.Generation = tn.Generation
	if err := e.c.Update(context.Background(), cur); err != nil {
		e.t.Fatal(err)
	}
}

func (e *reconcileEnv) reconcile(name string) (ctrl.Result, error) {
	e.t.Helper()
	return e.r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKey{Namespace: testNS, Name: name}})
}

func (e *reconcileEnv) mustReconcile(name string) ctrl.Result {
	e.t.Helper()
	res, err := e.reconcile(name)
	if err != nil {
		e.t.Fatalf("Reconcile(%s) returned error: %v", name, err)
	}
	return res
}

func (e *reconcileEnv) get(name string) *platformv1alpha1.ThothTenant {
	e.t.Helper()
	out := &platformv1alpha1.ThothTenant{}
	if err := e.c.Get(context.Background(), client.ObjectKey{Namespace: testNS, Name: name}, out); err != nil {
		e.t.Fatalf("get %s: %v", name, err)
	}
	return out
}

func (e *reconcileEnv) bumpGeneration(name string) {
	e.t.Helper()
	cur := e.get(name)
	cur.Generation++
	if err := e.c.Update(context.Background(), cur); err != nil {
		e.t.Fatal(err)
	}
	if got := e.get(name).Generation; got != cur.Generation {
		e.t.Fatalf("fake client did not keep generation: want %d got %d", cur.Generation, got)
	}
}

func readyCondition(t *testing.T, tn *platformv1alpha1.ThothTenant) *metav1.Condition {
	t.Helper()
	c := apimeta.FindStatusCondition(tn.Status.Conditions, conditionReady)
	if c == nil {
		t.Fatalf("no Ready condition; status=%+v", tn.Status)
	}
	return c
}

func methodPaths(reqs []recordedRequest) []string {
	out := make([]string, 0, len(reqs))
	for _, r := range reqs {
		out = append(out, r.Method+" "+r.Path)
	}
	return out
}

// (a) first reconcile adds the finalizer under deletionPolicy Delete (the
// default Retain adds none; see deletion_policy_test.go).
func TestReconcileAddsFinalizerOnFirstPass(t *testing.T) {
	e := newReconcileEnv(t, authSecretObj())
	tn := tenantObj("main", e.api.URL)
	tn.Spec.DeletionPolicy = platformv1alpha1.DeletionPolicyDelete
	if err := e.c.Create(context.Background(), tn); err != nil {
		t.Fatal(err)
	}
	e.mustReconcile("main")
	got := e.get("main")
	found := false
	for _, f := range got.Finalizers {
		if f == platformv1alpha1.ThothTenantFinalizer {
			found = true
		}
	}
	if !found {
		t.Fatalf("finalizer not added: %v", got.Finalizers)
	}
}

// (b) a missing auth Secret is NotReady/AuthSecretError, requeues in 30s and
// makes no remote call.
func TestReconcileMissingAuthSecret(t *testing.T) {
	e := newReconcileEnv(t)
	if err := e.c.Create(context.Background(), tenantObj("main", e.api.URL)); err != nil {
		t.Fatal(err)
	}
	res, err := e.reconcile("main")
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if res.RequeueAfter != 30*time.Second {
		t.Fatalf("RequeueAfter = %v, want 30s", res.RequeueAfter)
	}
	got := e.get("main")
	cond := readyCondition(t, got)
	if cond.Status != metav1.ConditionFalse || cond.Reason != "AuthSecretError" {
		t.Fatalf("condition = %+v", cond)
	}
	if got.Status.Phase != phaseError {
		t.Fatalf("phase = %q", got.Status.Phase)
	}
	if n := len(e.api.Requests()); n != 0 {
		t.Fatalf("expected no remote calls, got %v", methodPaths(e.api.Requests()))
	}
}

// (c) happy path.
func TestReconcileHappyPath(t *testing.T) {
	e, _ := fullEnv(t)
	res := e.mustReconcile("main")
	if res.RequeueAfter != 30*time.Minute {
		t.Fatalf("RequeueAfter = %v, want 30m", res.RequeueAfter)
	}
	got := e.get("main")
	cond := readyCondition(t, got)
	if cond.Status != metav1.ConditionTrue || got.Status.Phase != phaseReady {
		t.Fatalf("not ready: phase=%s cond=%+v", got.Status.Phase, cond)
	}
	if got.Status.ObservedGeneration != got.Generation {
		t.Fatalf("observedGeneration %d != generation %d", got.Status.ObservedGeneration, got.Generation)
	}
	if got.Status.EndpointURL != e.api.URL {
		t.Fatalf("endpointUrl = %q", got.Status.EndpointURL)
	}
	if len(got.Status.AppliedPolicyBundles) != 2 {
		t.Fatalf("applied bundles = %+v", got.Status.AppliedPolicyBundles)
	}
	for _, p := range []struct{ m, path string }{
		{"GET", pSettings}, {"PUT", pSettings}, {"POST", pMDMUpsert}, {"GET", pInventory}, {"POST", pCatalog},
		{"POST", pBundles}, {"POST", pPacks}, {"POST", pEvidence}, {"POST", pDecFields}, {"POST", pPolicySync},
	} {
		if e.api.Count(p.m, p.path) == 0 {
			t.Errorf("expected a %s %s call; saw %v", p.m, p.path, methodPaths(e.api.Requests()))
		}
	}
	if n := e.api.Count("POST", pBundles); n != 2 {
		t.Errorf("bundle POSTs = %d, want 2", n)
	}
}

var gatedCalls = []struct{ m, path string }{
	{"POST", pBundles}, {"POST", pPacks}, {"POST", pEvidence}, {"POST", pDecFields}, {"POST", pPolicySync},
}

// (d) same generation: gated calls are not re-sent, settings are.
func TestReconcileSameGenerationOnlyResendsDriftCorrections(t *testing.T) {
	e, _ := fullEnv(t)
	e.mustReconcile("main")
	e.api.Reset()
	res := e.mustReconcile("main")
	if res.RequeueAfter != 30*time.Minute {
		t.Fatalf("RequeueAfter = %v", res.RequeueAfter)
	}
	for _, g := range gatedCalls {
		if n := e.api.Count(g.m, g.path); n != 0 {
			t.Errorf("%s %s re-sent %d times at the same generation", g.m, g.path, n)
		}
	}
	if e.api.Count("PUT", pSettings) != 1 || e.api.Count("GET", pSettings) != 1 {
		t.Errorf("settings should be re-read and re-applied every reconcile: %v", methodPaths(e.api.Requests()))
	}
	// Also unconditional today: inventory, catalog verify and the MDM upsert.
	for _, p := range []struct{ m, path string }{{"GET", pInventory}, {"POST", pCatalog}, {"POST", pMDMUpsert}} {
		if e.api.Count(p.m, p.path) != 1 {
			t.Errorf("%s %s count = %d, want 1", p.m, p.path, e.api.Count(p.m, p.path))
		}
	}
}

// (e) a generation bump re-sends gated calls, except unchanged policy bundles.
func TestReconcileGenerationBumpResendsGatedCalls(t *testing.T) {
	e, _ := fullEnv(t)
	e.mustReconcile("main")
	e.api.Reset()
	e.bumpGeneration("main")
	e.mustReconcile("main")
	for _, g := range gatedCalls {
		want := 1
		if g.path == pBundles {
			want = 0 // D9: unchanged bundles are matched on content, not generation
		}
		if n := e.api.Count(g.m, g.path); n != want {
			t.Errorf("%s %s count = %d, want %d", g.m, g.path, n, want)
		}
	}
	if got := e.get("main"); got.Status.ObservedGeneration != 2 {
		t.Fatalf("observedGeneration = %d, want 2", got.Status.ObservedGeneration)
	}
}

// (f) Deleting a ThothTenant removes the finalizer and makes no remote call,
// so what was applied to the workspace (settings, bundles, packs, MDM
// provider) is left in place. This pins today's behaviour; the intended
// semantics are still to be decided.
func TestReconcileDeleteRemovesFinalizerWithoutRemoteCalls(t *testing.T) {
	now := metav1.Now()
	tn := tenantObj("main", "")
	tn.Finalizers = []string{platformv1alpha1.ThothTenantFinalizer}
	tn.DeletionTimestamp = &now
	tn.Status.AppliedPolicyBundles = []platformv1alpha1.AppliedPolicyBundleStatus{{Name: "one", BundleID: "b-1"}}
	tn.Status.AppliedMCPVendors = []platformv1alpha1.AppliedMCPVendorStatus{{VendorID: "v1"}}
	e := newReconcileEnv(t, tn, authSecretObj())
	cur := &platformv1alpha1.ThothTenant{}
	_ = e.c.Get(context.Background(), client.ObjectKey{Namespace: testNS, Name: "main"}, cur)
	cur.Spec.APIBaseURL = e.api.URL
	if err := e.c.Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}

	res, err := e.reconcile("main")
	if err != nil || res.Requeue || res.RequeueAfter != 0 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if reqs := e.api.Requests(); len(reqs) != 0 {
		t.Fatalf("delete made remote calls: %v", methodPaths(reqs))
	}
	out := &platformv1alpha1.ThothTenant{}
	err = e.c.Get(context.Background(), client.ObjectKey{Namespace: testNS, Name: "main"}, out)
	if err == nil && len(out.Finalizers) != 0 {
		t.Fatalf("finalizer still present: %v", out.Finalizers)
	}
	if err != nil && !apierrors.IsNotFound(err) {
		t.Fatal(err)
	}
}

// (g) partial apply: the second bundle fails, the first was already created
// remotely, observedGeneration stays put and the condition is not Ready.
func TestReconcilePartialBundleApply(t *testing.T) {
	e, _ := fullEnv(t)
	e.api.OnSequence("POST", pBundles,
		govResponse{Status: 201, Body: map[string]any{"id": "b-1", "name": "one"}},
		govResponse{Status: 500, Body: map[string]any{"error": "boom"}},
	)
	res, err := e.reconcile("main")
	if err != nil {
		t.Fatal(err)
	}
	inRange(t, res.RequeueAfter, 30*time.Second)
	got := e.get("main")
	cond := readyCondition(t, got)
	if cond.Status != metav1.ConditionFalse || cond.Reason != "PolicyBundleApplyError" {
		t.Fatalf("condition = %+v", cond)
	}
	if got.Status.ObservedGeneration != 0 {
		t.Fatalf("observedGeneration = %d, want unchanged 0", got.Status.ObservedGeneration)
	}
	if n := e.api.Count("POST", pBundles); n != 2 {
		t.Fatalf("bundle POSTs = %d, want 2 (first applied, second failed, no retry)", n)
	}
	// Downstream gated steps never ran.
	if e.api.Count("POST", pPacks) != 0 {
		t.Fatalf("pack apply ran after a failed bundle")
	}
	// The first bundle was created remotely and is recorded at once, so the
	// next attempt publishes only the second.
	if len(got.Status.AppliedPolicyBundles) != 1 || got.Status.AppliedPolicyBundles[0].BundleID != "b-1" {
		t.Fatalf("partial progress not recorded: %+v", got.Status.AppliedPolicyBundles)
	}
	e.api.On("POST", pBundles, govResponse{Status: 201, Body: map[string]any{"id": "b-x"}})
	e.mustReconcile("main")
	if n := e.api.Count("POST", pBundles); n != 3 {
		t.Fatalf("after retry bundle POSTs = %d, want 3 (only bundle two re-sent)", n)
	}
}

// (h) 401/403/422 are permanent: each reconcile re-sends the call and requeues
// after ten minutes plus up to 20% jitter, not at the outage interval.
func TestReconcileClientErrorsBackOffForTenMinutes(t *testing.T) {
	for _, status := range []int{401, 403, 422} {
		status := status
		t.Run(http.StatusText(status), func(t *testing.T) {
			e := newReconcileEnv(t, authSecretObj())
			if err := e.c.Create(context.Background(), tenantObj("main", e.api.URL)); err != nil {
				t.Fatal(err)
			}
			e.api.On("PUT", pSettings, govResponse{Status: status, Body: map[string]any{"error": "denied"}})
			var intervals []time.Duration
			for i := 0; i < 3; i++ {
				res, err := e.reconcile("main")
				if err != nil {
					t.Fatal(err)
				}
				intervals = append(intervals, res.RequeueAfter)
			}
			for _, d := range intervals {
				inRange(t, d, 10*time.Minute)
			}
			if n := e.api.Count("PUT", pSettings); n != 3 {
				t.Fatalf("PUT settings = %d, want 3 (one per reconcile, no in-client retry)", n)
			}
			cond := readyCondition(t, e.get("main"))
			if cond.Reason != "SettingsApplyError" || cond.Status != metav1.ConditionFalse {
				t.Fatalf("condition = %+v", cond)
			}
		})
	}
}

// (i) the secret sentinels never reach the CR, its conditions or recorded URLs.
func TestSecretValuesDoNotLeak(t *testing.T) {
	e, _ := fullEnv(t)
	e.mustReconcile("main")
	// A failing pass too, so error messages end up in conditions.
	e.bumpGeneration("main")
	e.api.On("POST", pPacks, govResponse{Status: 500, Body: map[string]any{"error": "boom"}})
	e.mustReconcile("main")

	got := e.get("main")
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{authSentinel, webhookSentinel, mdmSentinel} {
		if strings.Contains(string(raw), s) {
			t.Errorf("secret %q found in CR JSON: %s", s, raw)
		}
	}

	var sawAPIKey, sawWebhookInSettings, sawMDMInUpsert bool
	for _, r := range e.api.Requests() {
		for _, s := range []string{authSentinel, webhookSentinel, mdmSentinel} {
			if strings.Contains(r.URL, s) {
				t.Errorf("secret in URL %s %s", r.Method, r.URL)
			}
		}
		if r.Header.Get("X-Api-Key") != authSentinel {
			t.Errorf("%s %s: X-Api-Key = %q", r.Method, r.Path, r.Header.Get("X-Api-Key"))
		} else {
			sawAPIKey = true
		}
		if r.Header.Get("Authorization") != "" {
			t.Errorf("%s %s sent Authorization alongside X-Api-Key", r.Method, r.Path)
		}
		if strings.Contains(string(r.Body), authSentinel) {
			t.Errorf("auth token in body of %s %s", r.Method, r.Path)
		}
		if strings.Contains(string(r.Body), webhookSentinel) {
			if r.Method == "PUT" && r.Path == pSettings {
				sawWebhookInSettings = true
			} else {
				t.Errorf("webhook secret in body of %s %s", r.Method, r.Path)
			}
		}
		if strings.Contains(string(r.Body), mdmSentinel) {
			if r.Method == "POST" && r.Path == pMDMUpsert {
				sawMDMInUpsert = true
			} else {
				t.Errorf("mdm token in body of %s %s", r.Method, r.Path)
			}
		}
	}
	if !sawAPIKey || !sawWebhookInSettings || !sawMDMInUpsert {
		t.Errorf("expected secrets in their intended places: apikey=%v webhook=%v mdm=%v", sawAPIKey, sawWebhookInSettings, sawMDMInUpsert)
	}
}

// (j) several CRs in one namespace reconcile independently.
func TestMultipleTenantsReconcileIndependently(t *testing.T) {
	e := newReconcileEnv(t, authSecretObj())
	badAPI := newFakeGovAPI(t)
	badAPI.On("PUT", "/beta/thoth/settings", govResponse{Status: 403, Body: map[string]any{"error": "forbidden"}})

	good := tenantObj("good", e.api.URL)
	bad := tenantObj("bad", badAPI.URL)
	bad.Spec.TenantID = "beta"
	orphan := tenantObj("orphan", e.api.URL)
	orphan.Spec.AuthSecretRef.Name = "does-not-exist"
	for _, o := range []client.Object{good, bad, orphan} {
		if err := e.c.Create(context.Background(), o); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []string{"bad", "orphan", "good"} {
		if _, err := e.reconcile(n); err != nil {
			t.Fatal(err)
		}
	}
	if c := readyCondition(t, e.get("good")); c.Status != metav1.ConditionTrue {
		t.Fatalf("good not ready: %+v", c)
	}
	if c := readyCondition(t, e.get("bad")); c.Reason != "SettingsApplyError" {
		t.Fatalf("bad condition: %+v", c)
	}
	if c := readyCondition(t, e.get("orphan")); c.Reason != "AuthSecretError" {
		t.Fatalf("orphan condition: %+v", c)
	}
	for _, r := range e.api.Requests() {
		if !strings.HasPrefix(r.Path, "/acme/") {
			t.Errorf("good tenant's api saw foreign path %s", r.Path)
		}
	}
	for _, r := range badAPI.Requests() {
		if !strings.HasPrefix(r.Path, "/beta/") {
			t.Errorf("bad tenant's api saw foreign path %s", r.Path)
		}
	}
	// The healthy tenant keeps going after the others failed.
	e.api.Reset()
	e.mustReconcile("good")
	if e.api.Count("PUT", pSettings) != 1 {
		t.Fatalf("good tenant stopped reconciling: %v", methodPaths(e.api.Requests()))
	}
}

// (k) an MDM sync job that never completes ends at the configured timeout
// (the smallest the spec allows is 1 second) and does not hang the reconcile.
func TestMDMSyncJobThatNeverCompletesTimesOut(t *testing.T) {
	e := newReconcileEnv(t, authSecretObj())
	tn := tenantObj("main", e.api.URL)
	tn.Spec.MDMSync = &platformv1alpha1.MDMSyncSpec{
		Enabled: true, ProviderName: "jamf", PollIntervalSeconds: 1, TimeoutSeconds: 1,
	}
	if err := e.c.Create(context.Background(), tn); err != nil {
		t.Fatal(err)
	}
	e.api.On("POST", pMDMSync, govResponse{Status: 202, Body: map[string]any{"job_id": "job-1", "status": "queued"}})
	e.api.On("GET", pMDMJob, govResponse{Body: map[string]any{"status": "running"}})

	done := make(chan ctrl.Result, 1)
	start := time.Now()
	go func() { res, _ := e.reconcile("main"); done <- res }()
	select {
	case res := <-done:
		inRange(t, res.RequeueAfter, 30*time.Second)
	case <-time.After(10 * time.Second):
		t.Fatal("reconcile did not honour the 1s MDM sync timeout")
	}
	if el := time.Since(start); el < 900*time.Millisecond {
		t.Fatalf("returned after %v, before the timeout", el)
	}
	got := e.get("main")
	cond := readyCondition(t, got)
	if cond.Reason != "MDMSyncError" || !strings.Contains(cond.Message, "deadline") {
		t.Fatalf("condition = %+v", cond)
	}
	if e.api.Count("GET", pMDMJob) < 1 {
		t.Fatalf("job never polled")
	}
	if got.Status.ObservedGeneration != 0 {
		t.Fatalf("observedGeneration advanced on a timed-out sync")
	}
}
