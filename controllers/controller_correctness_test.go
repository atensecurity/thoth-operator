package controllers

import (
	"context"
	"strings"
	"testing"
	"time"

	platformv1alpha1 "github.com/atensecurity/thoth-operator/api/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func inRange(t *testing.T, got, base time.Duration) {
	t.Helper()
	if got < base || got > base+base/5 {
		t.Fatalf("RequeueAfter = %v, want in [%v, %v]", got, base, base+base/5)
	}
}

// D3: a failed settings GET must not be followed by a PUT that carries only the
// spec's keys and so replaces whatever the remote held.
func TestSettingsGetFailureSendsNoPut(t *testing.T) {
	e := newReconcileEnv(t, authSecretObj())
	if err := e.c.Create(context.Background(), tenantObj("main", e.api.URL)); err != nil {
		t.Fatal(err)
	}
	e.api.On("GET", pSettings, govResponse{Status: 403, Body: map[string]any{"error": "forbidden"}})
	e.mustReconcile("main")
	if e.api.Count("GET", pSettings) != 1 {
		t.Fatalf("GET settings not exercised once")
	}
	if n := e.api.Count("PUT", pSettings); n != 0 {
		t.Fatalf("PUT settings sent %d times after GET failed", n)
	}
	cond := readyCondition(t, e.get("main"))
	if cond.Status != metav1.ConditionFalse || cond.Reason != "SettingsApplyError" || !strings.Contains(cond.Message, "403") {
		t.Fatalf("condition = %+v", cond)
	}
}

func TestSettingsGet404StillProceeds(t *testing.T) {
	e := newReconcileEnv(t, authSecretObj())
	if err := e.c.Create(context.Background(), tenantObj("main", e.api.URL)); err != nil {
		t.Fatal(err)
	}
	e.api.On("GET", pSettings, govResponse{Status: 404, Body: map[string]any{"error": "not_found"}})
	e.mustReconcile("main")
	if n := e.api.Count("PUT", pSettings); n != 1 {
		t.Fatalf("PUT settings = %d, want 1 after a 404 GET", n)
	}
	if cond := readyCondition(t, e.get("main")); cond.Status != metav1.ConditionTrue {
		t.Fatalf("condition = %+v", cond)
	}
}

func bundleTenantEnv(t *testing.T, n int) *reconcileEnv {
	t.Helper()
	e := newReconcileEnv(t, authSecretObj())
	tn := tenantObj("main", e.api.URL)
	tn.Spec.PolicyBundles = fullTenant("x", "").Spec.PolicyBundles[:n]
	if err := e.c.Create(context.Background(), tn); err != nil {
		t.Fatal(err)
	}
	return e
}

// D5: a 202 answer means the publish is held for a person.
func TestPolicyBundlePendingApproval(t *testing.T) {
	e := bundleTenantEnv(t, 1)
	e.api.OnSequence("POST", pBundles,
		govResponse{Status: 202, Body: map[string]any{
			"change_id": "chg-42", "status": "pending_approval", "approval_required": true,
			"approval_reference": "ref-1", "message": "held", "expires_at": "2026-12-01T00:00:00Z",
		}},
		govResponse{Status: 201, Body: map[string]any{"id": "b-1", "name": "one", "version": 1, "status": "active"}},
	)
	res := e.mustReconcile("main")
	if res.RequeueAfter != 5*time.Minute {
		t.Fatalf("RequeueAfter = %v, want 5m", res.RequeueAfter)
	}
	got := e.get("main")
	cond := readyCondition(t, got)
	if cond.Status != metav1.ConditionFalse || cond.Reason != "PolicyBundlePendingApproval" {
		t.Fatalf("condition = %+v", cond)
	}
	if !strings.Contains(cond.Message, "chg-42") || !strings.Contains(cond.Message, "org admin") {
		t.Fatalf("message must name the change and the approver: %q", cond.Message)
	}
	if len(got.Status.AppliedPolicyBundles) != 0 {
		t.Fatalf("held bundle recorded as applied: %+v", got.Status.AppliedPolicyBundles)
	}
	if got.Status.ObservedGeneration != 0 {
		t.Fatalf("generation observed while a change is held")
	}

	if len(got.Status.PendingPolicyBundles) != 1 || got.Status.PendingPolicyBundles[0].ChangeID != "chg-42" {
		t.Fatalf("pending = %+v", got.Status.PendingPolicyBundles)
	}
}

const pChange = "/acme/thoth/policy-bundle-changes/chg-42"

func heldResponse() govResponse {
	return govResponse{Status: 202, Body: map[string]any{
		"change_id": "chg-42", "status": "pending_approval", "approval_required": true,
		"approval_reference": "chg-42", "expires_at": "2099-12-01T00:00:00Z",
	}}
}

func changeResponse(status string, extra map[string]any) govResponse {
	body := map[string]any{"change_id": "chg-42", "status": status, "expires_at": "2099-12-01T00:00:00Z"}
	for k, v := range extra {
		body[k] = v
	}
	return govResponse{Status: 200, Body: body}
}

func heldTenant(t *testing.T) *reconcileEnv {
	t.Helper()
	e := bundleTenantEnv(t, 1)
	e.api.On("POST", pBundles, heldResponse())
	e.api.On("GET", pChange, changeResponse("pending", nil))
	if res := e.mustReconcile("main"); res.RequeueAfter != 5*time.Minute {
		t.Fatalf("first reconcile RequeueAfter = %v", res.RequeueAfter)
	}
	got := e.get("main")
	if len(got.Status.PendingPolicyBundles) != 1 {
		t.Fatalf("pending not recorded after 202: %+v", got.Status.PendingPolicyBundles)
	}
	return e
}

func assertStillPending(t *testing.T, e *reconcileEnv, label string) {
	t.Helper()
	got := e.get("main")
	if len(got.Status.AppliedPolicyBundles) != 0 || got.Status.ObservedGeneration != 0 {
		t.Fatalf("%s: held bundle recorded: %+v gen=%d", label, got.Status.AppliedPolicyBundles, got.Status.ObservedGeneration)
	}
	if len(got.Status.PendingPolicyBundles) != 1 || got.Status.PendingPolicyBundles[0].ChangeID != "chg-42" ||
		got.Status.PendingPolicyBundles[0].State != "pending" || got.Status.PendingPolicyBundles[0].ExpiresAt.Year() != 2099 {
		t.Fatalf("%s: pending = %+v", label, got.Status.PendingPolicyBundles)
	}
	if cond := readyCondition(t, got); cond.Reason != "PolicyBundlePendingApproval" || !strings.Contains(cond.Message, "chg-42") {
		t.Fatalf("%s: condition = %+v", label, cond)
	}
}

// A held bundle is recorded in status and polled; the operator does not send
// the publish again while the change is unexpired.
func TestHeldBundleIsPolledNotRepublished(t *testing.T) {
	e := heldTenant(t)
	assertStillPending(t, e, "after 202")
	for i := 0; i < 3; i++ {
		res := e.mustReconcile("main")
		if res.RequeueAfter != 5*time.Minute {
			t.Fatalf("reconcile %d: RequeueAfter = %v, want 5m", i+1, res.RequeueAfter)
		}
		assertStillPending(t, e, "repeat")
	}
	if n := e.api.Count("POST", pBundles); n != 1 {
		t.Fatalf("publish POSTs = %d, want exactly 1", n)
	}
	if n := e.api.Count("GET", pChange); n != 3 {
		t.Fatalf("change GETs = %d, want 3", n)
	}
}

// A person approves: the server applied the change, so the operator records
// the applied bundle without publishing again.
func TestHeldBundleApprovedIsRecordedFromTheChange(t *testing.T) {
	e := heldTenant(t)
	e.mustReconcile("main")
	e.api.On("GET", pChange, changeResponse("approved", map[string]any{"applied_bundle_id": "b-9", "applied_version": 4}))
	e.mustReconcile("main")
	got := e.get("main")
	if len(got.Status.AppliedPolicyBundles) != 1 || got.Status.AppliedPolicyBundles[0].BundleID != "b-9" || got.Status.AppliedPolicyBundles[0].Version != 4 {
		t.Fatalf("applied = %+v", got.Status.AppliedPolicyBundles)
	}
	if len(got.Status.PendingPolicyBundles) != 0 {
		t.Fatalf("pending not removed: %+v", got.Status.PendingPolicyBundles)
	}
	if cond := readyCondition(t, got); cond.Status != metav1.ConditionTrue {
		t.Fatalf("condition = %+v", cond)
	}
	if got.Status.ObservedGeneration != 1 {
		t.Fatalf("observedGeneration = %d", got.Status.ObservedGeneration)
	}
	e.mustReconcile("main")
	e.mustReconcile("main")
	if n := e.api.Count("POST", pBundles); n != 1 {
		t.Fatalf("publish POSTs = %d, want exactly 1", n)
	}
}

// A poll answer that is not about the held change, or an approval that names
// no applied bundle, is not recorded as applied.
func TestHeldBundleUnboundApprovalStaysPending(t *testing.T) {
	cases := map[string]map[string]any{
		"another change id":    {"change_id": "chg-OTHER", "applied_bundle_id": "b-9", "applied_version": 4},
		"no applied bundle id": {"applied_bundle_id": "", "applied_version": 4},
		"no applied version":   {"applied_bundle_id": "b-9", "applied_version": 0},
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			e := heldTenant(t)
			e.api.On("GET", pChange, changeResponse("approved", extra))
			for i := 0; i < 2; i++ {
				res := e.mustReconcile("main")
				if res.RequeueAfter != 5*time.Minute {
					t.Fatalf("RequeueAfter = %v, want 5m", res.RequeueAfter)
				}
				got := e.get("main")
				if len(got.Status.AppliedPolicyBundles) != 0 || got.Status.ObservedGeneration != 0 {
					t.Fatalf("recorded as applied: %+v gen=%d", got.Status.AppliedPolicyBundles, got.Status.ObservedGeneration)
				}
				if len(got.Status.PendingPolicyBundles) != 1 || got.Status.PendingPolicyBundles[0].ChangeID != "chg-42" {
					t.Fatalf("pending entry lost: %+v", got.Status.PendingPolicyBundles)
				}
				if cond := readyCondition(t, got); cond.Reason != "PolicyBundlePendingApproval" {
					t.Fatalf("condition = %+v", cond)
				}
			}
			if n := e.api.Count("POST", pBundles); n != 1 {
				t.Fatalf("publish POSTs = %d, want 1", n)
			}
		})
	}
}

// An edit to something other than the held bundle does not publish a second
// change: the same held change keeps being tracked under the new generation.
func TestHeldBundleUnrelatedEditDoesNotRepublish(t *testing.T) {
	e := heldTenant(t)
	cur := e.get("main")
	cur.Spec.PolicySync = !cur.Spec.PolicySync // not part of the bundle
	cur.Generation = 2
	e.update(cur)
	res := e.mustReconcile("main")
	if res.RequeueAfter != 5*time.Minute {
		t.Fatalf("RequeueAfter = %v, want 5m", res.RequeueAfter)
	}
	if n := e.api.Count("POST", pBundles); n != 1 {
		t.Fatalf("publish POSTs after an unrelated edit = %d, want 1", n)
	}
	got := e.get("main")
	if len(got.Status.PendingPolicyBundles) != 1 || got.Status.PendingPolicyBundles[0].ChangeID != "chg-42" || got.Status.PendingPolicyBundles[0].Generation != 2 {
		t.Fatalf("pending = %+v, want chg-42 tracked at generation 2", got.Status.PendingPolicyBundles)
	}

	// Then it is approved: recorded once, still one publish.
	e.api.On("GET", pChange, changeResponse("approved", map[string]any{"applied_bundle_id": "b-9", "applied_version": 4}))
	e.mustReconcile("main")
	got = e.get("main")
	if len(got.Status.AppliedPolicyBundles) != 1 || got.Status.ObservedGeneration != 2 {
		t.Fatalf("status = %+v", got.Status)
	}
	if n := e.api.Count("POST", pBundles); n != 1 {
		t.Fatalf("publish POSTs = %d, want 1", n)
	}
}

// A rejected change is not published again until the spec changes.
func TestHeldBundleRejectedStaysRejectedUntilSpecChanges(t *testing.T) {
	e := heldTenant(t)
	e.api.On("GET", pChange, changeResponse("rejected", nil))
	for i := 0; i < 3; i++ {
		res := e.mustReconcile("main")
		inRange(t, res.RequeueAfter, 10*time.Minute)
		got := e.get("main")
		cond := readyCondition(t, got)
		if cond.Status != metav1.ConditionFalse || cond.Reason != "PolicyBundleChangeRejected" || !strings.Contains(cond.Message, "chg-42") {
			t.Fatalf("reconcile %d: condition = %+v", i+1, cond)
		}
		if len(got.Status.PendingPolicyBundles) != 1 || got.Status.PendingPolicyBundles[0].State != "rejected" || got.Status.ObservedGeneration != 0 {
			t.Fatalf("reconcile %d: status = %+v", i+1, got.Status)
		}
	}
	if n := e.api.Count("POST", pBundles); n != 1 {
		t.Fatalf("publish POSTs = %d, want 1", n)
	}
	if n := e.api.Count("GET", pChange); n != 1 {
		t.Fatalf("change GETs = %d, want 1 (a recorded rejection is not polled)", n)
	}

	// The spec changes: a fresh publish is made.
	cur := e.get("main")
	cur.Spec.PolicyBundles[0].RawPolicy = "package one\n# edited"
	cur.Generation = 2
	e.update(cur)
	e.api.On("POST", pBundles, govResponse{Status: 201, Body: map[string]any{"id": "b-2", "name": "one", "version": 2}})
	e.mustReconcile("main")
	if n := e.api.Count("POST", pBundles); n != 2 {
		t.Fatalf("publish POSTs after spec change = %d, want 2", n)
	}
	got := e.get("main")
	if len(got.Status.PendingPolicyBundles) != 0 || len(got.Status.AppliedPolicyBundles) != 1 || got.Status.ObservedGeneration != 2 {
		t.Fatalf("status = %+v", got.Status)
	}
}

func TestHeldBundleFailedChangeReportsReason(t *testing.T) {
	e := heldTenant(t)
	e.api.On("GET", pChange, changeResponse("failed", map[string]any{"failure_reason": "policy did not compile"}))
	res := e.mustReconcile("main")
	inRange(t, res.RequeueAfter, 10*time.Minute)
	got := e.get("main")
	cond := readyCondition(t, got)
	if cond.Reason != "PolicyBundleChangeFailed" || !strings.Contains(cond.Message, "policy did not compile") || !strings.Contains(cond.Message, "chg-42") {
		t.Fatalf("condition = %+v", cond)
	}
	if got.Status.PendingPolicyBundles[0].State != "failed" {
		t.Fatalf("pending = %+v", got.Status.PendingPolicyBundles)
	}
	e.mustReconcile("main")
	if n := e.api.Count("POST", pBundles); n != 1 {
		t.Fatalf("publish POSTs = %d, want 1", n)
	}
}

// An expired change (by the server's status or by the clock) is dropped and
// published afresh.
func TestHeldBundleExpiredIsPublishedAfresh(t *testing.T) {
	for _, mode := range []string{"status", "clock"} {
		t.Run(mode, func(t *testing.T) {
			e := heldTenant(t)
			if mode == "status" {
				e.api.On("GET", pChange, changeResponse("expired", nil))
			} else {
				cur := e.get("main")
				cur.Status.PendingPolicyBundles[0].ExpiresAt = metav1.NewTime(time.Now().Add(-time.Hour))
				if err := e.c.Status().Update(context.Background(), cur); err != nil {
					t.Fatal(err)
				}
			}
			e.api.On("POST", pBundles, govResponse{Status: 202, Body: map[string]any{
				"change_id": "chg-43", "status": "pending_approval", "expires_at": "2099-12-15T00:00:00Z",
			}})
			getsBefore := e.api.Count("GET", pChange)
			res := e.mustReconcile("main")
			if res.RequeueAfter != 5*time.Minute {
				t.Fatalf("RequeueAfter = %v", res.RequeueAfter)
			}
			if n := e.api.Count("POST", pBundles); n != 2 {
				t.Fatalf("publish POSTs = %d, want 2", n)
			}
			if mode == "clock" && e.api.Count("GET", pChange) != getsBefore {
				t.Fatalf("an expired entry was polled")
			}
			got := e.get("main")
			if len(got.Status.PendingPolicyBundles) != 1 || got.Status.PendingPolicyBundles[0].ChangeID != "chg-43" || got.Status.PendingPolicyBundles[0].State != "pending" {
				t.Fatalf("pending = %+v", got.Status.PendingPolicyBundles)
			}
		})
	}
}

// A failing poll never falls back to publishing, and the entry is kept.
func TestHeldBundlePollErrorKeepsEntryAndSendsNoPublish(t *testing.T) {
	e := heldTenant(t)
	e.api.On("GET", pChange, govResponse{Status: 500, Body: map[string]any{"error": "boom"}})
	res := e.mustReconcile("main")
	inRange(t, res.RequeueAfter, 30*time.Second)
	if n := e.api.Count("POST", pBundles); n != 1 {
		t.Fatalf("publish POSTs = %d, want 1", n)
	}
	got := e.get("main")
	if len(got.Status.PendingPolicyBundles) != 1 || got.Status.PendingPolicyBundles[0].State != "pending" {
		t.Fatalf("pending = %+v", got.Status.PendingPolicyBundles)
	}
	if cond := readyCondition(t, got); cond.Status != metav1.ConditionFalse || cond.Reason != "PolicyBundleApplyError" {
		t.Fatalf("condition = %+v", cond)
	}
}

// Pending entries for bundles removed from the spec are dropped.
func TestPendingEntriesForRemovedBundlesAreDropped(t *testing.T) {
	e := bundleTenantEnv(t, 1)
	cur := e.get("main")
	cur.Status.PendingPolicyBundles = []platformv1alpha1.PendingPolicyBundleStatus{{
		Name: "gone", SpecHash: "x", Generation: 1, ChangeID: "chg-old", ExpiresAt: metav1.NewTime(time.Now().Add(time.Hour)), State: "pending",
	}}
	if err := e.c.Status().Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	e.api.On("POST", pBundles, govResponse{Status: 201, Body: map[string]any{"id": "b-1", "name": "one", "version": 1}})
	e.mustReconcile("main")
	if got := e.get("main"); len(got.Status.PendingPolicyBundles) != 0 {
		t.Fatalf("pending = %+v", got.Status.PendingPolicyBundles)
	}
}

// D17: a bundle that was published is recorded at once, so a retry after a
// failure later in the list does not publish it again.
func TestPolicyBundleProgressSurvivesPartialFailure(t *testing.T) {
	e := bundleTenantEnv(t, 2)
	e.api.OnSequence("POST", pBundles,
		govResponse{Status: 201, Body: map[string]any{"id": "b-1", "name": "one", "version": 1}},
		govResponse{Status: 500, Body: map[string]any{"error": "boom"}},
		govResponse{Status: 201, Body: map[string]any{"id": "b-2", "name": "two", "version": 1}},
	)
	e.mustReconcile("main")
	got := e.get("main")
	if len(got.Status.AppliedPolicyBundles) != 1 || got.Status.AppliedPolicyBundles[0].BundleID != "b-1" {
		t.Fatalf("first bundle not recorded after partial failure: %+v", got.Status.AppliedPolicyBundles)
	}
	if got.Status.ObservedGeneration != 0 {
		t.Fatalf("observedGeneration advanced on a partial failure")
	}
	e.mustReconcile("main")
	posts := e.api.Find("POST", pBundles)
	if len(posts) != 3 {
		t.Fatalf("POSTs = %d, want 3 (one, two failed, two only)", len(posts))
	}
	if !strings.Contains(string(posts[2].Body), `"two"`) || strings.Contains(string(posts[2].Body), `"one"`) {
		t.Fatalf("retry body = %s", posts[2].Body)
	}
	got = e.get("main")
	if len(got.Status.AppliedPolicyBundles) != 2 || got.Status.ObservedGeneration != 1 {
		t.Fatalf("status = %+v", got.Status)
	}
	if cond := readyCondition(t, got); cond.Status != metav1.ConditionTrue {
		t.Fatalf("condition = %+v", cond)
	}
}

// Edited content (a new hash) publishes exactly one more bundle.
func TestPolicyBundleChangedContentIsRepublished(t *testing.T) {
	e := bundleTenantEnv(t, 1)
	e.api.On("POST", pBundles, govResponse{Status: 201, Body: map[string]any{"id": "b-1", "name": "one", "version": 1}})
	e.mustReconcile("main")
	cur := e.get("main")
	cur.Spec.PolicyBundles[0].RawPolicy = "package one\n# changed"
	cur.Generation = 2
	e.update(cur)
	e.mustReconcile("main")
	if n := e.api.Count("POST", pBundles); n != 2 {
		t.Fatalf("POSTs = %d, want 2", n)
	}
}

// D6: permanent client errors back off for ten minutes, transient ones retry
// after thirty seconds, both with up to 20% jitter.
func TestErrorClassesRequeueIntervals(t *testing.T) {
	cases := []struct {
		name   string
		status int
		base   time.Duration
	}{
		{"400", 400, 10 * time.Minute},
		{"401", 401, 10 * time.Minute},
		{"403", 403, 10 * time.Minute},
		{"404 on a required call", 404, 10 * time.Minute},
		{"422", 422, 10 * time.Minute},
		{"429", 429, 30 * time.Second},
		{"500", 500, 30 * time.Second},
		{"503", 503, 30 * time.Second},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			e := newReconcileEnv(t, authSecretObj())
			if err := e.c.Create(context.Background(), tenantObj("main", e.api.URL)); err != nil {
				t.Fatal(err)
			}
			e.api.On("PUT", pSettings, govResponse{Status: tc.status, Body: map[string]any{"error": "x"}})
			res := e.mustReconcile("main")
			inRange(t, res.RequeueAfter, tc.base)
			cond := readyCondition(t, e.get("main"))
			if cond.Status != metav1.ConditionFalse || cond.Reason != "SettingsApplyError" {
				t.Fatalf("condition = %+v", cond)
			}
		})
	}
}

func TestNetworkErrorRequeuesAsTransient(t *testing.T) {
	e := newReconcileEnv(t, authSecretObj())
	if err := e.c.Create(context.Background(), tenantObj("main", e.api.URL)); err != nil {
		t.Fatal(err)
	}
	e.api.Close()
	res := e.mustReconcile("main")
	inRange(t, res.RequeueAfter, 30*time.Second)
}

func TestJitterIsInjectableAndBounded(t *testing.T) {
	r := &ThothTenantReconciler{Jitter: func() float64 { return 0 }}
	if got := r.withJitter(10 * time.Minute); got != 10*time.Minute {
		t.Fatalf("zero jitter = %v", got)
	}
	r.Jitter = func() float64 { return 0.999999 }
	if got := r.withJitter(10 * time.Minute); got < 11*time.Minute+50*time.Second || got > 12*time.Minute {
		t.Fatalf("max jitter = %v", got)
	}
	r.Jitter = func() float64 { return 5 } // out of range is clamped
	if got := r.withJitter(time.Minute); got > 72*time.Second {
		t.Fatalf("unclamped jitter = %v", got)
	}
}

// D9: an unrelated edit (a generation bump, bundles unchanged) publishes
// nothing, and the recorded entries move to the new generation.
func TestPolicyBundleUnrelatedEditIsNotRepublished(t *testing.T) {
	e := bundleTenantEnv(t, 2)
	e.api.OnSequence("POST", pBundles,
		govResponse{Status: 201, Body: map[string]any{"id": "b-1", "name": "one", "version": 1}},
		govResponse{Status: 201, Body: map[string]any{"id": "b-2", "name": "two", "version": 1}})
	e.mustReconcile("main")
	if n := e.api.Count("POST", pBundles); n != 2 {
		t.Fatalf("setup POSTs = %d, want 2", n)
	}
	e.bumpGeneration("main")
	e.mustReconcile("main")
	if n := e.api.Count("POST", pBundles); n != 2 {
		t.Fatalf("POSTs after unrelated edit = %d, want still 2", n)
	}
	got := e.get("main")
	if len(got.Status.AppliedPolicyBundles) != 2 || got.Status.ObservedGeneration != 2 {
		t.Fatalf("status = %+v", got.Status)
	}
	for _, b := range got.Status.AppliedPolicyBundles {
		if b.Generation != 2 {
			t.Fatalf("entry %s generation = %d, want 2", b.Name, b.Generation)
		}
	}
}

// D9: editing one of two bundles publishes only that one.
func TestPolicyBundleEditOneOfTwoPublishesOne(t *testing.T) {
	e := bundleTenantEnv(t, 2)
	e.api.OnSequence("POST", pBundles,
		govResponse{Status: 201, Body: map[string]any{"id": "b-1", "name": "one", "version": 1}},
		govResponse{Status: 201, Body: map[string]any{"id": "b-2", "name": "two", "version": 1}})
	e.mustReconcile("main")
	cur := e.get("main")
	cur.Spec.PolicyBundles[1].RawPolicy += "\n# changed"
	cur.Generation = 2
	e.update(cur)
	e.mustReconcile("main")
	posts := e.api.Find("POST", pBundles)
	if len(posts) != 3 {
		t.Fatalf("POSTs = %d, want 3", len(posts))
	}
	if !strings.Contains(string(posts[2].Body), `"two"`) || strings.Contains(string(posts[2].Body), `"one"`) {
		t.Fatalf("wrong bundle republished: %s", posts[2].Body)
	}
}
