package controllers

import (
	"context"
	"testing"
)

const pBetaBundles = "/beta/thoth/policy-bundles"

func appliedOneBundle(t *testing.T) *reconcileEnv {
	t.Helper()
	e := bundleTenantEnv(t, 1)
	e.api.On("POST", pBundles, govResponse{Status: 201, Body: map[string]any{"id": "b-1", "name": "one", "version": 1}})
	e.mustReconcile("main")
	if n := e.api.Count("POST", pBundles); n != 1 {
		t.Fatalf("setup POSTs = %d, want 1", n)
	}
	if got := e.get("main"); len(got.Status.AppliedPolicyBundles) != 1 || got.Status.AppliedPolicyBundles[0].TargetHash == "" {
		t.Fatalf("entry has no targetHash: %+v", got.Status.AppliedPolicyBundles)
	}
	return e
}

// A different workspace id means the bundle was never published there.
func TestPolicyBundleTenantIDChangePublishesToNewWorkspace(t *testing.T) {
	e := appliedOneBundle(t)
	cur := e.get("main")
	cur.Spec.TenantID = "beta"
	cur.Generation = 2
	e.update(cur)
	e.mustReconcile("main")
	if n := e.api.Count("POST", pBetaBundles); n != 1 {
		t.Fatalf("POSTs to the new workspace = %d, want 1", n)
	}
	if n := e.api.Count("POST", pBundles); n != 1 {
		t.Fatalf("POSTs to the old workspace = %d, want still 1", n)
	}
}

func TestPolicyBundleAPIBaseURLChangePublishesToNewWorkspace(t *testing.T) {
	e := appliedOneBundle(t)
	other := newFakeGovAPI(t)
	cur := e.get("main")
	cur.Spec.APIBaseURL = other.URL
	cur.Generation = 2
	e.update(cur)
	e.mustReconcile("main")
	if n := other.Count("POST", pBundles); n != 1 {
		t.Fatalf("POSTs to the new base URL = %d, want 1", n)
	}
	if n := e.api.Count("POST", pBundles); n != 1 {
		t.Fatalf("POSTs to the old base URL = %d, want still 1", n)
	}
}

// A trailing slash or an upper-case host is the same workspace.
func TestPolicyBundleEquivalentBaseURLIsSameTarget(t *testing.T) {
	e := appliedOneBundle(t)
	cur := e.get("main")
	cur.Spec.APIBaseURL = cur.Spec.APIBaseURL + "/"
	cur.Generation = 2
	e.update(cur)
	e.mustReconcile("main")
	if n := e.api.Count("POST", pBundles); n != 1 {
		t.Fatalf("POSTs = %d, want 1", n)
	}
}

func TestPolicyBundleSameTargetUnrelatedEditStillZeroPosts(t *testing.T) {
	e := appliedOneBundle(t)
	e.bumpGeneration("main")
	e.mustReconcile("main")
	if n := e.api.Count("POST", pBundles); n != 1 {
		t.Fatalf("POSTs = %d, want 1", n)
	}
}

// A held change belongs to the workspace it was sent to.
func TestPolicyBundlePendingEntryDroppedOnTargetChange(t *testing.T) {
	e := heldTenant(t)
	cur := e.get("main")
	if cur.Status.PendingPolicyBundles[0].TargetHash == "" {
		t.Fatalf("pending entry has no targetHash")
	}
	cur.Spec.TenantID = "beta"
	cur.Generation = 2
	e.update(cur)
	e.api.On("POST", pBetaBundles, govResponse{Status: 202, Body: map[string]any{
		"change_id": "chg-new", "status": "pending_approval", "expires_at": "2099-12-15T00:00:00Z",
	}})
	getsBefore := e.api.Count("GET", pChange)
	e.mustReconcile("main")
	if n := e.api.Count("POST", pBetaBundles); n != 1 {
		t.Fatalf("POSTs to the new workspace = %d, want 1", n)
	}
	if e.api.Count("GET", pChange) != getsBefore {
		t.Fatalf("the old workspace's change was polled")
	}
	got := e.get("main")
	if len(got.Status.PendingPolicyBundles) != 1 || got.Status.PendingPolicyBundles[0].ChangeID != "chg-new" {
		t.Fatalf("pending = %+v", got.Status.PendingPolicyBundles)
	}
}

// Entries recorded before targetHash existed are published once more, then match.
func TestPolicyBundleLegacyEntryWithoutTargetIsRepublishedOnce(t *testing.T) {
	e := appliedOneBundle(t)
	cur := e.get("main")
	cur.Status.AppliedPolicyBundles[0].TargetHash = ""
	if err := e.c.Status().Update(context.Background(), cur); err != nil {
		t.Fatal(err)
	}
	e.bumpGeneration("main")
	e.mustReconcile("main")
	if n := e.api.Count("POST", pBundles); n != 2 {
		t.Fatalf("POSTs = %d, want 2", n)
	}
	if got := e.get("main"); got.Status.AppliedPolicyBundles[0].TargetHash == "" {
		t.Fatalf("targetHash not recorded")
	}
	e.bumpGeneration("main")
	e.mustReconcile("main")
	if n := e.api.Count("POST", pBundles); n != 2 {
		t.Fatalf("POSTs = %d, want still 2", n)
	}
}
