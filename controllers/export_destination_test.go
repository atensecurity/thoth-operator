package controllers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/atensecurity/thoth-operator/internal/thoth"

	platformv1alpha1 "github.com/atensecurity/thoth-operator/api/v1alpha1"
)

const (
	pExport  = "/acme/thoth/governance/decision-metadata/export"
	pCollect = "/acme/thoth/governance/moses/training/decision-metadata/collect"

	skippedStatus = "skipped: this workspace needs decisionMetadataExport.destinationUrl"
)

func exportEnv(t *testing.T, destination string, shared bool) *reconcileEnv {
	t.Helper()
	orig := sharedWorkspaceCheck
	sharedWorkspaceCheck = func(*thoth.Client) bool { return shared }
	t.Cleanup(func() { sharedWorkspaceCheck = orig })

	e := newReconcileEnv(t, authSecretObj(), secretObj("export-token", map[string]string{"token": "export-SENTINEL"}))
	tn := tenantObj("main", e.api.URL)
	tn.Spec.DecisionMetadataExport = &platformv1alpha1.DecisionMetadataExportSpec{
		Enabled:            true,
		DestinationURL:     destination,
		AuthTokenSecretRef: &platformv1alpha1.SecretKeyReference{Name: "export-token", Key: "token"},
	}
	if err := e.c.Create(t.Context(), tn); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestExportSharedWorkspaceDefaultPostsToCollector(t *testing.T) {
	e := exportEnv(t, "", true)
	e.mustReconcile("main")
	if n := e.api.Count("POST", pCollect); n != 1 {
		t.Fatalf("collector POSTs = %d, want 1", n)
	}
	if got := e.get("main"); got.Status.LastDecisionMetadataExportStatus != "delivered" {
		t.Fatalf("status = %q", got.Status.LastDecisionMetadataExportStatus)
	}
}

func TestExportNonSharedWithoutDestinationIsSkipped(t *testing.T) {
	e := exportEnv(t, "", false)
	e.mustReconcile("main")
	if n := e.api.Count("POST", pCollect); n != 0 {
		t.Fatalf("collector POSTs = %d, want 0", n)
	}
	if n := e.api.Count("GET", pExport); n != 0 {
		t.Fatalf("export reads = %d, want 0", n)
	}
	got := e.get("main")
	if got.Status.LastDecisionMetadataExportStatus != skippedStatus {
		t.Fatalf("status = %q", got.Status.LastDecisionMetadataExportStatus)
	}
	if cond := readyCondition(t, got); cond.Status != "True" {
		t.Fatalf("Ready failed by a skipped export: %+v", cond)
	}
	if got.Status.LastDecisionMetadataExportAt != nil {
		t.Fatalf("a skipped export recorded a delivery time")
	}
}

type destination struct {
	*httptest.Server
	mu   sync.Mutex
	auth []string
	hits int
}

func newDestination(t *testing.T, h func(w http.ResponseWriter, r *http.Request)) *destination {
	t.Helper()
	d := &destination{}
	d.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		d.hits++
		d.auth = append(d.auth, r.Header.Get("Authorization"))
		d.mu.Unlock()
		h(w, r)
	}))
	t.Cleanup(d.Close)
	return d
}

func TestExportNonSharedWithDestinationPostsThere(t *testing.T) {
	d := newDestination(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	e := exportEnv(t, d.URL, false)
	e.mustReconcile("main")
	if d.hits != 1 || d.auth[0] != "Bearer export-SENTINEL" {
		t.Fatalf("hits=%d auth=%v", d.hits, d.auth)
	}
	if n := e.api.Count("POST", pCollect); n != 0 {
		t.Fatalf("collector POSTs = %d, want 0", n)
	}
	if got := e.get("main"); got.Status.LastDecisionMetadataExportStatus != "delivered" {
		t.Fatalf("status = %q", got.Status.LastDecisionMetadataExportStatus)
	}
}

func TestExportRefusesPlainHTTPNonLoopbackDestination(t *testing.T) {
	e := exportEnv(t, "http://collector.example.com/ingest", false)
	e.mustReconcile("main")
	got := e.get("main")
	if !strings.HasPrefix(got.Status.LastDecisionMetadataExportStatus, "error:") || !strings.Contains(got.Status.LastDecisionMetadataExportStatus, "https") {
		t.Fatalf("status = %q", got.Status.LastDecisionMetadataExportStatus)
	}
	// A failing export does not fail the tenant: it shows as its own condition.
	if cond := readyCondition(t, got); cond.Status != "True" {
		t.Fatalf("a failed export must not fail Ready: %+v", cond)
	}
	if cond := exportDegradedCondition(t, got); cond == nil || cond.Reason != "DecisionMetadataExportError" {
		t.Fatalf("ExportDegraded = %+v", cond)
	}
}

func exportDegradedCondition(t *testing.T, tn *platformv1alpha1.ThothTenant) *metav1.Condition {
	t.Helper()
	for i := range tn.Status.Conditions {
		if tn.Status.Conditions[i].Type == "ExportDegraded" && tn.Status.Conditions[i].Status == metav1.ConditionTrue {
			return &tn.Status.Conditions[i]
		}
	}
	return nil
}

// A destination on a private CA works when the resource names the CA bundle,
// and without it the export degrades without failing the tenant or stopping
// the later steps of the reconcile.
func TestExportDestinationHonoursTheCABundle(t *testing.T) {
	dest, hits, caPEM := tlsAPI(t)
	build := func(withCA bool) *reconcileEnv {
		orig := sharedWorkspaceCheck
		sharedWorkspaceCheck = func(*thoth.Client) bool { return false }
		t.Cleanup(func() { sharedWorkspaceCheck = orig })
		e := newReconcileEnv(t, authSecretObj(), secretObj("corp-ca", map[string]string{"ca.crt": string(caPEM)}))
		tn := tenantObj("main", e.api.URL)
		tn.Spec.PolicySync = true
		tn.Spec.DecisionMetadataExport = &platformv1alpha1.DecisionMetadataExportSpec{Enabled: true, DestinationURL: dest.URL}
		if withCA {
			tn.Spec.CABundleSecretRef = &platformv1alpha1.CABundleSecretReference{Name: "corp-ca"}
		}
		if err := e.c.Create(t.Context(), tn); err != nil {
			t.Fatal(err)
		}
		return e
	}

	e := build(false)
	e.mustReconcile("main")
	got := e.get("main")
	if hits.Load() != 0 {
		t.Fatalf("the destination was reached without trust: %d", hits.Load())
	}
	if cond := exportDegradedCondition(t, got); cond == nil {
		t.Fatalf("expected ExportDegraded without the CA bundle: %+v", got.Status.Conditions)
	}
	if cond := readyCondition(t, got); cond.Status != "True" {
		t.Fatalf("Ready failed by a failing export: %+v", cond)
	}
	if got.Status.LastPolicySyncAt == nil {
		t.Fatal("the steps after the export did not run")
	}

	e = build(true)
	e.mustReconcile("main")
	got = e.get("main")
	if hits.Load() == 0 {
		t.Fatal("the destination was not reached with the CA bundle")
	}
	if got.Status.LastDecisionMetadataExportStatus != "delivered" || exportDegradedCondition(t, got) != nil {
		t.Fatalf("status = %q conditions = %+v", got.Status.LastDecisionMetadataExportStatus, got.Status.Conditions)
	}
}

func TestExportDoesNotFollowRedirects(t *testing.T) {
	var elsewhereHits atomic.Int32
	elsewhere := newDestination(t, func(w http.ResponseWriter, r *http.Request) { elsewhereHits.Add(1) })
	d := newDestination(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL, http.StatusTemporaryRedirect)
	})
	e := exportEnv(t, d.URL, false)
	e.mustReconcile("main")
	if elsewhereHits.Load() != 0 || len(elsewhere.auth) != 0 {
		t.Fatalf("the redirect was followed (and the token sent): %v", elsewhere.auth)
	}
	got := e.get("main")
	// The status says the destination refused, without echoing what it answered.
	if !strings.Contains(got.Status.LastDecisionMetadataExportStatus, "did not accept the export") ||
		strings.Contains(got.Status.LastDecisionMetadataExportStatus, "307") {
		t.Fatalf("status = %q", got.Status.LastDecisionMetadataExportStatus)
	}
}

func TestExportCapsDestinationResponseBody(t *testing.T) {
	const chunk = 1 << 20
	const chunks = 64
	var written atomic.Int64
	d := newDestination(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		buf := make([]byte, chunk)
		for i := 0; i < chunks; i++ {
			if _, err := w.Write(buf); err != nil {
				return
			}
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			written.Add(chunk)
		}
	})
	e := exportEnv(t, d.URL, false)
	e.mustReconcile("main")
	if got := e.get("main"); got.Status.LastDecisionMetadataExportStatus != "delivered" {
		t.Fatalf("status = %q", got.Status.LastDecisionMetadataExportStatus)
	}
	if written.Load() >= chunk*chunks {
		t.Fatalf("the whole %d MiB response was consumed; the body read is not capped", chunks)
	}
}

func TestExportDialControlRefusesLinkLocalAndUnspecified(t *testing.T) {
	for _, tc := range []struct {
		address string
		refused bool
	}{
		{"169.254.169.254:443", true},
		{"169.254.0.1:443", true},
		{"[fe80::1]:443", true},
		{"0.0.0.0:443", true},
		{"[::]:443", true},
		{"[fd00:ec2::254]:443", true},
		{"100.100.100.200:443", true},
		{"168.63.129.16:443", true},
		{"168.63.129.17:443", false},
		{"10.0.0.5:443", false},
		{"192.168.1.10:443", false},
		{"127.0.0.1:8443", false},
		{"203.0.113.7:443", false},
	} {
		err := exportDialControl("tcp", tc.address, nil)
		if tc.refused && err == nil {
			t.Errorf("%s must be refused", tc.address)
		}
		if !tc.refused && err != nil {
			t.Errorf("%s must be allowed, got %v", tc.address, err)
		}
	}
}

// A proxy would hide the real destination from the dial guard, so the export
// transport must not use one.
func TestExportTransportIgnoresProxyEnvironment(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://proxy.example.com:3128")
	t.Setenv("HTTP_PROXY", "http://proxy.example.com:3128")
	tr := exportTransport(nil)
	if tr.Proxy != nil {
		req, _ := http.NewRequest("POST", "https://collector.example.com/x", nil)
		if u, err := tr.Proxy(req); err != nil || u != nil {
			t.Fatalf("the export transport would use a proxy: %v %v", u, err)
		}
	}
	if tr.DialContext == nil {
		t.Fatal("the export transport must dial through the address guard")
	}
}
