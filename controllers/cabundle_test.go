package controllers

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	platformv1alpha1 "github.com/atensecurity/thoth-operator/api/v1alpha1"
)

func tlsAPI(t *testing.T) (*httptest.Server, *atomic.Int32, []byte) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	return srv, &calls, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
}

func caTenant(url string, ref *platformv1alpha1.CABundleSecretReference) *platformv1alpha1.ThothTenant {
	tn := tenantObj("main", url)
	tn.Spec.CABundleSecretRef = ref
	return tn
}

func TestCABundleSecretMakesSelfSignedAPITrusted(t *testing.T) {
	srv, calls, caPEM := tlsAPI(t)

	// Without the bundle the TLS handshake fails and the reconcile is NotReady.
	e := newReconcileEnv(t, authSecretObj())
	if err := e.c.Create(context.Background(), caTenant(srv.URL, nil)); err != nil {
		t.Fatal(err)
	}
	e.mustReconcile("main")
	if c := readyCondition(t, e.get("main")); c.Status != metav1.ConditionFalse {
		t.Fatalf("expected NotReady without the CA bundle, got %+v", c)
	}
	if calls.Load() != 0 {
		t.Fatalf("server was reached without trust: %d calls", calls.Load())
	}

	// With the bundle (default key ca.crt) the same server is trusted.
	e = newReconcileEnv(t, authSecretObj(), secretObj("corp-ca", map[string]string{"ca.crt": string(caPEM)}))
	if err := e.c.Create(context.Background(), caTenant(srv.URL, &platformv1alpha1.CABundleSecretReference{Name: "corp-ca"})); err != nil {
		t.Fatal(err)
	}
	e.mustReconcile("main")
	if c := readyCondition(t, e.get("main")); c.Status != metav1.ConditionTrue {
		t.Fatalf("expected Ready with the CA bundle, got %+v", c)
	}
	if calls.Load() == 0 {
		t.Fatal("no calls reached the TLS server")
	}
}

func TestCABundleCustomKey(t *testing.T) {
	srv, _, caPEM := tlsAPI(t)
	e := newReconcileEnv(t, authSecretObj(), secretObj("corp-ca", map[string]string{"bundle.pem": string(caPEM)}))
	if err := e.c.Create(context.Background(), caTenant(srv.URL, &platformv1alpha1.CABundleSecretReference{Name: "corp-ca", Key: "bundle.pem"})); err != nil {
		t.Fatal(err)
	}
	e.mustReconcile("main")
	if c := readyCondition(t, e.get("main")); c.Status != metav1.ConditionTrue {
		t.Fatalf("condition = %+v", c)
	}
}

func TestCABundleMissingOrInvalidIsNotReadyWithoutRemoteCalls(t *testing.T) {
	for name, objs := range map[string]string{
		"missing secret": "",
		"invalid PEM":    "not a certificate",
	} {
		name, pemText := name, objs
		t.Run(name, func(t *testing.T) {
			e := newReconcileEnv(t, authSecretObj())
			if pemText != "" {
				if err := e.c.Create(context.Background(), secretObj("corp-ca", map[string]string{"ca.crt": pemText})); err != nil {
					t.Fatal(err)
				}
			}
			if err := e.c.Create(context.Background(), caTenant(e.api.URL, &platformv1alpha1.CABundleSecretReference{Name: "corp-ca"})); err != nil {
				t.Fatal(err)
			}
			res := e.mustReconcile("main")
			c := readyCondition(t, e.get("main"))
			if c.Status != metav1.ConditionFalse || c.Reason != "CABundleError" {
				t.Fatalf("condition = %+v", c)
			}
			if res.RequeueAfter == 0 {
				t.Fatal("expected a requeue")
			}
			if n := len(e.api.Requests()); n != 0 {
				t.Fatalf("remote calls made: %v", methodPaths(e.api.Requests()))
			}
		})
	}
}
