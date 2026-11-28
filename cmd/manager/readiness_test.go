package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-logr/logr/funcr"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

type fakeSyncer bool

func (f fakeSyncer) WaitForCacheSync(context.Context) bool { return bool(f) }

func readerReturning(t *testing.T, err error) client.Reader {
	t.Helper()
	scheme := runtime.NewScheme()
	if e := clientgoscheme.AddToScheme(scheme); e != nil {
		t.Fatal(e)
	}
	return fake.NewClientBuilder().WithScheme(scheme).WithInterceptorFuncs(interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			return err
		},
	}).Build()
}

func TestReadinessCheck(t *testing.T) {
	gr := schema.GroupResource{Group: "coordination.k8s.io", Resource: "leases"}
	cases := []struct {
		name    string
		synced  bool
		err     error
		leader  bool
		ns      string
		wantErr string
	}{
		{name: "cache not synced", synced: false, leader: true, ns: "thoth-system", wantErr: "not synced"},
		{name: "lease readable", synced: true, err: nil, leader: true, ns: "thoth-system"},
		{name: "lease not created yet", synced: true, err: apierrors.NewNotFound(gr, "x"), leader: true, ns: "thoth-system"},
		{name: "lease forbidden", synced: true, err: apierrors.NewForbidden(gr, "x", nil), leader: true, ns: "thoth-system", wantErr: "cannot take leadership"},
		{name: "lease unauthorized", synced: true, err: apierrors.NewUnauthorized("no"), leader: true, ns: "thoth-system", wantErr: "cannot take leadership"},
		{name: "transient API error does not flap", synced: true, err: apierrors.NewInternalError(context.DeadlineExceeded), leader: true, ns: "thoth-system"},
		{name: "leader election off ignores the lease", synced: true, err: apierrors.NewForbidden(gr, "x", nil), leader: false, ns: "thoth-system"},
		{name: "unknown namespace skips the lease check", synced: true, err: apierrors.NewForbidden(gr, "x", nil), leader: true, ns: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			check := readinessCheck(fakeSyncer(tc.synced), readerReturning(t, tc.err), tc.ns, tc.leader)
			err := check(httptest.NewRequest("GET", "/readyz", nil))
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestPodNamespaceFromEnv(t *testing.T) {
	t.Setenv("POD_NAMESPACE", " thoth-system ")
	if got := podNamespace(); got != "thoth-system" {
		t.Fatalf("podNamespace() = %q", got)
	}
}

func TestReadinessReasonIsLoggedOncePerChange(t *testing.T) {
	var lines []string
	log := funcr.New(func(prefix, args string) { lines = append(lines, args) }, funcr.Options{})
	fail := errors.New("not allowed to read the leader-election lease")
	var current error = fail
	check := logReadinessChanges(func(*http.Request) error { return current }, log)
	req := httptest.NewRequest("GET", "/readyz", nil)

	for i := 0; i < 3; i++ {
		if err := check(req); err == nil {
			t.Fatal("the wrapped error must be returned unchanged")
		}
	}
	if len(lines) != 1 || !strings.Contains(lines[0], "not allowed to read the leader-election lease") {
		t.Fatalf("a repeated failure must log once with its reason, got %v", lines)
	}
	current = errors.New("the informer cache has not synced yet")
	_ = check(req)
	if len(lines) != 2 || !strings.Contains(lines[1], "not synced") {
		t.Fatalf("a changed reason must log again, got %v", lines)
	}
	current = nil
	if err := check(req); err != nil {
		t.Fatal(err)
	}
	_ = check(req)
	if len(lines) != 3 || !strings.Contains(lines[2], "ready again") {
		t.Fatalf("recovery must log once, got %v", lines)
	}
}
