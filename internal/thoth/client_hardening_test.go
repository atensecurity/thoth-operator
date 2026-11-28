package thoth

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestResponseBodyIsCapped(t *testing.T) {
	const size = 20 << 20
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"blob":"`)
		chunk := []byte(strings.Repeat("A", 64<<10))
		for sent := 0; sent < size; sent += len(chunk) {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
		_, _ = io.WriteString(w, `"}`)
	}))
	defer srv.Close()
	c, err := NewClient(ClientOptions{TenantID: "acme", APIBaseURL: srv.URL, AuthToken: "tok"})
	if err != nil {
		t.Fatal(err)
	}
	out, err := c.GetTenantSettings(context.Background())
	if err == nil || !strings.Contains(err.Error(), "response too large") {
		t.Fatalf("expected response too large error, got %v", err)
	}
	if len(out) != 0 {
		t.Fatalf("oversized body was decoded: %d keys", len(out))
	}
}

func TestPlainHTTPBaseURLRejectedUnlessLoopback(t *testing.T) {
	for _, u := range []string{"http://govapi.example.com", "http://10.0.0.5:8080"} {
		_, err := NewClient(ClientOptions{TenantID: "acme", APIBaseURL: u, AuthToken: "tok"})
		if err == nil || !strings.Contains(err.Error(), "https") {
			t.Fatalf("%s: expected https error, got %v", u, err)
		}
	}
	for _, u := range []string{"http://localhost:8080", "http://127.0.0.1:1", "http://[::1]:8080", "https://govapi.example.com"} {
		if _, err := NewClient(ClientOptions{TenantID: "acme", APIBaseURL: u, AuthToken: "tok"}); err != nil {
			t.Fatalf("%s: unexpected error %v", u, err)
		}
	}
}

func TestCustomCABundle(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer srv.Close()
	if _, err := NewClient(ClientOptions{TenantID: "acme", APIBaseURL: srv.URL, AuthToken: "tok", CABundlePEM: []byte("not pem")}); err == nil {
		t.Fatal("invalid PEM must be rejected")
	}
	plain, err := NewClient(ClientOptions{TenantID: "acme", APIBaseURL: srv.URL, AuthToken: "tok", Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plain.GetTenantSettings(context.Background()); err == nil {
		t.Fatal("expected x509 failure without the bundle")
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	c, err := NewClient(ClientOptions{TenantID: "acme", APIBaseURL: srv.URL, AuthToken: "tok", CABundlePEM: pemBytes})
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.GetTenantSettings(context.Background())
	if err != nil || got["ok"] != true {
		t.Fatalf("got=%v err=%v", got, err)
	}
	tr := c.httpClient.Transport.(*http.Transport)
	if tr.TLSClientConfig.MinVersion != tls.VersionTLS12 {
		t.Fatalf("MinVersion = %x", tr.TLSClientConfig.MinVersion)
	}
}

func dropConn(calls *atomic.Int32, okAfter int32) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if okAfter > 0 && n > okAfter {
			_, _ = io.WriteString(w, `{"ok":true}`)
			return
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}))
}

func TestGETRetriedOnDroppedConnection(t *testing.T) {
	var calls atomic.Int32
	srv := dropConn(&calls, 1)
	defer srv.Close()
	got, err := newRetryClient(t, srv.URL, "tok").GetTenantSettings(context.Background())
	if err != nil || got["ok"] != true || calls.Load() != 2 {
		t.Fatalf("got=%v err=%v calls=%d", got, err, calls.Load())
	}
}

func TestPUTRetriedOnDroppedConnection(t *testing.T) {
	var calls atomic.Int32
	srv := dropConn(&calls, 1)
	defer srv.Close()
	if err := newRetryClient(t, srv.URL, "tok").UpdateTenantSettings(context.Background(), map[string]any{"a": 1}); err != nil || calls.Load() != 2 {
		t.Fatalf("err=%v calls=%d", err, calls.Load())
	}
}

func TestGETRetriedOnConnectionRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close()
	start := time.Now()
	c := newRetryClient(t, url, "tok")
	c.retry = retryPolicy{base: 5 * time.Millisecond, maxWait: 20 * time.Millisecond, maxRetryAfter: time.Second}
	if _, err := c.GetTenantSettings(context.Background()); err == nil {
		t.Fatal("expected error")
	}
	if time.Since(start) < 15*time.Millisecond {
		t.Fatal("connection refused was not retried with backoff")
	}
}

func TestRetryAfterSecondsHonoured(t *testing.T) {
	for _, code := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(code)
				return
			}
			_, _ = io.WriteString(w, `{}`)
		}))
		start := time.Now()
		if _, err := newRetryClient(t, srv.URL, "tok").GetTenantSettings(context.Background()); err != nil {
			t.Fatal(err)
		}
		if el := time.Since(start); el < 900*time.Millisecond {
			t.Fatalf("%d: waited %v, want >= 1s (Retry-After)", code, el)
		}
		srv.Close()
	}
}

func TestRetryAfterIsCapped(t *testing.T) {
	p := defaultRetryPolicy()
	h := http.Header{}
	h.Set("Retry-After", "3600")
	if d := p.delay(1, h); d != 30*time.Second {
		t.Fatalf("cap = %v, want 30s", d)
	}
	h.Set("Retry-After", time.Now().Add(10*time.Second).UTC().Format(http.TimeFormat))
	if d := p.delay(1, h); d < 7*time.Second || d > 10*time.Second {
		t.Fatalf("http-date delay = %v", d)
	}
	h.Set("Retry-After", "garbage")
	if d := p.delay(2, h); d != 600*time.Millisecond {
		t.Fatalf("fallback = %v", d)
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	var targetHit bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHit = true
		_, _ = io.WriteString(w, `{}`)
	}))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/capture", http.StatusFound)
	}))
	defer srv.Close()
	c, err := NewClient(ClientOptions{TenantID: "acme", APIBaseURL: srv.URL, AuthToken: "thoth_secret"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.GetTenantSettings(context.Background()); err == nil {
		t.Fatal("expected an error for a redirect answer")
	}
	if targetHit {
		t.Fatal("the client followed a redirect and sent the request to another host")
	}
}

func TestBaseURLWithCredentialsRejected(t *testing.T) {
	for _, u := range []string{"https://user:pw@api.example.com", "http://user:pw@127.0.0.1:8080", "https://user@api.example.com"} {
		if _, err := NewClient(ClientOptions{TenantID: "acme", APIBaseURL: u, AuthToken: "tok"}); err == nil {
			t.Fatalf("expected %q to be rejected", u)
		}
	}
}
