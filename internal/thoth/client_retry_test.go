package thoth

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Backoff is hard-coded (300ms doubling), so each retried call below costs at
// least 300ms and exhausting all four attempts costs about 2.1s.

func newRetryClient(t *testing.T, base string, token string) *Client {
	t.Helper()
	c, err := NewClient(ClientOptions{
		TenantID: "acme", APIBaseURL: base, AuthToken: token,
		UserAgent: "thoth-operator/test", ProvisionedVia: "kubernetes_operator",
		Provisioner: "thoth-operator", ProvisionerVersion: "1.2.3",
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

type hit struct {
	method, path string
	header       http.Header
	body         string
}

type scripted struct {
	mu     sync.Mutex
	hits   []hit
	status func(n int) (int, string)
}

func (s *scripted) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.hits = append(s.hits, hit{r.Method, r.URL.Path, r.Header.Clone(), string(b)})
	n := len(s.hits)
	s.mu.Unlock()
	code, body := s.status(n)
	if code == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "120")
	}
	w.WriteHeader(code)
	_, _ = io.WriteString(w, body)
}

func (s *scripted) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.hits)
}

func serve(t *testing.T, status func(n int) (int, string)) (*scripted, *httptest.Server) {
	t.Helper()
	s := &scripted{status: status}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return s, srv
}

func TestGETRetriedOn503ThenSucceeds(t *testing.T) {
	s, srv := serve(t, func(n int) (int, string) {
		if n == 1 {
			return http.StatusServiceUnavailable, `{"error":"unavailable"}`
		}
		return http.StatusOK, `{"approvalMode":"observe"}`
	})
	got, err := newRetryClient(t, srv.URL, "tok").GetTenantSettings(context.Background())
	if err != nil {
		t.Fatalf("expected success after one retry, got %v", err)
	}
	if got["approvalMode"] != "observe" || s.count() != 2 {
		t.Fatalf("got=%v hits=%d", got, s.count())
	}
}

func TestGETGivesUpAfterFourAttempts(t *testing.T) {
	s, srv := serve(t, func(int) (int, string) { return http.StatusBadGateway, `{"error":"bad_gateway"}` })
	start := time.Now()
	_, err := newRetryClient(t, srv.URL, "tok").GetTenantSettings(context.Background())
	var apiErr *APIError
	if err == nil {
		t.Fatal("expected error")
	}
	if e, ok := err.(*APIError); ok {
		apiErr = e
	}
	if apiErr == nil || apiErr.StatusCode != 502 {
		t.Fatalf("expected APIError 502, got %v", err)
	}
	if s.count() != 4 {
		t.Fatalf("attempts = %d, want 4", s.count())
	}
	if el := time.Since(start); el < 2*time.Second {
		t.Fatalf("backoff too short (%v): expected ~300ms+600ms+1200ms", el)
	}
}

func TestPOSTIsNotRetriedOn503(t *testing.T) {
	s, srv := serve(t, func(int) (int, string) { return http.StatusServiceUnavailable, `{"error":"unavailable"}` })
	_, err := newRetryClient(t, srv.URL, "tok").CreatePolicyBundle(context.Background(), map[string]any{"name": "x"})
	if err == nil {
		t.Fatal("expected error")
	}
	if s.count() != 1 {
		t.Fatalf("POST sent %d times, want exactly 1", s.count())
	}
}

func TestDELETEIsNotRetriedOn503(t *testing.T) {
	s, srv := serve(t, func(int) (int, string) { return http.StatusServiceUnavailable, "" })
	if err := newRetryClient(t, srv.URL, "tok").DeleteMCPVendor(context.Background(), "v1"); err == nil {
		t.Fatal("expected error")
	}
	if s.count() != 1 {
		t.Fatalf("DELETE sent %d times, want 1", s.count())
	}
}

// PUT settings is flagged retryable: the identical body must be re-sent.
func TestPUTSettingsRetriedWithSameBody(t *testing.T) {
	s, srv := serve(t, func(n int) (int, string) {
		if n == 1 {
			return http.StatusInternalServerError, ""
		}
		return http.StatusOK, `{}`
	})
	if err := newRetryClient(t, srv.URL, "tok").UpdateTenantSettings(context.Background(), map[string]any{"k": "v"}); err != nil {
		t.Fatal(err)
	}
	if s.count() != 2 || s.hits[0].body != s.hits[1].body || s.hits[1].body != `{"k":"v"}` {
		t.Fatalf("hits=%+v", s.hits)
	}
}

// Characterization: 429 is retried, but Retry-After is ignored. The server
// asks for 120s; the client retries after its own 300ms backoff.
func TestRetryOn429IgnoresRetryAfter(t *testing.T) {
	s, srv := serve(t, func(n int) (int, string) {
		if n == 1 {
			return http.StatusTooManyRequests, `{"error":"rate_limited"}`
		}
		return http.StatusOK, `{}`
	})
	start := time.Now()
	if _, err := newRetryClient(t, srv.URL, "tok").GetTenantSettings(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s.count() != 2 {
		t.Fatalf("hits = %d", s.count())
	}
	if s.hits[0].header.Get("Retry-After") != "" {
		t.Fatal("unexpected request header")
	}
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("client waited %v; it should not honour Retry-After today", el)
	}
}

func TestClientErrorsAreNotRetried(t *testing.T) {
	for _, code := range []int{400, 401, 403, 404, 422} {
		s, srv := serve(t, func(int) (int, string) { return code, `{"error":"nope"}` })
		if _, err := newRetryClient(t, srv.URL, "tok").GetTenantSettings(context.Background()); err == nil {
			t.Fatalf("%d: expected error", code)
		}
		if s.count() != 1 {
			t.Fatalf("%d: attempts = %d, want 1", code, s.count())
		}
	}
}

// A request timeout is a net.Error with Timeout() true, so a GET retries it.
func TestGETRetriedOnTimeout(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			select {
			case <-time.After(1500 * time.Millisecond):
			case <-r.Context().Done():
			}
			return
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer srv.Close()
	c, err := NewClient(ClientOptions{TenantID: "acme", APIBaseURL: srv.URL, AuthToken: "tok", Timeout: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.GetTenantSettings(context.Background())
	if err != nil {
		t.Fatalf("expected success after timeout retry, got %v", err)
	}
	if got["ok"] != true || calls.Load() != 2 {
		t.Fatalf("got=%v calls=%d", got, calls.Load())
	}
}

// Characterization (surprising): a dropped connection (EOF, reset, refused) is
// NOT retried even for a GET. *url.Error satisfies net.Error, so
// isRetryableNetError returns at its first branch with Timeout()||Temporary(),
// which is false for these, and its url.Error fallback is never reached.
func TestGETNotRetriedOnDroppedConnection(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}))
	defer srv.Close()
	if _, err := newRetryClient(t, srv.URL, "tok").GetTenantSettings(context.Background()); err == nil {
		t.Fatal("expected error")
	}
	if calls.Load() != 1 {
		t.Fatalf("calls = %d; a dropped connection is retried now, update this test and drop the comment", calls.Load())
	}
}

func TestPOSTNotRetriedOnNetworkError(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	}))
	defer srv.Close()
	if err := newRetryClient(t, srv.URL, "tok").TriggerPolicySync(context.Background()); err == nil {
		t.Fatal("expected error")
	}
	if calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", calls.Load())
	}
}

func TestAuthHeaderSelection(t *testing.T) {
	cases := []struct {
		name, token, mode string
		wantKey, wantBear string
	}{
		{"thoth_ prefix auto -> api key", "thoth_abc", "", "thoth_abc", ""},
		{"opaque auto -> bearer", "eyJhbGciOi", "", "", "Bearer eyJhbGciOi"},
		{"explicit bearer wins over prefix", "thoth_abc", "bearer", "", "Bearer thoth_abc"},
		{"explicit api_key on opaque token", "opaque", "api_key", "opaque", ""},
		{"unknown mode falls back to auto", "opaque", "weird", "", "Bearer opaque"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, srv := serve(t, func(int) (int, string) { return 200, `{}` })
			c, err := NewClient(ClientOptions{TenantID: "acme", APIBaseURL: srv.URL, AuthToken: tc.token, AuthMode: tc.mode})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.GetTenantSettings(context.Background()); err != nil {
				t.Fatal(err)
			}
			h := s.hits[0].header
			if h.Get("X-Api-Key") != tc.wantKey || h.Get("Authorization") != tc.wantBear {
				t.Fatalf("X-Api-Key=%q Authorization=%q", h.Get("X-Api-Key"), h.Get("Authorization"))
			}
		})
	}
}

func TestProvisionerHeadersOnEveryCall(t *testing.T) {
	s, srv := serve(t, func(int) (int, string) { return 200, `{}` })
	c := newRetryClient(t, srv.URL, "thoth_k")
	ctx := context.Background()
	_, _ = c.GetTenantSettings(ctx)
	_ = c.UpdateTenantSettings(ctx, map[string]any{"a": 1})
	_ = c.TriggerPolicySync(ctx)
	_ = c.DeleteMCPVendor(ctx, "v1")
	_, _ = c.CreatePolicyBundle(ctx, map[string]any{"name": "n"})
	_, _ = c.GetMDMSyncJob(ctx, "j1")
	if s.count() != 6 {
		t.Fatalf("hits = %d", s.count())
	}
	for _, h := range s.hits {
		for k, want := range map[string]string{
			"X-Aten-Provisioned-Via":     "kubernetes_operator",
			"X-Aten-Provisioner":         "thoth-operator",
			"X-Aten-Provisioner-Version": "1.2.3",
			"User-Agent":                 "thoth-operator/test",
			"Accept":                     "application/json",
		} {
			if h.header.Get(k) != want {
				t.Errorf("%s %s: %s = %q, want %q", h.method, h.path, k, h.header.Get(k), want)
			}
		}
	}
}

// Non-JSON 2xx bodies are tolerated when the caller does not decode them, and
// rejected when it does (characterization of both).
func TestNonJSONSuccessBodies(t *testing.T) {
	_, srv := serve(t, func(int) (int, string) { return http.StatusOK, "OK" })
	c := newRetryClient(t, srv.URL, "tok")
	ctx := context.Background()
	if err := c.UpdateTenantSettings(ctx, map[string]any{"a": 1}); err != nil {
		t.Fatalf("PUT with non-JSON 2xx should be tolerated: %v", err)
	}
	if err := c.TriggerPolicySync(ctx); err != nil {
		t.Fatalf("POST with non-JSON 2xx should be tolerated: %v", err)
	}
	if _, err := c.GetTenantSettings(ctx); err == nil {
		t.Fatal("GET that decodes into a map rejects a non-JSON 2xx today")
	}

	_, empty := serve(t, func(int) (int, string) { return http.StatusNoContent, "" })
	if _, err := newRetryClient(t, empty.URL, "tok").GetTenantSettings(ctx); err != nil {
		t.Fatalf("empty 204 should be tolerated: %v", err)
	}
}

func TestRetryStopsWhenContextCancelled(t *testing.T) {
	s, srv := serve(t, func(int) (int, string) { return http.StatusServiceUnavailable, "" })
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := newRetryClient(t, srv.URL, "tok").GetTenantSettings(ctx); err == nil {
		t.Fatal("expected error")
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("took %v after cancel", el)
	}
	if s.count() != 1 {
		t.Fatalf("hits = %d, want 1", s.count())
	}
}
