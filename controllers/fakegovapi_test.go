package controllers

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// recordedRequest is one request the fake govapi received.
type recordedRequest struct {
	Method   string
	Path     string
	RawQuery string
	URL      string
	Header   http.Header
	Body     []byte
}

// govResponse scripts one answer. Body may be a string, []byte or any value
// that json.Marshal accepts. A zero Status means 200.
type govResponse struct {
	Status int
	Body   any
	Delay  time.Duration
}

// govRoute scripts a route: the first FailFirst calls answer Fail, later calls
// answer OK. Sequence, when set, answers call N with Sequence[N] and repeats
// the last element afterwards.
type govRoute struct {
	OK        govResponse
	Fail      govResponse
	FailFirst int
	Sequence  []govResponse
	calls     int
}

// fakeGovAPI is a recording, scriptable stand-in for the Thoth govapi. It is
// safe for concurrent use. Unscripted routes answer 200 with {}.
type fakeGovAPI struct {
	*httptest.Server
	mu     sync.Mutex
	reqs   []recordedRequest
	routes map[string]*govRoute
}

func newFakeGovAPI(t *testing.T) *fakeGovAPI {
	t.Helper()
	f := &fakeGovAPI{routes: map[string]*govRoute{}}
	f.Server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.Server.Close)
	return f
}

func routeKey(method, path string) string { return strings.ToUpper(method) + " " + path }

// On answers every call to the route with resp.
func (f *fakeGovAPI) On(method, path string, resp govResponse) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.routes[routeKey(method, path)] = &govRoute{OK: resp}
}

// OnFailThenOK fails the first n calls with fail, then answers ok.
func (f *fakeGovAPI) OnFailThenOK(method, path string, n int, fail, ok govResponse) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.routes[routeKey(method, path)] = &govRoute{OK: ok, Fail: fail, FailFirst: n}
}

// OnSequence answers call N with seq[N] and repeats the last element.
func (f *fakeGovAPI) OnSequence(method, path string, seq ...govResponse) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.routes[routeKey(method, path)] = &govRoute{Sequence: seq}
}

func (f *fakeGovAPI) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.reqs = append(f.reqs, recordedRequest{
		Method:   r.Method,
		Path:     r.URL.Path,
		RawQuery: r.URL.RawQuery,
		URL:      r.URL.String(),
		Header:   r.Header.Clone(),
		Body:     body,
	})
	resp := govResponse{Status: http.StatusOK, Body: map[string]any{}}
	if rt, ok := f.routes[routeKey(r.Method, r.URL.Path)]; ok {
		switch {
		case len(rt.Sequence) > 0:
			i := rt.calls
			if i >= len(rt.Sequence) {
				i = len(rt.Sequence) - 1
			}
			resp = rt.Sequence[i]
		case rt.calls < rt.FailFirst:
			resp = rt.Fail
		default:
			resp = rt.OK
		}
		rt.calls++
	}
	f.mu.Unlock()

	if resp.Delay > 0 {
		select {
		case <-time.After(resp.Delay):
		case <-r.Context().Done():
			return
		}
	}
	status := resp.Status
	if status == 0 {
		status = http.StatusOK
	}
	var payload []byte
	switch b := resp.Body.(type) {
	case nil:
		payload = []byte("{}")
	case string:
		payload = []byte(b)
	case []byte:
		payload = b
	default:
		payload, _ = json.Marshal(b)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}

// Requests returns a copy of everything recorded so far.
func (f *fakeGovAPI) Requests() []recordedRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recordedRequest(nil), f.reqs...)
}

// Find returns the recorded calls matching method and path, oldest first.
func (f *fakeGovAPI) Find(method, path string) []recordedRequest {
	var out []recordedRequest
	for _, r := range f.Requests() {
		if r.Method == strings.ToUpper(method) && r.Path == path {
			out = append(out, r)
		}
	}
	return out
}

// Count returns how many calls matched method and path.
func (f *fakeGovAPI) Count(method, path string) int { return len(f.Find(method, path)) }

// Reset forgets recorded requests but keeps the scripted routes and their
// call counters.
func (f *fakeGovAPI) Reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = nil
}

func TestFakeGovAPIScriptsAndRecords(t *testing.T) {
	f := newFakeGovAPI(t)
	f.OnFailThenOK("POST", "/x", 2, govResponse{Status: 503}, govResponse{Status: 201, Body: map[string]any{"ok": true}})
	var got []int
	for i := 0; i < 3; i++ {
		resp, err := http.Post(f.URL+"/x?a=1", "application/json", strings.NewReader(`{"n":1}`))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		got = append(got, resp.StatusCode)
	}
	if got[0] != 503 || got[1] != 503 || got[2] != 201 {
		t.Fatalf("unexpected statuses %v", got)
	}
	reqs := f.Requests()
	if len(reqs) != 3 || reqs[0].RawQuery != "a=1" || string(reqs[0].Body) != `{"n":1}` {
		t.Fatalf("unexpected recording %+v", reqs)
	}
	if f.Count("post", "/x") != 3 {
		t.Fatalf("count mismatch")
	}
}
