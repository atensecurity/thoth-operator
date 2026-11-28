package controllers

import (
	"context"
	"strings"
	"testing"
)

func settingsEnv(t *testing.T, clearSettings bool) *reconcileEnv {
	t.Helper()
	e := newReconcileEnv(t, authSecretObj())
	tn := tenantObj("main", e.api.URL)
	if clearSettings {
		tn.Spec.Settings = nil
	}
	if err := e.c.Create(context.Background(), tn); err != nil {
		t.Fatal(err)
	}
	return e
}

// A resource with nothing to apply must not write settings on every requeue.
func TestSettingsNotWrittenWhenThereIsNothingToChange(t *testing.T) {
	e := settingsEnv(t, true)
	e.api.On("GET", pSettings, govResponse{Status: 200, Body: map[string]any{"settings": map[string]any{}}})
	for i := 0; i < 3; i++ {
		e.mustReconcile("main")
	}
	if n := e.api.Count("PUT", pSettings); n != 0 {
		t.Fatalf("PUTs = %d, want 0 when nothing is specified", n)
	}
	if n := e.api.Count("GET", pSettings); n != 3 {
		t.Fatalf("GETs = %d, want 3 (the read still happens)", n)
	}
}

// Settings the workspace already holds are not written again.
func TestSettingsNotWrittenWhenAlreadyInPlace(t *testing.T) {
	e := settingsEnv(t, false)
	e.api.On("GET", pSettings, govResponse{Status: 200, Body: map[string]any{"approvalMode": "step_up"}})
	for i := 0; i < 3; i++ {
		e.mustReconcile("main")
	}
	if n := e.api.Count("PUT", pSettings); n != 0 {
		t.Fatalf("PUTs = %d, want 0 when the workspace already matches", n)
	}
}

// Drift is still corrected: a workspace that differs gets one write, then
// the next reconcile sees it in place.
func TestSettingsWrittenWhenTheWorkspaceDrifted(t *testing.T) {
	e := settingsEnv(t, false)
	e.api.On("GET", pSettings, govResponse{Status: 200, Body: map[string]any{"approvalMode": "auto", "keep": "me"}})
	e.mustReconcile("main")
	puts := e.api.Find("PUT", pSettings)
	if len(puts) != 1 {
		t.Fatalf("PUTs = %d, want 1 for a drifted workspace", len(puts))
	}
	if body := string(puts[0].Body); !strings.Contains(body, `"approvalMode":"step_up"`) || !strings.Contains(body, `"keep":"me"`) {
		t.Fatalf("the write must set the specified value and keep other keys: %s", body)
	}
	e.api.On("GET", pSettings, govResponse{Status: 200, Body: map[string]any{"approvalMode": "step_up", "keep": "me"}})
	e.mustReconcile("main")
	if n := e.api.Count("PUT", pSettings); n != 1 {
		t.Fatalf("PUTs = %d after the workspace matched, want still 1", n)
	}
}
