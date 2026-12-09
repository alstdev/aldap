package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func heldFixture() *HeldSnapshot {
	return &HeldSnapshot{Profile: "app", ID: "a1b2", SyncedAt: time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC), Before: 40, After: 30, Lost: 10, Percent: 25,
		Changes: []HeldChange{{Account: "jdoe", DN: "CN=jdoe,OU=People,DC=example,DC=org", Change: "removed"}}}
}

// TestHeld_Routes covers SPEC §23.2 and TESTING 68: the review and the
// decision on a held snapshot, with the admin scope only.
func TestHeld_Routes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		method   string
		path     string
		token    string
		body     string
		held     bool
		want     int
		code     string
		decision string
	}{
		{"review", "GET", "/v1/sync/app/held", tokenOf[ScopeAdmin], "", true, http.StatusOK, "", ""},
		{"review_status_scope", "GET", "/v1/sync/app/held", tokenOf[ScopeStatusRead], "", true, http.StatusForbidden, "", ""},
		{"review_locks_scope", "GET", "/v1/sync/app/held", tokenOf[ScopeLocksWrite], "", true, http.StatusForbidden, "", ""},
		{"review_none", "GET", "/v1/sync/app/held", tokenOf[ScopeAdmin], "", false, http.StatusNotFound, "not_held", ""},
		{"review_unknown", "GET", "/v1/sync/nope/held", tokenOf[ScopeAdmin], "", true, http.StatusNotFound, "not_found", ""},
		{"review_not_replica", "GET", "/v1/sync/plain/held", tokenOf[ScopeAdmin], "", true, http.StatusConflict, "not_replica", ""},
		{"approve", "POST", "/v1/sync/app/held", tokenOf[ScopeAdmin], `{"decision":"approve","id":"a1b2"}`, true, http.StatusOK, "", "true:t-admin"},
		{"reject_without_id", "POST", "/v1/sync/app/held", tokenOf[ScopeAdmin], `{"decision":"reject"}`, true, http.StatusOK, "", "false:t-admin"},
		{"stale_id", "POST", "/v1/sync/app/held", tokenOf[ScopeAdmin], `{"decision":"approve","id":"ffff"}`, true, http.StatusConflict, "held_changed", ""},
		{"bad_decision", "POST", "/v1/sync/app/held", tokenOf[ScopeAdmin], `{"decision":"maybe"}`, true, http.StatusBadRequest, "bad_request", ""},
		{"long_id", "POST", "/v1/sync/app/held", tokenOf[ScopeAdmin], `{"decision":"reject","id":"` + "0123456789012345678901234567890123456789012345678901234567890123456789" + `"}`, true, http.StatusBadRequest, "bad_request", ""},
		{"unknown_field", "POST", "/v1/sync/app/held", tokenOf[ScopeAdmin], `{"decision":"approve","force":true}`, true, http.StatusBadRequest, "", ""},
		{"decide_none", "POST", "/v1/sync/app/held", tokenOf[ScopeAdmin], `{"decision":"approve"}`, false, http.StatusNotFound, "not_held", ""},
		{"decide_locks_scope", "POST", "/v1/sync/app/held", tokenOf[ScopeLocksWrite], `{"decision":"approve"}`, true, http.StatusForbidden, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, nil)
			if tt.held {
				e.be.held = heldFixture()
			}
			w := e.do(tt.method, tt.path, tt.token, tt.body)
			if w.Code != tt.want {
				t.Fatalf("%s %s = %d %s, want %d", tt.method, tt.path, w.Code, w.Body.String(), tt.want)
			}
			if tt.code != "" {
				if got := decode[map[string]string](t, w)["code"]; got != tt.code {
					t.Errorf("code = %q, want %q", got, tt.code)
				}
			}
			e.be.mu.Lock()
			defer e.be.mu.Unlock()
			if tt.decision != "" {
				if len(e.be.decisions) != 1 || e.be.decisions[0] != tt.decision {
					t.Errorf("decisions = %v, want [%s]", e.be.decisions, tt.decision)
				}
				h := decode[HeldSnapshot](t, w)
				if h.ID != "a1b2" || h.Lost != 10 || (h.Decision != DecisionApprove && h.Decision != DecisionReject) {
					t.Errorf("answer = %+v", h)
				}
			} else if len(e.be.decisions) != 0 {
				t.Errorf("unexpected decision %v", e.be.decisions)
			}
			if tt.name == "review" {
				h := decode[HeldSnapshot](t, w)
				if h.Before != 40 || h.Percent != 25 || len(h.Changes) != 1 || h.Changes[0].Change != "removed" {
					t.Errorf("review = %+v", h)
				}
			}
		})
	}
}

// TestHeld_IPCDecisionNamesCLI: a decision over the IPC socket is made by
// aldapctl and audited as such.
func TestHeld_IPCDecisionNamesCLI(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.be.held = heldFixture()
	w := httptest.NewRecorder()
	e.ipc.ServeHTTP(w, request("POST", "/v1/sync/app/held", "", `{"decision":"reject","id":"a1b2"}`))
	if w.Code != http.StatusOK {
		t.Fatalf("IPC decision = %d %s", w.Code, w.Body.String())
	}
	e.be.mu.Lock()
	defer e.be.mu.Unlock()
	if len(e.be.decisions) != 1 || e.be.decisions[0] == "false:" {
		t.Fatalf("decisions = %v, want the IPC caller named", e.be.decisions)
	}
}

// TestStatus_Replicas: /v1/status lists the copies (SPEC §23.2), an
// empty list without replica profiles.
func TestStatus_Replicas(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	w := e.do("GET", "/v1/status", tokenOf[ScopeStatusRead], "")
	if got := decode[status](t, w); got.Replicas == nil || len(got.Replicas) != 0 {
		t.Fatalf("replicas without replica profiles = %#v", got.Replicas)
	}
	e.be.replicas = []ReplicaStatus{{Profile: "app", Synced: true, AgeS: 90, Entries: 41, Source: "disk", Held: true}}
	w = e.do("GET", "/v1/status", tokenOf[ScopeStatusRead], "")
	got := decode[status](t, w)
	if len(got.Replicas) != 1 || got.Replicas[0] != e.be.replicas[0] {
		t.Fatalf("replicas = %+v", got.Replicas)
	}
}
