package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/events"
)

// TestLogSeals_Calls: the state of the seals and the check of the logs are for
// the scope admin (TESTING.md 453, 484).
func TestLogSeals_Calls(t *testing.T) {
	e, v := newVaultEnv(t)
	if got := decode[LogSeals](t, e.do("GET", "/v1/privacy/log/seals", tokAdmin, "")); got.State != SealNotSet || got.Check != nil {
		t.Errorf("seals: %+v", got)
	}
	w := e.do("POST", "/v1/privacy/log/verify", tokAdmin, "")
	if got := decode[LogCheck](t, w); w.Code != http.StatusOK || !got.OK || got.Entries != 3 || got.Mismatches == nil {
		t.Errorf("verify: %d %s", w.Code, w.Body.String())
	}
	for _, c := range [][2]string{{"GET", "/v1/privacy/log/seals"}, {"POST", "/v1/privacy/log/verify"}} {
		if w := e.do(c[0], c[1], tokenOf[ScopeStatusRead], ""); w.Code != http.StatusForbidden {
			t.Errorf("%s %s without the scope: %d", c[0], c[1], w.Code)
		}
		v.userErr = ErrStoreLocked
		if w := e.do(c[0], c[1], tokAdmin, ""); w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "store_locked") {
			t.Errorf("%s %s with a locked store: %d %s", c[0], c[1], w.Code, w.Body.String())
		}
		v.userErr = nil
	}
	// proxy without a store has the file of events to check.
	e.s.o.Vault = nil
	if w := e.do("POST", "/v1/privacy/log/verify", tokAdmin, ""); w.Code != http.StatusOK {
		t.Errorf("without a store: %d", w.Code)
	}
	v.userErr = ErrNoStore
	for _, logs := range []LogVerifier{v, nil} {
		e.s.o.Logs = logs
		if w := e.do("POST", "/v1/privacy/log/verify", tokAdmin, ""); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "no_store") {
			t.Errorf("without any log: %d %s", w.Code, w.Body.String())
		}
	}
}

// TestStatus_AdminAlerts: the alert of the log of actions with personal
// data is for the scope admin and the IPC socket only (SPEC §42.2).
func TestStatus_AdminAlerts(t *testing.T) {
	e := newEnv(t, nil)
	since := time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)
	e.be.alerts = []Alert{{Cause: AlertSeal, Since: since, Reason: SealMismatch}, {Cause: AlertEnded, Since: since, Reason: EndedMissing}, {Cause: AlertBreached, Since: since}, {Cause: AlertLockdown, Since: since}}
	causes := func(w *httptest.ResponseRecorder) []string {
		alerts := decode[status](t, w).Alerts
		out := make([]string, 0, len(alerts))
		for _, a := range alerts {
			out = append(out, a.Cause)
		}
		return out
	}
	if got := causes(e.do("GET", "/v1/status", tokenOf[ScopeStatusRead], "")); !slices.Equal(got, []string{AlertLockdown}) {
		t.Errorf("status:read sees %v", got)
	}
	want := []string{AlertSeal, AlertEnded, AlertBreached, AlertLockdown}
	if got := causes(e.do("GET", "/v1/status", tokAdmin, "")); !slices.Equal(got, want) {
		t.Errorf("admin sees %v", got)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/v1/status", nil)
	rec := httptest.NewRecorder()
	e.ipc.ServeHTTP(rec, r)
	if got := causes(rec); !slices.Equal(got, want) {
		t.Errorf("the IPC socket sees %v", got)
	}
}

// TestEvents_Bundle: the events of a diagnostic file are handed out only
// after everybody they name has an entry in the log of actions with
// personal data (SPEC §27.6).
func TestEvents_Bundle(t *testing.T) {
	e, v := newVaultEnv(t)
	e.bus.Emit(events.Event{Event: events.BindFail, Reason: "invalid_password", Account: "alice", ClientIP: "192.0.2.1"})
	e.bus.Emit(events.Event{Event: events.LocalBlockSet, Account: "bob", Data: map[string]any{"by": "admin", "reason": "left"}})

	e.do("GET", "/v1/events", tokEvents, "")
	if len(v.viewed) != 0 {
		t.Fatalf("a reading without bundle: %q", v.viewed)
	}
	got := decode[[]events.Record](t, e.do("GET", "/v1/events?after=0&bundle=true", tokEvents, ""))
	if len(got) < 2 || len(v.viewed) != 1 || !strings.Contains(v.viewed[0], "alice") || !strings.Contains(v.viewed[0], "bob") {
		t.Fatalf("%d records, the log %q", len(got), v.viewed)
	}
	v.userErr = fmt.Errorf("%w: the log cannot be written", ErrUnavailable)
	if w := e.do("GET", "/v1/events?bundle=true", tokEvents, ""); w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "alice") {
		t.Errorf("without the entry: %d %s", w.Code, w.Body.String())
	}
	for _, q := range []string{"?bundle=maybe", "?bundle=true&account=alice"} {
		if w := e.do("GET", "/v1/events"+q, tokEvents, ""); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", q, w.Code)
		}
	}
	// Without a store there is no log.
	e.s.o.Vault = nil
	if w := e.do("GET", "/v1/events?bundle=true", tokEvents, ""); w.Code != http.StatusOK {
		t.Errorf("without a store: %d", w.Code)
	}
}
