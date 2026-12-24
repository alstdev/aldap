package core

import (
	"context"
	"errors"
	"io"
	"net/http"
	"reflect"
	"testing"
	"time"
)

// TestClient_LogSeals: the state of the seals and the check of the log go
// to their address and return the answer of the core.
func TestClient_LogSeals(t *testing.T) {
	t.Parallel()
	at, seen := time.Date(2026, 12, 24, 1, 0, 0, 0, time.UTC), time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	const answer = `{"checked":"2026-12-24T01:00:00Z","ok":false,"entries":41,"removed":2,"history":7,"seal_days":30,"last_seal":"2026-12-24",` +
		`"mismatches":[{"log":"actions","reason":"seal","number":17,"to":20,"time":"2026-12-20T10:00:00Z","action":"view","account":"ann","seal":"2026-12-21"}]}`
	check := LogCheck{Checked: at, Entries: 41, Removed: 2, History: 7, SealDays: 30, LastSeal: "2026-12-24",
		Mismatches: []LogMismatch{{Log: "actions", Reason: "seal", Number: 17, To: 20, Time: &seen, Action: "view", Account: "ann", Seal: "2026-12-21"}}}
	var method, path string
	status := http.StatusOK
	_, c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		method, path = r.Method, r.URL.RequestURI()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		switch {
		case status != http.StatusOK:
			_, _ = io.WriteString(w, `{"error":"forbidden","code":"forbidden"}`)
		case r.Method == http.MethodGet:
			_, _ = io.WriteString(w, `{"state":"unavailable","last":"2026-12-23","check":`+answer+`}`)
		default:
			_, _ = io.WriteString(w, answer)
		}
	})
	st, err := c.AdminLogSeals(context.Background(), browser)
	if err != nil || method != http.MethodGet || path != "/v1/web/admin/log-check" || !reflect.DeepEqual(st, LogSeals{State: SealUnavailable, Last: "2026-12-23", Check: &check}) {
		t.Errorf("the state: %s %s %+v, %v", method, path, st, err)
	}
	out, err := c.AdminVerifyLog(context.Background(), browser)
	if err != nil || method != http.MethodPost || path != "/v1/web/admin/log-check" || !reflect.DeepEqual(out, check) {
		t.Errorf("the check: %s %s %+v, %v", method, path, out, err)
	}
	status = http.StatusForbidden
	if _, err := c.AdminVerifyLog(context.Background(), browser); !errors.Is(err, ErrForbidden) {
		t.Errorf("a refusal: %v", err)
	}
}
