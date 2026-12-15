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

// TestClient_PlannedCalls: every call of the planned deletion goes to its
// address with its body and returns the answer of the core.
func TestClient_PlannedCalls(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	at := time.Date(2026, 12, 15, 3, 0, 0, 0, time.UTC)
	since := time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC)
	const item = `{"id":"k1","account":"p.shevchenko","name":"Petro Shevchenko","dir_id":"u1","cause":"access","since":"2026-11-15T10:00:00Z",` +
		`"step":"secrets","days":30,"rule":"grace_days","due":"2026-12-15T03:00:00Z","at":"2026-12-15T03:00:00Z"}`
	planned := Planned{ID: "k1", Account: "p.shevchenko", Name: "Petro Shevchenko", DirID: "u1", Cause: CauseAccess, Since: since,
		Step: StepSecrets, Days: 30, Rule: RuleGrace, Due: at, At: at}
	put := planned
	put.Postponed = &Postponement{Until: at, Reason: "Dispute", By: "a.admin", At: since}
	cases := []struct {
		name         string
		method, path string
		body, answer string
		call         func(c *Client) (any, error)
		out          any
	}{
		{"view", http.MethodGet, "/v1/web/admin/privacy/planned", "",
			`{"items":[` + item + `],"held":{"count":1,"token":"t1","at":"2026-12-15T03:00:00Z","items":[` + item + `]},` +
				`"next":"2026-12-15T03:00:00Z","postpone_max_days":30,"mass_guard":20}`,
			func(c *Client) (any, error) { return c.AdminPlanned(ctx, browser) },
			PlannedView{Items: []Planned{planned}, Held: &HeldDeletion{Count: 1, Token: "t1", At: at, Items: []Planned{planned}},
				Next: at, PostponeMax: 30, MassGuard: 20}},
		{"view, empty", http.MethodGet, "/v1/web/admin/privacy/planned", "",
			`{"items":[],"next":"2026-12-15T03:00:00Z","postpone_max_days":30,"mass_guard":20}`,
			func(c *Client) (any, error) { return c.AdminPlanned(ctx, browser) },
			PlannedView{Items: []Planned{}, Next: at, PostponeMax: 30, MassGuard: 20}},
		{"postpone", http.MethodPost, "/v1/web/admin/privacy/planned/k%2F1/postpone", `{"days":5,"reason":"Dispute"}`,
			item[:len(item)-1] + `,"postponed":{"until":"2026-12-15T03:00:00Z","reason":"Dispute","by":"a.admin","at":"2026-11-15T10:00:00Z"}}`,
			func(c *Client) (any, error) { return c.AdminPostpone(ctx, browser, "k/1", 5, "Dispute") }, put},
		{"confirm", http.MethodPost, "/v1/web/admin/privacy/planned/held/confirm", `{"token":"t1","code":"123456"}`,
			`{"secrets":20,"anonymised":7,"skipped":1}`,
			func(c *Client) (any, error) { return c.AdminConfirmHeld(ctx, browser, "t1", "123456") },
			HeldResult{Secrets: 20, Anonymised: 7, Skipped: 1}},
	}
	for _, tc := range cases {
		var method, path, body string
		_, c := serve(t, func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			method, path, body = r.Method, r.URL.RequestURI(), string(b)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, tc.answer)
		})
		out, err := tc.call(c)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if method != tc.method || path != tc.path || body != tc.body {
			t.Errorf("%s: %s %s %s", tc.name, method, path, body)
		}
		if !reflect.DeepEqual(out, tc.out) {
			t.Errorf("%s:\n got %+v\nwant %+v", tc.name, out, tc.out)
		}
	}
}

// TestClient_PlannedRefusals: a refusal of the core reaches the caller as
// its sentinel error.
func TestClient_PlannedRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cases := []struct {
		status int
		answer string
		want   error
	}{
		{http.StatusConflict, `{"error":"the held list changed","code":"held_changed"}`, ErrConflict},
		{http.StatusForbidden, `{"error":"the code was not accepted","code":"invalid_code"}`, ErrCode},
		{http.StatusNotFound, `{"error":"no such record","code":"not_found"}`, ErrNotFound},
		{http.StatusBadRequest, `{"error":"days must be 1-30","code":"bad_request"}`, ErrInvalid},
		{http.StatusForbidden, `{"error":"forbidden","code":"forbidden"}`, ErrForbidden},
	}
	for _, tc := range cases {
		_, c := serve(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = io.WriteString(w, tc.answer)
		})
		calls := map[string]func() error{
			"view":     func() error { _, err := c.AdminPlanned(ctx, browser); return err },
			"postpone": func() error { _, err := c.AdminPostpone(ctx, browser, "k1", 1, "r"); return err },
			"confirm":  func() error { _, err := c.AdminConfirmHeld(ctx, browser, "t1", "1"); return err },
		}
		for name, call := range calls {
			if err := call(); !errors.Is(err, tc.want) {
				t.Errorf("%s, %s: %v", name, tc.answer, err)
			}
		}
	}
}
