package core

// This file: calls of the console that carry one request and one answer.

import (
	"context"
	"io"
	"net/http"
	"reflect"
	"testing"
	"time"
)

// TestClient_AdminCalls: what each call asks the core for and what it
// makes of the answer.
func TestClient_AdminCalls(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	at := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	const signed = `{"challenge":"c1","signature":"s1"}`
	for _, tc := range []struct {
		name, method, path, body, answer string
		call                             func(c *Client) (any, error)
		out                              any
	}{
		{"configuration", http.MethodGet, "/v1/web/admin/config", "",
			`{"keys":[{"key":"server.mode","value":"\"vault\"","origin":"file"}],"errors":[],"warnings":[{"path":"tls","msg":"expires"}]}`,
			func(c *Client) (any, error) { return c.AdminConfig(ctx, browser) },
			ConfigView{Keys: []ConfigKey{{Key: "server.mode", Value: `"vault"`, Origin: "file"}}, Errors: []ConfigIssue{}, Warnings: []ConfigIssue{{Path: "tls", Msg: "expires"}}}},
		{"log of values", http.MethodGet, "/v1/web/admin/config/changes?limit=50", "",
			`{"days":90,"entries":[{"id":"e1","time":"2026-12-24T10:00:00Z","key":"server.log_level","from":"\"info\"","to":"\"debug\"","origin":"console","by":"alice.adams","ip":"192.0.2.10"}],"more":true}`,
			func(c *Client) (any, error) { return c.AdminConfigChanges(ctx, browser, ChangesQuery{Limit: 50}) },
			ValueChanges{Days: 90, More: true, Entries: []ValueChange{{ID: "e1", Time: at, Key: "server.log_level", From: `"info"`, To: `"debug"`, Origin: "console", By: "alice.adams", IP: "192.0.2.10"}}}},
		{"log of values of a section", http.MethodGet, "/v1/web/admin/config/changes?before=e1&key=vault.policy&limit=10", "", `{"days":0,"entries":[],"more":false}`,
			func(c *Client) (any, error) {
				return c.AdminConfigChanges(ctx, browser, ChangesQuery{Key: "vault.policy", Before: "e1", Limit: 10})
			}, ValueChanges{Entries: []ValueChange{}}},
		{"data of a user before and after", http.MethodGet, "/v1/web/admin/dir/users/u-1/changes?before=0a&limit=50", "",
			`{"days":90,"uid":"ivan","entries":[{"id":"09","at":"2026-12-24T10:00:00Z","by":"alice.adams","field":"mail","from":["old@example.org"],"to":["new@example.org"]},{"id":"08","at":"2026-12-24T10:00:00Z","by":"aldap","field":"password","secret":true}],"more":true}`,
			func(c *Client) (any, error) { return c.AdminDirUserChanges(ctx, browser, "u-1", "0a", 50) },
			CardChanges{Days: 90, UID: "ivan", More: true, Entries: []CardChange{
				{ID: "09", At: at, By: "alice.adams", Field: "mail", From: []string{"old@example.org"}, To: []string{"new@example.org"}},
				{ID: "08", At: at, By: BySystem, Field: CardPassword, Secret: true}}}},
		{"permission", http.MethodPost, "/v1/web/admin/requests", `{"kind":"session","challenge":"c1","signature":"s1"}`, `{"state":"active"}`,
			func(c *Client) (any, error) { return c.AdminPermitRequest(ctx, browser, RequestSession, "c1", "s1") }, Permit{State: PermitActive}},
		{"challenge", http.MethodPost, "/v1/web/admin/session/challenge", `{"action":"request","digest":"session"}`, `{"challenge":"c1"}`,
			func(c *Client) (any, error) {
				ch, err := c.AdminChallenge(ctx, browser, ActionRequest, RequestSession)
				return ch.Challenge, err
			}, "c1"},
		{"proof", http.MethodPost, "/v1/web/admin/session/proof", signed, `{"session":"s2","proof_in":60}`,
			func(c *Client) (any, error) { return c.AdminProof(ctx, browser, "c1", "s1") }, Proof{Session: "s2", ProofIn: 60}},
		{"names of applications", http.MethodGet, "/v1/web/admin/app-names", "", `[{"name":"mail","title":"Mail","copy":true}]`,
			func(c *Client) (any, error) { return c.AdminAppNames(ctx, browser) }, []AppName{{Name: "mail", Title: "Mail", Copy: true}}},
		{"update of a copy", http.MethodPost, "/v1/web/admin/apps/mail/sync", "", "",
			func(c *Client) (any, error) { return nil, c.AdminSync(ctx, browser, "mail") }, nil},
		{"check of the directories", http.MethodPost, "/v1/web/admin/upstreams/check", "", "",
			func(c *Client) (any, error) { return nil, c.AdminCheckUpstreams(ctx, browser) }, nil},
		{"protection mode", http.MethodPost, "/v1/web/admin/lockdown", `{"state":"on"}`, "",
			func(c *Client) (any, error) { return nil, c.AdminSetLockdown(ctx, browser, true) }, nil},
		{"access of an account", http.MethodPost, "/v1/web/admin/users/bob.brown/restore-access", `{"profile":"mail"}`, "",
			func(c *Client) (any, error) { return nil, c.AdminRestoreAccess(ctx, browser, "bob.brown", "mail") }, nil},
		{"access of the person", http.MethodPost, "/v1/web/portal/restore-access", `{"profile":"mail","code":"123456"}`, "",
			func(c *Client) (any, error) { return nil, c.PortalRestoreAccess(ctx, browser, "mail", "123456") }, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var method, path, body string
			_, c := serve(t, func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				method, path, body = r.Method, r.URL.RequestURI(), string(b)
				if tc.answer == "" {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, tc.answer)
			})
			out, err := tc.call(c)
			if err != nil {
				t.Fatal(err)
			}
			if method != tc.method || path != tc.path || body != tc.body {
				t.Errorf("request: %s %s %s", method, path, body)
			}
			if !reflect.DeepEqual(out, tc.out) {
				t.Errorf("answer %+v, want %+v", out, tc.out)
			}
		})
	}
}
