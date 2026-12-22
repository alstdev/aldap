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

// TestClient_DraftCalls: every call of the draft of the console goes to
// its address with its body, and the answer reaches the caller (SPEC
// §33.6).
func TestClient_DraftCalls(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	changed := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	draft := `{"exists":true,"changes":1,"started":"2026-12-20T10:00:00Z","changed":"2026-12-20T10:00:00Z","digest":"d1",` +
		`"entries":[{"key":"ratelimit.ip.window","type":"duration","value":"\"20m\"","current":"\"5m0s\"","origin":"file"}]}`
	wantDraft := Draft{Exists: true, Changes: 1, Started: &changed, Changed: &changed, Digest: "d1",
		Entries: []DraftEntry{{Key: "ratelimit.ip.window", Type: "duration", Value: `"20m"`, Current: `"5m0s"`, Origin: "file"}}}
	cases := []struct {
		name         string
		method, path string
		body, answer string
		call         func(c *Client) (any, error)
		out          any
	}{
		{"key", http.MethodGet, "/v1/web/admin/config/key?key=profile.hr.app.cache.ttl", "",
			`{"key":"profile.hr.app.cache.ttl","type":"duration","value":"\"1m0s\"","origin":"file","restart":true}`,
			func(c *Client) (any, error) { return c.AdminConfigKey(ctx, browser, "profile.hr.app.cache.ttl") },
			KeyInfo{Key: "profile.hr.app.cache.ttl", Type: "duration", Value: `"1m0s"`, Origin: "file", Restart: true}},
		{"guides", http.MethodGet, "/v1/web/admin/guides", "", `{"seen":["approve_mode"]}`,
			func(c *Client) (any, error) { return c.AdminGuides(ctx, browser) }, []string{GuideApproveMode}},
		{"guide seen", http.MethodPost, "/v1/web/admin/guides/approve_mode/seen", `{}`, "",
			func(c *Client) (any, error) { return nil, c.AdminGuideSeen(ctx, browser, GuideApproveMode) }, nil},
		{"draft", http.MethodGet, "/v1/web/admin/draft", "", draft,
			func(c *Client) (any, error) { return c.AdminDraft(ctx, browser) }, wantDraft},
		{"save", http.MethodPut, "/v1/web/admin/draft", `{"key":"ratelimit.ip.window","value":"\"20m\""}`, draft,
			func(c *Client) (any, error) {
				return c.AdminDraftSave(ctx, browser, "ratelimit.ip.window", `"20m"`, false)
			}, wantDraft},
		{"drop", http.MethodPut, "/v1/web/admin/draft", `{"key":"ratelimit.ip.window","drop":true}`, `{"exists":false,"changes":0}`,
			func(c *Client) (any, error) { return c.AdminDraftSave(ctx, browser, "ratelimit.ip.window", "", true) }, Draft{}},
		{"delete", http.MethodDelete, "/v1/web/admin/draft", "", "",
			func(c *Client) (any, error) { return nil, c.AdminDraftDelete(ctx, browser) }, nil},
		{"review", http.MethodPost, "/v1/web/admin/draft/review", `{}`, draft,
			func(c *Client) (any, error) { return c.AdminDraftReview(ctx, browser) }, wantDraft},
		{"apply", http.MethodPost, "/v1/web/admin/draft/apply", `{"digest":"d1","challenge":"c1","signature":"s1"}`,
			`{"keys":["ratelimit.ip.window"],"restart":[]}`,
			func(c *Client) (any, error) { return c.AdminDraftApply(ctx, browser, "d1", "c1", "s1") },
			DraftApplied{Keys: []string{"ratelimit.ip.window"}, Restart: []string{}}},
		{"change", http.MethodPost, "/v1/web/admin/requests", `{"kind":"change","digest":"d1","challenge":"c1","signature":"s1"}`,
			`{"state":"pending","code":"WXYZ6789","expires":"2026-12-20T10:10:00Z"}`,
			func(c *Client) (any, error) { return c.AdminChangeRequest(ctx, browser, "d1", "c1", "s1") },
			ChangeRequest{State: ChangePending, Code: "WXYZ6789", Expires: changed.Add(10 * time.Minute)}},
		{"asked", http.MethodGet, "/v1/web/admin/draft", "", `{"exists":false,"changes":0,"request":{"state":"approved","code":"WXYZ6789","expires":"2026-12-20T10:10:00Z"}}`,
			func(c *Client) (any, error) { return c.AdminDraft(ctx, browser) },
			Draft{Request: &ChangeRequest{State: ChangeApproved, Code: "WXYZ6789", Expires: changed.Add(10 * time.Minute)}}},
		{"reset", http.MethodPost, "/v1/web/admin/config/reset", `{"key":"ratelimit.ip.window"}`, "",
			func(c *Client) (any, error) { return nil, c.AdminConfigReset(ctx, browser, "ratelimit.ip.window") }, nil},
	}
	for _, tc := range cases {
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
			if tc.out != nil && !reflect.DeepEqual(out, tc.out) {
				t.Errorf("answer %+v, want %+v", out, tc.out)
			}
		})
	}
}

// TestClient_DraftRefusals: the refusals of a draft reach the caller with
// their code.
func TestClient_DraftRefusals(t *testing.T) {
	t.Parallel()
	for _, code := range []string{CodeDraftChanged, CodeDraftDiverged, CodeDraftInvalid, CodeChangeRequired, CodeNoStore} {
		t.Run(code, func(t *testing.T) {
			t.Parallel()
			_, c := serve(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusConflict)
				_, _ = io.WriteString(w, `{"error":"x","code":"`+code+`"}`)
			})
			_, err := c.AdminDraftApply(context.Background(), browser, "d1", "c1", "s1")
			var e *Error
			if !errors.As(err, &e) || e.Code != code || !errors.Is(err, ErrConflict) {
				t.Fatalf("refusal: %v", err)
			}
		})
	}
}
