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

// TestClient_ConsoleCalls: every call of a console link and of the own
// console sign-in goes to its address with its body (SPEC §32.1, §32.2).
func TestClient_ConsoleCalls(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	at := time.Date(2026, 12, 10, 11, 0, 0, 0, time.UTC)
	cases := []struct {
		name         string
		method, path string
		body, answer string
		call         func(c *Client) (any, error)
		out          any
	}{
		{"link check", http.MethodPost, "/v1/web/admin/link/check", `{"username":"j.smith","link":"7KQ4-M2XD-9TPA"}`,
			`{"account":"j.smith","password":true,"code":false,"min_length":16}`,
			func(c *Client) (any, error) { return c.AdminLinkCheck(ctx, browser, "j.smith", "7KQ4-M2XD-9TPA") },
			LinkSteps{Account: "j.smith", Password: true, MinLength: 16}},
		{"link password", http.MethodPost, "/v1/web/admin/link/password",
			`{"username":"j.smith","link":"7KQ4-M2XD-9TPA","password":"example console 1","code":"123456"}`, `{"done":true}`,
			func(c *Client) (any, error) {
				return c.AdminLinkPassword(ctx, browser, "j.smith", "7KQ4-M2XD-9TPA", "example console 1", "123456")
			}, true},
		{"link app start", http.MethodPost, "/v1/web/admin/link/app/start", `{"username":"j.smith","link":"7KQ4-M2XD-9TPA"}`,
			`{"account":"j.smith","secret":"JBSWY3DP","uri":"otpauth://totp/x"}`,
			func(c *Client) (any, error) { return c.AdminLinkAppStart(ctx, browser, "j.smith", "7KQ4-M2XD-9TPA") },
			Enrolment{Account: "j.smith", Secret: "JBSWY3DP", URI: "otpauth://totp/x"}},
		{"link app confirm", http.MethodPost, "/v1/web/admin/link/app/confirm", `{"username":"j.smith","link":"7KQ4-M2XD-9TPA","code":"123456"}`, "",
			func(c *Client) (any, error) {
				return nil, c.AdminLinkAppConfirm(ctx, browser, "j.smith", "7KQ4-M2XD-9TPA", "123456")
			}, nil},
		{"account", http.MethodGet, "/v1/web/admin/account", "",
			`{"password_applies":true,"password_set":"2026-12-10T11:00:00Z","totp_origin":"link","min_length":16}`,
			func(c *Client) (any, error) { return c.AdminConsoleAccount(ctx, browser) },
			ConsoleAccount{PasswordApplies: true, PasswordSet: &at, TOTPOrigin: "link", MinLength: 16}},
		{"account password", http.MethodPost, "/v1/web/admin/account/password",
			`{"current":"example console 1","code":"123456","password":"example console 2"}`, "",
			func(c *Client) (any, error) {
				return nil, c.AdminConsolePassword(ctx, browser, "example console 1", "123456", "example console 2")
			}, nil},
		{"session end", http.MethodPost, "/v1/web/admin/account/sessions/end", `{"session":"example-mark"}`, "",
			func(c *Client) (any, error) { return nil, c.AdminSessionsEnd(ctx, browser, "example-mark") }, nil},
		{"other sessions end", http.MethodPost, "/v1/web/admin/account/sessions/end", `{"others":true}`, "",
			func(c *Client) (any, error) { return nil, c.AdminSessionsEnd(ctx, browser, "") }, nil},
		{"merged notice", http.MethodPost, "/v1/web/portal/totp/merged", `{}`, "",
			func(c *Client) (any, error) { return nil, c.PortalCloseMerged(ctx, browser) }, nil},
	}
	for _, tc := range cases {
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
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if method != tc.method || path != tc.path || body != tc.body {
			t.Errorf("%s: %s %s %s", tc.name, method, path, body)
		}
		if tc.out != nil && !reflect.DeepEqual(out, tc.out) {
			t.Errorf("%s: answer %+v, want %+v", tc.name, out, tc.out)
		}
	}
}

// TestClient_ConsoleRefusals: the refusals of a console link and of a
// role account at the user page reach the caller as their sentinels.
func TestClient_ConsoleRefusals(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		status int
		code   string
		want   error
	}{
		{http.StatusConflict, "link_step", ErrStep},
		{http.StatusForbidden, "totp_required", ErrTOTPRequired},
		{http.StatusForbidden, "invalid_link", ErrLink},
	} {
		_, c := serve(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(tc.status)
			_, _ = io.WriteString(w, `{"error":"x","code":"`+tc.code+`"}`)
		})
		if _, err := c.AdminLinkCheck(context.Background(), browser, "j.smith", "7KQ4-M2XD-9TPA"); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", tc.code, err)
		}
	}
}
