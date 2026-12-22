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

// TestClient_ActionCalls: every action of the panel asks its own address
// of the core with its method and values, as the administrator of the
// session.
func TestClient_ActionCalls(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	until := time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC)
	link := `{"account":"o.koval","code":"7KQ4-M2XD-9TPA","purpose":"password","expires":"2026-12-31T23:59:59Z"}`
	wantLink := Link{Account: "o.koval", Code: "7KQ4-M2XD-9TPA", Purpose: "password", Expires: until}
	const dn = "CN=Olena Koval,DC=example,DC=org"
	const dnPath = "CN=Olena%20Koval%2CDC=example%2CDC=org"
	cases := []struct {
		name   string
		method string
		path   string
		// body is the request the core receives.
		body   string
		answer string
		call   func(c *Client) (any, error)
		out    any
	}{
		{"step-up", http.MethodPost, "step-up", `{"code":"123456"}`, `{}`,
			func(c *Client) (any, error) { return nil, c.AdminStepUp(ctx, browser, "123456") }, nil},
		{"block until a day", http.MethodPost, "users/" + dnPath + "/block", `{"reason":"left \u0026 gone","until":"2026-12-31T23:59:59Z"}`, `{}`,
			func(c *Client) (any, error) { return nil, c.AdminBlock(ctx, browser, dn, "left & gone", &until) }, nil},
		{"block for good", http.MethodPost, "users/" + dnPath + "/block", `{"reason":"left","until":null}`, `{}`,
			func(c *Client) (any, error) { return nil, c.AdminBlock(ctx, browser, dn, "left", nil) }, nil},
		{"unblock", http.MethodDelete, "users/" + dnPath + "/block", ``, ``,
			func(c *Client) (any, error) { return nil, c.AdminUnblock(ctx, browser, dn) }, nil},
		{"link", http.MethodPost, "users/" + dnPath + "/link", ``, link,
			func(c *Client) (any, error) { return c.AdminUserLink(ctx, browser, dn) }, wantLink},
		{"link revoke", http.MethodDelete, "users/" + dnPath + "/link", ``, ``,
			func(c *Client) (any, error) { return nil, c.AdminUserLinkRevoke(ctx, browser, dn) }, nil},
		{"totp link", http.MethodPost, "users/" + dnPath + "/totp-link", ``, link,
			func(c *Client) (any, error) { return c.AdminUserTOTPLink(ctx, browser, dn) }, wantLink},
		{"totp link revoke", http.MethodDelete, "users/" + dnPath + "/totp-link", ``, ``,
			func(c *Client) (any, error) { return nil, c.AdminUserTOTPLinkRevoke(ctx, browser, dn) }, nil},
		{"password remove", http.MethodDelete, "users/" + dnPath + "/password", ``, ``,
			func(c *Client) (any, error) { return nil, c.AdminPasswordRemove(ctx, browser, dn) }, nil},
		{"settings of the password of the page", http.MethodPut, "settings", `{"page":{"generator":{},"password":"directory"}}`,
			`{"mode":"vault","link":{"configured_s":1800,"stored_s":null,"effective_s":1800,"min_s":300,"max_s":86400}}`,
			func(c *Client) (any, error) {
				return c.AdminSettingsPut(ctx, browser, SettingsUpdate{Page: &UserPageOverride{Password: ptrTo(PagePasswordDirectory)}})
			}, Settings{Mode: ModeVault, Link: LinkSettings{ConfiguredS: 1800, EffectiveS: 1800, MinS: 300, MaxS: 86400}}},
		{"totp reset", http.MethodDelete, "users/" + dnPath + "/totp", ``, ``,
			func(c *Client) (any, error) { return nil, c.AdminTOTPReset(ctx, browser, dn) }, nil},
		{"app passwords revoke", http.MethodDelete, "users/" + dnPath + "/app-passwords", ``, `{"revoked":2}`,
			func(c *Client) (any, error) { return nil, c.AdminAppPasswordRevoke(ctx, browser, dn, "") }, nil},
		{"app password revoke", http.MethodDelete, "users/" + dnPath + "/app-passwords/team%2Fchat", ``, ``,
			func(c *Client) (any, error) { return nil, c.AdminAppPasswordRevoke(ctx, browser, dn, "team/chat") }, nil},
		{"require a change of the main password", http.MethodPost, "users/" + dnPath + "/require-change", `{"kind":"main"}`, ``,
			func(c *Client) (any, error) { return nil, c.AdminRequireChange(ctx, browser, dn, AgeKindMain, "") }, nil},
		{"require a change of an application password", http.MethodPost, "users/" + dnPath + "/require-change", `{"kind":"app","profile":"team/chat"}`, ``,
			func(c *Client) (any, error) {
				return nil, c.AdminRequireChange(ctx, browser, dn, AgeKindApp, "team/chat")
			}, nil},
		{"unlock", http.MethodDelete, "locks/account/o.koval%2F..%2Fx", ``, ``,
			func(c *Client) (any, error) {
				return nil, c.AdminUnlock(ctx, browser, TargetAccount, "o.koval/../x", "", "")
			}, nil},
		{"unlock in an application", http.MethodDelete, "locks/account/o.koval", ``, ``,
			func(c *Client) (any, error) {
				return nil, c.AdminUnlock(ctx, browser, TargetAccount, "o.koval", ScopeApp, "team/chat")
			}, nil},
		{"transition", http.MethodPut, "apps/chat/transition", `{"until":"2026-12-31T23:59:59Z"}`, `{}`,
			func(c *Client) (any, error) { return nil, c.AdminTransition(ctx, browser, "chat", &until) }, nil},
		{"transition back", http.MethodDelete, "apps/chat/transition", ``, `{}`,
			func(c *Client) (any, error) { return nil, c.AdminTransition(ctx, browser, "chat", nil) }, nil},
		{"admin link", http.MethodPost, "admins/o.koval/link", ``, link,
			func(c *Client) (any, error) { return c.AdminAdminLink(ctx, browser, "o.koval") }, wantLink},
		{"settings, nothing stored", http.MethodPut, "settings", `{}`, `{"mode":"proxy","link":{"configured_s":1800,"stored_s":null,"effective_s":1800,"min_s":300,"max_s":86400}}`,
			func(c *Client) (any, error) { return c.AdminSettingsPut(ctx, browser, SettingsUpdate{}) },
			Settings{Mode: ModeProxy, Link: LinkSettings{ConfiguredS: 1800, EffectiveS: 1800, MinS: 300, MaxS: 86400}}},
		{"settings", http.MethodPut, "settings",
			`{"policy":{"min_length":20,"deny_username":false},"link_ttl_s":3600,"page":{"generator":{"kind":"chars"},"org_name":""}}`,
			`{"mode":"proxy","link":{"configured_s":1800,"stored_s":3600,"effective_s":3600,"min_s":300,"max_s":86400}}`,
			func(c *Client) (any, error) {
				return c.AdminSettingsPut(ctx, browser, SettingsUpdate{Policy: &PolicyOverride{MinLength: ptrTo(20), DenyUsername: ptrTo(false)}, LinkTTLS: ptrTo(int64(3600)),
					Page: &UserPageOverride{Generator: GeneratorOverride{Kind: ptrTo(GeneratorChars)}, OrgName: ptrTo("")}})
			},
			Settings{Mode: ModeProxy, Link: LinkSettings{ConfiguredS: 1800, StoredS: ptrTo(int64(3600)), EffectiveS: 3600, MinS: 300, MaxS: 86400}}},
		{"approve", http.MethodPost, "sync/chat/held", `{"decision":"approve","id":"h1"}`, `{}`,
			func(c *Client) (any, error) {
				return nil, c.AdminHeldDecide(ctx, browser, "chat", DecisionApprove, "h1")
			}, nil},
		{"reject", http.MethodPost, "sync/chat/held", `{"decision":"reject"}`, `{}`,
			func(c *Client) (any, error) { return nil, c.AdminHeldDecide(ctx, browser, "chat", DecisionReject, "") }, nil},
		{"settings of personal data", http.MethodPut, "settings", `{"privacy":{"contact":"privacy@example.org","days":{"grace_days":45}}}`,
			`{"mode":"standalone","link":{"configured_s":1800,"stored_s":null,"effective_s":1800,"min_s":300,"max_s":86400},` +
				`"privacy":{"configured":{"controller_name":"","contact":"","days":{"grace_days":30}},"stored":{"contact":"privacy@example.org","days":{"grace_days":45}},` +
				`"effective":{"controller_name":"Example Org","contact":"privacy@example.org","days":{"grace_days":45}},"ranges":[{"key":"grace_days","min":7,"max":90}]}}`,
			func(c *Client) (any, error) {
				return c.AdminSettingsPut(ctx, browser, SettingsUpdate{Privacy: &PrivacyOverride{Contact: ptrTo("privacy@example.org"), Days: map[string]int{"grace_days": 45}}})
			},
			Settings{Mode: ModeStandalone, Link: LinkSettings{ConfiguredS: 1800, EffectiveS: 1800, MinS: 300, MaxS: 86400}, Privacy: &PrivacySettings{
				Configured: PrivacyTerms{Days: map[string]int{"grace_days": 30}},
				Stored:     PrivacyOverride{Contact: ptrTo("privacy@example.org"), Days: map[string]int{"grace_days": 45}},
				Effective:  PrivacyTerms{ControllerName: "Example Org", Contact: "privacy@example.org", Days: map[string]int{"grace_days": 45}},
				Ranges:     []PrivacyRange{{Key: "grace_days", Min: 7, Max: 90}}}}},
		{"notice", http.MethodGet, "privacy/notice", ``,
			`{"draft":{"intro":{"en":"","uk":"Вступ."},"where":{"en":"","uk":""},"abroad":{"en":"","uk":""}},"current":{"n":3,"published":"2026-12-31T23:59:59Z","by":"admin"},` +
				`"next":4,"stale":true,"reasons":["text"],"read":2,"people":5,"preview":{},"versions":[{"n":3,"published":"2026-12-31T23:59:59Z","by":"admin"}],"url":"https://password.example.org/notice"}`,
			func(c *Client) (any, error) { return c.AdminNotice(ctx, browser) },
			NoticeAdmin{Draft: NoticeTexts{Intro: NoticeLang{UK: "Вступ."}}, Current: &NoticeVersion{N: 3, Published: until, By: "admin"}, Next: 4, Stale: true,
				Reasons: []string{ReasonText}, Read: 2, People: 5, Preview: map[string]NoticeDoc{}, Versions: []NoticeVersion{{N: 3, Published: until, By: "admin"}},
				URL: "https://password.example.org/notice"}},
		{"notice draft", http.MethodPut, "privacy/notice", `{"intro":{"en":"Intro.","uk":""},"where":{"en":"","uk":""},"abroad":{"en":"","uk":""}}`, `{"next":1,"stale":true}`,
			func(c *Client) (any, error) {
				return c.AdminNoticeDraft(ctx, browser, NoticeTexts{Intro: NoticeLang{EN: "Intro."}})
			},
			NoticeAdmin{Next: 1, Stale: true}},
		{"notice publish", http.MethodPost, "privacy/notice/publish", `{"version":4,"code":"123456"}`, `{"n":4,"published":"2026-12-31T23:59:59Z","by":"admin"}`,
			func(c *Client) (any, error) { return c.AdminNoticePublish(ctx, browser, 4, "123456") },
			NoticeVersion{N: 4, Published: until, By: "admin"}},
		{"acknowledgements of a version", http.MethodPost, "privacy/acknowledgements", `{"version":4,"code":"123456"}`, "name,version,at\r\n",
			func(c *Client) (any, error) { return c.AdminAcknowledgements(ctx, browser, 4, "", "123456") }, []byte("name,version,at\r\n")},
		{"acknowledgements of a person", http.MethodPost, "privacy/acknowledgements", `{"account":"o.koval","code":"123456"}`, "",
			func(c *Client) (any, error) { return c.AdminAcknowledgements(ctx, browser, 0, "o.koval", "123456") }, nil},
	}
	for _, tc := range cases {
		var method, path, body, session, token string
		_, c := serve(t, func(w http.ResponseWriter, r *http.Request) {
			data, _ := io.ReadAll(r.Body)
			method, path, body = r.Method, r.URL.EscapedPath(), string(data)
			session, token = r.Header.Get("X-Aldap-Session"), r.Header.Get("X-Aldap-Csrf")
			_, _ = w.Write([]byte(tc.answer))
		})
		out, err := tc.call(c)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if method != tc.method || path != "/v1/web/admin/"+tc.path {
			t.Errorf("%s: %s %s, want %s /v1/web/admin/%s", tc.name, method, path, tc.method, tc.path)
		}
		if body != tc.body {
			t.Errorf("%s: body %s, want %s", tc.name, body, tc.body)
		}
		if session != browser.Session || token != browser.CSRF {
			t.Errorf("%s: the call carries session %q and token %q", tc.name, session, token)
		}
		if tc.out != nil && !reflect.DeepEqual(out, tc.out) {
			t.Errorf("%s:\n got %+v\nwant %+v", tc.name, out, tc.out)
		}
	}
}

// TestClient_ActionRefusals: the refusals of the actions map to the
// errors the panel tells apart, and a refused call returns no link.
func TestClient_ActionRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cases := []struct {
		status int
		code   string
		want   error
	}{
		{http.StatusForbidden, "step_up_required", ErrStepUp},
		{http.StatusForbidden, "invalid_code", ErrCode},
		{http.StatusForbidden, "forbidden", ErrForbidden},
		{http.StatusForbidden, "csrf_failed", ErrCSRF},
		{http.StatusUnauthorized, "session_required", ErrSession},
		{http.StatusNotFound, "not_found", ErrNotFound},
		{http.StatusNotFound, "not_held", ErrNotFound},
		{http.StatusConflict, "exists", ErrConflict},
		{http.StatusConflict, "held_changed", ErrConflict},
		{http.StatusConflict, "no_store", ErrConflict},
		{http.StatusBadRequest, "bad_request", ErrInvalid},
		{http.StatusServiceUnavailable, "store_locked", ErrStoreLocked},
		{http.StatusServiceUnavailable, "unavailable", ErrUnavailable},
		{http.StatusConflict, "notice_changed", ErrNoticeChanged},
		{http.StatusConflict, "unchanged", ErrUnchanged},
	}
	for _, tc := range cases {
		_, c := serve(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(`{"error":"text","code":"` + tc.code + `","account":"o.koval","code2":"7KQ4-M2XD-9TPA"}`))
		})
		until := time.Now()
		calls := map[string]func() error{
			"step-up":     func() error { return c.AdminStepUp(ctx, browser, "123456") },
			"block":       func() error { return c.AdminBlock(ctx, browser, "x", "r", nil) },
			"unblock":     func() error { return c.AdminUnblock(ctx, browser, "x") },
			"link revoke": func() error { return c.AdminUserLinkRevoke(ctx, browser, "x") },
			"totp reset":  func() error { return c.AdminTOTPReset(ctx, browser, "x") },
			"require":     func() error { return c.AdminRequireChange(ctx, browser, "x", AgeKindConsole, "") },
			"unlock":      func() error { return c.AdminUnlock(ctx, browser, TargetIP, "203.0.113.24", "", "") },
			"transition":  func() error { return c.AdminTransition(ctx, browser, "chat", &until) },
			"reset":       func() error { return c.AdminTransition(ctx, browser, "chat", nil) },
			"decide":      func() error { return c.AdminHeldDecide(ctx, browser, "chat", DecisionReject, "h1") },
			"settings":    func() error { _, err := c.AdminSettingsPut(ctx, browser, SettingsUpdate{}); return err },
			"notice":      func() error { _, err := c.AdminNotice(ctx, browser); return err },
			"publish":     func() error { _, err := c.AdminNoticePublish(ctx, browser, 1, "123456"); return err },
			"acknowledgements": func() error {
				data, err := c.AdminAcknowledgements(ctx, browser, 1, "", "123456")
				if data != nil {
					t.Errorf("%s: a refused export returned data", tc.code)
				}
				return err
			},
			"link": func() error {
				l, err := c.AdminUserLink(ctx, browser, "x")
				if l != (Link{}) {
					t.Errorf("%s: a refused call returned a link", tc.code)
				}
				return err
			},
			"admin link": func() error {
				l, err := c.AdminAdminLink(ctx, browser, "x")
				if l != (Link{}) {
					t.Errorf("%s: a refused call returned a link", tc.code)
				}
				return err
			},
		}
		for name, call := range calls {
			err := call()
			if !errors.Is(err, tc.want) {
				t.Errorf("%s, %s: %v", name, tc.code, err)
			}
			var refusal *Error
			if !errors.As(err, &refusal) || refusal.Code != tc.code {
				t.Errorf("%s, %s: the code of the refusal is lost: %v", name, tc.code, err)
			}
		}
	}
}
