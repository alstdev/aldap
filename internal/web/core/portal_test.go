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

// TestClient_PortalCalls: every call of the user page goes to its
// address with its body and returns the answer of the core.
func TestClient_PortalCalls(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	at := time.Date(2026, 12, 10, 11, 0, 0, 0, time.UTC)
	const session = `{"session":"s","csrf":"c","account":"j.smith","step":"totp","expires":"2026-12-10T11:00:00Z"}`
	login := PortalLogin{Session: "s", CSRF: "c", PortalSession: PortalSession{Account: "j.smith", Step: StepTOTP, Expires: at}}
	cases := []struct {
		name         string
		method, path string
		// body is what the client sends; answer what the core returns
		// (empty: 204).
		body, answer string
		call         func(c *Client) (any, error)
		out          any
	}{
		{"info", http.MethodGet, "/v1/web/portal/info", "",
			`{"org_name":"Example Org","support_contacts":"it@example.org","policy":{"min_length":15,"max_length":128,"require_upper":true,"require_lower":true,` +
				`"require_digit":true,"require_symbol":false,"ascii_only":true,"deny_username":true,"history":5},"symbols":"!#","breached_check":true,` +
				`"generator":{"kind":"words","words":4,"length":20},"transition":true}`,
			func(c *Client) (any, error) { return c.PortalInfo(ctx, browser) },
			PortalInfo{OrgName: "Example Org", SupportContacts: "it@example.org",
				Policy:  Policy{MinLength: 15, MaxLength: 128, RequireUpper: true, RequireLower: true, RequireDigit: true, ASCIIOnly: true, DenyUsername: true, History: 5},
				Symbols: "!#", BreachedCheck: true, Generator: Generator{Kind: GeneratorWords, Words: 4, Length: 20}, Transition: true}},
		{"login", http.MethodPost, "/v1/web/portal/login", `{"username":"j.smith","password":"example password 1"}`, session,
			func(c *Client) (any, error) {
				return c.PortalLogin(ctx, browser, "j.smith", "example password 1", "", "")
			}, login},
		{"login with a key", http.MethodPost, "/v1/web/portal/login", `{"username":"j.smith","password":"example password 1","code":"123456","key":"example-key"}`, session,
			func(c *Client) (any, error) {
				return c.PortalLogin(ctx, browser, "j.smith", "example password 1", "123456", "example-key")
			}, login},
		{"code", http.MethodPost, "/v1/web/portal/login/code", `{"code":"123456"}`, session,
			func(c *Client) (any, error) { return c.PortalCode(ctx, browser, "123456") }, login},
		{"session", http.MethodGet, "/v1/web/portal/session", "", `{"account":"j.smith","step":"set_password","expires":"2026-12-10T11:00:00Z"}`,
			func(c *Client) (any, error) { return c.PortalSession(ctx, browser) },
			PortalSession{Account: "j.smith", Step: StepSetPassword, Expires: at}},
		{"session, new cookie", http.MethodGet, "/v1/web/portal/session", "", `{"account":"j.smith","step":"","expires":"2026-12-10T11:00:00Z","new_session":"example-id-2"}`,
			func(c *Client) (any, error) { return c.PortalSession(ctx, browser) },
			PortalSession{Account: "j.smith", Expires: at, NewSession: "example-id-2"}},
		{"challenge", http.MethodPost, "/v1/web/portal/session/challenge", `{}`, `{"challenge":"example-challenge","key":"example-key-id","expires":"2026-12-10T11:00:00Z"}`,
			func(c *Client) (any, error) { return c.PortalChallenge(ctx, browser) },
			PageChallenge{Challenge: "example-challenge", Key: "example-key-id", Expires: at}},
		{"logout", http.MethodPost, "/v1/web/portal/logout", `{}`, "",
			func(c *Client) (any, error) { return nil, c.PortalLogout(ctx, browser) }, nil},
		{"account", http.MethodGet, "/v1/web/portal/account", "",
			`{"account":"j.smith","access":"active","expires":"2026-12-10T11:00:00Z","password_set":"2026-12-10T11:00:00Z","totp":true}`,
			func(c *Client) (any, error) { return c.PortalAccount(ctx, browser) },
			PortalAccount{Account: "j.smith", Access: "active", Expires: &at, PasswordSet: &at, TOTP: true}},
		{"account, bare", http.MethodGet, "/v1/web/portal/account", "", `{"account":"j.smith","access":"active","totp":false}`,
			func(c *Client) (any, error) { return c.PortalAccount(ctx, browser) }, PortalAccount{Account: "j.smith", Access: "active"}},
		{"link check", http.MethodPost, "/v1/web/portal/link/check", `{"username":"j.smith","link":"7KQ4-M2XD-9TPA"}`, `{"notice":2,"code":true}`,
			func(c *Client) (any, error) { return c.PortalLinkCheck(ctx, browser, "j.smith", "7KQ4-M2XD-9TPA") }, PortalLink{Notice: 2, Code: true}},
		{"link notice", http.MethodPost, "/v1/web/portal/link/notice", `{"username":"j.smith","link":"7KQ4-M2XD-9TPA","version":2,"purpose":"password"}`, "",
			func(c *Client) (any, error) {
				return nil, c.PortalLinkNotice(ctx, browser, LinkPassword, "j.smith", "7KQ4-M2XD-9TPA", 2)
			}, nil},
		{"totp link check", http.MethodPost, "/v1/web/portal/totp-link/check", `{"username":"j.smith","link":"7KQ4-M2XD-9TPA"}`, `{"notice":2}`,
			func(c *Client) (any, error) {
				return c.PortalTOTPLinkCheck(ctx, browser, "j.smith", "7KQ4-M2XD-9TPA")
			}, PortalLink{Notice: 2}},
		{"totp link start", http.MethodPost, "/v1/web/portal/totp-link/start", `{"username":"j.smith","link":"7KQ4-M2XD-9TPA","password":"example password 1"}`,
			`{"account":"j.smith","secret":"KVKFKRCPNZQUYMLX","uri":"otpauth://totp/x"}`,
			func(c *Client) (any, error) {
				return c.PortalTOTPLinkStart(ctx, browser, "j.smith", "7KQ4-M2XD-9TPA", "example password 1")
			}, Enrolment{Account: "j.smith", Secret: "KVKFKRCPNZQUYMLX", URI: "otpauth://totp/x"}},
		{"totp link confirm", http.MethodPost, "/v1/web/portal/totp-link/confirm", `{"username":"j.smith","link":"7KQ4-M2XD-9TPA","code":"123456"}`, "",
			func(c *Client) (any, error) {
				return nil, c.PortalTOTPLinkConfirm(ctx, browser, "j.smith", "7KQ4-M2XD-9TPA", "123456")
			}, nil},
		{"notice", http.MethodGet, "/v1/web/portal/notice?lang=uk", "",
			`{"version":2,"published":"2026-12-10T11:00:00Z","doc":{"lang":"uk","sections":[{"id":"who","heading":"Хто обробляє","blocks":[{"para":[{"text":"Example Org. "},{"text":"privacy@example.org","code":true}]}]}]}}`,
			func(c *Client) (any, error) { return c.PortalNotice(ctx, browser, "uk") },
			Notice{Version: 2, Published: at, Doc: NoticeDoc{Lang: "uk", Sections: []NoticeSection{{ID: "who", Heading: "Хто обробляє",
				Blocks: []NoticeBlock{{Para: []NoticeRun{{Text: "Example Org. "}, {Text: "privacy@example.org", Code: true}}}}}}}}},
		{"notice ack", http.MethodPost, "/v1/web/portal/notice", `{"version":2}`, `{"account":"j.smith","step":"set_password","required":true,"expires":"2026-12-10T11:00:00Z"}`,
			func(c *Client) (any, error) { return c.PortalNoticeAck(ctx, browser, 2) },
			PortalSession{Account: "j.smith", Step: StepSetPassword, Required: true, Expires: at}},
		{"link password", http.MethodPost, "/v1/web/portal/link/password", `{"username":"j.smith","link":"7KQ4-M2XD-9TPA","password":"example password 2","code":"123456"}`, "",
			func(c *Client) (any, error) {
				return nil, c.PortalLinkPassword(ctx, browser, "j.smith", "7KQ4-M2XD-9TPA", "example password 2", "123456")
			}, nil},
		{"set password", http.MethodPost, "/v1/web/portal/password/set", `{"password":"example password 2"}`, "",
			func(c *Client) (any, error) {
				return nil, c.PortalSetPassword(ctx, browser, "", "example password 2")
			}, nil},
		{"set the first password", http.MethodPost, "/v1/web/portal/password/set", `{"current":"example password 1","password":"example password 2"}`, "",
			func(c *Client) (any, error) {
				return nil, c.PortalSetPassword(ctx, browser, "example password 1", "example password 2")
			}, nil},
		{"change password", http.MethodPost, "/v1/web/portal/password/change", `{"current":"example password 1","code":"123456","password":"example password 2"}`, "",
			func(c *Client) (any, error) {
				return nil, c.PortalChangePassword(ctx, browser, "example password 1", "123456", "example password 2")
			}, nil},
		{"2FA start", http.MethodPost, "/v1/web/portal/totp/start", `{}`, `{"account":"j.smith","secret":"JBSWY3DPEHPK3PXP","uri":"otpauth://totp/x"}`,
			func(c *Client) (any, error) { return c.PortalTOTPStart(ctx, browser) },
			Enrolment{Account: "j.smith", Secret: "JBSWY3DPEHPK3PXP", URI: "otpauth://totp/x"}},
		{"2FA confirm", http.MethodPost, "/v1/web/portal/totp/confirm", `{"password":"example password 1","code":"123456"}`, "",
			func(c *Client) (any, error) {
				return nil, c.PortalTOTPConfirm(ctx, browser, "example password 1", "123456")
			}, nil},
		{"connecting 2FA at the sign-in, start", http.MethodPost, "/v1/web/portal/login/totp/start", `{}`, `{"account":"j.smith","secret":"KVKFKRCPNZQUYMLX","uri":"otpauth://totp/x"}`,
			func(c *Client) (any, error) { return c.PortalEnrolStart(ctx, browser) },
			Enrolment{Account: "j.smith", Secret: "KVKFKRCPNZQUYMLX", URI: "otpauth://totp/x"}},
		{"connecting 2FA at the sign-in, confirm", http.MethodPost, "/v1/web/portal/login/totp/confirm", `{"code":"123456"}`, "",
			func(c *Client) (any, error) { return nil, c.PortalEnrolConfirm(ctx, browser, "123456") }, nil},
		{"account, own entry", http.MethodGet, "/v1/web/portal/account", "",
			`{"account":"o.koval","access":"active","totp":true,"directory":{"name":"Olena Koval","version":7,"keys":true,` +
				`"ssh_keys":[{"type":"ssh-ed25519","comment":"olena@laptop","fingerprint":"SHA256:Zk3u","added":"2026-12-10T11:00:00Z"}],` +
				`"fields":[{"name":"room","labels":{"en":"Room","uk":"Кімната"},"type":"string","multi":false,"required":false,"max_length":16,"values":["214"]}]}}`,
			func(c *Client) (any, error) { return c.PortalAccount(ctx, browser) },
			PortalAccount{Account: "o.koval", Access: "active", TOTP: true, Directory: &PortalDirectory{Name: "Olena Koval", Version: 7, Keys: true,
				SSHKeys: []DirSSHKey{{Type: "ssh-ed25519", Comment: "olena@laptop", Fingerprint: "SHA256:Zk3u", Added: &at}},
				Fields:  []PortalField{{Name: "room", Labels: DirLabels{EN: "Room", UK: "Кімната"}, Type: "string", MaxLength: 16, Values: []string{"214"}}}}}},
		{"app generate", http.MethodPost, "/v1/web/portal/app-passwords/generate", `{"profile":"chat","current":"example password 1","code":"123456","challenge":"example-challenge","signature":"example-signature"}`,
			`{"password":"example generated 1"}`,
			func(c *Client) (any, error) {
				return c.PortalAppGenerate(ctx, browser, "chat", "example password 1", "123456", ActionProof{Challenge: "example-challenge", Signature: "example-signature"})
			}, "example generated 1"},
		{"app set", http.MethodPost, "/v1/web/portal/app-passwords/set",
			`{"profile":"mail","current":"example password 1","code":"","password":"example password 3","challenge":"","signature":""}`, "",
			func(c *Client) (any, error) {
				return nil, c.PortalAppSet(ctx, browser, "mail", "example password 1", "", "example password 3", ActionProof{})
			}, nil},
		{"app revoke", http.MethodPost, "/v1/web/portal/app-passwords/revoke", `{"profile":"chat","current":"example password 1","code":"123456"}`, "",
			func(c *Client) (any, error) {
				return nil, c.PortalAppRevoke(ctx, browser, "chat", "example password 1", "123456")
			}, nil},
		{"session end", http.MethodPost, "/v1/web/portal/sessions/end", `{"session":"example-mark","current":"example password 1","code":"123456"}`, "",
			func(c *Client) (any, error) {
				return nil, c.PortalSessionsEnd(ctx, browser, "example-mark", "example password 1", "123456")
			}, nil},
		{"other sessions end", http.MethodPost, "/v1/web/portal/sessions/end", `{"others":true,"current":"example password 1"}`, "",
			func(c *Client) (any, error) {
				return nil, c.PortalSessionsEnd(ctx, browser, "", "example password 1", "")
			}, nil},
		{"account, sessions", http.MethodGet, "/v1/web/portal/account", "",
			`{"account":"j.smith","access":"active","totp":false,"sessions":[{"current":true,"address":"192.0.2.10","browser":"firefox","system":"linux","created":"2026-12-10T11:00:00Z","seen":"2026-12-10T11:00:00Z"},{"id":"example-mark","address":"198.51.100.7","browser":"chrome","system":"android","created":"2026-12-10T11:00:00Z","seen":"2026-12-10T11:00:00Z"}]}`,
			func(c *Client) (any, error) { return c.PortalAccount(ctx, browser) },
			PortalAccount{Account: "j.smith", Access: "active", Sessions: []OpenSession{
				{Current: true, Address: "192.0.2.10", Browser: "firefox", System: "linux", Created: at, Seen: at},
				{ID: "example-mark", Address: "198.51.100.7", Browser: "chrome", System: "android", Created: at, Seen: at}}}},
		{"account, apps", http.MethodGet, "/v1/web/portal/account", "",
			`{"account":"j.smith","access":"active","totp":true,"app_passwords":[{"profile":"chat","title":"Team chat","mode":"generated","set":"2026-12-10T11:00:00Z"},{"profile":"mail","title":"Mail","mode":"own"}]}`,
			func(c *Client) (any, error) { return c.PortalAccount(ctx, browser) },
			PortalAccount{Account: "j.smith", Access: "active", TOTP: true, AppPasswords: []PortalAppPassword{
				{Profile: "chat", Title: "Team chat", Mode: AppGenerated, Set: &at}, {Profile: "mail", Title: "Mail", Mode: AppOwn}}}},
		{"key add", http.MethodPost, "/v1/web/portal/keys", `{"key":"ssh-ed25519 AAAA olena@laptop","password":"example password 1","code":"123456"}`, "",
			func(c *Client) (any, error) {
				return nil, c.PortalKeyAdd(ctx, browser, "ssh-ed25519 AAAA olena@laptop", "example password 1", "123456")
			}, nil},
		{"key remove", http.MethodPost, "/v1/web/portal/keys/remove", `{"fingerprint":"SHA256:Zk3u","password":"example password 1","code":""}`, "",
			func(c *Client) (any, error) {
				return nil, c.PortalKeyRemove(ctx, browser, "SHA256:Zk3u", "example password 1", "")
			}, nil},
		{"details", http.MethodPost, "/v1/web/portal/details", `{"fields":{"room":["214"]},"version":7,"password":"example password 1","code":"123456"}`, "",
			func(c *Client) (any, error) {
				return nil, c.PortalDetails(ctx, browser, map[string][]string{"room": {"214"}}, 7, "example password 1", "123456")
			}, nil},
	}
	for _, tc := range cases {
		var method, path, body, sess string
		_, c := serve(t, func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			method, path, body, sess = r.Method, r.URL.RequestURI(), string(b), r.Header.Get("X-Aldap-Session")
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
		if method != tc.method || path != tc.path || body != tc.body || sess != "sess" {
			t.Errorf("%s: %s %s %s (session %q)", tc.name, method, path, body, sess)
		}
		if tc.out != nil && !reflect.DeepEqual(out, tc.out) {
			t.Errorf("%s: answer %+v, want %+v", tc.name, out, tc.out)
		}
	}
}

// TestClient_PortalRefusals: a refusal of the core reaches the caller
// as its sentinel error, and a refused password names its rules.
func TestClient_PortalRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cases := []struct {
		status int
		answer string
		want   error
		rules  []string
	}{
		{http.StatusUnauthorized, `{"error":"invalid credentials","code":"invalid_credentials"}`, ErrCredentials, nil},
		{http.StatusForbidden, `{"error":"invalid link","code":"invalid_link"}`, ErrLink, nil},
		{http.StatusForbidden, `{"error":"wrong step","code":"wrong_step"}`, ErrForbidden, nil},
		{http.StatusForbidden, `{"error":"invalid code","code":"invalid_code"}`, ErrCode, nil},
		{http.StatusBadRequest, `{"error":"the password policy refuses the password","code":"policy","rules":["min_length","require_digit"]}`, ErrPolicy,
			[]string{RuleMinLength, RuleDigit}},
		{http.StatusBadRequest, `{"error":"the password policy refuses the password","code":"policy"}`, ErrPolicy, nil},
		{http.StatusServiceUnavailable, `{"error":"the password storage is locked","code":"store_locked"}`, ErrStoreLocked, nil},
		{http.StatusServiceUnavailable, `{"error":"the user page works in the vault mode","code":"unavailable"}`, ErrUnavailable, nil},
	}
	for _, tc := range cases {
		_, c := serve(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = io.WriteString(w, tc.answer)
		})
		calls := map[string]func() error{
			"info": func() error { _, err := c.PortalInfo(ctx, browser); return err },
			"login": func() error {
				_, err := c.PortalLogin(ctx, browser, "j.smith", "example password 1", "", "")
				return err
			},
			"challenge":  func() error { _, err := c.PortalChallenge(ctx, browser); return err },
			"code":       func() error { _, err := c.PortalCode(ctx, browser, "123456"); return err },
			"session":    func() error { _, err := c.PortalSession(ctx, browser); return err },
			"logout":     func() error { return c.PortalLogout(ctx, browser) },
			"account":    func() error { _, err := c.PortalAccount(ctx, browser); return err },
			"link check": func() error { _, err := c.PortalLinkCheck(ctx, browser, "j.smith", "7KQ4-M2XD-9TPA"); return err },
			"link password": func() error {
				return c.PortalLinkPassword(ctx, browser, "j.smith", "7KQ4-M2XD-9TPA", "example password 2", "")
			},
			"set password": func() error { return c.PortalSetPassword(ctx, browser, "", "example password 2") },
			"change password": func() error {
				return c.PortalChangePassword(ctx, browser, "example password 1", "", "example password 2")
			},
			"2FA start":   func() error { _, err := c.PortalTOTPStart(ctx, browser); return err },
			"2FA confirm": func() error { return c.PortalTOTPConfirm(ctx, browser, "example password 1", "123456") },
		}
		for name, call := range calls {
			err := call()
			if !errors.Is(err, tc.want) {
				t.Errorf("%s, %s: %v", name, tc.answer, err)
				continue
			}
			var ce *Error
			if !errors.As(err, &ce) || !reflect.DeepEqual(ce.Rules, tc.rules) {
				t.Errorf("%s, %s: rules %v", name, tc.answer, ce)
			}
		}
	}
}
