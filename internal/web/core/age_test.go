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

// TestClient_AgeCalls: the list of the age of passwords goes to its
// address with its filter, and the age reaches the console and the user
// page in every answer that carries it (SPEC §31.9).
func TestClient_AgeCalls(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	end := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	week := 7 * 24 * time.Hour
	const list = `{"on":true,"expiring":2,"expired":1,"passwords":[` +
		`{"account":"jdoe","kind":"main","state":"expired","date":"2027-01-02T10:00:00Z"},` +
		`{"account":"jdoe","kind":"app","profile":"mail","state":"date","date":"2027-01-02T10:00:00Z"},` +
		`{"account":"admin1","kind":"console","state":"never"}]}`
	wantList := PasswordExpiryList{On: true, Expiring: 2, Expired: 1, Passwords: []PasswordExpiry{
		{Account: "jdoe", Kind: AgeKindMain, State: AgeExpired, Date: &end},
		{Account: "jdoe", Kind: AgeKindApp, Profile: "mail", State: AgeDate, Date: &end},
		{Account: "admin1", Kind: AgeKindConsole, State: AgeNever},
	}}
	const age = `"age":{"configured_max_s":0,"configured_console_max_s":7776000,"configured_warning_s":1209600,"max_s":31536000,` +
		`"console_max_s":7776000,"warning_s":1209600,"min_max_s":86400,"max_max_s":315360000,"min_warning_s":86400,"max_warning_s":7776000}`
	wantAge := AgeSettings{ConfiguredConsoleMaxS: 7776000, ConfiguredWarningS: 1209600, MaxS: 31536000, ConsoleMaxS: 7776000, WarningS: 1209600,
		MinMaxS: 86400, MaxMaxS: 315360000, MinWarningS: 86400, MaxWarningS: 7776000}
	const link = `{"configured_s":1800,"stored_s":null,"effective_s":1800,"min_s":300,"max_s":86400}`
	const settings = `{"mode":"vault","editable":["policy"],"policy":{"configured":{"min_length":15},"effective":{"min_length":15},` +
		`"warnings":["max_age","console_max_age"],"stored":{"max_age_s":31536000},` + age + `},"link":` + link + `}`
	wantSettings := Settings{Mode: ModeVault, Editable: []string{GroupPolicy}, Policy: &PolicySettings{Configured: Policy{MinLength: 15},
		Effective: Policy{MinLength: 15}, Warnings: []string{WarningMaxAge, WarningConsoleMaxAge}, Stored: PolicyOverride{MaxAge: ptrTo(int64(31536000))}, Age: wantAge},
		Link: LinkSettings{ConfiguredS: 1800, EffectiveS: 1800, MinS: 300, MaxS: 86400}}
	main, own, noLimit := AppTakesMainOrProfile, AppOwn, int64(0)
	const console = `{"name":"mail","mode":"vault","transport":"ldap","listen":[":6636"],"virtual_base":"dc=example,dc=org","bases":[],"cache":"off",` +
		`"auth":"local","second_factor":"off","logins_today":0,"origin":"file","editable":true,"console":{"origin":"file","editable":true,"totp":true,` +
		`"passwords":true,"file":{"title":"Mail","group":"cn=mail","second_factor":false,"password":"main","app_password":"generated","app_password_max_age_s":0},` +
		`"stored":{"password":"main_or_per_profile","app_password_max_age_s":2592000}}}`
	cases := []struct {
		name         string
		method, path string
		body, answer string
		call         func(c *Client) (any, error)
		out          any
	}{
		{"list", http.MethodGet, "/v1/web/admin/passwords/expiry", "", list,
			func(c *Client) (any, error) { return c.AdminPasswordExpiry(ctx, browser, ExpiryQuery{}) }, wantList},
		{"list filtered", http.MethodGet, "/v1/web/admin/passwords/expiry?account=j+doe&kind=app&within=168h0m0s", "", `{"on":false,"expiring":0,"expired":0,"passwords":[]}`,
			func(c *Client) (any, error) {
				return c.AdminPasswordExpiry(ctx, browser, ExpiryQuery{Account: "j doe", Kind: AgeKindApp, Within: &week})
			}, PasswordExpiryList{Passwords: []PasswordExpiry{}}},
		{"overview", http.MethodGet, "/v1/web/admin/overview", "",
			`{"mode":"vault","version":"v1","upstreams":[],"replicas":[],"store":{"mode":"vault","configured":true,"state":"unlocked","blocks":0,"admins":0},` +
				`"blocks":0,"locks":0,"lock_accounts":0,"lock_addresses":0,"users":0,"guard_percent":20,"apps":[],"events":[],"warnings":[],` +
				`"key_exchange":{"post_quantum":0,"classic":0},"copy_on_refusal":false,"password_age":{"expiring":3,"expired":1}}`,
			func(c *Client) (any, error) { return c.AdminOverview(ctx, browser) },
			Overview{Mode: ModeVault, Version: "v1", Upstreams: []Upstream{}, Replicas: []Replica{}, Store: Store{Mode: ModeVault, Configured: true, State: "unlocked"},
				GuardPercent: 20, Apps: []App{}, Events: []Event{}, Warnings: []SettingWarning{}, PasswordAge: &OverviewAge{Expiring: 3, Expired: 1}}},
		{"session past its age", http.MethodGet, "/v1/web/admin/session", "",
			`{"mode":"vault","account":"admin1","kind":"directory","role":"admin","expires":"2027-01-02T10:00:00Z","step_up_required":false,"version":"v1","step":"set_password"}`,
			func(c *Client) (any, error) { return c.AdminSession(ctx, browser) },
			SessionInfo{Mode: ModeVault, Account: "admin1", Kind: KindDirectory, Role: RoleAdmin, Expires: end, Version: "v1", Step: StepSetPassword}},
		{"settings", http.MethodGet, "/v1/web/admin/settings", "", settings,
			func(c *Client) (any, error) { return c.AdminSettings(ctx, browser) }, wantSettings},
		{"settings change", http.MethodPut, "/v1/web/admin/settings", `{"policy":{"max_age_s":0,"console_max_age_s":7776000,"expire_warning_s":604800}}`, settings,
			func(c *Client) (any, error) {
				return c.AdminSettingsPut(ctx, browser, SettingsUpdate{Policy: &PolicyOverride{MaxAge: ptrTo(int64(0)), ConsoleMaxAge: ptrTo(int64(7776000)),
					ExpireWarning: ptrTo(int64(604800))}})
			}, wantSettings},
		{"application", http.MethodGet, "/v1/web/admin/apps/mail", "", console,
			func(c *Client) (any, error) {
				a, err := c.AdminApp(ctx, browser, "mail")
				return a.Console, err
			},
			AppConsole{Origin: AppFromFile, Editable: true, TOTP: true, Passwords: true,
				File: &AppValues{Title: ptrTo("Mail"), Group: ptrTo("cn=mail"), SecondFactor: ptrTo(false), Password: ptrTo(AppTakesMain),
					AppPassword: ptrTo(AppGenerated), AppPasswordMaxAgeS: ptrTo(int64(0))},
				Stored: &AppValues{Password: ptrTo(AppTakesMainOrProfile), AppPasswordMaxAgeS: ptrTo(int64(2592000))}}},
		{"application change", http.MethodPut, "/v1/web/admin/apps/mail/console",
			`{"password":"main_or_per_profile","app_password":"own","app_password_max_age_s":0}`, console,
			func(c *Client) (any, error) {
				_, err := c.AdminAppEdit(ctx, browser, "mail", AppValues{Password: &main, AppPassword: &own, AppPasswordMaxAgeS: &noLimit})
				return nil, err
			}, nil},
		{"user page session", http.MethodGet, "/v1/web/portal/session", "",
			`{"account":"jdoe","step":"set_password","required":true,"expired":true,"expires":"2027-01-02T10:00:00Z"}`,
			func(c *Client) (any, error) { return c.PortalSession(ctx, browser) },
			PortalSession{Account: "jdoe", Step: StepSetPassword, Required: true, Expired: true, Expires: end}},
		{"user page account", http.MethodGet, "/v1/web/portal/account", "",
			`{"account":"jdoe","access":"active","totp":false,"console":false,"merged":false,"password_expires":"2027-01-02T10:00:00Z","password_age":"expiring",` +
				`"app_passwords":[{"profile":"mail","title":"Mail","mode":"generated","only":true,"password_expires":"2027-01-02T10:00:00Z","age":"expired"}]}`,
			func(c *Client) (any, error) { return c.PortalAccount(ctx, browser) },
			PortalAccount{Account: "jdoe", Access: "active", PasswordExpires: &end, PasswordAge: AgeExpiring,
				AppPasswords: []PortalAppPassword{{Profile: "mail", Title: "Mail", Mode: AppGenerated, Only: true, PasswordExpires: &end, Age: AgeOver}}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var method, path, body string
			_, c := serve(t, func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				method, path, body = r.Method, r.URL.RequestURI(), string(b)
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
				t.Errorf("answer\n got %+v\nwant %+v", out, tc.out)
			}
		})
	}
}

// TestClient_AgeRefusals: the refusals of the list reach the console as
// the errors it tells apart; a call outside the step of a session past
// its age is a refusal of the role.
func TestClient_AgeRefusals(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		status int
		answer string
		want   error
	}{
		{"not vault", http.StatusConflict, `{"error":"own passwords needed","code":"not_vault"}`, ErrConflict},
		{"bad filter", http.StatusBadRequest, `{"error":"kind must be main, console or app","code":"bad_request"}`, ErrInvalid},
		{"wrong step", http.StatusForbidden, `{"error":"the session does not open this call","code":"wrong_step"}`, ErrForbidden},
		{"locked", http.StatusServiceUnavailable, `{"error":"store locked","code":"store_locked"}`, ErrStoreLocked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, c := serve(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.answer)
			})
			if _, err := c.AdminPasswordExpiry(context.Background(), browser, ExpiryQuery{}); !errors.Is(err, tc.want) {
				t.Errorf("%s: %v, want %v", tc.answer, err, tc.want)
			}
		})
	}
}
