package core

import (
	"context"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestClient_PanelCalls: every reading call of the panel asks its own
// address of the core and decodes the answer.
func TestClient_PanelCalls(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	until := time.Date(2026, 12, 10, 10, 46, 0, 0, time.UTC)
	cases := []struct {
		name string
		// want is the address of the call with its query.
		want   string
		answer string
		call   func(c *Client) (any, error)
		// out is what the call returns.
		out any
	}{
		{"users, defaults", "/v1/web/admin/users", `{"users":[],"counts":{"all":0},"total":0,"page":1,"per_page":50}`,
			func(c *Client) (any, error) { return c.AdminUsers(ctx, browser, UserQuery{}) },
			UserPage{Users: []User{}, Counts: map[string]int{FilterAll: 0}, Page: 1, PerPage: 50}},
		{"users, a query", "/v1/web/admin/users?filter=locked&page=3&per_page=25&q=o%27k%26x%3D1",
			`{"users":[{"account":"o.koval","key":"k1","dn":"CN=Olena Koval,DC=example,DC=org","profiles":["chat"],"access":"ok","blocked":false,` +
				`"own_password":true,"totp":false,"locked":true,"locked_until":"2026-12-10T10:46:00Z"}],"counts":{"all":9,"locked":1},"total":1,"page":3,"per_page":25}`,
			func(c *Client) (any, error) {
				return c.AdminUsers(ctx, browser, UserQuery{Q: "o'k&x=1", Filter: FilterLocked, Page: 3, PerPage: 25})
			},
			UserPage{Users: []User{{Account: "o.koval", Key: "k1", DN: "CN=Olena Koval,DC=example,DC=org", Profiles: []string{"chat"}, Access: AccessOK,
				OwnPassword: true, Locked: true, LockedUntil: &until}}, Counts: map[string]int{FilterAll: 9, FilterLocked: 1}, Total: 1, Page: 3, PerPage: 25}},
		{"card", "/v1/web/admin/users/CN=Olena%20Koval%2CDC=example%2CDC=org",
			`{"account":"o.koval","key":"k1","dn":"CN=Olena Koval,DC=example,DC=org","profiles":[],"access":"disabled","blocked":true,"own_password":false,` +
				`"totp":true,"locked":false,"block":{"account":"o.koval","key":"k1","reason":"r","by":"j.smith","source":"panel","created":"2026-12-10T10:46:00Z","until":null},` +
				`"locks":[],"history":[{"ts":"2026-12-10T10:46:00Z","event":"lock","failures":10}]}`,
			func(c *Client) (any, error) { return c.AdminUser(ctx, browser, "CN=Olena Koval,DC=example,DC=org") },
			UserCard{User: User{Account: "o.koval", Key: "k1", DN: "CN=Olena Koval,DC=example,DC=org", Profiles: []string{}, Access: AccessDisabled, Blocked: true, TOTP: true},
				Block: &Block{Account: "o.koval", Key: "k1", Reason: "r", By: "j.smith", Source: "panel", Created: until},
				Locks: []Lock{}, History: []Event{{TS: "2026-12-10T10:46:00Z", Event: "lock", Failures: ptrTo(10)}}}},
		{"locks", "/v1/web/admin/locks", `[{"target":"ip","key":"203.0.113.24","until":"2026-12-10T10:46:00Z","failures":0,"source":"ids","reason":"spray"}]`,
			func(c *Client) (any, error) { return c.AdminLocks(ctx, browser) },
			[]Lock{{Target: TargetIP, Key: "203.0.113.24", Until: until, Source: "ids", Reason: "spray"}}},
		{"blocks", "/v1/web/admin/blocks", `[]`,
			func(c *Client) (any, error) { return c.AdminBlocks(ctx, browser) }, []Block{}},
		{"events, defaults", "/v1/web/admin/events?tail=true", `[]`,
			func(c *Client) (any, error) { return c.AdminEvents(ctx, browser, EventQuery{}) }, EventList{Source: SourceHistory, Records: []Event{}}},
		{"events, a query", "/v1/web/admin/events?limit=200&tail=true&types=lock%2Cunlock", `[{"ts":"2026-12-10T10:46:00Z","event":"unlock","account":"o.koval"}]`,
			func(c *Client) (any, error) {
				return c.AdminEvents(ctx, browser, EventQuery{Limit: 200, Types: []string{"lock", "unlock"}})
			},
			EventList{Source: SourceHistory, Records: []Event{{TS: "2026-12-10T10:46:00Z", Event: "unlock", Account: "o.koval"}}}},
		{"sign-ins, defaults", "/v1/web/admin/sign-ins", `{"source":"buffer","records":[]}`,
			func(c *Client) (any, error) { return c.AdminSignins(ctx, browser, SigninQuery{}) },
			SigninList{Source: SourceBuffer, Records: []Event{}}},
		{"sign-ins, a query", "/v1/web/admin/sign-ins?account=o.koval&address=198.51.100.0%2F24&app=chat&limit=20&result=fail&since=2026-12-01T00%3A00%3A00Z&until=2026-12-10T00%3A00%3A00Z",
			`{"source":"history","records":[{"ts":"2026-12-10T10:46:00Z","event":"bind_fail","account":"o.koval","reason":"invalid_password"}]}`,
			func(c *Client) (any, error) {
				return c.AdminSignins(ctx, browser, SigninQuery{Account: "o.koval", Address: "198.51.100.0/24", App: "chat", Result: "fail",
					Since: "2026-12-01T00:00:00Z", Until: "2026-12-10T00:00:00Z", Limit: 20})
			},
			SigninList{Source: SourceHistory, Records: []Event{{TS: "2026-12-10T10:46:00Z", Event: "bind_fail", Account: "o.koval", Reason: "invalid_password"}}}},
		{"apps", "/v1/web/admin/apps",
			`[{"name":"chat","mode":"vault","transport":"ldaps","listen":[":6636"],"virtual_base":"dc=chat","bases":[],"cache":"replica","auth":"local","second_factor":"none","logins_today":3}]`,
			func(c *Client) (any, error) { return c.AdminApps(ctx, browser) },
			[]App{{Name: "chat", Mode: ModeVault, Transport: "ldaps", Listen: []string{":6636"}, VirtualBase: "dc=chat", Bases: []string{}, Cache: "replica",
				Auth: "local", SecondFactor: "none", LoginsToday: 3}}},
		{"accounts that wait", "/v1/web/admin/held-names",
			`[{"account":"b.brown","key":"k2","dn":"CN=Bob Brown,DC=example,DC=org","upstream":"corp","since":"2026-12-10T10:46:00Z",` +
				`"former":[{"key":"k1","account":"bob","unasked":true,"password":true,"totp":true}]}]`,
			func(c *Client) (any, error) { return c.AdminHeldNames(ctx, browser) },
			[]HeldName{{Account: "b.brown", Key: "k2", DN: "CN=Bob Brown,DC=example,DC=org", Upstream: "corp", Since: until,
				Former: []FormerEntry{{Key: "k1", Account: "bob", Unasked: true, Password: true, TOTP: true}}}}},
		{"admins", "/v1/web/admin/admins",
			`[{"account":"m.bondar","key":"k2","role":"operator","access":"ok","blocked":false,"totp":true,"totp_origin":"self",` +
				`"console_password":"2026-12-10T10:46:00Z","console_password_applies":true,` +
				`"link":{"purpose":"console","by":"j.smith","created":"2026-12-10T10:46:00Z","expires":"2026-12-10T10:46:00Z"}}]`,
			func(c *Client) (any, error) { return c.AdminAdmins(ctx, browser) },
			[]Admin{{Account: "m.bondar", Key: "k2", Role: RoleOperator, Access: AccessOK, TOTP: true, TOTPOrigin: "self", ConsolePassword: &until,
				ConsolePasswordApplies: true, Link: &LinkInfo{Purpose: "console", By: "j.smith", Created: until, Expires: until}}}},
		{"lost admins", "/v1/web/admin/admins/lost",
			`[{"account":"m.bondar","key":"k2","role":"operator","group":"CN=aldap-operators,DC=example,DC=org","state":"active","since":"2026-12-10T10:46:00Z","deletes":"2026-12-10T10:46:00Z"}]`,
			func(c *Client) (any, error) { return c.AdminLostAdmins(ctx, browser) },
			[]LostAdmin{{Account: "m.bondar", Key: "k2", Role: RoleOperator, Group: "CN=aldap-operators,DC=example,DC=org", State: "active", Since: until, Deletes: &until}}},
		{"settings", "/v1/web/admin/settings",
			`{"mode":"proxy","link":{"configured_s":1800,"stored_s":3600,"effective_s":3600,"min_s":300,"max_s":86400}}`,
			func(c *Client) (any, error) { return c.AdminSettings(ctx, browser) },
			Settings{Mode: ModeProxy, Link: LinkSettings{ConfiguredS: 1800, StoredS: ptrTo(int64(3600)), EffectiveS: 3600, MinS: 300, MaxS: 86400}}},
	}
	for _, tc := range cases {
		var method, got, session string
		_, c := serve(t, func(w http.ResponseWriter, r *http.Request) {
			method, got, session = r.Method, r.URL.EscapedPath(), r.Header.Get("X-Aldap-Session")
			if r.URL.RawQuery != "" {
				got += "?" + r.URL.RawQuery
			}
			w.Header().Set("ALDAP-Events-Source", SourceHistory)
			_, _ = w.Write([]byte(tc.answer))
		})
		out, err := tc.call(c)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if method != http.MethodGet || got != tc.want || session != browser.Session {
			t.Errorf("%s: %s %s (session %q), want GET %s", tc.name, method, got, session, tc.want)
		}
		if !reflect.DeepEqual(out, tc.out) {
			t.Errorf("%s:\n got %+v\nwant %+v", tc.name, out, tc.out)
		}
	}
}

// TestClient_PanelRefusals: a refusal of the core is an error of every
// reading call, and nothing of the answer is returned as data.
func TestClient_PanelRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	_, c := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"no store is configured","code":"no_store"}`))
	})
	calls := map[string]func() error{
		"users":   func() error { _, err := c.AdminUsers(ctx, browser, UserQuery{}); return err },
		"user":    func() error { _, err := c.AdminUser(ctx, browser, "x"); return err },
		"locks":   func() error { _, err := c.AdminLocks(ctx, browser); return err },
		"blocks":  func() error { _, err := c.AdminBlocks(ctx, browser); return err },
		"events":  func() error { _, err := c.AdminEvents(ctx, browser, EventQuery{}); return err },
		"apps":    func() error { _, err := c.AdminApps(ctx, browser); return err },
		"admins":  func() error { _, err := c.AdminAdmins(ctx, browser); return err },
		"lost":    func() error { _, err := c.AdminLostAdmins(ctx, browser); return err },
		"confirm": func() error { _, err := c.AdminConfirmLost(ctx, browser, []string{"k1"}); return err },
		"names":   func() error { _, err := c.AdminHeldNames(ctx, browser); return err },
		"decide": func() error {
			_, err := c.AdminDecideNames(ctx, browser, NameSame, []NamePair{{Key: "k2", Former: "k1"}})
			return err
		},
		"settings": func() error { _, err := c.AdminSettings(ctx, browser); return err },
	}
	for name, call := range calls {
		if err := call(); !errors.Is(err, ErrConflict) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func ptrTo[T any](v T) *T { return &v }

// TestClient_SigninExport: the export sends the selection and the code in
// the body, never the limit of a list, and returns the records; a refused
// code is ErrCode.
func TestClient_SigninExport(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var method, path, body string
	_, c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		method, path, body = r.Method, r.URL.Path, string(data)
		if strings.Contains(body, `"code":"000000"`) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"the code was not accepted","code":"invalid_code"}`))
			return
		}
		_, _ = w.Write([]byte(`{"source":"history","records":[{"ts":"2026-12-10T10:46:00Z","event":"bind_ok","account":"o.koval"}]}`))
	})
	out, err := c.AdminSigninExport(ctx, browser, SigninQuery{Account: "o.koval", Result: "ok", Limit: 5}, "123456")
	if err != nil {
		t.Fatal(err)
	}
	if method != http.MethodPost || path != "/v1/web/admin/sign-ins/export" || body != `{"account":"o.koval","result":"ok","code":"123456"}` {
		t.Errorf("request: %s %s %s", method, path, body)
	}
	if out.Source != SourceHistory || len(out.Records) != 1 || out.Records[0].Event != "bind_ok" {
		t.Errorf("answer: %+v", out)
	}
	if _, err := c.AdminSigninExport(ctx, browser, SigninQuery{}, "000000"); !errors.Is(err, ErrCode) {
		t.Errorf("a refused code: %v", err)
	}
}

// TestClient_Decisions: a decision sends the accounts by their keys in the
// body and returns what was decided.
func TestClient_Decisions(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, want, body, answer string
		call                     func(c *Client) (any, error)
		out                      any
	}{
		{"names", "/v1/web/admin/held-names", `{"as":"other","names":[{"key":"k2","former":"k1"},{"key":"k3"}]}`,
			`{"as":"other","decided":[{"account":"b.brown","key":"k2","former":"k1"}],"waiting":["k2"],"links":["k3"]}`,
			func(c *Client) (any, error) {
				return c.AdminDecideNames(context.Background(), browser, NameOther, []NamePair{{Key: "k2", Former: "k1"}, {Key: "k3"}})
			},
			NamesDecided{As: NameOther, Decided: []NameDecided{{Account: "b.brown", Key: "k2", Former: "k1"}}, Waiting: []string{"k2"}, Links: []string{"k3"}}},
		{"lost roles", "/v1/web/admin/admins/lost", `{"keys":["k1","k2"]}`, `{"confirmed":["bob"]}`,
			func(c *Client) (any, error) {
				return c.AdminConfirmLost(context.Background(), browser, []string{"k1", "k2"})
			}, []string{"bob"}},
	} {
		var method, path, body string
		_, c := serve(t, func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			method, path, body = r.Method, r.URL.Path, strings.TrimSpace(string(raw))
			_, _ = w.Write([]byte(tc.answer))
		})
		got, err := tc.call(c)
		if err != nil || method != http.MethodPost || path != tc.want || body != tc.body || !reflect.DeepEqual(got, tc.out) {
			t.Errorf("%s: %s %s %s: %+v, %v", tc.name, method, path, body, got, err)
		}
	}
}
