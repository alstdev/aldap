package core

import (
	"context"
	"errors"
	"io"
	"net/http"
	"reflect"
	"testing"
)

// TestClient_ConsoleAppCalls: every call of the applications of the
// console goes to its address with its body, and the answer reaches the
// caller (SPEC §32.11).
func TestClient_ConsoleAppCalls(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	req := AppRequest{Title: "Helpdesk", Listen: ":6640", Base: "ou=people,dc=example,dc=org", Group: "helpdesk",
		Attrs: []string{"uid", "mail"}, SecondFactor: true, BindDN: "cn=helpdesk-reader",
		DataLocation: "JP", TransferBasis: "DPA 7"}
	reqBody := `{"title":"Helpdesk","listen":":6640","base":"ou=people,dc=example,dc=org","group":"helpdesk","filter":"",` +
		`"attrs":["uid","mail"],"second_factor":true,"bind_dn":"cn=helpdesk-reader","data_location":"JP","transfer_basis":"DPA 7"}`
	newReq := req
	newReq.Name = "help desk"
	title, group, off, place := "Wiki", "wiki-editors", false, "DE"
	app := `{"name":"help desk","mode":"vault","transport":"ldap","listen":[":6640"],"virtual_base":"dc=example,dc=org",` +
		`"bases":["ou=people,dc=example,dc=org"],"cache":"off","auth":"upstream","second_factor":"required",` +
		`"logins_today":0,"origin":"console","editable":true}`
	wantApp := App{Name: "help desk", Mode: "vault", Transport: "ldap", Listen: []string{":6640"}, VirtualBase: "dc=example,dc=org",
		Bases: []string{"ou=people,dc=example,dc=org"}, Cache: "off", Auth: "upstream", SecondFactor: "required",
		Origin: AppFromConsole, Editable: true}
	password := `{"name":"help desk","bind_dn":"cn=helpdesk-reader","password":"example technical password"}`
	wantPassword := AppPassword{Name: "help desk", BindDN: "cn=helpdesk-reader", Password: "example technical password"}
	cases := []struct {
		name         string
		method, path string
		body, answer string
		call         func(c *Client) (any, error)
		out          any
	}{
		{"form", http.MethodGet, "/v1/web/admin/console/app-form", "", `{"listen":[":6640",":6641"],"totp":true,"place":true}`,
			func(c *Client) (any, error) { return c.AdminAppForm(ctx, browser) },
			AppForm{Listen: []string{":6640", ":6641"}, TOTP: true, Place: true}},
		{"create", http.MethodPost, "/v1/web/admin/apps", `{"name":"help desk",` + reqBody[1:], password,
			func(c *Client) (any, error) { return c.AdminAppCreate(ctx, browser, newReq) }, wantPassword},
		{"update", http.MethodPut, "/v1/web/admin/apps/help%20desk", reqBody, app,
			func(c *Client) (any, error) { return c.AdminAppUpdate(ctx, browser, "help desk", req) }, wantApp},
		{"edit", http.MethodPut, "/v1/web/admin/apps/wiki/console", `{"title":"Wiki","group":"wiki-editors","second_factor":false,"data_location":"DE"}`, app,
			func(c *Client) (any, error) {
				return c.AdminAppEdit(ctx, browser, "wiki", AppValues{Title: &title, Group: &group, SecondFactor: &off, DataLocation: &place})
			}, wantApp},
		{"edit back to the file", http.MethodPut, "/v1/web/admin/apps/wiki/console", `{}`, app,
			func(c *Client) (any, error) { return c.AdminAppEdit(ctx, browser, "wiki", AppValues{}) }, wantApp},
		{"delete", http.MethodDelete, "/v1/web/admin/apps/help%20desk", "", "",
			func(c *Client) (any, error) { return nil, c.AdminAppDelete(ctx, browser, "help desk") }, nil},
		{"password", http.MethodPost, "/v1/web/admin/apps/help%20desk/password", "", password,
			func(c *Client) (any, error) { return c.AdminAppPassword(ctx, browser, "help desk") }, wantPassword},
		{"export", http.MethodGet, "/v1/web/admin/apps/help%20desk/toml", "", `{"name":"help desk","toml":"[profile.\"help desk\"]\n"}`,
			func(c *Client) (any, error) { return c.AdminAppExport(ctx, browser, "help desk") },
			AppExport{Name: "help desk", TOML: "[profile.\"help desk\"]\n"}},
		{"notice close", http.MethodPost, "/v1/web/admin/console/notice/close", `{"fingerprint":"5f2c"}`, "",
			func(c *Client) (any, error) { return nil, c.AdminNoticeClose(ctx, browser, "5f2c") }, nil},
		{"notice reset", http.MethodPost, "/v1/web/admin/console/notice/reset", `{"fingerprint":"5f2c"}`, "",
			func(c *Client) (any, error) { return nil, c.AdminNoticeReset(ctx, browser, "5f2c") }, nil},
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

// TestClient_ConsoleAppRefusals: the refusals of the applications of the
// console reach the caller as their sentinels, with the refused field.
func TestClient_ConsoleAppRefusals(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		status int
		answer string
		want   error
		field  string
	}{
		{"not allowed", http.StatusForbidden, `{"error":"x","code":"not_allowed"}`, ErrNotAllowed, ""},
		{"step-up", http.StatusForbidden, `{"error":"x","code":"step_up_required"}`, ErrStepUp, ""},
		{"field", http.StatusBadRequest, `{"error":"x","code":"invalid","field":"listen"}`, ErrInvalid, "listen"},
		{"name taken", http.StatusConflict, `{"error":"x","code":"exists","field":"name"}`, ErrConflict, "name"},
		{"not found", http.StatusNotFound, `{"error":"x","code":"not_found"}`, ErrNotFound, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, c := serve(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.answer)
			})
			_, err := c.AdminAppCreate(context.Background(), browser, AppRequest{Name: "helpdesk"})
			if !errors.Is(err, tc.want) {
				t.Fatalf("refusal: %v, want %v", err, tc.want)
			}
			var e *Error
			if !errors.As(err, &e) || e.Field != tc.field {
				t.Fatalf("field of the refusal: %+v, want %q", e, tc.field)
			}
		})
	}
}

// TestConsoleInfo_MayEdit: only a group the configuration file names may
// be changed; without the information nothing may.
func TestConsoleInfo_MayEdit(t *testing.T) {
	t.Parallel()
	var none *ConsoleInfo
	info := &ConsoleInfo{Groups: []string{GroupPortal, GroupPrivacy}}
	cases := []struct {
		name  string
		info  *ConsoleInfo
		group string
		want  bool
	}{
		{"no information", none, GroupPortal, false},
		{"no groups", &ConsoleInfo{}, GroupPortal, false},
		{"named", info, GroupPrivacy, true},
		{"not named", info, GroupPolicy, false},
		{"empty group", info, "", false},
	}
	for _, tc := range cases {
		if got := tc.info.MayEdit(tc.group); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}
