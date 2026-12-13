package core

import (
	"context"
	"errors"
	"io"
	"net/http"
	"reflect"
	"testing"
)

// TestClient_DirCalls: every call of the own directory asks its own
// address of the core with its method and values, as the administrator of
// the session, and reads the answer.
func TestClient_DirCalls(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	version := int64(7)
	name, parent := "staff", "ou-1"
	uid := "o.koval"
	cases := []struct {
		name   string
		method string
		// path is the address under /v1/web/admin/ with its query.
		path   string
		body   string
		answer string
		call   func(c *Client) (any, error)
		out    any
	}{
		{"info", http.MethodGet, "dir/info", ``, `{"base_dn":"dc=example,dc=org","grace_days":30,"mass_guard":20,"posix":{"enabled":true,"primary_group":"users"}}`,
			func(c *Client) (any, error) { return c.AdminDirInfo(ctx, browser) },
			DirInfo{BaseDN: "dc=example,dc=org", GraceDays: 30, MassGuard: 20, Posix: DirPosix{Enabled: true, PrimaryGroup: "users"}}},
		{"units", http.MethodGet, "dir/ous", ``, `{"items":[{"id":"ou-1","ou":"people","entries":3}],"total":1}`,
			func(c *Client) (any, error) { return c.AdminDirOUs(ctx, browser) },
			[]DirOU{{ID: "ou-1", Name: "people", Entries: 3}}},
		{"unit create", http.MethodPost, "dir/ous", `{"ou":"staff","parent":"ou-1"}`, `{"id":"ou-2","ou":"staff"}`,
			func(c *Client) (any, error) {
				return c.AdminDirOUCreate(ctx, browser, DirOUInput{Name: &name, Parent: &parent})
			}, DirOU{ID: "ou-2", Name: "staff"}},
		{"unit update", http.MethodPatch, "dir/ous/ou-2", `{"ou":"staff","version":7}`, `{"id":"ou-2","ou":"staff","version":8}`,
			func(c *Client) (any, error) {
				return c.AdminDirOUUpdate(ctx, browser, "ou-2", DirOUInput{Name: &name, Version: &version})
			}, DirOU{ID: "ou-2", Name: "staff", Version: 8}},
		{"unit delete with a code", http.MethodPost, "dir/ous/ou-2/delete", `{"version":7,"code":"123456"}`, `{}`,
			func(c *Client) (any, error) { return nil, c.AdminDirOUDelete(ctx, browser, "ou-2", &version, "123456") }, nil},
		{"unit delete in the window", http.MethodPost, "dir/ous/ou-2/delete", `{}`, `{}`,
			func(c *Client) (any, error) { return nil, c.AdminDirOUDelete(ctx, browser, "ou-2", nil, "") }, nil},
		{"entries", http.MethodGet, "dir/entries?page=2&parent=ou-1&per_page=25&show=marked", ``, `{"items":[],"total":0}`,
			func(c *Client) (any, error) {
				return c.AdminDirEntries(ctx, browser, DirEntryQuery{Parent: "ou-1", Show: ShowMarked, Page: 2, PerPage: 25})
			}, nil},
		{"entries of the root", http.MethodGet, "dir/entries", ``, `{"items":[],"total":0}`,
			func(c *Client) (any, error) {
				return c.AdminDirEntries(ctx, browser, DirEntryQuery{Show: ShowAll, Page: 1})
			}, nil},
		{"user", http.MethodGet, "dir/users/id%2F1", ``, `{"id":"id/1","uid":"o.koval","nested":[],"primary_gid":10000}`,
			func(c *Client) (any, error) { return c.AdminDirUser(ctx, browser, "id/1") },
			DirUserCard{DirUser: DirUser{ID: "id/1", UID: "o.koval"}, Nested: []DirRef{}, PrimaryGID: 10000}},
		{"user create", http.MethodPost, "dir/users", `{"uid":"o.koval","parent":"ou-1"}`, `{"id":"u1","uid":"o.koval"}`,
			func(c *Client) (any, error) {
				return c.AdminDirUserCreate(ctx, browser, DirUserInput{UID: &uid, Parent: &parent})
			}, DirUser{ID: "u1", UID: "o.koval"}},
		{"user update", http.MethodPatch, "dir/users/u1", `{"uid":"o.koval","version":7}`, `{"id":"u1","uid":"o.koval","version":8}`,
			func(c *Client) (any, error) {
				return c.AdminDirUserUpdate(ctx, browser, "u1", DirUserInput{UID: &uid, Version: &version})
			}, DirUser{ID: "u1", UID: "o.koval", Version: 8}},
		{"user delete", http.MethodPost, "dir/users/u1/delete", `{"version":7,"code":"123456"}`, `{"id":"u1"}`,
			func(c *Client) (any, error) { return c.AdminDirUserDelete(ctx, browser, "u1", &version, "123456") },
			DirUser{ID: "u1"}},
		{"user restore", http.MethodPost, "dir/users/u1/restore", ``, `{"id":"u1"}`,
			func(c *Client) (any, error) { return c.AdminDirUserRestore(ctx, browser, "u1") }, DirUser{ID: "u1"}},
		{"join a group", http.MethodPost, "dir/users/u1/groups", `{"join":"developers"}`, `{"id":"u1"}`,
			func(c *Client) (any, error) { return c.AdminDirUserGroups(ctx, browser, "u1", "developers", "") }, DirUser{ID: "u1"}},
		{"leave a group", http.MethodPost, "dir/users/u1/groups", `{"leave":"g1"}`, `{"id":"u1"}`,
			func(c *Client) (any, error) { return c.AdminDirUserGroups(ctx, browser, "u1", "", "g1") }, DirUser{ID: "u1"}},
		{"bulk check", http.MethodPost, "dir/bulk/check", `{"action":"delete","ids":["u1","u2"]}`,
			`{"action":"delete","users":[{"id":"u1","uid":"a"}],"unchanged":[{"id":"u2","uid":"b"}],"confirm":"c1"}`,
			func(c *Client) (any, error) {
				return c.AdminDirBulkCheck(ctx, browser, BulkDelete, []string{"u1", "u2"})
			}, DirBulkCheck{Action: "delete", Users: []DirBulkUser{{ID: "u1", UID: "a"}}, Unchanged: []DirBulkUser{{ID: "u2", UID: "b"}}, Confirm: "c1"}},
		{"bulk", http.MethodPost, "dir/bulk", `{"action":"disable","ids":["u1"],"confirm":"c1","code":"123456"}`,
			`{"action":"disable","changed":[{"id":"u1","kind":"user","dn":"uid=a"}],"unchanged":[]}`,
			func(c *Client) (any, error) {
				return c.AdminDirBulk(ctx, browser, BulkDisable, []string{"u1"}, "c1", "123456")
			}, DirBulkResult{Action: "disable", Changed: []DirRef{{ID: "u1", Kind: "user", DN: "uid=a"}}, Unchanged: []DirRef{}}},
		{"groups by text", http.MethodGet, "dir/groups?page=2&per_page=25&q=dev+ops&show=marked", ``,
			`{"items":[{"id":"g1","cn":"developers","users":12,"groups":1}],"counts":{"all":16,"marked":1},"total":1,"page":2,"per_page":25}`,
			func(c *Client) (any, error) {
				return c.AdminDirGroups(ctx, browser, DirGroupQuery{Q: "dev ops", Show: GroupsMarked, Page: 2, PerPage: 25})
			},
			DirGroups{Items: []DirGroupItem{{ID: "g1", CN: "developers", Users: 12, Groups: 1}}, Counts: DirGroupCounts{All: 16, Marked: 1}, Total: 1, Page: 2, PerPage: 25}},
		{"group by name", http.MethodGet, "dir/groups?name=vpn-users", ``, `{"items":[],"counts":{"all":0,"marked":0},"total":0,"page":1,"per_page":50}`,
			func(c *Client) (any, error) {
				return c.AdminDirGroups(ctx, browser, DirGroupQuery{Name: "vpn-users", Show: GroupsAll})
			},
			DirGroups{Items: []DirGroupItem{}, Page: 1, PerPage: 50}},
		{"every group", http.MethodGet, "dir/groups", ``, `{"items":[],"total":0}`,
			func(c *Client) (any, error) { return c.AdminDirGroups(ctx, browser, DirGroupQuery{}) }, nil},
		{"group", http.MethodGet, "dir/groups/g1?page=3", ``, `{"id":"g1","cn":"developers","member_of":[],"members":[{"kind":"user","id":"u1","name":"o.koval","title":"Olena Koval"}],"users":1,"nested_users":4}`,
			func(c *Client) (any, error) { return c.AdminDirGroup(ctx, browser, "g1", 3) },
			DirGroupCard{ID: "g1", CN: "developers", MemberOf: []DirGroupBrief{}, Members: []DirMember{{Kind: "user", ID: "u1", Name: "o.koval", Title: "Olena Koval"}}, Users: 1, NestedUsers: 4}},
		{"group, first page", http.MethodGet, "dir/groups/g1", ``, `{"id":"g1"}`,
			func(c *Client) (any, error) { return c.AdminDirGroup(ctx, browser, "g1", 1) }, DirGroupCard{ID: "g1"}},
		{"group create", http.MethodPost, "dir/groups", `{"cn":"staff","parent":"ou-1"}`, `{"id":"g2","cn":"staff"}`,
			func(c *Client) (any, error) {
				return c.AdminDirGroupCreate(ctx, browser, DirGroupInput{CN: &name, Parent: &parent})
			}, DirGroup{ID: "g2", CN: "staff"}},
		{"group update", http.MethodPatch, "dir/groups/g2", `{"cn":"staff","version":7}`, `{"id":"g2","cn":"staff","version":8}`,
			func(c *Client) (any, error) {
				return c.AdminDirGroupUpdate(ctx, browser, "g2", DirGroupInput{CN: &name, Version: &version})
			}, DirGroup{ID: "g2", CN: "staff", Version: 8}},
		{"member add", http.MethodPost, "dir/groups/g2/members", `{"add":"o.koval"}`, `{"id":"g2"}`,
			func(c *Client) (any, error) { return c.AdminDirGroupMembers(ctx, browser, "g2", "o.koval", "") }, DirGroup{ID: "g2"}},
		{"member remove", http.MethodPost, "dir/groups/g2/members", `{"remove":"u1"}`, `{"id":"g2"}`,
			func(c *Client) (any, error) { return c.AdminDirGroupMembers(ctx, browser, "g2", "", "u1") }, DirGroup{ID: "g2"}},
		{"group delete", http.MethodPost, "dir/groups/g2/delete", `{"version":7,"code":"123456"}`, `{"id":"g2"}`,
			func(c *Client) (any, error) { return c.AdminDirGroupDelete(ctx, browser, "g2", &version, "123456") }, DirGroup{ID: "g2"}},
		{"group restore", http.MethodPost, "dir/groups/g2/restore", ``, `{"id":"g2"}`,
			func(c *Client) (any, error) { return c.AdminDirGroupRestore(ctx, browser, "g2") }, DirGroup{ID: "g2"}},
		{"field", http.MethodGet, "dir/fields/room", ``, `{"name":"room","kind":"user","labels":{"en":"Room","uk":"Кабінет"},"type":"string","entries":412}`,
			func(c *Client) (any, error) { return c.AdminDirField(ctx, browser, "room") },
			DirField{Name: "room", Kind: "user", Labels: DirLabels{EN: "Room", UK: "Кабінет"}, Type: "string", Entries: 412}},
		{"field create", http.MethodPost, "dir/fields", `{"name":"room","kind":"user","labels":{"en":"Room","uk":"Кабінет"},"type":"string","personal":true}`, `{"name":"room"}`,
			func(c *Client) (any, error) {
				return c.AdminDirFieldCreate(ctx, browser, DirFieldInput{Name: ptrTo("room"), Kind: ptrTo(DirKindUser),
					Labels: &DirLabels{EN: "Room", UK: "Кабінет"}, Type: ptrTo(FieldString), Personal: ptrTo(true)})
			}, DirField{Name: "room"}},
		{"field update", http.MethodPatch, "dir/fields/room", `{"type":"integer","confirm":412,"version":7}`, `{"name":"room","type":"integer"}`,
			func(c *Client) (any, error) {
				return c.AdminDirFieldUpdate(ctx, browser, "room", DirFieldInput{Type: ptrTo(FieldInteger), Confirm: ptrTo(412), Version: &version})
			}, DirField{Name: "room", Type: "integer"}},
		{"field delete", http.MethodPost, "dir/fields/room/delete", `{"confirm":412,"code":"123456"}`, `{"name":"room"}`,
			func(c *Client) (any, error) { return c.AdminDirFieldDelete(ctx, browser, "room", ptrTo(412), "123456") }, DirField{Name: "room"}},
		{"field delete in the window", http.MethodPost, "dir/fields/room/delete", `{}`, `{"name":"room"}`,
			func(c *Client) (any, error) { return c.AdminDirFieldDelete(ctx, browser, "room", nil, "") }, DirField{Name: "room"}},
		{"field restore", http.MethodPost, "dir/fields/room/restore", ``, `{"name":"room"}`,
			func(c *Client) (any, error) { return c.AdminDirFieldRestore(ctx, browser, "room") }, DirField{Name: "room"}},
		{"fields", http.MethodGet, "dir/fields?kind=user", ``, `{"items":[{"name":"room","kind":"user","labels":{"en":"Room","uk":"Кабінет"},"type":"string"}],"total":1}`,
			func(c *Client) (any, error) { return c.AdminDirFields(ctx, browser, DirKindUser) },
			[]DirField{{Name: "room", Kind: "user", Labels: DirLabels{EN: "Room", UK: "Кабінет"}, Type: "string"}}},
	}
	for _, tc := range cases {
		var method, path, body, session, token string
		_, c := serve(t, func(w http.ResponseWriter, r *http.Request) {
			data, _ := io.ReadAll(r.Body)
			method, path, body = r.Method, r.URL.EscapedPath(), string(data)
			if r.URL.RawQuery != "" {
				path += "?" + r.URL.RawQuery
			}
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

// TestClient_DirRefusals: a refusal of the own directory keeps the named
// field, the profiles of a unit in use and the list of a changed mass
// action, and maps the 2FA codes to their errors.
func TestClient_DirRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cases := []struct {
		name   string
		status int
		answer string
		want   error
		check  func(t *testing.T, e *Error)
	}{
		{"field", http.StatusBadRequest, `{"error":"text","code":"invalid","field":"uid"}`, ErrInvalid,
			func(t *testing.T, e *Error) {
				t.Helper()
				if e.Field != "uid" {
					t.Errorf("field = %q", e.Field)
				}
			}},
		{"in use", http.StatusConflict, `{"error":"text","code":"in_use","field":"ou","profiles":["chat","wiki"]}`, ErrConflict,
			func(t *testing.T, e *Error) {
				t.Helper()
				if !reflect.DeepEqual(e.Profiles, []string{"chat", "wiki"}) || e.Field != "ou" {
					t.Errorf("profiles = %v, field = %q", e.Profiles, e.Field)
				}
			}},
		{"list changed", http.StatusConflict, `{"error":"text","code":"confirm","check":{"action":"delete","users":[{"id":"u3","uid":"c"}],"unchanged":[],"confirm":"c2"}}`, ErrConflict,
			func(t *testing.T, e *Error) {
				t.Helper()
				want := &DirBulkCheck{Action: "delete", Users: []DirBulkUser{{ID: "u3", UID: "c"}}, Unchanged: []DirBulkUser{}, Confirm: "c2"}
				if !reflect.DeepEqual(e.Check, want) {
					t.Errorf("check = %+v", e.Check)
				}
			}},
		{"field values", http.StatusConflict, `{"error":"text","code":"confirm","count":412}`, ErrConflict,
			func(t *testing.T, e *Error) {
				t.Helper()
				if e.Count == nil || *e.Count != 412 {
					t.Errorf("count = %v", e.Count)
				}
			}},
		{"code required", http.StatusForbidden, `{"error":"text","code":"code_required"}`, ErrCodeRequired, nil},
		{"code refused", http.StatusForbidden, `{"error":"text","code":"invalid_code"}`, ErrCode, nil},
		{"role", http.StatusForbidden, `{"error":"text","code":"forbidden"}`, ErrForbidden, nil},
		{"other mode", http.StatusNotFound, `{"error":"text","code":"not_found"}`, ErrNotFound, nil},
	}
	for _, tc := range cases {
		_, c := serve(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(tc.answer))
		})
		_, err := c.AdminDirBulk(ctx, browser, BulkDelete, []string{"u1"}, "c1", "")
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
			continue
		}
		var e *Error
		if !errors.As(err, &e) {
			t.Errorf("%s: not an *Error: %v", tc.name, err)
			continue
		}
		if tc.check != nil {
			tc.check(t, e)
		}
	}
}
