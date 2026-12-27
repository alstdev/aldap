package main

// The rights of the console in server.mode = standalone (SPEC §21.1, §25.8):
// who has a role is changed by an administrator only.

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/directory"
	"aldap/internal/events"
	"aldap/internal/webapi"
)

// audit38Own is a panel over a standalone core with people, a moved source on
// 127.0.0.1 and an account of every role: vera viewer, oleg operator, ann
// admin.
func audit38Own(t *testing.T) (*panelRun, map[string]string) {
	t.Helper()
	dc := sourceFixture(t)
	clk := &webClock{t: time.Now().UTC().Truncate(time.Second)}
	orig := vaultClock
	vaultClock = clk.now
	t.Cleanup(func() { vaultClock = orig })
	text, tokenFile, sec := webTOML(t, freePort(t))
	caDir, port := filepath.Join(t.TempDir(), "ca"), freePort(t)
	t.Setenv("ALDAP_TEST_CLIENT_PW", clientPassword)
	body := fmt.Sprintf(`
[server]
mode = "standalone"
log_level = "debug"
log_format = "json"
shutdown_timeout = "2s"
ipc_socket = %q
[tls]
ca_dir = %q
auto_init = true
san = ["aldap.test"]
[vault.policy]
breached_check = "off"
[directory.local]
base_dn = "dc=example,dc=org"
%s
admin_group = %q
operator_group = "cn=operators,ou=groups,dc=example,dc=org"
viewer_group = "cn=viewers,ou=groups,dc=example,dc=org"
[profile.app]
data_location = "own"
listen = ["127.0.0.1:%d"]
transport = "ldaps"
virtual_base = "ou=app,dc=aldap"
bases = ["ou=people,dc=example,dc=org"]
[profile.app.client_bind]
dn = %q
password_env = "ALDAP_TEST_CLIENT_PW"
[profile.app.user_bind]
[profile.app.attrs]
allow = ["uid", "cn", "mail", "objectClass"]
%s
%s`, ipcPath(t), caDir, text, ownAdminsDN, port, tClientDN, newStoreKeys(t).fileTOML(), migrationExtra(t, dc, time.Now().Add(time.Hour)))
	path := filepath.Join(t.TempDir(), "aldap.toml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	r := runOwn(t, path, fmt.Sprintf("127.0.0.1:%d", port), caDir)
	d := r.d.state.vault.dir
	ous, err := d.OUs()
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	for _, o := range ous {
		ids[o.Name] = o.ID
	}
	kind, typ, yes := directory.KindUser, "string", true
	if _, err := d.CreateField(directory.FieldInput{Name: sptr("payAccount"), Kind: &kind, Type: &typ, Personal: &yes, Labels: &directory.Labels{EN: "Account of the pay", UK: "Рахунок"}}, "test"); err != nil {
		t.Fatal(err)
	}
	mobile := []string{"+380 00 000 0077"}
	for _, u := range []directory.UserInput{
		{UID: sptr("ann")}, {UID: sptr("oleg")}, {UID: sptr("vera")},
		{UID: sptr("eve"), GivenName: sptr("Eve"), Mail: sptr("eve.mail@example.org"), Mobile: &mobile, DateOfBirth: sptr("1990-02-03"), EmployeeNumber: sptr("emp-number"),
			Description: sptr("eve-description"), Fields: map[string][]string{"payAccount": {"pay-value"}}},
		{UID: sptr("gone"), Description: sptr("gone-description")},
	} {
		u.SN, u.Parent = sptr("Example"), sptr(ids["people"])
		got, err := d.CreateUser(u, "test")
		if err != nil {
			t.Fatalf("user %s: %v", *u.UID, err)
		}
		ids[*u.UID] = got.ID
	}
	for g, m := range map[string]string{"admins": "ann", "operators": "oleg", "viewers": "vera"} {
		members := []string{ids[m]}
		got, err := d.CreateGroup(directory.GroupInput{CN: sptr(g), Parent: sptr(ids["groups"]), Members: &members}, "test")
		if err != nil {
			t.Fatal(err)
		}
		ids[g] = got.ID
	}
	p := &panelRun{r: r, secrets: map[string][]byte{}}
	p.webRun = &webRun{b: &webBench{dc: dc, path: r.path, caDir: r.caDir, tokenFile: tokenFile, secret: sec, clk: clk, logs: r.logs}}
	p.serveWeb(t)
	waitFor(t, func() bool { a, err := p.ctl.Admins(); return err == nil && len(a) == 3 })
	return p, ids
}

// signedIn connects the 2FA of the account who and signs it in with role.
func (p *panelRun) signedIn(t *testing.T, who, role string) webapi.Login {
	t.Helper()
	p.connect2FA(t, who)
	status, l := p.signIn(t, who, consolePass(who))
	if status != http.StatusOK || l.Role != role {
		t.Fatalf("sign-in of %s: %d role %q", who, status, l.Role)
	}
	return l
}

// roleOf is the role the session has now.
func (p *panelRun) roleOf(t *testing.T, l webapi.Login) string {
	t.Helper()
	var s webapi.SessionInfo
	status, raw := p.do(t, http.MethodGet, "session", l, nil, &s)
	want(t, "session", status, raw, http.StatusOK, "")
	return s.Role
}

// TestAudit38_RolesByAdminOnly: no call of an operator changes the members
// of a role group or of a group nested in one, or an entry that has a role.
func TestAudit38_RolesByAdminOnly(t *testing.T) {
	p, ids := audit38Own(t)
	d := p.r.d.state.vault.dir
	leads := []string{}
	nested, err := d.CreateGroup(directory.GroupInput{CN: sptr("leads"), Parent: sptr(ids["groups"]), Members: &leads}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpdateGroup(ids["admins"], directory.GroupInput{AddMembers: []string{nested.ID}}, "test"); err != nil {
		t.Fatal(err)
	}
	l := p.signedIn(t, "oleg", config.RoleOperator)
	yes := true
	for _, tc := range []struct {
		name, method, path string
		body               any
	}{
		{"join the role group", http.MethodPost, "dir/users/" + ids["oleg"] + "/groups", webapi.DirMembers{Join: ids["admins"]}},
		{"add to the role group", http.MethodPost, "dir/groups/" + ids["admins"] + "/members", webapi.DirGroupMembers{Add: "oleg"}},
		{"add a group to the role group", http.MethodPost, "dir/groups/" + ids["admins"] + "/members", webapi.DirGroupMembers{Add: "operators"}},
		{"join a nested group", http.MethodPost, "dir/users/" + ids["oleg"] + "/groups", webapi.DirMembers{Join: nested.ID}},
		{"add to a nested group", http.MethodPost, "dir/groups/" + nested.ID + "/members", webapi.DirGroupMembers{Add: "eve"}},
		{"take an administrator out", http.MethodPost, "dir/users/" + ids["ann"] + "/groups", webapi.DirMembers{Leave: ids["admins"]}},
		{"empty the role group", http.MethodPost, "dir/groups/" + ids["admins"] + "/members", webapi.DirGroupMembers{Remove: ids["ann"]}},
		{"disable an administrator", http.MethodPatch, "dir/users/" + ids["ann"], directory.UserInput{Disabled: &yes}},
		{"change a viewer", http.MethodPatch, "dir/users/" + ids["vera"], directory.UserInput{Title: sptr("x")}},
		{"check a list with an administrator", http.MethodPost, "dir/bulk/check", webapi.DirBulkRequest{Action: directory.BulkDisable, IDs: []string{ids["eve"], ids["ann"]}}},
		{"disable a list with an administrator", http.MethodPost, "dir/bulk", webapi.DirBulkRequest{Action: directory.BulkDisable, IDs: []string{ids["eve"], ids["ann"]}, Confirm: "x"}},
	} {
		status, raw := p.do(t, tc.method, tc.path, l, tc.body, nil)
		want(t, tc.name, status, raw, http.StatusForbidden, "role_protected")
	}
	if got := p.roleOf(t, l); got != config.RoleOperator {
		t.Errorf("role of the session after the refusals: %s", got)
	}
	eventually(t, "the refusals are reported", func() bool {
		return len(p.events(events.AdminDenied, func(e events.Record) bool {
			return e.Data["action"] == directory.ActionConsoleRole && e.Data["by"] == "oleg"
		})) == 11
	})
	// What has nothing to do with a role stays with the operator.
	team, err := d.CreateGroup(directory.GroupInput{CN: sptr("team"), Parent: sptr(ids["groups"])}, "test")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{http.MethodPost, "dir/users/" + ids["ann"] + "/groups", webapi.DirMembers{Join: team.ID}},
		{http.MethodPost, "dir/users/" + ids["ann"] + "/groups", webapi.DirMembers{Leave: team.ID}},
		{http.MethodPatch, "dir/users/" + ids["eve"], directory.UserInput{Title: sptr("Lead")}},
	} {
		status, raw := p.do(t, tc.method, tc.path, l, tc.body, nil)
		want(t, "a change without a role", status, raw, http.StatusOK, "")
	}
	// An administrator changes the roles.
	ann := p.signedIn(t, "ann", config.RoleAdmin)
	status, raw := p.do(t, http.MethodPost, "dir/groups/"+nested.ID+"/members", ann, webapi.DirGroupMembers{Add: "eve"}, nil)
	want(t, "an administrator gives the role", status, raw, http.StatusOK, "")
}

// TestAudit38_RolesByToken: a token of the API with dir:write alone does
// not change who has a role, by any of its calls; the scope admin does.
func TestAudit38_RolesByToken(t *testing.T) {
	p, ids := audit38Own(t)
	g := p.r.d.state.vault.dir.Guarded(directory.Caller{})
	other, err := g.CreateOU(directory.OUInput{Name: sptr("other"), Parent: sptr("")}, "sync")
	if err != nil {
		t.Fatal(err)
	}
	members := []string{ids["eve"]}
	for name, change := range map[string]func() error{
		"members": func() error {
			_, err := g.UpdateGroup(ids["admins"], directory.GroupInput{AddMembers: members}, "sync")
			return err
		},
		"rename of the role group": func() error {
			_, err := g.UpdateGroup(ids["admins"], directory.GroupInput{CN: sptr("former")}, "sync")
			return err
		},
		"move of the unit of the role groups": func() error {
			_, err := g.UpdateOU(ids["groups"], directory.OUInput{Parent: sptr(other.ID)}, "sync")
			return err
		},
		"deletion of the role group": func() error { _, err := g.DeleteGroup(ids["admins"], nil, "sync"); return err },
		"deletion of an administrator": func() error {
			_, err := g.DeleteUser(ids["ann"], nil, "sync")
			return err
		},
		"mass deletion": func() error {
			_, err := g.Bulk(directory.BulkInput{Action: directory.BulkDelete, IDs: []string{ids["ann"]}}, "sync")
			return err
		},
		"import": func() error {
			return g.Batch("sync", func(tx *directory.Tx) error {
				if _, _, err := tx.UpdateUser(ids["eve"], directory.UserInput{Title: sptr("kept?")}, ""); err != nil {
					return err
				}
				_, _, _ = tx.UpdateGroup(ids["admins"], directory.GroupInput{AddMembers: members}, "")
				return nil
			})
		},
	} {
		if err := change(); !errors.Is(err, directory.ErrRole) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if u, err := p.r.d.state.vault.dir.User(ids["eve"]); err != nil || u.Title != "" {
		t.Errorf("a refused import kept a change: %q %v", u.Title, err)
	}
	if as, err := p.ctl.Admins(); err != nil || len(as) != 3 {
		t.Errorf("accounts with a role: %d %v", len(as), err)
	}
	// A role group that does not exist yet is given by its creation.
	if _, err := p.r.d.state.vault.dir.UpdateGroup(ids["viewers"], directory.GroupInput{CN: sptr("former")}, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := g.CreateGroup(directory.GroupInput{CN: sptr("viewers"), Parent: sptr(ids["groups"]), Members: &members}, "sync"); !errors.Is(err, directory.ErrRole) {
		t.Errorf("creation of a role group: %v", err)
	}
}

// TestAudit38_BirthDateByAdminOnly: only an administrator sets the date of
// birth (SPEC §25.3); the form of an operator that sends it back as it is
// saves the rest.
func TestAudit38_BirthDateByAdminOnly(t *testing.T) {
	p, ids := audit38Own(t)
	l := p.signedIn(t, "oleg", config.RoleOperator)
	for _, v := range []string{"1991-01-01", ""} {
		status, raw := p.do(t, http.MethodPatch, "dir/users/"+ids["eve"], l, directory.UserInput{DateOfBirth: &v}, nil)
		want(t, "another date "+v, status, raw, http.StatusForbidden, "role_protected")
	}
	same, title := "1990-02-03", "Lead"
	status, raw := p.do(t, http.MethodPatch, "dir/users/"+ids["eve"], l, directory.UserInput{DateOfBirth: &same, Title: &title}, nil)
	want(t, "the same date", status, raw, http.StatusOK, "")
	status, raw = p.do(t, http.MethodPost, "dir/users", l, directory.UserInput{UID: sptr("new"), SN: sptr("Example"), Parent: sptr(ids["people"]), DateOfBirth: &same}, nil)
	want(t, "a new user with a date", status, raw, http.StatusForbidden, "role_protected")
	ann := p.signedIn(t, "ann", config.RoleAdmin)
	status, raw = p.do(t, http.MethodPatch, "dir/users/"+ids["eve"], ann, directory.UserInput{DateOfBirth: sptr("1991-01-01")}, nil)
	want(t, "an administrator", status, raw, http.StatusOK, "")
}

// TestAudit38_RoleRefusalRecorded: a call refused because of the role is
// an event and a line of the log.
func TestAudit38_RoleRefusalRecorded(t *testing.T) {
	p, _ := audit38Own(t)
	l := p.signedIn(t, "oleg", config.RoleOperator)
	status, raw := p.do(t, http.MethodGet, "privacy/requests", l, nil, nil)
	want(t, "a call of the role admin", status, raw, http.StatusForbidden, "forbidden")
	eventually(t, "the refusal is reported", func() bool {
		return len(p.events(events.AdminDenied, func(e events.Record) bool {
			return e.Data["action"] == "GET privacy/requests" && e.Data["by"] == "oleg" && e.Data["role"] == config.RoleOperator && e.ClientIP == tBrowserAddr
		})) == 1
	})
}
