package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/directory"
	"aldap/internal/events/schematest"
	"aldap/internal/secret"
	"aldap/internal/webapi"
)

const (
	ownVirtualUsers = "ou=users,ou=app,dc=aldap"
	ownStaffDN      = "cn=staff,ou=groups,dc=example,dc=org"
	ownAdminsDN     = "cn=admins,ou=groups,dc=example,dc=org"
	annOwn          = "S3CR3T-own-Passw0rd-n81"
)

// startOwnApp starts server.mode = standalone with the profile "app" over
// the own directory and the role group admins in [web.admin].
func startOwnApp(t *testing.T) *running {
	t.Helper()
	return startOwnAppAllow(t, []string{"uid", "cn", "mail", "memberOf", "objectClass"})
}

// startOwnAppAllow is startOwnApp with the attrs.allow of the profile.
func startOwnAppAllow(t *testing.T, allow []string) *running {
	t.Helper()
	return startOwnAppWith(t, allow, "")
}

// startOwnAppWith is startOwnAppAllow with extra TOML at the end.
func startOwnAppWith(t *testing.T, allow []string, extra string) *running {
	t.Helper()
	k := newStoreKeys(t)
	port := freePort(t)
	caDir := filepath.Join(t.TempDir(), "ca")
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

[web.admin]
admin_group = %q

[profile.app]
data_location = "own"
listen = ["127.0.0.1:%d"]
transport = "ldaps"
virtual_base = "ou=app,dc=aldap"
bases = ["ou=people,dc=example,dc=org"]
nested_groups = true
[profile.app.client_bind]
dn = %q
password_env = "ALDAP_TEST_CLIENT_PW"
[profile.app.user_bind]
[profile.app.attrs]
allow = [%s]
[profile.app.groups.everyone]
members.ad_groups = [%q]
%s
%s`, ipcPath(t), caDir, ownAdminsDN, port, tClientDN, tomlList(allow), ownStaffDN, k.fileTOML(), extra)
	path := filepath.Join(t.TempDir(), "aldap.toml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return runOwn(t, path, fmt.Sprintf("127.0.0.1:%d", port), caDir)
}

// runOwn starts the daemon of path.
func runOwn(t *testing.T, path, addr, caDir string) *running {
	t.Helper()
	logs := &safeBuffer{}
	d, err := loadDaemon(path, true, daemonOptions{LogOut: logs, EventsOut: logs, Secrets: secret.Default, Argon2: fastArgon, Hostname: "aldap-test"})
	if err != nil {
		t.Fatalf("loadDaemon: %v", err)
	}
	if err := d.start(context.Background()); err != nil {
		d.state.close()
		t.Fatalf("start: %v\n%s", err, logs.String())
	}
	r := &running{d: d, logs: logs, path: path, ldapsAddr: addr, caDir: caDir}
	t.Cleanup(func() { stopStandalone(r) })
	return r
}

// ownTree fills the own directory: ann and bob in staff (bob through
// team), cid disabled in team, dee past its end, eve ending soon in
// staff, ann in admins.
func ownTree(t *testing.T, r *running, eveEnds time.Time) map[string]string {
	t.Helper()
	d := r.d.state.vault.dir
	ous, err := d.OUs()
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	for _, o := range ous {
		ids[o.Name] = o.ID
	}
	yes, past, soon := true, "2026-01-01T00:00:00Z", eveEnds.UTC().Format(time.RFC3339)
	for _, u := range []directory.UserInput{
		{UID: sptr("ann"), Mail: sptr("ann@example.org")},
		{UID: sptr("bob")},
		{UID: sptr("cid"), Disabled: &yes},
		{UID: sptr("dee"), Expires: &past},
		{UID: sptr("eve"), Expires: &soon},
	} {
		u.SN, u.Parent = sptr("Example"), sptr(ids["people"])
		got, err := d.CreateUser(u, "test")
		if err != nil {
			t.Fatalf("user %s: %v", *u.UID, err)
		}
		ids[*u.UID] = got.ID
	}
	group := func(cn string, members ...string) {
		t.Helper()
		g, err := d.CreateGroup(directory.GroupInput{CN: sptr(cn), Parent: sptr(ids["groups"]), Members: &members}, "test")
		if err != nil {
			t.Fatalf("group %s: %v", cn, err)
		}
		ids[cn] = g.ID
	}
	group("team", ids["bob"], ids["cid"])
	group("staff", ids["ann"], ids["team"], ids["eve"], ids["dee"])
	group("admins", ids["ann"])
	return ids
}

func ownUIDs(res *ldap.SearchResult) []string {
	out := make([]string, 0, len(res.Entries))
	for _, e := range res.Entries {
		out = append(out, e.GetAttributeValue("uid"))
	}
	slices.Sort(out)
	return out
}

func ownMembers(t *testing.T, c *ldap.Conn) []string {
	t.Helper()
	res := search(t, c, "cn=everyone,ou=groups,ou=app,dc=aldap", "(objectClass=*)", "member")
	if len(res.Entries) != 1 {
		t.Fatalf("virtual group: %d entries", len(res.Entries))
	}
	m := res.Entries[0].GetAttributeValues("member")
	slices.Sort(m)
	return m
}

// TestStage26b_OwnDirectoryProfile covers TESTING 104, 109, 110 and 112
// for the profiles: an application reads users, memberOf and a virtual
// group of the own directory; a change is seen at once; an account
// without access is in no answer and no group and its bind is refused
// with the reason; the end of an account takes effect by itself; every
// LDAP write is refused.
func TestStage26b_OwnDirectoryProfile(t *testing.T) {
	r := startOwnApp(t)
	ownTree(t, r, time.Now().Add(3*time.Second))
	c := r.ldaps(t)
	if err := c.Bind(tClientDN, clientPassword); err != nil {
		t.Fatalf("client bind: %v", err)
	}
	// The changes above returned after the copy was synced: no wait.
	if got := ownUIDs(search(t, c, ownVirtualUsers, "(objectClass=*)", "uid")); !slices.Equal(got, []string{"ann", "bob", "eve"}) {
		t.Fatalf("users = %v, want ann, bob, eve (cid is disabled, dee has ended)", got)
	}
	res := search(t, c, ownVirtualUsers, "(uid=ann)", "memberOf", "mail")
	if len(res.Entries) != 1 || res.Entries[0].DN != "cn=ann,"+ownVirtualUsers || res.Entries[0].GetAttributeValue("mail") != "ann@example.org" {
		t.Fatalf("ann = %+v", res.Entries)
	}
	if got := res.Entries[0].GetAttributeValues("memberOf"); !slices.Equal(got, []string{"cn=everyone,ou=groups,ou=app,dc=aldap"}) {
		t.Errorf("memberOf of ann = %v, want the virtual group", got)
	}
	want := []string{"cn=ann," + ownVirtualUsers, "cn=bob," + ownVirtualUsers, "cn=eve," + ownVirtualUsers}
	if got := ownMembers(t, c); !slices.Equal(got, want) {
		t.Errorf("members = %v, want %v", got, want)
	}
	for _, f := range []string{"(uid=cid)", "(uid=dee)"} {
		if n := len(search(t, c, ownVirtualUsers, f).Entries); n != 0 {
			t.Errorf("%s: %d entries", f, n)
		}
	}

	// Own passwords: every form of the name; the refused accounts give
	// their reason in the event.
	for _, name := range []string{"ann", "cid", "dee"} {
		r.setOwnPassword(t, name, annOwn)
	}
	for _, name := range []string{"ann", "ANN", "ann@example.org", "cn=ann," + ownVirtualUsers} {
		if err := r.userBind(t, name, annOwn); err != nil {
			t.Errorf("bind %s: %v", name, err)
		}
	}
	for _, name := range []string{"cid", "dee", "nobody"} {
		if err := r.userBind(t, name, annOwn); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
			t.Errorf("bind %s: %v", name, err)
		}
	}
	for _, reason := range []string{"disabled", "expired", "unknown_account"} {
		r.wantEvent(t, "bind_fail", reason)
	}

	// A change of the directory is in the next answer: a renamed user
	// keeps its key and its own password.
	v := r.d.state.vault
	ann, err := r.d.findCopyAccount("ann")
	if err != nil {
		t.Fatal(err)
	}
	users, _, err := v.dir.Users(directory.Query{Name: "ann"})
	if err != nil || len(users) != 1 {
		t.Fatalf("ann in the directory: %v %v", users, err)
	}
	if _, err := v.dir.UpdateUser(users[0].ID, directory.UserInput{UID: sptr("anna")}, "test"); err != nil {
		t.Fatal(err)
	}
	if err := r.userBind(t, "anna", annOwn); err != nil {
		t.Errorf("bind under the new name: %v", err)
	}
	if got, err := r.d.findCopyAccount("anna"); err != nil || got.acct.Key() != ann.acct.Key() {
		t.Errorf("renamed account: %+v %v (key %s)", got, err, ann.acct.Key())
	}

	// The end of eve takes her out of the group without a change.
	eventually(t, "eve leaves the group at her end", func() bool {
		return !slices.Contains(ownMembers(t, c), "cn=eve,"+ownVirtualUsers)
	})

	// A restart of the core loses nothing (TESTING 110).
	r.d.state.bus.Flush()
	first := r.logs.String()
	stopStandalone(r)
	r = runOwn(t, r.path, r.ldapsAddr, r.caDir)
	ctl := r.controller()
	waitFor(t, func() bool { return copySynced(ctl, "app") }) // searches get «unavailable» until then
	c = r.ldaps(t)
	if err := c.Bind(tClientDN, clientPassword); err != nil {
		t.Fatalf("client bind after a restart: %v", err)
	}
	eventually(t, "the copy after a restart", func() bool {
		return slices.Equal(ownUIDs(search(t, c, ownVirtualUsers, "(objectClass=*)", "uid")), []string{"anna", "bob"})
	})
	if err := r.userBind(t, "anna", annOwn); err != nil {
		t.Errorf("bind after a restart: %v", err)
	}

	// Writes through LDAP are refused (SPEC §25.7, rule 13).
	u := r.ldaps(t)
	if err := u.Bind("anna", annOwn); err != nil {
		t.Fatal(err)
	}
	dn := "cn=bob," + ownVirtualUsers
	add := ldap.NewAddRequest("cn=new,"+ownVirtualUsers, nil)
	add.Attribute("objectClass", []string{"inetOrgPerson"})
	mod := ldap.NewModifyRequest(dn, nil)
	mod.Replace("mail", []string{"bob@example.org"})
	for name, err := range map[string]error{
		"add":    u.Add(add),
		"modify": u.Modify(mod),
		"delete": u.Del(ldap.NewDelRequest(dn, nil)),
		"moddn":  u.ModifyDN(ldap.NewModifyDNRequest(dn, "cn=rob", true, "")),
	} {
		if ldapCode(err) != ldap.LDAPResultUnwillingToPerform {
			t.Errorf("%s: %v", name, err)
		}
	}
	r.d.state.bus.Flush()
	logs := r.logs.String()
	if n := strings.Count(logs, `"event":"op_denied"`); n < 4 {
		t.Errorf("op_denied events: %d, want 4", n)
	}
	checkAllEvents(t, first+logs)
	// TestNoSecretsInOutput for the own directory: no password in the log
	// or the events.
	for _, pw := range []string{annOwn, clientPassword} {
		if strings.Contains(first+logs, pw) {
			t.Errorf("a password is in the output")
		}
	}
}

// checkAllEvents validates every event of the output against
// docs/events.schema.json: replica_synced of a profile of the own
// directory and dir_changed among them.
func checkAllEvents(t *testing.T, logs string) {
	t.Helper()
	n := validateEvents(t, logs)
	if !strings.Contains(logs, `"event":"replica_synced"`) || !strings.Contains(logs, `"event":"dir_changed"`) || n == 0 {
		t.Errorf("events checked: %d; replica_synced and dir_changed expected", n)
	}
}

// validateEvents validates every event of the output against
// docs/events.schema.json and returns their number.
func validateEvents(t *testing.T, logs string) int {
	t.Helper()
	s, err := schematest.Load()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, line := range strings.Split(logs, "\n") {
		if !strings.Contains(line, `"schema":"aldap.event.v1"`) {
			continue
		}
		var v any
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			continue
		}
		n++
		if errs := s.Validate(v); len(errs) > 0 {
			t.Errorf("event violates the schema: %v\n%s", errs, line)
		}
	}
	return n
}

// TestStage26b_OwnDirectoryCore: the panel, the user page, the blocks and
// the administrator selection read the accounts of the whole directory;
// no transition period applies.
func TestStage26b_OwnDirectoryCore(t *testing.T) {
	r := startOwnApp(t)
	ids := ownTree(t, r, time.Now().Add(time.Hour))
	ctl := r.controller()
	ctx := context.Background()
	users, err := ctl.Users(ctx)
	if err != nil {
		t.Fatal(err)
	}
	access := map[string]string{}
	for _, u := range users {
		access[u.Account] = u.Access
		if u.Account == "ann" && (!slices.Equal(u.Profiles, []string{"app"}) || u.UPN != "ann@example.org" || u.DN != "uid=ann,ou=people,dc=example,dc=org") {
			t.Errorf("ann = %+v", u)
		}
	}
	if len(users) != 5 || access["ann"] != api.AccessOK || access["cid"] != "disabled" || access["dee"] != "expired" {
		t.Fatalf("users = %v", access)
	}
	// The administrator selection follows the group admins.
	eventually(t, "ann is an administrator", func() bool {
		adm, ok, err := r.d.state.vault.findAdmin("ann@example.org")
		return err == nil && ok && adm.Role == config.RoleAdmin && adm.Account.Key() == ownKey(t, r, "ann")
	})
	if _, err := r.d.state.vault.dir.UpdateGroup(ids["admins"], directory.GroupInput{Members: &[]string{ids["bob"]}}, "test"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the selection follows the group", func() bool {
		_, annOK, _ := r.d.state.vault.findAdmin("ann")
		_, bobOK, _ := r.d.state.vault.findAdmin("bob")
		return !annOK && bobOK
	})
	// The user page signs in with the own password by uid or mail.
	r.setOwnPassword(t, "ann", annOwn)
	for _, name := range []string{"ann", "ann@example.org"} {
		res, err := ctl.PortalSignIn(ctx, webapi.UserCredentials{Name: name, Password: annOwn})
		if err != nil || res.Reason != "" || res.User.Key != ownKey(t, r, "ann") {
			t.Errorf("page sign-in %s: %+v %v", name, res, err)
		}
	}
	if res, err := ctl.PortalSignIn(ctx, webapi.UserCredentials{Name: "cid", Password: annOwn}); err != nil || res.Reason != webapi.ReasonNoAccess {
		t.Errorf("page sign-in of a disabled account: %+v %v", res, err)
	}
	// A block names an account of the own directory.
	if _, err := ctl.BlockSet(ctx, api.BlockRequest{Account: "bob", Reason: "test"}, "test", api.BlockSourceAPI, "admin"); err != nil {
		t.Fatalf("block: %v", err)
	}
	r.setOwnPassword(t, "bob", annOwn)
	if err := r.userBind(t, "bob", annOwn); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Errorf("bind of a blocked account: %v", err)
	}
	r.wantEvent(t, "bind_fail", "blocked_local")
	c := r.ldaps(t)
	if err := c.Bind(tClientDN, clientPassword); err != nil {
		t.Fatal(err)
	}
	if n := len(search(t, c, ownVirtualUsers, "(uid=bob)").Entries); n != 0 {
		t.Errorf("a blocked account is found: %d entries", n)
	}
	if got := ownMembers(t, c); slices.Contains(got, "cn=bob,"+ownVirtualUsers) {
		t.Errorf("a blocked account is a member: %v", got)
	}
	if _, err := ctl.BlockSet(ctx, api.BlockRequest{Account: "nobody", Reason: "test"}, "test", api.BlockSourceAPI, "admin"); err == nil {
		t.Error("a block for an unknown name")
	}
	// No transition period: nothing to check a directory password against.
	until := time.Now().Add(24 * time.Hour)
	if _, err := ctl.SetTransition("app", &until, "test", ""); err == nil || !strings.Contains(err.Error(), "standalone") {
		t.Errorf("transition: %v", err)
	}
}

func sptr(s string) *string { return &s }

func ownKey(t *testing.T, r *running, name string) string {
	t.Helper()
	ca, err := r.d.findCopyAccount(name)
	if err != nil {
		t.Fatal(err)
	}
	return ca.acct.Key()
}
