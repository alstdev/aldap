package main

// Names of the own directory and the roles of the console (SPEC §21.1,
// §25.2).

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/directory"
	"aldap/internal/store"
)

// nameAlertsOf are the alerts of the names of the own directory.
func nameAlertsOf(d *daemon) []api.Alert {
	var out []api.Alert
	for _, a := range d.alerts() {
		if a.Cause == api.AlertNames {
			out = append(out, a)
		}
	}
	return out
}

// TestStage38f_LookAlikeRoleGroup: a caller without the scope admin makes no
// group or unit LDAP reads as a role group, also one that is not there yet,
// and the roles stay.
func TestStage38f_LookAlikeRoleGroup(t *testing.T) {
	p, ids := audit38Own(t)
	v := p.r.d.state.vault
	if _, err := v.dir.UpdateGroup(ids["operators"], directory.GroupInput{CN: sptr("former")}, "test"); err != nil {
		t.Fatal(err)
	}
	g := v.dir.Guarded(directory.Caller{})
	members := []string{ids["eve"]}
	for _, cn := range []string{"\uff41dmins", "admin\uff53", "admin\u017f", "operator\u017f", "\uff4fperators"} {
		if _, err := g.CreateGroup(directory.GroupInput{CN: sptr(cn), Parent: sptr(ids["groups"]), Members: &members}, "sync"); !errors.Is(err, directory.ErrInvalid) {
			t.Errorf("a group %+q: %v", cn, err)
		}
	}
	if _, err := g.CreateOU(directory.OUInput{Name: sptr("group\u017f"), Parent: sptr("")}, "sync"); !errors.Is(err, directory.ErrInvalid) {
		t.Errorf("a unit: %v", err)
	}
	// The group that is not there, under its own name, gives a role.
	if _, err := g.CreateGroup(directory.GroupInput{CN: sptr("operators"), Parent: sptr(ids["groups"]), Members: &members}, "sync"); !errors.Is(err, directory.ErrRole) {
		t.Errorf("the role group: %v", err)
	}
	as, err := p.ctl.Admins()
	if err != nil {
		t.Fatal(err)
	}
	ann := false
	for _, a := range as {
		if a.Account == "eve" {
			t.Errorf("eve has the role %q", a.Role)
		}
		ann = ann || (a.Account == "ann" && a.Role == config.RoleAdmin)
	}
	if !ann {
		t.Errorf("ann lost the role admin: %+v", as)
	}
	if got := nameAlertsOf(p.r.d); len(got) != 1 || got[0].Reason != api.NamesNoRoleGroup || got[0].Object != "cn=operators,ou=groups,dc=example,dc=org" || got[0].Since.IsZero() {
		t.Errorf("the role group that is not there: %+v", got)
	}
}

// TestStage38f_NotesAfterAReload: a role group the configuration names since
// a reload is looked for at once. A note is told once and keeps its time.
func TestStage38f_NotesAfterAReload(t *testing.T) {
	p, _ := audit38Own(t)
	v := p.r.d.state.vault
	if got := nameAlertsOf(p.r.d); got != nil {
		t.Fatalf("before: %+v", got)
	}
	next := *p.r.d.cfg
	next.Web.Admin.AdminGroup = "cn=nobody,ou=groups,dc=example,dc=org"
	v.configureDir(&next)
	got := nameAlertsOf(p.r.d)
	if len(got) != 1 || got[0].Reason != api.NamesNoRoleGroup || !strings.HasPrefix(got[0].Object, "cn=nobody,") {
		t.Fatalf("after: %+v", got)
	}

	n, start, told := &ownNotes{}, time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC), 0
	for i := range 3 {
		n.set(directory.Notes{NoGroup: []string{"cn=a"}, Unlike: []string{"x"}}, start.Add(time.Duration(i)*time.Hour), func(string, ...any) { told++ })
	}
	if told != 2 {
		t.Errorf("two notes are told %d times", told)
	}
	if as := n.alerts(); len(as) != 2 || !as[0].Since.Equal(start) || !as[1].Since.Equal(start) {
		t.Errorf("since: %+v", as)
	}
}

// TestStage38f_RoleGroupWrittenOtherwise: the role group is guarded however
// the configuration writes its DN. A look-alike of it from before gives no
// role and is named by the alert, the log and aldap check --online.
func TestStage38f_RoleGroupWrittenOtherwise(t *testing.T) {
	r := startOwnApp(t)
	d := r.d.state.vault.dir
	ids := map[string]string{}
	ous, err := d.OUs()
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range ous {
		ids[o.Name] = o.ID
	}
	for _, u := range []string{"ann", "eve", "mia"} {
		got, err := d.CreateUser(directory.UserInput{UID: sptr(u), SN: sptr("Example"), Parent: sptr(ids["people"])}, "test")
		if err != nil {
			t.Fatal(err)
		}
		ids[u] = got.ID
	}
	made := func(cn, member string) string {
		g, err := d.CreateGroup(directory.GroupInput{CN: sptr(cn), Parent: sptr(ids["groups"]), Members: &[]string{ids[member]}}, "test")
		if err != nil {
			t.Fatal(err)
		}
		return g.ID
	}
	admins, twin := made("IT admins", "ann"), made("twin", "eve")
	if got := nameAlertsOf(r.d); len(got) != 1 || got[0].Object != ownAdminsDN {
		t.Errorf("before the configuration names the group: %+v", got)
	}
	answers := func(r *running) (stop func()) {
		t.Helper()
		ln, err := new(net.ListenConfig).Listen(t.Context(), "unix", r.d.cfg.Server.IPCSocket)
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: coreIPC(t, &panelRun{r: r, ctl: r.controller()}), ReadHeaderTimeout: time.Second}
		go func() { _ = srv.Serve(ln) }()
		return func() { _ = srv.Close() }
	}
	stop := answers(r)
	online := func() string {
		var out, errs strings.Builder
		if code := runCheck([]string{"--config", r.path, "--online"}, &out, &errs); code != 0 {
			t.Errorf("aldap check --online: %d %s %s", code, out.String(), errs.String())
		}
		return out.String()
	}
	if out := online(); !strings.Contains(out, "WARN  directory.local: the role group "+ownAdminsDN+" of [web.admin] is not in the own directory") {
		t.Errorf("aldap check --online: %s", out)
	}
	// A look-alike as a directory written before could have it.
	if err := r.d.state.vault.st.DirectoryUpdate(func(tx *store.DirTx) error {
		raw, err := tx.Get(store.BucketDirEntries, twin)
		if err != nil {
			return err
		}
		var e map[string]any
		if err := json.Unmarshal(raw, &e); err != nil {
			return err
		}
		e["name"] = "IT admin\uff53"
		if raw, err = json.Marshal(e); err != nil {
			return err
		}
		return tx.Put(store.BucketDirEntries, twin, raw)
	}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(r.path)
	if err != nil {
		t.Fatal(err)
	}
	stop()
	r.d.stop()
	r.d.state.close()
	if out := online(); !strings.Contains(out, "WARN  directory.local: the names of the own directory were not checked, aldap does not answer") {
		t.Errorf("aldap check --online of a stopped server: %s", out)
	}
	body := strings.Replace(string(raw), ownAdminsDN, "cn=IT  admins,ou=groups,dc=example,dc=org", 1)
	if err := os.WriteFile(r.path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	r = restart(t, r)
	defer answers(r)()
	v := r.d.state.vault
	waitFor(t, func() bool { _, ok, err := v.findAdmin("ann"); return err == nil && ok })
	if a, ok, err := v.findAdmin("eve"); err != nil || ok {
		t.Errorf("the look-alike gives the role %q: %v", a.Role, err)
	}
	for _, id := range []string{admins, twin} {
		if _, err := v.dir.Guarded(directory.Caller{Role: "operator"}).UpdateGroup(id, directory.GroupInput{AddMembers: []string{ids["mia"]}}, "oleg"); !errors.Is(err, directory.ErrRole) {
			t.Errorf("an operator changes the group: %v", err)
		}
	}
	const named = "cn=IT admin\uff53,ou=groups,dc=example,dc=org"
	if got := nameAlertsOf(r.d); len(got) != 1 || got[0].Reason != api.NamesLookAlike || got[0].Object != named || got[0].Accounts != 1 || got[0].Since.IsZero() {
		t.Errorf("the alert: %+v", got)
	}
	if !strings.Contains(r.logs.String(), "names of the own directory hold letters LDAP reads as others") {
		t.Error("the log does not name them")
	}
	if out := online(); !strings.Contains(out, "WARN  directory.local: names of the own directory hold letters LDAP reads as others (1): ") {
		t.Errorf("aldap check --online: %s", out)
	}
	if _, err := v.dir.UpdateGroup(twin, directory.GroupInput{CN: sptr("helpers")}, "test"); err != nil {
		t.Fatal(err)
	}
	if got := nameAlertsOf(r.d); got != nil {
		t.Errorf("after the rename: %+v", got)
	}
	if out := online(); !strings.Contains(out, "OK    directory.local names:") {
		t.Errorf("aldap check --online: %s", out)
	}
}
