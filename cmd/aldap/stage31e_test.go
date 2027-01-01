package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"aldap/internal/api"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/privacy"
	"aldap/internal/store"
	"aldap/internal/webapi"

	"github.com/go-ldap/ldap/v3"
)

const (
	carolDN       = "CN=Carol Clark,OU=Office,DC=test,DC=aldap"
	frankOfficeDN = "CN=Frank Foster,OU=Office,DC=test,DC=aldap"
)

// fixtureKey is the key of an account of the fixture, read from its
// entry, so that a test checks an account the copy does not hold.
func (r *running) fixtureKey(t *testing.T, dn string) string {
	t.Helper()
	e := r.dc.Dir.Lookup(dn)
	if e == nil {
		t.Fatalf("no entry %s", dn)
	}
	a := dirstate.Account{GUID: e.First("objectGUID"), DN: dn}
	return a.Key()
}

// inCopy reports whether a copy of the running generation holds the
// account.
func inCopy(v *vaultState, key string) bool {
	copies, _ := v.copiesNow()
	_, ok := copies[key]
	return ok
}

// isAdmin reports whether the selection of administrators lists the
// account.
func isAdmin(t *testing.T, ctl *controller, name string) bool {
	t.Helper()
	admins, err := ctl.Admins()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range admins {
		if a.Account == name {
			return true
		}
	}
	return false
}

// TestStage31e_DisabledOut is TESTING.md 225: a disabled member of the
// role groups and of the selection of a profile is in no copy, the store,
// the API or the console without include_disabled = true; with it, it is,
// with a warning (SPEC §32.3).
func TestStage31e_DisabledOut(t *testing.T) {
	p := startPanel(t, "vault", "")
	v := p.r.d.state.vault
	carol := p.r.fixtureKey(t, carolDN)
	if inCopy(v, carol) {
		t.Fatal("the copy holds a disabled account")
	}
	if isAdmin(t, p.ctl, "carol.clark") {
		t.Fatal("a disabled member of a role group is an administrator")
	}
	if _, err := p.ctl.User(context.Background(), "carol.clark"); err == nil {
		t.Fatal("the users API shows a disabled account")
	}
	if has, err := v.plog.Has(carol); has || err != nil {
		t.Fatalf("the store keeps a record of a disabled account: %v %v", has, err)
	}
	for _, w := range p.r.d.warnings {
		if strings.Contains(w.Path, "include_disabled") {
			t.Fatalf("a warning without include_disabled: %+v", w)
		}
	}

	q := startPanelGroups(t, "vault", roleGroups+"include_disabled = true\n", "", "include_disabled = true\n")
	vq := q.r.d.state.vault
	if !inCopy(vq, carol) {
		t.Fatal("include_disabled: the copy lacks the disabled account")
	}
	// The store counts the selection before the cache of the API holds
	// it: wait for the list.
	eventually(t, "include_disabled: the disabled member of a role group listed", func() bool {
		return isAdmin(t, q.ctl, "carol.clark")
	})
	if t.Failed() {
		t.FailNow()
	}
	u, err := q.ctl.User(context.Background(), "carol.clark")
	if err != nil || u.Access != api.AccessDisabled {
		t.Fatalf("include_disabled: user view %+v, %v", u, err)
	}
	warned := map[string]bool{}
	for _, w := range q.r.d.warnings {
		warned[w.Path] = true
	}
	if !warned["web.admin.include_disabled"] || !warned["profile.app.include_disabled"] {
		t.Fatalf("include_disabled without a warning: %v", warned)
	}
	ov, err := q.ctl.Overview(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, w := range ov.Warnings {
		if strings.HasSuffix(w.Key, ".include_disabled") {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("the overview names %d warnings about include_disabled, want 2", n)
	}
}

// TestStage31e_Traces is TESTING.md 226: an account without traces that
// leaves the selection leaves the store with the same sync; an account
// with traces, an administrator with actions in the console among them,
// is listed as lost access and refused with the reason; back in the
// selection it loses the record (SPEC §32.3).
func TestStage31e_Traces(t *testing.T) {
	p := startPanel(t, "vault", "")
	v := p.r.d.state.vault
	ctx := context.Background()
	dan, bob := p.r.fixtureKey(t, danDN), p.r.fixtureKey(t, bobDN)
	// The copy becomes current before it is written to the store and its
	// collection logged: wait for the record.
	eventually(t, "log of the collection of the copy for dan.davis", func() bool {
		has, err := v.plog.Has(dan)
		return has && err == nil
	})
	if t.Failed() {
		t.FailNow()
	}

	// An account with traces: an own password.
	p.r.setOwnPassword(t, "bob.brown", bobOwn)
	// An administrator who signed in to the console.
	p.connect2FA(t, "frank.foster")
	if status, _ := p.signIn(t, "frank.foster", consolePass("frank.foster")); status != http.StatusOK {
		t.Fatalf("admin panel sign-in: %d", status)
	}
	frank := p.r.ownAccount(t, "frank.foster")
	m, ok := v.activityOf(frank.Key)
	if !ok || m.Console.IsZero() || m.Last.IsZero() {
		t.Fatalf("no mark of the admin panel sign-in: %+v %v", m, ok)
	}
	admins, err := p.ctl.Admins()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range admins {
		if a.Account == "frank.foster" && a.LastConsole == nil {
			t.Fatal("the list of administrators lacks the last sign-in to the admin panel")
		}
	}

	// dan.davis (no traces) and bob.brown (own password) are disabled;
	// frank.foster leaves the role groups.
	p.r.setDirAttr(t, danDN, "userAccountControl", "514")
	p.r.setDirAttr(t, bobDN, "userAccountControl", "514")
	p.r.setDirAttr(t, frankOfficeDN, "memberOf", "CN=Domain Users,CN=Users,DC=test,DC=aldap")
	p.r.syncCopy(t)
	v.adminKick <- struct{}{}
	waitFor(t, func() bool { return !isAdmin(t, p.ctl, "dan.davis") && !isAdmin(t, p.ctl, "frank.foster") })
	waitFor(t, func() bool {
		has, err := v.plog.Has(dan)
		return err == nil && !has
	})
	var deleted []events.Record
	eventually(t, "data_deleted event for the accounts that left the selection", func() bool {
		deleted = p.events(events.DataDeleted, func(e events.Record) bool {
			return e.Data["kind"] == privacy.DeletedAccounts && e.Data["rule"] == privacy.RuleLeftSelection
		})
		return len(deleted) > 0
	})
	if t.Failed() {
		t.FailNow()
	}
	for _, e := range deleted {
		if e.Account != "" || e.AccountHash != "" || strings.Contains(fmt.Sprint(e.Data), "dan") {
			t.Fatalf("the event names an account: %+v", e)
		}
	}

	// bob.brown: lost access with the reason, refused with it.
	waitFor(t, func() bool {
		u, err := p.ctl.User(ctx, "bob.brown")
		return err == nil && u.Access == api.AccessDisabled && u.Left != nil
	})
	rec, ok, err := dirstate.LoadLost(v.st, bob)
	if err != nil || !ok || !rec.Apps || rec.State != dirstate.StateDisabled {
		t.Fatalf("record of bob.brown: %+v %v %v", rec, ok, err)
	}
	if err := p.r.userBind(t, "bob.brown@test.aldap", bobOwn); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("bind of a lost account: %v", err)
	}
	p.r.wantEvent(t, "bind_fail", "disabled")
	if _, err := p.ctl.UserLinkAs(ctx, "bob.brown", "rescue", "admin"); err == nil {
		t.Fatal("a password link for an account out of the applications is created")
	}

	// frank.foster: lost access with the role and its group.
	var lost []api.LostAdmin
	waitFor(t, func() bool {
		lost, err = p.ctl.LostAdmins()
		return err == nil && len(lost) > 0
	})
	found := false
	for _, l := range lost {
		if l.Account == "frank.foster" {
			found = true
			if l.Role != "admin" || l.Group != "CN=Directors,CN=Users,DC=test,DC=aldap" || l.Deletes == nil {
				t.Fatalf("lost administrator: %+v", l)
			}
		}
	}
	if !found {
		t.Fatalf("frank.foster is not listed as lost: %+v", lost)
	}
	var web []webapi.LostAdmin
	if status, raw := p.do(t, http.MethodGet, "admins/lost", p.rescue(t), nil, &web); status != http.StatusOK || len(web) != len(lost) {
		t.Fatalf("admins/lost: %d %s", status, raw)
	}

	// Back in the copy and, a member of Managers, in the selection of
	// administrators: the record of bob.brown is deleted.
	p.r.setDirAttr(t, bobDN, "userAccountControl", "512")
	p.r.syncCopy(t)
	rec, ok, err = dirstate.LoadLost(v.st, bob)
	if err != nil || (ok && rec.Apps) {
		t.Fatalf("back in the copy, the record still names the applications: %+v %v %v", rec, ok, err)
	}
	v.adminKick <- struct{}{}
	waitFor(t, func() bool {
		_, ok, err := dirstate.LoadLost(v.st, bob)
		return err == nil && !ok
	})
	// The refused bind above is in the negative cache for a while: the
	// state is read from the users API.
	if u, err := p.ctl.User(ctx, "bob.brown"); err != nil || u.Access != api.AccessOK || u.Left != nil {
		t.Fatalf("user view after the account is back: %+v %v", u, err)
	}
	schematest.Check(t, p.events("", nil)...)
}

// TestStage31e_FirstPassAfterUpdate is TESTING.md 226: the first pass after
// the update deletes only the records of accounts without ALDAP data: an
// account that left before and has only the automatic collection in the
// log leaves the store, one with a mark of activity stays.
func TestStage31e_FirstPassAfterUpdate(t *testing.T) {
	p := startPanel(t, "vault", "")
	v := p.r.d.state.vault
	const quiet, active = "k:left-quiet", "k:left-active"
	// The mark comes first: the service runs the same pass on its own, and
	// between the two records it would see an account without ALDAP data.
	if err := v.activity.Touch(active, false); err != nil {
		t.Fatal(err)
	}
	if _, err := v.plog.Collect([]string{quiet, active}, privacy.CollectCopy); err != nil {
		t.Fatal(err)
	}
	v.departures()
	if has, err := v.plog.Has(quiet); has || err != nil {
		t.Fatalf("the log keeps an account without ALDAP data: %v %v", has, err)
	}
	if has, err := v.plog.Has(active); !has || err != nil {
		t.Fatalf("the log lost an account with a mark of activity: %v %v", has, err)
	}
	if _, ok, err := v.activity.Get(active); !ok || err != nil {
		t.Fatalf("the mark of activity is deleted: %v %v", ok, err)
	}
	keys, err := v.st.Keys(store.BucketAccessLost)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys {
		if k == quiet || k == active {
			t.Fatalf("a record of lost access for an account no copy had: %s", k)
		}
	}
}
