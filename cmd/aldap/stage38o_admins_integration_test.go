//go:build integration

package main

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/identity"
	"aldap/internal/testdir"
)

// readAdmins reads the groups of the roles again, twice: a reading that began
// before the call may end first.
func (r *running) readAdmins(t *testing.T) {
	t.Helper()
	synced := func() int { return strings.Count(r.logs.String(), "administrator selection synced") }
	for range 2 {
		n := synced()
		r.d.state.vault.adminKick <- struct{}{}
		waitFor(t, func() bool { return synced() > n })
	}
}

// TestStage38o_AdminsPartly is TESTING.md 683 on a running core: the role group
// is not read in full, since a member has no identifier, the group has another
// name or nobody is in it. The role is gone at once; the admin panel password
// stays, and so do the limits of a person with a role and the alert. With the
// group back the person signs in as before, without a new link; once an
// administrator confirms the loss, the password is deleted.
func TestStage38o_AdminsPartly(t *testing.T) {
	const groupDN, frankDN = "CN=Directors,CN=Users,DC=test,DC=aldap", "CN=Frank Foster,OU=Office,DC=test,DC=aldap"
	type breaking struct {
		name string
		// brk spoils the group and returns what puts it right again.
		brk func(t *testing.T, r *running, kind string) func()
	}
	// members changes the group of everybody in it.
	members := func(t *testing.T, r *running, kind, from, to string) {
		t.Helper()
		if kind == "generic" {
			return // the group lists its members
		}
		for _, e := range r.dc.Dir.FindByAttr("objectClass", "user") {
			if i := slices.Index(e.Get("memberOf"), from); i >= 0 {
				n := e.Clone()
				groups := slices.Clone(e.Get("memberOf"))
				groups[i] = to
				n.Set("memberOf", groups...)
				r.upsert(t, n)
			}
		}
	}
	for _, b := range []breaking{
		{"a member has no identifier", func(t *testing.T, r *running, kind string) func() {
			t.Helper()
			attr := identity.Of(kind).Attr()
			e := r.dc.Dir.Lookup(frankDN).Clone()
			id := e.Get(attr)
			n := e.Clone()
			n.Set(attr)
			r.upsert(t, n)
			return func() { e.Set(attr, id...); r.upsert(t, e) }
		}},
		{"the group is renamed", func(t *testing.T, r *running, kind string) func() {
			t.Helper()
			const now = "CN=Board,CN=Users,DC=test,DC=aldap"
			g := r.dc.Dir.Lookup(groupDN).Clone()
			r.remove(t, groupDN)
			r.upsert(t, &testdir.Entry{DN: now, Attrs: g.Clone().Attrs})
			members(t, r, kind, groupDN, now)
			return func() { r.remove(t, now); r.upsert(t, g); members(t, r, kind, now, groupDN) }
		}},
		{"nobody is in the group", func(t *testing.T, r *running, kind string) func() {
			t.Helper()
			const other = "CN=Domain Users,CN=Users,DC=test,DC=aldap"
			g := r.dc.Dir.Lookup(groupDN).Clone()
			n := g.Clone()
			n.Set("member")
			r.upsert(t, n)
			before := map[string][]string{}
			for _, e := range r.dc.Dir.FindByAttr("objectClass", "user") {
				before[e.DN] = e.Get("memberOf")
			}
			members(t, r, kind, groupDN, other)
			return func() {
				r.upsert(t, g)
				for dn, groups := range before {
					e := r.dc.Dir.Lookup(dn).Clone()
					e.Set("memberOf", groups...)
					r.upsert(t, e)
				}
			}
		}},
	} {
		for _, kind := range bothKinds {
			t.Run(b.name+"/"+kind, func(t *testing.T) {
				if kind == "generic" {
					genericEnv(t)
				}
				p := startPage(t, "")
				v := p.r.d.state.vault
				read := func() { t.Helper(); p.r.readAdmins(t) }
				if kind == "generic" {
					p.r.genericUsers(t)
					p.r.setDirAttr(t, groupDN, "member", frankDN)
				}
				p.r.syncCopy(t)
				read()
				frank := map[string]string{"ad": "frank.foster", "generic": frankDN}[kind]
				key := p.r.keyOf(t, kind, frankDN)
				p.connect2FA(t, frank)
				status, sess := p.signIn(t, frank, consolePass(frank))
				if status != http.StatusOK {
					t.Fatalf("sign-in at first: %d", status)
				}
				password := func() bool {
					t.Helper()
					_, ok, err := v.pw.ConsolePasswordSetAt(key)
					if err != nil {
						t.Fatal(err)
					}
					return ok
				}
				waits := func() *api.LostAdmin {
					t.Helper()
					lost, err := p.ctl.LostAdmins()
					if err != nil {
						t.Fatal(err)
					}
					if i := slices.IndexFunc(lost, func(l api.LostAdmin) bool { return l.Key == key && l.Waiting }); i >= 0 {
						return &lost[i]
					}
					return nil
				}
				partly := func() []api.Alert {
					return slices.DeleteFunc(p.r.recordAlerts(), func(a api.Alert) bool { return a.Reason != api.RecordsAdmins })
				}
				if waits() != nil || len(partly()) != 0 {
					t.Fatal("somebody waits at first")
				}

				heal := b.brk(t, p.r, kind)
				read()
				if isAdmin(t, p.ctl, frank) {
					t.Error("the role is not gone")
				}
				if status, raw := p.do(t, http.MethodGet, "overview", sess, nil, nil); status != http.StatusUnauthorized && status != http.StatusForbidden {
					t.Errorf("the session goes on: %d %s", status, raw)
				}
				if status, _ := p.signIn(t, frank, consolePass(frank)); status != http.StatusUnauthorized {
					t.Errorf("sign-in without the role: %d", status)
				}
				if !password() {
					t.Error("the admin panel password is deleted")
				}
				if roles, err := p.ctl.daemon().panelRoles(); err != nil || roles[key] != config.RoleAdmin {
					t.Errorf("the limits of the account: role %q, %v", roles[key], err)
				}
				if role, linked, err := v.consoleTOTP(key); err != nil || !role || !linked {
					t.Errorf("its 2FA on the page: role %v, by a link %v, %v", role, linked, err)
				}
				if err := p.ctl.LockAllowed(frank, config.RoleOperator); !errors.Is(err, api.ErrAdminOnly) {
					t.Errorf("an operator locks it: %v", err)
				}
				if l := waits(); l == nil || l.Role != config.RoleAdmin || l.Group != groupDN || l.Since.IsZero() {
					t.Errorf("the list: %+v", l)
				}
				if told := partly(); len(told) != 1 || told[0].Accounts < 1 || told[0].Object != groupDN {
					t.Errorf("alerts: %+v", told)
				}
				// Who waits is in the stored selection: a restart does not forget it.
				if admins, err := v.fullSelection(); err != nil || !slices.ContainsFunc(admins, func(a dirstate.Admin) bool {
					return a.Account.OwnKey() == key && a.Role == "" && a.Was == config.RoleAdmin
				}) {
					t.Errorf("the selection: %+v, %v", admins, err)
				}

				heal()
				read()
				if status, _ := p.signIn(t, frank, consolePass(frank)); status != http.StatusOK {
					t.Errorf("sign-in with the group back: %d", status)
				}
				if waits() != nil || len(partly()) != 0 {
					t.Errorf("somebody still waits: %+v, %+v", waits(), partly())
				}

				b.brk(t, p.r, kind)
				read()
				if _, err := p.ctl.ConfirmLost(t.Context(), []string{"k-nobody"}, "admin"); !errors.Is(err, api.ErrLossKnown) {
					t.Errorf("a confirmation about nobody: %v", err)
				}
				names, err := p.ctl.ConfirmLost(t.Context(), []string{key}, "admin")
				if err != nil || !slices.Equal(names, []string{frank}) {
					t.Fatalf("confirmed: %q, %v", names, err)
				}
				if password() || waits() != nil {
					t.Error("the admin panel password or the wait is not gone")
				}
				if roles, err := p.ctl.daemon().panelRoles(); err != nil || roles[key] != "" {
					t.Errorf("the account still has the limits of a role: %q, %v", roles[key], err)
				}
				if _, err := p.ctl.ConfirmLost(t.Context(), []string{key}, "admin"); !errors.Is(err, api.ErrLossKnown) {
					t.Errorf("a second confirmation: %v", err)
				}
				read()
				if waits() != nil || password() {
					t.Error("the next reading brings the wait back")
				}
			})
		}
	}
}
