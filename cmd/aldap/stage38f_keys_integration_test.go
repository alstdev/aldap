//go:build integration

package main

// The records of the accounts of a kind = "generic" directory whatever
// server.mode and the names of the entries are (SPEC §16.1, §17.4). The
// people are made up.

import (
	"slices"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/keyholder/khtest"
	"aldap/internal/testdir"
	"aldap/internal/webapi"
)

// The names of two people with one text in the versions before 0.109.0.
const (
	veraDN  = `CN=Vera Hill,OU=it,OU=Office,DC=test,DC=aldap`
	otherDN = `CN=Vera Hill\,OU\=it,OU=Office,DC=test,DC=aldap`
)

// namesakes adds vera.hill in a unit and other.one one level above it.
func (r *running) namesakes(t *testing.T) {
	t.Helper()
	ou := &testdir.Entry{DN: "OU=it,OU=Office,DC=test,DC=aldap"}
	ou.Add("objectClass", "top", "organizationalUnit")
	r.upsert(t, ou)
	r.addPerson(t, veraDN, "vera.hill", "E-1001")
	r.addPerson(t, otherDN, "other.one", "E-2002")
}

// TestStage38f_BlockAfterModeChange is TESTING.md 551: a block set in vault
// mode holds after server.mode is set back to proxy, whether the store is
// open or locked and wherever the entry stands now, in an application with
// a copy of the directory and in one without.
func TestStage38f_BlockAfterModeChange(t *testing.T) {
	for name, c := range map[string]struct{ locked, moved bool }{
		"store locked":          {true, false},
		"store open":            {false, false},
		"entry in another ou":   {false, true},
		"locked, in another ou": {true, true},
	} {
		t.Run(name, func(t *testing.T) {
			genericEnv(t)
			vaultMode(t)
			k := newStoreKeys(t)
			srv := k.keyholder(t)
			r := startDaemonApp(t, k.keyholderTOML(srv, "2s"), replicaApp)
			r.genericUsers(t)
			ctl := r.controller()
			waitFor(t, func() bool { return !r.d.state.vault.Locked() })
			r.syncCopy(t)
			if _, err := ctl.UserBlock(t.Context(), "bob.brown", webapi.BlockRequest{Reason: "dismissed"}, "admin", config.RoleAdmin); err != nil {
				t.Fatal(err)
			}
			if err := r.plainBind(t, "bob.brown", "bob.brown-pass"); err == nil {
				t.Fatal("vault mode: the block does not hold")
			}
			r.stopDaemon()

			t.Setenv("ALDAP_SERVER_MODE", "proxy")
			if c.locked {
				srv.SetMode(khtest.Refuse)
			}
			if c.moved {
				r.renameBob(t, bobMoved)
			}
			r = restart(t, r)
			ctl = r.controller()
			waitFor(t, func() bool {
				return r.d.state.vault.Locked() == c.locked && (!c.locked || ctl.StoreStatus().Reason != "")
			})
			r.syncCopy(t)
			if err := r.plainBind(t, "alice.adams", "alice.adams-pass"); err != nil {
				t.Errorf("alice.adams: %v", err)
			}
			for app, bind := range r.bothBinds() {
				if err := bind(t, "bob.brown", "bob.brown-pass"); err == nil {
					t.Errorf("application %s: the blocked person signs in", app)
				}
			}
		})
	}
}

// TestStage38f_BlockFollowsInProxy is TESTING.md 552: in proxy mode a block
// holds for the person under another DN, also without any copy of the
// directory, and not for somebody else.
func TestStage38f_BlockFollowsInProxy(t *testing.T) {
	for name, app := range map[string]string{"copy": replicaApp, "no copy": "cache.mode = \"none\"\n"} {
		t.Run(name, func(t *testing.T) {
			genericEnv(t)
			r := startDaemonApp(t, newStoreKeys(t).fileTOML(), app)
			r.genericUsers(t)
			ctl := r.controller()
			waitFor(t, func() bool { return !r.d.state.vault.Locked() })
			if _, err := ctl.BlockSet(t.Context(), api.BlockRequest{Account: "bob.brown", Reason: "dismissed"}, "admin", api.BlockSourceCLI, "admin"); err != nil {
				t.Fatal(err)
			}
			list, err := r.d.state.vault.blocks.List()
			if err != nil || len(list) != 1 || list[0].Key != r.keyOf(t, "generic", bobDN) {
				t.Fatalf("the block: %+v, %v", list, err)
			}
			r.renameBob(t, bobMoved)
			if app == replicaApp {
				r.syncCopy(t)
			}
			for app, bind := range r.bothBinds() {
				if err := bind(t, "bob.brown", "bob.brown-pass"); err == nil {
					t.Errorf("application %s: the blocked person signs in after a move", app)
				}
				if err := bind(t, "alice.adams", "alice.adams-pass"); err != nil {
					t.Errorf("application %s: alice.adams: %v", app, err)
				}
			}
		})
	}
}

// TestStage38f_GroupsOfNamesakes is TESTING.md 550 in the daemon: a person
// whose name holds the characters that join the parts of a DN does not get
// the groups of another person.
func TestStage38f_GroupsOfNamesakes(t *testing.T) {
	const group = `CN=Staff Admins,CN=Users,DC=test,DC=aldap`
	for name, app := range map[string]string{"live": "cache.mode = \"none\"\n", "copy": replicaApp} {
		t.Run(name, func(t *testing.T) {
			genericEnv(t)
			r := startDaemonApp(t, "\n[profile.app.groups.admins]\nmembers.ad_groups = [\""+group+"\"]\n", app)
			r.genericUsers(t)
			r.namesakes(t)
			gr := &testdir.Entry{DN: group}
			gr.Add("objectClass", "top", "groupOfNames")
			gr.Add("member", veraDN)
			r.upsert(t, gr)
			if app == replicaApp {
				r.syncProfile(t, "app")
			}
			c := r.ldaps(t)
			if err := c.Bind(tClientDN, clientPassword); err != nil {
				t.Fatal(err)
			}
			for uid, want := range map[string]bool{"vera.hill": true, "other.one": false, "bob.brown": false} {
				res, err := c.Search(ldap.NewSearchRequest(tUsersDN, ldap.ScopeWholeSubtree, 0, 0, 0, false, "(sAMAccountName="+uid+")", []string{"memberOf"}, nil))
				if err != nil || len(res.Entries) != 1 {
					t.Fatalf("%s: %+v, %v", uid, res, err)
				}
				has := slices.ContainsFunc(res.Entries[0].GetAttributeValues("memberOf"), func(s string) bool {
					return strings.EqualFold(s, "cn=admins,ou=groups,ou=app,dc=aldap")
				})
				if has != want {
					t.Errorf("%s: a member of the group: %v, want %v", uid, has, want)
				}
			}
		})
	}
}

// TestStage38f_PasswordOfNamesakes is TESTING.md 550 for the records: the
// own password of a person signs nobody else in.
func TestStage38f_PasswordOfNamesakes(t *testing.T) {
	genericEnv(t)
	vaultMode(t)
	t.Setenv("ALDAP_PROFILE_APP_FILTER", "(employeeNumber=E-2002)")
	t.Setenv("ALDAP_PROFILE_PLAIN_FILTER", "(employeeNumber=E-1001)")
	t.Setenv("ALDAP_PROFILE_PLAIN_AUTH", "local")
	r := startDaemonApp(t, newStoreKeys(t).fileTOML()+"\n[profile.plain.cache]\nmode = \"replica\"\nsync_interval = \"1h\"\n", "auth = \"local\"\n"+replicaApp)
	r.namesakes(t)
	r.syncProfile(t, "app")
	r.syncProfile(t, "plain")
	r.setOwnPassword(t, "other.one", bobOwn)
	if err := r.userBind(t, "other.one", bobOwn); err != nil {
		t.Errorf("other.one in the own application: %v", err)
	}
	if err := r.plainBind(t, "vera.hill", bobOwn); err == nil {
		t.Error("the password of other.one signs in as vera.hill")
	}
}
