//go:build integration

package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/dirstate"
	"aldap/internal/keyholder/khtest"
	"aldap/internal/store"
	"aldap/internal/testdir"
)

// entryNames gives every person of the directory an entryUUID.
func (r *running) entryNames(t *testing.T) {
	t.Helper()
	for _, e := range r.dc.Dir.FindByAttr("objectClass", "user") {
		r.setDirAttr(t, e.DN, "entryUUID", "entry of "+e.DN)
	}
}

// remove deletes an entry of the directory.
func (r *running) remove(t *testing.T, dn string) {
	t.Helper()
	if err := r.dc.Dir.Remove(dn); err != nil {
		t.Fatal(err)
	}
}

// renameBob gives the entry of bob.brown another DN; everything else of it
// stays.
func (r *running) renameBob(t *testing.T, dn string) {
	t.Helper()
	e := &testdir.Entry{DN: dn, Attrs: r.dc.Dir.Lookup(bobDN).Clone().Attrs}
	e.Set("distinguishedName", dn)
	r.remove(t, bobDN)
	if err := r.dc.Dir.Upsert(e); err != nil {
		t.Fatal(err)
	}
}

const (
	bobMarried = "CN=Bob Brown-Reed,OU=Office,DC=test,DC=aldap"
	bobMoved   = "CN=Bob Brown,OU=Branch,DC=test,DC=aldap"
)

// namedStore starts a daemon over a directory without id_attribute whose
// entries have an entryUUID.
func namedStore(t *testing.T, mode string) (*running, *khtest.Server) {
	t.Helper()
	genericEnv(t)
	if mode == "vault" {
		vaultMode(t)
	}
	k := newStoreKeys(t)
	srv := k.keyholder(t)
	r := startDaemonApp(t, k.keyholderTOML(srv, "2s"), replicaApp)
	waitFor(t, func() bool { return !r.d.state.vault.Locked() })
	r.genericUsers(t, nil)
	r.entryNames(t)
	r.syncCopy(t)
	return r, srv
}

// noted waits until the entry under a record key is noted.
func (r *running) noted(t *testing.T, key string) {
	t.Helper()
	eventually(t, "the entry is noted", func() bool { return len(r.d.state.vault.keys.notes.marks(key)) > 0 })
}

// TestStage38f_BlockFollowsTheEntry: the directory renames the entry of a
// person kept out, or moves it to another place. The block and the lock for
// inactivity hold at once, also while the store is locked, and move with the
// entry at the next sync: they are lifted like any other (SPEC §16.1).
func TestStage38f_BlockFollowsTheEntry(t *testing.T) {
	// One of the places is outside the bases of the application without a copy.
	t.Setenv("ALDAP_PROFILE_PLAIN_USER_BIND_REQUIRE_MEMBERSHIP", "false")
	for _, tt := range []struct{ mode, what, dn string }{
		{"proxy", "block", bobMarried}, {"proxy", "block", bobMoved},
		{"vault", "block", bobMarried}, {"vault", "block", bobMoved},
		{"vault", "inactivity", bobMarried}, {"vault", "inactivity", bobMoved},
	} {
		t.Run(tt.mode+"/"+tt.what+"/"+tt.dn, func(t *testing.T) {
			r, srv := namedStore(t, tt.mode)
			former, present := dirstate.AccountKey("", bobDN), dirstate.AccountKey("", tt.dn)
			if tt.what == "block" {
				if _, err := r.controller().BlockSet(t.Context(), api.BlockRequest{Account: "bob.brown", Reason: "left"}, "admin", api.BlockSourceAPI, "admin"); err != nil {
					t.Fatal(err)
				}
			} else {
				r.closeOut(t, tt.what, former)
				r.d.state.vault.keys.kick() // as the pass that locks does (TestStage38f_LockedByAPass)
			}
			r.noted(t, former)
			r.staysOut(t, "before the change")
			r.renameBob(t, tt.dn)
			if err := r.plainBind(t, "bob.brown", "bob.brown-pass"); err == nil {
				t.Error("before a sync: bob.brown signs in")
			}

			// The locked store tells it by the keys of its records alone.
			r.d.stop()
			r.d.state.close()
			srv.SetMode(khtest.Refuse)
			r = restart(t, r)
			waitFor(t, func() bool { return r.controller().StoreStatus().Reason == "keyholder_refused" })
			r.syncCopy(t)
			r.staysOut(t, "store locked")
			srv.SetMode(khtest.Release)
			if _, err := r.controller().StoreUnlock(t.Context()); err != nil {
				t.Fatal(err)
			}
			r.syncCopy(t)
			eventually(t, "the record moved with the entry", func() bool {
				return slices.Equal(r.d.state.vault.keys.notes.all(), []string{present})
			})
			r.closedUnder(t, tt.what, present)
			r.staysOut(t, "after a sync")
			if len(r.recordAlerts()) != 0 {
				t.Errorf("alerts: %+v", r.recordAlerts())
			}

			ctl := r.controller()
			if tt.what == "block" {
				if list, err := ctl.Blocks(); err != nil || len(list) != 1 || list[0].DN != tt.dn || list[0].Reason != "left" || list[0].Account != "bob.brown" {
					t.Errorf("the list of blocks: %+v, %v", list, err)
				}
				if err := ctl.UserUnblock(t.Context(), "bob.brown", "admin", "admin"); err != nil {
					t.Fatal(err)
				}
			} else if _, err := r.d.state.vault.inactive.Restore(present, ""); err != nil {
				t.Fatal(err)
			}
			for app, bind := range map[string]func(*testing.T, string, string) error{"with a copy": r.userBind, "without a copy": r.plainBind} {
				if err := bind(t, "bob.brown", "bob.brown-pass"); err != nil {
					t.Errorf("application %s, lifted: %v", app, err)
				}
			}
			// What names the entry is kept only as long as the record.
			r.syncCopy(t)
			eventually(t, "the note is gone", func() bool { return len(r.d.state.vault.keys.notes.all()) == 0 })
		})
	}
}

// recordAlerts are the alerts about records of accounts.
func (r *running) recordAlerts() []api.Alert {
	var out []api.Alert
	for _, a := range r.controller().Alerts() {
		if a.Cause == api.AlertRecords {
			out = append(out, a)
		}
	}
	return out
}

// TestStage38f_LockedByAPass: the pass that locks an account for inactivity
// has its entry noted at once, before the next sync.
func TestStage38f_LockedByAPass(t *testing.T) {
	clk := inactiveEnv(t, true)
	r, _ := namedStore(t, "vault")
	lockInactive(r, clk)
	former := dirstate.AccountKey("", bobDN)
	if r.d.state.vault.inactive.Refusal(former, "app") == "" {
		t.Fatal("bob.brown is not locked for inactivity: the test proves nothing")
	}
	r.noted(t, former)
	r.renameBob(t, bobMarried)
	r.syncCopy(t)
	for app, bind := range map[string]func(*testing.T, string, string) error{"with a copy": r.userBind, "without a copy": r.plainBind} {
		if err := bind(t, "bob.brown", "bob.brown-pass"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
			t.Errorf("application %s: %v", app, err)
		}
	}
	eventually(t, "the lock moved with the entry", func() bool {
		return r.d.state.vault.inactive.LockedKeys()[dirstate.AccountKey("", bobMarried)]
	})
}

// TestStage38f_FormerDNGivenAgain: another person gets the DN of a blocked
// one whose entry moved: once a copy tells it, only the blocked one stays
// out.
func TestStage38f_FormerDNGivenAgain(t *testing.T) {
	r, _ := namedStore(t, "proxy")
	r.closeOut(t, "block", dirstate.AccountKey("", bobDN))
	r.noted(t, dirstate.AccountKey("", bobDN))
	r.renameBob(t, bobMoved)
	r.addPerson(t, bobDN, "new.brown", "E-9001")
	r.setDirAttr(t, bobDN, "entryUUID", "entry of somebody else")
	r.syncCopy(t)
	eventually(t, "the block moved with the entry", func() bool {
		return slices.Equal(r.d.state.vault.keys.notes.all(), []string{dirstate.AccountKey("", bobMoved)})
	})
	r.staysOut(t, "after a sync")
	if err := r.plainBind(t, "new.brown", "new.brown-pass"); err != nil {
		t.Errorf("new.brown: %v", err)
	}
}

// TestStage38f_FormerDNGivenAgainWhileMoving: the same while id_attribute
// is set, or changes and neither entry tells the former key: the block goes
// with the entry it was set for.
func TestStage38f_FormerDNGivenAgainWhileMoving(t *testing.T) {
	for attr, key := range map[string]string{"": dirstate.AccountKey("", bobDN), "employeeNumber": dirstate.IDKey("E-bob.brown")} {
		t.Run("from "+attr, func(t *testing.T) {
			genericEnv(t)
			t.Setenv("ALDAP_UPSTREAM_AD_ID_ATTRIBUTE", attr)
			r := startDaemonApp(t, newStoreKeys(t).fileTOML(), replicaApp)
			r.genericUsers(t, nil)
			r.entryNames(t)
			r.syncCopy(t)
			if attr != "" {
				waitFor(t, func() bool { return r.moves() == 1 })
			}
			n := r.moves()
			r.closeOut(t, "block", key)
			r.noted(t, key)
			r.setDirAttr(t, bobDN, "employeeNumber", "")
			r.renameBob(t, bobMoved)
			r.addPerson(t, bobDN, "new.brown", "")
			r.setDirAttr(t, bobDN, "entryUUID", "entry of somebody else")
			t.Setenv("ALDAP_UPSTREAM_AD_ID_ATTRIBUTE", "uid")
			r.reloadWith(t, func(s string) string { return s })
			waitFor(t, func() bool { return r.moves() == n+1 })
			r.staysOut(t, "records moved")
			r.closedUnder(t, "block", dirstate.IDKey("bob.brown"))
			eventually(t, "new.brown signs in", func() bool { return r.plainBind(t, "new.brown", "new.brown-pass") == nil })
		})
	}
}

// TestStage38f_BlockOfAnEarlierVersion: a block set before the update, of an
// account in no copy: its entry is read from the directory and noted.
func TestStage38f_BlockOfAnEarlierVersion(t *testing.T) {
	genericEnv(t)
	k := newStoreKeys(t)
	r := startDaemonApp(t, k.fileTOML(), "")
	r.genericUsers(t, nil)
	r.entryNames(t)
	r.d.stop()
	r.d.state.close()
	key := dirstate.AccountKey("", bobDN)
	k.block(t, dirstate.Block{Key: key, Account: "bob.brown", DN: bobDN, Upstream: "ad", Reason: "left"})
	r = restart(t, r)
	r.noted(t, key)
	r.renameBob(t, bobMarried)
	r.staysOut(t, "renamed")
}

// TestStage38f_BlockWithoutAnEntryIsTold: the directory says nothing that
// names an entry for good. A block whose DN it does not have any more is an
// alert that names the person, until the block is lifted.
func TestStage38f_BlockWithoutAnEntryIsTold(t *testing.T) {
	genericEnv(t)
	r := startDaemonApp(t, newStoreKeys(t).fileTOML(), replicaApp)
	r.genericUsers(t, nil)
	r.syncCopy(t)
	r.closeOut(t, "block", dirstate.AccountKey("", bobDN))
	r.staysOut(t, "before the change")
	if told := r.recordAlerts(); len(told) != 0 {
		t.Errorf("alerts before the change: %+v", told)
	}
	r.remove(t, bobDN)
	r.syncCopy(t)
	eventually(t, "the alert", func() bool { return len(r.recordAlerts()) == 1 })
	if a := r.recordAlerts()[0]; a.Reason != api.RecordsBlockGone || a.Object != "bob.brown" || a.Accounts != 1 || a.Since.IsZero() {
		t.Errorf("the alert: %+v", a)
	}
	if err := r.controller().BlockRemove(t.Context(), "bob.brown", "admin", api.BlockSourceAPI, "admin"); err != nil {
		t.Fatal(err)
	}
	r.syncCopy(t)
	eventually(t, "the alert is over", func() bool { return len(r.recordAlerts()) == 0 })
}

// TestStage38f_NotesReadable: the notes are in keys the locked store shows
// and hold hashes alone.
func TestStage38f_NotesReadable(t *testing.T) {
	r, _ := namedStore(t, "vault")
	r.closeOut(t, "block", dirstate.AccountKey("", bobDN))
	r.noted(t, dirstate.AccountKey("", bobDN))
	keys, err := r.d.state.vault.st.Keys(store.BucketSettings)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, name := range keys {
		if key, mark, ok := parseNote(name); ok {
			n++
			if len(key) != keyLen || len(mark) != keyLen || strings.ContainsAny(strings.ToLower(key+mark), "ghijklmnopqrstuvwxyz ") {
				t.Errorf("the note %q", name)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d notes, want 1", n)
	}
}
