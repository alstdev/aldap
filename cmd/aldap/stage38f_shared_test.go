package main

import (
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/dirstate"
)

// TestStage38f_SharedKeys_WithoutCopy: an application without a copy asks
// about a person whose key a known person of another directory has: the
// account has no key then. The alert ends a day after it was seen last, or
// as soon as the other person has another key.
func TestStage38f_SharedKeys_WithoutCopy(t *testing.T) {
	clk := &webClock{t: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
	v := &vaultState{now: clk.now, log: slog.New(slog.DiscardHandler), adminsLoaded: true, admins: []dirstate.Admin{{Role: config.RoleAdmin, Account: dirstate.Account{DN: bobEntry, ID: "7"}}}}
	s := &sharedKeys{v: v}
	v.shared = s
	petro := func() dirstate.Account {
		return dirstate.Account{DN: "uid=petro,dc=example,dc=net", SAM: "petro.new", ID: "7"}
	}
	key := dirstate.IDKey("7")

	a := petro()
	if s.mark("two", &a); a.Shared || s.holds(key) || len(s.alerts()) != 0 {
		t.Error("marked before a configuration runs")
	}
	s.configure(&sharedState{several: true, adminUp: "ad", same: map[[2]string]bool{}})
	if s.mark("ad", &a); a.Shared {
		t.Error("a person of the same directory")
	}
	if s.mark("two", &a); !a.Shared || a.Key() != "" || !s.holds(key) {
		t.Errorf("not marked: %+v", a)
	}
	since := clk.now()
	clk.add(20 * time.Hour)
	a = petro()
	s.mark("two", &a)
	clk.add(20 * time.Hour)
	if told := s.alerts(); len(told) != 1 || told[0].Object != "ad, two" || told[0].Reason != api.RecordsTwoDirectories || told[0].Accounts != 1 || !told[0].Since.Equal(since) || !slices.Equal(told[0].Names, []string{"petro.new"}) {
		t.Errorf("alerts: %+v", told)
	}
	clk.add(5 * time.Hour)
	if told := s.alerts(); len(told) != 0 || s.holds(key) {
		t.Errorf("a day after: %+v", told)
	}

	a = petro()
	s.mark("two", &a)
	moved := []dirstate.Admin{{Role: config.RoleAdmin, Account: dirstate.Account{DN: bobEntry, ID: "8"}}}
	store := func(admins []dirstate.Admin) error { v.setSelection(admins); return nil }
	if _, err := s.publishAdmins(moved, func([]dirstate.Admin) error { return errors.New("the store is full") }); err == nil || len(s.alerts()) != 1 {
		t.Errorf("a selection not stored: %v, %+v", err, s.alerts())
	}
	if _, err := s.publishAdmins(moved, store); err != nil || len(s.alerts()) != 0 {
		t.Errorf("with another key: %v, %+v", err, s.alerts())
	}
	a = petro()
	if s.mark("two", &a); a.Shared {
		t.Error("marked with a key of the own")
	}

	// One directory is left: nothing is in common.
	s.configure(&sharedState{adminUp: "ad", same: map[[2]string]bool{}})
	if _, err := s.publishAdmins([]dirstate.Admin{{Account: dirstate.Account{DN: bobEntry, ID: "7"}}}, store); err != nil {
		t.Fatal(err)
	}
	a = petro()
	if s.mark("two", &a); a.Shared {
		t.Error("marked with one directory")
	}

	var none *sharedKeys // no store
	none.configure(&sharedState{})
	none.mark("two", &a)
	if _, err := none.publishAdmins(moved, store); err != nil || none.holds(key) || none.alerts() != nil || none.publisher("two") != nil {
		t.Error("without a store")
	}
}

const bobEntry = "uid=bob,dc=example,dc=org"

// TestStage38f_SharedKeys_Selection: two administrators keep their records
// while one shares its key: only the role is not in force, and the mark a
// selection was stored with stays until everything is read.
func TestStage38f_SharedKeys_Selection(t *testing.T) {
	v := &vaultState{now: time.Now, log: slog.New(slog.DiscardHandler), adminsLoaded: true}
	v.admins = []dirstate.Admin{{Account: dirstate.Account{DN: bobEntry, ID: "7"}}, {Account: dirstate.Account{DN: "uid=ann,dc=example,dc=org", ID: "9"}}}
	all := v.admins
	marked := shareAdmins(all, func(key string, _ *dirstate.Account) bool { return key == dirstate.IDKey("7") })
	if all[0].Account.Shared || !marked[0].Account.Shared || marked[1].Account.Shared {
		t.Fatalf("marked: %+v of %+v", marked, all)
	}
	v.setSelection(marked)
	if got, err := v.selection(); err != nil || len(got) != 1 || got[0].Account.ID != "9" {
		t.Errorf("the roles in force: %+v, %v", got, err)
	}
	if got, err := v.fullSelection(); err != nil || len(got) != 2 {
		t.Errorf("the selection: %+v, %v", got, err)
	}
	st := &sharedState{several: true}
	a := marked[0].Account
	if (&keyView{st: st, complete: true}).marks("ad")("k", &a) || !(&keyView{st: st}).marks("ad")("k", &a) {
		t.Error("a mark made before: want it until everything is read")
	}
	clean := shareAdmins(marked, func(string, *dirstate.Account) bool { return false })
	if clean[0].Account.Shared || !marked[0].Account.Shared {
		t.Error("the mark did not go, or the list in use changed")
	}
	if strings.Join([]string{pairOf("two", "ad")[0], pairOf("ad", "two")[0]}, " ") != "ad ad" {
		t.Error("a pair has two names")
	}
}

// TestStage38f_SharedKeys_OneServer: two upstreams that name a server in
// common are one directory: the same DN is the same person, another entry
// with the same value of id_attribute is somebody else.
func TestStage38f_SharedKeys_OneServer(t *testing.T) {
	st := &sharedState{several: true, same: map[[2]string]bool{{"ad", "two"}: true, {"two", "ad"}: true}}
	bob := dirstate.Account{DN: bobEntry, ID: "7"}
	ann := dirstate.Account{DN: "uid=ann,dc=example,dc=org", ID: "7"}
	key := dirstate.IDKey("7")
	hs := []keyHolder{adminHolder("ad", []dirstate.Admin{{Account: bob}})}
	for _, c := range []struct {
		name string
		up   string
		acct dirstate.Account
		want string
	}{
		{"the same entry", "two", bob, ""},
		{"another entry", "two", ann, "ad"},
		{"the same entry of a server of its own", "three", bob, "ad"},
	} {
		if got, ok := st.other(c.up, key, &c.acct, hs); got != c.want || ok != (c.want != "") {
			t.Errorf("%s: %q, %v, want %q", c.name, got, ok, c.want)
		}
	}
}
