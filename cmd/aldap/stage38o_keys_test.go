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
	"aldap/internal/events"
	"aldap/internal/identity"
	"aldap/internal/store"
)

const (
	bobEntry = "uid=bob,dc=example,dc=org"
	sevenID  = "77777777-0000-4000-8000-000000000007"
	nineID   = "99999999-0000-4000-8000-000000000009"
)

// twoOfThree is a configuration of two directories and of a second section of
// the first one, which names one of its servers.
func twoOfThree() *config.Config {
	return &config.Config{Upstreams: map[string]*config.Upstream{
		"ad":     {Servers: []string{"ldaps://dc1.example.org", "ldaps://dc2.example.org"}, BaseDN: "dc=example,dc=org"},
		"branch": {Servers: []string{"ldap://DC2.example.org:389"}, BaseDN: "ou=branch,dc=example,dc=org"},
		"two":    {Servers: []string{"ldaps://ldap.example.net"}, BaseDN: "dc=example,dc=net"},
	}}
}

// watchOf is the watch of a store whose selection of administrators is the
// account with the identifier.
func watchOf(clk *webClock, id string) *keyWatch {
	v := &vaultState{now: clk.now, log: slog.New(slog.DiscardHandler), ev: &eventList{}, adminsLoaded: true}
	v.admins = []dirstate.Admin{{Role: config.RoleAdmin, Account: dirstate.Account{DN: bobEntry, SAM: "bob", ID: id}}}
	v.places = &keyWatch{v: v}
	return v.places
}

// placesWithAdmins are the places of a configuration whose administrators are
// people of the directory ad.
func placesWithAdmins(cfg *config.Config) *keyPlaces {
	st := keyPlacesOf(cfg, nil)
	st.adminUp = "ad"
	return st
}

// TestStage38o_KeyPlacesOf: two sections that name one server are one
// directory, whatever the port, the letters and base_dn are; people of the own
// directory of standalone are in no other place.
func TestStage38o_KeyPlacesOf(t *testing.T) {
	t.Parallel()
	cfg := twoOfThree()
	st := keyPlacesOf(cfg, nil)
	for pair, want := range map[[2]string]bool{
		{"ad", "ad"}: true, {"ad", "branch"}: true, {"branch", "ad"}: true, {"ad", "two"}: false, {"two", "branch"}: false,
	} {
		if st.one[pair] != want {
			t.Errorf("%v are one directory: %v", pair, st.one[pair])
		}
	}
	if !st.several {
		t.Error("three sections of two directories count as one")
	}
	delete(cfg.Upstreams, "two")
	if keyPlacesOf(cfg, nil).several {
		t.Error("two sections of one directory count as two directories")
	}
	cfg = twoOfThree()
	cfg.Server.Mode = "standalone"
	if st := keyPlacesOf(cfg, nil); st.several || len(st.one) != 0 {
		t.Errorf("standalone: %+v", st)
	}
	if pairOf("two", "ad") != pairOf("ad", "two") {
		t.Error("a pair has two names")
	}
}

// TestStage38o_KeyWatch_WithoutCopy is TESTING.md 670: an application without
// a copy asks about a person whose key a known person of another directory
// has. The account is refused, the other one too, and the alert ends a day
// after the last sign-in or as soon as the other one has another key.
func TestStage38o_KeyWatch_WithoutCopy(t *testing.T) {
	t.Parallel()
	clk := &webClock{t: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
	s := watchOf(clk, sevenID)
	v := s.v
	petro := &dirstate.Account{DN: "uid=petro,dc=example,dc=net", SAM: "petro.new", ID: sevenID}
	key := identity.UUIDKey(sevenID)
	role := func() bool {
		t.Helper()
		list, err := v.selection()
		if err != nil {
			t.Fatal(err)
		}
		return len(list) == 1
	}

	if s.repeated("two", petro) || s.holds(key) || len(s.alerts()) != 0 {
		t.Error("refused before a configuration runs")
	}
	s.configure(placesWithAdmins(twoOfThree()))
	for _, up := range []string{"ad", "branch"} {
		if s.repeated(up, petro) {
			t.Errorf("%s: a person of the same directory", up)
		}
	}
	if s.repeated("two", &dirstate.Account{DN: petro.DN, SAM: "petro.new", ID: nineID}) || s.repeated("two", &dirstate.Account{DN: petro.DN, NoID: true}) {
		t.Error("refused with a key of the own, or without one")
	}

	// The days of ad begin with these questions; the other directory has not
	// asked yet.
	clk.add(metTerm)
	if !role() {
		t.Fatal("no role at first: the test proves nothing")
	}
	if !s.repeated("two", petro) || !s.holds(key) || role() {
		t.Errorf("not refused: holds %v, role %v", s.holds(key), role())
	}
	since := clk.now()
	clk.add(20 * time.Hour)
	if !s.repeated("two", petro) {
		t.Error("20 hours later")
	}
	clk.add(20 * time.Hour)
	if told := s.alerts(); len(told) != 1 || told[0].Object != "ad, two" || told[0].Reason != api.RecordsTwoDirectories || told[0].Accounts != 1 || !told[0].Since.Equal(since) ||
		(!slices.Equal(told[0].Names, []string{"petro.new"}) && !slices.Equal(told[0].Names, []string{"bob"})) {
		t.Errorf("alerts: %+v", told)
	}
	if !s.repeated("ad", &v.admins[0].Account) {
		t.Error("the other person is not refused")
	}
	// One event for the whole time, however often they sign in.
	if told := v.ev.(*eventList).take(); len(told) != 1 || told[0].Event != events.AccountHeld || told[0].Account != "" ||
		told[0].Data["reason"] != events.HeldKey || told[0].Data["upstream"] != "ad, two" || told[0].Data["accounts"] != 1 {
		t.Errorf("events: %+v", told)
	}
	clk.add(metTerm)
	if told := s.alerts(); len(told) != 0 || s.holds(key) {
		t.Errorf("a day after the last sign-in: %+v", told)
	}
	if s.check(); !role() {
		t.Error("the role does not come back")
	}

	s.repeated("two", petro)
	moved := []dirstate.Admin{{Role: config.RoleAdmin, Account: dirstate.Account{DN: bobEntry, SAM: "bob", ID: nineID}}}
	set := func(admins []dirstate.Admin) error { v.setSelection(admins); return nil }
	if _, err := s.publishAdmins(moved, func([]dirstate.Admin) error { return errors.New("the store is full") }); err == nil || len(s.alerts()) != 1 {
		t.Errorf("a selection not stored: %v, %+v", err, s.alerts())
	}
	clk.add(metTerm) // who signed in from ad counts as one of its people for a day
	s.repeated("two", petro)
	if _, err := s.publishAdmins(moved, set); err != nil || len(s.alerts()) != 0 || !role() {
		t.Errorf("with another key: %v, %+v, role %v", err, s.alerts(), role())
	}
	if s.repeated("two", petro) {
		t.Error("refused with a key of the own")
	}

	// A selection that comes back with the key is marked before it is in use.
	got, err := s.publishAdmins([]dirstate.Admin{{Role: config.RoleAdmin, Account: dirstate.Account{DN: bobEntry, ID: sevenID}}}, set)
	if err != nil || len(got) != 1 || !got[0].Account.Shared || got[0].Account.Key() != "" || role() {
		t.Errorf("the key is back: %+v, %v", got, err)
	}

	// One directory is left: nothing is in common.
	cfg := twoOfThree()
	delete(cfg.Upstreams, "two")
	s.configure(placesWithAdmins(cfg))
	if s.repeated("ad", petro) || len(s.alerts()) != 0 || !role() {
		t.Errorf("with one directory: %+v, role %v", s.alerts(), role())
	}
}

// TestStage38o_KeyWatch_ChangedPlace: the section of a directory names another
// one from now on. Whom it met before counts no more, and the selection read
// from the directory before says nothing about the new one.
func TestStage38o_KeyWatch_ChangedPlace(t *testing.T) {
	t.Parallel()
	clk := &webClock{t: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)}
	petro := &dirstate.Account{DN: "uid=petro,dc=example,dc=net", SAM: "petro.new", ID: nineID}
	s := watchOf(clk, sevenID)
	s.configure(placesWithAdmins(twoOfThree()))
	s.repeated("two", petro)

	cfg := twoOfThree()
	cfg.Upstreams["two"].Servers = []string{"ldaps://ldap.example.com"}
	s.configure(placesWithAdmins(cfg))
	if s.repeated("ad", petro) {
		t.Error("a person met in the directory that had the name before closes another one")
	}

	// The names of the two directories change places: the administrator stands
	// in two now, and is no person of the directory called ad.
	s = watchOf(clk, sevenID)
	s.configure(placesWithAdmins(twoOfThree()))
	cfg = twoOfThree()
	cfg.Upstreams["ad"], cfg.Upstreams["two"] = cfg.Upstreams["two"], cfg.Upstreams["ad"]
	s.configure(placesWithAdmins(cfg))
	if s.repeated("two", &s.v.admins[0].Account) {
		t.Error("the selection of the directory that had the name before closes its own people")
	}
	if _, err := s.publishAdmins(nil, func([]dirstate.Admin) error { return errors.New("the store is full") }); err == nil || s.repeated("two", &s.v.admins[0].Account) {
		t.Errorf("a selection not stored: %v", err)
	}
	// Once it is read again it counts.
	if _, err := s.publishAdmins([]dirstate.Admin{{Role: config.RoleAdmin, Account: dirstate.Account{DN: petro.DN, ID: nineID}}}, func(a []dirstate.Admin) error { s.v.setSelection(a); return nil }); err != nil {
		t.Fatal(err)
	}
	if !s.repeated("two", petro) {
		t.Error("the selection of the directory with the name now does not count")
	}
}

// TestStage38o_KeyWatch_Selection: of the administrators only the one whose
// key stands in two places has no role; the list in use stays as it is until
// the new one replaces it, and two members with one key are out as well.
func TestStage38o_KeyWatch_Selection(t *testing.T) {
	t.Parallel()
	all := []dirstate.Admin{{Role: config.RoleAdmin, Account: dirstate.Account{DN: bobEntry, ID: sevenID}}, {Role: config.RoleAdmin, Account: dirstate.Account{DN: "uid=ann,dc=example,dc=org", ID: nineID}}}
	marked := shareAdmins(all, func(key string) bool { return key == identity.UUIDKey(sevenID) })
	if all[0].Account.Shared || !marked[0].Account.Shared || marked[1].Account.Shared {
		t.Fatalf("marked: %+v of %+v", marked, all)
	}
	v := &vaultState{}
	v.setSelection(marked)
	if got, err := v.selection(); err != nil || len(got) != 1 || got[0].Account.ID != nineID {
		t.Errorf("the roles in force: %+v, %v", got, err)
	}
	if got, err := v.fullSelection(); err != nil || len(got) != 2 {
		t.Errorf("the selection: %+v, %v", got, err)
	}
	nobody := func(string) bool { return false }
	if clean := shareAdmins(marked, nobody); clean[0].Account.Shared || !marked[0].Account.Shared {
		t.Error("the mark did not go, or the list in use changed")
	}
	all[1].Repeated = true
	if got := shareAdmins(all, nobody); !got[1].Account.Shared || got[0].Account.Shared {
		t.Errorf("two members with one key: %+v", got)
	}
}

// TestStage38o_KeyWatch_NoStore: without a store nobody has records and
// nothing is watched.
func TestStage38o_KeyWatch_NoStore(t *testing.T) {
	t.Parallel()
	var none *keyWatch
	none.configure(keyPlacesOf(twoOfThree(), nil))
	none.check()
	in := []dirstate.Admin{{Role: config.RoleAdmin, Account: dirstate.Account{DN: bobEntry, ID: sevenID}}}
	out, err := none.publishAdmins(in, func([]dirstate.Admin) error { return nil })
	if err != nil || len(out) != 1 || none.repeated("two", &in[0].Account) || none.holds(identity.UUIDKey(sevenID)) || none.alerts() != nil || none.publisher("two") != nil || none.elsewhere("app", "two", "k") != nil {
		t.Error("without a store")
	}
}

// TestStage38o_KeyForm is TESTING.md 675: a store with records under the keys
// of a former version does not open with a directory of kind = "generic"; a
// store of Active Directory and a new one do and are marked, so that the
// records they have from now on never stop them.
func TestStage38o_KeyForm(t *testing.T) {
	t.Parallel()
	const ad, generic = "ad", "generic"
	guid, former := identity.GUIDKey("0123456789abcdef"), identity.UUIDKey("E-1001")
	with := func(kinds ...string) *config.Config {
		cfg := &config.Config{Upstreams: map[string]*config.Upstream{}}
		for i, k := range kinds {
			cfg.Upstreams[string(rune('a'+i))] = &config.Upstream{Kind: k}
		}
		return cfg
	}
	standalone := with(generic)
	standalone.Server.Mode = "standalone"
	for name, c := range map[string]struct {
		keys    []string
		cfg     *config.Config
		refused string // the section of the directory
		marked  bool
	}{
		"new store, generic":                   {nil, with(generic), "", true},
		"new store, Active Directory":          {nil, with(ad), "", true},
		"records of Active Directory":          {[]string{guid}, with(ad), "", true},
		"records of Active Directory, generic": {[]string{guid}, with(ad, generic), "", true},
		"former keys, generic":                 {[]string{former}, with(generic), "upstream.a", false},
		"former keys, a second directory":      {[]string{guid, former}, with(ad, generic), "upstream.b", false},
		"former keys, Active Directory":        {[]string{former}, with(ad), "", false},
		"former keys, standalone":              {[]string{former}, standalone, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			k := newStoreKeys(t)
			st := openStoreOf(t, k, true)
			for _, key := range c.keys {
				if err := st.Put(store.BucketPasswords, key, []byte("{}")); err != nil {
					t.Fatal(err)
				}
			}
			if err := st.Close(); err != nil {
				t.Fatal(err)
			}
			// The names of the records are read while the store is locked.
			st = openStoreOf(t, k, false)
			err := checkKeyForm(st, c.cfg)
			if c.refused == "" && err != nil || c.refused != "" && (!errors.Is(err, errFormerKeys) || !strings.HasPrefix(err.Error(), c.refused+":")) {
				t.Errorf("err = %v, want one of %q", err, c.refused)
			}
			marks, err := st.Marks(keyFormMark)
			if err != nil || (len(marks) > 0) != c.marked {
				t.Errorf("marks = %v, %v, want marked = %v", marks, err, c.marked)
			}
			if !c.marked {
				return
			}
			unlockStore(t, st, k)
			if err := st.Put(store.BucketPasswords, identity.UUIDKey(sevenID), []byte("{}")); err != nil {
				t.Fatal(err)
			}
			if err := checkKeyForm(st, with(generic)); err != nil {
				t.Errorf("with records under the present keys: %v", err)
			}
		})
	}
}
