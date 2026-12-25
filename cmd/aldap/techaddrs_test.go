package main

import (
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/secret"
	"aldap/internal/store"
)

const (
	appAddr   = "192.0.2.10"
	otherAddr = "192.0.2.11"
)

// techBench is the known addresses with a clock and, with a store, its keys.
type techBench struct {
	*techAddrs
	clk *webClock
	ev  *eventList
}

func newTechBench(t *testing.T, st *store.Store) *techBench {
	t.Helper()
	b := &techBench{ev: &eventList{}, clk: &webClock{t: time.Date(2026, 12, 25, 8, 0, 0, 0, time.UTC)}}
	b.techAddrs = newTechAddrs(b.ev, slog.New(slog.DiscardHandler))
	b.now = b.clk.now
	if st != nil {
		b.open(st)
	}
	return b
}

// openStoreOf opens the store of k, unlocked when asked.
func openStoreOf(t *testing.T, k *storeKeys, unlock bool) *store.Store {
	t.Helper()
	st, err := store.Open(k.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() }) // closed twice in some tests
	if unlock {
		unlockStore(t, st, k)
	}
	return st
}

func unlockStore(t *testing.T, st *store.Store, k *storeKeys) {
	t.Helper()
	h1, err := store.ParseHalf(k.text1)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := store.ParseHalf(k.text2)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Unlock(h1, h2); err != nil {
		t.Fatal(err)
	}
}

func loginOf(dn, password string) map[string]techLogin {
	r := config.Default().Ratelimit
	return map[string]techLogin{"wiki": *newTechLogin(&config.Profile{ClientBind: config.ClientBind{DN: dn}}, password, r)}
}

const (
	techDN = "cn=app,ou=services,dc=aldap"
	techPW = "a long password of the application"
)

// TestTechAddrs_Known: an address is known after a right sign-in with a
// password of at least 20 characters, for 90 days, and until the password or
// the DN changes (SPEC §43.7).
func TestTechAddrs_Known(t *testing.T) {
	b := newTechBench(t, nil)
	b.commit(loginOf(techDN, techPW))
	if b.known("wiki", appAddr) {
		t.Error("known before a sign-in")
	}
	b.signedIn("wiki", appAddr, minClientPassword-1, b.now())
	if b.known("wiki", appAddr) {
		t.Error("known with a short password")
	}
	b.signedIn("wiki", appAddr, minClientPassword, b.now())
	if !b.known("wiki", appAddr) || b.known("wiki", otherAddr) || b.known("chat", appAddr) {
		t.Error("the address of the sign-in, and no other, is known in the application")
	}
	b.commit(loginOf("CN=App,ou=services,dc=aldap", techPW))
	if !b.known("wiki", appAddr) {
		t.Error("forgotten by a reload")
	}
	b.clk.add(techAddrKeep - time.Second)
	if !b.known("wiki", appAddr) {
		t.Error("forgotten too early")
	}
	b.clk.add(time.Second)
	if b.known("wiki", appAddr) {
		t.Error("still known after 90 days")
	}
	for what, logins := range map[string]map[string]techLogin{
		"the password": loginOf(techDN, techPW+"2"), "the DN": loginOf("cn=other,dc=aldap", techPW), "the login": {},
	} {
		b.commit(loginOf(techDN, techPW))
		b.signedIn("wiki", appAddr, minClientPassword, b.now())
		b.commit(logins)
		b.commit(loginOf(techDN, techPW))
		if b.known("wiki", appAddr) {
			t.Errorf("still known after a change of %s", what)
		}
	}
	for i := range maxTechAddrs + 1 {
		b.signedIn("wiki", fmt.Sprintf("2001:db8::%x", i), minClientPassword, b.now())
		b.clk.add(time.Second)
	}
	if b.known("wiki", "2001:db8::0") || !b.known("wiki", "2001:db8::1") {
		t.Error("the address that signed in the longest ago makes room")
	}
}

// TestTechAddrs_Hash: a profile that keeps the hash of the password only.
func TestTechAddrs_Hash(t *testing.T) {
	r := config.Default().Ratelimit
	login := func(hash string) map[string]techLogin {
		c := config.ClientBind{DN: techDN, PasswordHash: secret.Inline(hash)}
		return map[string]techLogin{"wiki": *newTechLogin(&config.Profile{ClientBind: c}, "", r)}
	}
	b := newTechBench(t, nil)
	b.commit(login("$argon2id$one"))
	b.signedIn("wiki", appAddr, 32, b.now())
	b.commit(login("$argon2id$one"))
	if !b.known("wiki", appAddr) {
		t.Error("forgotten by a reload")
	}
	b.commit(login("$argon2id$two"))
	if b.known("wiki", appAddr) {
		t.Error("another hash keeps the addresses")
	}
	if newTechLogin(&config.Profile{}, "", r) != nil {
		t.Error("a profile without client_bind has a technical login")
	}
}

// TestTechAddrs_Store: the store keeps the addresses over a restart, takes
// what was learned while it was locked, forgets with a changed password and
// cleans the records of applications that are gone.
func TestTechAddrs_Store(t *testing.T) {
	k := newStoreKeys(t)
	st := openStoreOf(t, k, true)
	b := newTechBench(t, st)
	b.commit(loginOf(techDN, techPW))
	b.signedIn("wiki", appAddr, 32, b.now())
	first, err := st.Get(store.BucketSettings, techAddrPrefix+"wiki")
	if err != nil {
		t.Fatal(err)
	}
	b.clk.add(time.Hour)
	b.signedIn("wiki", appAddr, 32, b.now())
	if again, err := st.Get(store.BucketSettings, techAddrPrefix+"wiki"); err != nil || string(again) != string(first) {
		t.Errorf("the store is written at every sign-in: %v", err)
	}
	b.clk.add(techAddrSave)
	b.signedIn("wiki", appAddr, 32, b.now())
	if again, err := st.Get(store.BucketSettings, techAddrPrefix+"wiki"); err != nil || string(again) == string(first) {
		t.Errorf("the store does not learn of a sign-in a day later: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// A start with a locked store: the application signs in from another
	// address before the store opens.
	st = openStoreOf(t, k, false)
	r := newTechBench(t, st)
	r.clk.t = b.clk.t
	r.commit(loginOf(techDN, techPW))
	r.signedIn("wiki", otherAddr, 32, r.now())
	if r.known("wiki", appAddr) || !r.known("wiki", otherAddr) {
		t.Error("before the unlock the address of this run, and no other, is known")
	}
	unlockStore(t, st, k)
	r.unlocked()
	if !r.known("wiki", appAddr) || !r.known("wiki", otherAddr) {
		t.Error("after the unlock both are known")
	}
	again := newTechBench(t, st)
	again.clk.t = b.clk.t
	again.commit(loginOf(techDN, techPW))
	if !again.known("wiki", appAddr) || !again.known("wiki", otherAddr) {
		t.Error("the store has both")
	}

	// Another password: the record is gone at once, not only unread.
	changed := newTechBench(t, st)
	changed.clk.t = b.clk.t
	changed.commit(loginOf(techDN, techPW+"2"))
	if changed.known("wiki", appAddr) {
		t.Error("known under another password")
	}
	if _, err := st.Get(store.BucketSettings, techAddrPrefix+"wiki"); err == nil {
		t.Error("the record of the former password stays")
	}

	// An application that is gone: its record ends with its last address.
	b = newTechBench(t, st)
	b.commit(loginOf(techDN, techPW))
	b.signedIn("wiki", appAddr, 32, b.now())
	b.clk.add(24 * time.Hour)
	b.signedIn("wiki", otherAddr, 32, b.now())
	b.commit(nil)
	for _, c := range []struct {
		after time.Duration
		want  int
	}{{techAddrKeep - 24*time.Hour, 1}, {24 * time.Hour, 0}} {
		b.clk.add(c.after)
		b.sweep(b.now())
		n := 0
		raw, err := st.Get(store.BucketSettings, techAddrPrefix+"wiki")
		if err == nil {
			n = 1
			if !strings.Contains(string(raw), otherAddr) || strings.Contains(string(raw), appAddr) {
				t.Errorf("the record keeps the wrong addresses: %s", raw)
			}
		}
		if n != c.want {
			t.Errorf("after %s: %d records, want %d", c.after, n, c.want)
		}
	}
}

// TestTechAddrs_Expire: an address without a sign-in for 90 days leaves the
// store too, and with the last one the record.
func TestTechAddrs_Expire(t *testing.T) {
	st := openStoreOf(t, newStoreKeys(t), false)
	b := newTechBench(t, st)
	b.commit(loginOf(techDN, techPW))
	b.sweep(b.now()) // locked: nothing happens
	k := newStoreKeys(t)
	st = openStoreOf(t, k, true)
	b = newTechBench(t, st)
	b.commit(loginOf(techDN, techPW))
	b.signedIn("wiki", appAddr, 32, b.now())
	b.clk.add(techAddrKeep)
	b.sweep(b.now())
	if _, err := st.Get(store.BucketSettings, techAddrPrefix+"wiki"); err == nil {
		t.Error("the address stays in the store")
	}
	// A damaged record is learned again.
	if err := st.Put(store.BucketSettings, techAddrPrefix+"wiki", []byte("{")); err != nil {
		t.Fatal(err)
	}
	b = newTechBench(t, st)
	b.commit(loginOf(techDN, techPW))
	b.signedIn("wiki", appAddr, 32, b.now())
	b2 := newTechBench(t, st)
	b2.commit(loginOf(techDN, techPW))
	if !b2.known("wiki", appAddr) {
		t.Error("a damaged record is not replaced")
	}
}

// TestTechAddrs_OneAlert is TESTING.md 477: a hundred wrong passwords from a
// known address are one alert with a counter and few events; the alert ends
// once account.window has passed without another one.
func TestTechAddrs_OneAlert(t *testing.T) {
	b := newTechBench(t, nil)
	b.commit(loginOf(techDN, techPW))
	b.failed("wiki", appAddr, b.now())
	b.failed("chat", appAddr, b.now())
	if len(b.alerts()) != 0 || len(b.ev.take()) != 0 {
		t.Error("a wrong password from an unknown address is left to the limits")
	}
	b.signedIn("wiki", appAddr, 32, b.now())
	b.signedIn("wiki", otherAddr, 32, b.now())
	limit, window := config.Default().Ratelimit.Account.MaxFailures, config.Default().Ratelimit.Account.Window.D()
	start := b.now()
	for i := range 100 {
		if i == limit-1 {
			if len(b.alerts()) != 0 || len(b.ev.take()) != 0 {
				t.Errorf("an alert before %d wrong passwords", limit)
			}
		}
		b.failed("wiki", appAddr, b.now())
		b.signedIn("wiki", appAddr, 32, b.now()) // the application works on
		b.clk.add(time.Second)
	}
	b.failed("wiki", otherAddr, b.now())
	list := b.alerts()
	if len(list) != 1 || list[0].Object != "wiki" || list[0].Address != appAddr || list[0].Failures != 100 || !list[0].Since.Equal(start) {
		t.Fatalf("alerts: %+v", list)
	}
	evs := b.ev.take()
	if len(evs) != 1 || evs[0].Event != events.TechnicalLoginFailed || evs[0].ClientIP != appAddr || evs[0].Data["count"] != limit {
		t.Errorf("events: %+v", evs)
	}
	b.clk.add(window)
	b.sweep(b.now())
	if list := b.alerts(); len(list) != 0 {
		t.Errorf("the alert stays: %+v", list)
	}
	if evs := b.ev.take(); len(evs) != 1 || evs[0].Data["count"] != 100-limit {
		t.Errorf("the rest of the wrong passwords is not told: %+v", evs)
	}
	if b.sweep(b.now()); len(b.ev.take()) != 0 {
		t.Error("told twice")
	}
}
