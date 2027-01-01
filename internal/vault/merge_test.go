package vault

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"aldap/internal/events"
	"aldap/internal/store"
)

// putLegacy writes a 2FA record as stores before one 2FA per account kept
// it: no origin.
func putLegacy(t *testing.T, f *fixture, key string, secret []byte) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"secret": secret, "enrolled": f.clk.now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.Put(store.BucketTOTP, key, raw); err != nil {
		t.Fatal(err)
	}
}

// TestMergeTOTP covers TESTING 222: both secrets — the console one stays
// (link) with a notice; the console secret only — link; the page secret
// only — self; the old links of the console 2FA are revoked; a second
// pass changes nothing.
func TestMergeTOTP(t *testing.T) {
	f := newFixture(t)
	carol := Account{Key: "0000000000000000000000000000000c", Name: "carol.clark"}
	consoleA, pageA := newSecret(t), newSecret(t)
	putLegacy(t, f, legacyConsolePrefix+alice.Key, consoleA)
	putLegacy(t, f, alice.Key, pageA)
	consoleB := newSecret(t)
	putLegacy(t, f, legacyConsolePrefix+bob.Key, consoleB)
	putLegacy(t, f, carol.Key, newSecret(t))
	// An old link for connecting the console 2FA.
	old, err := json.Marshal(linkRecord{MAC: []byte("x"), Purpose: legacyConsolePurpose, Account: bob.Name, By: "admin",
		Created: f.clk.now(), Expires: f.clk.now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.Put(store.BucketLinks, legacyConsolePrefix+bob.Key, old); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.CreateLink(carol, PurposePassword, "admin"); err != nil {
		t.Fatal(err)
	}
	f.ev.take()
	names := map[string]string{alice.Key: alice.Name, bob.Key: bob.Name}
	rep, err := f.v.MergeTOTP(func(k string) string { return names[k] })
	if err != nil {
		t.Fatal(err)
	}
	if rep != (MergeReport{Merged: 1, Moved: 1, Self: 1, Links: 1}) {
		t.Fatalf("report: %+v", rep)
	}
	evs := f.ev.take()
	schematestCheck(t, evs)
	got := map[string]map[string]any{}
	for _, e := range evs {
		got[e.Event+" "+e.Account] = e.Data
	}
	if len(evs) != 3 || got[events.TOTPMerged+" "+alice.Name]["both"] != true || got[events.TOTPMerged+" "+bob.Name]["both"] != false ||
		got[events.PasswordLinkRevoked+" "+bob.Name]["reason"] != RevokedUpgrade || got[events.PasswordLinkRevoked+" "+bob.Name]["purpose"] != PurposeConsole {
		t.Fatalf("events: %+v", evs)
	}
	for _, tt := range []struct {
		key    string
		secret []byte
		origin string
		merged bool
	}{{alice.Key, consoleA, OriginLink, true}, {bob.Key, consoleB, OriginLink, false}, {carol.Key, nil, OriginSelf, false}} {
		info, ok, err := f.v.TOTPOf(tt.key)
		if err != nil || !ok || info.Origin != tt.origin || info.Merged != tt.merged {
			t.Fatalf("%s: %+v %v %v", tt.key, info, ok, err)
		}
		if tt.secret != nil {
			if state, _ := f.v.CheckTOTP(tt.key, f.code(tt.secret)); state != CodeGood {
				t.Fatalf("%s: the admin panel secret does not work", tt.key)
			}
		}
	}
	if state, _ := f.v.TOTPValid(alice.Key, f.code(pageA)); state == CodeGood {
		t.Fatal("the page secret of a merged account still works")
	}
	for _, k := range []string{legacyConsolePrefix + alice.Key, legacyConsolePrefix + bob.Key} {
		if _, err := f.st.Get(store.BucketTOTP, k); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("old record %s kept: %v", k, err)
		}
	}
	if _, err := f.st.Get(store.BucketLinks, legacyConsolePrefix+bob.Key); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("old link kept: %v", err)
	}
	if _, ok, _ := f.v.LinkOf(carol.Key, PurposePassword); !ok {
		t.Fatal("a password link was revoked")
	}
	// The notice goes once the person closes it.
	if err := f.v.CloseMerged(alice.Key); err != nil {
		t.Fatal(err)
	}
	if info, _, _ := f.v.TOTPOf(alice.Key); info.Merged {
		t.Fatal("notice kept after closing")
	}
	if err := f.v.CloseMerged("0000000000000000000000000000000d"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("close without 2FA: %v", err)
	}
	// A second pass changes nothing.
	rep, err = f.v.MergeTOTP(func(string) string { return "" })
	if err != nil || rep.Changed() {
		t.Fatalf("second pass: %+v, %v", rep, err)
	}
	if evs := f.ev.take(); len(evs) != 0 {
		t.Fatalf("events of the second pass: %+v", evs)
	}
	if origins, _ := f.v.TOTPOrigins(); len(origins) != 3 || origins[alice.Key] != OriginLink || origins[carol.Key] != OriginSelf {
		t.Fatalf("origins: %v", origins)
	}
}

// TestMergeTOTP_UnknownName: an account the copies do not name is
// reported by its key.
func TestMergeTOTP_UnknownName(t *testing.T) {
	f := newFixture(t)
	putLegacy(t, f, legacyConsolePrefix+alice.Key, newSecret(t))
	f.ev.take()
	if _, err := f.v.MergeTOTP(func(string) string { return "" }); err != nil {
		t.Fatal(err)
	}
	if evs := f.ev.take(); len(evs) != 1 || evs[0].Account != alice.Key {
		t.Fatalf("events: %+v", evs)
	}
}
