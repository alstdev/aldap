package store

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"
)

// TestStore_MAC: the value depends on the label, on every part and on
// how the parts are split; it needs the open store, survives a restart
// and a rekey, and differs between stores.
func TestStore_MAC(t *testing.T) {
	t.Parallel()
	s, dir, h1, h2 := newStore(t)
	base, err := s.MAC("link", []byte("account"), []byte("code"))
	if err != nil || len(base) != 32 {
		t.Fatalf("MAC = %d bytes, %v", len(base), err)
	}
	again, _ := s.MAC("link", []byte("account"), []byte("code"))
	if !bytes.Equal(base, again) {
		t.Fatal("MAC is not stable")
	}
	for name, parts := range map[string][][]byte{
		"other part":     {[]byte("account"), []byte("c0de")},
		"moved boundary": {[]byte("accoun"), []byte("tcode")},
		"joined":         {[]byte("accountcode")},
		"extra empty":    {[]byte("account"), []byte("code"), nil},
		"none":           nil,
	} {
		got, err := s.MAC("link", parts...)
		if err != nil || bytes.Equal(got, base) {
			t.Errorf("%s: equal to the base value (%v)", name, err)
		}
	}
	if got, _ := s.MAC("other", []byte("account"), []byte("code")); bytes.Equal(got, base) {
		t.Fatal("the label does not separate the uses")
	}
	if got, _ := s.MAC("linkaccount", []byte("code")); bytes.Equal(got, base) {
		t.Fatal("label and part run together")
	}

	// Rekey keeps the data key, so the value stays.
	n1, n2 := testHalves(t)
	if err := s.Rekey(h1, h2, n1, n2); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.MAC("link", []byte("account"), []byte("code")); !bytes.Equal(got, base) {
		t.Fatal("MAC changed after a rekey")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MAC("link"); !errors.Is(err, ErrLocked) {
		t.Fatalf("MAC of a closed store = %v", err)
	}
	s2 := mustOpen(t, dir)
	if _, err := s2.MAC("link", []byte("account"), []byte("code")); !errors.Is(err, ErrLocked) {
		t.Fatalf("MAC of a locked store = %v", err)
	}
	if err := s2.Unlock(n1, n2); err != nil {
		t.Fatal(err)
	}
	if got, _ := s2.MAC("link", []byte("account"), []byte("code")); !bytes.Equal(got, base) {
		t.Fatal("MAC changed after a restart")
	}
	other, _, _, _ := newStore(t)
	if got, _ := other.MAC("link", []byte("account"), []byte("code")); bytes.Equal(got, base) {
		t.Fatal("two stores give one MAC")
	}
}

// TestMigrate_AddsBuckets: a store of an older schema gains the buckets
// added since (own passwords in schema 3, the web sign-in counters in
// schema 4, the personal data records in schema 5, the console passwords
// and links in schema 9, the marks of activity and the accounts that lost
// access in schema 10, the applications of the console in schema 11, the
// passwords of applications in schema 12, the drafts of the console in
// schema 13, the lock for inactivity in schema 14, the sign-in history
// in schema 15, the links for connecting 2FA in schema 16, the log of
// values in schema 19, the chain of the log of actions in schema 20, the
// accounts that wait for a decision and those that start with a link in schema
// 23) and keeps its records.
func TestMigrate_AddsBuckets(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		schema uint32
		added  []string
	}{
		{2, []string{BucketPasswords, BucketLinks, BucketTOTP, BucketSettings, BucketWebCounters, BucketPrivacy, BucketNoticeAcks, BucketPrivacyLog, BucketDataRequests, BucketDataCopies, BucketPlannedDeletion, BucketConsolePasswords, BucketConsoleLinks, BucketActivity, BucketAccessLost, BucketConsoleApps, BucketAppPasswords, BucketConsoleConfig, BucketInactivity, BucketSigninHistory, BucketTOTPLinks, BucketBrowsers, BucketSystems, BucketChangeValues, BucketPrivacyChain, BucketSigninChain, BucketValuesChain, BucketLogins, BucketNameHeld, BucketLinkOnly}},
		{3, []string{BucketWebCounters, BucketPrivacy, BucketNoticeAcks, BucketPrivacyLog, BucketDataRequests, BucketDataCopies, BucketPlannedDeletion, BucketConsolePasswords, BucketConsoleLinks, BucketActivity, BucketAccessLost, BucketConsoleApps, BucketAppPasswords, BucketConsoleConfig, BucketInactivity, BucketSigninHistory, BucketTOTPLinks, BucketBrowsers, BucketSystems, BucketChangeValues, BucketPrivacyChain, BucketSigninChain, BucketValuesChain, BucketLogins, BucketNameHeld, BucketLinkOnly}},
		{4, []string{BucketPrivacy, BucketNoticeAcks, BucketPrivacyLog, BucketDataRequests, BucketDataCopies, BucketPlannedDeletion, BucketConsolePasswords, BucketConsoleLinks, BucketActivity, BucketAccessLost, BucketConsoleApps, BucketAppPasswords, BucketConsoleConfig, BucketInactivity, BucketSigninHistory, BucketTOTPLinks, BucketBrowsers, BucketSystems, BucketChangeValues, BucketPrivacyChain, BucketSigninChain, BucketValuesChain, BucketLogins, BucketNameHeld, BucketLinkOnly}},
		{5, []string{BucketPrivacyLog, BucketDataRequests, BucketDataCopies, BucketPlannedDeletion, BucketConsolePasswords, BucketConsoleLinks, BucketActivity, BucketAccessLost, BucketConsoleApps, BucketAppPasswords, BucketConsoleConfig, BucketInactivity, BucketSigninHistory, BucketTOTPLinks, BucketBrowsers, BucketSystems, BucketChangeValues, BucketPrivacyChain, BucketSigninChain, BucketValuesChain, BucketLogins, BucketNameHeld, BucketLinkOnly}},
		{6, []string{BucketDataCopies, BucketPlannedDeletion, BucketConsolePasswords, BucketConsoleLinks, BucketActivity, BucketAccessLost, BucketConsoleApps, BucketAppPasswords, BucketConsoleConfig, BucketInactivity, BucketSigninHistory, BucketTOTPLinks, BucketBrowsers, BucketSystems, BucketChangeValues, BucketPrivacyChain, BucketSigninChain, BucketValuesChain, BucketLogins, BucketNameHeld, BucketLinkOnly}},
		{7, []string{BucketPlannedDeletion, BucketConsolePasswords, BucketConsoleLinks, BucketActivity, BucketAccessLost, BucketConsoleApps, BucketAppPasswords, BucketConsoleConfig, BucketInactivity, BucketSigninHistory, BucketTOTPLinks, BucketBrowsers, BucketSystems, BucketChangeValues, BucketPrivacyChain, BucketSigninChain, BucketValuesChain, BucketLogins, BucketNameHeld, BucketLinkOnly}},
		{8, []string{BucketConsolePasswords, BucketConsoleLinks, BucketActivity, BucketAccessLost, BucketConsoleApps, BucketAppPasswords, BucketConsoleConfig, BucketInactivity, BucketSigninHistory, BucketTOTPLinks, BucketBrowsers, BucketSystems, BucketChangeValues, BucketPrivacyChain, BucketSigninChain, BucketValuesChain, BucketLogins, BucketNameHeld, BucketLinkOnly}},
		{9, []string{BucketActivity, BucketAccessLost, BucketConsoleApps, BucketAppPasswords, BucketConsoleConfig, BucketInactivity, BucketSigninHistory, BucketTOTPLinks, BucketBrowsers, BucketSystems, BucketChangeValues, BucketPrivacyChain, BucketSigninChain, BucketValuesChain, BucketLogins, BucketNameHeld, BucketLinkOnly}},
		{11, []string{BucketAppPasswords, BucketConsoleConfig, BucketInactivity, BucketSigninHistory, BucketTOTPLinks, BucketBrowsers, BucketSystems, BucketChangeValues, BucketPrivacyChain, BucketSigninChain, BucketValuesChain, BucketLogins, BucketNameHeld, BucketLinkOnly}},
		{12, []string{BucketConsoleConfig, BucketInactivity, BucketSigninHistory, BucketTOTPLinks, BucketBrowsers, BucketSystems, BucketChangeValues, BucketPrivacyChain, BucketSigninChain, BucketValuesChain, BucketLogins, BucketNameHeld, BucketLinkOnly}},
		{14, []string{BucketSigninHistory, BucketTOTPLinks, BucketBrowsers, BucketSystems, BucketChangeValues, BucketPrivacyChain, BucketSigninChain, BucketValuesChain, BucketLogins, BucketNameHeld, BucketLinkOnly}},
		{15, []string{BucketTOTPLinks, BucketBrowsers, BucketSystems, BucketChangeValues, BucketPrivacyChain, BucketSigninChain, BucketValuesChain, BucketLogins, BucketNameHeld, BucketLinkOnly}},
		{16, []string{BucketBrowsers, BucketSystems, BucketChangeValues, BucketPrivacyChain, BucketSigninChain, BucketValuesChain, BucketLogins, BucketNameHeld, BucketLinkOnly}},
		{17, []string{BucketSystems, BucketChangeValues, BucketPrivacyChain, BucketSigninChain, BucketValuesChain, BucketLogins, BucketNameHeld, BucketLinkOnly}},
		{18, []string{BucketChangeValues, BucketPrivacyChain, BucketSigninChain, BucketValuesChain, BucketLogins, BucketNameHeld, BucketLinkOnly}},
		{19, []string{BucketPrivacyChain, BucketSigninChain, BucketValuesChain, BucketLogins, BucketNameHeld, BucketLinkOnly}},
		{20, []string{BucketSigninChain, BucketValuesChain, BucketLogins, BucketNameHeld, BucketLinkOnly}},
		{21, []string{BucketLogins, BucketNameHeld, BucketLinkOnly}},
		{22, []string{BucketNameHeld, BucketLinkOnly}},
	} {
		t.Run(fmt.Sprintf("from_%d", tt.schema), func(t *testing.T) {
			t.Parallel()
			s, dir, h1, h2 := newStore(t)
			if err := s.Put(BucketBlocks, "k", []byte("v")); err != nil {
				t.Fatal(err)
			}
			if err := s.update(func(tx *bolt.Tx) error {
				for _, b := range tt.added {
					if err := tx.DeleteBucket([]byte(b)); err != nil {
						return err
					}
				}
				s.hdr.schema = tt.schema
				return s.hdr.write(tx)
			}); err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s2 := mustOpen(t, dir)
			if s2.Schema() != SchemaVersion || SchemaVersion != 23 {
				t.Fatalf("schema = %d", s2.Schema())
			}
			if err := s2.Unlock(h1, h2); err != nil {
				t.Fatal(err)
			}
			if v, err := s2.Get(BucketBlocks, "k"); err != nil || string(v) != "v" {
				t.Fatalf("record after migration = %q, %v", v, err)
			}
			for _, b := range tt.added {
				if err := s2.Put(b, "k", []byte("v")); err != nil {
					t.Fatalf("%s: %v", b, err)
				}
				if v, err := s2.Get(b, "k"); err != nil || string(v) != "v" {
					t.Fatalf("%s: %q, %v", b, v, err)
				}
				if keys, err := s2.Keys(b); err != nil || len(keys) != 1 {
					t.Fatalf("%s: keys %v, %v", b, keys, err)
				}
			}
		})
	}
}

// TestForEachPrefix_Keys: the walk sees only the records under the prefix,
// in key order; HasPrefix answers without opening a record.
func TestForEachPrefix_Keys(t *testing.T) {
	s, _, _, _ := newStore(t)
	if err := s.Put(BucketPrivacyLog, "a/2", []byte("a/2")); err != nil {
		t.Fatal(err)
	}
	if err := s.PutMany(BucketPrivacyLog, map[string][]byte{"a/1": []byte("a/1"), "ab/1": []byte("ab/1"), "b/1": []byte("b/1")}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutMany(BucketPrivacyLog, map[string][]byte{"": nil}); err == nil {
		t.Fatal("empty key stored")
	}
	var got []string
	if err := s.ForEachPrefix(BucketPrivacyLog, "a/", func(k string, v []byte) error {
		if k != string(v) {
			t.Errorf("%s = %s", k, v)
		}
		got = append(got, k)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "a/1,a/2" {
		t.Fatalf("walk = %v", got)
	}
	for prefix, want := range map[string]bool{"a/": true, "ab/": true, "c/": false, "b/2": false} {
		if has, err := s.HasPrefix(BucketPrivacyLog, prefix); err != nil || has != want {
			t.Errorf("HasPrefix(%q) = %v, %v", prefix, has, err)
		}
	}
}
