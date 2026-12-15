package vault

import (
	"context"
	"errors"
	"testing"

	"aldap/internal/store"
)

// TestDeleteSecrets: the password with its history and NT hash, the 2FA
// secret and the link of the key go; another account keeps its own; no
// event is sent (SPEC §27.5).
func TestDeleteSecrets(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	for _, a := range []Account{alice, bob} {
		if err := f.v.SetPassword(ctx, a, []byte(goodPW), ViaChange); err != nil {
			t.Fatal(err)
		}
		f.enroll(t, a)
		if _, err := f.v.CreateLink(a, PurposePassword, "admin"); err != nil {
			t.Fatal(err)
		}
	}
	panel := "admin:" + alice.Key
	f.enroll(t, Account{Key: panel, Name: alice.Name})
	f.ev.take()
	if ok, err := f.v.HasSecrets(alice.Key); !ok || err != nil {
		t.Fatalf("HasSecrets before: %v, %v", ok, err)
	}
	ok, err := f.v.DeleteSecrets(alice.Key, panel, "")
	if err != nil || !ok {
		t.Fatalf("DeleteSecrets = %v, %v", ok, err)
	}
	for _, key := range []string{alice.Key, panel} {
		for _, b := range secretBuckets {
			if _, err := f.st.Get(b, key); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("%s of %s: %v", b, key, err)
			}
		}
		if ok, err := f.v.HasSecrets(key); ok || err != nil {
			t.Errorf("HasSecrets(%s) after: %v, %v", key, ok, err)
		}
	}
	keys, err := f.v.SecretKeys()
	if err != nil || len(keys) != 1 || !keys[bob.Key] {
		t.Fatalf("SecretKeys = %v, %v", keys, err)
	}
	if out, err := f.v.Check(ctx, bob.Key, []byte(goodPW)); err != nil || out != OK {
		t.Fatalf("bob: %v, %v", out, err)
	}
	if evs := f.ev.take(); len(evs) != 0 {
		t.Fatalf("events %v", evs)
	}
	if ok, err := f.v.DeleteSecrets(alice.Key); ok || err != nil {
		t.Fatalf("second DeleteSecrets = %v, %v", ok, err)
	}
}
