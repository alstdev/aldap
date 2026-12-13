package vault

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// TestCapturePassword covers the vault side of scenarios 122 and 123
// (TESTING.md): a password the other directory accepted is kept as an
// argon2id hash, marked when it breaks the policy, and never over a
// password the account has.
func TestCapturePassword(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	must, err := f.v.CapturePassword(ctx, bob, []byte(goodPW))
	if err != nil || must {
		t.Fatalf("a good password: must change %v, %v", must, err)
	}
	r, err := f.v.password(bob.Key)
	if err != nil || !strings.HasPrefix(r.Hash, "$argon2id$") || r.Via != ViaCapture || r.MustChange || r.Imported || strings.Contains(r.Hash, goodPW) {
		t.Fatalf("record: %v %+v", err, r)
	}
	if out, err := f.v.Check(ctx, bob.Key, []byte(goodPW)); out != OK || err != nil {
		t.Fatalf("Check after the capture: %v %v", out, err)
	}
	if out, _ := f.v.Check(ctx, bob.Key, []byte(goodPW+"x")); out != Wrong {
		t.Fatalf("a wrong password after the capture: %v", out)
	}
	if own, _ := f.v.HasOwn(bob.Key); !own {
		t.Error("a captured password is an own password")
	}
	if _, err := f.v.CapturePassword(ctx, bob, []byte(goodPW2)); !errors.Is(err, ErrHasPassword) {
		t.Errorf("a second capture: %v", err)
	}
	if out, _ := f.v.Check(ctx, bob.Key, []byte(goodPW)); out != OK {
		t.Error("the first password must stay")
	}

	// «correct horse battery staple» breaks the policy: kept and marked.
	must, err = f.v.CapturePassword(ctx, alice, []byte(importPW))
	if err != nil || !must {
		t.Fatalf("a weak password: must change %v, %v", must, err)
	}
	if m, _ := f.v.MustChange(alice.Key); !m {
		t.Error("the mark is not kept")
	}
	if evs := f.ev.take(); len(evs) != 0 {
		t.Errorf("events of the vault: %+v (password_captured is the caller's)", evs)
	}
	if err := f.v.SetPassword(ctx, alice, []byte(goodPW2), ViaChange); err != nil {
		t.Fatal(err)
	}
	if m, _ := f.v.MustChange(alice.Key); m {
		t.Error("the mark stays after a new password")
	}

	// An imported hash is a password: no capture over it.
	carol := Account{Key: "0000000000000000000000000000000c", Name: "carol"}
	if _, err := f.v.ImportHash(carol, sshaValue); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.CapturePassword(ctx, carol, []byte(goodPW)); !errors.Is(err, ErrHasPassword) {
		t.Errorf("a capture over an imported hash: %v", err)
	}
	for _, a := range []Account{{}, {Key: "0000000000000000000000000000000d"}} {
		pw := []byte(goodPW)
		if a.Key != "" {
			pw = nil
		}
		if _, err := f.v.CapturePassword(ctx, a, pw); err == nil {
			t.Errorf("%+v %q: want an error", a, pw)
		}
	}
}
