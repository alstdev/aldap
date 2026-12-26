package vault

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestStage38f_ReplacePassword: a caller that knows which password it
// replaces changes that one only, also when two were set at one moment.
func TestStage38f_ReplacePassword(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	const first, second, third = "Quiet-Harbor-38f-one!", "Quiet-Harbor-38f-two!", "Quiet-Harbor-38f-three!"
	if _, err := f.v.ReplacePassword(ctx, alice, []byte(second), ViaLDAP, time.Time{}); !errors.Is(err, ErrOtherPassword) {
		t.Errorf("without a password: %v", err)
	}
	if err := f.v.SetPassword(ctx, alice, []byte(first), ViaLink); err != nil {
		t.Fatal(err)
	}
	opened, _, err := f.v.PasswordSetAt(alice.Key)
	if err != nil {
		t.Fatal(err)
	}
	set, err := f.v.ReplacePassword(ctx, alice, []byte(second), ViaLDAP, opened)
	if err != nil {
		t.Fatal(err)
	}
	if now, _, err := f.v.PasswordSetAt(alice.Key); err != nil || !now.Equal(set) || now.Equal(opened) {
		t.Errorf("set at %v, told %v, before %v: %v", now, set, opened, err)
	}
	if _, err := f.v.ReplacePassword(ctx, alice, []byte(third), ViaLDAP, opened); !errors.Is(err, ErrOtherPassword) {
		t.Errorf("with the former password: %v", err)
	}
	if out, err := f.v.Check(ctx, alice.Key, []byte(second)); err != nil || out != OK {
		t.Errorf("the password in force: %v %v", out, err)
	}
	if _, err := f.v.ReplacePassword(ctx, alice, []byte(third), ViaLDAP, set); err != nil {
		t.Errorf("with the password in force: %v", err)
	}
}

// TestStage38f_ImportedKeepsMarks: the first sign-in with an imported hash
// replaces the hash only: a change an administrator requires stays until a
// new password is set.
func TestStage38f_ImportedKeepsMarks(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	if _, err := f.v.ImportHash(alice, sshaValue); err != nil {
		t.Fatal(err)
	}
	if err := f.v.RequireChange(alice, AgeMain, "anna.admin"); err != nil {
		t.Fatal(err)
	}
	before, err := f.v.password(alice.Key)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := f.v.Check(ctx, alice.Key, []byte(importPW)); err != nil || out != OK {
		t.Fatalf("check: %v %v", out, err)
	}
	after, err := f.v.password(alice.Key)
	if err != nil {
		t.Fatal(err)
	}
	if after.Imported || after.Names != nil || after.Hash == before.Hash {
		t.Fatalf("the hash was not replaced: %+v", after)
	}
	if after.passwordFlags != before.passwordFlags || !after.Set.Equal(before.Set) || after.Via != ViaImport {
		t.Errorf("the marks: %+v, before %+v", after, before)
	}
	if got, err := f.v.FlagsOf(alice.Key, AgeMain); err != nil || got.Required != RequiredAdmin {
		t.Errorf("the required change: %+v %v", got, err)
	}
	if err := f.v.SetPassword(ctx, alice, []byte("Quiet-Harbor-38f-new!"), ViaChange); err != nil {
		t.Fatal(err)
	}
	if got, err := f.v.FlagsOf(alice.Key, AgeMain); err != nil || got.Required != "" {
		t.Errorf("after a new password: %+v %v", got, err)
	}
}
