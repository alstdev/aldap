package vault

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
)

// TestStage38d_ThreeKindsOfPassword (N10): the password of the console, the
// own one and those of the applications differ, whichever is set last.
func TestStage38d_ThreeKindsOfPassword(t *testing.T) {
	ctx := context.Background()
	const other = consolePW + "-Other"
	refused := func(t *testing.T, what string, err error, rule Rule) {
		t.Helper()
		if !slices.Equal(policyRules(err), []Rule{rule}) {
			t.Errorf("%s: %v, want %s", what, err, rule)
		}
	}
	t.Run("console after an application", func(t *testing.T) {
		f := newFixture(t)
		if err := f.v.SetAppPassword(ctx, alice, "mail", []byte(consolePW), nil); err != nil {
			t.Fatal(err)
		}
		_, err := f.v.ConsoleHash(ctx, alice, []byte(consolePW))
		refused(t, "the password of an application for the admin panel", err, RuleAppPassword)
		if _, err := f.v.ConsoleHash(ctx, alice, []byte(other)); err != nil {
			t.Errorf("another password for the admin panel: %v", err)
		}
		if _, err := f.v.ConsoleHash(ctx, bob, []byte(consolePW)); err != nil {
			t.Errorf("the password of somebody else: %v", err)
		}
	})
	t.Run("application after the admin panel", func(t *testing.T) {
		f := newFixture(t)
		setConsole(t, f, alice, consolePW)
		refused(t, "the password of the admin panel for an application", f.v.SetAppPassword(ctx, alice, "mail", []byte(consolePW), nil), RuleOtherPassword)
		if o, err := f.v.CheckApp(ctx, alice.Key, "mail", []byte(consolePW)); o == OK {
			t.Errorf("kept all the same: %v %v", o, err)
		}
		if err := f.v.SetAppPassword(ctx, alice, "mail", []byte(other), nil); err != nil {
			t.Errorf("another password for the application: %v", err)
		}
	})
}

// TestStage38d_CapturedPasswordTold (N13): a password kept at a sign-in is a
// change of a secret made by the person; one that is not kept is none.
func TestStage38d_CapturedPasswordTold(t *testing.T) {
	f := newFixture(t)
	var told []string
	f.v.onChange = func(a Account, secret, by string) {
		// The locks of the account are free: the log of values reads it.
		if ok, err := f.v.HasOwn(a.Key); !ok || err != nil {
			t.Errorf("told before the password was kept: %v %v", ok, err)
		}
		told = append(told, fmt.Sprintf("%s %s %s", a.Key, secret, by))
	}
	for range 2 {
		if _, err := f.v.CapturePassword(t.Context(), alice, []byte(goodPW)); err != nil && !errors.Is(err, ErrHasPassword) {
			t.Fatal(err)
		}
	}
	if want := []string{alice.Key + " " + SecretPassword + " " + alice.Name}; !slices.Equal(told, want) {
		t.Errorf("told %q, want %q", told, want)
	}
}

// TestStage38d_ImportedArgon2Lanes (N16): the use of the processor of an
// imported argon2 hash is counted whole, however many lanes share it.
func TestStage38d_ImportedArgon2Lanes(t *testing.T) {
	const rest = "$c29tZXNhbHRzb21lc2FsdA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	for _, tc := range []struct {
		name  string
		own   Params
		costs string
		ok    bool
	}{
		{"four times the memory and the passes of the settings", Params{Memory: 64 << 10, Time: 3, Threads: 4}, "m=262144,t=3,p=4", true},
		{"the memory of the settings with one lane", Params{Memory: 64 << 10, Time: 3, Threads: 4}, "m=65536,t=3,p=1", true},
		{"more passes shared by many lanes", Params{Memory: 64 << 10, Time: 3, Threads: 4}, "m=262144,t=4,p=16", false},
		{"four times the time shared by sixteen lanes", Params{Memory: 64 << 10, Time: 3, Threads: 4}, "m=262144,t=12,p=16", false},
		{"more passes, less memory", Params{Memory: 64 << 10, Time: 3, Threads: 4}, "m=65536,t=12,p=16", true},
		{"settings of the least costs", Params{Memory: MinMemoryKiB, Time: MinTime, Threads: 1}, fmt.Sprintf("m=%d,t=%d,p=16", 4*MinMemoryKiB, 4*MinTime), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.v.h.p = tc.own
			_, err := f.v.ImportedScheme("{ARGON2}$argon2id$v=19$" + tc.costs + rest)
			if tc.ok && err != nil || !tc.ok && !errors.Is(err, ErrHashCost) {
				t.Errorf("%s: %v", tc.costs, err)
			}
		})
	}
}

// TestStage38d_HasImported (N9): only the same hash that still waits for
// the first sign-in counts.
func TestStage38d_HasImported(t *testing.T) {
	f := newFixture(t)
	has := func(value string) bool {
		t.Helper()
		ok, err := f.v.HasImported(alice.Key, value)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if has(sshaValue) {
		t.Error("before the import")
	}
	if _, err := f.v.ImportHash(alice, sshaValue); err != nil {
		t.Fatal(err)
	}
	if !has(sshaValue) || has(ssha256Value) {
		t.Error("after the import: the same hash only")
	}
	if r, err := f.v.Check(t.Context(), alice.Key, []byte(importPW)); err != nil || r != OK {
		t.Fatalf("the first sign-in: %v %v", r, err)
	}
	if has(sshaValue) {
		t.Error("after the first sign-in the password is an own one")
	}
}
