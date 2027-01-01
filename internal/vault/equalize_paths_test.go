package vault

import (
	"context"
	"testing"
	"time"
)

// TestEqualize_ConsolePassword_RaisedCosts: a console password keeps the
// costs it was hashed with. After the costs are raised, a wrong console
// password waits until the time of the placeholder, as a wrong own
// password does (SPEC §18.1); a right one does not wait.
func TestEqualize_ConsolePassword_RaisedCosts(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	withCosts(t, f, floorCosts)
	setConsole(t, f, alice, consolePW)
	withCosts(t, f, raisedCosts)
	w := &waits{}
	f.v.sleep = w.sleep
	f.v.learnCosts()
	f.v.h.noteDummy(time.Hour)

	t0 := time.Now()
	if out, err := f.v.CheckConsolePassword(ctx, alice.Key, []byte("Wrong-console-pass-77")); err != nil || out != Wrong {
		t.Fatalf("check: %v %v", out, err)
	}
	spent := time.Since(t0)
	if got := w.take(); len(got) != 1 || got[0] > time.Hour || got[0] < time.Hour-spent {
		t.Fatalf("waits after a placeholder of an hour, the check took %v: %v", spent, got)
	}
	if out, err := f.v.CheckConsolePassword(ctx, alice.Key, []byte(consolePW)); err != nil || out != OK {
		t.Fatalf("sign-in: %v %v", out, err)
	}
	if got := w.take(); len(got) != 0 {
		t.Fatalf("a correct admin panel password waited: %v", got)
	}
}

// TestLearnCosts_ConsoleHashes: the placeholder takes the costs of the
// slowest console password too, so an account without a console password
// is not refused faster than one with an older console hash; once that
// console password is removed, the placeholder comes down at the next
// read.
func TestLearnCosts_ConsoleHashes(t *testing.T) {
	f := newFixture(t)
	withCosts(t, f, raisedCosts)
	setConsole(t, f, alice, consolePW)
	withCosts(t, f, floorCosts) // the administrator lowers the costs
	f.v.learnCosts()
	if got := f.v.h.placeholder(); got != raisedCosts {
		t.Fatalf("placeholder %+v, want the costs of the admin panel hash %+v", got, raisedCosts)
	}
	if err := f.v.DeleteConsolePassword(alice.Key); err != nil {
		t.Fatal(err)
	}
	f.clk.add(rescanEvery)
	f.v.learnCosts()
	if got := f.v.h.placeholder(); got != floorCosts {
		t.Fatalf("placeholder %+v after the admin panel password was removed, want %+v", got, floorCosts)
	}
}

// TestLearnCosts_ImportedArgon2: an imported argon2 hash slower than the
// costs in force raises the placeholder like an own hash.
func TestLearnCosts_ImportedArgon2(t *testing.T) {
	f := newFixture(t) // the light costs of the fixture, below those of the import
	if _, err := f.v.ImportHash(alice, argon2idVal); err != nil {
		t.Fatal(err)
	}
	f.v.learnCosts()
	want := Params{Memory: 1024, Time: 2, Threads: 1}
	if got := f.v.h.placeholder(); got != want {
		t.Fatalf("placeholder %+v, want the costs of the imported hash %+v", got, want)
	}
}

// TestEqualize_Imported_WaitsNotComputes: a wrong password for an imported
// hash waits the rest of the time of the placeholder, instead of adding a
// whole placeholder to the imported check, which made it slower than an
// unknown name. Before the first placeholder it computes one.
func TestEqualize_Imported_WaitsNotComputes(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.v.ImportHash(alice, sshaValue); err != nil {
		t.Fatal(err)
	}
	w := &waits{}
	f.v.sleep = w.sleep
	wrong := []byte("not " + importPW)

	// No placeholder yet: one is computed and gives the average.
	if out, err := f.v.Check(ctx, alice.Key, wrong); err != nil || out != Wrong {
		t.Fatalf("check: %v %v", out, err)
	}
	if got := w.take(); len(got) != 0 || f.v.DummyCost(8) == 0 {
		t.Fatalf("before the first placeholder: waits %v, average %v", got, f.v.DummyCost(8))
	}

	// With an average: the rest of it, nothing computed (the average stays).
	f.v.h.dummyNS.Store(0)
	f.v.h.noteDummy(time.Hour)
	t0 := time.Now()
	if out, err := f.v.Check(ctx, alice.Key, wrong); err != nil || out != Wrong {
		t.Fatalf("check: %v %v", out, err)
	}
	spent := time.Since(t0)
	if got := w.take(); len(got) != 1 || got[0] > time.Hour || got[0] < time.Hour-spent {
		t.Fatalf("waits after a placeholder of an hour, the check took %v: %v", spent, got)
	}
	if got := f.v.DummyCost(8); got != time.Hour {
		t.Fatalf("a placeholder was computed: average %v", got)
	}
}

// TestLearnCosts_AfterErase: deleting the secrets of a person removes the
// slowest hash; the placeholder comes down at the next read.
func TestLearnCosts_AfterErase(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	withCosts(t, f, raisedCosts)
	if err := f.v.SetPassword(ctx, alice, []byte("S3CR3T-own-Passw0rd-a17"), ViaLink); err != nil {
		t.Fatal(err)
	}
	withCosts(t, f, floorCosts)
	f.v.learnCosts()
	if got := f.v.h.placeholder(); got != raisedCosts {
		t.Fatalf("placeholder %+v, want %+v", got, raisedCosts)
	}
	if deleted, err := f.v.DeleteSecrets(alice.Key); err != nil || !deleted {
		t.Fatalf("delete: %v %v", deleted, err)
	}
	f.clk.add(rescanEvery)
	f.v.learnCosts()
	if got := f.v.h.placeholder(); got != floorCosts {
		t.Fatalf("placeholder %+v after the erasure, want %+v", got, floorCosts)
	}
}
