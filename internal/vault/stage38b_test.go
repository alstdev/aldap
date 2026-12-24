package vault

// Tests of Stage 38b: the costs and the answer time of imported hashes,
// the main password and the passwords of applications, a lock for each
// account.

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// defaultHash are the defaults of [vault.hash].
var defaultHash = Params{Memory: 64 * 1024, Time: 3, Threads: 1}

// brokenRules returns the rules a refusal names.
func brokenRules(t *testing.T, err error) []Rule {
	t.Helper()
	var pe *PolicyError
	if !errors.As(err, &pe) {
		t.Fatalf("not a refusal of the rules: %v", err)
	}
	return pe.Rules
}

// TestImported_BcryptTime: a wrong password of an account with an imported
// bcrypt hash takes as long as an unknown name and as a wrong password of
// an account with an own hash (limit 1.5, as the tests of the
// placeholder).
func TestImported_BcryptTime(t *testing.T) {
	f := newFixture(t) // light costs of [vault.hash]
	raw, err := bcrypt.GenerateFromPassword([]byte("Right-Password-2026"), unitBcryptCost+1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.ImportHash(Account{Key: "ann", Name: "ann"}, "{CRYPT}"+string(raw)); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := f.v.SetPassword(ctx, bob, []byte(goodPW), ViaLink); err != nil {
		t.Fatal(err)
	}
	wrong := func(key string) func() {
		return func() {
			if out, err := f.v.Check(ctx, key, []byte("wrong")); err != nil || out != Wrong {
				t.Fatal(out, err)
			}
		}
	}
	unknownName := func() {
		if err := f.v.Dummy(ctx, []byte("wrong")); err != nil {
			t.Fatal(err)
		}
	}
	for name, key := range map[string]string{"imported": "ann", "own": bob.Key} {
		known, unknown := fastestOfPairs(wrong(key), unknownName)
		if known > unknown*3/2 || unknown > known*3/2 {
			t.Errorf("%s: a wrong password took %v, an unknown name %v", name, known.Round(time.Millisecond), unknown.Round(time.Millisecond))
		}
	}
	took, _ := fastestOfPairs(unknownName, func() {})
	if d := f.v.DummyCost(5); d*3/2 < took {
		t.Errorf("a refusal that computes nothing waits %v, an unknown name takes %v", d, took)
	}
}

// TestImported_ShaCryptTime: the same for SHA-crypt with many rounds, for
// a short and for a long password: every round hashes the password again. A
// password longer than the crypt library takes is wrong and not hashed.
func TestImported_ShaCryptTime(t *testing.T) {
	f := newFixture(t)
	const rounds, salt = 10000, "saltsaltsaltsalt"
	right := strings.Repeat("Right-Password-2026", 40)
	value := "{CRYPT}$6$rounds=10000$" + salt + "$" + shaCrypt(true, []byte(right), []byte(salt), rounds)
	if _, err := f.v.ImportHash(Account{Key: "ann", Name: "ann"}, value); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, wrong := range []string{"wrong", strings.Repeat("wrong", 80), right} {
		known, unknown := fastestOfPairs(func() {
			if out, err := f.v.Check(ctx, "ann", []byte(wrong)); err != nil || out != Wrong {
				t.Fatal(out, err)
			}
		}, func() {
			if err := f.v.Dummy(ctx, []byte(wrong)); err != nil {
				t.Fatal(err)
			}
		})
		if known > unknown*3/2 || unknown > known*3/2 {
			t.Errorf("%d bytes: a wrong password took %v, an unknown name %v", len(wrong), known.Round(time.Millisecond), unknown.Round(time.Millisecond))
		}
	}
	start := time.Now()
	if _, err := f.v.verifyImported(ctx, value, make([]byte, 1<<20)); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("a password of a megabyte took %v", d)
	}
}

// TestImportedTimes_LengthFactor: the share of a long password is that of
// the blocks a round hashes.
func TestImportedTimes_LengthFactor(t *testing.T) {
	for _, tt := range []struct {
		c        importedCost
		n        int
		min, max float64
	}{
		{importedCost{importedKind{kind: kindBcrypt}, 12}, 400, 1, 1},
		{importedCost{importedKind{kind: kindShaCrypt, sha512: true}, 5000}, unitPassword, 1, 1},
		{importedCost{importedKind{kind: kindShaCrypt, sha512: true}, 5000}, 400, 6, 8},
		{importedCost{importedKind{kind: kindShaCrypt}, 5000}, 400, 7, 12},
		{importedCost{importedKind{kind: kindShaCrypt}, 5000}, 0, 0.5, 1},
	} {
		if got := tt.c.lengthFactor(tt.n); got < tt.min || got > tt.max {
			t.Errorf("%+v, %d bytes: %.2f, want %.1f-%.1f", tt.c, tt.n, got, tt.min, tt.max)
		}
	}
}

// TestAccountLocks: calls for one account go one at a time, others do not
// wait, and nothing is kept once nobody holds a lock.
func TestAccountLocks(t *testing.T) {
	var l accountLocks
	unlock := l.lock("a")
	if _, ok := l.tryLock("a"); ok {
		t.Fatal("two hold the lock of one account")
	}
	other, ok := l.tryLock("b")
	if !ok {
		t.Fatal("another account waits")
	}
	other()
	got := make(chan struct{})
	go func() {
		defer l.lock("a")()
		close(got)
	}()
	select {
	case <-got:
		t.Fatal("two hold the lock of one account")
	case <-time.After(50 * time.Millisecond):
	}
	unlock()
	<-got
	n, wg := 0, sync.WaitGroup{}
	for range 50 {
		wg.Go(func() {
			defer l.lock("a")()
			n++
		})
	}
	wg.Wait()
	if n != 50 {
		t.Errorf("%d calls counted", n)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.held) != 0 {
		t.Errorf("%d locks kept", len(l.held))
	}
}

// TestImported_Argon2Cost: an imported argon2 hash whose costs are far
// above [vault.hash] is refused, so it does not become the cost of every
// bind of an unknown name; one a little above is kept.
func TestImported_Argon2Cost(t *testing.T) {
	f := newFixture(t)
	f.v.h.p = defaultHash
	const rest = "$c29tZXNhbHRzb21lc2FsdA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	ann := Account{Key: "ann", Name: "ann"}
	for _, costs := range []string{"m=1048576,t=16,p=1", "m=1048576,t=1,p=4", "m=65536,t=13,p=1"} {
		value := "{ARGON2}$argon2id$v=19$" + costs + rest
		if _, err := f.v.ImportedScheme(value); !errors.Is(err, ErrHashCost) {
			t.Errorf("%s: %v", costs, err)
		}
		if _, err := f.v.ImportHash(ann, value); !errors.Is(err, ErrHashCost) {
			t.Errorf("%s was imported: %v", costs, err)
		}
	}
	f.v.learnCosts()
	if p := f.v.h.placeholder(); p != defaultHash {
		t.Errorf("an unknown name costs %+v", p)
	}
	if _, err := f.v.ImportHash(ann, "{ARGON2}$argon2id$v=19$m=65536,t=12,p=1"+rest); err != nil {
		t.Errorf("four times the costs: %v", err)
	}
}

// TestSetPassword_NotOfAnApplication: SPEC §31.2: the main password and
// the password of an application differ, whichever is set first.
func TestSetPassword_NotOfAnApplication(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	const app = "Lake-Under-Winter-Sky-42!"
	if err := f.v.SetAppPassword(ctx, alice, "mail", []byte(app), nil); err != nil {
		t.Fatal(err)
	}
	if got := brokenRules(t, f.v.SetPassword(ctx, alice, []byte(app), ViaChange)); !slices.Equal(got, []Rule{RuleAppPassword}) {
		t.Errorf("the password the person chose for mail: %v", got)
	}
	generated, err := f.v.GenerateAppPassword(ctx, alice, "chat")
	if err != nil {
		t.Fatal(err)
	}
	if got := brokenRules(t, f.v.SetPassword(ctx, alice, []byte(generated), ViaChange)); !slices.Equal(got, []Rule{RuleAppPassword}) {
		t.Errorf("the generated password of chat: %v", got)
	}
	if err := f.v.SetPassword(ctx, bob, []byte(app), ViaChange); err != nil {
		t.Errorf("another account: %v", err)
	}
	if err := f.v.SetPassword(ctx, alice, []byte(goodPW), ViaChange); err != nil {
		t.Errorf("another password: %v", err)
	}
}

// TestSetPassword_HoldsNobodyElse: while one account changes its password
// the others change theirs, use their links and sign in to applications;
// the mark of a sign-in never waits, not even for the same account.
func TestSetPassword_HoldsNobodyElse(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.v.GenerateAppPassword(ctx, alice, "mail"); err != nil {
		t.Fatal(err)
	}
	link, err := f.v.CreateLink(bob, PurposePassword, "admin")
	if err != nil {
		t.Fatal(err)
	}
	started, resume := make(chan struct{}), make(chan struct{})
	changed := make(chan error, 1)
	go func() {
		changed <- f.v.SetPasswordAfter(ctx, alice, []byte("Lake-Under-Winter-Sky-42!"), ViaChange, func() error {
			close(started)
			<-resume
			return nil
		})
	}()
	<-started
	defer func() {
		if err := <-changed; err != nil {
			t.Error(err)
		}
	}()
	defer close(resume)
	for name, call := range map[string]func() error{
		"the mark of another account":   func() error { f.v.TouchApp("another-account", "mail"); return nil },
		"the mark of the same account":  func() error { f.v.TouchApp(alice.Key, "mail"); return nil },
		"the link of another account":   func() error { return f.v.SetPasswordByLink(ctx, &bob, link.Code, []byte(goodPW)) },
		"a password of another account": func() error { return f.v.SetPassword(ctx, bob, []byte(goodPW2), ViaChange) },
	} {
		done := make(chan error, 1)
		go func() { done <- call() }()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s waits until the password change is done", name)
		}
	}
}

// TestAppMark_NotHeldByWebHashing: the web takes at most its share of the
// hash computations, so the binds of applications always have room; the
// mark of a bind does not wait for a password change on the page either.
func TestAppMark_NotHeldByWebHashing(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.MaxParallel = 4 })
	ctx := context.Background()
	if err := f.v.SetPassword(ctx, bob, []byte(goodPW), ViaLink); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.GenerateAppPassword(ctx, alice, "chat"); err != nil {
		t.Fatal(err)
	}
	web := WebCall(ctx)
	for range webShare(4) {
		release, err := f.v.h.acquire(web)
		if err != nil {
			t.Fatal(err)
		}
		defer release()
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = f.v.SetPassword(web, bob, []byte(goodPW2), ViaChange)
	}()
	time.Sleep(100 * time.Millisecond)
	t0 := time.Now()
	f.v.TouchApp(alice.Key, "chat")
	waited := time.Since(t0)
	<-done
	if waited > time.Second {
		t.Fatalf("the mark waited %s", waited.Round(100*time.Millisecond))
	}
	if list, err := f.v.AppPasswords(alice.Key); err != nil || len(list) != 1 || list[0].Last.IsZero() {
		t.Fatalf("the sign-in is not marked: %+v, %v", list, err)
	}
}
