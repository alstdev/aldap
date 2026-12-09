package vault

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"aldap/internal/events"
	"aldap/internal/store"
)

func TestPassword_SetCheck(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if out, err := f.v.Check(ctx, alice.Key, []byte(goodPW)); out != NoPassword || err != nil {
		t.Fatalf("no password yet: %v %v", out, err)
	}
	if has, err := f.v.Has(alice.Key); has || err != nil {
		t.Fatalf("Has: %v %v", has, err)
	}
	if err := f.v.SetPassword(ctx, alice, []byte(goodPW), ViaLink); err != nil {
		t.Fatal(err)
	}
	evs := f.ev.take()
	if len(evs) != 1 || evs[0].Event != events.PasswordSet || evs[0].Account != alice.Name ||
		!reflect.DeepEqual(evs[0].Data, map[string]any{"via": "link"}) {
		t.Fatalf("events: %+v", evs)
	}
	if out, err := f.v.Check(ctx, alice.Key, []byte(goodPW)); out != OK || err != nil {
		t.Fatalf("right password: %v %v", out, err)
	}
	if out, err := f.v.Check(ctx, alice.Key, []byte(goodPW+"x")); out != Wrong || err != nil {
		t.Fatalf("wrong password: %v %v", out, err)
	}
	if out, err := f.v.Check(ctx, alice.Key, nil); out != Wrong || err != nil {
		t.Fatalf("empty password: %v %v", out, err)
	}
	if out, err := f.v.Check(ctx, bob.Key, []byte(goodPW)); out != NoPassword || err != nil {
		t.Fatalf("another account: %v %v", out, err)
	}
	if has, _ := f.v.Has(alice.Key); !has {
		t.Fatal("Has after SetPassword")
	}
	keys, err := f.v.PasswordKeys()
	if err != nil || !reflect.DeepEqual(keys, map[string]bool{alice.Key: true}) {
		t.Fatalf("PasswordKeys: %v %v", keys, err)
	}
	if err := f.v.SetPassword(ctx, alice, []byte(goodPW2), ViaChange); err != nil {
		t.Fatal(err)
	}
	if got := f.ev.kinds(t); !reflect.DeepEqual(got, []string{events.PasswordChanged}) {
		t.Fatalf("events of a change: %v", got)
	}
	if out, _ := f.v.Check(ctx, alice.Key, []byte(goodPW)); out != Wrong {
		t.Fatal("the replaced password still works")
	}
	if err := f.v.SetPassword(ctx, bob, []byte(goodPW), ViaSelfEnroll); err != nil {
		t.Fatal(err)
	}
	if got := f.ev.kinds(t); !reflect.DeepEqual(got, []string{events.PasswordSet}) {
		t.Fatalf("events of self-enrolment: %v", got)
	}
	if err := f.v.SetPassword(ctx, Account{Name: "x"}, []byte(goodPW), ViaLink); err == nil {
		t.Fatal("account without a key accepted")
	}
	if err := f.v.SetPassword(ctx, alice, []byte(goodPW), "console"); err == nil {
		t.Fatal("unknown way accepted")
	}
	if err := f.v.Dummy(ctx, []byte(goodPW)); err != nil {
		t.Fatal(err)
	}
}

// TestPassword_StoredAsHash: the store holds a salted argon2id string
// and never the password.
func TestPassword_StoredAsHash(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if err := f.v.SetPassword(ctx, alice, []byte(goodPW), ViaLink); err != nil {
		t.Fatal(err)
	}
	if err := f.v.SetPassword(ctx, bob, []byte(goodPW), ViaLink); err != nil {
		t.Fatal(err)
	}
	hashes := make([]string, 0, 2)
	for _, k := range []string{alice.Key, bob.Key} {
		raw, err := f.st.Get(store.BucketPasswords, k)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), goodPW) {
			t.Fatal("the record holds the password")
		}
		r, err := f.v.password(k)
		if err != nil || !strings.HasPrefix(r.Hash, "$argon2id$v=19$") || r.Via != ViaLink || !r.Set.Equal(f.clk.now()) {
			t.Fatalf("record %+v: %v", r, err)
		}
		hashes = append(hashes, r.Hash)
	}
	if hashes[0] == hashes[1] {
		t.Fatal("one password, two accounts, one hash: no salt")
	}
}

// TestPassword_Rehash: after a sign-in the hash follows the costs in
// force.
func TestPassword_Rehash(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if err := f.v.SetPassword(ctx, alice, []byte(goodPW), ViaLink); err != nil {
		t.Fatal(err)
	}
	before, _ := f.v.password(alice.Key)
	f.v.h.mu.Lock()
	f.v.h.p = Params{Memory: 64, Time: 2, Threads: 1}
	f.v.h.mu.Unlock()
	// A wrong password recomputes nothing.
	if out, _ := f.v.Check(ctx, alice.Key, []byte("wrong")); out != Wrong {
		t.Fatal("wrong password accepted")
	}
	if r, _ := f.v.password(alice.Key); r.Hash != before.Hash {
		t.Fatal("hash recomputed after a wrong password")
	}
	if out, err := f.v.Check(ctx, alice.Key, []byte(goodPW)); out != OK || err != nil {
		t.Fatalf("check: %v %v", out, err)
	}
	after, _ := f.v.password(alice.Key)
	if !strings.HasPrefix(after.Hash, "$argon2id$v=19$m=64,t=2,p=1$") || !after.Set.Equal(before.Set) {
		t.Fatalf("hash after the sign-in: %s", after.Hash)
	}
	if out, _ := f.v.Check(ctx, alice.Key, []byte(goodPW)); out != OK {
		t.Fatal("the recomputed hash does not match")
	}
	if r, _ := f.v.password(alice.Key); r.Hash != after.Hash {
		t.Fatal("a current hash was recomputed")
	}
	if len(f.ev.take()) != 1 {
		t.Fatal("a recomputed hash is not an event")
	}
}

func TestPassword_StoreFailures(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if err := f.st.Put(store.BucketPasswords, alice.Key, []byte(`{"hash":""}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.Check(ctx, alice.Key, []byte(goodPW)); !errors.Is(err, store.ErrCorrupted) {
		t.Fatalf("empty record: %v", err)
	}
	if _, err := f.v.Has(alice.Key); !errors.Is(err, store.ErrCorrupted) {
		t.Fatalf("Has of an empty record: %v", err)
	}
	if err := f.v.SetPassword(ctx, alice, []byte(goodPW), ViaLink); !errors.Is(err, store.ErrCorrupted) {
		t.Fatalf("SetPassword over an unreadable record: %v", err)
	}
	if err := f.st.Put(store.BucketPasswords, bob.Key, []byte(`{"hash":"$argon2id$broken"}`)); err != nil {
		t.Fatal(err)
	}
	if out, err := f.v.Check(ctx, bob.Key, []byte(goodPW)); out != Wrong || !errors.Is(err, errHashFormat) {
		t.Fatalf("damaged hash: %v %v", out, err)
	}

	// A locked store: every call fails with ErrLocked, the list of keys
	// still works.
	st, _, _, _ := newStore(t)
	v := f.open(t, st)
	if _, err := v.Check(ctx, alice.Key, []byte(goodPW)); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("Check, locked: %v", err)
	}
	if _, err := v.Has(alice.Key); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("Has, locked: %v", err)
	}
	if err := v.SetPassword(ctx, alice, []byte(goodPW), ViaLink); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("SetPassword, locked: %v", err)
	}
	if keys, err := v.PasswordKeys(); err != nil || len(keys) != 0 {
		t.Fatalf("PasswordKeys, locked: %v %v", keys, err)
	}
	if _, err := v.Policy(); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("Policy, locked: %v", err)
	}

	// No free hash slot: the sign-in is refused as busy and nothing is
	// written.
	g := newFixture(t)
	if err := g.v.SetPassword(ctx, alice, []byte(goodPW), ViaLink); err != nil {
		t.Fatal(err)
	}
	g.v.h.wait = 1
	for i := 0; i < cap(g.v.h.sem); i++ {
		g.v.h.sem <- struct{}{}
	}
	if _, err := g.v.Check(ctx, alice.Key, []byte(goodPW)); !errors.Is(err, ErrBusy) {
		t.Fatalf("Check with a full queue: %v", err)
	}
	if err := g.v.SetPassword(ctx, alice, []byte(goodPW2), ViaChange); !errors.Is(err, ErrBusy) {
		t.Fatalf("SetPassword with a full queue: %v", err)
	}
	if err := g.v.SetPassword(ctx, bob, []byte(goodPW2), ViaLink); !errors.Is(err, ErrBusy) {
		t.Fatalf("first password with a full queue: %v", err)
	}
	if err := g.v.Dummy(ctx, []byte("x")); !errors.Is(err, ErrBusy) {
		t.Fatalf("Dummy with a full queue: %v", err)
	}
}
