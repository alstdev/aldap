package cfgstore

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"aldap/internal/store"
)

// openStore initializes a store in a fresh directory and opens it
// unlocked.
func openStore(t *testing.T) *store.Store {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "store")
	half := func() []byte {
		text, err := store.NewHalf()
		if err != nil {
			t.Fatal(err)
		}
		h, err := store.ParseHalf(text)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	h1, h2 := half(), half()
	if err := store.Init(dir, h1, h2); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Unlock(h1, h2); err != nil {
		t.Fatal(err)
	}
	return st
}

// TestDrafts_PerAccount: one draft per account, kept until it is deleted,
// dropped or applied; the digest names exactly its values.
func TestDrafts_PerAccount(t *testing.T) {
	t.Parallel()
	c := New(openStore(t))
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	a := Draft{Account: "key-a", Name: "a.admin", Started: now, Changed: now, Version: "v1",
		Values: map[string]string{"ratelimit.ip.window": `"20m"`}, Base: map[string]string{"ratelimit.ip.window": ValueDigest(`"10m0s"`)}}
	b := Draft{Account: "emergency", Name: "rescue", Started: now, Changed: now, Values: map[string]string{"server.max_connections": `5`}}
	for _, d := range []Draft{a, b} {
		if err := c.PutDraft(d); err != nil {
			t.Fatal(err)
		}
	}
	got, ok, err := c.Draft("key-a")
	if err != nil || !ok || got.Values["ratelimit.ip.window"] != `"20m"` || got.Digest() != a.Digest() {
		t.Fatalf("draft = %+v, %v, %v", got, ok, err)
	}
	if _, ok, err := c.Draft("key-c"); ok || err != nil {
		t.Errorf("a draft of another account: %v, %v", ok, err)
	}
	changed := a
	changed.Values = map[string]string{"ratelimit.ip.window": `"21m"`}
	if changed.Digest() == a.Digest() {
		t.Error("the digest does not name the values")
	}
	salted := a
	if ok, err := salted.EnsureSalt(); !ok || err != nil || len(salted.Salt) != 32 {
		t.Fatalf("salt = %q, %v, %v", salted.Salt, ok, err)
	}
	if ok, err := salted.EnsureSalt(); ok || err != nil {
		t.Errorf("a second salt: %v, %v", ok, err)
	}
	if salted.Digest() == a.Digest() {
		t.Error("the digest does not depend on the salt")
	}
	if err := c.PutDraft(salted); err != nil {
		t.Fatal(err)
	}
	if got, _, err := c.Draft("key-a"); err != nil || got.Salt != salted.Salt || got.Digest() != salted.Digest() {
		t.Errorf("the salt is not kept: %q, %v", got.Salt, err)
	}
	swapped := Draft{Values: map[string]string{"a": `"b:1"`, "a:1": `"b"`}}
	other := Draft{Values: map[string]string{"a": `"b"`, "a:1:\"b": `"`}}
	if swapped.Digest() == other.Digest() {
		t.Error("two drafts share a digest")
	}
	all, err := c.Drafts()
	if err != nil || len(all) != 2 {
		t.Fatalf("drafts = %v, %v", all, err)
	}
	gone, err := c.DropDrafts(func(acct string) bool { return acct == "emergency" })
	if err != nil || len(gone) != 1 || gone[0].Account != "key-a" {
		t.Fatalf("dropped = %v, %v", gone, err)
	}
	if err := c.DeleteDraft("key-a"); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete of a dropped draft: %v", err)
	}
	big := Draft{Account: "key-b", Values: map[string]string{}}
	for i := range MaxDraftKeys + 1 {
		big.Values[string(rune('a'+i%26))+time.Duration(i).String()] = "1"
	}
	if err := c.PutDraft(big); !errors.Is(err, ErrTooMany) {
		t.Errorf("a draft over the bound: %v", err)
	}
	if err := c.PutDraft(Draft{}); err == nil {
		t.Error("a draft without an account is stored")
	}
}

// TestValues_ApplyAndReset: applying stores the values and removes the
// draft at once; a reset removes the values of the console only.
func TestValues_ApplyAndReset(t *testing.T) {
	t.Parallel()
	c := New(openStore(t))
	now := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	if err := c.PutDraft(Draft{Account: "key-a", Values: map[string]string{"x": "1"}}); err != nil {
		t.Fatal(err)
	}
	set := []Value{{Key: "ratelimit.ip.window", Value: `"20m0s"`, Changed: now, By: "a.admin"}, {Key: "server.max_connections", Value: "5", Changed: now, By: "a.admin"}}
	if err := c.Apply("key-a", set, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := c.Draft("key-a"); ok {
		t.Error("the draft is kept after it was applied")
	}
	vals, err := c.Values()
	if err != nil || len(vals) != 2 || vals["ratelimit.ip.window"].By != "a.admin" {
		t.Fatalf("values = %v, %v", vals, err)
	}
	if err := c.Apply("", nil, []string{"server.max_connections"}); err != nil {
		t.Fatal(err)
	}
	if had, err := c.Reset([]string{"absent"}); !errors.Is(err, ErrNotFound) || had != nil {
		t.Errorf("reset of no value: %v, %v", had, err)
	}
	if had, err := c.Reset([]string{"ratelimit.ip.window", "absent"}); err != nil || len(had) != 1 {
		t.Errorf("reset = %v, %v", had, err)
	}
	if err := c.Apply("", set, nil); err != nil {
		t.Fatal(err)
	}
	keys, err := c.ResetAll()
	if err != nil || len(keys) != 2 || keys[0] != "ratelimit.ip.window" {
		t.Errorf("reset all = %v, %v", keys, err)
	}
	if keys, err := c.ResetAll(); err != nil || keys != nil {
		t.Errorf("reset all of nothing = %v, %v", keys, err)
	}
}

// TestSeen: the explanations closed are kept by account and forgotten
// together with its role; the drafts beside them stay.
func TestSeen(t *testing.T) {
	t.Parallel()
	c := New(openStore(t))
	if err := c.PutDraft(Draft{Account: "key-a", Values: map[string]string{"x": "1"}}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"one", "two", "one"} {
		if err := c.MarkSeen("key-a", name); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.MarkSeen("key-b", "one"); err != nil {
		t.Fatal(err)
	}
	if got, err := c.Seen("key-a"); err != nil || !slices.Equal(got, []string{"one", "two"}) {
		t.Errorf("seen = %v, %v", got, err)
	}
	if err := c.DropSeen(func(account string) bool { return account == "key-b" }); err != nil {
		t.Fatal(err)
	}
	if got, err := c.Seen("key-a"); err != nil || len(got) != 0 {
		t.Errorf("kept without the role: %v, %v", got, err)
	}
	if got, err := c.Seen("key-b"); err != nil || len(got) != 1 {
		t.Errorf("another account: %v, %v", got, err)
	}
	if _, ok, err := c.Draft("key-a"); err != nil || !ok {
		t.Errorf("the draft: %v, %v", ok, err)
	}
}

// TestMovedDraft: a draft goes to another account key with all it holds;
// the other records of an account do not name it.
func TestMovedDraft(t *testing.T) {
	for _, tt := range []struct{ key, before, account string }{
		{prefixDraft + "k1", prefixDraft, "k1"},
		{prefixSeen + "k1", prefixSeen, "k1"},
		{"value/x", "value/x", ""},
	} {
		if before, account := SplitKey(tt.key); before != tt.before || account != tt.account {
			t.Errorf("%q: %q, %q", tt.key, before, account)
		}
	}
	if MovedDraft(prefixSeen+"k1", "k2") != nil {
		t.Error("a record that names no account is edited")
	}
	d := Draft{Account: "k1", Name: "alice", Version: "v", Salt: "s", Values: map[string]string{"a": `"1"`}, Base: map[string]string{"a": "b"}}
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	edit := MovedDraft(prefixDraft+"k1", "k2")
	out, err := edit(raw)
	if err != nil {
		t.Fatal(err)
	}
	var got Draft
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	d.Account = "k2"
	if !reflect.DeepEqual(got, d) {
		t.Errorf("draft %+v, want %+v", got, d)
	}
	if _, err := edit([]byte("{")); !errors.Is(err, store.ErrCorrupted) {
		t.Errorf("a broken draft: %v", err)
	}
}
