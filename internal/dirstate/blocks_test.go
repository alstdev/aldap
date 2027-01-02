package dirstate

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/store"
)

type recorder struct {
	mu  sync.Mutex
	evs []events.Event
}

func (r *recorder) Emit(e events.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.evs = append(r.evs, e)
}

func (r *recorder) kinds() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.evs))
	for _, e := range r.evs {
		out = append(out, e.Event)
	}
	return out
}

func (r *recorder) last() events.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.evs[len(r.evs)-1]
}

type fixture struct {
	dir          string
	half1, half2 []byte
	st           *store.Store
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{dir: filepath.Join(t.TempDir(), "store")}
	f.half1, f.half2 = make([]byte, 32), make([]byte, 32)
	for i := range f.half1 {
		f.half1[i], f.half2[i] = byte(i), byte(100+i)
	}
	if err := store.Init(f.dir, f.half1, f.half2); err != nil {
		t.Fatal(err)
	}
	f.open(t, true)
	return f
}

func (f *fixture) open(t *testing.T, unlock bool) {
	t.Helper()
	if f.st != nil {
		_ = f.st.Close()
	}
	st, err := store.Open(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if unlock {
		if err := st.Unlock(f.half1, f.half2); err != nil {
			t.Fatal(err)
		}
	}
	f.st = st
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

const (
	aliceDN   = "CN=Alice,OU=Users,DC=example,DC=org"
	aliceGUID = "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10"
	bobDN     = "uid=bob,ou=people,dc=example,dc=org"
)

var (
	alice = Account{GUID: aliceGUID, DN: aliceDN}
	bob   = uuidAcct("bob", bobDN)
)

// named is an account known by its DN alone.
func named(dn string) *Account { return &Account{DN: dn, NoID: true} }

func TestBlocks_SetBlockedRemove(t *testing.T) {
	f := newFixture(t)
	rec := &recorder{}
	clk := &clock{t: time.Date(2026, 10, 19, 10, 0, 0, 0, time.UTC)}
	b := New(f.st, Options{Events: rec, Now: clk.now})
	if err := b.Load(); err != nil {
		t.Fatal(err)
	}
	if b.Any() || b.BlockedAccount(&alice) {
		t.Fatal("empty set blocks")
	}
	blk := Block{Key: alice.Key(), Account: "alice", DN: aliceDN, Upstream: "ad", Reason: "  left the company ", By: "admin", Source: SourceCLI}
	if err := b.Set(blk); err != nil {
		t.Fatal(err)
	}
	if !b.Any() || !b.BlockedAccount(&alice) || !b.BlockedAccount(&Account{GUID: aliceGUID}) {
		t.Fatal("block not effective")
	}
	if b.BlockedAccount(named("cn=alice,ou=users,dc=example,dc=org")) {
		t.Fatal("a block found by the DN alone")
	}
	for _, name := range []string{"cn=alice,ou=users,dc=example,dc=org", "alice"} {
		if got := b.Having(name); !slices.Equal(got, []string{alice.Key()}) {
			t.Fatalf("the blocks that show %q = %q", name, got)
		}
	}
	if b.BlockedAccount(&bob) {
		t.Fatal("bob blocked")
	}
	if err := b.Set(blk); !errors.Is(err, ErrBlocked) {
		t.Fatalf("second set = %v", err)
	}
	e := rec.last()
	if e.Event != events.LocalBlockSet || e.Level != events.LevelMedium || e.Account != "alice" {
		t.Fatalf("event = %+v", e)
	}
	if e.Data["reason"] != "left the company" || e.Data["by"] != "admin" || e.Data["source"] != SourceCLI || e.Data["until"] != nil {
		t.Fatalf("data = %v", e.Data)
	}

	// The record survives a restart.
	f.open(t, true)
	b = New(f.st, Options{Events: rec, Now: clk.now})
	if err := b.Load(); err != nil {
		t.Fatal(err)
	}
	list, err := b.List()
	if err != nil || len(list) != 1 {
		t.Fatalf("list = %v, %v", list, err)
	}
	got := list[0]
	if got.Account != "alice" || got.Reason != "left the company" || got.Created.IsZero() || got.Pending {
		t.Fatalf("stored = %+v", got)
	}
	for _, id := range []string{got.Key, strings.ToUpper(got.Key)} {
		if _, ok := b.Find(id); !ok {
			t.Fatalf("Find(%q) failed", id)
		}
	}
	// What a block shows is not the key of the person (SPEC §50.2, rule 7).
	for _, name := range []string{"ALICE", strings.ToLower(aliceDN)} {
		if _, ok := b.Find(name); ok {
			t.Fatalf("Find(%q) found a block by what it shows", name)
		}
		if s := b.Showing(name); len(s) != 1 || s[0].Key != got.Key {
			t.Fatalf("Showing(%q) = %+v", name, s)
		}
	}
	for _, name := range []string{"bob", "", "uid=bob,dc=example,dc=org", "=", got.Key} {
		if s := b.Showing(name); len(s) != 0 {
			t.Fatalf("Showing(%q) = %+v", name, s)
		}
	}

	if err := b.Remove(got.Key, "operator", SourceAPI); err != nil {
		t.Fatal(err)
	}
	if b.BlockedAccount(&alice) || b.Any() {
		t.Fatal("still blocked")
	}
	if err := b.Remove(got.Key, "operator", SourceAPI); !errors.Is(err, ErrNotBlocked) {
		t.Fatalf("second remove = %v", err)
	}
	if e := rec.last(); e.Event != events.LocalBlockRemoved || e.Data["by"] != "operator" || e.Data["source"] != SourceAPI {
		t.Fatalf("event = %+v", e)
	}
	keys, err := f.st.Keys(store.BucketBlocks)
	if err != nil || len(keys) != 0 {
		t.Fatalf("keys after remove = %v, %v", keys, err)
	}
}

func TestBlocks_SetValidation(t *testing.T) {
	f := newFixture(t)
	clk := &clock{t: time.Date(2026, 10, 19, 10, 0, 0, 0, time.UTC)}
	b := New(f.st, Options{Now: clk.now})
	if err := b.Load(); err != nil {
		t.Fatal(err)
	}
	key := bob.Key()
	cases := []struct {
		name string
		blk  Block
		want error
	}{
		{"no reason", Block{Key: key, Reason: "  "}, ErrReason},
		{"long reason", Block{Key: key, Reason: strings.Repeat("я", MaxReasonLen+1)}, ErrReason},
		{"bad utf8", Block{Key: key, Reason: "\xff"}, ErrReason},
		{"past until", Block{Key: key, Reason: "r", Until: clk.t}, ErrUntil},
		{"no key", Block{Reason: "r"}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := b.Set(c.blk)
			if err == nil || (c.want != nil && !errors.Is(err, c.want)) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}
	if b.Any() {
		t.Fatal("invalid block stored")
	}
	if err := b.Set(Block{Key: key, Reason: strings.Repeat("я", MaxReasonLen)}); err != nil {
		t.Fatalf("max reason: %v", err)
	}
}

func TestBlocks_LockedStore(t *testing.T) {
	f := newFixture(t)
	clk := &clock{t: time.Date(2026, 10, 19, 10, 0, 0, 0, time.UTC)}
	b := New(f.st, Options{Now: clk.now})
	if err := b.Load(); err != nil {
		t.Fatal(err)
	}
	if err := b.Set(Block{Key: alice.Key(), Account: "alice", DN: aliceDN, Reason: "r", Until: clk.t.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := b.Set(Block{Key: bob.Key(), Account: "bob", DN: bobDN, Reason: "r"}); err != nil {
		t.Fatal(err)
	}

	// Restart without the second half: the keys still block, even past
	// the end of a block, until the records can be read.
	f.open(t, false)
	rec := &recorder{}
	b = New(f.st, Options{Events: rec, Now: clk.now})
	if err := b.Load(); err != nil {
		t.Fatal(err)
	}
	clk.t = clk.t.Add(2 * time.Hour)
	if !b.BlockedAccount(&alice) || !b.BlockedAccount(&bob) || !b.Any() {
		t.Fatal("locked store does not block")
	}
	if carol := (Account{DN: "uid=carol,ou=people,dc=example,dc=org"}); b.BlockedAccount(&carol) {
		t.Fatal("carol blocked")
	}
	if n := b.Sweep(); n != 0 {
		t.Fatalf("sweep while locked removed %d", n)
	}
	if _, err := b.List(); !errors.Is(err, ErrLocked) {
		t.Fatalf("list = %v", err)
	}
	if err := b.Set(Block{Key: "k", Reason: "r"}); !errors.Is(err, ErrLocked) {
		t.Fatalf("set = %v", err)
	}
	if err := b.Remove(bob.Key(), "x", SourceCLI); !errors.Is(err, ErrLocked) {
		t.Fatalf("remove = %v", err)
	}

	// Unlocked: the expired block goes, with an expiry event.
	if err := f.st.Unlock(f.half1, f.half2); err != nil {
		t.Fatal(err)
	}
	if err := b.Load(); err != nil {
		t.Fatal(err)
	}
	if b.BlockedAccount(&alice) {
		t.Fatal("expired block holds after unlock")
	}
	if n := b.Sweep(); n != 1 {
		t.Fatalf("sweep removed %d", n)
	}
	e := rec.last()
	if e.Event != events.LocalBlockRemoved || e.Data["source"] != SourceExpiry || e.Account != "alice" || e.Data["until"] == nil {
		t.Fatalf("expiry event = %+v", e)
	}
	if !b.BlockedAccount(&bob) {
		t.Fatal("bob unblocked")
	}
	if got := rec.kinds(); len(got) != 1 {
		t.Fatalf("events = %v", got)
	}
}

// TestBlocks_Leave: the block left of an erased account is known as such after a
// restart, and a new one of the same account is not.
func TestBlocks_Leave(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	rec := &recorder{}
	b := New(f.st, Options{Events: rec})
	set := func(a *Account) {
		t.Helper()
		if err := b.Set(Block{Key: a.Key(), Account: a.Name(), DN: a.DN, Upstream: "ad", Reason: "left", By: "admin", Source: SourceCLI}); err != nil {
			t.Fatal(err)
		}
	}
	set(&alice)
	set(&bob)
	n := len(rec.kinds())
	for _, key := range []string{alice.Key(), alice.Key(), "nobody"} {
		if err := b.Leave(key); err != nil {
			t.Fatal(err)
		}
	}
	if len(rec.kinds()) != n {
		t.Error("an event about nothing that changed for anybody")
	}
	check := func(when string, b *Blocks) {
		t.Helper()
		if got := b.Left(); !slices.Equal(got, []string{alice.Key()}) || !b.BlockedAccount(&alice) || !b.BlockedAccount(&bob) {
			t.Errorf("%s: left %q", when, got)
		}
	}
	check("at once", b)
	b = New(f.st, Options{Events: rec})
	if err := b.Load(); err != nil {
		t.Fatal(err)
	}
	check("after a restart", b)
	if err := b.Remove(alice.Key(), "admin", SourceCLI); err != nil {
		t.Fatal(err)
	}
	set(&alice)
	if got := b.Left(); len(got) != 0 {
		t.Errorf("a new block is the last record: %q", got)
	}
	f.open(t, false)
	b = New(f.st, Options{Events: rec})
	_ = b.Load()
	if err := b.Leave(bob.Key()); err != nil || len(b.Left()) != 0 {
		t.Errorf("locked: %v", err)
	}
}

// TestBlocks_PassRole: of two blocks that meet, the one that stays is an
// administrator's when either was.
func TestBlocks_PassRole(t *testing.T) {
	t.Parallel()
	const admin, operator = config.RoleAdmin, config.RoleOperator
	day := 24 * time.Hour
	at := time.Date(2027, 1, 2, 9, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name             string
		has, passed      string
		hasFor, passFor  time.Duration
		reason, wantRole string
	}{
		{"an operator's longer one after an administrator's", admin, operator, day, 7 * day, "new", admin},
		{"an administrator's longer one after an operator's", operator, admin, day, 7 * day, "new", admin},
		{"an operator's shorter one after an administrator's", admin, operator, 7 * day, day, "old", admin},
		{"an administrator's shorter one after an operator's", operator, admin, 7 * day, day, "old", admin},
		{"a longer one of a version without roles", operator, "", day, 7 * day, "new", ""},
		{"a shorter one of a version without roles", operator, "", 7 * day, day, "old", ""},
		{"two of operators", operator, operator, day, 7 * day, "new", operator},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			clk := &clock{t: at}
			b := New(f.st, Options{Now: clk.now})
			blk := func(reason, role string, d time.Duration) Block {
				return Block{Key: alice.Key(), Account: "alice", Reason: reason, Role: role, Until: at.Add(d)}
			}
			if err := b.Set(blk("old", c.has, c.hasFor)); err != nil {
				t.Fatal(err)
			}
			if err := b.Pass(blk("new", c.passed, c.passFor)); err != nil && !errors.Is(err, ErrBlocked) {
				t.Fatal(err)
			}
			again := New(f.st, Options{Now: clk.now})
			if err := again.Load(); err != nil {
				t.Fatal(err)
			}
			for _, b := range []*Blocks{b, again} {
				if got, ok := b.Find(alice.Key()); !ok || got.Reason != c.reason || got.Role != c.wantRole {
					t.Errorf("the block that stays: %+v %v", got, ok)
				}
			}
			// One that is over already has no say.
			clk.t = at.Add(30 * day)
			over := blk("over", operator, 60*day)
			if err := b.Pass(over); err != nil {
				t.Fatal(err)
			}
			if got, _ := b.Find(alice.Key()); got.Role != operator {
				t.Errorf("after the end of the first: %+v", got)
			}
		})
	}
}

// TestBlocks_Pass: a block another entry of the same person has takes the place
// of one that ends earlier, with its event, and of no other.
func TestBlocks_Pass(t *testing.T) {
	t.Parallel()
	at := time.Date(2027, 1, 2, 9, 0, 0, 0, time.UTC)
	day := 24 * time.Hour
	until := func(d time.Duration) time.Time {
		if d == 0 {
			return time.Time{}
		}
		return at.Add(d)
	}
	for _, c := range []struct {
		name     string
		old, new time.Duration // 0: without an end
		has      bool
		want     time.Duration
	}{
		{"no block before", 0, 7 * day, false, 7 * day},
		{"without an end after a term", day, 0, true, 0},
		{"a longer term after a shorter", day, 7 * day, true, 7 * day},
		{"a shorter term after a longer", 7 * day, day, true, 7 * day},
		{"a term after none", 0, day, true, 0},
		{"the same term", day, day, true, day},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			rec, clk := &recorder{}, &clock{t: at}
			b := New(f.st, Options{Events: rec, Now: clk.now})
			if err := b.Load(); err != nil {
				t.Fatal(err)
			}
			blk := func(reason string, d time.Duration) Block {
				return Block{Key: alice.Key(), Account: "alice", DN: aliceDN, Upstream: "ad", Reason: reason, By: "admin", Source: SourceCLI, Until: until(d)}
			}
			if c.has {
				if err := b.Set(blk("old", c.old)); err != nil {
					t.Fatal(err)
				}
			}
			n := len(rec.kinds())
			err := b.Pass(blk("new", c.new))
			replaced := !c.has || c.want != c.old
			if replaced && err != nil || !replaced && !errors.Is(err, ErrBlocked) {
				t.Errorf("pass: %v", err)
			}
			if got := len(rec.kinds()) - n; replaced != (got == 1) {
				t.Errorf("%d events", got)
			}
			check := func(when string) {
				got, ok := b.Find(alice.Key())
				if !ok || !got.Until.Equal(until(c.want)) || (got.Reason == "new") != replaced {
					t.Errorf("%s: %+v", when, got)
				}
			}
			check("in force")
			b = New(f.st, Options{Now: clk.now})
			if err := b.Load(); err != nil {
				t.Fatal(err)
			}
			check("after a restart")
			if !replaced {
				return
			}
			// Another manual block still does not take the place of one.
			if err := b.Set(blk("third", 0)); !errors.Is(err, ErrBlocked) {
				t.Errorf("set over a block: %v", err)
			}
		})
	}
}

func TestBlocks_DamagedRecord(t *testing.T) {
	f := newFixture(t)
	if err := f.st.Put(store.BucketBlocks, "k", []byte("{not json")); err != nil {
		t.Fatal(err)
	}
	b := New(f.st, Options{})
	if err := b.Load(); !errors.Is(err, store.ErrCorrupted) {
		t.Fatalf("load = %v", err)
	}
	// Fail closed: the unreadable record still blocks its key.
	if _, ok := b.Find("k"); !ok || !b.Any() {
		t.Fatal("damaged record dropped")
	}
}

// TestBlocks_Forget: the block of an anonymised account goes without an
// event; a locked store refuses.
func TestBlocks_Forget(t *testing.T) {
	f := newFixture(t)
	rec := &recorder{}
	b := New(f.st, Options{Events: rec})
	if err := b.Load(); err != nil {
		t.Fatal(err)
	}
	key := alice.Key()
	if err := b.Set(Block{Key: key, Account: "alice", DN: aliceDN, Upstream: "ad", Reason: "left", By: "admin", Source: SourceCLI}); err != nil {
		t.Fatal(err)
	}
	n := len(rec.kinds())
	if ok, err := b.Forget(key); !ok || err != nil {
		t.Fatalf("Forget = %v, %v", ok, err)
	}
	if b.BlockedAccount(&alice) || b.BlockedAccount(named(aliceDN)) || len(rec.kinds()) != n {
		t.Fatal("the block or an event stayed")
	}
	if _, err := f.st.Get(store.BucketBlocks, key); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("record: %v", err)
	}
	if ok, err := b.Forget(key); ok || err != nil {
		t.Fatalf("second Forget = %v, %v", ok, err)
	}
	f.open(t, false)
	b = New(f.st, Options{Events: rec})
	_ = b.Load()
	if _, err := b.Forget(key); !errors.Is(err, ErrLocked) {
		t.Fatalf("locked store: %v", err)
	}
}
