package vault

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testHasher(t *testing.T, slots int) *hasher {
	t.Helper()
	h, err := newHasher(Params{Memory: MinMemoryKiB, Time: MinTime, Threads: 1}, slots)
	if err != nil {
		t.Fatal(err)
	}
	h.p = fastParams
	return h
}

func TestHasher_HashVerify(t *testing.T) {
	h := testHasher(t, 2)
	ctx := context.Background()
	a, err := h.hash(ctx, []byte(goodPW))
	if err != nil {
		t.Fatal(err)
	}
	b, err := h.hash(ctx, []byte(goodPW))
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("two hashes of one password are equal: the salt repeats")
	}
	if !strings.HasPrefix(a, "$argon2id$v=19$m=32,t=1,p=1$") {
		t.Fatalf("PHC string %q", a)
	}
	p, salt, key, err := decodePHC(a)
	if err != nil || p != fastParams || len(salt) != saltBytes || len(key) != keyBytes {
		t.Fatalf("decoded %+v salt %d key %d: %v", p, len(salt), len(key), err)
	}
	if ok, stale, err := h.verify(ctx, a, []byte(goodPW)); !ok || stale || err != nil {
		t.Fatalf("verify: ok=%v stale=%v err=%v", ok, stale, err)
	}
	if ok, _, err := h.verify(ctx, a, []byte(goodPW+"x")); ok || err != nil {
		t.Fatalf("wrong password: ok=%v err=%v", ok, err)
	}
	// Other costs in force: the hash still verifies and is reported stale.
	h.p = Params{Memory: 64, Time: 2, Threads: 1}
	if ok, stale, err := h.verify(ctx, a, []byte(goodPW)); !ok || !stale || err != nil {
		t.Fatalf("older costs: ok=%v stale=%v err=%v", ok, stale, err)
	}
	if err := h.dummy(ctx, []byte(goodPW)); err != nil {
		t.Fatal(err)
	}
}

func TestDecodePHC_Refusals(t *testing.T) {
	good := "$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g"
	if _, _, _, err := decodePHC(good); err != nil {
		t.Fatalf("good string refused: %v", err)
	}
	for name, s := range map[string]string{
		"empty":                "",
		"other algorithm":      strings.Replace(good, "argon2id", "argon2i", 1),
		"other version":        strings.Replace(good, "v=19", "v=16", 1),
		"missing field":        "$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHRzYWx0c2FsdA",
		"extra field":          good + "$x",
		"no costs":             strings.Replace(good, "m=65536,t=3,p=1", "m=65536,t=3", 1),
		"costs order":          strings.Replace(good, "m=65536,t=3,p=1", "t=3,m=65536,p=1", 1),
		"memory not a number":  strings.Replace(good, "m=65536", "m=lots", 1),
		"memory too large":     strings.Replace(good, "m=65536", "m=4294967295", 1),
		"memory overflow":      strings.Replace(good, "m=65536", "m=4294967296", 1),
		"memory zero":          strings.Replace(good, "m=65536", "m=0", 1),
		"memory below threads": strings.Replace(good, "m=65536,t=3,p=1", "m=8,t=3,p=2", 1),
		"time too large":       strings.Replace(good, "t=3", "t=17", 1),
		"time zero":            strings.Replace(good, "t=3", "t=0", 1),
		"threads too many":     strings.Replace(good, "p=1", "p=17", 1),
		"threads zero":         strings.Replace(good, "p=1", "p=0", 1),
		"salt not base64":      strings.Replace(good, "c2FsdHNhbHRzYWx0c2FsdA", "!!!", 1),
		"salt short":           strings.Replace(good, "c2FsdHNhbHRzYWx0c2FsdA", "c2FsdA", 1),
		"hash not base64":      good[:len(good)-4] + "!!!!",
		"hash short":           "$argon2id$v=19$m=65536,t=3,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaA",
		"leading text":         "x" + good,
	} {
		if _, _, _, err := decodePHC(s); !errors.Is(err, errHashFormat) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	h := testHasher(t, 1)
	if _, _, err := h.verify(context.Background(), "not a hash", []byte("x")); !errors.Is(err, errHashFormat) {
		t.Fatalf("verify of a damaged hash: %v", err)
	}
	if strings.Contains(errHashFormat.Error(), "$") {
		t.Fatal("the format error must not quote a hash")
	}
}

// TestHasher_Queue covers TESTING 73: never more than max_parallel
// computations at once, the others wait, and a wait that takes too long
// ends as busy.
func TestHasher_Queue(t *testing.T) {
	const slots = 3
	h := testHasher(t, slots)
	ctx := context.Background()
	var running, peak atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, err := h.acquire(ctx)
			if err != nil {
				t.Errorf("acquire: %v", err)
				return
			}
			n := running.Add(1)
			for {
				p := peak.Load()
				if n <= p || peak.CompareAndSwap(p, n) {
					break
				}
			}
			time.Sleep(2 * time.Millisecond)
			running.Add(-1)
			release()
		}()
	}
	wg.Wait()
	if p := peak.Load(); p > slots || p == 0 {
		t.Fatalf("%d computations at once, limit %d", p, slots)
	}

	// Every slot taken: the queue times out.
	var held []func()
	for i := 0; i < slots; i++ {
		release, err := h.acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, release)
	}
	h.wait = 30 * time.Millisecond
	start := time.Now()
	if _, err := h.acquire(ctx); !errors.Is(err, ErrBusy) {
		t.Fatalf("full queue: %v", err)
	}
	if d := time.Since(start); d < 30*time.Millisecond {
		t.Fatalf("gave up after %s, before the queue timeout", d)
	}
	for name, call := range map[string]func() error{
		"hash": func() error { _, err := h.hash(ctx, []byte("x")); return err },
		"verify": func() error {
			hs := encodePHC(fastParams, make([]byte, 16), make([]byte, 32))
			_, _, err := h.verify(ctx, hs, []byte("x"))
			return err
		},
		"dummy": func() error { return h.dummy(ctx, []byte("x")) },
	} {
		if err := call(); !errors.Is(err, ErrBusy) {
			t.Errorf("%s with a full queue: %v", name, err)
		}
	}
	// A request that goes away stops waiting.
	h.wait = time.Minute
	cctx, cancel := context.WithCancel(ctx)
	time.AfterFunc(10*time.Millisecond, cancel)
	if _, err := h.acquire(cctx); !errors.Is(err, ErrBusy) || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled wait: %v", err)
	}
	// A waiting request gets the slot that is freed.
	done := make(chan error, 1)
	go func() {
		release, err := h.acquire(ctx)
		if err == nil {
			release()
		}
		done <- err
	}()
	time.Sleep(10 * time.Millisecond)
	held[0]()
	if err := <-done; err != nil {
		t.Fatalf("waiter after a release: %v", err)
	}
	for _, r := range held[1:] {
		r()
	}
	// Fewer slots after a reload: computations in progress finish on
	// their own slots.
	release, err := h.acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.configure(Params{Memory: MinMemoryKiB, Time: MinTime, Threads: 1}, 1); err != nil {
		t.Fatal(err)
	}
	release()
	if cap(h.sem) != 1 || len(h.sem) != 0 {
		t.Fatalf("after the reload: %d of %d slots taken", len(h.sem), cap(h.sem))
	}
	if err := h.configure(Params{Memory: MinMemoryKiB, Time: MinTime, Threads: 1}, 0); err == nil {
		t.Fatal("no slots accepted")
	}
}

// TestDummy_CostsLikeVerify covers the time side of TESTING 72: the
// placeholder hash of an unknown account takes as long as the check of a
// wrong password. The costs are a fraction of the floor, enough to
// measure and light for the machine.
func TestDummy_CostsLikeVerify(t *testing.T) {
	h, err := newHasher(Params{Memory: MinMemoryKiB, Time: MinTime, Threads: 1}, 1)
	if err != nil {
		t.Fatal(err)
	}
	h.p = Params{Memory: 2048, Time: 2, Threads: 1}
	ctx := context.Background()
	stored, err := h.hash(ctx, []byte(goodPW))
	if err != nil {
		t.Fatal(err)
	}
	best := func(fn func()) time.Duration {
		m := time.Hour
		for i := 0; i < 5; i++ {
			s := time.Now()
			fn()
			if d := time.Since(s); d < m {
				m = d
			}
		}
		return m
	}
	wrong := best(func() { _, _, _ = h.verify(ctx, stored, []byte("not the password")) })
	dummy := best(func() { _ = h.dummy(ctx, []byte("not the password")) })
	if r := float64(dummy) / float64(wrong); r < 0.5 || r > 2 {
		t.Fatalf("placeholder %s, wrong password %s (ratio %.2f)", dummy, wrong, r)
	}
}
