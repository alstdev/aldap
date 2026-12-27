package vault

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"
)

// fastestOfPairs times a and b in turns, five times each, and returns the
// fastest time of each. Taking turns spreads a change of the load of the
// machine over both, where timing all runs of a before all runs of b
// would charge it to one of them.
func fastestOfPairs(a, b func()) (time.Duration, time.Duration) {
	bestA, bestB := time.Duration(1<<62), time.Duration(1<<62)
	for range 5 {
		t0 := time.Now()
		a()
		bestA = min(bestA, time.Since(t0))
		t0 = time.Now()
		b()
		bestB = min(bestB, time.Since(t0))
	}
	return bestA, bestB
}

// medianOfPairs times a and b in turns and returns the median time of each.
// On a busy machine every run of a long computation is interrupted, and the
// fastest of a few of one side may be half that of the other; what
// interrupts them is the same for both sides, so the medians stay together.
func medianOfPairs(a, b func()) (time.Duration, time.Duration) {
	const turns = 15
	timesA, timesB := make([]time.Duration, 0, turns), make([]time.Duration, 0, turns)
	for range turns {
		t0 := time.Now()
		a()
		t1 := time.Now()
		b()
		timesA, timesB = append(timesA, t1.Sub(t0)), append(timesB, time.Since(t1))
	}
	slices.Sort(timesA)
	slices.Sort(timesB)
	return timesA[turns/2], timesB[turns/2]
}

// waits records the waits of a vault instead of waiting.
type waits struct {
	mu   sync.Mutex
	list []time.Duration
}

func (w *waits) sleep(_ context.Context, d time.Duration) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.list = append(w.list, d)
}

func (w *waits) take() []time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := w.list
	w.list = nil
	return out
}

// Costs of the equalize tests: the floor and three times its work, light
// enough for the test machine.
var (
	floorCosts  = Params{Memory: MinMemoryKiB, Time: MinTime, Threads: 1}
	raisedCosts = Params{Memory: 2 * MinMemoryKiB, Time: MinTime + 1, Threads: 1}
)

// withCosts configures the vault of f with the costs p.
func withCosts(t *testing.T, f *fixture, p Params) {
	t.Helper()
	c := testConfig()
	c.Hash = p
	if err := f.v.Configure(c); err != nil {
		t.Fatal(err)
	}
}

// TestEqualize_RaisedCosts_WrongPasswordWaits: after the costs are raised,
// the hash of an account that has not signed in since is cheaper than the
// placeholder. A wrong password for it waits until the time of the
// placeholder, so that it is not refused faster than an unknown name
// (SPEC §18.1). Before any placeholder was computed, the wait is the time
// of the check scaled by the costs; after, it is their average time. The
// hash of the account is not recomputed by a wrong password.
func TestEqualize_RaisedCosts_WrongPasswordWaits(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	withCosts(t, f, floorCosts)
	const own = "S3CR3T-own-Passw0rd-a17"
	if err := f.v.SetPassword(ctx, alice, []byte(own), ViaLink); err != nil {
		t.Fatal(err)
	}
	withCosts(t, f, raisedCosts) // the administrator raises the costs
	w := &waits{}
	f.v.sleep = w.sleep
	wrong := []byte("Wrong-Passw0rd-of-someone-1")

	// No placeholder yet: the time of the check, scaled.
	if out, err := f.v.Check(ctx, alice.Key, wrong); err != nil || out != Wrong {
		t.Fatalf("check: %v %v", out, err)
	}
	if got := w.take(); len(got) != 1 || got[0] <= 0 {
		t.Fatalf("waits before the first placeholder: %v", got)
	}

	// After a placeholder: its average time, less the time of the check
	// (an average of an hour keeps the arithmetic clear of the load).
	f.v.h.noteDummy(time.Hour)
	t0 := time.Now()
	if out, err := f.v.Check(ctx, alice.Key, wrong); err != nil || out != Wrong {
		t.Fatalf("check: %v %v", out, err)
	}
	spent := time.Since(t0)
	got := w.take()
	if len(got) != 1 || got[0] > time.Hour || got[0] < time.Hour-spent {
		t.Fatalf("waits after a placeholder of an hour, the check took %v: %v", spent, got)
	}

	// A hash with the costs of the placeholder does not wait.
	if err := f.v.SetPassword(ctx, bob, []byte(own), ViaLink); err != nil {
		t.Fatal(err)
	}
	if out, err := f.v.Check(ctx, bob.Key, wrong); err != nil || out != Wrong {
		t.Fatalf("check: %v %v", out, err)
	}
	if got := w.take(); len(got) != 0 {
		t.Fatalf("a hash with the costs in force waited: %v", got)
	}
	// Nor does a correct password, whose hash is then recomputed.
	if out, err := f.v.Check(ctx, alice.Key, []byte(own)); err != nil || out != OK {
		t.Fatalf("sign-in: %v %v", out, err)
	}
	if got := w.take(); len(got) != 0 {
		t.Fatalf("a correct password waited: %v", got)
	}
}

// TestEqualize_RaisedCosts_WrongNotFaster is the time side: with the wait
// a wrong password for a hash of the costs before the raise takes as
// long as the placeholder of an unknown name.
func TestEqualize_RaisedCosts_WrongNotFaster(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	withCosts(t, f, floorCosts)
	if err := f.v.SetPassword(ctx, alice, []byte("S3CR3T-own-Passw0rd-a17"), ViaLink); err != nil {
		t.Fatal(err)
	}
	withCosts(t, f, raisedCosts)
	wrong := []byte("Wrong-Passw0rd-of-someone-1")
	checkWrong := func() {
		if out, err := f.v.Check(ctx, alice.Key, wrong); err != nil || out != Wrong {
			t.Fatalf("check: %v %v", out, err)
		}
	}
	dummy := func() {
		if err := f.v.Dummy(ctx, wrong); err != nil {
			t.Fatal(err)
		}
	}
	known, unknown := fastestOfPairs(checkWrong, dummy)
	if unknown > known*3/2 {
		t.Fatalf("a wrong password of an account takes %v, the placeholder of an unknown name %v", known, unknown)
	}
}

// TestEqualize_ContextEnds: the wait ends with the context of the call
// (the client went away).
func TestEqualize_ContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	t0 := time.Now()
	sleepCtx(ctx, time.Hour)
	if d := time.Since(t0); d > time.Second {
		t.Fatalf("the wait went on for %v after the end of the context", d)
	}
}

// TestLearnCosts_AfterRecompute: after the costs are lowered, the
// placeholder takes the costs of the slowest stored hash. Once that hash
// is recomputed at sign-in, the placeholder comes down to the costs in
// force without a reload: at most a minute after the previous read of the
// costs, and not before (one read of the bucket a minute).
func TestLearnCosts_AfterRecompute(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	withCosts(t, f, raisedCosts)
	const own = "S3CR3T-own-Passw0rd-a17"
	if err := f.v.SetPassword(ctx, alice, []byte(own), ViaLink); err != nil {
		t.Fatal(err)
	}
	withCosts(t, f, floorCosts) // the administrator lowers the costs
	wrong := []byte("Wrong-Passw0rd-of-someone-1")
	if err := f.v.Dummy(ctx, wrong); err != nil {
		t.Fatal(err)
	}
	if p := f.v.h.placeholder(); p != raisedCosts {
		t.Fatalf("placeholder %+v with a stored hash of %+v", p, raisedCosts)
	}
	if out, err := f.v.Check(ctx, alice.Key, []byte(own)); err != nil || out != OK {
		t.Fatalf("sign-in: %v %v", out, err)
	}
	if err := f.v.Dummy(ctx, wrong); err != nil {
		t.Fatal(err)
	}
	if p := f.v.h.placeholder(); p != raisedCosts {
		t.Fatalf("placeholder %+v within a minute of the previous read", p)
	}
	f.clk.add(rescanEvery)
	if err := f.v.Dummy(ctx, wrong); err != nil {
		t.Fatal(err)
	}
	if p := f.v.h.placeholder(); p != floorCosts {
		t.Fatalf("placeholder %+v after the slow hash was recomputed, want %+v", p, floorCosts)
	}

	// Without a written hash the bucket is not read again.
	f.v.scanMu.Lock()
	at := f.v.scannedAt
	f.v.scanMu.Unlock()
	f.clk.add(10 * rescanEvery)
	if err := f.v.Dummy(ctx, wrong); err != nil {
		t.Fatal(err)
	}
	f.v.scanMu.Lock()
	again := f.v.scannedAt
	f.v.scanMu.Unlock()
	if !again.Equal(at) {
		t.Fatalf("the costs were read again at %v without a written hash", again)
	}
}

// TestPlaceholder_AverageForgottenOnChange: the average time of the
// placeholder belongs to its costs; when they change it starts again, so
// that a wrong password does not wait the time of other costs.
func TestPlaceholder_AverageForgottenOnChange(t *testing.T) {
	h, err := newHasher(floorCosts, 1)
	if err != nil {
		t.Fatal(err)
	}
	h.noteDummy(time.Second)
	h.learn(Params{Memory: MinMemoryKiB, Time: MinTime, Threads: 1}) // the same costs
	if h.dummyCost() != time.Second {
		t.Fatalf("average %v after the same costs", h.dummyCost())
	}
	h.learn(raisedCosts)
	if h.dummyCost() != 0 {
		t.Fatalf("average %v after the stored costs rose", h.dummyCost())
	}
	h.noteDummy(time.Second)
	h.setStored(Params{})
	if h.dummyCost() != 0 {
		t.Fatalf("average %v after the stored costs came down", h.dummyCost())
	}
	h.noteDummy(time.Second)
	if err := h.configure(raisedCosts, 1); err != nil {
		t.Fatal(err)
	}
	if h.dummyCost() != 0 {
		t.Fatalf("average %v after new costs", h.dummyCost())
	}
}
