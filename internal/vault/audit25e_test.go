package vault

import (
	"context"
	"errors"
	"sort"
	"testing"
	"time"
)

// TestAudit25e_WebShareOfHashing: password checks of the web pages take at
// most half of the parallel hash computations, so a flood of sign-ins on
// the user page leaves room for the binds of applications (finding E-3;
// SPEC §20.2: failed sign-ins on the page do not lock the sign-in to
// applications). Before the fix web calls took every slot and binds were
// answered busy.
func TestAudit25e_WebShareOfHashing(t *testing.T) {
	const slots = 4
	h := testHasher(t, slots)
	h.wait = 30 * time.Millisecond
	web := WebCall(context.Background())
	var held []func()
	defer func() {
		for _, release := range held {
			release()
		}
	}()
	for i := 0; i < slots; i++ {
		release, err := h.acquire(web)
		if err != nil {
			if !errors.Is(err, ErrBusy) {
				t.Fatal(err)
			}
			break
		}
		held = append(held, release)
	}
	if len(held) != slots/2 {
		t.Errorf("web calls hold %d of %d slots, want %d", len(held), slots, slots/2)
	}
	for i := 0; i < slots-len(held); i++ {
		release, err := h.acquire(context.Background())
		if err != nil {
			t.Fatalf("a bind waited for a slot while the web held %d: %v", len(held), err)
		}
		held = append(held, release)
	}
}

// TestAudit25e_WebShareOfOneSlot: with one slot the web may use it, but
// never waits in the queue of the slot ahead of a bind.
func TestAudit25e_WebShareOfOneSlot(t *testing.T) {
	h := testHasher(t, 1)
	h.wait = 30 * time.Millisecond
	release, err := h.acquire(WebCall(context.Background()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.acquire(WebCall(context.Background())); !errors.Is(err, ErrBusy) {
		t.Fatalf("a second web call: %v", err)
	}
	got := make(chan error, 1)
	go func() {
		r, err := h.acquire(context.Background())
		if err == nil {
			r()
		}
		got <- err
	}()
	time.Sleep(5 * time.Millisecond)
	release()
	if err := <-got; err != nil {
		t.Fatalf("a bind did not get the slot the web freed: %v", err)
	}
	if !FromWeb(WebCall(context.Background())) || FromWeb(context.Background()) {
		t.Error("FromWeb does not tell a web call")
	}
}

// audit25eMedian returns the median of ds.
func audit25eMedian(ds []time.Duration) time.Duration {
	s := append([]time.Duration(nil), ds...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	return s[len(s)/2]
}

// TestAudit25e_LinkRefusal_SameWork: a wrong code for an account with a
// live link, an account without a link and a name that denotes no account
// cost the same work, a write to the store included, so the answer time
// does not tell which names have a live link (finding E-25; SPEC §22.2,
// DECISIONS «Link codes (Stage 22)»). Medians of many rounds and a
// generous ratio keep the test stable on a loaded machine.
func TestAudit25e_LinkRefusal_SameWork(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.LinkMaxAttempts = 20 })
	l, err := f.v.CreateLink(alice, PurposePassword, "admin")
	if err != nil {
		t.Fatal(err)
	}
	wrong := wrongCode(l.Code)
	used := 0
	noop := func() error { return nil }
	const rounds = 41
	var unknown, noLink, withLink []time.Duration
	for i := 0; i < rounds; i++ {
		t0 := time.Now()
		_ = f.v.RedeemLink(nil, wrong, PurposePassword, noop)
		unknown = append(unknown, time.Since(t0))

		t0 = time.Now()
		_ = f.v.RedeemLink(&bob, wrong, PurposePassword, noop)
		noLink = append(noLink, time.Since(t0))

		if used == 15 { // stay below max_attempts: a revoked link has no record
			if l, err = f.v.CreateLink(alice, PurposePassword, "admin"); err != nil {
				t.Fatal(err)
			}
			wrong, used = wrongCode(l.Code), 0
		}
		t0 = time.Now()
		_ = f.v.RedeemLink(&alice, wrong, PurposePassword, noop)
		withLink = append(withLink, time.Since(t0))
		used++
	}
	mu, mn, ml := audit25eMedian(unknown), audit25eMedian(noLink), audit25eMedian(withLink)
	base := max(mu, mn)
	if ml > 3*base+50*time.Microsecond || base > 3*ml+50*time.Microsecond {
		t.Fatalf("median refusal: account with a live link %v, unknown name %v, account without a link %v", ml, mu, mn)
	}
}
