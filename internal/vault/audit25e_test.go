package vault

import (
	"context"
	"errors"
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
