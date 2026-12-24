package vault

import (
	"context"
	"testing"
	"time"
)

// TestDummyCost_Average: DummyCost is 0 until a placeholder hash was
// computed, then the time one takes (SPEC §18.1: a refusal without a hash
// waits that long).
func TestDummyCost_Average(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if c := f.v.DummyCost(8); c != 0 {
		t.Fatalf("before any placeholder: %s", c)
	}
	var spent time.Duration
	for i := 0; i < 3; i++ {
		start := time.Now()
		if err := f.v.Dummy(ctx, []byte("password")); err != nil {
			t.Fatal(err)
		}
		spent += time.Since(start)
	}
	avg := spent / 3
	if c := f.v.DummyCost(8); c <= 0 || c > 4*avg || 4*c < avg {
		t.Fatalf("DummyCost %s, placeholders took %s on average", c, avg)
	}
}

// TestNoteDummy_Average: the running average moves a quarter of the way
// to every new time.
func TestNoteDummy_Average(t *testing.T) {
	var h hasher
	h.noteDummy(100 * time.Millisecond)
	h.noteDummy(200 * time.Millisecond)
	if c := h.dummyCost(); c != 125*time.Millisecond {
		t.Fatalf("average %s, want 125ms", c)
	}
}
