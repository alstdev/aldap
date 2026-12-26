package main

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	"aldap/internal/events"
	"aldap/internal/ratelimit"
	"aldap/internal/signin"
	"aldap/internal/store"
)

// TestStage38f_RefusedBindsKeptShort: a client that repeats one refused
// bind leaves a few short records in the history, with how many they stand
// for.
func TestStage38f_RefusedBindsKeptShort(t *testing.T) {
	vaultMode(t)
	k := newStoreKeys(t)
	r := startDaemonApp(t, k.fileTOML(), "")
	const binds = 400
	c := r.ldaps(t)
	name := strings.Repeat("\x01", 1000)
	for range binds {
		if err := c.Bind(name, "x"); err == nil {
			t.Fatal("bound")
		}
	}
	h := r.d.state.vault.history.h
	told := func() (blocked, failed int) {
		recs, err := h.Find(signin.Query{Limit: 10000})
		if err != nil {
			t.Fatal(err)
		}
		for i := range recs {
			switch rec := &recs[i]; rec.Event {
			case events.BindBlocked:
				n, err := strconv.Atoi(fmt.Sprint(rec.Data[signin.DataCount]))
				if err != nil {
					t.Fatalf("a refusal without its count: %+v", rec.Data)
				}
				blocked += n
				if rec.Reason != ratelimit.ReasonNegativeCache && rec.Reason != ratelimit.ReasonRateLimited {
					t.Errorf("reason %s", rec.Reason)
				}
			case events.BindFail:
				failed++
			}
		}
		return blocked, failed
	}
	r.d.state.bus.Flush()
	waitFor(t, func() bool { b, f := told(); return b+f == binds })
	if b, f := told(); f > 20 || b < binds-20 {
		t.Errorf("%d refusals of the limits, %d failures", b, f)
	}
	if err := h.Flush(); err != nil {
		t.Fatal(err)
	}
	records, longest := 0, 0
	if err := r.d.state.vault.st.ForEach(store.BucketSigninHistory, func(_ string, raw []byte) error {
		records++
		longest = max(longest, len(raw))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if records > 25 || longest > 1500 {
		t.Errorf("%d records, the longest of %d bytes", records, longest)
	}
}
