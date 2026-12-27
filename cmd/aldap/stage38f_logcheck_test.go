package main

// The check of the logs that cannot be made whole (SPEC §43.6, N84). The
// people are made up.

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/changes"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/store"
)

// otherStore is a new store that is open, with its file.
func otherStore(t *testing.T) (*store.Store, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "store")
	h1, h2 := bytes.Repeat([]byte{1}, store.HalfBytes), bytes.Repeat([]byte{2}, store.HalfBytes)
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
	return st, filepath.Join(dir, store.VaultFile)
}

// breakPages writes zeros over the pages of the open file of a store, but
// for the first two, as a failing disk may.
func breakPages(t *testing.T, name string) {
	t.Helper()
	f, err := os.OpenFile(name, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	at := int64(2 * os.Getpagesize())
	if _, err := f.WriteAt(make([]byte, fi.Size()-at), at); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// wantAlerts compares the alerts of the seals: the reason and the log.
func wantAlerts(t *testing.T, r *running, want ...string) {
	t.Helper()
	alerts := r.d.sealAlerts()
	got := make([]string, 0, len(alerts))
	for _, a := range alerts {
		if a.Since.IsZero() {
			t.Errorf("%+v has no time", a)
		}
		got = append(got, a.Reason+a.Object)
	}
	if !slices.Equal(got, want) {
		t.Errorf("alerts %q, want %q", got, want)
	}
}

// TestStage38f_UnreadLogStopsNothing: a log that cannot be read does not
// stop the seals of the others nor their check; it is named by the check,
// an alert and an event, until a check reads it.
func TestStage38f_UnreadLogStopsNothing(t *testing.T) {
	r, clk, u, dir, _ := loggedApp(t)
	s, v := r.d.state.seals, r.d.state.vault
	clk.add(sealEvery)
	s.pass()
	before := len(sealLines(t, dir))
	was := v.values.log
	other, name := otherStore(t)
	v.values.log = changes.New(other, vaultClock)
	if err := v.values.log.Start(); err != nil {
		t.Fatal(err)
	}
	breakPages(t, name)
	since := clk.now().Add(24 * time.Hour)
	for day := range 3 {
		clk.add(24 * time.Hour)
		if err := r.controller().CardViewed(logCtx(), u.ID); err != nil {
			t.Fatal(err)
		}
		s.pass()
		if got := len(sealLines(t, dir)); got != before+day+1 {
			t.Fatalf("day %d: %d seals, %d before", day, got, before)
		}
	}
	st, err := r.controller().PrivacyLogState(logCtx())
	if err != nil || st.Check == nil || st.Check.OK || !slices.Equal(st.Check.Unchecked, []string{api.LogOfValues}) || len(st.Check.Mismatches) != 0 {
		t.Fatalf("the last check: %+v, %v", st.Check, err)
	}
	if !st.Check.Checked.Equal(clk.now().UTC().Truncate(time.Second)) {
		t.Errorf("checked at %s, now %s", st.Check.Checked, clk.now())
	}
	names := make([]string, 0, len(st.Check.Logs))
	for _, l := range st.Check.Logs {
		names = append(names, l.Log)
	}
	if want := []string{api.LogOfActions, api.LogOfDirectory, api.LogOfSignins, api.LogOfCardValues, api.LogOfEvents}; !slices.Equal(names, want) {
		t.Errorf("read: %q, want %q", names, want)
	}
	wantAlerts(t, r, api.SealUnchecked+api.LogOfValues)
	if a := r.d.sealAlerts(); len(a) > 0 && !a[0].Since.Equal(since.UTC().Truncate(time.Second)) {
		t.Errorf("since %s, want the first failed check %s", a[0].Since, since)
	}
	r.d.state.bus.Flush()
	eventually(t, "the events", func() bool { return len(kindEvents(r, events.LogUnchecked)) == 3 })
	for _, e := range kindEvents(r, events.LogUnchecked) {
		schematest.Check(t, e)
		if e.Data["log"] != api.LogOfValues || e.Account != "" {
			t.Errorf("the event: %+v", e)
		}
	}
	if n := len(kindEvents(r, events.LogMismatch)); n != 0 {
		t.Errorf("%d mismatches told", n)
	}

	v.values.log = was
	if out := verified(t, r); !out.OK || len(out.Unchecked) != 0 {
		t.Errorf("read again: %+v", out)
	}
	s.pass()
	wantAlerts(t, r)
}

// TestStage38f_DamagedEventsFile: a rotated file of events cut short is a
// mismatch of the log events. The seals go on.
func TestStage38f_DamagedEventsFile(t *testing.T) {
	r, clk, u, dir, file := loggedApp(t)
	clk.add(sealEvery)
	r.d.state.seals.pass()
	before := len(sealLines(t, dir))
	if err := os.WriteFile(file+".1.gz", []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	clk.add(24 * time.Hour)
	if err := r.controller().CardViewed(logCtx(), u.ID); err != nil {
		t.Fatal(err)
	}
	r.d.state.seals.pass()
	if got := len(sealLines(t, dir)); got != before+1 {
		t.Errorf("%d seals, %d before", got, before)
	}
	wantAlerts(t, r, api.SealMismatch)
	out := verified(t, r)
	if len(out.Mismatches) != 1 || out.Mismatches[0].Log != api.LogOfEvents || out.Mismatches[0].Reason != "unreadable" || len(out.Unchecked) != 0 {
		t.Errorf("the check: %+v", out)
	}
	if !slices.ContainsFunc(strings.Split(r.logs.String(), "\n"), func(l string) bool {
		return strings.Contains(l, "a file of events cannot be read") && strings.Contains(l, file+".1.gz")
	}) {
		t.Error("the log of the program does not name the file")
	}
}

// TestStage38f_DamagedNoteOfTheLastSeal: a record of the last seal that does
// not open is a mismatch of the seals; the next seal writes it anew, and the
// next check finds nothing.
func TestStage38f_DamagedNoteOfTheLastSeal(t *testing.T) {
	r, clk, u, dir, _ := loggedApp(t)
	clk.add(sealEvery)
	s := r.d.state.seals
	s.pass()
	before := len(sealLines(t, dir))
	for _, raw := range []string{"damaged", `{"line":"no seal"}`} {
		if err := r.d.state.vault.st.Put(store.BucketSettings, keyLastSeal, []byte(raw)); err != nil {
			t.Fatal(err)
		}
		s.mu.Lock()
		s.last = nil // as after a start
		s.mu.Unlock()
		clk.add(24 * time.Hour)
		// A new record: without one there is nothing to seal.
		if err := r.controller().CardViewed(logCtx(), u.ID); err != nil {
			t.Fatal(err)
		}
		s.pass()
		st, err := r.controller().PrivacyLogState(logCtx())
		if err != nil || st.Check == nil || len(st.Check.Mismatches) != 1 || st.Check.Mismatches[0].Log != api.LogOfSeals || st.Check.Mismatches[0].Reason != "unreadable" {
			t.Fatalf("%s: %+v, %v", raw, st.Check, err)
		}
		wantAlerts(t, r, api.SealMismatch)
		s.mu.Lock()
		s.last = nil
		s.mu.Unlock()
		if out := verified(t, r); !out.OK {
			t.Errorf("%s: after the next seal: %+v", raw, out)
		}
		wantAlerts(t, r)
	}
	if got := len(sealLines(t, dir)); got <= before {
		t.Errorf("%d seals, %d before", got, before)
	}
}

// TestStage38f_CheckWritesNothing: the chain of the log of values begins at
// the start of the core, not with a check.
func TestStage38f_CheckWritesNothing(t *testing.T) {
	r, _, _, _, _ := loggedApp(t)
	v := r.d.state.vault
	other, _ := otherStore(t)
	v.values.log = changes.New(other, vaultClock)
	begun := func() bool {
		_, _, ok, err := v.values.log.ChainEnd()
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if out := verified(t, r); len(out.Unchecked) != 0 {
		t.Fatalf("the check: %+v", out)
	}
	if begun() {
		t.Error("the check began the chain")
	}
	v.startLog()
	if !begun() {
		t.Error("the start of the core did not begin the chain")
	}
}
