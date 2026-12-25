package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"aldap/internal/api"
	"aldap/internal/breached"
)

// breachedAlert reports whether the alert about the missing list holds.
func breachedAlert(ctl *controller) bool {
	return slices.ContainsFunc(ctl.Alerts(), func(a api.Alert) bool { return a.Cause == api.AlertBreached && !a.Since.IsZero() })
}

// TestStage38d_NoBreachedList (N15): while the check is on and no list has
// arrived, the console has an alert and one event says it; the first list
// ends the alert.
func TestStage38d_NoBreachedList(t *testing.T) {
	s := newListServer(t)
	s.mode.Store("redirect")
	r, ctl := startBreached(t, s)
	waitFor(t, func() bool { return len(breachedEvents(t, r.logs.String(), "breached_list_failed")) == 1 })
	if !breachedAlert(ctl) {
		t.Errorf("no alert without a list: %+v", ctl.Alerts())
	}
	s.mode.Store("")
	if err := ctl.BreachedUpdate(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return ctl.BreachedStatus().Entries == 2 && !breachedAlert(ctl) })
	r.d.stop()
	evs := breachedEvents(t, r.logs.String(), "breached_list_missing")
	if len(evs) != 1 || evs[0]["sources"] != 1.0 {
		t.Errorf("events %v, want one", evs)
	}
	r.d.state.close()

	// The next start has the copy: no alert and no event.
	r2 := restart(t, r)
	ctl = r2.controller()
	waitFor(t, func() bool { return ctl.BreachedStatus().Entries == 2 })
	if breachedAlert(ctl) || len(breachedEvents(t, r2.logs.String(), "breached_list_missing")) != 0 {
		t.Error("an alert although there is a list")
	}
}

// TestStage38d_CutBreachedCopy (N17): a stored list that lost its end while
// the core was stopped is told at the start, what is left of it stays in
// force, and «download now» brings the whole list, although the server says
// that it did not change.
func TestStage38d_CutBreachedCopy(t *testing.T) {
	s := newListServer(t)
	r, ctl := startBreached(t, s)
	waitFor(t, func() bool { return ctl.BreachedStatus().Entries == 2 })
	r.d.stop()
	r.d.state.close()
	copies, err := filepath.Glob(filepath.Join(r.d.cfg.Store.Dir, breachedDir, "*.txt"))
	if err != nil || len(copies) != 1 {
		t.Fatalf("copies %q %v", copies, err)
	}
	if err := os.Truncate(copies[0], int64(len("another-breached-phrase-1\n"))); err != nil {
		t.Fatal(err)
	}
	r2 := restart(t, r)
	ctl = r2.controller()
	waitFor(t, func() bool { return len(breachedEvents(t, r2.logs.String(), "breached_list_failed")) == 1 })
	if ev := breachedEvents(t, r2.logs.String(), "breached_list_failed")[0]; ev["reason"] != breached.ReasonDamaged {
		t.Errorf("event = %v", ev)
	}
	if st := ctl.BreachedStatus(); st.Entries != 1 || st.Sources[0].Error != breached.ReasonDamaged || breachedAlert(ctl) {
		t.Errorf("status = %+v", st)
	}
	if err := ctl.BreachedUpdate(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { st := ctl.BreachedStatus(); return st.Entries == 2 && st.Sources[0].Error == "" })
}
