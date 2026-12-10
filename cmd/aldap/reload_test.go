package main

import (
	"context"
	"os"
	"testing"

	"aldap/internal/events"
)

// TestReload_EventAfterApplied: config_reload{ok=true} is emitted after
// the step of the caller (the API and the web API taking the new tokens),
// never before it; a failed reload does not run the step.
func TestReload_EventAfterApplied(t *testing.T) {
	r := startDaemon(t, "")
	o := r.d.opts
	o.State = r.d.state
	seq := r.d.state.bus.Seq()
	reloads := func(d *daemon) int {
		n := 0
		d.state.bus.Each(seq, func(rec events.Record) bool {
			if rec.Event == events.ConfigReload {
				n++
			}
			return true
		})
		return n
	}
	applied := 0
	next, err := reload(context.Background(), r.d, r.path, true, o, func(next *daemon) {
		applied++
		if n := reloads(next); n != 0 {
			t.Errorf("config_reload emitted before the new configuration is applied: %d", n)
		}
	})
	if err != nil {
		t.Fatalf("reload: %v\n%s", err, r.logs.String())
	}
	r.d = next
	t.Cleanup(next.stop)
	if applied != 1 || reloads(next) != 1 {
		t.Fatalf("applied %d times, config_reload emitted %d times", applied, reloads(next))
	}

	// A configuration that does not load: the step is not run.
	body, err := os.ReadFile(r.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.path, append(body, []byte("\nno_such_key = true\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	o = r.d.opts
	o.State = r.d.state
	kept, err := reload(context.Background(), r.d, r.path, true, o, func(*daemon) {
		t.Error("the step ran after a failed reload")
	})
	if err == nil || kept != r.d {
		t.Fatalf("reload of a broken configuration: %v", err)
	}
	if reloads(r.d) != 2 {
		t.Fatalf("config_reload emitted %d times, want 2", reloads(r.d))
	}
}
