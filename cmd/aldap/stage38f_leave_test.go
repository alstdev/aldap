package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/webapi"
)

// serveLeft answers the reloads of ctl as the serve loop does. While a
// reload runs its caller goes away: leave cancels the context of the call,
// and the reload ends only after the caller has returned, or a moment later
// for a caller that waits for the outcome.
func serveLeft(t *testing.T, ctl *controller, path string, o daemonOptions, leave func(), left <-chan struct{}) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var mu sync.Mutex
	var gens []*daemon
	t.Cleanup(func() {
		cancel()
		<-done
		mu.Lock()
		defer mu.Unlock()
		for i := len(gens) - 1; i >= 0; i-- {
			gens[i].stop()
		}
	})
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case req := <-ctl.reqs:
				next, err := reload(ctx, ctl.cur.Load(), path, true, o, func(next *daemon) {
					ctl.cur.Store(next)
					leave()
					select {
					case <-left:
					case <-time.After(300 * time.Millisecond):
					}
				})
				if err == nil {
					mu.Lock()
					gens = append(gens, next)
					mu.Unlock()
				}
				req.done <- err
			}
		}
	}()
}

// TestStage38f_CallerLeaves_File: a client of PUT /v1/config that goes away
// while the configuration loads leaves the file and what is in force alike.
func TestStage38f_CallerLeaves_File(t *testing.T) {
	r := startDaemon(t, "")
	path := filepath.Join(t.TempDir(), "aldap.toml")
	src, err := os.ReadFile(r.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, src, 0o600); err != nil {
		t.Fatal(err)
	}
	o := r.d.opts
	o.State = r.d.state
	ctl := newController(path, true, o, r.d)
	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	left := make(chan struct{})
	serveLeft(t, ctl, path, o, leave, left)

	_, err = ctl.ApplyConfig(ctx, []byte(strings.Replace(string(src), `log_level = "debug"`, `log_level = "warn"`, 1)))
	close(left)
	file, ferr := config.LoadFile(path, true)
	if ferr != nil {
		t.Fatal(ferr)
	}
	if running := ctl.cur.Load().cfg.Server.LogLevel; err != nil || running != "warn" || file.Server.LogLevel != running {
		t.Errorf("the answer is %v; the file says %q, in force is %q", err, file.Server.LogLevel, running)
	}

	// Gone before the reload was taken: nothing changes.
	for range 20 {
		if err := ctl.Reload(ctx); err == nil {
			t.Fatal("a caller that was gone before asked for a reload")
		}
	}
}

// TestStage38f_CallerLeaves_Console: a value of the console is in force, in
// the store and in the log of values, or in none of them.
func TestStage38f_CallerLeaves_Console(t *testing.T) {
	p := startPanelApp(t, "vault", everyGroup, "console = \"edit\"\n")
	o := p.r.d.opts
	o.State = p.r.d.state
	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	left := make(chan struct{})
	serveLeft(t, p.ctl, p.r.path, o, leave, left)

	title := "Service desk"
	_, err := p.ctl.EditApp(ctx, "app", webapi.EditRequest{Title: &title}, "alice.adams", "198.51.100.7")
	close(left)
	edits, eerr := p.ctl.daemon().state.vault.apps.Edits()
	if eerr != nil {
		t.Fatal(eerr)
	}
	stored := edits["app"].Title != nil
	inForce := p.ctl.daemon().cfg.Profiles["app"].Title == title
	logged := strings.Contains(strings.Join(valueRecords(t, p.ctl), "\n"), "profile.app.title")
	if err != nil || !inForce || !stored || !logged {
		t.Errorf("the answer is %v; in force: %v, in the store: %v, in the log of values: %v", err, inForce, stored, logged)
	}
}

// TestStage38f_CallerLeaves_Draft: a critical change approved on the server
// is in the store and has its event, once it is in force.
func TestStage38f_CallerLeaves_Draft(t *testing.T) {
	p := startPanelApp(t, "vault", everyGroup, "")
	o := p.r.d.opts
	o.State = p.r.d.state
	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	left := make(chan struct{})
	serveLeft(t, p.ctl, p.r.path, o, leave, left)

	const key = "ratelimit.ip.max_failures"
	dv, err := p.ctl.SaveDraft("acct", "alice.adams", api.DraftValue{Key: key, Value: "50"})
	if err != nil || len(dv.Errors) > 0 {
		t.Fatalf("draft: %+v, %v", dv.Errors, err)
	}
	sum, err := p.ctl.PrepareChange("acct", dv.Digest)
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.ctl.ApplyChange(ctx, "acct", sum, "alice.adams", "198.51.100.7")
	close(left)
	vals, verr := p.ctl.daemon().state.vault.cfgs.Values()
	if verr != nil {
		t.Fatal(verr)
	}
	_, stored := vals[key]
	inForce := p.ctl.daemon().cfg.Ratelimit.IP.MaxFailures == 50
	if err != nil || !inForce || !stored {
		t.Errorf("the answer is %v; in force: %v, in the store: %v", err, inForce, stored)
	}
	waitFor(t, func() bool { return len(p.events(events.ConfigChanged, nil)) == 1 })
}
