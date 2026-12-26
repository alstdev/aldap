package main

// The chains and the seals of all logs (SPEC §43.6, TESTING.md 482–484).
// The people are made up.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/chain"
	"aldap/internal/changes"
	"aldap/internal/config"
	"aldap/internal/directory"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/keyholder/khtest"
	"aldap/internal/store"
)

// eventsFile is [events.file] at path.
func eventsFile(path string) string {
	return fmt.Sprintf("[events.file]\nenabled = true\npath = %q\n", path)
}

// loggedApp is sealedApp with a file of events, a value changed in the
// console and one of a card, and a sign-in: every log has a record.
func loggedApp(t *testing.T) (r *running, clk *webClock, u directory.User, dir, file string) {
	t.Helper()
	dir, file = t.TempDir(), filepath.Join(t.TempDir(), "events.jsonl")
	r, clk, us := privacyAppWith(t, fmt.Sprintf("seal_dir = %q\n", dir)+eventsFile(file), "ann")
	v := r.d.state.vault
	const pw = "Correct-Horse-Battery-7"
	r.setOwnPassword(t, "ann", pw)
	r.syncCopy(t)
	if err := r.userBind(t, "ann", pw); err != nil {
		t.Fatal(err)
	}
	if err := v.values.log.Add("keeper", "192.0.2.10", []changes.Change{{Field: "log.level", From: `"info"`, To: `"debug"`}}); err != nil {
		t.Fatal(err)
	}
	if _, err := v.dir.UpdateUser(us[0].ID, directory.UserInput{Title: sptr("Engineer")}, "keeper"); err != nil {
		t.Fatal(err)
	}
	kept(t, v, `"event":"bind_ok"`)
	r.d.state.bus.Flush()
	return r, clk, us[0], dir, file
}

// sealedLogs are the logs a line has an end of; a file of events is named
// without the hash of its path.
func sealedLogs(line string) []string {
	parts := strings.Split(line, " ")[1:]
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		name, _, _ := strings.Cut(part, ":")
		name, _, _ = strings.Cut(name, ".")
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

func verified(t *testing.T, r *running) api.LogCheck {
	t.Helper()
	out, err := r.controller().VerifyPrivacyLog(logCtx())
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestStage38d_EveryLogSealed is TESTING.md 482 and 484: one line has the
// ends of every log; the stop of the core writes the last one, and the next
// start goes on with every chain and finds nothing.
func TestStage38d_EveryLogSealed(t *testing.T) {
	r, clk, _, dir, _ := loggedApp(t)
	clk.add(sealEvery)
	r.d.state.seals.pass()
	lines := sealLines(t, dir)
	all := []string{"actions", "card_values", "directory", "events", "signin_history", "values"}
	if last := lines[len(lines)-1]; !sealForm.MatchString(last) || !slices.Equal(sealedLogs(last), all) {
		t.Fatalf("the seal %q", last)
	}
	out := verified(t, r)
	if !out.OK || out.SealDays != len(lines) {
		t.Fatalf("the check: %+v", out)
	}
	names := make([]string, 0, len(out.Logs))
	for _, l := range out.Logs {
		names = append(names, l.Log)
		if l.Records == 0 || l.Lost != 0 {
			t.Errorf("%+v", l)
		}
	}
	slices.Sort(names)
	if !slices.Equal(names, all) {
		t.Errorf("checked %q", names)
	}

	r.d.stop()
	r.d.state.close()
	stopped := sealLines(t, dir)
	if len(stopped) != len(lines)+1 {
		t.Fatalf("%d lines after the stop, %d before", len(stopped), len(lines))
	}
	if got := sealedLogs(stopped[len(stopped)-1]); !slices.Equal(got, all) {
		t.Errorf("the last seal has %q", got)
	}
	r2 := restart(t, r)
	waitFor(t, func() bool {
		st, err := r2.controller().PrivacyLogState(logCtx())
		return err == nil && st.Check != nil
	})
	if out := verified(t, r2); !out.OK {
		t.Errorf("after the start: %+v", out)
	}
}

// TestStage38d_Tampered is TESTING.md 482: a record changed or deleted in
// any log is found, and the event and the alert name the log and nobody.
func TestStage38d_Tampered(t *testing.T) {
	r, clk, u, _, file := loggedApp(t)
	v := r.d.state.vault
	clk.add(2 * sealEvery)
	if err := v.history.h.Settle(); err != nil {
		t.Fatal(err)
	}
	r.d.state.seals.pass()
	if out := verified(t, r); !out.OK {
		t.Fatalf("as written: %+v", out)
	}
	inStore := func(bucket, from, to string) func(t *testing.T) (undo func()) {
		return func(t *testing.T) func() {
			t.Helper()
			var key string
			var was []byte
			write := func(raw []byte) error {
				if bucket == store.BucketDirValues {
					return v.st.DirectoryUpdate(func(tx *store.DirTx) error { return tx.Put(bucket, key, raw) })
				}
				return v.st.DataUpdate(func(tx *store.Tx) error { return tx.Put(bucket, key, raw) })
			}
			find := func(tx interface {
				Keys(bucket string) ([]string, error)
				Get(bucket, key string) ([]byte, error)
			}) error {
				keys, err := tx.Keys(bucket)
				if err != nil {
					return err
				}
				for _, k := range keys {
					raw, err := tx.Get(bucket, k)
					if err != nil {
						return err
					}
					if bytes.Contains(raw, []byte(from)) {
						key, was = k, bytes.Clone(raw)
						return nil
					}
				}
				return fmt.Errorf("no record of %s has %s", bucket, from)
			}
			var err error
			if bucket == store.BucketDirValues {
				err = v.st.DirectoryView(func(tx *store.DirTx) error { return find(tx) })
			} else {
				err = v.st.DataView(func(tx *store.Tx) error { return find(tx) })
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := write(bytes.Replace(was, []byte(from), []byte(to), 1)); err != nil {
				t.Fatal(err)
			}
			return func() {
				if err := write(was); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	inFile := func(t *testing.T) func() {
		t.Helper()
		was, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, bytes.Replace(was, []byte(`"level":"low"`), []byte(`"level":"LOW"`), 1), 0o600); err != nil {
			t.Fatal(err)
		}
		return func() {
			if err := os.WriteFile(file, was, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	seen := 0
	for _, tt := range []struct {
		log string
		do  func(t *testing.T) (undo func())
	}{
		{api.LogOfSignins, inStore(store.BucketSigninHistory, `"event":"bind_ok"`, `"event":"bind_fail"`)},
		{api.LogOfValues, inStore(store.BucketChangeValues, `debug`, `DEBUG`)},
		{api.LogOfCardValues, inStore(store.BucketDirValues, `Engineer`, `Director`)},
		{api.LogOfEvents, inFile},
	} {
		undo := tt.do(t)
		out := verified(t, r)
		if out.OK || len(out.Mismatches) != 1 || out.Mismatches[0].Log != tt.log || out.Mismatches[0].Reason != chain.Changed {
			t.Errorf("%s: %+v", tt.log, out.Mismatches)
		}
		if a := r.d.sealAlerts(); len(a) != 1 || a[0].Reason != api.SealMismatch {
			t.Errorf("%s: alerts %+v", tt.log, a)
		}
		seen++
		eventually(t, "the event of "+tt.log, func() bool { return len(kindEvents(r, events.LogMismatch)) == seen })
		last := kindEvents(r, events.LogMismatch)[seen-1]
		schematest.Check(t, last)
		raw, err := json.Marshal(last)
		if err != nil || last.Level != events.LevelHigh || last.Data["log"] != tt.log || strings.Contains(string(raw), "ann") || strings.Contains(string(raw), u.ID) {
			t.Errorf("%s: the event %s, %v", tt.log, raw, err)
		}
		undo()
		if tt.log == api.LogOfEvents {
			continue // the events written since are not in the file put back
		}
		if out := verified(t, r); !out.OK {
			t.Errorf("%s, as it was: %+v", tt.log, out.Mismatches)
		}
	}
	// The events of the log of actions keep their former name; these have
	// none of it.
	if n := len(kindEvents(r, events.PrivacyLogMismatch)); n != 0 {
		t.Errorf("%d events of the log of actions", n)
	}
}

// TestStage38d_ProxyWithoutStore is TESTING.md 484: proxy without a store
// has the file of events alone; it is sealed and checked, with the alert
// and the page, and a file that was changed is found after a restart too.
func TestStage38d_ProxyWithoutStore(t *testing.T) {
	dir, file := t.TempDir(), filepath.Join(t.TempDir(), "events.jsonl")
	r := startDaemonApp(t, eventsFile(file)+fmt.Sprintf("[privacy]\nseal_dir = %q\n", dir), "")
	if err := r.userBind(t, "alice.adams@test.aldap", "alice.adams-pass"); err != nil {
		t.Fatal(err)
	}
	r.d.state.bus.Flush()
	r.d.state.seals.pass()
	lines := sealLines(t, dir)
	if got := sealedLogs(lines[len(lines)-1]); !slices.Equal(got, []string{"events"}) || strings.Contains(lines[len(lines)-1], file) {
		t.Fatalf("the seal %q", lines)
	}
	if out := verified(t, r); !out.OK || len(out.Logs) != 1 || out.Logs[0].Log != api.LogOfEvents || out.Logs[0].Records == 0 {
		t.Fatalf("the check: %+v", out)
	}
	if a := r.d.sealAlerts(); len(a) != 0 {
		t.Errorf("alerts: %+v", a)
	}
	r.d.stop()
	r.d.state.close()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	// The sign-in is taken out, and the lines after it.
	i := bytes.Index(raw, []byte(`"event":"bind_ok"`))
	if i < 0 {
		t.Fatalf("no sign-in in\n%s", raw)
	}
	if err := os.WriteFile(file, raw[:bytes.LastIndexByte(raw[:i], '\n')+1], 0o600); err != nil {
		t.Fatal(err)
	}
	r2 := restart(t, r)
	waitFor(t, func() bool { return len(r2.d.sealAlerts()) == 1 })
	st, err := r2.controller().PrivacyLogState(logCtx())
	if err != nil || st.Check == nil || st.Check.OK || st.Check.Mismatches[0].Log != api.LogOfEvents || st.Check.Mismatches[0].Seal == "" {
		t.Errorf("the state after the start: %+v, %v", st, err)
	}
	eventually(t, "the event", func() bool { return len(kindEvents(r2, events.LogMismatch)) == 1 })
}

// TestStage38d_NoLogs: without a store and a file of events there is
// nothing to seal and to check, and no alert says so.
func TestStage38d_NoLogs(t *testing.T) {
	r := startDaemon(t, "")
	r.d.state.seals.pass()
	if a := r.d.sealAlerts(); len(a) != 0 {
		t.Errorf("alerts: %+v", a)
	}
	if _, err := r.controller().VerifyPrivacyLog(logCtx()); err == nil {
		t.Error("a check of nothing")
	}
	if n := len(kindEvents(r, events.PrivacySealFailed)); n != 0 {
		t.Errorf("%d events", n)
	}
}

// TestStage38d_VolumeSilent is TESTING.md 482: a volume of the seals that
// does not answer holds up no sign-in and no stop.
func TestStage38d_VolumeSilent(t *testing.T) {
	const pw = "Correct-Horse-Battery-7"
	r, _, _, _, _ := loggedApp(t)
	s := r.d.state.seals
	free := make(chan struct{})
	t.Cleanup(func() { close(free) })
	if _, err := onVolume(&s.vol, time.Millisecond, func() (struct{}, error) { <-free; return struct{}{}, nil }); err == nil {
		t.Fatal("control: the volume answers")
	}
	s.pass()
	if a := r.d.sealAlerts(); len(a) != 1 || a[0].Reason != api.SealUnavailable {
		t.Errorf("alerts: %+v", a)
	}
	start := time.Now()
	if err := r.userBind(t, "ann", pw); err != nil {
		t.Errorf("a sign-in: %v", err)
	}
	r.d.stop()
	r.d.state.close()
	if took := time.Since(start); took > 2*sealWaitStop+5*time.Second {
		t.Errorf("the sign-in and the stop took %v", took)
	}
}

// TestStage38d_LostRecords is TESTING.md 482: records that were never
// written are an alert for a day and an event at most once an hour, and the
// chain of the log names them.
func TestStage38d_LostRecords(t *testing.T) {
	r, clk, u, _, _ := loggedApp(t)
	s, v := r.d.state.seals, r.d.state.vault
	s.watchLost()
	if a := r.d.sealAlerts(); len(a) != 0 {
		t.Fatalf("alerts without a loss: %+v", a)
	}
	v.plog.Missed(2)
	r.d.state.bus.File().Lost(3)
	for range 3 {
		s.watchLost()
	}
	alerts := r.d.sealAlerts()
	if len(alerts) != 2 || alerts[0].Reason != api.SealLost || alerts[0].Object != api.LogOfActions || alerts[1].Object != api.LogOfEvents {
		t.Fatalf("alerts: %+v", alerts)
	}
	lost := func() map[string]float64 {
		out := map[string]float64{}
		for _, e := range kindEvents(r, events.LogRecordsLost) {
			schematest.Check(t, e)
			out[e.Data["log"].(string)] += e.Data["count"].(float64)
		}
		return out
	}
	eventually(t, "the events", func() bool { return len(lost()) == 2 })
	if got := lost(); got[api.LogOfActions] != 2 || got[api.LogOfEvents] != 3 {
		t.Errorf("told: %v", got)
	}
	// Three more within the hour are told when it is over.
	v.plog.Missed(3)
	s.watchLost()
	r.d.state.bus.Flush()
	if got := lost(); got[api.LogOfActions] != 2 {
		t.Errorf("told within the hour: %v", got)
	}
	clk.add(sealEvery)
	s.watchLost()
	eventually(t, "the event of the next hour", func() bool { return lost()[api.LogOfActions] == 5 })
	if err := r.controller().CardViewed(logCtx(), u.ID); err != nil {
		t.Fatal(err)
	}
	r.d.state.bus.Flush()
	out := verified(t, r)
	if !out.OK {
		t.Errorf("the check: %+v", out)
	}
	named := map[string]uint64{}
	for _, l := range out.Logs {
		named[l.Log] = l.Lost
	}
	if named[api.LogOfActions] != 5 || named[api.LogOfEvents] != 3 {
		t.Errorf("named by the chains: %v", named)
	}
	clk.add(lostAlert)
	if a := r.d.sealAlerts(); slices.ContainsFunc(a, func(a api.Alert) bool { return a.Reason == api.SealLost }) {
		t.Errorf("alerts after a day: %+v", a)
	}
}

// TestStage38d_SealAhead (N37): a clock that was ahead once, or a line
// somebody added for a day to come, stops no seal and is reported.
func TestStage38d_SealAhead(t *testing.T) {
	for name, add := range map[string]func(t *testing.T, r *running, clk *webClock, id, dir string){
		"clock": func(t *testing.T, r *running, clk *webClock, id, _ string) {
			t.Helper()
			clk.add(300 * 24 * time.Hour)
			if err := r.controller().CardViewed(logCtx(), id); err != nil {
				t.Fatal(err)
			}
			r.d.state.seals.pass()
			clk.add(-300 * 24 * time.Hour)
		},
		"line": func(t *testing.T, _ *running, _ *webClock, _, dir string) {
			t.Helper()
			line := sealLines(t, dir)[0]
			f, err := os.OpenFile(filepath.Join(dir, config.SealsFile), os.O_APPEND|os.O_WRONLY, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fmt.Fprintf(f, "9999-12-31T00:00:00Z%s\n", line[len("2026-01-01T00:00:00Z"):]); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r, clk, us, dir := sealedApp(t, "ann")
			waitFor(t, func() bool { return len(sealLines(t, dir)) >= 1 })
			add(t, r, clk, us[0].ID, dir)
			for range 3 {
				clk.add(sealEvery)
				if err := r.controller().CardViewed(logCtx(), us[0].ID); err != nil {
					t.Fatal(err)
				}
				r.d.state.seals.pass()
				// The start of the core may have written one more by itself.
				if got := sealLines(t, dir); !strings.HasPrefix(got[len(got)-1], clk.now().UTC().Format(time.RFC3339)) {
					t.Errorf("no seal of an hour with a new record: %q", got)
				}
			}
			out := verified(t, r)
			if out.OK || out.Mismatches[0].Log != api.LogOfSeals || out.Mismatches[0].Reason != chain.Ahead {
				t.Errorf("the check: %+v", out)
			}
			if out.LastSeal != clk.now().UTC().Format(time.RFC3339) {
				t.Errorf("the last seal: %q", out.LastSeal)
			}
			if a := r.d.sealAlerts(); len(a) != 1 || a[0].Reason != api.SealMismatch {
				t.Errorf("alerts: %+v", a)
			}
		})
	}
}

// TestStage38d_FormerSeals: the lines of a former version, a day each with
// the log of actions alone, are read beside the new ones and still prove
// what they did.
func TestStage38d_FormerSeals(t *testing.T) {
	r, clk, us, dir := sealedApp(t, "ann")
	v := r.d.state.vault
	r.d.state.seals.stop() // the file is of the core below
	if err := r.controller().CardViewed(logCtx(), us[0].ID); err != nil {
		t.Fatal(err)
	}
	h, err := v.plog.Head()
	if err != nil {
		t.Fatal(err)
	}
	former := fmt.Sprintf("%s %d %x", clk.now().UTC().Format(time.DateOnly), h.N, h.Hash)
	if err := os.WriteFile(filepath.Join(dir, config.SealsFile), []byte(former+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A core that starts with them, and the note of the last seal of then.
	note, err := json.Marshal(map[string]any{"day": clk.now().UTC().Format(time.DateOnly), "n": h.N, "h": h.Hash})
	if err != nil {
		t.Fatal(err)
	}
	if err := v.st.Put(store.BucketSettings, keyLastSeal, note); err != nil {
		t.Fatal(err)
	}
	s := newSealState(v, r.d.state.bus, r.d.state, v.logger(), dir)
	clk.add(24 * time.Hour)
	s.pass()
	if lines := sealLines(t, dir); len(lines) != 2 || lines[0] != former || !sealForm.MatchString(lines[1]) {
		t.Fatalf("the file: %q", lines)
	}
	out, err := s.verify()
	if err != nil || !out.OK || out.SealDays != 2 {
		t.Fatalf("the check: %+v, %v", out, err)
	}
	rewriteEntry(t, v, "", `"by":"keeper"`, `"by":"nobody"`)
	if out, err = s.verify(); err != nil || out.OK || out.Mismatches[0].Log != api.LogOfActions {
		t.Errorf("a record changed: %+v, %v", out, err)
	}
}

// TestStage38d_LockedStore: while the store is locked its logs are neither
// sealed nor checked, and the file of events goes on being sealed; once it
// is open, all of them are.
func TestStage38d_LockedStore(t *testing.T) {
	vaultMode(t)
	k := newStoreKeys(t)
	srv := k.keyholder(t)
	dir, file := t.TempDir(), filepath.Join(t.TempDir(), "events.jsonl")
	r := startDaemonApp(t, k.keyholderTOML(srv, "2s")+eventsFile(file)+fmt.Sprintf("[privacy]\nseal_dir = %q\n", dir), "auth = \"local\"\ncache.mode = \"replica\"\n")
	waitFor(t, func() bool { return copySynced(r.controller(), "app") })
	r.d.state.seals.pass()
	r.d.stop()
	r.d.state.close()
	before := sealLines(t, dir)

	srv.SetMode(khtest.Refuse)
	r2 := restart(t, r)
	ctl := r2.controller()
	waitFor(t, func() bool { return ctl.StoreStatus().Reason == "keyholder_refused" })
	r2.d.state.bus.Flush()
	r2.d.state.seals.pass()
	got := sealLines(t, dir)[len(before):]
	if len(got) == 0 || slices.ContainsFunc(got, func(line string) bool { return !slices.Equal(sealedLogs(line), []string{"events"}) }) {
		t.Errorf("the seals: %q", got)
	}
	if out, err := ctl.VerifyPrivacyLog(context.Background()); err == nil {
		t.Errorf("the logs of a locked store are checked: %+v", out)
	}
	for _, a := range r2.d.sealAlerts() {
		t.Errorf("an alert of the seals: %+v", a)
	}
	srv.SetMode(khtest.Release)
	if _, err := ctl.StoreUnlock(context.Background()); err != nil {
		t.Fatal(err)
	}
	r2.d.state.seals.pass()
	got = sealLines(t, dir)
	if logs := sealedLogs(got[len(got)-1]); !slices.Equal(logs, []string{"actions", "events", "signin_history", "values"}) {
		t.Errorf("open again: %q", logs)
	}
	if out := verified(t, r2); !out.OK {
		t.Errorf("open again: %+v", out)
	}
}

// TestStage38d_FilesInTurn: a check of the logs that takes long holds a
// rewriting of the files of the store, not the sign-ins; a check waits for
// a rewriting too.
func TestStage38d_FilesInTurn(t *testing.T) {
	const pw = "Correct-Horse-Battery-7"
	r, _, _, _, _ := loggedApp(t)
	v := r.d.state.vault
	v.filesMu.Lock()
	rewritten, checked := make(chan struct{}), make(chan error, 1)
	go func() { v.compact(); close(rewritten) }()
	go func() { _, err := r.controller().VerifyPrivacyLog(logCtx()); checked <- err }()
	time.Sleep(50 * time.Millisecond)
	if err := r.userBind(t, "ann", pw); err != nil {
		t.Errorf("a sign-in meanwhile: %v", err)
	}
	select {
	case <-rewritten:
		t.Error("rewritten under a check")
	case err := <-checked:
		t.Errorf("checked under a rewriting: %v", err)
	default:
	}
	v.filesMu.Unlock()
	<-rewritten
	if err := <-checked; err != nil {
		t.Error(err)
	}
}

// TestStage38d_StopEndsCheck: a server that stops ends the check that goes
// on, and the last seal is written all the same.
func TestStage38d_StopEndsCheck(t *testing.T) {
	r, _, u, dir, _ := loggedApp(t)
	s := r.d.state.seals
	s.pass()
	if err := r.controller().CardViewed(logCtx(), u.ID); err != nil {
		t.Fatal(err)
	}
	before := len(sealLines(t, dir))
	// The check of a large log goes on: it has the turn until it sees that
	// the server stops.
	s.turn.Lock()
	gone := make(chan error, 1)
	go func() {
		for !s.ending.Load() {
			time.Sleep(time.Millisecond)
		}
		_, err := s.check(dir)
		s.turn.Unlock()
		gone <- err
	}()
	r.d.stop()
	r.d.state.close()
	if err := <-gone; !errors.Is(err, chain.ErrStopped) {
		t.Errorf("the check of a server that stops: %v", err)
	}
	if n := len(sealLines(t, dir)); n != before+1 {
		t.Errorf("%d seals, want %d: the last one is missing", n, before+1)
	}
}
