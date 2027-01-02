package main

// The list of ended accesses is known by its last line (SPEC §42.12). The
// people are made up.

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/directory"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/identity"
	"aldap/internal/store"
)

// blockUser blocks the user as an administrator does.
func blockUser(t *testing.T, r *running, name string) {
	t.Helper()
	if _, err := r.controller().BlockSet(context.Background(), api.BlockRequest{Account: name, Reason: "left"}, "admin", api.BlockSourceAPI, "admin"); err != nil {
		t.Fatal(err)
	}
}

// endedFailures are the reasons of the events about the list.
func endedFailures(r *running) []string {
	r.d.state.bus.Flush()
	list := kindEvents(r, events.EndedAccessFailed)
	out := make([]string, 0, len(list))
	for _, e := range list {
		out = append(out, e.Data["reason"].(string))
	}
	return out
}

// TestStage38f_ListBack: a store restored from an older backup starts while
// the volume with the list is away, and begins a new list. Once the volume
// is back, whoever lost the access after the backup has none, whether the
// server works or starts then; nothing in the list gives it back.
func TestStage38f_ListBack(t *testing.T) {
	for _, again := range []bool{false, true} {
		t.Run(map[bool]string{false: "at work", true: "before a start"}[again], func(t *testing.T) {
			r, clk, us, seals := sealedApp(t, "ann", "bob", "cid", "dan")
			v := r.d.state.vault
			for _, u := range us {
				r.setOwnPassword(t, u.UID, endedPW)
			}
			v.ended.pass()
			backup := backupOf(t, r)
			blockUser(t, r, "ann")
			if _, err := v.dir.DeleteUser(us[2].ID, nil, "admin"); err != nil {
				t.Fatal(err)
			}
			yes := true
			if _, err := v.dir.UpdateUser(us[3].ID, directory.UserInput{Disabled: &yes}, "admin"); err != nil {
				t.Fatal(err)
			}
			v.ended.pass()
			stopStandalone(r)
			clk.add(400 * 24 * time.Hour) // the terms of the marks are over

			file, away := filepath.Join(seals, dirstate.EndListFile), filepath.Join(t.TempDir(), "list")
			if err := os.Rename(file, away); err != nil {
				t.Fatal(err)
			}
			r2 := restored(t, r, backup, nil)
			eventually(t, "the alert", func() bool { return slices.Equal(endedReasons(r2.d), []string{api.EndedMissing}) })
			r2.d.state.vault.ended.pass()
			if again {
				stopStandalone(r2)
			}
			if err := os.Rename(away, file); err != nil {
				t.Fatal(err)
			}
			if again {
				r2 = runOwn(t, r2.path, r2.ldapsAddr, r2.caDir)
				waitFor(t, func() bool { return copySynced(r2.controller(), "app") })
				for _, u := range []string{"ann", "cid", "dan"} {
					if err := r2.userBind(t, u, endedPW); err == nil {
						t.Errorf("%s signs in before the first pass", u)
					}
				}
			}
			v2 := r2.d.state.vault
			v2.ended.pass()
			closed := func(when string) {
				t.Helper()
				waitFor(t, func() bool { return r2.userBind(t, "cid", endedPW) != nil && r2.userBind(t, "dan", endedPW) != nil })
				if err := r2.userBind(t, "ann", endedPW); err == nil {
					t.Errorf("%s: ann signs in", when)
				}
				if err := r2.userBind(t, "bob", endedPW); err != nil {
					t.Errorf("%s: bob: %v", when, err)
				}
			}
			closed("the list is back")
			if a := endedReasons(r2.d); !slices.Equal(a, []string{api.EndedOther}) {
				t.Errorf("alerts %q", a)
			}
			if got := endedFailures(r2); got[len(got)-1] != api.EndedOther {
				t.Errorf("events: %q", got)
			}
			lines := endedLines(t, seals)
			for what, u := range map[string]directory.User{"unblocked ": us[0], "restored ": us[2], "enabled ": us[3]} {
				if slices.Contains(lines, what+identity.UUIDKey(u.ID)) {
					t.Errorf("the list says %s%s: %q", what, u.UID, lines)
				}
			}
			// The term to undo the deletion begins anew.
			v2.plannedTick(t.Context())
			passAfter(clk, v2, 1)
			if u, err := v2.dir.User(us[2].ID); err != nil || u.Deleted == nil || clk.now().Sub(*u.Deleted) > 3*24*time.Hour {
				t.Errorf("cid: marked %v, %v", u.Deleted, err)
			}
			// What an administrator decides now counts, and is told once.
			told := len(endedFailures(r2))
			if err := r2.controller().BlockRemove(t.Context(), "ann", "admin", api.BlockSourceAPI, "admin"); err != nil {
				t.Fatal(err)
			}
			v2.ended.pass()
			v2.ended.pass()
			if err := r2.userBind(t, "ann", endedPW); err != nil {
				t.Errorf("unblocked again: %v", err)
			}
			if got := endedFailures(r2); len(got) != told {
				t.Errorf("told again: %q", got)
			}
			clk.add(endedMissing)
			if a := endedReasons(r2.d); len(a) != 0 {
				t.Errorf("the alert does not end: %q", a)
			}
		})
	}
}

// TestStage38f_OlderList: a copy of the list older than the store closes
// the access of whoever it names, with an alert and the whole term to undo a
// deletion; it opens nobody's.
func TestStage38f_OlderList(t *testing.T) {
	r, clk, us, seals := sealedApp(t, "ann", "bob", "cid")
	v := r.d.state.vault
	for _, u := range us {
		r.setOwnPassword(t, u.UID, endedPW)
	}
	if _, err := v.dir.DeleteUser(us[0].ID, nil, "admin"); err != nil {
		t.Fatal(err)
	}
	v.ended.pass()
	file := filepath.Join(seals, dirstate.EndListFile)
	old, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.dir.RestoreUser(us[0].ID, "admin"); err != nil {
		t.Fatal(err)
	}
	blockUser(t, r, "bob")
	v.ended.pass()
	clk.add(400 * 24 * time.Hour)
	// The older list takes the place of the file in one step: the loop of the
	// core may read it at any moment, and must not find it empty.
	copied := filepath.Join(t.TempDir(), "list")
	if err := os.WriteFile(copied, old, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(copied, file); err != nil {
		t.Fatal(err)
	}
	v.ended.pass()
	if a := endedReasons(r.d); !slices.Equal(a, []string{api.EndedOther}) {
		t.Errorf("alerts %q", a)
	}
	if err := r.userBind(t, "bob", endedPW); err == nil {
		t.Error("the older list opens the access of bob")
	}
	if err := r.userBind(t, "cid", endedPW); err != nil {
		t.Errorf("cid: %v", err)
	}
	u, err := v.dir.User(us[0].ID)
	if err != nil || u.Deleted == nil || clk.now().Sub(*u.Deleted) > time.Hour {
		t.Errorf("ann: marked %v, %v", u.Deleted, err)
	}
	if lines := endedLines(t, seals); !slices.Contains(lines, "blocked "+identity.UUIDKey(us[1].ID)) {
		t.Errorf("the list does not say what the store does: %q", lines)
	}
}

// TestStage38f_MarkOfAnEarlierVersion: a store that noted the number of the
// last line alone knows its list; from then on it knows the code too.
func TestStage38f_MarkOfAnEarlierVersion(t *testing.T) {
	r, _, us, _ := sealedApp(t, "ann")
	v := r.d.state.vault
	r.setOwnPassword(t, "ann", endedPW)
	blockUser(t, r, "ann")
	v.ended.pass()
	rec := v.ended.record()
	if rec.N == 0 || rec.MAC == "" {
		t.Fatalf("the record: %+v", rec)
	}
	raw, err := json.Marshal(map[string]any{"n": rec.N})
	if err != nil {
		t.Fatal(err)
	}
	if err := v.st.Put(store.BucketSettings, keyEnded, raw); err != nil {
		t.Fatal(err)
	}
	stopStandalone(r)
	r2 := runOwn(t, r.path, r.ldapsAddr, r.caDir)
	v2 := r2.d.state.vault
	v2.ended.pass()
	if got := v2.ended.record(); got.EndMark != rec.EndMark {
		t.Errorf("the record: %+v, want %+v", got, rec)
	}
	if a := endedReasons(r2.d); len(a) != 0 {
		t.Errorf("alerts %q", a)
	}
	r2.d.state.bus.Flush()
	if evs := kindEvents(r2, events.EndedAccessRepeated); len(evs) != 0 {
		t.Errorf("repeated: %+v", evs)
	}
	if !v2.blocks.BlockedAccount(&dirstate.Account{GUID: "", ID: us[0].ID}) {
		t.Error("the block is gone")
	}
}

// TestStage38f_SeenByTheProcess: what this process has repeated is not
// repeated again before the store has noted it: an administrator may have
// given the access back meanwhile.
func TestStage38f_SeenByTheProcess(t *testing.T) {
	mac := func(label string, parts ...[]byte) ([]byte, error) {
		h := sha256.New()
		h.Write([]byte(label))
		for _, p := range parts {
			h.Write(p)
		}
		return h.Sum(nil), nil
	}
	list, err := dirstate.OpenEndList(t.TempDir(), mac)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = list.Close() })
	bob := identity.UUIDKey("bob")
	if err := list.Add(0, []dirstate.EndLine{{At: time.Now(), What: dirstate.EndBlocked, Key: bob}}); err != nil {
		t.Fatal(err)
	}
	e := &endedAccess{}
	if got := e.after(list, &endedRecord{}); len(got.ends) != 1 || got.other {
		t.Errorf("nothing seen: %+v", got)
	}
	e.seen = list.Mark()
	if got := e.after(list, &endedRecord{}); len(got.ends) != 0 || got.other {
		t.Errorf("seen by the process: %+v", got)
	}
}
