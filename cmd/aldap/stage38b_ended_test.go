package main

// Whose access ended, after a restore of the store from an older backup
// (SPEC §42.12). The people are made up.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/directory"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/identity"
	"aldap/internal/keyholder/khtest"
)

// restored stops r and starts a daemon of the same configuration over the
// store of the backup, with its own copy of what prepare changes in the
// configuration.
func restored(t *testing.T, r *running, backup *bytes.Buffer, prepare func(conf string) string) *running {
	t.Helper()
	stopStandalone(r)
	dir := restoreBackup(t, backup)
	text, err := os.ReadFile(r.path)
	if err != nil {
		t.Fatal(err)
	}
	port, caDir := freePort(t), filepath.Join(t.TempDir(), "ca")
	conf := rewriteOnce(t, string(text), `(?m)^ipc_socket = ".*"$`, fmt.Sprintf("ipc_socket = %q", ipcPath(t)))
	conf = rewriteOnce(t, conf, `(?m)^ca_dir = ".*"$`, fmt.Sprintf("ca_dir = %q", caDir))
	conf = rewriteOnce(t, conf, `(?m)^listen = \["127\.0\.0\.1:\d+"\]$`, fmt.Sprintf(`listen = ["127.0.0.1:%d"]`, port))
	conf = rewriteOnce(t, conf, `(?m)^\[store\]\ndir = ".*"$`, fmt.Sprintf("[store]\ndir = %q", dir))
	if prepare != nil {
		conf = prepare(conf)
	}
	path := filepath.Join(t.TempDir(), "aldap.toml")
	if err := os.WriteFile(path, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	out := runOwn(t, path, fmt.Sprintf("127.0.0.1:%d", port), caDir)
	waitFor(t, func() bool { return copySynced(out.controller(), "app") })
	return out
}

func backupOf(t *testing.T, r *running) *bytes.Buffer {
	t.Helper()
	var b bytes.Buffer
	if err := r.controller().StoreBackup(context.Background(), &b); err != nil {
		t.Fatal(err)
	}
	return &b
}

// endedLines are the lines of the list without their MAC, number and time.
func endedLines(t *testing.T, dir string) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, dirstate.EndListFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for l := range strings.SplitSeq(strings.TrimSuffix(string(raw), "\n"), "\n") {
		if part := strings.Split(l, " "); len(part) == 6 {
			out = append(out, part[2]+" "+part[3])
		} else {
			out = append(out, l)
		}
	}
	return out
}

// actions are the entries of the log about an account.
func actions(t *testing.T, v *vaultState, key string) []string {
	t.Helper()
	es, err := v.plog.Entries(key)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(es))
	for _, e := range es {
		out = append(out, e.Action+" "+strings.Join(e.What, ","))
	}
	return out
}

func endedReasons(d *daemon) []string {
	alerts := d.endedAlerts()
	out := make([]string, 0, len(alerts))
	for _, a := range alerts {
		out = append(out, a.Reason)
	}
	return out
}

// TestStage38b_RestoreKeepsPeopleOut is TESTING.md 461: people deleted,
// disabled and blocked after a backup do not come back with it. They are
// kept out before the first sign-in, the deletion runs again by its term,
// and the file with them names nobody.
func TestStage38b_RestoreKeepsPeopleOut(t *testing.T) {
	r, clk, us, seals := sealedApp(t, "gina", "mark", "blake", "dana", "tim", "bea", "stan")
	v := r.d.state.vault
	const pw = "Correct-Horse-Battery-7"
	byUID, id := map[string]directory.User{}, map[string]string{}
	for _, u := range us {
		byUID[u.UID], id[u.UID] = u, u.ID
		r.setOwnPassword(t, u.UID, pw)
	}
	ctx, ctl := context.Background(), r.controller()
	block := func(uid string, until *time.Time) {
		t.Helper()
		if _, err := ctl.BlockSet(ctx, api.BlockRequest{Account: uid, Reason: "left the company", Until: until}, "admin", api.BlockSourceAPI, "admin"); err != nil {
			t.Fatalf("block %s: %v", uid, err)
		}
	}
	block("bea", nil)
	v.plannedTick(ctx)
	v.ended.pass()
	backup := backupOf(t, r)

	// After the backup.
	clk.add(time.Hour)
	if _, err := v.dir.DeleteUser(id["gina"], nil, "admin"); err != nil {
		t.Fatal(err)
	}
	block("blake", nil)
	soon := clk.now().Add(90 * 24 * time.Hour)
	block("tim", &soon)
	if err := ctl.BlockRemove(ctx, "bea", "admin", api.BlockSourceAPI, "admin"); err != nil {
		t.Fatal(err)
	}
	yes := true
	if _, err := v.dir.UpdateUser(id["dana"], directory.UserInput{Disabled: &yes}, "admin"); err != nil {
		t.Fatal(err)
	}
	passAfter(clk, v, 8)
	if _, err := v.dir.User(id["gina"]); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("not erased by its term: %v", err)
	}
	if _, err := v.dir.DeleteUser(id["mark"], nil, "admin"); err != nil {
		t.Fatal(err)
	}
	markedAt := clk.now().UTC()
	clk.add(time.Hour)

	stopStandalone(r) // the last change goes into the file at the stop
	key := func(uid string) string { return identity.UUIDKey(id[uid]) }
	lines := endedLines(t, seals)
	for _, want := range []string{"deleted " + key("gina"), "blocked " + key("blake"), "blocked " + key("tim"), "unblocked " + key("bea"), "disabled " + key("dana"), "deleted " + key("mark")} {
		if !slices.Contains(lines, want) {
			t.Errorf("no line %q in %q", want, lines)
		}
	}
	raw, err := os.ReadFile(filepath.Join(seals, dirstate.EndListFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range us {
		for _, s := range []string{u.UID + " ", u.ID, u.CN} {
			if strings.Contains(string(raw), s) {
				t.Errorf("the file holds %q", s)
			}
		}
	}

	r2 := restored(t, r, backup, nil)
	v2 := r2.d.state.vault
	for uid, in := range map[string]bool{"gina": false, "mark": false, "blake": false, "dana": false, "tim": false, "bea": false, "stan": true} {
		if err := r2.userBind(t, uid, pw); (err == nil) != in {
			t.Errorf("%s signs in: %v, want %v", uid, err, in)
		}
	}
	r2.d.state.bus.Flush()
	evs := kindEvents(r2, events.EndedAccessRepeated)
	if len(evs) != 1 || evs[0].Data["deleted"] != 2.0 || evs[0].Data["disabled"] != 1.0 || evs[0].Data["blocked"] != 2.0 {
		t.Errorf("events: %+v", evs)
	}
	if u, err := v2.dir.User(id["mark"]); err != nil || u.Deleted == nil || !u.Deleted.Equal(markedAt.Truncate(time.Second)) {
		t.Errorf("the mark: %+v %v, want %v", u.Deleted, err, markedAt)
	}
	if a := endedReasons(r2.d); len(a) != 0 {
		t.Errorf("alerts %q", a)
	}
	v2.ended.pass()
	blocks, err := r2.controller().Blocks()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]api.Block{}
	for _, b := range blocks {
		got[b.Account] = b
	}
	if b := got["blake"]; len(blocks) != 3 || b.Source != dirstate.SourceRestore || b.DN != byUID["blake"].DN || b.Until != nil || b.Reason != "" {
		t.Errorf("blocks: %+v", blocks)
	}
	if b := got["tim"]; b.Until == nil || !b.Until.Equal(soon.Truncate(time.Second)) {
		t.Errorf("the block with an end: %+v", b)
	}
	if as := actions(t, v2, key("blake")); !slices.Contains(as, "restrict block") {
		t.Errorf("log of actions: %q", as)
	}

	// The deletion of the erased one runs again with the first pass; the
	// term of the other one goes on.
	v2.plannedTick(ctx)
	if _, err := v2.dir.User(id["gina"]); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("the erased person is back: %v", err)
	}
	if has, err := v2.pw.HasSecrets(key("gina")); err != nil || has {
		t.Errorf("the secrets of the erased person are back: %v %v", has, err)
	}
	if _, err := v2.dir.User(id["mark"]); err != nil {
		t.Errorf("erased before its term: %v", err)
	}

	// What an administrator decides now counts: nothing is repeated again.
	if err := r2.controller().BlockRemove(ctx, "blake", "admin", api.BlockSourceAPI, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := v2.dir.RestoreUser(id["mark"], "admin"); err != nil {
		t.Fatal(err)
	}
	v2.ended.pass()
	v2.ended.pass()
	if _, ok := v2.blocks.Find(key("blake")); ok {
		t.Error("blocked again after the unblocking")
	}
	if u, err := v2.dir.User(id["mark"]); err != nil || u.Deleted != nil {
		t.Errorf("marked again after the restore: %+v %v", u.Deleted, err)
	}
	lines = endedLines(t, seals)
	for _, want := range []string{"unblocked " + key("blake"), "restored " + key("mark"), "blocked " + key("bea")} {
		if !slices.Contains(lines, want) {
			t.Errorf("no line %q in %q", want, lines)
		}
	}
	r2.d.state.bus.Flush()
	if evs := kindEvents(r2, events.EndedAccessRepeated); len(evs) != 1 {
		t.Errorf("repeated again: %+v", evs)
	}
}

// TestStage38b_RestoreWithoutList is TESTING.md 462: a restored store
// without its list is an alert and an event; sign-ins go on, and the list
// begins again with what the store knows.
func TestStage38b_RestoreWithoutList(t *testing.T) {
	r, clk, us, seals := sealedApp(t, "ann", "bob")
	v := r.d.state.vault
	const pw = "Correct-Horse-Battery-7"
	r.setOwnPassword(t, "ann", pw)
	if _, err := v.dir.DeleteUser(us[1].ID, nil, "admin"); err != nil {
		t.Fatal(err)
	}
	v.ended.pass()
	backup := backupOf(t, r)
	stopStandalone(r)

	other := t.TempDir()
	r2 := restored(t, r, backup, func(conf string) string { return strings.Replace(conf, seals, other, 1) })
	v2 := r2.d.state.vault
	eventually(t, "the alert", func() bool { return slices.Equal(endedReasons(r2.d), []string{api.EndedMissing}) })
	if err := r2.userBind(t, "ann", pw); err != nil {
		t.Errorf("sign-in: %v", err)
	}
	r2.d.state.bus.Flush()
	evs := kindEvents(r2, events.EndedAccessFailed)
	if len(evs) != 1 || evs[0].Data["reason"] != api.EndedMissing {
		t.Errorf("events: %+v", evs)
	}
	if got := endedLines(t, other); len(got) != 2 || !strings.HasPrefix(got[0], "begun ") || got[1] != "deleted "+identity.UUIDKey(us[1].ID) {
		t.Errorf("the new list: %q", got)
	}
	v2.ended.pass()
	r2.d.state.bus.Flush()
	if evs := kindEvents(r2, events.EndedAccessFailed); len(evs) != 1 {
		t.Errorf("told again: %+v", evs)
	}
	clk.add(endedMissing)
	if a := endedReasons(r2.d); len(a) != 0 {
		t.Errorf("the alert does not end: %q", a)
	}
}

// TestStage38b_ListComesLater: a list that cannot be read at the start is
// an alert, and what it says is repeated once it can be.
func TestStage38b_ListComesLater(t *testing.T) {
	r, _, us, seals := sealedApp(t, "ann", "bob")
	v := r.d.state.vault
	const pw = "Correct-Horse-Battery-7"
	r.setOwnPassword(t, "ann", pw)
	r.setOwnPassword(t, "bob", pw)
	v.ended.pass()
	backup := backupOf(t, r)
	if _, err := v.dir.DeleteUser(us[0].ID, nil, "admin"); err != nil {
		t.Fatal(err)
	}
	stopStandalone(r)
	away := seals + ".away"
	if err := os.Rename(seals, away); err != nil {
		t.Fatal(err)
	}
	r2 := restored(t, r, backup, nil)
	v2 := r2.d.state.vault
	if a := endedReasons(r2.d); !slices.Equal(a, []string{api.EndedUnavailable}) {
		t.Fatalf("alerts %q", a)
	}
	if err := r2.userBind(t, "bob", pw); err != nil {
		t.Fatalf("sign-ins do not go on: %v", err)
	}
	if err := os.Rename(away, seals); err != nil {
		t.Fatal(err)
	}
	if again := v2.ended.pass(); again != endedTicker {
		t.Errorf("comes again in %v", again)
	}
	waitFor(t, func() bool { return r2.userBind(t, "ann", pw) != nil })
	if a := endedReasons(r2.d); len(a) != 0 {
		t.Errorf("alerts %q", a)
	}
	// A line of another origin does not count and is told.
	f, err := os.OpenFile(filepath.Join(seals, dirstate.EndListFile), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(f, "900 2026-12-24T10:00:00Z blocked %s - %064x\n", identity.UUIDKey(us[1].ID), 1)
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	v2.ended.pass()
	if a := endedReasons(r2.d); !slices.Equal(a, []string{api.EndedDamaged}) {
		t.Errorf("alerts %q", a)
	}
	if err := r2.userBind(t, "bob", pw); err != nil {
		t.Errorf("blocked by a line of another origin: %v", err)
	}
}

// TestStage38b_LockedRestoreKeepsBlocks: a block made after the backup
// holds from the start of the restored store, before the second half of
// its key arrives, and afterwards the block names its account again.
func TestStage38b_LockedRestoreKeepsBlocks(t *testing.T) {
	k := newStoreKeys(t)
	srv := k.keyholder(t)
	seals := t.TempDir()
	vaultMode(t)
	r := startDaemonApp(t, k.keyholderTOML(srv, "2s")+fmt.Sprintf("\n[privacy]\nseal_dir = %q\n", seals), "auth = \"local\"\ncache.mode = \"replica\"\n")
	ctl := r.controller()
	waitFor(t, func() bool { return ctl.StoreStatus().State == api.StoreUnlocked && copySynced(ctl, "app") })
	r.d.state.vault.ended.pass()
	backup := backupOf(t, r)
	if _, err := ctl.BlockSet(context.Background(), api.BlockRequest{Account: "bob.brown", Reason: "left the company"}, "admin", api.BlockSourceAPI, "admin"); err != nil {
		t.Fatal(err)
	}
	r.d.stop()
	r.d.state.close()
	files := restoreBackup(t, backup)
	old, err := filepath.Glob(filepath.Join(k.dir, "*.db"))
	if err != nil || len(old) == 0 {
		t.Fatalf("the store: %q %v", old, err)
	}
	for _, f := range old {
		if err := os.Rename(filepath.Join(files, filepath.Base(f)), f); err != nil {
			t.Fatal(err)
		}
	}

	srv.SetMode(khtest.Refuse)
	r2 := restart(t, r)
	ctl2 := r2.controller()
	waitFor(t, func() bool { return ctl2.StoreStatus().Reason == "keyholder_refused" })
	if err := r2.plainBind(t, "bob.brown@test.aldap", "bob.brown-pass"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Errorf("blocked after the backup, the store locked: %v", err)
	}
	if err := r2.plainBind(t, "alice.adams@test.aldap", "alice.adams-pass"); err != nil {
		t.Errorf("not blocked, the store locked: %v", err)
	}
	srv.SetMode(khtest.Release)
	if _, err := ctl2.StoreUnlock(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := r2.plainBind(t, "bob.brown@test.aldap", "bob.brown-pass"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Errorf("blocked after the backup, the store open: %v", err)
	}
	waitFor(t, func() bool { return copySynced(ctl2, "app") })
	r2.d.state.vault.ended.pass()
	list, err := ctl2.Blocks()
	if err != nil || len(list) != 1 || list[0].Account != "bob.brown" || list[0].DN == "" || list[0].Upstream != "ad" || list[0].Source != dirstate.SourceRestore {
		t.Errorf("blocks: %+v %v", list, err)
	}
	if err := ctl2.BlockRemove(context.Background(), "bob.brown", "admin", api.BlockSourceAPI, "admin"); err != nil {
		t.Errorf("unblock by the name: %v", err)
	}
}
