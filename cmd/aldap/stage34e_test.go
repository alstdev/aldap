package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/events"
	"aldap/internal/privacy"
	"aldap/internal/record"
	"aldap/internal/store"
	"aldap/internal/webapi"
)

// TestStage34e_BackupNow covers TESTING.md 287 through the daemon: a
// copy at once is written into the directory of the scheduled copies
// with store_backup_done, a second one within a minute is refused, keep
// applies, a failed copy names no path, and without the directory the
// action is refused.
func TestStage34e_BackupNow(t *testing.T) {
	clk := &webClock{t: time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)}
	orig := vaultClock
	vaultClock = clk.now
	t.Cleanup(func() { vaultClock = orig })
	newBackupTimer(t, clk)
	k := newStoreKeys(t)
	dir := filepath.Join(t.TempDir(), "copies")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := standaloneConfig(t, k, fmt.Sprintf("unique_mail = false\n\n[store.backup]\ndir = %q\nkeep = 2\n", dir))
	r := startStandalone(t, path)
	ctl := r.controller()
	ctx := context.Background()

	cp, err := ctl.BackupNow(ctx)
	if err != nil || cp.File == "" || cp.Bytes == 0 || !cp.Taken.Equal(clk.now()) || strings.Contains(cp.File, "/") {
		t.Fatalf("copy now: %+v, %v", cp, err)
	}
	if err := store.CheckBackup(filepath.Join(dir, cp.File), store.VaultFile, store.DirectoryFile); err != nil {
		t.Fatalf("the copy: %v", err)
	}
	waitFor(t, func() bool { return strings.Contains(r.logs.String(), `"event":"store_backup_done"`) })
	if b := ctl.StoreStatus().Backup; b == nil || b.Last == nil || !b.Last.Equal(cp.Taken) {
		t.Fatalf("the state after the copy: %+v", b)
	}

	// A second click within a minute writes nothing.
	clk.add(30 * time.Second)
	if _, err := ctl.BackupNow(ctx); !errors.Is(err, api.ErrBackupRecent) {
		t.Fatalf("a copy 30 seconds later: %v", err)
	}
	// keep = 2: the third copy removes the first.
	for range 2 {
		clk.add(time.Minute)
		if _, err := ctl.BackupNow(ctx); err != nil {
			t.Fatal(err)
		}
	}
	list, err := store.ListBackups(dir)
	if err != nil || len(list) != 2 || list[1].Name == cp.File {
		t.Fatalf("copies after keep: %+v, %v", list, err)
	}

	// The directory is gone: the answer names no path; the event says why.
	if err := os.Rename(dir, dir+".moved"); err != nil {
		t.Fatal(err)
	}
	clk.add(time.Minute)
	_, err = ctl.BackupNow(ctx)
	if !errors.Is(err, api.ErrUnavailable) || strings.Contains(err.Error(), dir) {
		t.Fatalf("a failed copy: %v", err)
	}
	waitFor(t, func() bool {
		return hasEvent(storeEvents(t, r.logs.String()), "store_backup_failed", store.BackupReasonDir)
	})

	// Without [store.backup] there is nothing to write into.
	k2 := newStoreKeys(t)
	r2 := startStandalone(t, standaloneConfig(t, k2, "unique_mail = false\n"))
	if _, err := r2.controller().BackupNow(ctx); !errors.Is(err, api.ErrNoBackupDir) {
		t.Fatalf("without the directory: %v", err)
	}
}

// TestStage34e_Recording is TESTING.md 284 on a real core: the console
// lists the files of the recording of an application without a path,
// only with the permission of the server; a download names each person of
// the file in the log of actions with personal data; a replay of the file
// finds no difference; a link in place of a rotated file and a line still
// being written are never read.
func TestStage34e_Recording(t *testing.T) {
	recFile := filepath.Join(t.TempDir(), "app.jsonl")
	p := startPanelGroups(t, "vault", roleGroups, "", fmt.Sprintf("[profile.app.record]\nenabled = true\nfile = %q\nmax_files = 2\n", recFile))
	sock := ipcOf(t, p.r, p.ctl)
	c := p.r.ldaps(t)
	if err := c.Bind(tClientDN, clientPassword); err != nil {
		t.Fatal(err)
	}
	if res := search(t, c, tUsersDN, "(sAMAccountName=alice.adams)", "mail"); len(res.Entries) != 1 {
		t.Fatalf("%d entries", len(res.Entries))
	}
	ctx := context.Background()
	if err := p.ctl.Record(ctx, "app", false); err != nil { // flushes
		t.Fatal(err)
	}
	whole, err := os.ReadFile(recFile)
	if err != nil || !strings.HasSuffix(string(whole), "\n") {
		t.Fatalf("the recording %q: %v", whole, err)
	}
	if err := os.WriteFile(record.Rotated(recFile, 1), whole, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(p.r.path, record.Rotated(recFile, 2)); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(recFile, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"profile":"app","filter":"(uid=bob`); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	em := p.rescue(t)
	status, raw := p.do(t, http.MethodGet, "apps/app/record", em, nil, nil)
	want(t, "without the permission", status, raw, http.StatusForbidden, "permit_required")
	p.permitFor(t, sock, em)
	var rec webapi.Recording
	status, raw = p.do(t, http.MethodGet, "apps/app/record", em, nil, &rec)
	want(t, "the recording", status, raw, http.StatusOK, "")
	if !rec.File || rec.On || len(rec.Files) != 2 || rec.Files[0].Index != 0 || rec.Files[1].Index != 1 || rec.Files[1].Bytes != int64(len(whole)) ||
		strings.Contains(raw, filepath.Base(recFile)) {
		t.Fatalf("the recording: %s", raw)
	}
	status, raw = p.do(t, http.MethodGet, "apps/app/record/0", em, nil, nil)
	want(t, "download", status, raw, http.StatusOK, "")
	if raw != string(whole) {
		t.Fatalf("the file sent %q, want the whole lines %q", raw, whole)
	}
	for _, idx := range []string{"2", "3"} {
		status, raw = p.do(t, http.MethodGet, "apps/app/record/"+idx, em, nil, nil)
		want(t, "file "+idx, status, raw, http.StatusNotFound, "")
	}
	ca, err := p.r.d.findCopyAccount("alice.adams")
	if err != nil {
		t.Fatal(err)
	}
	entries, err := p.r.d.state.vault.plog.Entries(ca.acct.Key())
	if err != nil {
		t.Fatal(err)
	}
	exports := 0
	for _, e := range entries {
		if e.Action == privacy.ActExport && slices.Equal(e.What, []string{webapi.WhatRecording}) && e.By == tRescueUser {
			exports++
		}
	}
	if exports != 1 {
		t.Fatalf("the log of personal data: %+v", entries)
	}
	p.wantAction(t, "record_download app 0 "+tRescueUser+" admin")

	var rep webapi.ReplayReport
	status, raw = p.do(t, http.MethodPost, "apps/app/replay", em, webapi.ReplayRequest{Index: 1}, &rep)
	want(t, "replay", status, raw, http.StatusOK, "")
	if rep.Total != 1 || rep.Same != 1 || len(rep.Diffs) != 0 || rep.More {
		t.Fatalf("replay: %s", raw)
	}

	status, raw = p.do(t, http.MethodPost, "apps/app/record", em, webapi.RecordRequest{State: "on"}, nil)
	want(t, "start", status, raw, http.StatusNoContent, "")
	if got, err := p.ctl.Recording(ctx, "app"); err != nil || !got.On {
		t.Fatalf("after the start: %+v %v", got, err)
	}
	status, raw = p.do(t, http.MethodGet, "apps/plain/record", em, nil, &rec)
	want(t, "an application without a file", status, raw, http.StatusOK, "")
	if rec.File || len(rec.Files) != 0 {
		t.Fatalf("an application without a file: %s", raw)
	}
	status, raw = p.do(t, http.MethodPost, "apps/plain/record", em, webapi.RecordRequest{State: "on"}, nil)
	want(t, "start without a file", status, raw, http.StatusConflict, "no_record_file")
}

// TestStage34e_Diagnostics is TESTING.md 284 on a real core: the console
// downloads the diagnostic bundle of aldapctl bundle with the permission
// of the server; the configuration comes without secrets; an account
// named in the events gets an export in the log of actions with personal
// data; the download is an admin action.
func TestStage34e_Diagnostics(t *testing.T) {
	p := startPanelGroups(t, "vault", roleGroups, "", "")
	sock := ipcOf(t, p.r, p.ctl)
	c := p.r.ldaps(t)
	if err := c.Bind("alice.adams", "not-the-password"); err == nil {
		t.Fatal("a wrong password was taken")
	}
	waitFor(t, func() bool {
		return len(p.events("", func(r events.Record) bool { return r.Account == "alice.adams" })) > 0
	})
	em := p.rescue(t)
	status, raw := p.do(t, http.MethodGet, "diagnostics", em, nil, nil)
	want(t, "without the permission", status, raw, http.StatusForbidden, "permit_required")
	p.permitFor(t, sock, em)
	status, raw = p.do(t, http.MethodGet, "diagnostics", em, nil, nil)
	want(t, "download", status, raw, http.StatusOK, "")
	files := bundleFiles(t, raw)
	for _, name := range []string{"manifest.json", "status.json", "version.json", "health.json", "upstreams.json", "profiles.json", "config.toml", "events.jsonl"} {
		if files[name] == "" {
			t.Errorf("%s is missing: %v", name, slices.Collect(maps.Keys(files)))
		}
	}
	if !strings.Contains(files["manifest.json"], `"transport": "console"`) || !strings.Contains(files["events.jsonl"], `"alice.adams"`) {
		t.Fatalf("the bundle: %s %s", files["manifest.json"], files["events.jsonl"])
	}
	for name, data := range files {
		for _, secret := range []string{tSvcPW, clientPassword, tRescuePass, "not-the-password"} {
			if strings.Contains(data, secret) {
				t.Errorf("%s holds a secret", name)
			}
		}
	}
	ca, err := p.r.d.findCopyAccount("alice.adams")
	if err != nil {
		t.Fatal(err)
	}
	entries, err := p.r.d.state.vault.plog.Entries(ca.acct.Key())
	if err != nil {
		t.Fatal(err)
	}
	exports := 0
	for _, e := range entries {
		if e.Action == privacy.ActExport && slices.Equal(e.What, []string{webapi.WhatDiagnostics}) && e.By == tRescueUser {
			exports++
		}
	}
	if exports != 1 {
		t.Fatalf("the log of personal data: %+v", entries)
	}
	p.wantAction(t, "diagnostics_download  "+tRescueUser+" admin")
}

// bundleFiles reads the files of a diagnostic bundle.
func bundleFiles(t *testing.T, raw string) map[string]string {
	t.Helper()
	gz, err := gzip.NewReader(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	out := map[string]string{}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		out[strings.TrimPrefix(h.Name, "aldap-bundle/")] = string(b)
	}
}
