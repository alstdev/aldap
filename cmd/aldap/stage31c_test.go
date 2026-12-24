package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/directory"
	"aldap/internal/privacy"
	"aldap/internal/store"
)

// TestStage31_OwnPosixGroupGID covers TESTING.md 209 through the daemon: a
// virtual posixGroup with one group of the own directory gives the
// gidNumber of that group, and a new number is in the answer as soon as
// the change returns.
func TestStage31_OwnPosixGroupGID(t *testing.T) {
	const team = "cn=team,ou=groups,dc=example,dc=org"
	r := startOwnAppWith(t, []string{"uid", "cn", "memberOf", "objectClass"},
		"[profile.app.groups.linux]\nobjectclass = \"posixGroup\"\nmembers.ad_groups = [\""+team+"\"]\n")
	ids := ownTree(t, r, time.Now().Add(time.Hour))
	d := r.d.state.vault.dir
	g, err := d.Group(ids["team"])
	if err != nil || g.GIDNumber == 0 {
		t.Fatalf("team: %+v %v", g, err)
	}
	c := r.ldaps(t)
	if err := c.Bind(tClientDN, clientPassword); err != nil {
		t.Fatalf("client bind: %v", err)
	}
	gid := func() []string {
		t.Helper()
		res := search(t, c, "cn=linux,ou=groups,ou=app,dc=aldap", "(objectClass=posixGroup)", "gidNumber", "memberUid")
		if len(res.Entries) != 1 {
			t.Fatalf("linux: %d entries", len(res.Entries))
		}
		return res.Entries[0].GetAttributeValues("gidNumber")
	}
	if got := gid(); len(got) != 1 || got[0] != strconv.FormatInt(g.GIDNumber, 10) {
		t.Fatalf("gidNumber = %v, want %d (team)", got, g.GIDNumber)
	}
	next := g.GIDNumber + 77
	if _, err := d.UpdateGroup(ids["team"], directory.GroupInput{GIDNumber: &next, Version: &g.Version}, "test"); err != nil {
		t.Fatal(err)
	}
	if got := gid(); len(got) != 1 || got[0] != strconv.FormatInt(next, 10) {
		t.Errorf("right after the change gidNumber = %v, want %d", got, next)
	}
}

// backupTimer replaces backupAfter: each wait of the loop is reported on
// waits and ends when the test moves the clock and fires it.
type backupTimer struct {
	clk   *webClock
	waits chan time.Duration
	fires chan chan time.Time
}

func newBackupTimer(t *testing.T, clk *webClock) *backupTimer {
	t.Helper()
	bt := &backupTimer{clk: clk, waits: make(chan time.Duration, 1), fires: make(chan chan time.Time, 1)}
	orig := backupAfter
	backupAfter = func(d time.Duration) <-chan time.Time {
		ch := make(chan time.Time, 1)
		bt.fires <- ch
		bt.waits <- d
		return ch
	}
	t.Cleanup(func() { backupAfter = orig })
	return bt
}

// step waits for the loop to wait want, moves the clock and fires.
func (bt *backupTimer) step(t *testing.T, want time.Duration) {
	t.Helper()
	select {
	case got := <-bt.waits:
		if got != want {
			t.Fatalf("the loop waits %v, want %v", got, want)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the loop of scheduled copies does not wait")
	}
	ch := <-bt.fires
	bt.clk.add(want)
	ch <- bt.clk.now()
}

// TestStage31_ScheduledBackups covers TESTING.md 212 through the daemon:
// the first copy 5 minutes after the start, store_backup_done, the state
// in /v1/store, the compliance item marked by itself, the warning about a
// stale copy, store_backup_failed, the term of the copies in the notice,
// and a reload that changes [store.backup] is refused.
func TestStage31_ScheduledBackups(t *testing.T) {
	clk := &webClock{t: time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)}
	orig := vaultClock
	vaultClock = clk.now
	t.Cleanup(func() { vaultClock = orig })
	bt := newBackupTimer(t, clk)
	k := newStoreKeys(t)
	dir := filepath.Join(t.TempDir(), "copies")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := standaloneConfig(t, k, fmt.Sprintf("unique_mail = false\n\n[store.backup]\ndir = %q\nkeep = 2\n", dir))
	r := startStandalone(t, path)
	ctl := r.controller()
	if b := ctl.StoreStatus().Backup; b == nil || b.Last != nil || b.Stale || b.Keep != 2 || b.Every != "24h0m0s" {
		t.Fatalf("before the first copy: %+v", b)
	}

	bt.step(t, store.FirstBackupDelay)
	waitFor(t, func() bool { return strings.Contains(r.logs.String(), `"event":"store_backup_done"`) })
	list, err := store.ListBackups(dir)
	if err != nil || len(list) != 1 || !list[0].Taken.Equal(time.Date(2026, 12, 15, 9, 5, 0, 0, time.UTC)) {
		t.Fatalf("copies after the first run: %+v, %v", list, err)
	}
	info, err := os.Stat(filepath.Join(dir, list[0].Name))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("copy: %v, %v", info, err)
	}
	if err := store.CheckBackup(filepath.Join(dir, list[0].Name), store.VaultFile, store.DirectoryFile); err != nil {
		t.Fatalf("the copy of standalone: %v", err)
	}
	if b := ctl.StoreStatus().Backup; b == nil || b.Last == nil || !b.Last.Equal(list[0].Taken) || b.Stale {
		t.Fatalf("after the first copy: %+v", b)
	}
	backupItem := func() privacy.ComplianceItem {
		t.Helper()
		c, err := ctl.Compliance(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range c.Items {
			if it.ID == privacy.CheckBackup {
				return it
			}
		}
		t.Fatal("no backup item")
		return privacy.ComplianceItem{}
	}
	if it := backupItem(); it.State != privacy.StateDone || !it.Scheduled || it.Marked != nil || it.LastBackup == nil {
		t.Fatalf("compliance item: %+v", it)
	}
	b, err := ctl.privacyBasis(context.Background())
	if err != nil || b.BackupDays != 2 {
		t.Fatalf("notice basis: %+v, %v", b, err)
	}

	// Two intervals pass with no copy: the state warns, the item asks for
	// an action.
	clk.add(49 * time.Hour)
	if b := ctl.StoreStatus().Backup; !b.Stale {
		t.Fatalf("a copy older than twice every is not stale: %+v", b)
	}
	if it := backupItem(); it.State != privacy.StateAction {
		t.Fatalf("compliance item of a stale copy: %+v", it)
	}

	// The directory of copies is gone: store_backup_failed, the copies
	// already made stay where they were.
	moved := dir + ".moved"
	if err := os.Rename(dir, moved); err != nil {
		t.Fatal(err)
	}
	bt.step(t, 24*time.Hour)
	waitFor(t, func() bool { return strings.Contains(r.logs.String(), `"event":"store_backup_failed"`) })
	if b := ctl.StoreStatus().Backup; b.Failed != store.BackupReasonDir || !b.Stale {
		t.Fatalf("after a failure: %+v", b)
	}
	if after, err := store.ListBackups(moved); err != nil || len(after) != 1 {
		t.Fatalf("a failed run touched the copies: %+v, %v", after, err)
	}
	evs := storeEvents(t, r.logs.String())
	if !hasEvent(evs, "store_backup_failed", store.BackupReasonDir) {
		t.Fatalf("no store_backup_failed{dir}: %v", evs)
	}

	// [store.backup] changes only with a restart.
	o := r.d.opts
	o.State = r.d.state
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(raw), "keep = 2", "keep = 3", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := reload(context.Background(), r.d, path, true, o, nil); err == nil || !strings.Contains(err.Error(), "store.backup") {
		t.Fatalf("reload with a new keep = %v", err)
	}
}

// TestComposeExamples_ScheduledBackups covers TESTING.md 212 for the
// examples: vault.yml and standalone.yml write scheduled copies into a
// volume of the core of their own, mounted at [store.backup] dir, which
// the image gives to its user; no web container sees it.
func TestComposeExamples_ScheduledBackups(t *testing.T) {
	for _, mode := range []string{"vault", "standalone"} {
		cfg := pagesExample(t, mode)
		bc := cfg.Store.Backup
		if !bc.Enabled() || bc.Every.D() != 24*time.Hour || bc.Keep != 14 {
			t.Errorf("%s: [store.backup] = %+v", mode, bc)
		}
		mount := "aldap-backups:" + bc.Dir
		for _, svc := range composeServices(t, repoPath(t, "deploy", "compose", mode+".yml")) {
			has := slices.Contains(svc.list("volumes"), mount)
			if (svc.name == "aldap") != has {
				t.Errorf("%s.yml %s: mounts %s = %v", mode, svc.name, mount, has)
			}
		}
	}
	docker := repoFile(t, "Dockerfile")
	if strings.Count(docker, "mkdir -p -m 0700 /out/state/var/lib/aldap /out/state/var/lib/aldap-seals /out/state/var/backups/aldap /out/state/run/aldap\n") != 2 {
		t.Error("a build stage does not make the directories of the image user with mode 0700")
	}
	for _, stage := range []string{"build-dhi", "build-plain"} {
		if !strings.Contains(docker, "COPY --from="+stage+" --chown=65532:65532 /out/state/var/backups/ /var/backups/\n") {
			t.Errorf("the %s image has no /var/backups/aldap of its user", stage)
		}
	}
}

// TestComposeExamples_Seals: every example with a store writes the seals of
// the log of actions with personal data into a volume of the core of their
// own, which the image gives to its user; no web container and no tool sees
// it (SPEC §42.4).
func TestComposeExamples_Seals(t *testing.T) {
	for _, mode := range []string{"proxy-admin", "vault", "standalone"} {
		cfg, _ := exampleConfig(t, mode)
		dir := cfg.Privacy.SealDir
		if dir == "" {
			t.Errorf("%s: no privacy.seal_dir", mode)
			continue
		}
		mount := "aldap-seals:" + dir
		for _, svc := range composeServices(t, repoPath(t, "deploy", "compose", mode+".yml")) {
			has := slices.Contains(svc.list("volumes"), mount)
			if (svc.name == "aldap") != has {
				t.Errorf("%s.yml %s: mounts %s = %v", mode, svc.name, mount, has)
			}
		}
		if !strings.Contains(repoFile(t, "Dockerfile"), " /out/state"+dir+" ") {
			t.Errorf("%s: the image has no %s of its user", mode, dir)
		}
	}
	if unit := repoFile(t, filepath.Join("deploy", "aldap.service")); !strings.Contains(unit, "\nStateDirectory=aldap aldap-seals\n") {
		t.Error("the systemd unit has no directory for the seals")
	}
}

// TestSocketDir_Mounts covers the files of TESTING.md 213: no Compose
// file, Quadlet unit or docs/podman.md gives /run/aldap uid=/gid=
// options, which Podman refuses, or a mode open to everybody; every core
// server of a Compose file keeps the socket in a volume of its own, which
// takes owner 65532 and mode 0700 from the directory of the image, and no
// other container mounts that volume; the Quadlet units let Podman give
// the tmpfs to the image user ("U").
func TestSocketDir_Mounts(t *testing.T) {
	bad := regexp.MustCompile(`\b(uid|gid)=|mode=0?[0-7]?7[0-7]7\b|\b0?[0-7]?777\b`)
	scan := func(name, text string) {
		for i, l := range strings.Split(text, "\n") {
			if strings.Contains(l, "/run/aldap") && !strings.Contains(l, "aldap.sock") && bad.MatchString(l) {
				t.Errorf("%s:%d: %s", name, i+1, strings.TrimSpace(l))
			}
		}
	}
	const mount = "aldap-run:/run/aldap"
	base, overlays := composeFiles(t)
	for _, f := range append(slices.Clone(base), overlays...) {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		scan(f, string(b))
	}
	for _, f := range base {
		servers := 0
		for _, svc := range composeServices(t, f) {
			has := slices.Contains(svc.list("volumes"), mount)
			core := strings.Contains(svc.image(), "aldap/aldap:") && !svc.oneTime()
			if core {
				servers++
			}
			if core != has {
				t.Errorf("%s %s: mounts %s = %v", svc.file, svc.name, mount, has)
			}
		}
		if _, ok := composeTop(t, f, "volumes")["aldap-run"]; ok != (servers > 0) {
			t.Errorf("%s: top-level volume aldap-run = %v", f, ok)
		}
	}
	for _, unit := range []string{"aldap.container", "aldap-app.container"} {
		var run []string
		for _, v := range unitKeys(t, unit)["[Container]Tmpfs"] {
			if strings.HasPrefix(v, "/run/aldap:") {
				run = append(run, v)
			}
		}
		if len(run) != 1 || run[0] != "/run/aldap:rw,size=8m,mode=0700,U" {
			t.Errorf("%s: Tmpfs of /run/aldap = %q", unit, run)
		}
		scan(unit, repoFile(t, filepath.Join("deploy", "podman", unit)))
	}
	doc := repoFile(t, filepath.Join("docs", "podman.md"))
	scan("docs/podman.md", doc)
	if !strings.Contains(doc, "--tmpfs /run/aldap:rw,size=8m,mode=0700,U \\\n") {
		t.Error("docs/podman.md: the podman run example has no /run/aldap of the image user")
	}
	docker := repoFile(t, "Dockerfile")
	for _, stage := range []string{"build-dhi", "build-plain"} {
		if !strings.Contains(docker, "COPY --from="+stage+" --chown=65532:65532 /out/state/run/ /run/\n") {
			t.Errorf("the %s image has no /run/aldap of its user", stage)
		}
	}
}

// TestSocketDir_MountsDetect: the check of TestSocketDir_Mounts sees the
// options it refuses.
func TestSocketDir_MountsDetect(t *testing.T) {
	bad := regexp.MustCompile(`\b(uid|gid)=|mode=0?[0-7]?7[0-7]7\b|\b0?[0-7]?777\b`)
	for line, want := range map[string]bool{
		"- /run/aldap:size=8m,uid=65532,gid=65532,mode=0700": true,
		"- /run/aldap:size=8m,mode=1777":                     true,
		"--tmpfs /run/aldap:rw,mode=0777":                    true,
		"Tmpfs=/run/aldap:rw,size=8m,mode=0700,U":            false,
		"- aldap-run:/run/aldap":                             false,
	} {
		if got := bad.MatchString(line); got != want {
			t.Errorf("%q: refused = %v, want %v", line, got, want)
		}
	}
}

// TestStage38b_CopyOfTheFuture: a copy named with a time still to come
// stops no scheduled copy, is told in the state of the store and by an
// alarm, and the alarm ends with the next copy after the file is gone.
func TestStage38b_CopyOfTheFuture(t *testing.T) {
	clk := &webClock{t: time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)}
	orig := vaultClock
	vaultClock = clk.now
	t.Cleanup(func() { vaultClock = orig })
	bt := newBackupTimer(t, clk)
	dir := filepath.Join(t.TempDir(), "copies")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	future := filepath.Join(dir, store.BackupName(clk.now().AddDate(10, 0, 0)))
	if err := os.WriteFile(future, []byte("copy"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := startStandalone(t, standaloneConfig(t, newStoreKeys(t), fmt.Sprintf("unique_mail = false\n\n[store.backup]\ndir = %q\nkeep = 1\n", dir)))
	ctl := r.controller()
	if b := ctl.StoreStatus().Backup; b == nil || b.Last != nil || b.Ahead != 1 {
		t.Fatalf("before the first copy: %+v", b)
	}
	reason := func() string {
		if list := r.d.backupAlerts(); len(list) == 1 {
			return list[0].Reason
		}
		return ""
	}
	if got := reason(); got != api.BackupAhead {
		t.Errorf("the alarm says %q", got)
	}
	if !strings.Contains(r.logs.String(), "named with a time after the clock") {
		t.Error("the log does not name the copy")
	}
	bt.step(t, store.FirstBackupDelay)
	waitFor(t, func() bool { b := ctl.StoreStatus().Backup; return b != nil && b.Last != nil })
	b := ctl.StoreStatus().Backup
	if !b.Last.Equal(clk.now()) || b.Stale || b.Ahead != 1 {
		t.Errorf("after the first copy: %+v", b)
	}
	if _, err := os.Stat(future); err != nil {
		t.Errorf("the file was touched: %v", err)
	}
	if err := os.Remove(future); err != nil {
		t.Fatal(err)
	}
	bt.step(t, 24*time.Hour)
	waitFor(t, func() bool { return ctl.StoreStatus().Backup.Ahead == 0 })
	if got := reason(); got != "" {
		t.Errorf("the alarm stays: %q", got)
	}
}
