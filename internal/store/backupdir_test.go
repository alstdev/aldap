package store

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"
)

// TestBackupName_Pattern: the name of a scheduled copy is
// aldap-store-<UTC time>.tar and nothing else parses as one.
func TestBackupName_Pattern(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 15, 10, 30, 5, 0, time.FixedZone("EET", 2*3600))
	name := BackupName(at)
	if name != "aldap-store-20261215T083005Z.tar" {
		t.Fatalf("BackupName = %q", name)
	}
	if got, ok := ParseBackupName(name); !ok || !got.Equal(at) {
		t.Fatalf("ParseBackupName(%q) = %v, %v", name, got, ok)
	}
	for _, bad := range []string{
		name + ".partial", "aldap-store-20261215T083005.tar", "aldap-store-20261315T083005Z.tar", "x" + name,
		"aldap-store-20261215T083005Z.tar.gz", "ALDAP-store-20261215T083005Z.tar", "notes.txt", "",
	} {
		if _, ok := ParseBackupName(bad); ok {
			t.Errorf("ParseBackupName(%q) accepted a name that is not a copy", bad)
		}
	}
}

// TestWriteBackup_File covers TESTING 212 (the file): the copy is in dir
// under its name, mode 0600, complete; no .partial stays; the same name is
// not overwritten.
func TestWriteBackup_File(t *testing.T) {
	t.Parallel()
	s, _, _, _ := newStore(t)
	dir := t.TempDir()
	at := time.Date(2026, 12, 15, 3, 0, 0, 0, time.UTC)
	b, err := s.WriteBackup(context.Background(), dir, at)
	if err != nil {
		t.Fatal(err)
	}
	if b.Name != BackupName(at) || !b.Taken.Equal(at) || b.Bytes <= 0 {
		t.Fatalf("WriteBackup = %+v", b)
	}
	path := filepath.Join(dir, b.Name)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 || info.Size() != b.Bytes {
		t.Fatalf("copy mode %v size %d, want 0600 and %d", info.Mode().Perm(), info.Size(), b.Bytes)
	}
	if err := CheckBackup(path, s.BackupNeed()...); err != nil {
		t.Fatalf("CheckBackup: %v", err)
	}
	if names := dirNames(t, dir); !slices.Equal(names, []string{b.Name}) {
		t.Fatalf("dir holds %v", names)
	}
	if _, err := s.WriteBackup(context.Background(), dir, at); err == nil {
		t.Fatal("a second copy of the same second overwrote the first")
	}
	if err := CheckBackup(path, s.BackupNeed()...); err != nil {
		t.Fatalf("the first copy after a refused second one: %v", err)
	}
}

// TestWriteBackup_Interrupted covers TESTING 212: an interrupted copy
// leaves nothing; a .partial left by a stopped core never counts as a copy
// and is removed at the start of the loop, foreign files stay.
func TestWriteBackup_Interrupted(t *testing.T) {
	t.Parallel()
	s, _, _, _ := newStore(t)
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.WriteBackup(ctx, dir, time.Now()); err == nil {
		t.Fatal("a canceled copy succeeded")
	}
	if names := dirNames(t, dir); len(names) != 0 {
		t.Fatalf("a canceled copy left %v", names)
	}
	stale := BackupName(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) + ".partial"
	writeFile(t, dir, stale, "cut")
	writeFile(t, dir, "notes.partial", "foreign")
	writeFile(t, dir, "aldap-store-x.tar.partial", "foreign")
	if list, err := ListBackups(dir); err != nil || len(list) != 0 {
		t.Fatalf("ListBackups with only partial files = %v, %v", list, err)
	}
	removed, err := RemoveStalePartials(dir)
	if err != nil || !slices.Equal(removed, []string{stale}) {
		t.Fatalf("RemoveStalePartials = %v, %v", removed, err)
	}
	if names := dirNames(t, dir); !slices.Equal(names, []string{"aldap-store-x.tar.partial", "notes.partial"}) {
		t.Fatalf("after cleaning dir holds %v", names)
	}
}

// TestRotateBackups covers TESTING 212 (rotation): the keep newest copies
// stay; files that are not copies are never removed, whatever their name
// looks like.
func TestRotateBackups(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	base := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	names := make([]string, 0, 5)
	for i := range 5 {
		n := BackupName(base.Add(time.Duration(i) * 24 * time.Hour))
		names = append(names, n)
		writeFile(t, dir, n, "copy")
	}
	foreign := []string{"notes.txt", "aldap-store-latest.tar", "aldap-store-20200101T000000Z.tar.gz", "other-20200101T000000Z.tar"}
	for _, f := range foreign {
		writeFile(t, dir, f, "foreign")
	}
	// A directory and a link named like old copies are not copies.
	oldDir := BackupName(base.Add(-48 * time.Hour))
	if err := os.Mkdir(filepath.Join(dir, oldDir), 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "elsewhere")
	writeFile(t, filepath.Dir(target), "elsewhere", "not ours")
	oldLink := BackupName(base.Add(-72 * time.Hour))
	if err := os.Symlink(target, filepath.Join(dir, oldLink)); err != nil {
		t.Fatal(err)
	}
	removed, err := RotateBackups(dir, 2, base.AddDate(0, 1, 0))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(removed, []string{names[2], names[1], names[0]}) {
		t.Fatalf("removed %v", removed)
	}
	want := append(slices.Clone(foreign), names[3], names[4], oldDir, oldLink)
	slices.Sort(want)
	if got := dirNames(t, dir); !slices.Equal(got, want) {
		t.Fatalf("after rotation dir holds %v, want %v", got, want)
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("the target of a link was touched: %v", err)
	}
	// keep below 1 still keeps the newest copy.
	if _, err := RotateBackups(dir, 0, base.AddDate(0, 1, 0)); err != nil {
		t.Fatal(err)
	}
	if list, _ := ListBackups(dir); len(list) != 1 || list[0].Name != names[4] {
		t.Fatalf("keep 0 left %v", list)
	}
}

// TestSchedule covers TESTING 212 with a fake clock: the first copy 5
// minutes after the start (none yet), then one every interval, rotation to
// keep; a failed copy reports store_backup_failed and removes nothing;
// the copy is restored to a working store.
func TestSchedule(t *testing.T) {
	t.Parallel()
	s, _, h1, h2 := newStore(t)
	if err := s.Put(BucketSettings, "probe", []byte("before the copy")); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeFile(t, dir, "notes.txt", "foreign")
	clk := newFakeClock(time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC))
	var fail sync.Mutex
	failing := false
	done := make(chan BackupFile, 4)
	failed := make(chan string, 4)
	sched := &Schedule{
		Dir: dir, Every: 24 * time.Hour, Keep: 2,
		Write: func(ctx context.Context, d string, now time.Time) (BackupFile, error) {
			fail.Lock()
			f := failing
			fail.Unlock()
			if f {
				return BackupFile{}, errors.New("disk full")
			}
			return s.WriteBackup(ctx, d, now)
		},
		Done:   func(b BackupFile, _ []string) { done <- b },
		Failed: func(reason string, _ error) { failed <- reason },
		Now:    clk.now, After: clk.after,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		sched.Run(ctx)
	}()
	step := func(want time.Duration) {
		t.Helper()
		if got := clk.wait(t); got != want {
			t.Fatalf("the loop waits %v, want %v", got, want)
		}
		clk.fire(want)
	}
	step(FirstBackupDelay)
	first := <-done
	if !first.Taken.Equal(time.Date(2026, 12, 15, 9, 5, 0, 0, time.UTC)) {
		t.Fatalf("first copy taken %v", first.Taken)
	}
	for range 2 {
		step(24 * time.Hour)
		<-done
	}
	list, err := ListBackups(dir)
	if err != nil || len(list) != 2 {
		t.Fatalf("after three copies with keep 2: %v, %v", list, err)
	}
	if got := dirNames(t, dir); !slices.Contains(got, "notes.txt") {
		t.Fatalf("rotation removed a foreign file: %v", got)
	}
	fail.Lock()
	failing = true
	fail.Unlock()
	step(24 * time.Hour)
	if r := <-failed; r != BackupReasonWrite {
		t.Fatalf("failure reason %q", r)
	}
	if after, _ := ListBackups(dir); !slices.Equal(after, list) {
		t.Fatalf("a failed copy changed the copies: %v, want %v", after, list)
	}
	// The directory of copies gone: reason dir, nothing else happens.
	fail.Lock()
	failing = false
	fail.Unlock()
	sched.Dir = filepath.Join(dir, "missing")
	step(24 * time.Hour)
	if r := <-failed; r != BackupReasonDir {
		t.Fatalf("failure reason %q", r)
	}
	clk.wait(t)
	cancel()
	<-stopped

	// Restoring the newest copy brings the store back.
	f, err := os.Open(filepath.Join(dir, list[0].Name))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	restored := filepath.Join(t.TempDir(), "restored")
	if err := os.Mkdir(restored, 0o700); err != nil {
		t.Fatal(err)
	}
	extract(t, f, restored)
	r := mustOpen(t, restored)
	if err := r.Unlock(h1, h2); err != nil {
		t.Fatal(err)
	}
	if v, err := r.Get(BucketSettings, "probe"); err != nil || string(v) != "before the copy" {
		t.Fatalf("restored probe = %q, %v", v, err)
	}
}

// TestSchedule_RunNow: a copy asked for at once is written and reported
// like a scheduled one; another within a minute is refused and writes
// nothing (TESTING 287).
func TestSchedule_RunNow(t *testing.T) {
	t.Parallel()
	s, _, _, _ := newStore(t)
	dir := t.TempDir()
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	var done []BackupFile
	sched := &Schedule{
		Dir: dir, Every: 24 * time.Hour, Keep: 2, Write: s.WriteBackup,
		Done:   func(b BackupFile, _ []string) { done = append(done, b) },
		Failed: func(reason string, err error) { t.Errorf("failed: %s %v", reason, err) },
		Now:    func() time.Time { return now },
		Log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	ctx := context.Background()
	b, err := sched.RunNow(ctx)
	if err != nil || !b.Taken.Equal(now) || len(done) != 1 {
		t.Fatalf("copy now: %+v %v %v", b, err, done)
	}
	now = now.Add(BackupNowGap - time.Second)
	if _, err := sched.RunNow(ctx); !errors.Is(err, ErrBackupRecent) {
		t.Fatalf("a second copy within a minute: %v", err)
	}
	if list, _ := ListBackups(dir); len(list) != 1 || len(done) != 1 {
		t.Fatalf("the refused copy wrote: %v %v", list, done)
	}
	now = now.Add(time.Second)
	if _, err := sched.RunNow(ctx); err != nil {
		t.Fatal(err)
	}
	sched.Dir = filepath.Join(dir, "missing")
	sched.Failed = func(string, error) {}
	if _, err := sched.RunNow(ctx); err == nil {
		t.Fatal("a copy into a missing directory")
	}
}

// TestSchedule_RunNowAtStart: a copy asked for at once while the loop of
// scheduled copies starts keeps its partial file. The loop removes the
// partial files of a stopped core only while no copy is written, so it
// cannot remove the file of a copy in progress and fail it.
func TestSchedule_RunNowAtStart(t *testing.T) {
	t.Parallel()
	s, _, _, _ := newStore(t)
	dir := t.TempDir()
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	writing, release := make(chan struct{}), make(chan struct{})
	waits := make(chan struct{}, 1)
	sched := &Schedule{
		Dir: dir, Every: 24 * time.Hour, Keep: 2,
		Write: func(ctx context.Context, d string, at time.Time) (BackupFile, error) {
			// The partial file of this copy exists while it is written.
			partial := filepath.Join(d, BackupName(at)+partialExt)
			if err := os.WriteFile(partial, nil, 0o600); err != nil {
				return BackupFile{}, err
			}
			close(writing)
			<-release
			if _, err := os.Stat(partial); err != nil {
				return BackupFile{}, err
			}
			if err := os.Remove(partial); err != nil {
				return BackupFile{}, err
			}
			return s.WriteBackup(ctx, d, at)
		},
		Done:   func(BackupFile, []string) {},
		Failed: func(reason string, err error) { t.Errorf("failed: %s %v", reason, err) },
		Now:    func() time.Time { return now },
		After: func(time.Duration) <-chan time.Time {
			waits <- struct{}{}
			return nil
		},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	ctx, cancel := context.WithCancel(context.Background())
	type result struct {
		b   BackupFile
		err error
	}
	got := make(chan result, 1)
	go func() {
		b, err := sched.RunNow(ctx)
		got <- result{b, err}
	}()
	<-writing
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		sched.Run(ctx)
	}()
	select {
	case <-waits:
		t.Error("the loop cleaned the directory while a copy was written")
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	r := <-got
	if r.err != nil || r.b.Name != BackupName(now) {
		t.Fatalf("copy now at the start: %+v, %v", r.b, r.err)
	}
	if err := CheckBackup(filepath.Join(dir, r.b.Name)); err != nil {
		t.Fatalf("the copy: %v", err)
	}
	select {
	case <-waits:
	case <-time.After(10 * time.Second):
		t.Fatal("the loop of scheduled copies does not wait after the copy")
	}
	cancel()
	<-stopped
}

// TestSchedule_Next: a recent copy moves the first one to an interval
// after it; an old one, or none, to 5 minutes after the start.
func TestSchedule_Next(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	s := &Schedule{Dir: dir, Every: 24 * time.Hour}
	if got := s.Next(now); !got.Equal(now.Add(FirstBackupDelay)) {
		t.Fatalf("no copy: next %v", got)
	}
	writeFile(t, dir, BackupName(now.Add(-30*time.Hour)), "old")
	if got := s.Next(now); !got.Equal(now.Add(FirstBackupDelay)) {
		t.Fatalf("old copy: next %v", got)
	}
	writeFile(t, dir, BackupName(now.Add(-2*time.Hour)), "recent")
	if got := s.Next(now); !got.Equal(now.Add(22 * time.Hour)) {
		t.Fatalf("recent copy: next %v", got)
	}
}

// fakeClock drives Schedule: after reports each wait and returns a channel
// the test fires once it moved the clock.
type fakeClock struct {
	mu    sync.Mutex
	t     time.Time
	waits chan time.Duration
	fires chan chan time.Time
}

func newFakeClock(t time.Time) *fakeClock {
	return &fakeClock{t: t, waits: make(chan time.Duration, 1), fires: make(chan chan time.Time, 1)}
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) after(d time.Duration) <-chan time.Time {
	ch := make(chan time.Time, 1)
	c.fires <- ch
	c.waits <- d
	return ch
}

// wait returns the next wait of the loop.
func (c *fakeClock) wait(t *testing.T) time.Duration {
	t.Helper()
	select {
	case d := <-c.waits:
		return d
	case <-time.After(10 * time.Second):
		t.Fatal("the loop does not wait")
		return 0
	}
}

// fire moves the clock by d and ends the wait.
func (c *fakeClock) fire(d time.Duration) {
	ch := <-c.fires
	c.mu.Lock()
	c.t = c.t.Add(d)
	now := c.t
	c.mu.Unlock()
	ch <- now
}

func writeFile(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	des, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(des))
	for _, de := range des {
		out = append(out, de.Name())
	}
	return out
}

// TestSchedule_FutureCopy: a copy named with a time ahead of the clock, as
// a run with a wrong clock leaves it, does not stop the copies, is not
// taken for a recent one and does not push the others out.
func TestSchedule_FutureCopy(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	now := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	future := BackupName(now.AddDate(10, 0, 0))
	old := BackupName(now.Add(-30 * time.Hour))
	writeFile(t, dir, future, "copy")
	writeFile(t, dir, old, "copy")
	s := &Schedule{Dir: dir, Every: 24 * time.Hour, Keep: 1, Now: func() time.Time { return now }, Log: slog.New(slog.DiscardHandler),
		Write: func(_ context.Context, d string, at time.Time) (BackupFile, error) {
			writeFile(t, d, BackupName(at), "copy")
			return BackupFile{Name: BackupName(at), Taken: at}, nil
		},
		Done: func(BackupFile, []string) {}, Failed: func(string, error) {}}
	if next := s.Next(now); next.Sub(now) != FirstBackupDelay {
		t.Errorf("the next copy is due in %v", next.Sub(now))
	}
	if _, err := s.RunNow(context.Background()); err != nil {
		t.Errorf("a copy asked for at once: %v", err)
	}
	want := []string{BackupName(now), future}
	if names := dirNames(t, dir); !slices.Equal(names, want) {
		t.Errorf("after the copy dir holds %v, want %v", names, want)
	}
	if _, err := s.RunNow(context.Background()); !errors.Is(err, ErrBackupRecent) {
		t.Errorf("a second copy within a minute: %v", err)
	}
	if next := s.Next(now); next.Sub(now) != 24*time.Hour {
		t.Errorf("after the copy the next one is due in %v", next.Sub(now))
	}
	list, ahead, err := BackupsBefore(dir, now)
	if err != nil || ahead != 1 || len(list) != 1 || list[0].Name != BackupName(now) {
		t.Errorf("list %v, ahead %d, %v", list, ahead, err)
	}
	// A clock corrected by some seconds makes no copy a copy of the future.
	if _, ahead, _ := BackupsBefore(dir, now.Add(-BackupNowGap)); ahead != 1 {
		t.Errorf("a minute back: %d copies ahead", ahead)
	}
	if list, ahead, _ := BackupsBefore(dir, now.AddDate(11, 0, 0)); ahead != 0 || len(list) != 2 {
		t.Errorf("when its time came: %v, ahead %d", list, ahead)
	}
}
