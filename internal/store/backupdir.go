package store

// This file: scheduled copies of the store in a directory of their own
// (SPEC §16.1, [store.backup]): the file name, writing through a
// .partial file, the integrity check, the rotation and the schedule.

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// BackupPrefix and BackupSuffix frame the name of a scheduled copy:
// aldap-store-20261215T103000Z.tar (the UTC time it was taken).
const (
	BackupPrefix = "aldap-store-"
	BackupSuffix = ".tar"
	backupLayout = "20060102T150405Z"
	partialExt   = ".partial"
)

// backupName matches the name of a scheduled copy exactly: rotation never
// touches any other file of the directory.
var backupName = regexp.MustCompile(`^aldap-store-[0-9]{8}T[0-9]{6}Z\.tar$`)

// BackupName is the file name of a copy taken at t.
func BackupName(t time.Time) string {
	return BackupPrefix + t.UTC().Format(backupLayout) + BackupSuffix
}

// ParseBackupName returns the time of a scheduled copy from its file name;
// ok = false for any other name.
func ParseBackupName(name string) (time.Time, bool) {
	if !backupName.MatchString(name) {
		return time.Time{}, false
	}
	t, err := time.Parse(backupLayout, strings.TrimSuffix(strings.TrimPrefix(name, BackupPrefix), BackupSuffix))
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// BackupFile is one scheduled copy in the directory.
type BackupFile struct {
	Name  string    `json:"name"`
	Taken time.Time `json:"taken"`
	Bytes int64     `json:"bytes"`
}

// ListBackups returns the scheduled copies of dir, newest first: regular
// files whose name is a copy name. Partial files, links and other files
// are not copies.
func ListBackups(dir string) ([]BackupFile, error) {
	des, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("backup directory: %w", err)
	}
	var out []BackupFile
	for _, de := range des {
		t, ok := ParseBackupName(de.Name())
		if !ok || !de.Type().IsRegular() {
			continue
		}
		info, err := de.Info()
		if err != nil {
			continue // removed meanwhile
		}
		out = append(out, BackupFile{Name: de.Name(), Taken: t, Bytes: info.Size()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Taken.After(out[j].Taken) })
	return out, nil
}

// BackupsBefore returns the scheduled copies of dir, newest first, without
// those named with a time after now: a run with a wrong clock left them.
// How many there are is in ahead. A minute of tolerance covers a clock
// that is corrected backwards.
func BackupsBefore(dir string, now time.Time) (list []BackupFile, ahead int, err error) {
	list, err = ListBackups(dir)
	if err != nil {
		return nil, 0, err
	}
	for ahead < len(list) && list[ahead].Taken.Sub(now) > BackupNowGap {
		ahead++
	}
	return list[ahead:], ahead, nil
}

// BackupNeed lists the files a copy of this store must hold: vault.db and,
// in server.mode = standalone, directory.db.
func (s *Store) BackupNeed() []string {
	need := []string{VaultFile}
	if s.ddb != nil {
		need = append(need, DirectoryFile)
	}
	return need
}

// WriteBackup writes a copy of the store into dir as it is at now: first
// to a .partial file with mode 0600, then the archive is read through
// (CheckBackup) and only a complete one is renamed to its final name. A
// failure leaves no file behind and no earlier copy is touched.
func (s *Store) WriteBackup(ctx context.Context, dir string, now time.Time) (BackupFile, error) {
	name := BackupName(now)
	final := filepath.Join(dir, name)
	if _, err := os.Lstat(final); err == nil {
		return BackupFile{}, fmt.Errorf("backup: %s exists", name)
	}
	tmp := final + partialExt
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: a new file in the directory of the copies, named by the core
	if err != nil {
		return BackupFile{}, fmt.Errorf("backup: %w", err)
	}
	err = s.Backup(ctx, f)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = CheckBackup(tmp, s.BackupNeed()...)
	}
	if err == nil {
		err = os.Rename(tmp, final)
	}
	if err != nil {
		_ = os.Remove(tmp) //nolint:errcheck // the partial file of this copy; the error to report is err
		return BackupFile{}, fmt.Errorf("backup: %w", err)
	}
	syncDir(dir)
	info, err := os.Stat(final)
	if err != nil {
		return BackupFile{}, fmt.Errorf("backup: %w", err)
	}
	return BackupFile{Name: name, Taken: now.UTC().Truncate(time.Second), Bytes: info.Size()}, nil
}

// syncDir makes a rename in dir durable; a failure is not fatal (the copy
// is complete, only its name may be lost in a crash).
func syncDir(dir string) {
	d, err := os.Open(dir) //nolint:gosec // G304: the directory of the copies, opened to sync it
	if err != nil {
		return
	}
	_ = d.Sync()  //nolint:errcheck // best effort, see above
	_ = d.Close() //nolint:errcheck // read-only handle
}

// RotateBackups keeps the keep newest scheduled copies of dir and removes
// the older ones; it never removes any other file. keep below 1 counts as
// 1, so the newest copy always stays. A copy named with a time after now
// neither counts nor is removed. It returns the removed names.
func RotateBackups(dir string, keep int, now time.Time) ([]string, error) {
	if keep < 1 {
		keep = 1
	}
	list, _, err := BackupsBefore(dir, now)
	if err != nil {
		return nil, err
	}
	var removed []string
	for _, b := range list[min(keep, len(list)):] {
		if err := os.Remove(filepath.Join(dir, b.Name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return removed, fmt.Errorf("rotate %s: %w", b.Name, err)
		}
		removed = append(removed, b.Name)
	}
	return removed, nil
}

// RemoveStalePartials removes the .partial files of scheduled copies that
// a stopped core left in dir; they never became copies.
func RemoveStalePartials(dir string) ([]string, error) {
	des, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("backup directory: %w", err)
	}
	var removed []string
	for _, de := range des {
		name, ok := strings.CutSuffix(de.Name(), partialExt)
		if !ok || !backupName.MatchString(name) || !de.Type().IsRegular() {
			continue
		}
		if err := os.Remove(filepath.Join(dir, de.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
			return removed, err
		}
		removed = append(removed, de.Name())
	}
	return removed, nil
}

// tarBlock is the block size of a tar archive; its end is two zero blocks.
const tarBlock = 512

// CheckBackup reads the archive at path through: one complete entry of
// each file of need (vault.db when none is given) and the end-of-archive
// marker, which Backup writes once every file is in. archive/tar reads a
// clean end of input as the end of the archive too, so the marker is
// counted: a copy cut between two files lacks it.
func CheckBackup(path string, need ...string) error {
	if len(need) == 0 {
		need = []string{VaultFile}
	}
	f, err := os.Open(path) //nolint:gosec // G304: a copy the core or the administrator names
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }() //nolint:errcheck // read-only
	cr := &countingReader{r: f}
	tr := tar.NewReader(cr)
	found := map[string]bool{}
	var end int64 // the end of the last entry and its padding
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("the copy is incomplete: %w", err)
		}
		n, err := io.CopyN(io.Discard, tr, h.Size)
		if err != nil || n != h.Size {
			return errors.New("the copy is incomplete")
		}
		end = cr.n + (tarBlock-h.Size%tarBlock)%tarBlock
		found[h.Name] = true
	}
	if cr.n-end != 2*tarBlock {
		return errors.New("the copy is incomplete: the archive has no end")
	}
	for _, n := range need {
		if !found[n] {
			return errors.New("the copy holds no " + n)
		}
	}
	return nil
}

// countingReader counts the bytes read through it.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// FirstBackupDelay is how long after the start the first scheduled copy
// waits when the last one is older than every (SPEC §16.1).
const FirstBackupDelay = 5 * time.Minute

// Schedule runs the scheduled copies of [store.backup] until ctx ends.
type Schedule struct {
	Dir   string
	Every time.Duration
	Keep  int
	// Write takes one copy into Dir at now (Store.WriteBackup).
	Write func(ctx context.Context, dir string, now time.Time) (BackupFile, error)
	// Done and Failed report each run (events store_backup_done and
	// store_backup_failed); removed lists the copies the rotation removed.
	Done   func(b BackupFile, removed []string)
	Failed func(reason string, err error)
	// Now and After are the clock (tests use a fake one).
	Now   func() time.Time
	After func(d time.Duration) <-chan time.Time
	Log   *slog.Logger

	// mu keeps a copy asked for at once apart from a scheduled one.
	mu sync.Mutex
}

// ErrBackupRecent refuses a copy asked for at once while the newest copy
// is younger than BackupNowGap.
var ErrBackupRecent = errors.New("backup: a copy was taken less than a minute ago")

// BackupNowGap is the shortest time between the newest copy and one
// asked for at once: copies are named by the second, and a repeated click
// makes no second copy.
const BackupNowGap = time.Minute

// RunNow takes one copy at once into Dir and rotates the directory, as a
// scheduled run does and with the same reports; the schedule keeps its
// time. ErrBackupRecent while the newest copy is younger than
// BackupNowGap.
func (s *Schedule) RunNow(ctx context.Context) (BackupFile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.Now()
	if list, _, err := BackupsBefore(s.Dir, now); err == nil && len(list) > 0 && now.Sub(list[0].Taken) < BackupNowGap {
		return BackupFile{}, ErrBackupRecent
	}
	return s.runLocked(ctx)
}

// Failure reasons of store_backup_failed.
const (
	BackupReasonDir    = "dir"
	BackupReasonWrite  = "write"
	BackupReasonRotate = "rotate"
)

// Next returns when the next copy is due after the start at now: 5 minutes
// after the start when the newest copy in Dir is older than Every (or
// there is none), else Every after the newest copy.
func (s *Schedule) Next(now time.Time) time.Time {
	list, _, err := BackupsBefore(s.Dir, now)
	if err != nil || len(list) == 0 || now.Sub(list[0].Taken) >= s.Every {
		return now.Add(FirstBackupDelay)
	}
	return list[0].Taken.Add(s.Every)
}

// Run waits for each copy and takes it, then rotates; it returns when ctx
// ends. A failed copy is retried at the next interval; the copies already
// there stay.
func (s *Schedule) Run(ctx context.Context) {
	s.removeStalePartials()
	next := s.Next(s.Now())
	for {
		wait := max(next.Sub(s.Now()), 0)
		select {
		case <-ctx.Done():
			return
		case <-s.After(wait):
		}
		s.runOnce(ctx)
		next = s.Now().Add(s.Every)
	}
}

// removeStalePartials removes the partial files a stopped core left. It
// holds mu: a copy asked for at once may already be writing its own
// partial file when the loop starts.
func (s *Schedule) removeStalePartials() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if removed, err := RemoveStalePartials(s.Dir); err != nil {
		s.Log.Warn("scheduled store copies: stale partial files", "dir", s.Dir, "err", err)
	} else if len(removed) > 0 {
		s.Log.Info("scheduled store copies: removed partial files of an interrupted copy", "files", removed)
	}
}

// runOnce takes one copy and rotates the directory.
func (s *Schedule) runOnce(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = s.runLocked(ctx) //nolint:errcheck // reported by Done and Failed
}

// runLocked takes one copy and rotates the directory; a failed rotation
// after the copy is reported but the copy stands.
func (s *Schedule) runLocked(ctx context.Context) (BackupFile, error) {
	if info, err := os.Stat(s.Dir); err != nil || !info.IsDir() {
		if err == nil {
			err = errors.New("not a directory")
		}
		s.Failed(BackupReasonDir, err)
		return BackupFile{}, fmt.Errorf("backup: %s: %w", s.Dir, err)
	}
	b, err := s.Write(ctx, s.Dir, s.Now())
	if err != nil {
		if ctx.Err() == nil {
			s.Failed(BackupReasonWrite, err)
		} // else stopping: not a failure of the copy
		return BackupFile{}, err
	}
	removed, err := RotateBackups(s.Dir, s.Keep, s.Now())
	s.Done(b, removed)
	if err != nil {
		s.Failed(BackupReasonRotate, err)
	}
	return b, nil
}
