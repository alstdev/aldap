package breached

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"aldap/internal/vault"
)

// maxSize bounds one list and all lists together (SPEC §31.8).
const maxSize = vault.MaxBreachedFile

// RetryAfter is when a failed download is tried again: the refresh
// interval is at least an hour and may be a week.
const RetryAfter = time.Hour

// Settings are the values of [vault.policy] the downloads follow.
type Settings struct {
	URLs       []string
	Refresh    time.Duration
	MaxEntries int
}

// Result is one finished download, for the events.
type Result struct {
	Host    string
	Entries int
	// Reason is empty on success.
	Reason string
	// NotModified: the server confirmed the copy (304); nothing changed.
	NotModified bool
}

// Options builds an Updater.
type Options struct {
	// Dir holds the copies; it is created with mode 0700.
	Dir    string
	Client *Client
	Now    func() time.Time
	// After is the timer of the schedule; nil is time.After.
	After func(time.Duration) <-chan time.Time
	Log   *slog.Logger
	// Changed is called after a copy was replaced or the sources changed:
	// the list in force is built again from Copies.
	Changed func()
	// Done is called after every download.
	Done func(Result)
}

// Source is the state of one link, as GET /v1/breached shows it: the
// position and the host, never the link.
type Source struct {
	Index       int        `json:"index"`
	Host        string     `json:"host"`
	LastSuccess *time.Time `json:"last_success,omitempty"`
	LastAttempt *time.Time `json:"last_attempt,omitempty"`
	Entries     int        `json:"entries"`
	Size        int64      `json:"size"`
	Error       string     `json:"error,omitempty"`
}

// Copy is a stored list.
type Copy struct {
	ID   string
	Path string
	Size int64
	// Version changes with the content.
	Version string
	// Size and Sum the copy had when it was downloaded; nothing for one
	// that is known as damaged.
	WantSize int64
	WantSum  string
}

// ErrChanged reports a copy that is not what was downloaded: it lost a part
// or was changed on the disk.
var ErrChanged = errors.New("the stored copy is not the one that was downloaded")

// Read reads the copy within maxEntries. The list of a copy that is not
// what was downloaded comes with ErrChanged: what is left of it still
// refuses its passwords until the whole list is here again.
func (c *Copy) Read(maxEntries int) (*vault.Breached, error) {
	f, err := os.Open(c.Path)
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read-only
	sum := sha256.New()
	in := io.TeeReader(f, sum)
	list, err := vault.ReadBreached(in, maxEntries)
	if err != nil {
		return nil, err
	}
	if _, err := io.Copy(io.Discard, in); err != nil { // max_entries ends the reading early
		return nil, err
	}
	if c.WantSize != 0 && c.Size != c.WantSize || c.WantSum != "" && hex.EncodeToString(sum.Sum(nil)) != c.WantSum {
		return list, ErrChanged
	}
	return list, nil
}

// meta is kept next to each copy.
type meta struct {
	Host       string    `json:"host"`
	ETag       string    `json:"etag,omitempty"`
	Modified   string    `json:"last_modified,omitempty"`
	Success    time.Time `json:"last_success,omitzero"`
	Attempt    time.Time `json:"last_attempt,omitzero"`
	Downloaded time.Time `json:"downloaded,omitzero"`
	Size       int64     `json:"size"`
	// Sum is the SHA-256 of the copy, in hex.
	Sum     string `json:"sha256,omitempty"`
	Entries int    `json:"entries"`
	Error   string `json:"error,omitempty"`
}

type source struct {
	link string
	id   string
	m    meta
	due  time.Time
	// excluded: left out of the list in force because all lists together
	// exceed the limit.
	excluded bool
}

// Updater keeps the copies of the lists by link and refreshes them.
type Updater struct {
	o    Options
	kick chan struct{}

	mu       sync.Mutex
	set      Settings
	srcs     []*source
	updating bool
}

// New prepares the directory of the copies.
func New(o Options) (*Updater, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.After == nil {
		o.After = time.After
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if err := os.MkdirAll(o.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("directory of the lists of breached passwords: %w", err)
	}
	return &Updater{o: o, kick: make(chan struct{}, 1)}, nil
}

// ID names the copy of a link: a digest, so that the file names do not
// carry a token of the link.
func ID(link string) string {
	sum := sha256.Sum256([]byte(link))
	return hex.EncodeToString(sum[:16])
}

// Host is the host of a link, the only part of it that is shown.
func Host(link string) string {
	if u, err := url.Parse(link); err == nil {
		return u.Hostname()
	}
	return ""
}

var copyName = regexp.MustCompile(`^[0-9a-f]{32}\.(txt|json|txt\.partial|json\.tmp)$`)

// Configure follows new settings: a new link is read from its stored copy
// (no network at start) and downloaded when it has none; the copies of
// links no longer named are removed.
func (u *Updater) Configure(s Settings) {
	now := u.o.Now()
	u.mu.Lock()
	old := map[string]*source{}
	for _, src := range u.srcs {
		old[src.id] = src
	}
	refresh := s.Refresh != u.set.Refresh
	u.set = Settings{URLs: slices.Clone(s.URLs), Refresh: s.Refresh, MaxEntries: s.MaxEntries}
	u.srcs = u.srcs[:0:0]
	keep := map[string]bool{}
	for _, link := range s.URLs {
		id := ID(link)
		keep[id] = true
		src := old[id]
		if src == nil {
			src = &source{link: link, id: id, m: u.readMeta(id)}
			if _, err := os.Stat(u.path(id, ".txt")); err != nil {
				src.m = meta{Error: src.m.Error, Attempt: src.m.Attempt}
			}
			src.m.Host = Host(link)
		}
		if src.due.IsZero() || refresh {
			src.due = u.nextDue(src.m, now)
		}
		u.srcs = append(u.srcs, src)
	}
	u.mu.Unlock()
	u.removeOthers(keep)
	u.poke()
}

// nextDue is when a source is downloaded next.
func (u *Updater) nextDue(m meta, now time.Time) time.Time {
	switch {
	case m.Success.IsZero() && m.Attempt.IsZero():
		return now
	case m.Error != "" || m.Success.IsZero():
		return m.Attempt.Add(min(RetryAfter, u.set.Refresh))
	}
	return m.Success.Add(u.set.Refresh)
}

func (u *Updater) removeOthers(keep map[string]bool) {
	entries, err := os.ReadDir(u.o.Dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if !copyName.MatchString(name) || keep[name[:32]] {
			continue
		}
		if err := os.Remove(filepath.Join(u.o.Dir, name)); err != nil {
			u.o.Log.Warn("copy of a list of breached passwords not removed", "file", name, "err", err)
		}
	}
}

func (u *Updater) path(id, ext string) string { return filepath.Join(u.o.Dir, id+ext) }

func (u *Updater) readMeta(id string) meta {
	var m meta
	raw, err := os.ReadFile(u.path(id, ".json"))
	if err == nil {
		err = json.Unmarshal(raw, &m)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		u.o.Log.Warn("state of a list of breached passwords unreadable: it is downloaded again", "err", err)
		return meta{}
	}
	return m
}

func (u *Updater) writeMeta(id string, m meta) error {
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	tmp := u.path(id, ".json.tmp")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, u.path(id, ".json"))
}

// SetClient replaces the client of the next downloads (a reload changed
// breached_ca_file or breached_allow_private).
func (u *Updater) SetClient(c *Client) {
	u.mu.Lock()
	u.o.Client = c
	u.mu.Unlock()
}

// UpdateNow downloads every list now. It reports false when there is no
// link; a download already running takes the request.
func (u *Updater) UpdateNow() bool {
	u.mu.Lock()
	now := u.o.Now()
	for _, src := range u.srcs {
		src.due = now
	}
	n := len(u.srcs)
	u.mu.Unlock()
	if n > 0 {
		u.poke()
	}
	return n > 0
}

func (u *Updater) poke() {
	select {
	case u.kick <- struct{}{}:
	default:
	}
}

// Run downloads the lists when they are due until ctx ends.
func (u *Updater) Run(ctx context.Context) {
	for {
		wait, ok := u.untilNext()
		if !ok || wait > 0 {
			var timer <-chan time.Time // nil without sources: only a kick wakes the loop
			if ok {
				timer = u.o.After(wait)
			}
			select {
			case <-ctx.Done():
				return
			case <-u.kick:
				continue
			case <-timer:
			}
		}
		u.runDue(ctx)
		if ctx.Err() != nil {
			return
		}
	}
}

// untilNext is the time until the earliest due source; false without
// sources.
func (u *Updater) untilNext() (time.Duration, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.srcs) == 0 {
		return 0, false
	}
	next := u.srcs[0].due
	for _, src := range u.srcs[1:] {
		if src.due.Before(next) {
			next = src.due
		}
	}
	return max(0, next.Sub(u.o.Now())), true
}

// runDue downloads every source that is due, one after another.
func (u *Updater) runDue(ctx context.Context) {
	u.mu.Lock()
	now := u.o.Now()
	var due []*source
	for _, src := range u.srcs {
		if !src.due.After(now) {
			due = append(due, src)
			// A source not finished by the next round is not started twice.
			src.due = now.Add(u.set.Refresh)
		}
	}
	maxEntries := u.set.MaxEntries
	u.updating = len(due) > 0
	u.mu.Unlock()
	changed := false
	for _, src := range due {
		if ctx.Err() != nil {
			break
		}
		if u.download(ctx, src, maxEntries) {
			changed = true
		}
	}
	u.mu.Lock()
	u.updating = false
	u.mu.Unlock()
	if changed && u.o.Changed != nil {
		u.o.Changed()
	}
}

// download refreshes one source; true when its copy was replaced.
func (u *Updater) download(ctx context.Context, src *source, maxEntries int) bool {
	u.mu.Lock()
	m := src.m
	u.mu.Unlock()
	m.Attempt = u.o.Now()
	host := m.Host
	got, now, f := u.fetch(ctx, src.link, src.id, m, maxEntries)
	replaced := false
	switch {
	case f != nil:
		m.Error = f.Reason
		u.o.Log.Error("list of breached passwords not downloaded: the previous copy stays", "host", host, "reason", f.Reason, "detail", f.Detail)
	case got.NotModified:
		m.Error, m.Success = "", m.Attempt
	default:
		m.Error, m.Success, m.Downloaded = "", m.Attempt, m.Attempt
		m.ETag, m.Modified, m.Size, m.Sum, m.Entries = got.ETag, got.Modified, got.Size, now.sum, now.entries
		replaced = true
		u.o.Log.Info("list of breached passwords downloaded", "host", host, "entries", now.entries, "bytes", got.Size)
	}
	if err := u.writeMeta(src.id, m); err != nil {
		u.o.Log.Error("state of a list of breached passwords not written", "host", host, "err", err)
	}
	u.mu.Lock()
	src.m = m
	src.due = u.nextDue(m, u.o.Now())
	gone := !slices.Contains(u.srcs, src)
	u.mu.Unlock()
	if gone { // the settings dropped the link while it was downloaded
		for _, ext := range []string{".txt", ".json"} {
			if err := os.Remove(u.path(src.id, ext)); err != nil && !errors.Is(err, os.ErrNotExist) {
				u.o.Log.Warn("copy of a list of breached passwords not removed", "host", host, "err", err)
			}
		}
		return false
	}
	if u.o.Done != nil {
		r := Result{Host: host, Entries: m.Entries, NotModified: got.NotModified && f == nil}
		if f != nil {
			r.Reason, r.Entries = f.Reason, 0
		}
		u.o.Done(r)
	}
	return replaced
}

// checked is what a file of a list has.
type checked struct {
	entries int
	sum     string // SHA-256, in hex
}

// fetch downloads into the .partial file, checks its format and renames
// it over the copy; on any failure the copy stays as it was.
func (u *Updater) fetch(ctx context.Context, link, id string, m meta, maxEntries int) (fetched, checked, *Failure) {
	had, err := checkFile(u.path(id, ".txt"), maxEntries)
	if err != nil || had.sum != m.Sum {
		// No copy that can be read, or not the one the server would
		// confirm: an unconditional request.
		m.ETag, m.Modified = "", ""
	}
	partial := u.path(id, ".txt.partial")
	f, err := os.OpenFile(partial, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) //nolint:gosec // G304: a file of the updater, named by the digest of the link
	if err != nil {
		return fetched{}, checked{}, fail(ReasonStore, "%v", err)
	}
	defer os.Remove(partial) //nolint:errcheck // gone after the rename
	u.mu.Lock()
	client := u.o.Client
	u.mu.Unlock()
	got, failure := client.get(ctx, link, m.ETag, m.Modified, fileWriter{f})
	if err := f.Sync(); err != nil && failure == nil {
		failure = fail(ReasonStore, "%v", err)
	}
	if err := f.Close(); err != nil && failure == nil {
		failure = fail(ReasonStore, "%v", err)
	}
	if failure != nil || got.NotModified {
		return got, checked{}, failure
	}
	now, err := checkFile(partial, maxEntries)
	switch {
	case err != nil:
		return got, checked{}, fail(ReasonFormat, "%v", err)
	case 2*now.entries < had.entries:
		// Passwords do not leave such a list by half: this is another
		// file, or a part of it.
		return got, checked{}, fail(ReasonShrunk, "%d entries, the copy has %d", now.entries, had.entries)
	}
	if err := os.Rename(partial, u.path(id, ".txt")); err != nil {
		return got, checked{}, fail(ReasonStore, "%v", err)
	}
	return got, now, nil
}

func checkFile(path string, maxEntries int) (checked, error) {
	f, err := os.Open(path) //nolint:gosec // G304: a file of the updater, named by the digest of the link
	if err != nil {
		return checked{}, err
	}
	defer f.Close() //nolint:errcheck // read-only
	sum := sha256.New()
	in := io.TeeReader(f, sum)
	head := make([]byte, sniffed)
	n, err := io.ReadFull(in, head)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return checked{}, err
	}
	if isMarkup(head[:n]) {
		return checked{}, errMarkup
	}
	entries, err := vault.CheckBreached(io.MultiReader(bytes.NewReader(head[:n]), in), maxEntries)
	if err != nil {
		return checked{}, err
	}
	if _, err := io.Copy(io.Discard, in); err != nil { // max_entries ends the check early
		return checked{}, err
	}
	return checked{entries: entries, sum: hex.EncodeToString(sum.Sum(nil))}, nil
}

// sniffed is how much http.DetectContentType looks at.
const sniffed = 512

// errMarkup: a page, for example the sign-in page of a network, answered
// in place of the list.
var errMarkup = errors.New("the file is a page, not a list")

// isMarkup reports a file that begins as an HTML or XML page.
func isMarkup(head []byte) bool {
	kind := http.DetectContentType(head)
	return strings.HasPrefix(kind, "text/html") || strings.HasPrefix(kind, "text/xml")
}

// Copies are the stored lists of the configured links, in their order.
func (u *Updater) Copies() []Copy {
	u.mu.Lock()
	defer u.mu.Unlock()
	var out []Copy
	for _, src := range u.srcs {
		p := u.path(src.id, ".txt")
		st, err := os.Stat(p)
		if err != nil {
			continue
		}
		out = append(out, Copy{ID: src.id, Path: p, Size: st.Size(), WantSize: src.m.Size, WantSum: src.m.Sum,
			Version: fmt.Sprintf("%d/%d", st.Size(), st.ModTime().UnixNano())})
	}
	return out
}

// Damaged reports that the copy of a link cannot be read or is not what
// was downloaded: it counts as never downloaded, and the next request asks
// for the whole list. The
// download comes at once, or RetryAfter after the last one, so that a
// disk that damages every copy starts no endless downloads.
func (u *Updater) Damaged(id string) {
	u.mu.Lock()
	var src *source
	for _, x := range u.srcs {
		if x.id == id {
			src = x
		}
	}
	if src == nil || src.m.Error == ReasonDamaged {
		u.mu.Unlock()
		return
	}
	src.m = meta{Host: src.m.Host, Attempt: src.m.Attempt, Error: ReasonDamaged}
	src.due = u.nextDue(src.m, u.o.Now())
	m := src.m
	u.mu.Unlock()
	if err := u.writeMeta(id, m); err != nil {
		u.o.Log.Error("state of a list of breached passwords not written", "host", m.Host, "err", err)
	}
	if u.o.Done != nil {
		u.o.Done(Result{Host: m.Host, Reason: ReasonDamaged})
	}
	u.poke()
}

// SetUsed records the entries each copy gives the list in force; a copy
// missing from used was left out because all lists together exceed the
// limit.
func (u *Updater) SetUsed(used map[string]int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, src := range u.srcs {
		n, ok := used[src.id]
		src.excluded = !ok && src.m.Size > 0
		if ok {
			src.m.Entries = n
		}
	}
}

// Stale names the hosts of the links in dir whose last good copy is older
// than twice refresh, or that have none: for the configuration check,
// which does not download.
func Stale(dir string, links []string, refresh time.Duration, now time.Time) []string {
	u := &Updater{o: Options{Dir: dir, Log: slog.New(slog.DiscardHandler)}}
	var out []string
	for _, link := range links {
		m := u.readMeta(ID(link))
		if _, err := os.Stat(u.path(ID(link), ".txt")); err != nil || now.Sub(m.Success) > StaleFactor*refresh {
			out = append(out, Host(link))
		}
	}
	return out
}

// StaleFactor is the number of refresh intervals after which a list is
// reported as stale.
const StaleFactor = 2

// Status is the state of every link, in the order of the settings.
type Status struct {
	Refresh    time.Duration
	MaxEntries int
	Updating   bool
	Sources    []Source
	// Oldest is the oldest last success (or zero when a list never
	// arrived), for the warning about stale lists.
	Oldest time.Time
}

// Status reports the state of the links.
func (u *Updater) Status() Status {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := Status{Refresh: u.set.Refresh, MaxEntries: u.set.MaxEntries, Updating: u.updating}
	for i, src := range u.srcs {
		s := Source{Index: i + 1, Host: src.m.Host, Entries: src.m.Entries, Size: src.m.Size, Error: src.m.Error}
		if src.excluded && s.Error == "" {
			s.Error, s.Entries = ReasonTooLarge, 0
		}
		if t := src.m.Success; !t.IsZero() {
			s.LastSuccess = &t
		}
		if t := src.m.Attempt; !t.IsZero() {
			s.LastAttempt = &t
		}
		if i == 0 || src.m.Success.Before(out.Oldest) {
			out.Oldest = src.m.Success
		}
		out.Sources = append(out.Sources, s)
	}
	return out
}
