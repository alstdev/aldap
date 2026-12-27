package privacy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"aldap/internal/store"
)

// Actions of the log of actions with personal data (SPEC §27.6).
const (
	// ActCollect: the record of the person appeared (created, imported,
	// first seen in a directory copy).
	ActCollect = "collect"
	// ActChange: a value of the record changed.
	ActChange = "change"
	// ActView: an employee looked at the card of the person.
	ActView = "view"
	// ActExport: data of the person went into a file.
	ActExport = "export"
	// ActDelete: a value or the record was deleted.
	ActDelete = "delete"
	// ActRestrict: the data of the person stopped reaching applications.
	ActRestrict = "restrict"
	// ActLink: a link was made for the person to set a password or to
	// connect 2FA; What is a Link.
	ActLink = "link"
	// ActRequest: a request of the person was registered or answered; What
	// is a Request.
	ActRequest = "request"
	// ActPostpone: a planned deletion of data was put off.
	ActPostpone = "postpone"
)

// Purposes and grounds of an action: fixed for each action.
const (
	// PurposeRecords: the records of employees (the legitimate interest of
	// the controller).
	PurposeRecords = "records"
	// PurposeAccount: the management of the account (the legitimate
	// interest of the controller).
	PurposeAccount = "account"
	// PurposeRequest: a data request of the person; Request names it.
	PurposeRequest = "request"
)

// What of the other actions.
const (
	// ExportAcks: the records of acknowledgement of the notice.
	ExportAcks = "acknowledgements"
	// ExportUnread: the people who have not read the notice in force.
	ExportUnread = "notice_unread"
	// CollectCopy: the account appeared in a copy of the directory.
	CollectCopy = "copy"
	// ExportCopy: a copy of data was formed (SPEC §27.3).
	ExportCopy = "copy"
	// ExportCopyDownload: an administrator downloaded the copy of data of
	// a written request.
	ExportCopyDownload = "copy_download"
	// ViewLog: the log of the person itself was read.
	ViewLog = "log"
	// ViewRequest: a request of the person was read.
	ViewRequest = "request"
	// LinkPassword, LinkTOTP and LinkConsole: what a link is for.
	LinkPassword = "password"
	LinkTOTP     = "totp"
	LinkConsole  = "console"
	// RequestRegistered and RequestClosed: what was done to a request.
	RequestRegistered = "registered"
	RequestClosed     = "closed"
)

// changeActions are the actions the person is told about (SPEC §27.11).
var changeActions = []string{ActChange, ActDelete, ActRestrict}

// LogEntry is one record of the log.
type LogEntry struct {
	Time   time.Time `json:"t"`
	Action string    `json:"a"`
	// What names the fields of a change or the kind of an export.
	What []string `json:"w,omitempty"`
	// By is the account of the employee or the name of the API token;
	// empty for the system.
	By      string `json:"by,omitempty"`
	Role    string `json:"role,omitempty"`
	Purpose string `json:"p"`
	// Request is the request the action answers (PurposeRequest).
	Request *RequestRef `json:"r,omitempty"`
}

// RequestRef names a request in the log.
type RequestRef struct {
	ID      string    `json:"id"`
	Type    string    `json:"type"`
	Created time.Time `json:"created"`
}

// LogStore is what the log needs from internal/store.
type LogStore interface {
	DataView(fn func(tx *store.Tx) error) error
	DataUpdate(fn func(tx *store.Tx) error) error
	ForEachPrefix(bucket, prefix string, fn func(key string, value []byte) error) error
	HasPrefix(bucket, prefix string) (bool, error)
	ForEach(bucket string, fn func(key string, value []byte) error) error
}

// Log keeps the log of actions with personal data. It works with any store:
// in proxy with [store] it records the views of the user card only. Every
// entry is a record of a chain (logchain.go).
type Log struct {
	st  LogStore
	now func() time.Time
	// known holds the account keys the log has an entry of; views the
	// time of the last view entry of an account by an employee.
	mu    sync.Mutex
	known map[string]bool
	views map[string]time.Time
	// lost counts the entries of actions that took place without one,
	// noted those of them the chain names.
	lost, noted atomic.Uint64
}

// Missed notes that n actions took place whose entries are not in the log:
// the next entry says so in the chain.
func (l *Log) Missed(n int) {
	if l != nil && n > 0 {
		l.lost.Add(uint64(n))
	}
}

// Lost counts the entries Missed told of.
func (l *Log) Lost() uint64 { return l.lost.Load() }

// ViewWindow joins views of one card: another view by the same employee
// within it adds no entry, so paging the card or opening it again does not
// fill the log.
const ViewWindow = 10 * time.Minute

// maxViews bounds the memory of the last views.
const maxViews = 10000

// NewLog returns the log over st; now is time.Now when nil.
func NewLog(st LogStore, now func() time.Time) *Log {
	if now == nil {
		now = time.Now
	}
	return &Log{st: st, now: now, known: map[string]bool{}, views: map[string]time.Time{}}
}

// logPrefix starts the keys of the records of one account. The separator
// cannot occur in an account key.
func logPrefix(key string) string { return key + "\x00" }

// Record writes one entry for the account key; a zero time is now.
func (l *Log) Record(key string, e LogEntry) error { return l.RecordAll([]string{key}, e) }

// RecordAll writes the entry for every account key, all of them or none.
func (l *Log) RecordAll(keys []string, e LogEntry) error {
	if l == nil || len(keys) == 0 {
		return nil
	}
	if e.Action == "" || e.Purpose == "" || slices.ContainsFunc(keys, func(k string) bool { return k == "" || strings.ContainsRune(k, 0) }) {
		return fmt.Errorf("%w: log entry", ErrInvalid)
	}
	if e.Time.IsZero() {
		e.Time = l.now()
	}
	e.Time = e.Time.UTC()
	recs := make([]keyed, 0, len(keys))
	for _, k := range keys {
		if e.Action != ActView || !l.viewedRecently(k, &e) {
			recs = append(recs, keyed{k, e})
		}
	}
	if len(recs) == 0 {
		return nil
	}
	if err := l.add(recs); err != nil {
		return err
	}
	if e.Action == ActView {
		for i := range recs {
			l.noteView(recs[i].key, &e)
		}
	}
	l.markKnown(keys...)
	return nil
}

// entryKey is the key of an entry: the account, the time and a random
// suffix, so entries of one moment do not replace each other.
func entryKey(key string, t time.Time) (string, error) {
	var suffix [4]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return "", fmt.Errorf("privacy: log: %w", err)
	}
	return fmt.Sprintf("%s%020d\x00%s", logPrefix(key), t.UnixNano(), hex.EncodeToString(suffix[:])), nil
}

// Prune deletes the entries older than before (RetentionCut) and returns
// how many; the chain keeps a checkpoint in their place (SPEC §42.4). An
// account whose entries are all gone is collected again when it appears in
// a copy.
func (l *Log) Prune(before time.Time) (int, error) {
	if l == nil {
		return 0, nil
	}
	n := 0
	err := l.st.DataUpdate(func(tx *store.Tx) error {
		n = 0
		w, err := l.open(tx)
		if err != nil {
			return err
		}
		last, err := w.Cut(before)
		if err != nil {
			return err
		}
		if last > 0 {
			if n, err = deleteUpTo(tx, last); err != nil {
				return err
			}
		}
		return w.Close()
	})
	if err != nil || n == 0 {
		return 0, err
	}
	l.mu.Lock()
	l.known = map[string]bool{}
	l.mu.Unlock()
	return n, nil
}

// Accounts returns the account keys the log has entries of; the value is
// true for an account with an entry other than the automatic collection:
// an action of a person or of the system with its data (SPEC §32.3). A
// name no account is known for (NameKey) is not one of them.
func (l *Log) Accounts() (map[string]bool, error) {
	out := map[string]bool{}
	if l == nil {
		return out, nil
	}
	err := l.st.ForEach(store.BucketPrivacyLog, func(k string, v []byte) error {
		i := strings.IndexByte(k, 0)
		if i <= 0 {
			return fmt.Errorf("privacy: log: %w", store.ErrCorrupted)
		}
		key := k[:i]
		if IsNameKey(key) {
			return nil
		}
		var e LogEntry
		if err := json.Unmarshal(v, &e); err != nil {
			return fmt.Errorf("privacy: log: %w", store.ErrCorrupted)
		}
		out[key] = out[key] || e.Action != ActCollect
		return nil
	})
	return out, err
}

// ForgetCollected deletes the entries of the accounts in keys whose only
// entries are the automatic collection: accounts without traces that
// left the copies (SPEC §32.3). An account with any other entry keeps
// its log. It returns how many accounts lost their entries.
func (l *Log) ForgetCollected(keys []string) (int, error) {
	if l == nil {
		return 0, nil
	}
	collected := make([]string, 0, len(keys))
	for _, key := range keys {
		if key == "" || strings.ContainsRune(key, 0) {
			continue
		}
		has, err := l.st.HasPrefix(store.BucketPrivacyLog, logPrefix(key))
		if err != nil {
			return 0, err
		}
		if has {
			collected = append(collected, key)
		}
	}
	if len(collected) == 0 {
		return 0, nil
	}
	gone, err := l.forget(collected)
	if err != nil {
		return 0, err
	}
	l.mu.Lock()
	for _, k := range gone {
		delete(l.known, k)
	}
	l.mu.Unlock()
	return len(gone), nil
}

// viewID names a view of the data of key by an employee: what was looked
// at is a part of it, so one view never hides another (SPEC §27.6).
func viewID(key string, e *LogEntry) string {
	id := append([]string{key, e.By, e.Role, e.Purpose}, e.What...)
	if e.Request != nil {
		id = append(id, e.Request.ID)
	}
	return strings.Join(id, "\x00")
}

// viewedRecently reports whether the same employee viewed the same data of
// key within ViewWindow before e.
func (l *Log) viewedRecently(key string, e *LogEntry) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	last, ok := l.views[viewID(key, e)]
	return ok && e.Time.Sub(last) >= 0 && e.Time.Sub(last) < ViewWindow
}

// noteView remembers a view once its entry is written.
func (l *Log) noteView(key string, e *LogEntry) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.views) >= maxViews {
		for k, t := range l.views {
			if e.Time.Sub(t) >= ViewWindow {
				delete(l.views, k)
			}
		}
		if len(l.views) >= maxViews {
			clear(l.views)
		}
	}
	l.views[viewID(key, e)] = e.Time
}

func (l *Log) isKnown(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.known[key]
}

func (l *Log) markKnown(keys ...string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range keys {
		l.known[k] = true
	}
}

// Collect records the collection of the data of every account in keys
// that has no entry yet: its first appearance (SPEC §27.6). The entries
// are written in one transaction; it returns how many.
func (l *Log) Collect(keys []string, what string) (int, error) {
	if l == nil {
		return 0, nil
	}
	e := LogEntry{Time: l.now().UTC(), Action: ActCollect, What: []string{what}, Purpose: PurposeRecords}
	var recs []keyed
	var added []string
	seen := map[string]bool{}
	for _, k := range keys {
		if k == "" || strings.ContainsRune(k, 0) || seen[k] || l.isKnown(k) {
			continue
		}
		seen[k] = true
		has, err := l.st.HasPrefix(store.BucketPrivacyLog, logPrefix(k))
		if err != nil {
			return 0, err
		}
		if has {
			l.markKnown(k)
			continue
		}
		recs = append(recs, keyed{k, e})
		added = append(added, k)
	}
	if len(recs) == 0 {
		return 0, nil
	}
	if err := l.add(recs); err != nil {
		return 0, err
	}
	l.markKnown(added...)
	return len(added), nil
}

// entries returns every entry of the account, oldest first.
func (l *Log) entries(key string) ([]LogEntry, error) {
	var out []LogEntry
	err := l.st.ForEachPrefix(store.BucketPrivacyLog, logPrefix(key), func(_ string, raw []byte) error {
		var e LogEntry
		if err := json.Unmarshal(raw, &e); err != nil {
			return fmt.Errorf("privacy: log: %w", store.ErrCorrupted)
		}
		out = append(out, e)
		return nil
	})
	return out, err
}

// Entries returns the entries of the account, newest first.
func (l *Log) Entries(key string) ([]LogEntry, error) {
	if l == nil || key == "" {
		return nil, nil
	}
	out, err := l.entries(key)
	slices.Reverse(out)
	return out, err
}

// Changes returns the changes, deletions and restrictions made to the data
// of the account since a time, newest first (SPEC §27.11).
func (l *Log) Changes(key string, since time.Time) ([]LogEntry, error) {
	all, err := l.Entries(key)
	var out []LogEntry
	for _, e := range all {
		if !e.Time.Before(since) && slices.Contains(changeActions, e.Action) {
			out = append(out, e)
		}
	}
	return out, err
}

// Has reports whether the log holds any entry of the account.
func (l *Log) Has(key string) (bool, error) {
	if l == nil {
		return false, nil
	}
	if l.isKnown(key) {
		return true, nil
	}
	has, err := l.st.HasPrefix(store.BucketPrivacyLog, logPrefix(key))
	if has {
		l.markKnown(key)
	}
	return has, err
}

// RoleAPI is the role of a client of the API (a token, aldapctl).
const RoleAPI = "api"

// Actor is who acts: the account of the administrator with the role, or
// the token of the API.
type Actor struct {
	By   string
	Role string
	// IP is the address of the call; "" on the IPC socket.
	IP string
}

type actorKey struct{}

// WithActor returns ctx that carries the actor of a call.
func WithActor(ctx context.Context, a Actor) context.Context {
	return context.WithValue(ctx, actorKey{}, a)
}

// ActorOf returns the actor of a call; the zero Actor is the system.
func ActorOf(ctx context.Context) Actor {
	a, _ := ctx.Value(actorKey{}).(Actor) //nolint:errcheck // absent: the system
	return a
}
