package dirstate

// This file: the list of ended accesses (SPEC §42.12). It lies outside the
// store and its backups and says which accounts were deleted, disabled or
// blocked and since when, and when an access ends, so that a store restored
// from an older backup
// does not let them in again. Lines are only added. A line holds a number,
// a time, what happened, the record key of the account and a MAC under the
// key of the store: no name and no data of the person.

import (
	"crypto/hmac"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"aldap/internal/chain"
)

// EndListFile is the name of the list in privacy.seal_dir.
const EndListFile = "aldap-ended-access.list"

// maxEndList bounds the size of the file that is read: about half a
// million lines.
const maxEndList = 64 << 20

// What a line says of an account.
const (
	// EndBegun is the first line of a file; it names the store.
	EndBegun = "begun"
	// EndDeleted: marked for deletion in the own directory at the time of
	// the line; EndRestored takes it back.
	EndDeleted  = "deleted"
	EndRestored = "restored"
	// EndErased: gone from the own directory without a mark.
	EndErased = "erased"
	// EndDisabled: disabled in the own directory; EndEnabled takes it back.
	EndDisabled = "disabled"
	EndEnabled  = "enabled"
	// EndDate: the own directory ends the access at the time of the line;
	// without one it no longer ends.
	EndDate = "ends"
	// EndBlocked: blocked in Insigno, with the end of the block when it
	// has one; EndUnblocked takes it back.
	EndBlocked   = "blocked"
	EndUnblocked = "unblocked"
)

// endMAC labels the MAC of a line.
const endMAC = "ended-access"

// ErrEndList tells that the list cannot be used.
var ErrEndList = errors.New("the list of deleted and blocked people cannot be used")

// EndLine is one line of the list.
type EndLine struct {
	N    uint64
	At   time.Time
	What string
	Key  string
	// Until is the end of a block or of the access; zero: none.
	Until time.Time
}

// text is the line without its MAC.
func (l *EndLine) text() string {
	until := "-"
	if !l.Until.IsZero() {
		until = l.Until.UTC().Format(time.RFC3339)
	}
	return fmt.Sprintf("%d %s %s %s %s", l.N, l.At.UTC().Format(time.RFC3339), l.What, l.Key, until)
}

// parseEndLine reads a line and its MAC.
func parseEndLine(s string) (l EndLine, mac []byte, ok bool) {
	part := strings.Split(s, " ")
	if len(part) != 6 {
		return EndLine{}, nil, false
	}
	n, err := strconv.ParseUint(part[0], 10, 64)
	if err != nil || n == 0 {
		return EndLine{}, nil, false
	}
	l = EndLine{N: n, What: part[2], Key: part[3]}
	switch l.What {
	case EndBegun, EndDeleted, EndRestored, EndErased, EndDisabled, EndEnabled, EndDate, EndBlocked, EndUnblocked:
	default:
		return EndLine{}, nil, false
	}
	if l.At, err = time.Parse(time.RFC3339, part[1]); err != nil {
		return EndLine{}, nil, false
	}
	if part[4] != "-" {
		if l.Until, err = time.Parse(time.RFC3339, part[4]); err != nil {
			return EndLine{}, nil, false
		}
	}
	if _, err := hex.DecodeString(l.Key); err != nil || l.Key == "" {
		return EndLine{}, nil, false
	}
	mac, err = hex.DecodeString(part[5])
	return l, mac, err == nil && s == l.text()+" "+part[5]
}

// End is what the list says of an account as a whole.
type End struct {
	// N is the number of the last line of the account.
	N uint64
	// Deleted is when the account was marked for deletion, Erased when it
	// left the own directory without a mark; zero: neither.
	Deleted, Erased time.Time
	// Disabled is set with the time of the disable, DisabledAt.
	Disabled   bool
	DisabledAt time.Time
	// Expires is when the own directory ends the access; zero: never.
	Expires time.Time
	// Blocked is when the block was entered, Until its end (zero: none).
	Blocked, Until time.Time
}

// BlockedAt reports whether the block of the list holds at t.
func (e *End) BlockedAt(t time.Time) bool {
	return !e.Blocked.IsZero() && (e.Until.IsZero() || t.Before(e.Until))
}

// Closed is when the access of an account erased without a mark ended, as
// far as the list knows: at its disable, at its end date, else at the
// erasure. The term of its data is counted from there.
func (e *End) Closed() time.Time {
	at := e.Erased
	for _, t := range []time.Time{e.DisabledAt, e.Expires} {
		if !t.IsZero() && t.Before(at) {
			at = t
		}
	}
	return at
}

func (e *End) add(l *EndLine) {
	e.N = l.N
	switch l.What {
	case EndDeleted:
		e.Deleted = l.At
	case EndErased:
		e.Erased = l.At
	case EndRestored:
		e.Deleted, e.Erased = time.Time{}, time.Time{}
	case EndDisabled:
		e.Disabled, e.DisabledAt = true, l.At
	case EndEnabled:
		e.Disabled, e.DisabledAt = false, time.Time{}
	case EndDate:
		e.Expires = l.Until
	case EndBlocked:
		e.Blocked, e.Until = l.At, l.Until
	case EndUnblocked:
		e.Blocked, e.Until = time.Time{}, time.Time{}
	}
}

// EndList is the list as read, open for more lines.
type EndList struct {
	// Ends are the accounts of the list by their record keys.
	Ends map[string]End
	// Last is the number of the last line.
	Last uint64
	// Bad counts the lines this store did not write.
	Bad int

	macs  map[uint64]string // of the lines, by their numbers
	lines *chain.Lines
	mac   MACFunc
}

// EndMark names a line of one list: the lines of two lists of a store may
// have the same number, not the same MAC.
type EndMark struct {
	N uint64 `json:"n"`
	// MAC is empty in a mark of a version that noted the number alone.
	MAC string `json:"mac,omitempty"`
}

// MACFunc is the MAC of the store (store.Store.MAC).
type MACFunc func(label string, parts ...[]byte) ([]byte, error)

// ReadEndList reads the list of dir. mac nil, while the store is locked:
// the lines are taken without their MAC. Without the file the error is
// os.ErrNotExist.
func ReadEndList(dir string, mac MACFunc) (*EndList, error) { return openEndList(dir, mac, false) }

// OpenEndList reads the list of dir and keeps the file open for Add; the
// file is created when it is not there, the directory is not.
func OpenEndList(dir string, mac MACFunc) (*EndList, error) { return openEndList(dir, mac, true) }

func openEndList(dir string, mac MACFunc, create bool) (*EndList, error) {
	l := &EndList{Ends: map[string]End{}, macs: map[uint64]string{}, mac: mac}
	var macErr error
	lines, err := chain.OpenLines(dir, EndListFile, maxEndList, create, func(s string) {
		line, sum, ok := parseEndLine(s)
		if ok && mac != nil {
			want, err := mac(endMAC, []byte(line.text()))
			if err != nil {
				macErr = err
			}
			ok = err == nil && hmac.Equal(want, sum)
		}
		if !ok || line.N <= l.Last {
			l.Bad++
			return
		}
		l.take(&line, sum)
	})
	if err == nil && macErr != nil {
		_ = lines.Close() //nolint:errcheck // the first error is the one to report
		err = macErr
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrEndList, err)
	}
	l.lines = lines
	return l, nil
}

func (l *EndList) take(line *EndLine, mac []byte) {
	l.Last, l.macs[line.N] = line.N, hex.EncodeToString(mac)
	if line.What == EndBegun {
		return
	}
	e := l.Ends[line.Key]
	e.add(line)
	l.Ends[line.Key] = e
}

// Add numbers the lines after the last one of the list and after floor,
// writes them and makes sure that they are on the disk.
func (l *EndList) Add(floor uint64, lines []EndLine) error {
	n := max(floor, l.Last)
	var b strings.Builder
	macs := make([][]byte, len(lines))
	for i := range lines {
		n++
		lines[i].N = n
		text := lines[i].text()
		sum, err := l.mac(endMAC, []byte(text))
		if err != nil {
			return err
		}
		macs[i] = sum
		b.WriteString(text + " " + hex.EncodeToString(sum) + "\n")
	}
	if err := l.lines.Add(b.String()); err != nil {
		return fmt.Errorf("%w: %w", ErrEndList, err)
	}
	for i := range lines {
		l.take(&lines[i], macs[i])
	}
	return nil
}

// Close closes the file.
func (l *EndList) Close() error {
	if err := l.lines.Close(); err != nil {
		return fmt.Errorf("%w: %w", ErrEndList, err)
	}
	return nil
}

// Mark is the mark of the last line.
func (l *EndList) Mark() EndMark { return EndMark{N: l.Last, MAC: l.macs[l.Last]} }

// Has reports whether the marked line is in this list. The zero mark, of a
// store that has seen no list, is in every one.
func (l *EndList) Has(m EndMark) bool {
	if m.MAC == "" {
		return l.Last >= m.N
	}
	return l.macs[m.N] == m.MAC
}

// After lists the accounts with a line after the marked one: what a store
// that knows the list up to there has not seen. Without that line it is
// another list, of which the store has seen nothing.
func (l *EndList) After(m EndMark) map[string]End {
	if !l.Has(m) {
		return l.Ends
	}
	out := map[string]End{}
	for k, e := range l.Ends {
		if e.N > m.N {
			out[k] = e
		}
	}
	return out
}

// Now is what the store says of an account at one moment.
type Now struct {
	// Known: the own directory has the account, or had it (Gone); of an
	// account it does not know nothing is written but the block.
	Known bool
	// Gone: the account was erased from the own directory.
	Gone     bool
	Deleted  time.Time
	Disabled bool
	// Expires is the end date of the access; zero: none.
	Expires time.Time
	// Blocked is when the block was entered; zero: none holds.
	Blocked, Until time.Time
}

// Missing returns the lines the list needs to say what the store says now.
func (l *EndList) Missing(now time.Time, accounts map[string]Now) []EndLine {
	var out []EndLine
	at := now.UTC().Truncate(time.Second)
	add := func(key, what string, when, until time.Time) {
		out = append(out, EndLine{At: when.UTC().Truncate(time.Second), What: what, Key: key, Until: until.UTC().Truncate(time.Second)})
	}
	keys := map[string]bool{}
	for k := range accounts {
		keys[k] = true
	}
	for k := range l.Ends {
		keys[k] = true
	}
	for _, key := range slices.Sorted(maps.Keys(keys)) {
		n, e := accounts[key], l.Ends[key]
		if n.Known {
			missingEntry(&n, &e, at, func(what string, when time.Time) { add(key, what, when, time.Time{}) })
			if ends := n.Expires.UTC().Truncate(time.Second); !n.Gone && !ends.Equal(e.Expires) {
				add(key, EndDate, at, ends)
			}
		}
		until := n.Until.UTC().Truncate(time.Second)
		switch {
		case !n.Blocked.IsZero() && (!e.BlockedAt(now) || !e.Until.Equal(until)):
			add(key, EndBlocked, n.Blocked, until)
		case n.Blocked.IsZero() && e.BlockedAt(now):
			add(key, EndUnblocked, at, time.Time{})
		}
	}
	return out
}

// missingEntry is Missing for the entry of the own directory.
func missingEntry(n *Now, e *End, at time.Time, add func(what string, when time.Time)) {
	if n.Gone {
		if e.Deleted.IsZero() && e.Erased.IsZero() {
			add(EndErased, at)
		}
		return
	}
	if marked := n.Deleted.UTC().Truncate(time.Second); !n.Deleted.IsZero() {
		if !e.Deleted.Equal(marked) {
			add(EndDeleted, marked)
		}
	} else if !e.Deleted.IsZero() || !e.Erased.IsZero() {
		add(EndRestored, at)
	}
	if n.Disabled && !e.Disabled {
		add(EndDisabled, at)
	}
	if !n.Disabled && e.Disabled {
		add(EndEnabled, at)
	}
}
