package chain

// This file: the file of the seals (SPEC §42.4, §43.6). A line holds the
// time and the end of the chain of every log: its name, the number and the
// hash of the last link and the term its records were kept for then. The
// lines of a former version hold the day, the number and the hash of the
// log of actions with personal data alone. Lines are only added: nothing
// here takes one out or changes it.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
)

// SealsFile is the name of the file in the directory of the seals.
const SealsFile = "aldap-privacy-log.seals"

// Names of the logs in a seal.
const (
	// LogActions is the log of actions with personal data.
	LogActions = "actions"
	// LogDirectory is the history of the own directory, a part of it.
	LogDirectory = "directory"
	// LogSignins is the sign-in history.
	LogSignins = "signin_history"
	// LogValues is the log of values of the settings, LogCardValues that
	// of the people of the own directory.
	LogValues     = "values"
	LogCardValues = "card_values"
	// LogEvents starts the name of a file of events: the hash of its path
	// follows, for a file at another path has a chain of its own.
	LogEvents = "events"
)

// maxSeals bounds the size of the file that is read: more than ten years
// of a line an hour.
const maxSeals = 64 << 20

// ErrSeals tells that the file of the seals cannot be used.
var ErrSeals = errors.New("the file of the seals cannot be used")

// End is the end of the chain of a log in a seal.
type End struct {
	Log string
	// First is the number of the first link there; 0 for a log whose term
	// never changes.
	First uint64
	Head
	// Term is the term the records of the log were kept for: days, or the
	// number and the size of the files of events; "" for a fixed term.
	Term string
}

// SealLine is one line of the file.
type SealLine struct {
	// When is the time as the line writes it; the day in a line of a
	// former version.
	When string
	Ends []End
	// at is the time When says; since is when the seal was there at the
	// latest: a later seal or the clock tells when at does not.
	at, since time.Time
}

// ahead reports a seal whose own time is later than it can be. A line of a
// former version has the day only; a small step of the clock is forgiven.
func (s *SealLine) ahead() bool {
	if len(s.When) == len(time.DateOnly) {
		return s.at.After(s.since)
	}
	return s.at.After(s.since.Add(clockStep))
}

// clockStep is how far a clock may be set back between two seals.
const clockStep = time.Hour

// NewSeal is the seal made at the time at.
func NewSeal(at time.Time, ends []End) SealLine {
	at = at.UTC().Truncate(time.Second)
	return SealLine{When: at.Format(time.RFC3339), Ends: ends, at: at, since: at}
}

// String is the line of the seal.
func (s *SealLine) String() string {
	if len(s.When) == len(time.DateOnly) && len(s.Ends) == 1 {
		return fmt.Sprintf("%s %d %x", s.When, s.Ends[0].N, s.Ends[0].Hash)
	}
	var b strings.Builder
	b.WriteString(s.When)
	for i := range s.Ends {
		e := &s.Ends[i]
		b.WriteString(" " + e.Log + ":")
		if e.First > 0 {
			fmt.Fprintf(&b, "%d-", e.First)
		}
		fmt.Fprintf(&b, "%d:%x", e.N, e.Hash)
		if e.Term != "" {
			b.WriteString(":" + e.Term)
		}
	}
	return b.String()
}

// Seals is the file of the seals, open for one more line.
type Seals struct {
	// Seals are the seals of the file, in its order.
	Seals []SealLine
	// Bad is the first line that is no seal, or one whose date is ahead;
	// nil when all are right.
	Bad *Mismatch

	lines *Lines
}

// ReadSeals reads the seals of dir at the time now; without the file there
// are none.
func ReadSeals(dir string, now time.Time) (*Seals, error) {
	s, err := openSeals(dir, SealsFile, now, false)
	if errors.Is(err, os.ErrNotExist) {
		return &Seals{}, nil
	}
	return s, err
}

// ReadSealsFile reads a copy of the file of the seals.
func ReadSealsFile(dir, name string, now time.Time) (*Seals, error) {
	return openSeals(dir, name, now, false)
}

// OpenSeals reads the seals of dir and keeps the file open for Add; the
// file is created when it is not there, the directory is not.
func OpenSeals(dir string, now time.Time) (*Seals, error) {
	return openSeals(dir, SealsFile, now, true)
}

func openSeals(dir, name string, now time.Time, create bool) (*Seals, error) {
	s := &Seals{}
	var damaged *Mismatch
	day, last := "", ""
	lines, err := OpenLines(dir, name, maxSeals, create, func(line string) {
		p, ok := parseSeal(line)
		if ok && len(p.When) == len(time.DateOnly) {
			ok = p.When > day
			day = max(day, p.When)
		}
		if !ok {
			if damaged == nil {
				damaged = &Mismatch{Reason: Damaged, Date: last}
			}
			return
		}
		last = p.When
		s.Seals = append(s.Seals, p)
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSeals, err)
	}
	s.Bad = damaged
	if ahead := s.order(now); s.Bad == nil {
		s.Bad = ahead
	}
	s.lines = lines
	return s, nil
}

// order finds when each seal was there at the latest and returns the first
// one whose own time is later than that: later than now or than a seal
// after it. A clock that was ahead makes such seals, and so does whoever
// wants the seals of the days to come to count as written.
func (s *Seals) order(now time.Time) *Mismatch {
	var bad *Mismatch
	latest := now
	for i := range slices.Backward(s.Seals) {
		p := &s.Seals[i]
		if p.at.Before(latest) {
			latest = p.at
		}
		if p.since = latest; p.ahead() {
			bad = &Mismatch{Reason: Ahead, Date: p.When}
		}
	}
	return bad
}

// parseSeal reads a line of the file.
func parseSeal(line string) (SealLine, bool) {
	part := strings.Split(line, " ")
	if at, err := time.Parse(time.DateOnly, part[0]); err == nil {
		if len(part) != 3 {
			return SealLine{}, false
		}
		head, ok := parseHead(part[1], part[2])
		return SealLine{When: part[0], at: at, Ends: []End{{Log: LogActions, Head: head}}}, ok
	}
	at, err := time.Parse(time.RFC3339, part[0])
	if err != nil || at.UTC().Format(time.RFC3339) != part[0] || len(part) < 2 {
		return SealLine{}, false
	}
	s := SealLine{When: part[0], at: at}
	for _, p := range part[1:] {
		f := strings.Split(p, ":")
		if len(f) != 3 && len(f) != 4 || f[0] == "" || slices.ContainsFunc(s.Ends, func(e End) bool { return e.Log == f[0] }) {
			return SealLine{}, false
		}
		first, last, two := strings.Cut(f[1], "-")
		if !two {
			first, last = "", f[1]
		}
		head, ok := parseHead(last, f[2])
		if !ok {
			return SealLine{}, false
		}
		e := End{Log: f[0], Head: head}
		if two {
			// The first link follows the last one when all are gone.
			n, err := strconv.ParseUint(first, 10, 64)
			if err != nil || n == 0 || n > head.N+1 {
				return SealLine{}, false
			}
			e.First = n
		}
		if len(f) == 4 {
			e.Term = f[3]
		}
		s.Ends = append(s.Ends, e)
	}
	return s, true
}

func parseHead(number, sum string) (Head, bool) {
	n, err := strconv.ParseUint(number, 10, 64)
	if err != nil || n == 0 {
		return Head{}, false
	}
	hash, err := hex.DecodeString(sum)
	if err != nil || len(hash) != sha256.Size {
		return Head{}, false
	}
	return Head{N: n, Hash: hash}, true
}

// Last is the newest seal whose date is not ahead; nil without any.
func (s *Seals) Last() *SealLine {
	for i := range slices.Backward(s.Seals) {
		if p := &s.Seals[i]; !p.ahead() {
			return p
		}
	}
	return nil
}

// End is the end of the log in the line; nil when it has none.
func (s *SealLine) End(log string) *End {
	for i := range s.Ends {
		if s.Ends[i].Log == log {
			return &s.Ends[i]
		}
	}
	return nil
}

// Points are the ends of the log in the seals.
func (s *Seals) Points(log string) []Point {
	var out []Point
	for i := range s.Seals {
		if e := s.Seals[i].End(log); e != nil {
			out = append(out, Point{Day: s.Seals[i].When, At: s.Seals[i].since, Head: e.Head})
		}
	}
	return out
}

// Kept is the number of the first link the log had when it was sealed for
// the first time; 0 without a seal of it.
func (s *Seals) Kept(log string) uint64 {
	for i := range s.Seals {
		if e := s.Seals[i].End(log); e != nil {
			return max(e.First, 1)
		}
	}
	return 0
}

// Logs lists the names in the seals that start with prefix.
func (s *Seals) Logs(prefix string) []string {
	var out []string
	for i := range s.Seals {
		for j := range s.Seals[i].Ends {
			if name := s.Seals[i].Ends[j].Log; strings.HasPrefix(name, prefix) && !slices.Contains(out, name) {
				out = append(out, name)
			}
		}
	}
	return out
}

// Terms are the terms of the log in the seals, without the repeated ones.
func (s *Seals) Terms(log string) []string {
	var out []string
	for i := range s.Seals {
		if e := s.Seals[i].End(log); e != nil && e.Term != "" && !slices.Contains(out, e.Term) {
			out = append(out, e.Term)
		}
	}
	return out
}

// Lawful is the time the records of a log kept for a number of days may be
// deleted up to: by the term in force, days, and by every term the seals
// have, each until the next seal. A log kept for 0 days keeps nothing.
func (s *Seals) Lawful(log string, now time.Time, days int) time.Time {
	out := now.AddDate(0, 0, -days)
	was := -1
	until := func(at time.Time) {
		if was >= 0 {
			if t := at.AddDate(0, 0, -was); t.After(out) {
				out = t
			}
		}
	}
	for i := range s.Seals {
		e := s.Seals[i].End(log)
		if e == nil {
			continue
		}
		until(s.Seals[i].since)
		if n, err := strconv.Atoi(e.Term); err == nil && n >= 0 {
			was = n
		} else {
			was = -1
		}
	}
	until(now)
	return out
}

// Has reports whether the file has the line of the seal p.
func (s *Seals) Has(p *SealLine) bool {
	line := p.String()
	return slices.ContainsFunc(s.Seals, func(q SealLine) bool { return q.When == p.When && q.String() == line })
}

// ParseSeal reads the line of a seal kept elsewhere.
func ParseSeal(line string) (*SealLine, bool) {
	p, ok := parseSeal(line)
	p.since = p.at
	return &p, ok
}

// Add writes one more seal and makes sure that it is on the disk.
func (s *Seals) Add(p SealLine) error {
	if err := s.lines.Add(p.String() + "\n"); err != nil {
		return fmt.Errorf("%w: %w", ErrSeals, err)
	}
	s.Seals = append(s.Seals, p)
	return nil
}

// Close closes the file.
func (s *Seals) Close() error {
	if err := s.lines.Close(); err != nil {
		return fmt.Errorf("%w: %w", ErrSeals, err)
	}
	return nil
}
