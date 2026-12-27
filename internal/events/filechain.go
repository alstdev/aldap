package events

// This file: the chain of the file of events (SPEC §43.6). Every line ends
// with the field chain: its number and the SHA-256 of the line before,
// without its end. So a line changed, taken out or put in no longer
// matches the lines after it, across rotations and restarts, and anybody
// can compute the chain anew. What the numbers do not tell is said by the
// line after it: how many records were lost, and from which record on the
// files are kept once a rotation deleted the oldest one.

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"aldap/internal/chain"
)

// lineLink is the field chain of a line.
type lineLink struct {
	// N is the number of the line, Prev the hash of the line before.
	N    uint64 `json:"n"`
	Prev string `json:"prev,omitempty"`
	// First is the number of the oldest line kept; it stands in the first
	// line of a file, after a rotation deleted an older one.
	First uint64 `json:"first,omitempty"`
	// Old is the number of the last line that was deleted because of its
	// age; it stands in the first line of a file.
	Old uint64 `json:"old,omitempty"`
	// Lost counts the records before this line that were not written.
	Lost uint64 `json:"lost,omitempty"`
}

// linkField starts the field chain of a line; it is the last field.
const linkField = `,"chain":`

// fileChain is the state of the chain of a FileSink; mu of the sink guards
// it, but for the counters.
type fileChain struct {
	// end is the number and the hash of the last line.
	end chain.Head
	// first is lineLink.First of the next line; 0: none. old is
	// lineLink.Old of the first line of the next file, begins tells that
	// the next line is one.
	first, old uint64
	begins     bool
	// tail tells that the last line has no end: its write broke off.
	tail bool
	// readers counts the checks that read the files, which are not rotated
	// meanwhile.
	readers int
	// lost counts the records lost since the last line, losses all of them.
	lost, losses atomic.Uint64
}

// PartialError reports a batch of which only the first records were
// written.
type PartialError struct {
	Written int
	Err     error
}

func (e *PartialError) Error() string { return e.Err.Error() }
func (e *PartialError) Unwrap() error { return e.Err }

// Lost counts n records that never reach the file; the next line names
// them.
func (c *fileChain) Lost(n int) {
	if n > 0 {
		c.lost.Add(uint64(n))
		c.losses.Add(uint64(n))
	}
}

// Losses counts the records lost since the file was opened.
func (c *fileChain) Losses() uint64 { return c.losses.Load() }

// line is the line of the record raw with its link.
func (c *fileChain) line(raw []byte) []byte {
	l := lineLink{N: c.end.N + 1, Prev: hex.EncodeToString(c.end.Hash), First: c.first, Lost: c.lost.Load()}
	if c.begins {
		l.Old = c.old
	}
	link, err := json.Marshal(l)
	if err != nil {
		return nil // unreachable: numbers and a string
	}
	out := make([]byte, 0, len(raw)+len(linkField)+len(link)+3)
	if c.tail {
		out = append(out, '\n')
	}
	out = append(out, bytes.TrimSuffix(raw, []byte("}"))...)
	out = append(append(out, linkField...), link...)
	return append(out, '}', '\n')
}

// written notes that line is in the file.
func (c *fileChain) written(line []byte) {
	line = bytes.TrimPrefix(bytes.TrimSuffix(line, []byte("\n")), []byte("\n"))
	if l, ok := linkOf(line); ok && l.Lost > 0 {
		c.lost.Add(-l.Lost)
	}
	sum := sha256.Sum256(line)
	c.end = chain.Head{N: c.end.N + 1, Hash: sum[:]}
	c.first, c.tail, c.begins = 0, false, false
}

// linkOf reads the link of a line; false: the line has none.
func linkOf(line []byte) (lineLink, bool) {
	var l lineLink
	i := bytes.LastIndex(line, []byte(linkField+"{"))
	if i < 0 || !bytes.HasSuffix(line, []byte("}}")) || json.Unmarshal(line[i+len(linkField):len(line)-1], &l) != nil {
		return lineLink{}, false
	}
	return l, l.N > 0
}

// resume finds the end of the chain of a file that is there: in the file,
// or in the last rotated one when the file has none of its lines yet.
func (s *FileSink) resume() error {
	if err := s.finishRotation(); err != nil {
		return err
	}
	head, tail, err := chainOf(s.Path)
	if err != nil {
		return fmt.Errorf("events: %s: %w", s.Path, err)
	}
	if s.day, _, err = firstDay(s.Path); err != nil {
		return fmt.Errorf("events: %s: %w", s.Path, err)
	}
	if tail {
		// The record of that line is lost.
		s.tail = true
		s.Lost(1)
	}
	if head.N > 0 {
		s.end = head
		l, _, err := firstLink(s.Path)
		if err != nil {
			return fmt.Errorf("events: %s: %w", s.Path, err)
		}
		s.old = l.Old
		return nil
	}
	if name := s.kept(1); name != "" {
		if s.end, _, err = chainOf(name); err != nil {
			return fmt.Errorf("events: %s: %w", name, err)
		}
		if l, ok, err := firstLink(name); err == nil && ok {
			s.old = l.Old
		}
	}
	return s.findFirst()
}

// finishRotation removes the file when its compressed copy is there
// already: the core ended between the two steps of a rotation.
func (s *FileSink) finishRotation() error {
	name := s.kept(1)
	if s.size == 0 || !strings.HasSuffix(name, ".gz") {
		return nil
	}
	a, ok, err := firstLink(s.Path)
	if err != nil || !ok {
		return err
	}
	if b, ok, err := firstLink(name); err != nil || !ok || a.N != b.N {
		return nil //nolint:nilerr // a copy that does not open is none
	}
	now, _, err := chainOf(s.Path)
	if err != nil {
		return fmt.Errorf("events: %s: %w", s.Path, err)
	}
	if kept, _, err := chainOf(name); err != nil || kept.N != now.N || !bytes.Equal(kept.Hash, now.Hash) {
		return nil //nolint:nilerr // see above
	}
	closeQuietly(s.f)
	s.f = nil
	if err := os.Remove(s.Path); err != nil {
		return fmt.Errorf("events: rotate: %w", err)
	}
	return s.open()
}

// chainOf is the last line of a file with a link; tail tells that the last
// line of the file has no end.
func chainOf(name string) (head chain.Head, tail bool, err error) {
	var last []byte
	tail, err = eachLine(name, -1, func(line []byte) error {
		if l, ok := linkOf(line); ok {
			head.N, last = l.N, append(last[:0], line...)
		}
		return nil
	})
	if head.N > 0 {
		sum := sha256.Sum256(last)
		head.Hash = sum[:]
	}
	return head, tail, err
}

// each gives the rotated files there to fn, the newest first. A rotation
// that broke off leaves a number out.
func (s *FileSink) each(fn func(name string) error) error {
	for i := 1; ; i++ {
		name := s.kept(i)
		if name == "" {
			if i > s.MaxFiles {
				return nil
			}
			continue
		}
		if err := fn(name); err != nil {
			return err
		}
	}
}

// findFirst finds the number of the oldest line kept, for the first line
// of a new file.
func (s *FileSink) findFirst() error {
	last := ""
	for i := s.MaxFiles; i >= 1 && last == ""; i-- {
		last = s.kept(i)
	}
	s.first, s.begins = 0, true
	if last == "" {
		if s.old > 0 {
			// Every older file went because of its age.
			s.first = s.end.N + 1
		}
		return nil
	}
	l, ok, err := firstLink(last)
	if err != nil {
		return fmt.Errorf("events: %s: %w", last, err)
	}
	if ok && l.N > 1 {
		s.first = l.N
	}
	return nil
}

// firstLink is the first link of a file; false: it has none.
func firstLink(name string) (lineLink, bool, error) {
	var l lineLink
	ok := false
	_, err := eachLine(name, -1, func(line []byte) error {
		if l, ok = linkOf(line); ok {
			return errStop
		}
		return nil
	})
	if errors.Is(err, errStop) {
		err = nil
	}
	return l, ok, err
}

var errStop = errors.New("stop")

// eachLine gives every whole line of a file, compressed when its name says
// so, to fn, without its end; tail tells that the last one has none. size
// bounds what is read of the file (-1: all of it).
func eachLine(name string, size int64, fn func(line []byte) error) (tail bool, err error) {
	f, err := os.Open(name) //nolint:gosec // G304: a file of events of the configuration, or one the administrator names
	if err != nil {
		return false, err
	}
	defer closeQuietly(f)
	var in io.Reader = f
	if size >= 0 {
		in = io.LimitReader(f, size)
	}
	if strings.HasSuffix(name, ".gz") {
		gz, err := gzip.NewReader(in)
		if err != nil {
			return false, err
		}
		in = gz
	}
	r := bufio.NewReaderSize(in, 1<<20)
	var long []byte
	for {
		part, err := r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			long = append(long, part...)
			continue
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return len(part)+len(long) > 0, nil
			}
			return false, err
		}
		line := part[:len(part)-1]
		if len(long) > 0 {
			long = append(long, line...)
			line = long
		}
		if err := fn(line); err != nil {
			return false, err
		}
		long = long[:0]
	}
}

// FileState is what a check of the files of events found.
type FileState struct {
	// Records counts the lines of the chain, First and Last are the
	// numbers of the first and the last; Older counts the lines written
	// before the chain began.
	Records     int
	First, Last uint64
	Older       int
	// Lost counts the records the file says were not written.
	Lost uint64
	// Compared tells that a seal of these lines was compared (CheckFiles).
	Compared bool
	// Unread is the first file that does not open or breaks off (Check).
	Unread string
	Bad    *chain.Mismatch
}

// fileCheck reads the lines of the files, the oldest first.
type fileCheck struct {
	// stopped reports that the check is to end; nil: never.
	stopped func() bool
	out     FileState
	head    *chain.Head
	// points are lists of the seals.
	points [][]chain.Point
	st     *chain.Stream
	// odd counts the lines without a link since the last one with a link.
	odd int
	// broken is the mismatch of a file that cannot be read.
	broken *chain.Mismatch
}

func (c *fileCheck) line(line []byte) error {
	if c.stopped != nil && c.stopped() {
		return chain.ErrStopped
	}
	l, ok := linkOf(line)
	if !ok {
		if c.st == nil {
			c.out.Older++
		} else {
			c.odd++
		}
		return nil
	}
	prev, err := hex.DecodeString(l.Prev)
	if err != nil {
		prev = []byte(l.Prev)
	}
	if c.st == nil {
		c.out.First = l.N
		start := chain.Head{N: l.N - 1}
		if l.N > 1 {
			start.Hash = prev
		}
		c.st = chain.NewStream(start, c.head)
		for _, p := range c.points {
			c.st.Compare(p)
		}
		if l.N > 1 && (c.out.Older > 1 || c.out.Older == 1 && l.Lost == 0) {
			// A file that begins after the chain did has no older lines.
			c.st.Fail(&chain.Mismatch{Reason: chain.Extra, Number: l.N})
		}
	}
	// One line whose write broke off is a lost record, and the next line
	// says so; any other line without a link was put there.
	if c.odd > 1 || c.odd == 1 && l.Lost == 0 {
		c.st.Fail(&chain.Mismatch{Reason: chain.Extra, Number: c.st.Last() + 1})
	}
	c.odd = 0
	sum := sha256.Sum256(line)
	c.st.Add(l.N, prev, sum[:])
	c.out.Records++
	c.out.Lost += l.Lost
	return nil
}

func (c *fileCheck) end() {
	if c.st == nil {
		return
	}
	if c.odd > 0 {
		c.st.Fail(&chain.Mismatch{Reason: chain.Extra, Number: c.st.Last() + 1})
	}
	c.out.Last = c.st.Last()
}

// SealName is the name of the chain of the file in the seals: another file
// has another chain.
func (s *FileSink) SealName() string {
	path := s.Path
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	sum := sha256.Sum256([]byte(path))
	return chain.LogEvents + "." + hex.EncodeToString(sum[:8])
}

// End is the end of the chain for a seal, with the number and the size of
// the files that are kept.
func (s *FileSink) End() (head chain.Head, term string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.end, fileTerm(s.MaxFiles, s.MaxBytes, s.days != nil)
}

// fileTerm is what a seal says of the files that are kept: their number, the
// largest size in MB and a d with a file for every day.
func fileTerm(files int, limit int64, daily bool) string {
	t := fmt.Sprintf("%dx%d", files, limit>>20)
	if daily {
		t += "d"
	}
	return t
}

// unread notes the file name, which does not open or breaks off: what was in
// it is not known, and the lines after it cannot follow the ones before.
func (c *fileCheck) unread(name string) {
	if c.out.Unread != "" {
		return
	}
	c.out.Unread = name
	switch {
	case c.st == nil:
		c.broken = &chain.Mismatch{Reason: chain.Unreadable}
	case !c.st.Failed():
		c.broken = &chain.Mismatch{Reason: chain.Unreadable, Number: c.st.Last() + 1}
	}
}

// Check reads the files and compares them with the seals; nil: there are
// none to compare with. Records are written meanwhile, but no file is
// rotated. A file that cannot be read is a mismatch. When stopped reports
// true, it ends with chain.ErrStopped, its only error.
func (s *FileSink) Check(seals *chain.Seals, stopped func() bool) (FileState, error) {
	s.mu.Lock()
	s.readers++
	end, size, files, limit, daily := s.end, s.size, s.MaxFiles, s.MaxBytes, s.days != nil
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.readers--
		s.mu.Unlock()
	}()
	c := &fileCheck{head: &end, stopped: stopped}
	if seals != nil {
		c.points = [][]chain.Point{seals.Points(s.SealName())}
	}
	// A file that does not open here does not below either.
	now, there, _ := firstLink(s.Path) //nolint:errcheck // see above
	from := uint64(1)
	if there && now.First > 0 {
		from = now.First
	}
	names := s.since(from, now.N)
	sizes, firsts := make([]int64, len(names)), make([]int64, len(names))
	// dates are the days of the first and the last line of every file.
	dates := make([][2]string, len(names))
	for i, name := range names {
		most := int64(-1)
		if name == s.Path {
			most = size
		}
		if _, err := eachLine(name, most, func(line []byte) error {
			if sizes[i] == 0 {
				firsts[i], dates[i][0] = int64(len(line))+1, lineDay(line)
			}
			dates[i][1] = lineDay(line)
			sizes[i] += int64(len(line)) + 1
			return c.line(line)
		}); errors.Is(err, chain.ErrStopped) {
			return FileState{}, err
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			c.unread(name)
		}
	}
	c.end()
	switch {
	case c.st == nil && end.N > 0:
		c.out.Bad = &chain.Mismatch{Reason: chain.Missing, Number: from, To: end.N}
	case c.st == nil:
	default:
		if c.out.First > from {
			c.st.Fail(&chain.Mismatch{Reason: chain.Missing, Number: from, To: c.out.First - 1})
		}
		c.out.Bad = c.st.End()
		if c.out.Bad == nil && seals != nil && from > 1 && now.Old < from-1 && !fullFiles(sizes, firsts, dates, append(seals.Terms(s.SealName()), fileTerm(files, limit, daily))) {
			c.out.Bad = &chain.Mismatch{Reason: chain.Early, Number: 1, To: from - 1}
		}
	}
	c.out.Bad = chain.First(c.broken, c.out.Bad)
	return c.out, nil
}

// since lists the files that hold the lines from the number from on, the
// oldest first, the current one last; low is the first number of that one,
// 0 without any. A file that does not open is listed unless the later ones
// have all of these lines.
func (s *FileSink) since(from, low uint64) []string {
	names := []string{s.Path}
	_ = s.each(func(name string) error { //nolint:errcheck // fn returns none
		l, ok, err := firstLink(name)
		// A file older than the oldest one of the last rotation stayed
		// when events.file.max_files became less.
		if from == 1 || ok && l.N >= from || err != nil && low > from {
			names = append(names, name)
		}
		if ok {
			low = l.N
		}
		return nil
	})
	slices.Reverse(names)
	return names
}

// fullFiles reports whether lines may be gone by a rotation: only when as
// many rotated files are there as are kept, each so large that the first
// line of the next one did not fit, or, with a file for every day, before one
// of a later day (dates). terms are what the seals say of the files and what
// is in force (fileTerm): after a change the smallest counts.
func fullFiles(sizes, firsts []int64, dates [][2]string, terms []string) bool {
	files, limit, daily := math.MaxInt, int64(math.MaxInt64), false
	for _, t := range terms {
		t, d := strings.CutSuffix(t, "d")
		daily = daily || d
		a, b, _ := strings.Cut(t, "x")
		n, err := strconv.Atoi(a)
		mb, err2 := strconv.ParseInt(b, 10, 32)
		if err != nil || err2 != nil {
			continue
		}
		files, limit = min(files, n), min(limit, mb<<20)
	}
	if len(sizes)-1 < files {
		return false
	}
	for i := range len(sizes) - 1 {
		if daily && dates[i][1] != "" && dates[i+1][0] > dates[i][1] {
			continue
		}
		if sizes[i]+firsts[i+1] <= limit {
			return false
		}
	}
	return true
}

// CheckFiles checks files of events taken from the server, in any order;
// seals may be nil. The first of their lines need not be the first of the
// chain, nor the last one its end.
func CheckFiles(names []string, seals *chain.Seals) (FileState, error) {
	type part struct {
		name string
		from uint64
	}
	parts := make([]part, 0, len(names))
	for _, name := range names {
		l, _, err := firstLink(name)
		if err != nil {
			return FileState{}, fmt.Errorf("%s: %w", name, err)
		}
		parts = append(parts, part{name, l.N})
	}
	slices.SortStableFunc(parts, func(a, b part) int {
		switch {
		case a.from < b.from:
			return -1
		case a.from > b.from:
			return 1
		}
		return 0
	})
	c := &fileCheck{}
	if seals != nil {
		for _, name := range seals.Logs(chain.LogEvents + ".") {
			c.points = append(c.points, seals.Points(name))
		}
	}
	for _, p := range parts {
		if _, err := eachLine(p.name, -1, c.line); err != nil {
			return FileState{}, fmt.Errorf("%s: %w", p.name, err)
		}
	}
	c.end()
	if c.st != nil {
		c.out.Bad, c.out.Compared = c.st.Matched()
	}
	return c.out, nil
}
