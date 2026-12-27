package events

// This file: the file of events with a term (SPEC §47.6). With a store the
// file holds the events of one day, in UTC, and the files older than the term
// of the events in the store go; max_size_mb and max_files stay the upper
// bound. The first line of every file names the last line that went because of
// its age (lineLink.Old), so that a check tells such a deletion from another
// one.

import (
	"bytes"
	"fmt"
	"os"
	"time"
)

// KeepDays makes the sink write a file for every day and delete the files
// older than days, privacy.signin_history_days in force; less than 0 is not
// known yet: nothing is deleted. nil: a file goes by its size alone.
func (s *FileSink) KeepDays(days func() int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.days = days
}

// Tidy deletes the files past the term at now, also when no event comes. For
// n files deleted since the last call, by a new day too, note makes the record
// that says so. When the file has no line after a deletion, that record is its
// first one: a check always finds the line that names the deleted ones.
func (s *FileSink) Tidy(now time.Time, note func(n int) Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.days == nil || s.f == nil || s.readers > 0 {
		return nil
	}
	if s.past(now) {
		var err error
		if s.size > 0 {
			err = s.rotate(now) // it deletes the files past the term too
		} else if err = s.expire(now); err == nil {
			err = s.findFirst()
		}
		if err != nil {
			return err
		}
	}
	if s.gone == 0 {
		return nil
	}
	r := note(s.gone)
	s.gone = 0
	if s.size > 0 {
		return nil
	}
	s.noted = r.ID
	return s.write(r.JSON(), r.Time)
}

// past reports a file with nothing but events older than the term, the
// current one included; the caller holds mu.
func (s *FileSink) past(now time.Time) bool {
	cut, ok := s.cut(now)
	if !ok {
		return false
	}
	for i := s.oldest(); i >= 0; i-- {
		name := s.Path
		if i > 0 {
			name = s.kept(i)
		}
		if name == "" || i == 0 && s.size == 0 {
			continue
		}
		_, past := pastTerm(name, cut)
		return past
	}
	return false
}

// cut is the first day that is kept at now; false while the term is not
// known.
func (s *FileSink) cut(now time.Time) (string, bool) {
	if s.days == nil {
		return "", false
	}
	days := s.days()
	if days < 0 {
		return "", false
	}
	return dayOf(now.UTC().AddDate(0, 0, -days)), true
}

// dayOf is the day of a time in UTC, which sorts as text.
func dayOf(t time.Time) string { return t.UTC().Format(time.DateOnly) }

// lineDay is the day of a line of the file; "" for another text.
func lineDay(line []byte) string {
	_, rest, ok := bytes.Cut(line, []byte(`"ts":"`))
	if !ok || len(rest) < len(time.DateOnly) {
		return ""
	}
	day := string(rest[:len(time.DateOnly)])
	if _, err := time.Parse(time.DateOnly, day); err != nil {
		return ""
	}
	return day
}

// pastTerm reports whether every event of a file is older than the day cut,
// with the number of its last line. A file that does not open, or has no day,
// is for the check and stays.
func pastTerm(name, cut string) (last uint64, past bool) {
	// Most files are of the term: the first line tells.
	first, ok, err := firstDay(name)
	if err != nil || !ok || first >= cut {
		return 0, false
	}
	day := ""
	_, err = eachLine(name, -1, func(line []byte) error {
		day = max(day, lineDay(line))
		if l, ok := linkOf(line); ok {
			last = l.N
		}
		return nil
	})
	if err != nil || day >= cut {
		return 0, false
	}
	return last, true
}

// expire deletes the rotated files past the term, the oldest first, and notes
// the last line that went. The caller holds mu.
func (s *FileSink) expire(now time.Time) error {
	cut, ok := s.cut(now)
	if !ok {
		return nil
	}
	for i := s.oldest(); i >= 1; i-- {
		name := s.kept(i)
		if name == "" {
			continue
		}
		last, past := pastTerm(name, cut)
		if !past {
			return nil
		}
		if err := os.Remove(name); err != nil {
			return fmt.Errorf("events: delete a file past the term: %w", err)
		}
		s.gone++
		s.old = max(s.old, last)
	}
	return nil
}

// oldest is the number of the oldest rotated file there is, those above
// max_files included.
func (s *FileSink) oldest() int {
	i := s.MaxFiles
	for s.kept(i+1) != "" {
		i++
	}
	return i
}

// firstDay is the day of the first line of a file; false without one.
func firstDay(name string) (day string, ok bool, err error) {
	_, err = eachLine(name, -1, func(line []byte) error {
		day = lineDay(line)
		return errStop
	})
	if err == errStop { //nolint:errorlint // eachLine returns it as it is
		err = nil
	}
	return day, day != "", err
}

// TidyFile deletes the files of [events.file] past the term at now
// (FileSink.Tidy) and sends e(n) for n files deleted.
func (b *Bus) TidyFile(now time.Time, e func(n int) Event) error {
	f := b.File()
	if f == nil {
		return nil
	}
	var note *Record
	err := f.Tidy(now, func(n int) Record {
		r := b.Wrap(e(n))
		note = &r
		return r
	})
	if note != nil && b.Accepts(note.Event) {
		b.publish(*note)
	}
	return err
}
