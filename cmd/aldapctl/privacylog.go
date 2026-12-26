package main

// This file: aldapctl log verify, the check of the logs (SPEC §42.4,
// §43.6), the same as on the page «Check of the logs» of the console, and
// with --file the check of files of events taken from a server, which needs
// no server.

import (
	"context"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"aldap/internal/chain"
	"aldap/internal/events"
)

// Why the logs have no seals (docs/openapi.yaml, LogSeals).
const (
	sealNotSet      = "not_set"
	sealUnavailable = "unavailable"
	sealLost        = "lost"
	sealUnchecked   = "unchecked"
)

// verifyTimeout is how long the check may take unless --timeout says
// otherwise: it reads every record.
const verifyTimeout = 10 * time.Minute

// logMismatch is the first record of a log that does not match.
type logMismatch struct {
	Log     string     `json:"log"`
	Reason  string     `json:"reason"`
	Number  uint64     `json:"number,omitempty"`
	To      uint64     `json:"to,omitempty"`
	Time    *time.Time `json:"time,omitempty"`
	Action  string     `json:"action,omitempty"`
	Account string     `json:"account,omitempty"`
	Seal    string     `json:"seal,omitempty"`
}

// logChecked is what the check read of one log.
type logChecked struct {
	Log        string `json:"log"`
	Records    int    `json:"records"`
	Unfinished int    `json:"unfinished,omitempty"`
	Lost       uint64 `json:"lost,omitempty"`
	// Noted counts the records changed or deleted with a person since they
	// were written, NotedAt is the time of the last such change.
	Noted   int        `json:"noted,omitempty"`
	NotedAt *time.Time `json:"noted_at,omitempty"`
}

// logCheck is the answer of POST /v1/privacy/log/verify.
type logCheck struct {
	Checked    time.Time     `json:"checked"`
	OK         bool          `json:"ok"`
	Logs       []logChecked  `json:"logs"`
	Unchecked  []string      `json:"unchecked,omitempty"`
	Entries    int           `json:"entries"`
	Removed    int           `json:"removed,omitempty"`
	History    int           `json:"history,omitempty"`
	Seals      string        `json:"seals,omitempty"`
	SealDays   int           `json:"seal_days,omitempty"`
	LastSeal   string        `json:"last_seal,omitempty"`
	Mismatches []logMismatch `json:"mismatches"`
}

// VerifyLog checks the logs now.
func (c *client) VerifyLog(ctx context.Context) (logCheck, error) {
	var v logCheck
	return v, c.sendJSON(ctx, http.MethodPost, "/v1/privacy/log/verify", struct{}{}, &v)
}

// logNames and mismatchReasons are the words of a mismatch.
var (
	logNames = map[string]string{
		"actions": "actions with personal data", "directory": "changes of the own directory", "signin_history": "sign-in history",
		"values": "values of settings", "card_values": "values of cards of people", "events": "file of events", "seals": "file of the seals",
	}
	mismatchReasons = map[string]string{
		"changed": "the record was changed", "missing": "a record is missing", "extra": "a record the server did not write",
		"seal": "the records are not those the seal was made of", "short": "fewer records than at the time of the seal",
		"early": "records were deleted before their term", "damaged": "a line is not a seal", "ahead": "the time of the seal is later than it can be", "gone": "the last seal is not in the file",
		"unreadable": "the links of the records cannot be read",
	}
	// unreadableReasons are the words for a log that is a file, or a record
	// of its own.
	unreadableReasons = map[string]string{
		"events": "a file is damaged or cannot be read; the log of the program names it", "seals": "the record of the last seal cannot be read",
	}
)

// mismatchReason is what does not match.
func mismatchReason(m *logMismatch) string {
	if words, ok := unreadableReasons[m.Log]; ok && m.Reason == "unreadable" {
		return words
	}
	return wordOf(mismatchReasons, m.Reason)
}

var (
	errLogMismatch  = errors.New("the logs do not match")
	errLogUnchecked = errors.New("some logs could not be checked")
)

// cmdLogVerify checks the logs of the server, or the files of events given
// with --file; a mismatch is exit code 1.
func cmdLogVerify(s *session, _ []string) error {
	if len(s.o.files) > 0 {
		return verifyFiles(s)
	}
	if s.o.seals != "" {
		return usageError{"--seals needs --file"}
	}
	if s.o.conn.timeout <= 0 {
		s.o.conn.timeout = verifyTimeout
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	v, err := c.VerifyLog(s.ctx())
	if err != nil {
		return err
	}
	if s.o.json {
		if err := s.printJSON(v); err != nil {
			return err
		}
	} else {
		writeLogCheck(s, &v)
	}
	switch {
	case v.OK:
		return nil
	case len(v.Mismatches) == 0 && len(v.Unchecked) > 0:
		return errLogUnchecked
	}
	return errLogMismatch
}

// writeNoted names the logs with records changed since they were written.
func writeNoted(w io.Writer, logs []logChecked) {
	some := false
	for i := range logs {
		l := &logs[i]
		if l.Noted == 0 {
			continue
		}
		at := "-"
		if l.NotedAt != nil {
			at = l.NotedAt.UTC().Format(time.RFC3339)
		}
		putf(w, "changed later: %s, records: %d, the last at %s\n", wordOf(logNames, l.Log), l.Noted, at)
		some = true
	}
	if some {
		putln(w, "  the server changes records, or deletes them with a person, after an anonymisation, a deletion or a change of id_attribute;")
		putln(w, "  without one of these at that time somebody else changed them")
	}
}

func writeLogCheck(s *session, v *logCheck) {
	w := s.out()
	t := table(w)
	putln(t, "LOG\tRECORDS\tSTILL COUNTED\tLOST")
	for i := range v.Logs {
		l := &v.Logs[i]
		putf(t, "%s\t%d\t%s\t%s\n", wordOf(logNames, l.Log), l.Records, dashZero(uint64(max(l.Unfinished, 0))), dashZero(l.Lost))
	}
	_ = t.Flush() //nolint:errcheck // terminal output
	writeNoted(w, v.Logs)
	switch v.Seals {
	case sealNotSet:
		putln(w, "without seals: privacy.seal_dir is not set")
	case sealUnavailable:
		putln(w, "without seals: the directory of privacy.seal_dir cannot be read")
	default:
		putf(w, "seals: %d, the last of %s\n", v.SealDays, dash(safeField(v.LastSeal)))
	}
	for _, log := range v.Unchecked {
		putf(w, "not checked: %s cannot be read; the log of the program says why\n", wordOf(logNames, log))
	}
	if len(v.Mismatches) == 0 {
		if len(v.Unchecked) == 0 {
			putln(w, "the logs match")
		} else {
			putln(w, "the other logs match")
		}
		return
	}
	t = table(w)
	putln(t, "WHERE\tWHAT DOES NOT MATCH\tRECORD\tWHEN\tACTION\tPERSON\tSEAL")
	for i := range v.Mismatches {
		m := &v.Mismatches[i]
		when := "-"
		if m.Time != nil {
			when = m.Time.Local().Format("2006-01-02 15:04")
		}
		putf(t, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", wordOf(logNames, m.Log), mismatchReason(m), recordNumber(m), when,
			dash(safeField(m.Action)), dash(safeField(m.Account)), dash(safeField(m.Seal)))
	}
	_ = t.Flush() //nolint:errcheck // terminal output
	putln(w, "copy the store and the directory of the seals before you change anything")
}

// dashZero is a number, or a dash for none.
func dashZero(n uint64) string {
	if n == 0 {
		return "-"
	}
	return strconv.FormatUint(n, 10)
}

// filesCheck is the answer of log verify --file.
type filesCheck struct {
	OK bool `json:"ok"`
	// Records counts the lines of the chain, First and Last are the numbers
	// of the first and the last; Older counts the lines without a link,
	// written before the chain began.
	Records int    `json:"records"`
	First   uint64 `json:"first,omitempty"`
	Last    uint64 `json:"last,omitempty"`
	Older   int    `json:"older,omitempty"`
	Lost    uint64 `json:"lost,omitempty"`
	// Compared tells that a seal of these lines was compared.
	Compared bool         `json:"compared"`
	Mismatch *logMismatch `json:"mismatch,omitempty"`
}

// verifyFiles checks files of events without a server.
func verifyFiles(s *session) error {
	var seals *chain.Seals
	if s.o.seals != "" {
		var err error
		if seals, err = chain.ReadSealsFile(filepath.Dir(s.o.seals), filepath.Base(s.o.seals), s.app.now()); err != nil {
			return err
		}
	}
	got, err := events.CheckFiles(s.o.files, seals)
	if err != nil {
		return err
	}
	bad := got.Bad
	where := "events"
	if bad == nil && seals != nil && seals.Bad != nil {
		bad, where = seals.Bad, "seals"
	}
	v := filesCheck{OK: bad == nil, Records: got.Records, First: got.First, Last: got.Last, Older: got.Older, Lost: got.Lost, Compared: got.Compared}
	if bad != nil {
		v.Mismatch = &logMismatch{Log: where, Reason: bad.Reason, Number: bad.Number, To: bad.To, Seal: bad.Date}
	}
	if s.o.json {
		if err := s.printJSON(v); err != nil {
			return err
		}
	} else {
		writeFilesCheck(s, &v)
	}
	if !v.OK {
		return errLogMismatch
	}
	return nil
}

func writeFilesCheck(s *session, v *filesCheck) {
	w := s.out()
	if v.Records == 0 {
		putf(w, "no line has a number: %d lines, written before the chain began, are not checked\n", v.Older)
	} else {
		putf(w, "checked: %d lines, No. %d-%d\n", v.Records, v.First, v.Last)
		if v.Older > 0 {
			putf(w, "not checked: %d lines before them, written before the chain began\n", v.Older)
		}
	}
	if v.Lost > 0 {
		putf(w, "lost: %d records were never written, the lines say\n", v.Lost)
	}
	switch {
	case v.Records == 0:
	case s.o.seals == "":
		putln(w, "without seals: a file rewritten whole matches too; compare with --seals")
	case !v.Compared:
		putln(w, "no seal is about these lines")
	}
	if m := v.Mismatch; m != nil {
		putf(w, "does not match: %s, %s", wordOf(logNames, m.Log), wordOf(mismatchReasons, m.Reason))
		if m.Number > 0 {
			putf(w, ", No. %s", recordNumber(m))
		}
		if m.Seal != "" {
			putf(w, ", seal of %s", safeField(m.Seal))
		}
		putln(w, "")
		return
	}
	putln(w, "the lines match")
}

// wordOf is the word of a code; one this version does not know is shown
// as it is.
func wordOf(words map[string]string, code string) string {
	if w, ok := words[code]; ok {
		return w
	}
	return safeField(code)
}

// recordNumber says which record it is: one, or one of several.
func recordNumber(m *logMismatch) string {
	if m.Number == 0 {
		return "-"
	}
	n := strconv.FormatUint(m.Number, 10)
	if m.To > m.Number {
		return strings.Join([]string{n, strconv.FormatUint(m.To, 10)}, "-")
	}
	return n
}
