package main

// This file: aldapctl privacy log verify, the check of the log of actions
// with personal data (SPEC §42.4), the same as on the page «Log of
// actions» of the console.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Why the log has no seals (docs/openapi.yaml, LogSeals).
const (
	sealNotSet      = "not_set"
	sealUnavailable = "unavailable"
)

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

// logCheck is the answer of POST /v1/privacy/log/verify.
type logCheck struct {
	Checked    time.Time     `json:"checked"`
	OK         bool          `json:"ok"`
	Entries    int           `json:"entries"`
	Removed    int           `json:"removed,omitempty"`
	History    int           `json:"history,omitempty"`
	Seals      string        `json:"seals,omitempty"`
	SealDays   int           `json:"seal_days,omitempty"`
	LastSeal   string        `json:"last_seal,omitempty"`
	Mismatches []logMismatch `json:"mismatches"`
}

// VerifyLog checks the log now.
func (c *client) VerifyLog(ctx context.Context) (logCheck, error) {
	var v logCheck
	return v, c.sendJSON(ctx, http.MethodPost, "/v1/privacy/log/verify", struct{}{}, &v)
}

// logNames and mismatchReasons are the words of a mismatch.
var (
	logNames        = map[string]string{"actions": "log of actions", "directory": "changes of the own directory", "seals": "file of the seals"}
	mismatchReasons = map[string]string{
		"changed": "the record was changed", "missing": "a record is missing", "extra": "a record the server did not write",
		"seal": "the records are not those the seal was made of", "short": "fewer records than on the day of the seal",
		"early": "records were deleted before their term", "damaged": "a line is not a seal", "gone": "the last seal is not in the file",
		"unreadable": "the links of the records cannot be read",
	}
)

var errLogMismatch = errors.New("the log of actions with personal data does not match")

// cmdPrivacyLogVerify checks the log of actions with personal data; a
// mismatch is exit code 1.
func cmdPrivacyLogVerify(s *session, _ []string) error {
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
	if !v.OK {
		return errLogMismatch
	}
	return nil
}

func writeLogCheck(s *session, v *logCheck) {
	w := s.out()
	fmt.Fprintf(w, "checked: %d records of the log", v.Entries)
	if v.History > 0 {
		fmt.Fprintf(w, ", %d changes of the own directory", v.History)
	}
	switch v.Seals {
	case sealNotSet:
		fmt.Fprint(w, "; without seals: privacy.seal_dir is not set")
	case sealUnavailable:
		fmt.Fprint(w, "; without seals: the directory of privacy.seal_dir cannot be read")
	default:
		fmt.Fprintf(w, "; seals %d, the last of %s", v.SealDays, dash(safeField(v.LastSeal)))
	}
	fmt.Fprintln(w)
	if len(v.Mismatches) == 0 {
		fmt.Fprintln(w, "the log matches")
		return
	}
	t := table(w)
	fmt.Fprintln(t, "WHERE\tWHAT DOES NOT MATCH\tRECORD\tWHEN\tACTION\tPERSON\tSEAL")
	for i := range v.Mismatches {
		m := &v.Mismatches[i]
		when := "-"
		if m.Time != nil {
			when = m.Time.Local().Format("2006-01-02 15:04")
		}
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", wordOf(logNames, m.Log), wordOf(mismatchReasons, m.Reason), recordNumber(m), when,
			dash(safeField(m.Action)), dash(safeField(m.Account)), dash(safeField(m.Seal)))
	}
	_ = t.Flush() //nolint:errcheck // terminal output
	fmt.Fprintln(w, "copy the store and the directory of the seals before you change anything")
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
