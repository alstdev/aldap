package main

// This file: the import of a file, or of the server of [migration], into
// the own directory (SPEC §26.1, §26.2): dir import checks a file and,
// with --apply, imports what the check reported; dir apply imports a
// file that describes the wanted state.

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"aldap/internal/migrate"
)

const importPath = "/v1/dir/import"

// importAnswer mirrors the answer of /v1/dir/import, a refusal included.
type importAnswer struct {
	Code string `json:"code"`
	migrate.Result
}

func cmdDirImport(s *session, _ []string) error {
	return s.dirImport(s.o.update, s.o.apply)
}

func cmdDirApply(s *session, _ []string) error {
	return s.dirImport(true, true)
}

// dirImport checks the file of --file, or the server with --source, and
// when apply is set imports it once the check is confirmed.
func (s *session) dirImport(update, apply bool) error {
	data, format, err := s.importFile()
	if err != nil {
		return err
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	q, err := s.importQuery(c, format, update)
	if err != nil {
		return err
	}
	check, err := c.dirImport(s, q, data)
	if err != nil {
		return err
	}
	if s.o.json && (!apply || !check.Report.Changes()) {
		return s.printJSON(check)
	}
	if !s.o.json {
		if err := s.printReport(check.Report); err != nil {
			return err
		}
	}
	switch {
	case !apply:
		putln(s.out(), "nothing changed; --apply imports this")
		return nil
	case !check.Report.Changes():
		putf(s.out(), "nothing to import: the directory already matches the %s\n", s.importOrigin())
		return nil
	}
	if err := s.confirm("import " + check.Report.Summary()); err != nil {
		return err
	}
	q.Set("apply", "true")
	q.Set("confirm", check.Confirm)
	res, err := c.dirImport(s, q, data)
	var changed importChanged
	if errors.As(err, &changed) && !s.o.json {
		putln(s.out(), "the directory changed since the check; nothing was imported. The new check:")
		return errors.Join(err, s.printReport(changed.res.Report))
	}
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(res)
	}
	putf(s.out(), "%s\n", appliedLine(res.Report))
	return nil
}

// importQuery is the query of a check: the format, --update and the
// unit of --unit.
func (s *session) importQuery(c *client, format string, update bool) (url.Values, error) {
	q := url.Values{"format": {format}}
	if update {
		q.Set("update", "true")
	}
	if !s.given("unit") {
		return q, nil
	}
	if strings.TrimSpace(s.o.unit) == "" {
		return nil, usageError{"--unit names a unit: its name, DN or entryUUID"}
	}
	id, err := resolveOU(s.ctx(), c, s.o.unit)
	if err != nil {
		return nil, err
	}
	q.Set("unit", id)
	return q, nil
}

// appliedLine says what an applied import did.
func appliedLine(r *migrate.Report) string {
	p := r.Passwords
	line := "imported: " + r.Summary()
	if p.Stored+p.Failed > 0 {
		line += fmt.Sprintf("; %d password hashes stored", p.Stored)
	}
	if p.Failed > 0 {
		line += fmt.Sprintf(", %d could not be stored: see the log of the daemon", p.Failed)
	}
	return line
}

// importChanged is an import refused because its check no longer holds;
// res is the new check.
type importChanged struct {
	code string
	res  migrate.Result
}

func (e importChanged) Error() string {
	if e.code == "changed" {
		return "the directory changed since the check: run the command again"
	}
	return "the confirmation of the check no longer holds: run the command again"
}

// dirImport sends the file; a refused confirmation comes back as an
// importChanged error with the new check.
func (c *client) dirImport(s *session, q url.Values, data []byte) (migrate.Result, error) {
	path := importPath + "?" + q.Encode()
	b, err := c.request(s.ctx(), http.MethodPost, path, "application/octet-stream", data)
	var ae *apiError
	if errors.As(err, &ae) && ae.Status == http.StatusConflict && (ae.Code == "confirm" || ae.Code == "changed") {
		var a importAnswer
		if derr := decodeInto(importPath, b, &a); derr != nil {
			return migrate.Result{}, derr
		}
		return migrate.Result{}, importChanged{code: a.Code, res: a.Result}
	}
	if errors.As(err, &ae) && ae.Code == "format" {
		var fe struct {
			Line int `json:"line"`
		}
		if derr := decodeInto(importPath, b, &fe); derr == nil && fe.Line > 0 {
			return migrate.Result{}, fmt.Errorf("%s: line %d: %w", s.o.file, fe.Line, err)
		}
	}
	if err != nil {
		return migrate.Result{}, err
	}
	var res migrate.Result
	if err := decodeInto(importPath, b, &res); err != nil {
		return res, err
	}
	if res.Report == nil {
		return res, fmt.Errorf("%s: the answer holds no report", importPath)
	}
	return res, nil
}

// importOrigin names what is imported in the messages.
func (s *session) importOrigin() string {
	if s.o.source {
		return "server"
	}
	return "file"
}

// importFile reads --file, at most migrate.MaxFile bytes, and names its
// format: --file-format, else the extension. With --source there is no
// file: the format is ldap and the unit comes from [migration].
func (s *session) importFile() ([]byte, string, error) {
	if s.o.source {
		if s.o.file != "" || s.given("file-format") || s.given("unit") {
			return nil, "", usageError{"--source takes no --file, --file-format or --unit: the unit comes from [migration]"}
		}
		return nil, migrate.FormatLDAP, nil
	}
	if s.o.file == "" {
		return nil, "", usageError{"--file or --source is required"}
	}
	format := strings.ToLower(s.o.fileFormat)
	if format == "" {
		switch strings.ToLower(filepath.Ext(s.o.file)) {
		case ".ldif", ".ldf":
			format = migrate.FormatLDIF
		case ".csv":
			format = migrate.FormatCSV
		default:
			return nil, "", usageError{"--file-format ldif or csv: the extension of " + s.o.file + " names neither"}
		}
	}
	if format != migrate.FormatLDIF && format != migrate.FormatCSV {
		return nil, "", usageError{"--file-format is ldif or csv"}
	}
	f, err := os.Open(s.o.file)
	if err != nil {
		return nil, "", fmt.Errorf("read the file: %w", err)
	}
	defer func() { _ = f.Close() }() //nolint:errcheck // read-only file
	data, err := io.ReadAll(io.LimitReader(f, migrate.MaxFile+1))
	if err != nil {
		return nil, "", fmt.Errorf("read the file: %w", err)
	}
	if len(data) > migrate.MaxFile {
		return nil, "", fmt.Errorf("%s is larger than %d MiB: split it", s.o.file, migrate.MaxFile>>20)
	}
	return data, format, nil
}

// reasonText names a reason of a report.
var reasonText = map[string]string{
	migrate.ReasonExists:        "the value is used by another entry",
	migrate.ReasonInvalid:       "the directory does not take the value",
	migrate.ReasonRequired:      "a required field is missing",
	migrate.ReasonCycle:         "groups that hold each other",
	migrate.ReasonDiffers:       "differs from the entry here; --update changes it",
	migrate.ReasonMarked:        "the entry here is marked for deletion",
	migrate.ReasonDuplicate:     "the file has it twice",
	migrate.ReasonComputer:      "a computer account",
	migrate.ReasonUnit:          "its unit could not be made",
	migrate.ReasonDepth:         "the unit lies too deep",
	migrate.ReasonKind:          "the source is another kind of entry here",
	migrate.ReasonInUse:         "the unit is the search base of a profile",
	migrate.ReasonRefused:       "refused",
	migrate.ReasonNoField:       "no such field",
	migrate.ReasonBinary:        "pictures and certificates are not kept",
	migrate.ReasonMoreValues:    "the field holds one value: the first is moved",
	migrate.ReasonBadValue:      "a value the field does not take",
	migrate.ReasonLockout:       "a lock after wrong passwords has no effect here",
	migrate.ReasonWeak:          "weak",
	migrate.ReasonUnknown:       "not supported",
	migrate.ReasonCost:          "costs above the limits",
	migrate.ReasonMemberMissing: "a member is neither in the file nor here",
	migrate.ReasonMemberSkipped: "a member is skipped",
	migrate.ReasonMembers:       "the members were refused",
	migrate.ReasonSameLogin:     "left as it is: not linked to the entry of the file, no password moved; --update does both",
	migrate.ReasonLinked:        "linked to the entry of the file, gets its password when it has no Insigno password",
	migrate.ReasonPasswordLeft:  "linked to the entry of the file before: its password is not moved; --update moves it",
	migrate.ReasonPasswordMoved: "linked to the entry of the file before: gets its password",
	migrate.ReasonRoleGained:    "gets the role",
	migrate.ReasonRoleLost:      "loses the role",
}

func reason(code string) string {
	if t, ok := reasonText[code]; ok {
		return t
	}
	return code
}

// printReport prints a report: the counts, then what is skipped, not
// moved, the passwords and the notes.
func (s *session) printReport(r *migrate.Report) error {
	if r == nil {
		return nil
	}
	w := s.out()
	tw := table(w)
	putln(tw, "\tCREATE\tUPDATE\tUNCHANGED\tSKIP")
	for _, row := range []struct {
		name string
		c    migrate.Counts
	}{{"units", r.Units}, {"users", r.Users}, {"groups", r.Groups}} {
		putf(tw, "%s\t%d\t%d\t%d\t%d\n", row.name, row.c.Create, row.c.Update, row.c.Unchanged, row.c.Skip)
	}
	errs := []error{tw.Flush()}
	if r.Ignored > 0 {
		putf(w, "ignored: %d entries (the root, containers, system entries)\n", r.Ignored)
	}
	if len(r.Roles) > 0 {
		putln(w, "roles of the admin panel:")
		for _, it := range r.Roles {
			putf(w, "  %s: %s of %s\n", it.Name, reason(it.Reason), it.Field)
		}
	}
	if len(r.Matched) > 0 {
		putln(w, "accounts already here; make sure that each is the same person and that the file can be trusted:")
		for _, it := range r.Matched {
			putf(w, "  %s: %s\n", it.Name, reason(it.Reason))
		}
	}
	if len(r.Skipped) > 0 {
		putln(w, "skipped:")
		tw = table(w)
		for _, it := range r.Skipped {
			putf(tw, "  line %d\t%s %s\t%s\n", it.Line, it.Kind, it.Name, itemReason(it))
		}
		errs = append(errs, tw.Flush())
	}
	if len(r.Updated) > 0 {
		putln(w, "updated:")
		for _, it := range r.Updated {
			putf(w, "  %s %s: %s%s\n", it.Kind, it.Name, strings.Join(it.Fields, ", "), stateText(it))
		}
	}
	printMembers(w, r)
	if len(r.NotMoved) > 0 {
		putln(w, "fields that are not moved:")
		tw = table(w)
		for _, n := range r.NotMoved {
			putf(tw, "  %s %s\t%d entries\t%s\n", n.Kind, n.Attr, n.Entries, reason(n.Reason))
		}
		errs = append(errs, tw.Flush())
	}
	printState(w, r.State)
	p := r.Passwords
	putf(w, "passwords: %d moved, %d kept (already have an Insigno password), %d users without one\n", p.Moved, p.Kept, p.Without)
	for _, u := range p.Unsafe {
		putf(w, "  not moved, %s (%s): %s\n", u.Scheme, reason(u.Reason), strings.Join(u.Accounts, ", "))
	}
	if len(r.Notes) > 0 {
		putln(w, "notes:")
		for _, it := range r.Notes {
			putf(w, "  %s %s: %s\n", it.Kind, it.Name, itemReason(it))
		}
	}
	return errors.Join(errs...)
}

// printState says how many accounts came with a state: when none did, the
// disabled ones are to be compared by hand.
func printState(w io.Writer, st *migrate.State) {
	if st == nil || st.Users == 0 {
		return
	}
	putf(w, "state of the accounts: %d of %d users have a mark, %d of them are disabled; %d have an end of access\n", st.Known, st.Users, st.Disabled, st.Ends)
	if st.Unread() {
		putln(w, "  no user has a mark that says whether the account is disabled, so none is disabled here either: compare with the")
		putln(w, "  disabled accounts of the previous directory. A file must have nsAccountLock and pwdAccountLockedTime, and the")
		putln(w, "  account that reads the server needs the right to see them")
	}
}

// stateText names the state a user has after the import.
func stateText(it migrate.Item) string {
	if it.State == "" {
		return ""
	}
	return " (" + it.State + " after the import)"
}

// printMembers lists the members the groups get, and the new users without
// access.
func printMembers(w io.Writer, r *migrate.Report) {
	var members, closed []string
	for _, it := range slices.Concat(r.Created, r.Updated) {
		if len(it.Added) > 0 {
			members = append(members, fmt.Sprintf("%s: %s", it.Name, strings.Join(it.Added, ", ")))
		}
	}
	for _, it := range r.Created {
		if it.State != "" && it.State != migrate.StateActive {
			closed = append(closed, fmt.Sprintf("%s: %s", it.Name, it.State))
		}
	}
	for _, l := range []struct {
		title string
		lines []string
	}{{"members added to the groups:", members}, {"new users without access:", closed}} {
		if len(l.lines) > 0 {
			putf(w, "%s\n", l.title)
			for _, line := range l.lines {
				putf(w, "  %s\n", line)
			}
		}
	}
}

func itemReason(it migrate.Item) string {
	t := reason(it.Reason)
	if it.Field != "" {
		t = it.Field + ": " + t
	}
	if it.Message != "" && (it.Reason == migrate.ReasonRefused || it.Reason == migrate.ReasonMembers) {
		t += " (" + it.Message + ")"
	}
	return t
}

// dayLayout is a day of the command line.
const dayLayout = "2006-01-02"

// cmdDirCapture sets the last day of keeping passwords at sign-in, as the
// console does: the day ends at 23:59:59 local time.
func cmdDirCapture(s *session, args []string) error {
	var until *time.Time
	what := "return the end of keeping passwords at sign-in to migration.capture_until"
	if args[0] != "reset" {
		day, err := time.ParseInLocation(dayLayout, args[0], time.Local)
		if err != nil {
			return usagef("dir capture: give a day as YYYY-MM-DD, or reset")
		}
		end := day.AddDate(0, 0, 1).Add(-time.Second)
		until = &end
		what = "keep passwords at sign-in until the end of " + day.Format(dayLayout)
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm(what); err != nil {
		return err
	}
	if err := c.SetCapture(s.ctx(), until); err != nil {
		return err
	}
	if until == nil {
		putln(s.out(), "the end of keeping passwords at sign-in is migration.capture_until again")
		return nil
	}
	putf(s.out(), "passwords are kept at sign-in until %s\n", until.Format("2006-01-02 15:04:05 MST"))
	return nil
}
