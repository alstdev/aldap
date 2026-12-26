package directory

import (
	"errors"
	"fmt"
	"net/mail"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Errors of the directory, matched with errors.Is. Their texts never carry
// a value of an entry.
var (
	ErrNotFound = errors.New("no such entry")
	ErrInvalid  = errors.New("invalid value")
	ErrExists   = errors.New("already used by another entry")
	ErrNotEmpty = errors.New("the organizational unit is not empty")
	ErrCycle    = errors.New("would make a cycle")
	// ErrChanged reports a change with a version that is no longer the
	// version of the entry: someone else changed it in between.
	ErrChanged = errors.New("the entry was changed in the meantime: read it again")
	// ErrDeleted refuses a change of an entry marked for deletion;
	// ErrNotDeleted the restore of an entry that is not marked.
	ErrDeleted    = errors.New("the entry is marked for deletion: restore it first")
	ErrNotDeleted = errors.New("the entry is not marked for deletion")
	// ErrUnavailable reports a directory that is not loaded: the store is
	// locked or the file could not be read.
	ErrUnavailable = errors.New("the own directory is not available: the store is locked")
	// ErrInUse refuses to rename, move or delete an organizational unit
	// that is the search base of a profile or holds one (InUseError).
	ErrInUse = errors.New("applications search in this organizational unit")
)

// InUseError names the profiles whose search base an organizational unit
// is or holds: renaming, moving or deleting it would leave them without
// their users.
type InUseError struct {
	Profiles []string
}

func (e *InUseError) Error() string {
	return "the profiles " + strings.Join(e.Profiles, ", ") + " search in this organizational unit: change their bases first"
}

// Unwrap returns ErrInUse.
func (e *InUseError) Unwrap() error { return ErrInUse }

// FieldError names the field a change was refused for and why.
type FieldError struct {
	Field string
	Msg   string
	Err   error
	// Count is the number of entries in the way of a change of a custom
	// field (ErrConflict); 0 otherwise.
	Count int
}

func (e *FieldError) Error() string { return e.Field + ": " + e.Msg }

// Unwrap returns the class of the refusal (ErrInvalid, ErrExists, …).
func (e *FieldError) Unwrap() error { return e.Err }

func invalid(field, format string, args ...any) error {
	return &FieldError{Field: field, Msg: fmt.Sprintf(format, args...), Err: ErrInvalid}
}

// Limits of the values (SPEC §25.3 leaves them to the implementation).
const (
	maxName        = 64
	maxPersonName  = 128
	maxText        = 256
	maxDescription = 1024
	maxMail        = 254
	maxPhones      = 10
	maxPhone       = 32
	maxMembers     = 10000
)

// uidPattern is the login of SPEC §25.3.
var uidPattern = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)

// languagePattern is a language tag (BCP 47 shape).
var languagePattern = regexp.MustCompile(`^[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8}){0,4}$`)

// phonePattern is a telephone number as people write it.
var phonePattern = regexp.MustCompile(`^\+?[0-9 ()./-]+$`)

func checkUID(v string) error {
	if !uidPattern.MatchString(v) {
		return invalid("uid", "must be 1-32 characters of lowercase a-z, digits, _ . and -, starting with a-z or _")
	}
	return nil
}

// checkRDNName checks the name of an organizational unit or a group: the
// value of an RDN. Letters and digits of any script, spaces and - _ . ' (
// ) &; no character a DN escapes, so every application reads the DN the
// same way.
func checkRDNName(field, v string) error {
	if v == "" || utf8.RuneCountInString(v) > maxName {
		return invalid(field, "must be 1-%d characters", maxName)
	}
	for i, r := range v {
		ok := unicode.IsLetter(r) || unicode.IsDigit(r)
		if i > 0 && !ok {
			ok = strings.ContainsRune(" -_.'()&", r)
		}
		if !ok {
			return invalid(field, "must start with a letter or a digit and hold only letters, digits, spaces and - _ . ' ( ) &")
		}
	}
	if strings.HasSuffix(v, " ") || strings.Contains(v, "  ") {
		return invalid(field, "must not end with a space or hold two spaces in a row")
	}
	return checkPlain(field, v)
}

// checkPlain refuses a new name or address that is not plain: it would be
// the name of another entry to every application, or could become it.
func checkPlain(field, v string) error {
	if plain(v) {
		return nil
	}
	for _, r := range v {
		if !plain(string(r)) {
			return invalid(field, "must not hold the letter %q: LDAP reads it as %q", r, fold(string(r)))
		}
	}
	return invalid(field, "must be written in the letters LDAP reads: %q", fold(v))
}

// checkText checks a free text of one line: no control characters.
func checkText(field, v string, limit int, required bool) error {
	if v == "" {
		if required {
			return invalid(field, "is required")
		}
		return nil
	}
	if utf8.RuneCountInString(v) > limit {
		return invalid(field, "must be at most %d characters", limit)
	}
	if !utf8.ValidString(v) {
		return invalid(field, "must be valid UTF-8 text")
	}
	for _, r := range v {
		if unicode.IsControl(r) {
			return invalid(field, "must be one line without control characters")
		}
	}
	return nil
}

func checkMail(v string) error {
	if v == "" {
		return nil
	}
	a, err := mail.ParseAddress(v)
	if err != nil || a.Address != v || a.Name != "" || len(v) > maxMail || strings.ContainsAny(v, " \t") {
		return invalid("mail", "must be an address like name@example.org")
	}
	return nil
}

func checkPhones(field string, vs []string) error {
	if len(vs) > maxPhones {
		return invalid(field, "at most %d numbers", maxPhones)
	}
	seen := map[string]bool{}
	for _, v := range vs {
		digits := 0
		for _, r := range v {
			if r >= '0' && r <= '9' {
				digits++
			}
		}
		if len(v) > maxPhone || !phonePattern.MatchString(v) || digits < 3 {
			return invalid(field, "must be numbers of 3-%d characters: digits, spaces, + ( ) - . /", maxPhone)
		}
		if seen[v] {
			return invalid(field, "holds the same number twice")
		}
		seen[v] = true
	}
	return nil
}

func checkLanguage(v string) error {
	if v != "" && !languagePattern.MatchString(v) {
		return invalid("preferredLanguage", "must be a language tag such as uk or en-GB")
	}
	return nil
}

// parseExpires reads the end of an account: RFC 3339, "" for never.
// The earliest date of birth taken (SPEC §25.3).
var earliestBirth = time.Date(1900, 1, 1, 0, 0, 0, 0, time.UTC)

// parseBirth reads a date of birth, YYYY-MM-DD or YYYYMMDD, and returns it
// as YYYY-MM-DD; empty clears it. A day that does not exist, a day after
// today and a day before 1900 are refused.
func parseBirth(v string, now time.Time) (string, error) {
	if v == "" {
		return "", nil
	}
	t, ok := birthDay(v)
	if !ok {
		return "", invalid("dateOfBirth", "must be a real date such as 1990-05-14")
	}
	if t.Before(earliestBirth) || t.After(now.UTC()) {
		return "", invalid("dateOfBirth", "must be a date from 1900-01-01 to today")
	}
	return t.Format(time.DateOnly), nil
}

// birthDay reads YYYY-MM-DD or YYYYMMDD; a day that does not exist is not
// read.
func birthDay(v string) (time.Time, bool) {
	layout := time.DateOnly
	if len(v) == len("20060102") {
		layout = "20060102"
	}
	t, err := time.Parse(layout, v)
	return t, err == nil
}

func parseExpires(v string) (*time.Time, error) {
	if v == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return nil, invalid("expires", "must be a time in RFC 3339 form, such as 2027-03-01T00:00:00Z, or empty for never")
	}
	t = t.UTC()
	return &t, nil
}

// trim removes the spaces around a value.
func trim(p *string) string {
	if p == nil {
		return ""
	}
	return strings.TrimSpace(*p)
}

// trimList trims every value and drops the empty ones.
func trimList(p *[]string) []string {
	if p == nil {
		return nil
	}
	var out []string
	for _, v := range *p {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// checkUser checks the attributes of a user that do not depend on other
// entries.
func checkUser(name string, u *userData) error {
	if err := checkUID(name); err != nil {
		return err
	}
	for _, c := range []struct {
		field, v string
		limit    int
		required bool
	}{
		{"givenName", u.GivenName, maxPersonName, false},
		{"sn", u.SN, maxPersonName, true},
		{"cn", u.CN, maxPersonName, true},
		{"displayName", u.DisplayName, maxPersonName, false},
		{"title", u.Title, maxText, false},
		{"departmentNumber", u.DepartmentNumber, maxText, false},
		{"o", u.O, maxText, false},
		{"employeeNumber", u.EmployeeNumber, maxText, false},
		{"description", u.Description, maxDescription, false},
	} {
		if err := checkText(c.field, c.v, c.limit, c.required); err != nil {
			return err
		}
	}
	if err := checkMail(u.Mail); err != nil {
		return err
	}
	if err := checkPhones("telephoneNumber", u.TelephoneNumber); err != nil {
		return err
	}
	if err := checkPhones("mobile", u.Mobile); err != nil {
		return err
	}
	if err := checkPath("homeDirectory", u.HomeDirectory); err != nil {
		return err
	}
	if err := checkPath("loginShell", u.LoginShell); err != nil {
		return err
	}
	return checkLanguage(u.PreferredLanguage)
}
