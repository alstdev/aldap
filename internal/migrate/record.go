// Package migrate imports organizational units, users and groups into the
// own directory of server.mode = standalone from another directory (SPEC
// §26): an LDIF or CSV file, or (later) an LDAP or AD server. Every import
// is first checked against the directory as a whole and reported: what
// would be created, updated, left as it is or skipped, and why. Nothing
// changes before the check is confirmed, and an import never deletes.
//
// Password hashes of allowed schemes move with their users and are
// replaced at the first sign-in (internal/vault); weak ones are refused
// and listed. A hash never appears in a report, an event or a log.
package migrate

import (
	"errors"
	"fmt"
	"strings"
)

// Formats of a file.
const (
	FormatLDIF = "ldif"
	FormatCSV  = "csv"
)

// Limits of a file.
const (
	// MaxFile is the size of a file the API and the panel accept.
	MaxFile = 10 << 20
	// maxRecords bounds the entries of one file.
	maxRecords = 100000
	// maxValues bounds the values of one attribute of an entry.
	maxValues = 100000
	// maxAttrs bounds the attributes of one entry.
	maxAttrs = 1000
	// maxValue bounds one value.
	maxValue = 1 << 20
	// maxDepth bounds the levels of units an entry lies in; maxUnits the
	// units one import makes.
	maxDepth = 20
	maxUnits = 10000
	// maxRead bounds the bytes read from the server of [migration].
	maxRead = 256 << 20
)

// ErrFormat reports a file that does not parse; ParseError names the
// line.
var ErrFormat = errors.New("migrate: the file does not parse")

// ErrTooMuch reports an import with more units or groups than one import
// makes.
var ErrTooMuch = errors.New("migrate: the import is too large: split it")

// ParseError names the line of a file that does not parse and why. It
// never carries a value of the file.
type ParseError struct {
	Line int
	Msg  string
}

func (e *ParseError) Error() string { return fmt.Sprintf("line %d: %s", e.Line, e.Msg) }

// Unwrap returns ErrFormat.
func (e *ParseError) Unwrap() error { return ErrFormat }

func parseErr(line int, format string, args ...any) error {
	return &ParseError{Line: line, Msg: fmt.Sprintf(format, args...)}
}

// Record is one entry of another directory: its DN there (empty for a
// row of a table), the line it starts at, and its attributes by folded
// name with the name as written.
type Record struct {
	Line  int
	DN    string
	attrs map[string]*attr
	order []string
}

type attr struct {
	name   string
	values []string
}

func newRecord(line int, dn string) *Record {
	return &Record{Line: line, DN: dn, attrs: map[string]*attr{}}
}

// add appends a value of the attribute name; options («;binary»,
// «;lang-en») are dropped.
func (r *Record) add(name, value string) error {
	name, _, _ = strings.Cut(name, ";")
	k := strings.ToLower(name)
	a := r.attrs[k]
	if a == nil {
		if len(r.attrs) >= maxAttrs {
			return fmt.Errorf("more than %d attributes in one entry", maxAttrs)
		}
		a = &attr{name: name}
		r.attrs[k] = a
		r.order = append(r.order, k)
	}
	if len(a.values) >= maxValues {
		return fmt.Errorf("more than %d values of one attribute", maxValues)
	}
	a.values = append(a.values, value)
	return nil
}

// Values returns the values of an attribute, name case ignored.
func (r *Record) Values(name string) []string {
	if a := r.attrs[strings.ToLower(name)]; a != nil {
		return a.values
	}
	return nil
}

// First returns the first value of an attribute, "" when it has none.
func (r *Record) First(name string) string {
	if vs := r.Values(name); len(vs) > 0 {
		return vs[0]
	}
	return ""
}

// Has reports whether the entry has the attribute.
func (r *Record) Has(name string) bool { return r.attrs[strings.ToLower(name)] != nil }

// names lists the folded names of the attributes in the order of the
// file.
func (r *Record) names() []string { return r.order }

// written returns the name of an attribute as the file wrote it.
func (r *Record) written(k string) string {
	if a := r.attrs[k]; a != nil {
		return a.name
	}
	return k
}
