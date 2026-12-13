package migrate

import (
	"bytes"
	"encoding/csv"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

// Columns of a table that are not attributes.
const (
	// ColUnit is the path of the unit of a user, «people/sales».
	ColUnit = "unit"
	// ColGroups lists the names of the groups of a user.
	ColGroups = "groups"
)

// listSep separates the values of a multi-valued column.
const listSep = ";"

// ParseCSV reads a table with a row of column names: one row is one user
// (SPEC §26.1). Columns are attributes, custom fields, «unit» and
// «groups». The separator is «,», or «;» when the first row has «;» and
// no «,». Empty cells are left out. The values of a multi-valued column
// are separated by «;»; which columns are multi-valued is decided when
// the rows are mapped, so every cell is kept whole here.
func ParseCSV(data []byte) ([]*Record, error) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if !utf8.Valid(data) {
		return nil, parseErr(1, "the file is not UTF-8 text")
	}
	first, _, _ := bytes.Cut(data, []byte("\n"))
	r := csv.NewReader(bytes.NewReader(data))
	if bytes.Contains(first, []byte(";")) && !bytes.Contains(first, []byte(",")) {
		r.Comma = ';'
	}
	r.ReuseRecord = false
	head, err := r.Read()
	if err != nil {
		return nil, csvErr(err, 1)
	}
	cols := make([]string, len(head))
	seen := map[string]bool{}
	for i, h := range head {
		h = strings.TrimSpace(h)
		if h == "" || !attrName(h) || strings.Contains(h, ";") {
			return nil, parseErr(1, "column %d has no name or a name that is not an attribute name", i+1)
		}
		if seen[strings.ToLower(h)] {
			return nil, parseErr(1, "two columns are named %s", safeWord(h))
		}
		seen[strings.ToLower(h)] = true
		cols[i] = h
	}
	var out []*Record
	for {
		row, err := r.Read()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, csvErr(err, 0)
		}
		line, _ := r.FieldPos(0)
		if len(out) >= maxRecords {
			return nil, parseErr(line, "more than %d rows", maxRecords)
		}
		rec := newRecord(line, "")
		empty := true
		for i, v := range row {
			if v = strings.TrimSpace(v); v == "" {
				continue
			}
			if len(v) > maxValue {
				return nil, parseErr(line, "a value of more than %d bytes", maxValue)
			}
			empty = false
			if err := rec.add(cols[i], v); err != nil {
				return nil, parseErr(line, "%s", err.Error())
			}
		}
		if !empty {
			out = append(out, rec)
		}
	}
}

// csvErr turns an error of encoding/csv into a ParseError without the
// text of the row.
func csvErr(err error, line int) error {
	var pe *csv.ParseError
	if errors.As(err, &pe) {
		msg := "the row does not parse"
		switch {
		case errors.Is(pe.Err, csv.ErrFieldCount):
			msg = "the row has another number of cells than the row of column names"
		case errors.Is(pe.Err, csv.ErrQuote), errors.Is(pe.Err, csv.ErrBareQuote):
			msg = "a quote in a cell is not closed or not doubled"
		}
		return parseErr(pe.StartLine, "%s", msg)
	}
	if errors.Is(err, io.EOF) {
		return parseErr(line, "the file is empty")
	}
	return parseErr(line, "the row does not parse")
}

// splitList splits a cell of a multi-valued column.
func splitList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, listSep) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
