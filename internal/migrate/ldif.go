package migrate

import (
	"bytes"
	"encoding/base64"
	"strings"
	"unicode/utf8"

	"aldap/internal/ldapfilter"
)

// binaryAttrs are attributes whose values are kept as bytes, not text.
var binaryAttrs = map[string]bool{"objectguid": true, "objectsid": true, "jpegphoto": true, "usercertificate": true, "thumbnailphoto": true}

// ParseLDIF reads the entries of an LDIF file (RFC 2849). Change records
// other than «changetype: add», controls and values given by URL («:<»)
// are refused: an import never fetches anything and never deletes. A
// byte order mark, CRLF line ends and the «version: 1» line are accepted.
func ParseLDIF(data []byte) ([]*Record, error) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	lines := strings.Split(string(data), "\n")
	var (
		out     []*Record
		cur     *Record
		logical strings.Builder
		start   int
		comment bool
	)
	flush := func() error {
		if logical.Len() == 0 {
			return nil
		}
		line := logical.String()
		logical.Reset()
		return ldifLine(&out, &cur, line, start)
	}
	for i, raw := range lines {
		n := i + 1
		raw = strings.TrimSuffix(raw, "\r")
		switch {
		case strings.HasPrefix(raw, " "):
			if comment {
				continue
			}
			if logical.Len() == 0 {
				return nil, parseErr(n, "a continued line without a line before it")
			}
			logical.WriteString(raw[1:])
			continue
		case strings.HasPrefix(raw, "#"):
			if err := flush(); err != nil {
				return nil, err
			}
			comment = true
			continue
		}
		comment = false
		if err := flush(); err != nil {
			return nil, err
		}
		if raw == "" {
			if cur != nil {
				cur = nil
			}
			continue
		}
		logical.WriteString(raw)
		start = n
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return out, nil
}

// ldifLine applies one logical line: «version», «dn» or an attribute.
func ldifLine(out *[]*Record, cur **Record, line string, n int) error {
	name, value, err := ldifValue(line, n)
	if err != nil {
		return err
	}
	lname := strings.ToLower(name)
	if *cur == nil {
		switch lname {
		case "version":
			if len(*out) > 0 || value != "1" {
				return parseErr(n, "only «version: 1» is read, before the first entry")
			}
			return nil
		case "dn":
		default:
			return parseErr(n, "an entry must start with «dn:»")
		}
		if !utf8.ValidString(value) {
			return parseErr(n, "the DN is not UTF-8 text")
		}
		if _, err := ldapfilter.ParseDN(value); err != nil || strings.TrimSpace(value) == "" {
			return parseErr(n, "the DN does not parse")
		}
		if len(*out) >= maxRecords {
			return parseErr(n, "more than %d entries", maxRecords)
		}
		*cur = newRecord(n, value)
		*out = append(*out, *cur)
		return nil
	}
	switch lname {
	case "dn":
		return parseErr(n, "an entry has two DNs: separate entries with an empty line")
	case "changetype":
		if strings.ToLower(value) != "add" {
			return parseErr(n, "only entries are imported: changes («changetype: %s») are not", safeWord(value))
		}
		return nil
	case "control":
		return parseErr(n, "controls are not imported")
	}
	if !binaryAttrs[lname] && !utf8.ValidString(value) {
		return parseErr(n, "the value of %s is not UTF-8 text", safeWord(name))
	}
	if err := (*cur).add(name, value); err != nil {
		return parseErr(n, "%s", err.Error())
	}
	return nil
}

// ldifValue splits «name: value», «name:: base64» and refuses «name:< url».
func ldifValue(line string, n int) (string, string, error) {
	name, rest, ok := strings.Cut(line, ":")
	if !ok || name == "" || !attrName(name) {
		return "", "", parseErr(n, "expected «name: value»")
	}
	switch {
	case strings.HasPrefix(rest, ":"):
		v, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rest[1:]))
		if err != nil {
			return "", "", parseErr(n, "the base64 value of %s does not decode", safeWord(name))
		}
		if len(v) > maxValue {
			return "", "", parseErr(n, "a value of more than %d bytes", maxValue)
		}
		return name, string(v), nil
	case strings.HasPrefix(rest, "<"):
		return "", "", parseErr(n, "values given by address («:<») are not read")
	}
	v := strings.TrimLeft(rest, " ")
	if len(v) > maxValue {
		return "", "", parseErr(n, "a value of more than %d bytes", maxValue)
	}
	return name, v, nil
}

// attrName accepts an attribute description: a name or an OID with
// options.
func attrName(s string) bool {
	for i := range len(s) {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != ';' && c != '.' && c != '_' {
			return false
		}
	}
	return len(s) <= 128
}

// safeWord returns s for an error message when it is a short word, else
// a placeholder: a message never carries a value of the file.
func safeWord(s string) string {
	if len(s) > 32 || !attrName(s) {
		return "…"
	}
	return s
}
