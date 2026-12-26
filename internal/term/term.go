// Package term prints to the terminal of the administrator. A bind name, a
// value of the directory or a text of a person may hold control characters
// that erase or forge lines on the screen: every print of aldapctl and of
// `aldap check` goes through Printf and Println, which show such a value
// quoted.
package term

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// Text is a value that has lines of its own: its line breaks and tabs are
// kept, every other character that is not printed is replaced.
type Text string

// Printf prints as fmt.Fprintf does, with every value fit for a terminal.
// A failed write to the terminal has nobody to be told to.
func Printf(w io.Writer, format string, args ...any) {
	forTerminal(args)
	_, _ = fmt.Fprintf(w, format, args...)
}

// Println prints line and a line break.
func Println(w io.Writer, line Text) { Printf(w, "%s\n", line) }

// forTerminal replaces the values a terminal must not see as they are. A
// value fit for it keeps its type, so every verb works on.
func forTerminal(args []any) {
	for i, a := range args {
		var s string
		switch v := a.(type) {
		case Text:
			args[i] = CleanText(string(v))
			continue
		case []byte:
			s = string(v)
		case json.RawMessage:
			s = string(v)
		default:
			s = fmt.Sprint(a)
		}
		if q := Quoted(s); q != s {
			args[i] = q
		}
	}
}

// Printed tells that every character of s is printed; a byte that is no
// character is not.
func Printed(s string) bool {
	return utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}

// Quoted returns s, or s quoted when a character of it is not printed.
func Quoted(s string) string {
	if Printed(s) {
		return s
	}
	return strconv.Quote(s)
}

// CleanText replaces the characters of s that are not printed, other than
// line breaks and tabs.
func CleanText(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || unicode.IsPrint(r) {
			return r
		}
		return unicode.ReplacementChar
	}, s)
}

// CleanJSON writes the characters of a JSON text that are not printed as
// \u escapes: encoding/json leaves the controls after ASCII as they are.
// Outside of strings a JSON text has none but line breaks and tabs.
func CleanJSON(b []byte) []byte {
	if Printed(strings.NewReplacer("\n", "", "\t", "").Replace(string(b))) {
		return b
	}
	var out []byte
	for _, r := range string(b) {
		switch {
		case r == '\n' || r == '\t' || unicode.IsPrint(r):
			out = utf8.AppendRune(out, r)
		case r > 0xFFFF:
			hi, lo := utf16.EncodeRune(r)
			out = fmt.Appendf(out, `\u%04x\u%04x`, hi, lo)
		default:
			out = fmt.Appendf(out, `\u%04x`, r)
		}
	}
	return out
}
