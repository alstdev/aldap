package ldapfilter

import (
	"strings"
	"unicode/utf8"
)

const hexDigits = "0123456789abcdef"

// EscapeValue escapes an assertion value for use inside a filter string
// (RFC 4515 §3): '*', '(', ')', '\' and NUL must be escaped as \XX; this
// implementation also escapes the other C0 control bytes and DEL so that
// normalised filters are safe to log, and every byte that is not part of a
// UTF-8 character (a binary value such as objectSid), because a filter
// string is UTF-8. Other bytes pass through unchanged.
func EscapeValue(v string) string {
	if !needsFilterEscape(v) {
		return v
	}
	var b strings.Builder
	b.Grow(len(v) + 8)
	for i := 0; i < len(v); {
		c := v[i]
		r, size := utf8.DecodeRuneInString(v[i:])
		if filterEscaped(c) || r == utf8.RuneError && size == 1 {
			b.WriteByte('\\')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&0xf])
			i++
			continue
		}
		b.WriteString(v[i : i+size])
		i += size
	}
	return b.String()
}

func needsFilterEscape(v string) bool {
	for i := 0; i < len(v); i++ {
		if filterEscaped(v[i]) {
			return true
		}
	}
	return !utf8.ValidString(v)
}

func filterEscaped(c byte) bool {
	return c == '*' || c == '(' || c == ')' || c == '\\' || c < 0x20 || c == 0x7f
}

// UnescapeValue decodes \XX escapes of a filter assertion value. It fails
// with ErrSyntax on a truncated or non-hex escape or on a raw NUL.
func UnescapeValue(v string) (string, error) {
	p := &parser{s: v, lim: Limits{}.withDefaults()}
	out, err := p.value()
	if err != nil {
		return "", err
	}
	if p.pos != len(v) {
		return "", p.errf("unescaped %q in value", v[p.pos])
	}
	return out, nil
}
