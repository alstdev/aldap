package events

import (
	"encoding/json"
	"regexp"
	"unicode/utf8"
)

// passwordTerm matches a filter term on a password attribute; the value is
// replaced by *** (SPEC §6: unicodePwd/userPassword values never leave the
// process). The attribute may carry options (;binary) or a matching rule.
var passwordTerm = regexp.MustCompile(`(?i)\((userpassword|unicodepwd)([;:][^=~<>]*)?(=|~=|>=|<=)[^)]*\)`)

// RedactFilter replaces the values of password attributes in an RFC 4515
// filter string with ***.
func RedactFilter(s string) string {
	return passwordTerm.ReplaceAllString(s, "($1$2$3***)")
}

// redactData applies RedactFilter to the filter fields of an event's data.
func redactData(d map[string]any) {
	for _, k := range []string{"filter_norm", "filter"} {
		if s, ok := d[k].(string); ok {
			d[k] = RedactFilter(s)
		}
	}
}

// maxRecordBytes bounds a record (SPEC §9: the ring buffer is buffer_size
// records of bounded size, whatever a client sent). Producers clip tighter;
// this is the last line.
const maxRecordBytes = 64 << 10

// clipRecord cuts a record that is over maxRecordBytes, more at every turn:
// long strings first, then long lists. Whatever is left too long then goes
// whole. It notes the size of the record.
func clipRecord(r *Record) {
	for _, limit := range []struct{ field, list int }{{maxRecordBytes / 2, 0}, {4 << 10, 0}, {1 << 10, 1000}, {128, 100}} {
		if r.size = recordSize(r); r.size <= maxRecordBytes {
			return
		}
		r.Truncated = true
		r.Account, r.Reason = clipField(r.Account, limit.field), clipField(r.Reason, limit.field)
		for k, v := range r.Data {
			r.Data[k] = clipValue(v, limit.field, limit.list)
		}
	}
	if r.size = recordSize(r); r.size > maxRecordBytes {
		r.Data = map[string]any{}
		r.size = recordSize(r)
	}
}

// clipValue cuts the strings of v to field bytes and its lists to list
// values (0: all), without changing v: the producer may hold it.
func clipValue(v any, field, list int) any {
	cut := func(n int) int {
		if list > 0 {
			return min(n, list)
		}
		return n
	}
	switch x := v.(type) {
	case string:
		return clipField(x, field)
	case []string:
		out := make([]string, cut(len(x)))
		for i := range out {
			out[i] = clipField(x[i], field)
		}
		return out
	case []any:
		out := make([]any, cut(len(x)))
		for i := range out {
			out[i] = clipValue(x[i], field, list)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = clipValue(e, field, list)
		}
		return out
	}
	return v
}

// Room a record takes beside the text it holds, and a value beside its own.
const (
	recordRoom = 512
	valueRoom  = 32
)

// recordSize is about what a record takes in memory, and no less than its
// JSON.
func recordSize(r *Record) int {
	n := recordRoom + valueSize(r.Data)
	for _, s := range []string{r.Host, r.Profile, r.ConnID, r.ClientIP, r.Account, r.AccountHash, r.Reason, r.Upstream, r.UpstreamServer} {
		n += textSize(s)
	}
	return n
}

func valueSize(v any) int {
	n := valueRoom
	switch x := v.(type) {
	case nil, bool, int, int64, uint64, float64:
	case string:
		n += textSize(x)
	case []string:
		for _, s := range x {
			n += valueRoom + textSize(s)
		}
	case []any:
		for _, e := range x {
			n += valueSize(e)
		}
	case map[string]any:
		for k, e := range x {
			n += textSize(k) + valueSize(e)
		}
	default: // a type of a producer: rare, and as long as its JSON
		b, err := json.Marshal(v)
		if err != nil {
			return n // Record.JSON says so
		}
		n += len(b)
	}
	return n
}

// textSize is the length of s in JSON, or a little more.
func textSize(s string) int {
	n := 0
	for i, w := 0, 0; i < len(s); i += w {
		var size int
		size, w = letterSize(s[i:])
		n += size
	}
	return n
}

// letterSize is the length of the first letter of s in JSON and in s.
func letterSize(s string) (size, width int) {
	r, w := utf8.DecodeRuneInString(s)
	switch {
	case r == utf8.RuneError && w == 1, r < 0x20, r == '<', r == '>', r == '&', r == 0x2028, r == 0x2029:
		return 6, w // \uXXXX
	case r == '"', r == '\\':
		return 2, w
	}
	return w, w
}

// ClipText cuts s to at most limit bytes of JSON, with a mark at its end.
func ClipText(s string, limit int) string {
	n := 0
	for i, w := 0, 0; i < len(s); i += w {
		var size int
		if size, w = letterSize(s[i:]); n+size > limit {
			return s[:i] + "…"
		}
		n += size
	}
	return s
}

func clipField(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	const marker = "…"
	cut := limit - len(marker)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + marker
}
