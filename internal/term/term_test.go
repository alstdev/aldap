package term

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// forged is a value that erases the line before it and writes another.
const forged = "bob\x1b[2K\x1b[1A\r\ndn: uid=forged\u009b2K\u202e"

// controls tells whether s holds what a terminal obeys.
func controls(s string) bool { return strings.ContainsAny(s, "\x1b\r\u009b\u202e\x07") }

func TestPrintf_Values(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		format string
		arg    any
		want   string
	}{
		{"%s", "Олена Коваль, O'Neil", "Олена Коваль, O'Neil"},
		{"%-6s|", "ab", "ab    |"},
		{"%5.1f", 2.25, "  2.2"},
		{"%d", 1500 * time.Millisecond, "1500000000"},
		{"%s", "a\tb", `"a\tb"`},
		{"%s", "a\nb", `"a\nb"`},
		{"%s", "\x9b2K", `"\x9b2K"`},
		{"%s", forged, `"bob\x1b[2K\x1b[1A\r\ndn: uid=forged\u009b2K\u202e"`},
		{"%v", errors.New("no \x1b[2K"), `"no \x1b[2K"`},
		{"%v", []string{"a", "\x1b"}, `"[a \x1b]"`},
		{"%s", []byte("a\x1b"), `"a\x1b"`},
		{"%s", json.RawMessage("a\x1b"), `"a\x1b"`},
		{"%s", Text("a\n\tb\x1b[2K\r"), "a\n\tb\uFFFD[2K\uFFFD"},
		{"%v", nil, "<nil>"},
	} {
		var b bytes.Buffer
		Printf(&b, c.format, c.arg)
		if b.String() != c.want {
			t.Errorf("Printf(%q, %q) = %q, want %q", c.format, c.arg, b.String(), c.want)
		}
	}
	for _, s := range []string{`{"a":"b"}` + "\n", "{\n\t\"a\": \"\u009b2K\u202e\u007f\U000e0001\"\n}\n"} {
		var want, got any
		out := CleanJSON([]byte(s))
		if json.Unmarshal([]byte(s), &want) != nil || json.Unmarshal(out, &got) != nil || controls(string(out)) {
			t.Fatalf("CleanJSON(%q) = %q", s, out)
		}
		a, _ := json.Marshal(want)
		b, _ := json.Marshal(got)
		if !bytes.Equal(a, b) {
			t.Errorf("CleanJSON changed %s to %s", a, b)
		}
	}
}
