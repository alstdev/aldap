package totp

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
)

// rfcSecret is the SHA-1 test secret of RFC 6238 Appendix B.
var rfcSecret = []byte("12345678901234567890")

// TestCode_RFC6238 checks the SHA-1 vectors of RFC 6238 Appendix B (the
// last six digits of the eight-digit values).
func TestCode_RFC6238(t *testing.T) {
	tests := []struct {
		unix int64
		want string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
		{20000000000, "353130"},
	}
	for _, tc := range tests {
		if got := Code(rfcSecret, Step(time.Unix(tc.unix, 0))); got != tc.want {
			t.Errorf("Code at %d = %s, want %s", tc.unix, got, tc.want)
		}
	}
}

func TestStep_Boundaries(t *testing.T) {
	tests := []struct {
		unix int64
		want uint64
	}{{-5, 0}, {0, 0}, {29, 0}, {30, 1}, {59, 1}, {60, 2}}
	for _, tc := range tests {
		if got := Step(time.Unix(tc.unix, 0)); got != tc.want {
			t.Errorf("Step(%d) = %d, want %d", tc.unix, got, tc.want)
		}
	}
}

func TestVerify_Window(t *testing.T) {
	now := time.Unix(1111111111, 0)
	cur := Step(now)
	tests := []struct {
		name string
		step uint64
		last uint64
		// strict is what a tolerance of 0 finds, wide what 1 does.
		strict, wide Match
	}{
		{"current", cur, 0, Accepted, Accepted},
		{"previous", cur - 1, 0, Neighbor, Accepted},
		{"next", cur + 1, 0, Neighbor, Accepted},
		{"two back", cur - 2, 0, NoMatch, NoMatch},
		{"two ahead", cur + 2, 0, NoMatch, NoMatch},
		{"used step", cur, cur, NoMatch, NoMatch},
		{"used previous step", cur - 1, cur - 1, NoMatch, NoMatch},
		{"used next step", cur + 1, cur + 1, NoMatch, NoMatch},
		{"older than used", cur - 1, cur, NoMatch, NoMatch},
		{"newer than used", cur + 1, cur, Neighbor, Accepted},
		{"after an older used step", cur, cur - 1, Accepted, Accepted},
	}
	for _, tc := range tests {
		for tolerance, want := range []Match{tc.strict, tc.wide} {
			t.Run(fmt.Sprintf("%s, tolerance %d", tc.name, tolerance), func(t *testing.T) {
				step, m := Verify(rfcSecret, Code(rfcSecret, tc.step), now, tc.last, tolerance)
				if m != want {
					t.Fatalf("match = %v, want %v", m, want)
				}
				if m == Accepted && step != tc.step || m != Accepted && step != 0 {
					t.Fatalf("step = %d for %d", step, tc.step)
				}
			})
		}
	}
}

func TestVerify_Refusals(t *testing.T) {
	now := time.Unix(1111111111, 0)
	good := Code(rfcSecret, Step(now))
	tests := []struct {
		name   string
		secret []byte
		code   string
	}{
		{"wrong code", rfcSecret, wrongCode(good)},
		{"short", rfcSecret, good[:5]},
		{"long", rfcSecret, good + "0"},
		{"letters", rfcSecret, "12a456"},
		{"empty", rfcSecret, ""},
		{"no secret", nil, good},
		{"other secret", []byte("09876543210987654321"), good},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for tolerance := range MaxTolerance + 1 {
				if _, m := Verify(tc.secret, tc.code, now, 0, tolerance); m != NoMatch {
					t.Fatalf("tolerance %d: %v", tolerance, m)
				}
			}
		})
	}
}

// TestVerify_NearEpoch covers the steps that have no predecessor.
func TestVerify_NearEpoch(t *testing.T) {
	now := time.Unix(10, 0)
	if step, m := Verify(rfcSecret, Code(rfcSecret, 1), now, 0, 1); m != Accepted || step != 1 {
		t.Fatalf("next step at the epoch: step %d, %v", step, m)
	}
	// Step 0 can never be newer than "no step used yet".
	if _, m := Verify(rfcSecret, Code(rfcSecret, 0), now, 0, 1); m != NoMatch {
		t.Fatal("step 0 accepted")
	}
}

func wrongCode(c string) string {
	b := []byte(c)
	b[0] = '0' + (b[0]-'0'+1)%10
	return string(b)
}

func TestNewSecret(t *testing.T) {
	a, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != SecretBytes || bytes.Equal(a, b) {
		t.Fatalf("secrets: %d bytes, equal %v", len(a), bytes.Equal(a, b))
	}
}

// SPEC §35.3: a separator before the code may be part of the password.
func TestReadings(t *testing.T) {
	t.Parallel()
	for in, want := range map[string][]string{
		"secret": {"secret"}, "secret@": {"secret", "secret@"}, "secret@@": {"secret@", "secret@@"},
		"a@b": {"a@b"}, "@": {"@"}, "": {""}, "@x": {"@x"}, "пароль@": {"пароль", "пароль@"},
	} {
		got := Readings([]byte(in))
		if len(got) != len(want) {
			t.Errorf("Readings(%q) = %q, want %q", in, got, want)
			continue
		}
		for i := range got {
			if string(got[i]) != want[i] {
				t.Errorf("Readings(%q)[%d] = %q, want %q", in, i, got[i], want[i])
			}
		}
	}
}

func TestSplitPassword(t *testing.T) {
	tests := []struct {
		in       string
		password string
		code     string
		ok       bool
	}{
		{"secret123456", "secret", "123456", true},
		{"pass 12 000000", "pass 12 ", "000000", true},
		{"1234567", "1", "234567", true},
		{"123456", "", "", false},
		{"", "", "", false},
		{"secret12345", "", "", false},
		{"secret12345a", "", "", false},
		{"secret１２３４５６", "", "", false},
		{"secret-123456", "secret-", "123456", true},
	}
	for _, tc := range tests {
		p, c, ok := SplitPassword([]byte(tc.in))
		if ok != tc.ok || string(p) != tc.password || c != tc.code {
			t.Errorf("SplitPassword(%q) = %q, %q, %v; want %q, %q, %v", tc.in, p, c, ok, tc.password, tc.code, tc.ok)
		}
	}
}

func FuzzSplitPassword(f *testing.F) {
	for _, s := range []string{"secret123456", "123456", "", "a000000", "\x00\xff123456", "secret12345"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		in := append([]byte(nil), b...)
		p, c, ok := SplitPassword(b)
		if !bytes.Equal(in, b) {
			t.Fatal("input changed")
		}
		if !ok {
			if p != nil || c != "" {
				t.Fatalf("refused with a result: %q %q", p, c)
			}
			return
		}
		if len(p) == 0 || !ValidCode(c) || string(p)+c != string(b) {
			t.Fatalf("split %q into %q and %q", b, p, c)
		}
	})
}

// TestSecretText covers the text form of a secret: what EncodeSecret
// writes DecodeSecret reads, in the spellings authenticator applications
// and people produce.
func TestSecretText(t *testing.T) {
	sec := []byte("12345678901234567890") // RFC 6238 appendix B
	const text = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if got := EncodeSecret(sec); got != text {
		t.Fatalf("EncodeSecret = %q", got)
	}
	accepted := []string{
		text,
		strings.ToLower(text),
		text + "\n",
		" GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ \r\n",
		"GEZD-GNBV-GY3T-QOJQ-GEZD-GNBV-GY3T-QOJQ",
		text + "======",
	}
	for _, in := range accepted {
		got, err := DecodeSecret(in)
		if err != nil || !bytes.Equal(got, sec) {
			t.Errorf("DecodeSecret(%q) = %v", in, err)
		}
	}
	long := make([]byte, MaxSecretBytes)
	if got, err := DecodeSecret(EncodeSecret(long)); err != nil || len(got) != MaxSecretBytes {
		t.Errorf("a secret of MaxSecretBytes: %v", err)
	}
	refused := map[string]string{
		"empty":     "",
		"short":     EncodeSecret(sec[:SecretBytes-1]),
		"not_b32":   "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJ1",
		"too_long":  EncodeSecret(make([]byte, MaxSecretBytes+1)),
		"huge":      strings.Repeat("A", 1<<16),
		"non_ascii": "ГЕЗДГНБВГЫ3ТQOJQGEZDGNBVGY3TQOJQ",
	}
	for name, in := range refused {
		if got, err := DecodeSecret(in); !errors.Is(err, ErrSecretFormat) || got != nil {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if strings.Contains(ErrSecretFormat.Error(), text) {
		t.Error("the error carries a secret")
	}
	fresh, err := NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	if back, err := DecodeSecret(EncodeSecret(fresh)); err != nil || !bytes.Equal(back, fresh) {
		t.Errorf("round trip of a new secret: %v", err)
	}
}

func TestKeyURI(t *testing.T) {
	const text = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	got := KeyURI(Issuer, "rescue", text)
	if want := "otpauth://totp/Insigno:rescue?algorithm=SHA1&digits=6&issuer=Insigno&period=30&secret=" + text; got != want {
		t.Errorf("KeyURI = %q, want %q", got, want)
	}
	// Characters of a name cannot change the structure of the URI.
	u, err := url.Parse(KeyURI(Issuer, "a b/c?d&secret=x#e", text))
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "otpauth" || u.Host != "totp" || u.Path != "/Insigno:a b/c?d&secret=x#e" || u.Fragment != "" ||
		len(u.Query()["secret"]) != 1 || u.Query().Get("secret") != text {
		t.Errorf("escaped URI = %q", u.String())
	}
	// Without an issuer the entry is named by the account alone.
	got = KeyURI("", "j.smith", text)
	if want := "otpauth://totp/j.smith?algorithm=SHA1&digits=6&period=30&secret=" + text; got != want {
		t.Errorf("KeyURI without an issuer = %q, want %q", got, want)
	}
	// An issuer of several words is escaped in the label and in the
	// parameter.
	u, err = url.Parse(KeyURI("Example Org", "j.smith", text))
	if err != nil {
		t.Fatal(err)
	}
	if u.Path != "/Example Org:j.smith" || u.Query().Get("issuer") != "Example Org" || strings.Contains(u.String(), " ") {
		t.Errorf("issuer of two words = %q", u.String())
	}
}

// TestWithoutSeparator covers TESTING 301: a directory password has one
// reading; one that ends with the separator is typed with two.
func TestWithoutSeparator(t *testing.T) {
	for in, want := range map[string]string{"": "", "@": "", "@@": "@", "secret": "secret", "secret@": "secret", "secret@@": "secret@", "@secret": "@secret"} {
		if got := string(WithoutSeparator([]byte(in))); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
