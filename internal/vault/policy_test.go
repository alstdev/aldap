package vault

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func rules(err error) []Rule {
	var pe *PolicyError
	if errors.As(err, &pe) {
		return pe.Rules
	}
	return nil
}

// TestPolicy_Rules covers TESTING 76: every rule on its own and the
// bounds of the lengths.
func TestPolicy_Rules(t *testing.T) {
	conf := Config{Policy: DefaultPolicy()}
	everyKind(&conf)
	def := conf.Policy
	names := []string{"alice.adams", "Alice.Adams@example.org", "al"}
	tests := []struct {
		name string
		pol  func(*Policy)
		pw   string
		want []Rule
	}{
		{"meets every rule", nil, goodPW, nil},
		{"exactly min_length", nil, "Abcdefghijk-123", nil},
		{"one below min_length", nil, "Abcdefghij-123", []Rule{RuleMinLength}},
		{"exactly max_length", nil, "Aa1-" + strings.Repeat("x", 124), nil},
		{"one above max_length", nil, "Aa1-" + strings.Repeat("x", 125), []Rule{RuleMaxLength}},
		{"no upper", nil, "correct-horse-battery-1", []Rule{RuleUpper}},
		{"no lower", nil, "CORRECT-HORSE-BATTERY-1", []Rule{RuleLower}},
		{"no digit", nil, "Correct-horse-battery-x", []Rule{RuleDigit}},
		{"no symbol", nil, "CorrectXhorseXbattery1", []Rule{RuleSymbol}},
		{"space is not a symbol", nil, "Correct horse battery 1", []Rule{RuleSymbol}},
		{"non-ASCII letter", nil, "Correct-horse-battery-1ї", []Rule{RuleASCII}},
		{"control character", nil, "Correct-horse-battery-1\t", []Rule{RuleASCII}},
		{"account name", nil, "My-Alice.Adams-password-1", []Rule{RuleUsername}},
		{"name before @", nil, "9-ALICE.ADAMS-is-here!x", []Rule{RuleUsername}},
		{"a name of two letters is not looked for", nil, "Alpha-horse-battery-1", nil},
		{"several rules at once", nil, "short", []Rule{RuleMinLength, RuleUpper, RuleDigit, RuleSymbol}},
		{"empty", nil, "", []Rule{RuleMinLength, RuleUpper, RuleLower, RuleDigit, RuleSymbol}},
		{"upper not required", func(p *Policy) { p.RequireUpper = false }, "correct-horse-battery-1", nil},
		{"lower not required", func(p *Policy) { p.RequireLower = false }, "CORRECT-HORSE-BATTERY-1", nil},
		{"digit not required", func(p *Policy) { p.RequireDigit = false }, "Correct-horse-battery-x", nil},
		{"symbol not required", func(p *Policy) { p.RequireSymbol = false }, "CorrectXhorseXbattery1", nil},
		{"name allowed", func(p *Policy) { p.DenyUsername = false }, "My-Alice.Adams-password-1", nil},
		{"any script allowed", func(p *Policy) { p.ASCIIOnly = false }, "Пароль-з-літерами-1", nil},
		{"length counts characters, not bytes", func(p *Policy) { p.ASCIIOnly = false; p.MaxLength = 19 }, "Пароль-з-літерами-1", nil},
		{"broken UTF-8", func(p *Policy) { p.ASCIIOnly = false }, "Correct-horse-battery-1\xff", []Rule{RuleEncoding}},
		{"min_length 8", func(p *Policy) { p.MinLength = 8 }, "Abcde-12", nil},
		{"min_length 8, seven characters", func(p *Policy) { p.MinLength = 8 }, "Abcd-12", []Rule{RuleMinLength}},
		{"the defaults, one kind of character", func(p *Policy) { *p = DefaultPolicy() }, "qzkvwmtrxbnplcj", nil},
		{"the defaults, one character less", func(p *Policy) { *p = DefaultPolicy() }, "qzkvwmtrxbnplc", []Rule{RuleMinLength}},
		{"the defaults with a digit", func(p *Policy) { *p = DefaultPolicy(); p.RequireDigit = true }, "qzkvwmtrxbnplcj", []Rule{RuleDigit}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := def
			if tc.pol != nil {
				tc.pol(&p)
			}
			if got := p.Check([]byte(tc.pw), names); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("rules = %v, want %v", got, tc.want)
			}
		})
	}
	err := &PolicyError{Rules: []Rule{RuleMinLength, RuleBreached}}
	if err.Error() != "password does not meet the policy: min_length, breached" {
		t.Fatalf("text: %q", err.Error())
	}
}

func TestPolicyOverride(t *testing.T) {
	n, off := 20, false
	o := PolicyOverride{MinLength: &n, RequireSymbol: &off}
	if o.Empty() || !(PolicyOverride{}).Empty() {
		t.Fatal("Empty")
	}
	got := o.Apply(DefaultPolicy())
	want := DefaultPolicy()
	want.MinLength, want.RequireSymbol = 20, false
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Apply = %+v", got)
	}
	h, m, on := 0, 200, true
	all := PolicyOverride{MinLength: &n, MaxLength: &m, RequireUpper: &off, RequireLower: &off, RequireDigit: &off,
		RequireSymbol: &on, ASCIIOnly: &off, DenyUsername: &off, DenyOrgWords: &off, DenyWords: &[]string{"Kyiv"}, History: &h}
	if got := all.Apply(DefaultPolicy()); !reflect.DeepEqual(got, Policy{MinLength: 20, MaxLength: 200, RequireSymbol: true, DenyWords: []string{"Kyiv"}}) {
		t.Fatalf("Apply of every value = %+v", got)
	}
}

func sha1hex(s string) string {
	sum := sha1.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// TestBreached covers the breached list of TESTING 76.
func TestBreached(t *testing.T) {
	lines := []string{
		"Password-from-a-leak-1",
		"",
		strings.ToUpper(sha1hex("Hashed-in-upper-case-2")),
		sha1hex("Hashed-with-a-count-3") + ":4711",
		"with trailing carriage return\r",
		sha1hex("x") + ":",      // not the digest form: a password
		sha1hex("y") + ":12a",   // the same
		strings.Repeat("z", 40), // 40 characters, not hex: a password
		"p4ssw0rd:with:colons",
	}
	path := filepath.Join(t.TempDir(), "breached.txt")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := LoadBreached(path)
	if err != nil {
		t.Fatal(err)
	}
	if b.Len() != 8 {
		t.Fatalf("%d entries", b.Len())
	}
	for _, in := range []string{"Password-from-a-leak-1", "Hashed-in-upper-case-2", "Hashed-with-a-count-3",
		"with trailing carriage return", sha1hex("x") + ":", sha1hex("y") + ":12a", strings.Repeat("z", 40), "p4ssw0rd:with:colons"} {
		if !b.Contains([]byte(in)) {
			t.Errorf("%q not found", in)
		}
	}
	for _, out := range []string{"password-from-a-leak-1", "x", "y", "", sha1hex("Hashed-in-upper-case-2")} {
		if b.Contains([]byte(out)) {
			t.Errorf("%q found", out)
		}
	}
	var none *Breached
	if none.Contains([]byte("x")) {
		t.Fatal("a missing list contains a password")
	}
	if _, err := LoadBreached(filepath.Join(t.TempDir(), "absent")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("absent file: %v", err)
	}
	if _, err := readBreached(strings.NewReader(strings.Repeat("a", maxBreachedLine+1)), 0); err == nil ||
		!strings.Contains(err.Error(), "longer than") {
		t.Fatalf("long line: %v", err)
	}
	if _, err := readBreached(errReader{}, 0); err == nil {
		t.Fatal("read error lost")
	}
	// A file past the limit is refused before it is read.
	big := filepath.Join(t.TempDir(), "big")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(MaxBreachedFile + 1); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if _, err := LoadBreached(big); !errors.Is(err, errBreachedSize) {
		t.Fatalf("large file: %v", err)
	}
	// A stream that grows past the limit while it is read.
	if _, err := readBreached(&lineStream{left: MaxBreachedFile + 2}, 0); !errors.Is(err, errBreachedSize) {
		t.Fatalf("large stream: %v", err)
	}
}

// TestReadBreached_MaxEntries checks that a list by link keeps its first
// entries and that a check of a list keeps none of them.
func TestReadBreached_MaxEntries(t *testing.T) {
	t.Parallel()
	list := "first-password-1\n\nsecond-password-2\n" + sha1hex("third-password-3") + ":7\nfourth-password-4\n"
	tests := []struct {
		name string
		max  int
		in   []string
		out  []string
	}{
		{"all", 0, []string{"first-password-1", "second-password-2", "third-password-3", "fourth-password-4"}, nil},
		{"two", 2, []string{"first-password-1", "second-password-2"}, []string{"third-password-3", "fourth-password-4"}},
		{"more than the list", 10, []string{"first-password-1", "fourth-password-4"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b, err := ReadBreached(strings.NewReader(list), tt.max)
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range tt.in {
				if !b.Contains([]byte(p)) {
					t.Errorf("%q not found", p)
				}
			}
			for _, p := range tt.out {
				if b.Contains([]byte(p)) {
					t.Errorf("%q found past the limit", p)
				}
			}
			n, err := CheckBreached(strings.NewReader(list), tt.max)
			if err != nil || n != b.Len() {
				t.Errorf("check: %d entries, %v; read: %d", n, err, b.Len())
			}
		})
	}
	// The format is checked within the limit only, as it is read.
	for _, bad := range []string{"", "\n\n", "pass\x00word\n"} {
		if _, err := CheckBreached(strings.NewReader(bad), 5); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := ReadBreached(&lineStream{left: MaxBreachedFile + 2}, 0); !errors.Is(err, errBreachedSize) {
		t.Fatalf("large stream: %v", err)
	}
}

// TestMergeBreached checks the list of SPEC §31.8 made of the file and the
// copies of the lists by link.
func TestMergeBreached(t *testing.T) {
	t.Parallel()
	read := func(s string) *Breached {
		t.Helper()
		b, err := ReadBreached(strings.NewReader(s), 0)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	file := read("from-the-file-1\nshared-password-2\n")
	link := read("shared-password-2\nfrom-a-link-3\nfrom-a-link-3\n")
	if link.Len() != 2 {
		t.Fatalf("repeated entry kept: %d", link.Len())
	}
	m := MergeBreached(file, nil, link)
	if m.Len() != 3 {
		t.Fatalf("%d entries, want 3", m.Len())
	}
	for _, p := range []string{"from-the-file-1", "shared-password-2", "from-a-link-3"} {
		if !m.Contains([]byte(p)) {
			t.Errorf("%q not found", p)
		}
	}
	if m.Contains([]byte("not-in-any-list")) {
		t.Error("a password outside the lists found")
	}
	if file.Len() != 2 || link.Len() != 2 {
		t.Error("a merged list changed")
	}
	if MergeBreached() != nil || MergeBreached(nil, nil) != nil {
		t.Error("no lists give a list")
	}
	if one := MergeBreached(nil, file); one.Len() != 2 || !one.Contains([]byte("from-the-file-1")) {
		t.Error("one list changed by the merge")
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }

// lineStream yields lines of 4000 characters.
type lineStream struct{ left, pos int }

func (l *lineStream) Read(p []byte) (int, error) {
	if l.left <= 0 {
		return 0, io.EOF
	}
	n := min(len(p), l.left)
	for i := range p[:n] {
		p[i] = 'a'
		if l.pos++; l.pos%4001 == 0 {
			p[i] = '\n'
		}
	}
	l.left -= n
	return n, nil
}

// TestSetPassword_Policy covers TESTING 76 through the vault: the
// breached list and the history.
func TestSetPassword_Policy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "breached.txt")
	if err := os.WriteFile(path, []byte("Leaked-password-number-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	breached, err := LoadBreached(path)
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, everyKind, func(c *Config) { c.Breached = breached; c.Policy.History = 3 })
	ctx := context.Background()

	if got := rules(f.v.SetPassword(ctx, alice, []byte("Leaked-password-number-1"), ViaLink)); !reflect.DeepEqual(got, []Rule{RuleBreached}) {
		t.Fatalf("breached: %v", got)
	}
	if got := rules(f.v.SetPassword(ctx, alice, []byte("leaked"), ViaLink)); !reflect.DeepEqual(got,
		[]Rule{RuleMinLength, RuleUpper, RuleDigit, RuleSymbol}) {
		t.Fatalf("several rules: %v", got)
	}
	if got := rules(f.v.SetPassword(ctx, alice, []byte("Alice.Adams-is-my-name-1"), ViaLink)); !reflect.DeepEqual(got, []Rule{RuleUsername}) {
		t.Fatalf("name: %v", got)
	}
	if has, err := f.v.Has(alice.Key); has || err != nil {
		t.Fatalf("a refused password was kept: %v %v", has, err)
	}
	if len(f.ev.take()) != 0 {
		t.Fatal("event for a refused password")
	}

	pw := func(i int) []byte { return []byte("History-password-no-" + string(rune('0'+i))) }
	set := func(i int) error { return f.v.SetPassword(ctx, alice, pw(i), ViaChange) }
	for i := 1; i <= 3; i++ {
		if err := set(i); err != nil {
			t.Fatalf("password %d: %v", i, err)
		}
	}
	// The last three are refused, the one in force included.
	for i := 1; i <= 3; i++ {
		if got := rules(set(i)); !reflect.DeepEqual(got, []Rule{RuleHistory}) {
			t.Fatalf("password %d again: %v", i, got)
		}
	}
	if err := set(4); err != nil {
		t.Fatal(err)
	}
	// Password 1 is now the fourth back: allowed again.
	if err := set(1); err != nil {
		t.Fatalf("password out of the history: %v", err)
	}
	r, err := f.v.password(alice.Key)
	if err != nil || len(r.History) != 2 {
		t.Fatalf("record keeps %d older hashes: %v", len(r.History), err)
	}
	// The history is per account.
	if err := f.v.SetPassword(ctx, bob, pw(1), ViaLink); err != nil {
		t.Fatalf("another account: %v", err)
	}

	// history = 0: nothing is remembered, the same password may be set
	// again.
	zero := 0
	if err := f.v.SetPolicyOverride(PolicyOverride{History: &zero}); err != nil {
		t.Fatal(err)
	}
	if err := set(1); err != nil {
		t.Fatalf("history 0: %v", err)
	}
	if r, _ := f.v.password(alice.Key); len(r.History) != 0 {
		t.Fatalf("history 0 keeps %d hashes", len(r.History))
	}
	// history = 1: only the password in force.
	one := 1
	if err := f.v.SetPolicyOverride(PolicyOverride{History: &one}); err != nil {
		t.Fatal(err)
	}
	if got := rules(set(1)); !reflect.DeepEqual(got, []Rule{RuleHistory}) {
		t.Fatalf("history 1, password in force: %v", got)
	}
	if err := set(2); err != nil {
		t.Fatal(err)
	}
	if err := set(1); err != nil {
		t.Fatalf("history 1, password before the last: %v", err)
	}
}
