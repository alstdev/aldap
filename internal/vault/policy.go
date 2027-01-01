package vault

// This file: the password policy (SPEC §18.4) and the list of breached
// passwords.

import (
	"bufio"
	"bytes"
	"crypto/sha1" //nolint:gosec // the format of breached-password lists is SHA-1 per line (SPEC §18.4); it is a lookup key, not a protection
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"aldap/internal/config"
	"aldap/internal/secret"
	"aldap/internal/totp"
)

// Policy is the password policy in force.
type Policy struct {
	MinLength     int  `json:"min_length"`
	MaxLength     int  `json:"max_length"`
	RequireUpper  bool `json:"require_upper"`
	RequireLower  bool `json:"require_lower"`
	RequireDigit  bool `json:"require_digit"`
	RequireSymbol bool `json:"require_symbol"`
	ASCIIOnly     bool `json:"ascii_only"`
	DenyUsername  bool `json:"deny_username"`
	History       int  `json:"history"`
	// DenyOrgWords refuses the words the core collects from the settings
	// and DenyWords those of the administrator (SPEC §42.13; orgwords.go).
	DenyOrgWords bool     `json:"deny_org_words"`
	DenyWords    []string `json:"deny_words,omitempty"`
}

// Bounds of the policy values.
const (
	// MinPolicyLength and MaxPolicyLength bound min_length (SPEC §18.4).
	MinPolicyLength = 8
	MaxPolicyLength = 128
	// RecommendedMinLength is the min_length below which the
	// configuration check and the panel warn.
	RecommendedMinLength = 15
	// MaxPasswordLength bounds max_length: what one request may make the
	// hash read.
	MaxPasswordLength = 1024
	// MaxHistory bounds history: every remembered hash costs one
	// computation when a password is set.
	MaxHistory = 24
	// minUsernameLength is the shortest name deny_username looks for: a
	// shorter one would forbid most passwords.
	minUsernameLength = 3
)

// DefaultPolicy returns the defaults of SPEC §18.4.
func DefaultPolicy() Policy {
	return Policy{MinLength: RecommendedMinLength, MaxLength: 128, ASCIIOnly: true, DenyUsername: true, DenyOrgWords: true, History: 5}
}

// Validate checks the bounds.
func (p Policy) Validate() error {
	switch {
	case p.MinLength < MinPolicyLength || p.MinLength > MaxPolicyLength:
		return fmt.Errorf("min_length must be %d-%d", MinPolicyLength, MaxPolicyLength)
	case p.MaxLength < p.MinLength || p.MaxLength > MaxPasswordLength:
		return fmt.Errorf("max_length must be min_length-%d", MaxPasswordLength)
	case p.History < 0 || p.History > MaxHistory:
		return fmt.Errorf("history must be 0-%d", MaxHistory)
	}
	var rep config.Report
	config.ValidateDenyWords("vault.policy", p.DenyWords, &rep)
	if len(rep.Errors) > 0 {
		return fmt.Errorf("%s: %s", rep.Errors[0].Path, rep.Errors[0].Msg)
	}
	return nil
}

// Symbols lists the characters require_symbol accepts: the 32 ASCII
// punctuation characters.
const Symbols = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"

// Rule names a policy rule a password breaks.
type Rule string

// Rules of the policy.
const (
	RuleMinLength Rule = "min_length"
	RuleMaxLength Rule = "max_length"
	RuleUpper     Rule = "require_upper"
	RuleLower     Rule = "require_lower"
	RuleDigit     Rule = "require_digit"
	RuleSymbol    Rule = "require_symbol"
	RuleASCII     Rule = "ascii_only"
	RuleEncoding  Rule = "encoding"
	RuleUsername  Rule = "deny_username"
	RuleOrgWords  Rule = "org_words"
	RuleSeparator Rule = "separator"
	RuleBreached  Rule = "breached"
	RuleHistory   Rule = "history"
)

// PolicyError lists the rules a password breaks. It never carries the
// password.
type PolicyError struct {
	Rules []Rule
	// Words are the words of the organization found in the password
	// (RuleOrgWords). They are parts of it: only the person who typed the
	// password is told them, and the text of the error, which logs may
	// keep, has none.
	Words []string
}

func (e *PolicyError) Error() string {
	s := make([]string, len(e.Rules))
	for i, r := range e.Rules {
		s[i] = string(r)
	}
	return "password does not meet the policy: " + strings.Join(s, ", ")
}

// Check returns the rules password breaks, each rule on its own, in the
// order of the constants. names are the user's names for deny_username.
// The history, the breached list and the words of the organization are
// checked by the vault.
func (p Policy) Check(password []byte, names []string) []Rule {
	var out []Rule
	valid := utf8.Valid(password)
	n := utf8.RuneCount(password)
	if n < p.MinLength {
		out = append(out, RuleMinLength)
	}
	if n > p.MaxLength {
		out = append(out, RuleMaxLength)
	}
	upper, lower, digit, symbol, ascii := classes(password)
	if p.RequireUpper && !upper {
		out = append(out, RuleUpper)
	}
	if p.RequireLower && !lower {
		out = append(out, RuleLower)
	}
	if p.RequireDigit && !digit {
		out = append(out, RuleDigit)
	}
	if p.RequireSymbol && !symbol {
		out = append(out, RuleSymbol)
	}
	switch {
	case p.ASCIIOnly && !ascii:
		out = append(out, RuleASCII)
	case !p.ASCIIOnly && !valid:
		out = append(out, RuleEncoding)
	}
	if p.DenyUsername && containsName(password, names) {
		out = append(out, RuleUsername)
	}
	return out
}

// CheckOwn is Check for a password work applications take: besides the
// policy it must not end with the separator of the password and the 2FA
// code (RuleSeparator, SPEC §35.3), whatever the policy says.
func (p Policy) CheckOwn(password []byte, names []string) []Rule {
	out := p.Check(password, names)
	if endsWithSeparator(password) {
		out = append(out, RuleSeparator)
	}
	return out
}

func endsWithSeparator(password []byte) bool {
	return len(password) > 0 && password[len(password)-1] == totp.Separator
}

// classes reports which kinds of characters the password has and whether
// all of it is printable ASCII.
func classes(password []byte) (upper, lower, digit, symbol, ascii bool) {
	ascii = true
	for _, r := range string(password) {
		switch {
		case unicode.IsUpper(r):
			upper = true
		case unicode.IsLower(r):
			lower = true
		case unicode.IsDigit(r):
			digit = true
		case r < utf8.RuneSelf && strings.ContainsRune(Symbols, r):
			symbol = true
		}
		if r < 0x20 || r > 0x7e {
			ascii = false
		}
	}
	return upper, lower, digit, symbol, ascii
}

// containsName reports whether the password contains one of the names,
// ignoring case. Of user@domain the part before @ is looked for as well.
func containsName(password []byte, names []string) bool {
	low := strings.ToLower(string(password))
	for _, n := range names {
		n = strings.ToLower(strings.TrimSpace(n))
		for _, part := range []string{n, strings.SplitN(n, "@", 2)[0]} {
			if utf8.RuneCountInString(part) >= minUsernameLength && strings.Contains(low, part) {
				return true
			}
		}
	}
	return false
}

// PolicyOverride holds the policy values kept in the store; a nil field
// leaves the value of the configuration (SPEC §18.4).
type PolicyOverride struct {
	MinLength     *int  `json:"min_length,omitempty"`
	MaxLength     *int  `json:"max_length,omitempty"`
	RequireUpper  *bool `json:"require_upper,omitempty"`
	RequireLower  *bool `json:"require_lower,omitempty"`
	RequireDigit  *bool `json:"require_digit,omitempty"`
	RequireSymbol *bool `json:"require_symbol,omitempty"`
	ASCIIOnly     *bool `json:"ascii_only,omitempty"`
	DenyUsername  *bool `json:"deny_username,omitempty"`
	History       *int  `json:"history,omitempty"`
	// The words of the organization (SPEC §42.13).
	DenyOrgWords *bool     `json:"deny_org_words,omitempty"`
	DenyWords    *[]string `json:"deny_words,omitempty"`
	// The lists of breached passwords by link (SPEC §31.8); the core
	// applies them, not Apply.
	BreachedURLs       *[]string `json:"breached_urls,omitempty"`
	BreachedRefresh    *int64    `json:"breached_refresh_s,omitempty"`
	BreachedMaxEntries *int      `json:"breached_max_entries,omitempty"`
	// The age of passwords in seconds (SPEC §31.9; 0 = no limit); the
	// core applies them, not Apply.
	MaxAge        *int64 `json:"max_age_s,omitempty"`
	ConsoleMaxAge *int64 `json:"console_max_age_s,omitempty"`
	ExpireWarning *int64 `json:"expire_warning_s,omitempty"`
	// BreachedOnSignIn is warn or off (SPEC §31.9; must_change comes only
	// from the configuration file); the core applies it, not Apply.
	BreachedOnSignIn *string `json:"breached_on_sign_in,omitempty"`
	// The lock for inactivity in seconds (SPEC §34; 0 = off, for the
	// warning too); the core applies them, not Apply.
	InactiveLockAfter *int64 `json:"inactive_lock_after_s,omitempty"`
	AppInactiveAfter  *int64 `json:"app_inactive_after_s,omitempty"`
	InactiveWarning   *int64 `json:"inactive_warning_s,omitempty"`
}

// Apply returns base with the set values of o.
func (o PolicyOverride) Apply(base Policy) Policy {
	set := func(dst *int, v *int) {
		if v != nil {
			*dst = *v
		}
	}
	flag := func(dst *bool, v *bool) {
		if v != nil {
			*dst = *v
		}
	}
	set(&base.MinLength, o.MinLength)
	set(&base.MaxLength, o.MaxLength)
	flag(&base.RequireUpper, o.RequireUpper)
	flag(&base.RequireLower, o.RequireLower)
	flag(&base.RequireDigit, o.RequireDigit)
	flag(&base.RequireSymbol, o.RequireSymbol)
	flag(&base.ASCIIOnly, o.ASCIIOnly)
	flag(&base.DenyUsername, o.DenyUsername)
	set(&base.History, o.History)
	flag(&base.DenyOrgWords, o.DenyOrgWords)
	if o.DenyWords != nil {
		base.DenyWords = *o.DenyWords
	}
	return base
}

// Only returns o with the values that apply (SPEC §32.11).
func (o PolicyOverride) Only(applies Applies) PolicyOverride {
	dropOthers(&o, PolicyKey, applies)
	return o
}

// Empty reports an override that changes nothing.
func (o PolicyOverride) Empty() bool { return o == PolicyOverride{} }

// MaxBreachedFile is the largest breached_file that is read: the list is
// held in memory, 20 bytes per line.
const MaxBreachedFile = 256 << 20

// maxBreachedLine bounds one line of the list.
const maxBreachedLine = 4096

// Breached is a list of breached passwords: SHA-1 digests, sorted.
type Breached struct {
	sums []byte // sha1.Size bytes per entry
}

// errBreachedSize reports a list that is too large to hold in memory.
var errBreachedSize = errors.New("the list is larger than 256 MiB")

// LoadBreached reads a list with one password or one SHA-1 (40 hex
// digits, optionally followed by ":count") per line. A line of exactly 40
// hex digits is always taken as a digest. A list that cannot serve the
// check is refused: no entries, a zero byte (not plain text), a digest
// with a count in another form, or mostly digests of another kind.
func LoadBreached(path string) (*Breached, error) {
	f, err := secret.OpenRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read-only
	if st, err := f.Stat(); err == nil && st.Size() > MaxBreachedFile {
		return nil, fmt.Errorf("breached_file: %w", errBreachedSize)
	}
	b, err := readBreached(io.LimitReader(f, MaxBreachedFile+1), 0)
	if err != nil {
		return nil, fmt.Errorf("breached_file: %w", err)
	}
	return b, nil
}

// ReadBreached reads a list in the format of LoadBreached from r, at most
// MaxBreachedFile bytes. maxEntries > 0 keeps the first maxEntries
// entries: lists usually begin with the most frequent passwords.
func ReadBreached(r io.Reader, maxEntries int) (*Breached, error) {
	return readBreached(io.LimitReader(r, MaxBreachedFile+1), maxEntries)
}

// CheckBreached reads a list in the format of LoadBreached from r without
// keeping it and returns the number of its entries, at most maxEntries
// when maxEntries > 0.
func CheckBreached(r io.Reader, maxEntries int) (int, error) {
	n := 0
	err := scanBreached(io.LimitReader(r, MaxBreachedFile+1), maxEntries, func([]byte) { n++ })
	return n, err
}

func readBreached(r io.Reader, maxEntries int) (*Breached, error) {
	b := &Breached{}
	if err := scanBreached(r, maxEntries, func(sum []byte) { b.sums = append(b.sums, sum...) }); err != nil {
		return nil, err
	}
	sort.Sort(b)
	b.compact()
	return b, nil
}

// scanBreached passes the SHA-1 digest of every entry of r to add, the
// first maxEntries ones when maxEntries > 0.
func scanBreached(r io.Reader, maxEntries int, add func(sum []byte)) error {
	entries := 0
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, maxBreachedLine), maxBreachedLine)
	var read int64
	var n, foreign int
	for (maxEntries <= 0 || entries < maxEntries) && sc.Scan() {
		line := sc.Bytes()
		n++
		read += int64(len(line)) + 1
		if read > MaxBreachedFile+1 {
			return errBreachedSize
		}
		line = bytes.TrimRight(line, "\r")
		if len(line) == 0 {
			continue
		}
		if bytes.IndexByte(line, 0) >= 0 {
			return fmt.Errorf("line %d holds a zero byte: the list must be plain text", n)
		}
		entries++
		if sum, ok := parseSHA1(line); ok {
			add(sum)
			continue
		}
		switch bare, counted := otherDigest(line); {
		case counted:
			return fmt.Errorf("line %d is a digest with a count in another form than <40 hex digits of SHA-1>:<count>", n)
		case bare:
			foreign++
		}
		sum := sha1.Sum(line) //nolint:gosec // see the import
		add(sum[:])
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return fmt.Errorf("a line is longer than %d bytes", maxBreachedLine)
		}
		return err
	}
	switch {
	case entries == 0:
		return errors.New("the list has no entries")
	case 2*foreign > entries:
		return errors.New("most lines are hex digests other than SHA-1; the list holds passwords or SHA-1 digests")
	}
	return nil
}

// compact drops the repeated digests of a sorted list.
func (b *Breached) compact() {
	n := b.Len()
	if n < 2 {
		return
	}
	w := 1
	for i := 1; i < n; i++ {
		if !bytes.Equal(b.at(i), b.at(w-1)) {
			copy(b.at(w), b.at(i))
			w++
		}
	}
	b.sums = b.sums[:w*sha1.Size]
}

// MergeBreached joins lists into one without repeated entries; nil lists
// are skipped, and the result is nil when every list is nil. The lists
// are not changed.
func MergeBreached(lists ...*Breached) *Breached {
	size := 0
	for _, l := range lists {
		if l != nil {
			size += len(l.sums)
		}
	}
	if size == 0 {
		return nil
	}
	out := &Breached{sums: make([]byte, 0, size)}
	for _, l := range lists {
		if l != nil {
			out.sums = append(out.sums, l.sums...)
		}
	}
	sort.Sort(out)
	out.compact()
	return out
}

// otherDigest tells the lines of digest lists in another form than the
// SHA-1 one: bare is a line of hex digits alone as long as a digest of
// another kind (MD5 and the MD4 of NTLM, SHA-224, SHA-256, SHA-384,
// SHA-512); counted is hex digits as long as a digest, SHA-1 included,
// followed by a separator and a count.
func otherDigest(line []byte) (bare, counted bool) {
	h := 0
	for h < len(line) && isHexDigit(line[h]) {
		h++
	}
	switch h {
	case 2 * sha1.Size, 32, 56, 64, 96, 128:
	default:
		return false, false
	}
	rest := line[h:]
	if len(rest) == 0 {
		return h != 2*sha1.Size, false
	}
	if bytes.IndexByte([]byte(": \t,;"), rest[0]) < 0 {
		return false, false
	}
	count := bytes.TrimSpace(rest[1:])
	if len(count) == 0 {
		return false, false
	}
	for _, c := range count {
		if c < '0' || c > '9' {
			return false, false
		}
	}
	return false, true
}

func isHexDigit(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

// parseSHA1 reads "<40 hex>" or "<40 hex>:<digits>".
func parseSHA1(line []byte) ([]byte, bool) {
	const hexLen = 2 * sha1.Size
	if len(line) < hexLen {
		return nil, false
	}
	if rest := line[hexLen:]; len(rest) > 0 {
		if rest[0] != ':' || len(rest) == 1 {
			return nil, false
		}
		for _, c := range rest[1:] {
			if c < '0' || c > '9' {
				return nil, false
			}
		}
	}
	sum := make([]byte, sha1.Size)
	if _, err := hex.Decode(sum, line[:hexLen]); err != nil {
		return nil, false
	}
	return sum, true
}

// Len, Less and Swap sort the digests.
func (b *Breached) Len() int { return len(b.sums) / sha1.Size }

// Less orders two digests.
func (b *Breached) Less(i, j int) bool { return bytes.Compare(b.at(i), b.at(j)) < 0 }

// Swap exchanges two digests.
func (b *Breached) Swap(i, j int) {
	var tmp [sha1.Size]byte
	copy(tmp[:], b.at(i))
	copy(b.at(i), b.at(j))
	copy(b.at(j), tmp[:])
}

func (b *Breached) at(i int) []byte { return b.sums[i*sha1.Size : (i+1)*sha1.Size] }

// Contains reports whether the password is in the list.
func (b *Breached) Contains(password []byte) bool {
	if b == nil {
		return false
	}
	sum := sha1.Sum(password) //nolint:gosec // see the import
	n := b.Len()
	i := sort.Search(n, func(i int) bool { return bytes.Compare(b.at(i), sum[:]) >= 0 })
	return i < n && bytes.Equal(b.at(i), sum[:])
}
