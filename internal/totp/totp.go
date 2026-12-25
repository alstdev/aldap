// Package totp implements the 2FA codes of SPEC §19.1: time-based one-time
// passwords of RFC 6238 with HMAC-SHA-1, six digits and a 30 s step, the
// tolerance of SPEC §43.2 and the rule that a step is accepted once. It also splits the "password and code" string of applications
// (SPEC §19.3). The package keeps no state: the secret and the last used
// step live in the store (internal/vault).
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 with HMAC-SHA-1 is what authenticator applications implement (SPEC §19.1); HMAC does not rely on collision resistance
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Parameters of SPEC §19.1.
const (
	// Digits is the length of a code.
	Digits = 6
	// Period is the time step.
	Period = 30 * time.Second
	// SecretBytes is the size of a secret (160 bits).
	SecretBytes = 20
	// MaxTolerance is the largest tolerance: how many steps before and after
	// the current one are accepted (SPEC §43.2).
	MaxTolerance = 1
)

// NewSecret returns a random secret.
func NewSecret() ([]byte, error) {
	s := make([]byte, SecretBytes)
	if _, err := rand.Read(s); err != nil {
		return nil, err
	}
	return s, nil
}

// secretEncoding is the text form of a secret: base32 without padding,
// the form authenticator applications take (otpauth key URI).
var secretEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// MaxSecretBytes bounds a secret given as text.
const MaxSecretBytes = 64

// ErrSecretFormat reports a secret text that is not base32 or is shorter
// than SecretBytes. It never carries the text.
var ErrSecretFormat = errors.New("totp: the secret must be base32 of at least 160 bits")

// EncodeSecret returns the text form of a secret.
func EncodeSecret(secret []byte) string { return secretEncoding.EncodeToString(secret) }

// DecodeSecret parses the text form of a secret: base32, upper or lower
// case, with or without padding, spaces and line ends ignored.
func DecodeSecret(text string) ([]byte, error) {
	clean := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t', '\r', '\n', '-', '=':
			return -1
		}
		return unicode.ToUpper(r)
	}, text)
	if len(clean) > secretEncoding.EncodedLen(MaxSecretBytes) {
		return nil, ErrSecretFormat
	}
	b, err := secretEncoding.DecodeString(clean)
	if err != nil || len(b) < SecretBytes {
		return nil, ErrSecretFormat
	}
	return b, nil
}

// Issuer names the entries of new enrolments in the authenticator
// application (SPEC §41.1). An entry connected earlier keeps its name.
const Issuer = "Insigno"

// KeyURI returns the otpauth key URI of a secret given in its text form:
// what an authenticator application reads from a QR code. The parameters
// state the defaults this package uses (SHA-1, 6 digits, 30 seconds).
// Without an issuer the entry is named by the account alone. A colon
// separates the issuer from the account, so the issuer must not hold
// one.
func KeyURI(issuer, account, secretText string) string {
	q := url.Values{}
	q.Set("secret", secretText)
	label := account
	if issuer != "" {
		q.Set("issuer", issuer)
		label = issuer + ":" + account
	}
	q.Set("algorithm", "SHA1")
	q.Set("digits", strconv.Itoa(Digits))
	q.Set("period", strconv.Itoa(int(Period/time.Second)))
	u := url.URL{
		Scheme:   "otpauth",
		Host:     "totp",
		Path:     "/" + label,
		RawQuery: q.Encode(),
	}
	return u.String()
}

// Step is the number of the time step t falls in (RFC 6238 §4.2, T0 = 0).
// A time before 1970 is step 0.
func Step(t time.Time) uint64 {
	u := t.Unix()
	if u < 0 {
		return 0
	}
	return uint64(u) / uint64(Period/time.Second)
}

// Code returns the code of a step (RFC 4226 §5.3 over RFC 6238 §4.2).
func Code(secret []byte, step uint64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], step)
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	v %= 1_000_000
	var out [Digits]byte
	for i := Digits - 1; i >= 0; i-- {
		out[i] = byte('0' + v%10)
		v /= 10
	}
	return string(out[:])
}

// ValidCode reports whether s has the form of a code: six ASCII digits.
func ValidCode(s string) bool {
	if len(s) != Digits {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// Match is what Verify found about a code.
type Match int

const (
	// NoMatch is the code of no step around now, or of a step used already.
	NoMatch Match = iota
	// Neighbor is the right code of the step before or after the current one,
	// which the tolerance leaves out. It is refused, but nobody guessed it
	// (SPEC §43.2).
	Neighbor
	// Accepted is the code of a step within the tolerance.
	Accepted
)

// Verify checks code against the steps around now: the current one and
// tolerance steps (0 or 1) before and after it. It returns the step of an
// accepted code. A step not later than last (the last step used for this
// secret; 0 = none) is not accepted: a code works once. Every candidate
// step is compared whatever the tolerance is, so the time does not tell
// which one matched.
func Verify(secret []byte, code string, now time.Time, last uint64, tolerance int) (step uint64, m Match) {
	if !ValidCode(code) || len(secret) == 0 {
		return 0, NoMatch
	}
	cur := Step(now)
	for d := -MaxTolerance; d <= MaxTolerance; d++ {
		if d < 0 && cur < uint64(-d) {
			continue
		}
		s := cur + uint64(d) // d is within ±MaxTolerance and cur >= -d was checked
		match := subtle.ConstantTimeCompare([]byte(Code(secret, s)), []byte(code)) == 1
		switch {
		case !match || s <= last || m == Accepted:
		case max(d, -d) <= tolerance:
			step, m = s, Accepted
		default:
			m = Neighbor
		}
	}
	return step, m
}

// Separator may stand between the password and the code of a bind
// password (SPEC §35.3): «password@123456» reads as «password123456». It
// is fixed, not a setting.
const Separator = '@'

// Readings returns the own passwords the part before the code may stand
// for (SPEC §35.3), in the order they are tried: without the separator at
// its end, then as typed, for a password that itself ends with it. One
// reading without a separator, or when nothing is left before it. The
// readings alias password.
func Readings(password []byte) [][]byte {
	n := len(password) - 1
	if n < 1 || password[n] != Separator {
		return [][]byte{password}
	}
	return [][]byte{password[:n], password}
}

// WithoutSeparator returns the directory password the part before the code
// stands for (SPEC §35.3): one separator at its end is dropped, so a
// password that itself ends with it is typed with two. There is no other
// reading: a sign-in is at most one bind in the directory. The result is
// empty when nothing but the separator is left; it aliases password.
func WithoutSeparator(password []byte) []byte {
	if n := len(password) - 1; n >= 0 && password[n] == Separator {
		return password[:n]
	}
	return password
}

// SplitPassword splits the bind password of a profile with second_factor =
// "totp" (SPEC §19.3): the password followed by the six digits of the
// code; a separator between them stays with the password (Readings). ok is
// false when the string does not end in six digits or leaves no password.
// password aliases b.
func SplitPassword(b []byte) (password []byte, code string, ok bool) {
	if len(b) <= Digits {
		return nil, "", false
	}
	tail := string(b[len(b)-Digits:])
	if !ValidCode(tail) {
		return nil, "", false
	}
	return b[:len(b)-Digits], tail, true
}
