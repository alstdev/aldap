package config

// This file: the words of the organization a new password must not
// contain (SPEC §42.13): what counts as a word, and the words of a name,
// of a host and of the root of a directory. The core lists the words
// (cmd/aldap/orgwords.go) and internal/vault compares them.

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"

	"aldap/internal/ldapfilter"
)

// Bounds of vault.policy.deny_words. The length bounds a word taken from
// the settings as well: a shorter one would refuse most passwords.
const (
	VaultMinDenyWord  = 4
	VaultMaxDenyWord  = 64
	VaultMaxDenyWords = 200
)

// oidDC is the attribute type dc written as a number (RFC 4519 §2.4).
const oidDC = "0.9.2342.19200300.100.1.25"

func wordRune(r rune) bool { return unicode.IsLetter(r) || unicode.IsDigit(r) }

// CheckDenyWord reports why w is no word of deny_words.
func CheckDenyWord(w string) error {
	switch n := utf8.RuneCountInString(w); {
	case !utf8.ValidString(w) || strings.ContainsFunc(w, func(r rune) bool { return !wordRune(r) }):
		return errors.New("a word is letters and digits only")
	case n < VaultMinDenyWord || n > VaultMaxDenyWord:
		return fmt.Errorf("a word has %d-%d characters", VaultMinDenyWord, VaultMaxDenyWord)
	}
	return nil
}

// ValidateDenyWords checks deny_words, also for the words the console
// keeps.
func ValidateDenyWords(path string, words []string, rep *Report) {
	if len(words) > VaultMaxDenyWords {
		rep.errorf(path+".deny_words", "at most %d words", VaultMaxDenyWords)
	}
	for i, w := range words {
		if err := CheckDenyWord(w); err != nil {
			rep.errorf(fmt.Sprintf("%s.deny_words[%d]", path, i), "%v", err)
		}
	}
}

// WordsOf returns the words of a text: every run of letters and digits
// that is long enough, in lower case, without repeats.
func WordsOf(text string) []string {
	var out []string
	seen := map[string]bool{}
	for _, w := range strings.FieldsFunc(strings.ToLower(text), func(r rune) bool { return !wordRune(r) }) {
		if CheckDenyWord(w) == nil && !seen[w] {
			seen[w] = true
			out = append(out, w)
		}
	}
	return out
}

// WordsOfHost returns the words of a host name or of the domain of a mail
// address without its last part (org, com, ua). A name of one part is
// taken as it is; an address of the network has no words.
func WordsOfHost(host string) []string {
	host = strings.Trim(host, ".")
	if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return nil
	}
	return WordsOf(strings.Join(withoutLast(strings.Split(host, ".")), " "))
}

// WordsOfRoot returns the words of the dc= parts of the root of a
// directory without the last one (org, local), as in WordsOfHost.
func WordsOfRoot(dn string) []string {
	d, err := ldapfilter.ParseDN(dn)
	if err != nil {
		return nil // the validator names it
	}
	var parts []string
	for _, rdn := range d.RDNs {
		for _, a := range rdn.AVAs {
			if (strings.EqualFold(a.Type, "dc") || a.Type == oidDC) && !a.Hex {
				parts = append(parts, a.Value)
			}
		}
	}
	return WordsOf(strings.Join(withoutLast(parts), " "))
}

// withoutLast drops the last of several parts.
func withoutLast(parts []string) []string {
	if len(parts) > 1 {
		return parts[:len(parts)-1]
	}
	return parts
}
