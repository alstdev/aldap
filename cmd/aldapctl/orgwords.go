package main

// This file: the words of the organization a password must not contain
// (SPEC §42.13) in aldapctl settings: the rule, the words of the
// administrator and the words the core collected from the settings.

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"aldap/internal/config"
	"aldap/internal/vault"
)

// Keys of the words in aldapctl settings.
const (
	setDenyOrgWords = setPolicy + "deny_org_words"
	setDenyWords    = setPolicy + "deny_words"
	// noWords is the value of deny_words for no word at all; "none" could
	// be a word itself.
	noWords = "-"
)

// orgWordsView mirrors api.OrgWordsSettings.
type orgWordsView struct {
	Words []struct {
		Word    string   `json:"word"`
		Sources []string `json:"sources"`
	} `json:"words"`
	MaxWords  int `json:"max_words"`
	MinLength int `json:"min_length"`
	MaxLength int `json:"max_length"`
}

// wordsOn reports settings that have the words of the organization: an
// older core has none.
func (v settingsView) wordsOn() bool { return v.Policy != nil && v.Policy.Words.MaxWords > 0 }

// wordRows are the keys of the words.
func (v settingsView) wordRows() []settingRow {
	if !v.wordsOn() {
		return nil
	}
	w, e, st := v.Policy.Words, v.Policy.Effective, v.Policy.Stored
	own := noWords
	if len(e.DenyWords) > 0 {
		own = strings.Join(e.DenyWords, ",")
	}
	return []settingRow{
		{key: setDenyOrgWords, value: fmt.Sprint(e.DenyOrgWords), stored: st.DenyOrgWords != nil},
		{key: setDenyWords, value: own, stored: st.DenyWords != nil,
			rng: fmt.Sprintf("0-%d words of %d-%d letters and digits", w.MaxWords, w.MinLength, w.MaxLength)},
	}
}

// writeOrgWords prints the words the core collected with where each comes
// from, or that they are not used.
func writeOrgWords(w io.Writer, v settingsView) {
	switch {
	case !v.wordsOn():
	case !v.Policy.Effective.DenyOrgWords:
		putf(w, "WARNING: %s = false: a new password may contain the name of the organization or of an application\n", setDenyOrgWords)
	case len(v.Policy.Words.Words) > 0:
		putln(w, "\nWords of the organization a password must not contain (collected from the settings):")
		t := table(w)
		for _, x := range v.Policy.Words.Words {
			putf(t, "%s\t%s\n", x.Word, strings.Join(x.Sources, ", "))
		}
		_ = t.Flush() //nolint:errcheck // terminal output
	}
}

// denyWords collects the values of --set vault.policy.deny_words: words
// apart by commas or a word per --set; an empty value (back to the
// configuration) or "-" (no word) stands alone.
type denyWords struct {
	reset, none bool
	words       []string
}

func (d *denyWords) given() bool { return d.reset || d.none || len(d.words) > 0 }

func (d *denyWords) add(value string) error {
	value = strings.TrimSpace(value)
	alone := value == "" || value == noWords
	if d.reset || d.none || alone && len(d.words) > 0 {
		return usagef("--set %s: an empty value or %s stands alone", setDenyWords, noWords)
	}
	switch value {
	case "":
		d.reset = true
		return nil
	case noWords:
		d.none = true
		return nil
	}
	for w := range strings.SplitSeq(value, ",") {
		w = strings.TrimSpace(w)
		if err := config.CheckDenyWord(w); err != nil {
			return usagef("--set %s: %q: %v", setDenyWords, w, err)
		}
		if !slices.ContainsFunc(d.words, func(x string) bool { return strings.EqualFold(x, w) }) {
			d.words = append(d.words, w)
		}
	}
	return nil
}

// into puts the words given into the request.
func (d *denyWords) into(r *settingsRequest) error {
	switch {
	case !d.given():
	case d.reset:
		r.Policy.DenyWords = nil
	case len(d.words) > config.VaultMaxDenyWords:
		return usagef("--set %s: at most %d words", setDenyWords, config.VaultMaxDenyWords)
	default:
		// Never nil: no word at all is an empty list, not an absent value.
		words := append([]string{}, d.words...)
		r.Policy.DenyWords = &words
	}
	return nil
}

// applyWords sets a key of the words of the organization.
func (v settingsView) applyWords(r *settingsRequest, words *denyWords, key, value string) error {
	if !v.wordsOn() {
		return usagef("--set %s: the server does not keep the words of the organization", key)
	}
	if r.Policy == nil {
		r.Policy = &vault.PolicyOverride{}
	}
	if key == setDenyWords {
		return words.add(value)
	}
	b, err := yesNoValue(key, value)
	if err != nil {
		return err
	}
	r.Policy.DenyOrgWords = b
	return nil
}
