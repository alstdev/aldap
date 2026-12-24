package admin

// This file: the words of the organization a password must not contain on
// the Settings page (SPEC §42.13): the words the core collected, with
// where they come from, and the field of the words of the administrator.

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"aldap/internal/web/core"
)

// Names of the fields of the words.
const (
	fieldDenyOrgWords = "deny_org_words"
	fieldDenyWords    = "deny_words"
	// fieldAutoWords is the list of the collected words: a value to read.
	fieldAutoWords = "auto_words"
)

// wordSources are the settings the words come from, in the order of the
// list; the texts are settings.auto_words.source.<name>.
var wordSources = []string{"product", "org_name", "controller_name", "page_host", "base_dn", "profile"}

// wordsOn reports settings that have the words of the organization: an
// older core has none.
func wordsOn(pol *core.PolicySettings) bool { return pol != nil && pol.Words.MaxWords > 0 }

// Problems of the field of words.
const (
	wordsCount = "count"
	wordsShape = "shape"
	wordsSize  = "size"
)

// wordProblem is the first problem of the field of words; Line counts
// from 1, empty lines too.
type wordProblem struct {
	Kind string
	Line int
	Word string
}

// maxShownWord bounds a refused word in a message.
const maxShownWord = 40

// wordLines reads the field of words, one per line: empty lines and
// repeats, whatever their case, are dropped. The rules are those of
// config.CheckDenyWord, checked here so that the form names the line (a
// test compares the two); the core checks the words again.
func wordLines(raw string, s core.OrgWordsSettings) ([]string, wordProblem, bool) {
	out := []string{}
	seen := map[string]bool{}
	n := 0
	for line := range strings.Lines(raw) {
		n++
		w := strings.TrimSpace(line)
		if w == "" || seen[strings.ToLower(w)] {
			continue
		}
		size := utf8.RuneCountInString(w)
		switch {
		case !utf8.ValidString(w) || strings.ContainsFunc(w, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }):
			return nil, wordProblem{Kind: wordsShape, Line: n, Word: shownWord(w)}, false
		case size < s.MinLength || size > s.MaxLength:
			return nil, wordProblem{Kind: wordsSize, Line: n, Word: shownWord(w)}, false
		}
		seen[strings.ToLower(w)] = true
		out = append(out, w)
	}
	if len(out) > s.MaxWords {
		return nil, wordProblem{Kind: wordsCount}, false
	}
	return out, wordProblem{}, true
}

// shownWord is a refused line as a message shows it.
func shownWord(w string) string {
	if r := []rune(strings.ToValidUTF8(w, "?")); len(r) > maxShownWord {
		return string(r[:maxShownWord]) + "…"
	}
	return strings.ToValidUTF8(w, "?")
}

// orgWords are the fields of the words in the group policy.
func (f settingFields) orgWords(pol *core.PolicySettings, form settingsForm) []settingView {
	p, s, e := f.p, pol.Words, pol.Effective
	rule := f.check("settings.deny_org_words.", fieldDenyOrgWords, e.DenyOrgWords, form.denyOrgWords)
	if !e.DenyOrgWords {
		rule.Warning = p.T("settings.deny_org_words.warning")
	}
	auto := f.item("settings.auto_words.", fieldAutoWords, p.T("settings.auto_words.off"))
	auto.Kind = fieldFixed
	if e.DenyOrgWords {
		auto.Value, auto.Lines = strings.Join(autoLines(p, s.Words), "\n"), true
	}
	own := f.item("settings.deny_words.", fieldDenyWords, p.T("settings.deny_words.empty"))
	if len(e.DenyWords) > 0 {
		own.Value, own.Lines = strings.Join(e.DenyWords, "\n"), true
	}
	own.Kind, own.Input, own.Max = fieldLinks, form.denyWords, fieldSize(s)
	if e.ASCIIOnly {
		own.Hint += " " + p.T("settings.deny_words.latin")
	}
	if f.refused[fieldDenyWords] {
		own.Error = p.T("settings.deny_words.error_refused")
		if _, pr, ok := wordLines(form.denyWords, s); !ok {
			own.Error = f.wordError(pr, s)
		}
	}
	return []settingView{rule, auto, own}
}

// fieldSize bounds the field: twice what the words take, so that one word
// too many is refused with its message and not cut off.
func fieldSize(s core.OrgWordsSettings) int { return 2 * s.MaxWords * (s.MaxLength + 1) }

// autoLines are the collected words, a line for each setting they come
// from.
func autoLines(p *settingsPage, words []core.OrgWord) []string {
	var out []string
	for _, source := range wordSources {
		var of []string
		for _, w := range words {
			if slices.Contains(w.Sources, source) {
				of = append(of, w.Word)
			}
		}
		if len(of) > 0 {
			out = append(out, p.T("settings.auto_words.source."+source, "words", strings.Join(of, ", ")))
		}
	}
	return out
}

func (f settingFields) wordError(pr wordProblem, s core.OrgWordsSettings) string {
	switch pr.Kind {
	case wordsCount:
		return f.p.N("settings.deny_words.error_count", s.MaxWords)
	case wordsSize:
		return f.p.T("settings.deny_words.error_size", "line", pr.Line, "word", pr.Word, "min", s.MinLength, "max", s.MaxLength)
	}
	return f.p.T("settings.deny_words.error_shape", "line", pr.Line, "word", pr.Word)
}

// orgWords turns the fields of the words into the values the storage
// keeps.
func (f settingsForm) orgWords(pol *core.PolicySettings, out *core.PolicyOverride, bad map[string]bool) {
	e, c, st := pol.Effective, pol.Configured, pol.Stored
	out.DenyOrgWords = pick(f.denyOrgWords, e.DenyOrgWords, c.DenyOrgWords, st.DenyOrgWords)
	words, _, ok := wordLines(f.denyWords, pol.Words)
	if !ok || len(f.denyWords) > 4*fieldSize(pol.Words) {
		bad[fieldDenyWords] = true
		return
	}
	switch {
	case slices.Equal(words, e.DenyWords):
		out.DenyWords = st.DenyWords
	case slices.Equal(words, c.DenyWords):
		out.DenyWords = nil
	default:
		out.DenyWords = &words
	}
}
