package vault

// This file: the words of the organization a new password must not
// contain (SPEC §42.13): those the core collects from the settings
// (deny_org_words), those of the domains of the person, and those of the
// administrator (deny_words).

import (
	"slices"
	"strings"

	"aldap/internal/config"
)

// Where a word of the organization comes from.
const (
	SourceProduct    = "product"
	SourceOrgName    = "org_name"
	SourceController = "controller_name"
	SourcePageHost   = "page_host"
	SourceBaseDN     = "base_dn"
	SourceProfile    = "profile"
)

// OrgWord is a word the core collected from the settings, in lower case,
// with where it comes from.
type OrgWord struct {
	Word    string   `json:"word"`
	Sources []string `json:"sources"`
}

// OrgWords are the words of the settings in force; none with
// deny_org_words = false.
func (v *Vault) OrgWords() ([]OrgWord, error) {
	pol, err := v.Policy()
	if err != nil {
		return nil, err
	}
	return v.orgWords(pol), nil
}

func (v *Vault) orgWords(pol Policy) []OrgWord {
	if c := v.config(); pol.DenyOrgWords && c.OrgWords != nil {
		return c.OrgWords()
	}
	return nil
}

// DeniedWords are the words no new password may contain, in lower case and
// without repeats: those of the settings and deny_words. The words of the
// person are apart (AccountWords).
func (v *Vault) DeniedWords() ([]string, error) {
	pol, err := v.Policy()
	if err != nil {
		return nil, err
	}
	return v.deniedWords(pol), nil
}

func (v *Vault) deniedWords(pol Policy) []string {
	org := v.orgWords(pol)
	out := make([]string, 0, len(org)+len(pol.DenyWords))
	for _, w := range org {
		out = append(out, w.Word)
	}
	for _, w := range pol.DenyWords {
		out = append(out, strings.ToLower(w))
	}
	return unique(out)
}

// AccountWords are the words of the domains of the UPN and the mail of a
// that its new password may not contain; none with deny_org_words =
// false.
func (v *Vault) AccountWords(a Account) ([]string, error) {
	pol, err := v.Policy()
	if err != nil {
		return nil, err
	}
	return a.words(pol), nil
}

func (a Account) words(pol Policy) []string {
	if !pol.DenyOrgWords {
		return nil
	}
	var out []string
	for _, n := range append(slices.Clone(a.Names), a.Mail) {
		if i := strings.LastIndexByte(n, '@'); i >= 0 {
			out = append(out, config.WordsOfHost(strings.TrimSpace(n[i+1:]))...)
		}
	}
	return unique(out)
}

// unique drops the repeats and keeps the order.
func unique(words []string) []string {
	seen := make(map[string]bool, len(words))
	return slices.DeleteFunc(words, func(w string) bool {
		was := seen[w]
		seen[w] = true
		return was
	})
}

// wordsIn are the words the password contains, ignoring case.
func wordsIn(password []byte, words []string) []string {
	low := strings.ToLower(string(password))
	var out []string
	for _, w := range words {
		if strings.Contains(low, w) {
			out = append(out, w)
		}
	}
	return out
}

// checkNew checks a new password of a that breaks rules of pol already
// (none = nil): the words of the organization and the list of breached
// passwords come on top. It returns a *PolicyError or nil.
func (v *Vault) checkNew(pol Policy, rules []Rule, a Account, password []byte) error {
	words := wordsIn(password, unique(append(v.deniedWords(pol), a.words(pol)...)))
	if len(words) > 0 {
		rules = append(rules, RuleOrgWords)
	}
	if v.config().Breached.Contains(password) {
		rules = append(rules, RuleBreached)
	}
	if len(rules) == 0 {
		return nil
	}
	return &PolicyError{Rules: rules, Words: words}
}
