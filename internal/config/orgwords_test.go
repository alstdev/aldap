package config

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestWordsOf_Cases(t *testing.T) {
	t.Parallel()
	for in, want := range map[string][]string{
		"": nil, "  ": nil, "abc de 123": nil,
		"Example Works": {"example", "works"},
		"ТОВ «Приклад-Сервіс» (Example)": {"приклад", "сервіс", "example"},
		"example EXAMPLE Example":        {"example"},
		"wiki-main_2026":                 {"wiki", "main", "2026"},
		strings.Repeat("a", 64):          {strings.Repeat("a", 64)},
		strings.Repeat("a", 65):          nil,
	} {
		if got := WordsOf(in); !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// TestWordsOfHost_Cases: the last part of a name (org, com, info) is not
// a word of the organization; an address of the network has none.
func TestWordsOfHost_Cases(t *testing.T) {
	t.Parallel()
	for in, want := range map[string][]string{
		"": nil, "pass.example.org": {"pass", "example"}, "Portal.Example.INFO": {"portal", "example"},
		"my-company.example.info.": {"company", "example"}, "a.bc.info": nil, "intranet": {"intranet"},
		"192.0.2.10": nil, "2001:db8:1234:5678::1": nil, "[2001:db8:1234:5678::1]": nil,
	} {
		if got := WordsOfHost(in); !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestWordsOfRoot_Cases(t *testing.T) {
	t.Parallel()
	for in, want := range map[string][]string{
		"dc=example,dc=local": {"example"}, "DC=Corp,DC=Example,DC=local": {"corp", "example"}, "dc=example": {"example"},
		"ou=people,dc=example,dc=test": {"example"}, "o=works": nil, "": nil, "not a dn": nil,
		"0.9.2342.19200300.100.1.25=example,dc=test": {"example"},
	} {
		if got := WordsOfRoot(in); !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestValidateDenyWords_Bounds(t *testing.T) {
	t.Parallel()
	many := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("word%d", i)
		}
		return out
	}
	for name, tc := range map[string]struct {
		words []string
		want  []string
	}{
		"none":       {nil, nil},
		"good":       {[]string{"Kyiv", "Проєкт", "a1b2", strings.Repeat("x", 64)}, nil},
		"200 words":  {many(200), nil},
		"201 words":  {many(201), []string{"vault.policy.deny_words"}},
		"short":      {[]string{"good", "abc"}, []string{"vault.policy.deny_words[1]"}},
		"long":       {[]string{strings.Repeat("x", 65)}, []string{"vault.policy.deny_words[0]"}},
		"two words":  {[]string{"two words"}, []string{"vault.policy.deny_words[0]"}},
		"hyphen":     {[]string{"e-mail"}, []string{"vault.policy.deny_words[0]"}},
		"empty":      {[]string{""}, []string{"vault.policy.deny_words[0]"}},
		"not UTF-8":  {[]string{"abcd\xff"}, []string{"vault.policy.deny_words[0]"}},
		"line break": {[]string{"abcd\n"}, []string{"vault.policy.deny_words[0]"}},
	} {
		var rep Report
		ValidateDenyWords("vault.policy", tc.words, &rep)
		got := make([]string, 0, len(rep.Errors))
		for _, e := range rep.Errors {
			got = append(got, e.Path)
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}
