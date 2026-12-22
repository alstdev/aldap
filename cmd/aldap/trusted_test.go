package main

import (
	"slices"
	"strings"
	"testing"

	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/privacy"
)

// TestGUIDOf: only the text of an objectGUID that dirstate writes is read
// back, in letters of any case.
func TestGUIDOf(t *testing.T) {
	t.Parallel()
	raw := make([]byte, 16)
	for i := range raw {
		raw[i] = byte(0xa0 + i)
	}
	text := dirstate.GUIDString(raw)
	for _, s := range []string{text, strings.ToUpper(text)} {
		if got := guidOf(s); got != string(raw) {
			t.Errorf("guidOf(%q) = %x", s, got)
		}
	}
	for _, s := range []string{"", "bob.brown", text[1:], text + "0", strings.ReplaceAll(text, "-", ""), strings.Replace(text, "-", "0", 1), "zz" + text[2:]} {
		if got := guidOf(s); got != "" {
			t.Errorf("guidOf(%q) = %x", s, got)
		}
	}
}

// TestSamePerson covers TESTING 364: names, addresses and GUIDs are
// compared without case, a value of id_attribute exactly; whom the system
// cannot name is nobody, also for an empty answer.
func TestSamePerson(t *testing.T) {
	t.Parallel()
	ad := &portalUser{acct: dirstate.Account{GUID: "0123456789abcdef"}}
	generic := &portalUser{acct: dirstate.Account{ID: "Ab-1"}}
	for _, tc := range []struct {
		name         string
		by           string
		u            *portalUser
		known, typed string
		want         bool
	}{
		{"guid", config.IdentifyID, ad, "ab-12", "AB-12", true},
		{"another guid", config.IdentifyID, ad, "ab-12", "ab-13", false},
		{"id attribute", config.IdentifyID, generic, "Ab-1", "Ab-1", true},
		{"id attribute in other letters", config.IdentifyID, generic, "Ab-1", "ab-1", false},
		{"paired id attribute in other letters", config.IdentifyPairing, generic, "Ab-1", "ab-1", false},
		{"login", config.IdentifyLogin, generic, "bob", "Bob", true},
		{"mail", config.IdentifyMail, ad, "bob@example.org", "Bob@Example.org", true},
		{"nobody", config.IdentifyMail, ad, "", "", false},
	} {
		if got := samePerson(&config.APIToken{IdentifyBy: tc.by}, tc.u, tc.known, tc.typed); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}

// TestSystemsOf covers TESTING 323: the documents of the personal data
// section name every trusted system once, by name, with what it is told.
func TestSystemsOf(t *testing.T) {
	t.Parallel()
	read := []string{config.ScopeApprovalsRead}
	cfg := &config.Config{API: config.API{Tokens: []config.APIToken{
		{Name: "wall", Scopes: read, IdentifyBy: config.IdentifyMail, Fields: []string{config.FieldMail, config.FieldLogin}},
		{Name: "chat", Scopes: read, IdentifyBy: config.IdentifyPairing, Fields: []string{config.FieldMail, config.FieldName}},
		{Name: "ops", Scopes: []string{"admin"}},
		{Name: "desk", Scopes: read, IdentifyBy: config.IdentifyLogin},
	}}}
	want := []privacy.System{
		{Name: "chat", Fields: []string{privacy.SystemID, privacy.SystemName, privacy.SystemMail}, Paired: true},
		{Name: "desk", Fields: []string{privacy.SystemLogin}},
		{Name: "wall", Fields: []string{privacy.SystemMail, privacy.SystemLogin}},
	}
	if got := systemsOf(cfg); !slices.EqualFunc(got, want, func(a, b privacy.System) bool {
		return a.Name == b.Name && a.Paired == b.Paired && slices.Equal(a.Fields, b.Fields)
	}) {
		t.Errorf("systems %+v", got)
	}
}
