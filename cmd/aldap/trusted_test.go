package main

import (
	"slices"
	"strings"
	"testing"

	"aldap/internal/config"
	"aldap/internal/identity"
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
	text := identity.GUIDString(string(raw))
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

// TestSamePerson covers TESTING 364: names, addresses and identifiers are
// compared without case; whom the system cannot name is nobody, also for an
// empty answer.
func TestSamePerson(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, known, typed string
		want               bool
	}{
		{"identifier", "ab-12", "AB-12", true},
		{"another identifier", "ab-12", "ab-13", false},
		{"login", "bob", "Bob", true},
		{"nobody", "", "", false},
	} {
		if got := samePerson(tc.known, tc.typed); got != tc.want {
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
