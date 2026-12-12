package vault

import (
	"context"
	"errors"
	"strings"
	"testing"

	"aldap/internal/store"
)

func ptr[T any](v T) *T { return &v }

func TestPage_Settings(t *testing.T) {
	configured := Page{Generator: Generator{Kind: GeneratorWords, Words: 4, Length: 20}, OrgName: "Example Org", SupportContacts: "Help desk"}
	f := newFixture(t, func(c *Config) { c.Page = configured })
	if got, err := f.v.Page(); err != nil || got != configured {
		t.Fatalf("no stored value: %+v %v", got, err)
	}
	if o, err := f.v.PageOverride(); err != nil || !o.Empty() {
		t.Fatalf("no stored value: %+v %v", o, err)
	}
	want := PageOverride{Generator: GeneratorOverride{Kind: ptr(GeneratorChars), Length: ptr(32)}, SupportContacts: ptr("Room 12\nphone 100")}
	if err := f.v.SetPageOverride(want); err != nil {
		t.Fatal(err)
	}
	// The values survive a restart; a value that is not set stays the
	// one of the configuration.
	g := f.open(t, f.st)
	got, err := g.Page()
	if err != nil {
		t.Fatal(err)
	}
	if got.Generator != (Generator{Kind: GeneratorChars, Words: 4, Length: 32}) || got.OrgName != "Example Org" || got.SupportContacts != "Room 12\nphone 100" {
		t.Fatalf("page in force: %+v", got)
	}
	// An empty text is a value of its own: it hides the configured one.
	if err := f.v.SetPageOverride(PageOverride{OrgName: ptr("")}); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.v.Page(); got.OrgName != "" || got.Generator != configured.Generator || got.SupportContacts != "Help desk" {
		t.Fatalf("full replacement: %+v", got)
	}
	// An empty override is a reset.
	if err := f.v.SetPageOverride(PageOverride{}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Get(store.BucketSettings, settingPage); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("after the reset the record stays: %v", err)
	}
	if got, _ := f.v.Page(); got != configured {
		t.Fatalf("after the reset: %+v", got)
	}
	if err := f.v.ResetPage(); err != nil {
		t.Fatalf("reset of nothing: %v", err)
	}
}

func TestPage_Bounds(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Page = Page{Generator: Generator{Kind: GeneratorWords, Words: 4, Length: 20}} })
	long := strings.Repeat("я", MaxOrgName+1)
	cases := map[string]PageOverride{
		"generator.kind":       {Generator: GeneratorOverride{Kind: ptr("dice")}},
		"generator.words low":  {Generator: GeneratorOverride{Words: ptr(MinGeneratorWords - 1)}},
		"generator.words high": {Generator: GeneratorOverride{Words: ptr(MaxGeneratorWords + 1)}},
		"generator.length low": {Generator: GeneratorOverride{Length: ptr(MinGeneratorLength - 1)}},
		"generator.length hi":  {Generator: GeneratorOverride{Length: ptr(MaxGeneratorLength + 1)}},
		"org_name long":        {OrgName: &long},
		"org_name newline":     {OrgName: ptr("Example\nOrg")},
		"org_name utf8":        {OrgName: ptr("Example\xff")},
		"contacts long":        {SupportContacts: ptr(strings.Repeat("x", MaxSupportContacts+1))},
		"contacts control":     {SupportContacts: ptr("Help\x1bdesk")},
		"terms http":           {TermsURL: ptr("http://example.org/terms")},
		"terms script":         {TermsURL: ptr("javascript:alert(1)")},
		"terms user":           {TermsURL: ptr("https://user@example.org/")},
	}
	for name, o := range cases {
		if err := f.v.SetPageOverride(o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if o, _ := f.v.PageOverride(); !o.Empty() {
		t.Fatalf("a refused value was kept: %+v", o)
	}
	// The bounds themselves pass; the limit of a text counts characters.
	edge := PageOverride{Generator: GeneratorOverride{Kind: ptr(GeneratorWords), Words: ptr(MaxGeneratorWords), Length: ptr(MaxGeneratorLength)},
		OrgName: ptr(strings.Repeat("я", MaxOrgName)), SupportContacts: ptr("a\nb"), TermsURL: ptr("https://example.org/terms?v=2#use")}
	if err := f.v.SetPageOverride(edge); err != nil {
		t.Fatalf("values at the bounds: %v", err)
	}
	// A stored value outside the bounds is ignored, the others stay.
	if err := f.st.Put(store.BucketSettings, settingPage, []byte(`{"generator":{"kind":"dice","words":99,"length":1},"org_name":"a\nb","support_contacts":"ok","terms_url":"http://example.org/"}`)); err != nil {
		t.Fatal(err)
	}
	f.v.forget()
	got, err := f.v.Page()
	if err != nil {
		t.Fatal(err)
	}
	if got.Generator != f.defaultsConfig.Page.Generator || got.OrgName != "" || got.SupportContacts != "ok" || got.TermsURL != "" {
		t.Fatalf("stored values out of bounds: %+v", got)
	}
	// Unreadable: reported, never guessed.
	if err := f.st.Put(store.BucketSettings, settingPage, []byte("{")); err != nil {
		t.Fatal(err)
	}
	f.v.forget()
	if _, err := f.v.Page(); !errors.Is(err, store.ErrCorrupted) {
		t.Fatalf("unreadable setting: %v", err)
	}
	if _, err := f.v.PageOverride(); !errors.Is(err, store.ErrCorrupted) {
		t.Fatalf("unreadable setting: %v", err)
	}
	// A locked store.
	st, _, _, _ := newStore(t)
	v := f.open(t, st)
	if err := v.SetPageOverride(PageOverride{OrgName: ptr("x")}); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("SetPageOverride, locked: %v", err)
	}
	if err := v.ResetPage(); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("ResetPage, locked: %v", err)
	}
	if _, err := v.Page(); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("Page, locked: %v", err)
	}
}

func TestPassword_SetAfter(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, ok, err := f.v.PasswordSetAt(alice.Key); ok || err != nil {
		t.Fatalf("no password yet: %v %v", ok, err)
	}
	if err := f.v.SetPassword(ctx, alice, []byte(goodPW), ViaLink); err != nil {
		t.Fatal(err)
	}
	set, ok, err := f.v.PasswordSetAt(alice.Key)
	if !ok || err != nil || !set.Equal(f.clk.now()) {
		t.Fatalf("PasswordSetAt = %s %v %v", set, ok, err)
	}
	// The last check does not run for a password the rules refuse.
	called := 0
	confirm := func() error { called++; return nil }
	var pe *PolicyError
	if err := f.v.SetPasswordAfter(ctx, alice, []byte("short"), ViaChange, confirm); !errors.As(err, &pe) || called != 0 {
		t.Fatalf("policy: err %v, confirm ran %d times", err, called)
	}
	if err := f.v.SetPasswordAfter(ctx, alice, []byte(goodPW), ViaChange, confirm); !errors.As(err, &pe) || called != 0 {
		t.Fatalf("history: err %v, confirm ran %d times", err, called)
	}
	// A refusal of the last check changes nothing.
	refused := errors.New("refused")
	f.ev.take()
	if err := f.v.SetPasswordAfter(ctx, alice, []byte(goodPW2), ViaChange, func() error { return refused }); !errors.Is(err, refused) {
		t.Fatalf("refused confirm: %v", err)
	}
	if out, _ := f.v.Check(ctx, alice.Key, []byte(goodPW)); out != OK {
		t.Fatal("the password changed although the last check refused")
	}
	if evs := f.ev.take(); len(evs) != 0 {
		t.Fatal("an event was emitted for a change that did not happen")
	}
	if err := f.v.SetPasswordAfter(ctx, alice, []byte(goodPW2), ViaChange, confirm); err != nil || called != 1 {
		t.Fatalf("accepted change: err %v, confirm ran %d times", err, called)
	}
	if out, _ := f.v.Check(ctx, alice.Key, []byte(goodPW2)); out != OK {
		t.Fatal("the new password is not in force")
	}
}

// TestPage_TermsURL: an empty stored address removes the link of the
// configuration; a stored https address replaces it.
func TestPage_TermsURL(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		c.Page = Page{Generator: Generator{Kind: GeneratorWords, Words: 4, Length: 20}, TermsURL: "https://example.org/terms"}
	})
	for _, tc := range []struct{ stored, want string }{{"", ""}, {"https://example.org/legal", "https://example.org/legal"}} {
		if err := f.v.SetPageOverride(PageOverride{TermsURL: ptr(tc.stored)}); err != nil {
			t.Fatalf("%q: %v", tc.stored, err)
		}
		if got, err := f.v.Page(); err != nil || got.TermsURL != tc.want {
			t.Fatalf("stored %q: %q, %v; want %q", tc.stored, got.TermsURL, err, tc.want)
		}
	}
	if err := f.v.ResetPage(); err != nil {
		t.Fatal(err)
	}
	if got, err := f.v.Page(); err != nil || got.TermsURL != "https://example.org/terms" {
		t.Fatalf("after reset: %q, %v", got.TermsURL, err)
	}
}
