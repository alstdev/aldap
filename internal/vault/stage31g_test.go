package vault

import (
	"slices"
	"testing"
	"time"
)

// TestApplies_StoredValues is TESTING.md 233: a value kept in the store
// applies only while the configuration file allows the console to change
// it; without the permission it stays in the store (SPEC §32.11).
func TestApplies_StoredValues(t *testing.T) {
	f := newFixture(t)
	minLen, words := 20, 6
	org, sub := "Example Org", "Робочий вхід"
	if err := f.v.SetPolicyOverride(PolicyOverride{MinLength: &minLen}); err != nil {
		t.Fatal(err)
	}
	if err := f.v.SetPageOverride(PageOverride{Generator: GeneratorOverride{Words: &words}, OrgName: &org, SubtitleUK: &sub}); err != nil {
		t.Fatal(err)
	}
	if err := f.v.SetLinkTTL(2 * time.Hour); err != nil {
		t.Fatal(err)
	}
	until := time.Date(2027, 6, 30, 0, 0, 0, 0, time.UTC)
	if err := f.v.SetTransition("wiki", until); err != nil {
		t.Fatal(err)
	}
	base := f.defaultsConfig
	base.Page = Page{Generator: Generator{Kind: GeneratorWords, Words: 4, Length: 20}, OrgName: "From the file"}

	keys := func(list ...string) Applies {
		return func(key string) bool { return slices.Contains(list, key) }
	}
	cases := []struct {
		name    string
		applies Applies
		policy  int
		words   int
		org     string
		sub     string
		link    time.Duration
		wiki    time.Time
	}{
		{"all", AllApply(), 20, 6, org, sub, 2 * time.Hour, until},
		{"none", nil, base.Policy.MinLength, 4, "From the file", "", base.LinkTTL, time.Time{}},
		{"policy only", keys("vault.policy.min_length"), 20, 4, "From the file", "", base.LinkTTL, time.Time{}},
		{"portal only", keys("web.portal.org_name", "web.portal.subtitle.uk"), base.Policy.MinLength, 4, org, sub, base.LinkTTL, time.Time{}},
		{"generator and link", keys("vault.generator.words", "vault.link.ttl"), base.Policy.MinLength, 6, "From the file", "", 2 * time.Hour, time.Time{}},
		{"transition of wiki", keys("profile.wiki.transition_until"), base.Policy.MinLength, 4, "From the file", "", base.LinkTTL, until},
		{"transition of another", keys("profile.crm.transition_until"), base.Policy.MinLength, 4, "From the file", "", base.LinkTTL, time.Time{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := base
			c.Applies = tc.applies
			if err := f.v.Configure(c); err != nil {
				t.Fatal(err)
			}
			pol, err := f.v.Policy()
			if err != nil || pol.MinLength != tc.policy {
				t.Fatalf("min_length %d, want %d (%v)", pol.MinLength, tc.policy, err)
			}
			page, err := f.v.Page()
			if err != nil || page.Generator.Words != tc.words || page.OrgName != tc.org || page.SubtitleUK != tc.sub {
				t.Fatalf("page %+v, want words %d, org %q, subtitle %q (%v)", page, tc.words, tc.org, tc.sub, err)
			}
			if got := f.v.LinkTTL(); got != tc.link {
				t.Fatalf("link ttl %s, want %s", got, tc.link)
			}
			if got := f.v.Transition("wiki", time.Time{}); !got.Equal(tc.wiki) {
				t.Fatalf("transition %s, want %s", got, tc.wiki)
			}
			// What does not apply stays in the store.
			o, err := f.v.PolicyOverride()
			if err != nil || o.MinLength == nil || *o.MinLength != 20 {
				t.Fatalf("stored policy %+v, %v", o, err)
			}
			if _, ok, err := f.v.TransitionOverride("wiki"); !ok || err != nil {
				t.Fatalf("stored transition: %v %v", ok, err)
			}
		})
	}
}

// TestPageOverride_Texts checks the bounds of the subtitle and of the look
// kept in the store.
func TestPageOverride_Texts(t *testing.T) {
	long := string(make([]rune, MaxOrgName+1))
	for _, tc := range []struct {
		name string
		o    PageOverride
		ok   bool
	}{
		{"empty", PageOverride{SubtitleEN: new("")}, true},
		{"text", PageOverride{SubtitleUK: new("Вхід")}, true},
		{"too long", PageOverride{SubtitleEN: &long}, false},
		{"control", PageOverride{SubtitleUK: new("a\nb")}, false},
		{"look", PageOverride{Style: new("plain"), Color: new("coffee"), Background: new("flat")}, true},
		{"style", PageOverride{Style: new("round")}, false},
		{"color", PageOverride{Color: new("red")}, false},
		{"background", PageOverride{Background: new("")}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.o.Validate(); (err == nil) != tc.ok {
				t.Fatalf("Validate() = %v, want ok %v", err, tc.ok)
			}
		})
	}
}
