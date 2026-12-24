package vault

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// orgWordsOf is a configuration whose settings give words.
func orgWordsOf(words ...string) func(*Config) {
	return func(c *Config) {
		c.OrgWords = func() []OrgWord {
			out := make([]OrgWord, len(words))
			for i, w := range words {
				out[i] = OrgWord{Word: w, Sources: []string{SourceOrgName}}
			}
			return out
		}
	}
}

// TestOrgWords_EverySetting covers TESTING 463: a new password with a
// word of the organization is refused wherever a password is set, in any
// case, and the refusal names the word to the caller only.
func TestOrgWords_EverySetting(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t, orgWordsOf("insigno", "aldap", "works"))
	if err := f.v.SetPolicyOverride(PolicyOverride{DenyWords: &[]string{"Kyiv"}}); err != nil {
		t.Fatal(err)
	}
	carol := Account{Key: "0000000000000000000000000000000c", Name: "carol", Names: []string{"carol", "carol@corp.local"}, Mail: "carol@mailhost.test"}
	sets := map[string]func(pw string) error{
		"link":        func(pw string) error { return f.v.SetPassword(ctx, carol, []byte(pw), ViaLink) },
		"change":      func(pw string) error { return f.v.SetPassword(ctx, carol, []byte(pw), ViaChange) },
		"LDAP":        func(pw string) error { return f.v.SetPassword(ctx, carol, []byte(pw), ViaLDAP) },
		"self enroll": func(pw string) error { return f.v.SetPassword(ctx, carol, []byte(pw), ViaSelfEnroll) },
		"application": func(pw string) error { return f.v.SetAppPassword(ctx, carol, "wiki", []byte(pw), nil) },
		"console":     func(pw string) error { _, err := f.v.ConsoleHash(ctx, carol, []byte(pw)); return err },
	}
	for pw, want := range map[string][]string{
		"Battery-inSIGno-staple-1": {"insigno"}, "Battery-staple-9ALDAP9": {"aldap"}, "Works-battery-staple-1": {"works"},
		"Battery-staple-KYIV-1": {"kyiv"}, "Battery-corporate-1-x": {"corp"}, "Battery-Mailhost-77": {"mailhost"},
		"Kyiv-works-battery-1": {"works", "kyiv"},
	} {
		for name, set := range sets {
			err := set(pw)
			var pe *PolicyError
			if !errors.As(err, &pe) || !slices.Equal(pe.Rules, []Rule{RuleOrgWords}) || !slices.Equal(pe.Words, want) {
				t.Errorf("%s, %s: %+v", name, pw, err)
				continue
			}
			for _, w := range want {
				if strings.Contains(strings.ToLower(err.Error()), w) {
					t.Errorf("%s: the text of the error names a part of the password: %q", name, err)
				}
			}
		}
	}
	if own, _ := f.v.HasOwn(carol.Key); own {
		t.Error("a refused password was kept")
	}
	// The last part of a domain is no word, and the domain of one person
	// says nothing about another.
	if err := f.v.SetPassword(ctx, carol, []byte("Battery-local-test-1"), ViaLink); err != nil {
		t.Errorf("the last part of a domain: %v", err)
	}
	if err := f.v.SetPassword(ctx, alice, []byte("Battery-Mailhost-77"), ViaLink); err != nil {
		t.Errorf("the domain of another person: %v", err)
	}
}

// TestOrgWords_Off: deny_org_words = false leaves the words of the
// administrator only, and the store may override both keys.
func TestOrgWords_Off(t *testing.T) {
	t.Parallel()
	f := newFixture(t, orgWordsOf("works"), func(c *Config) { c.Policy.DenyWords = []string{"Kyiv", "WORKS", "works"} })
	words := func() (all, own []string, auto []OrgWord) {
		t.Helper()
		var err1, err2, err3 error
		all, err1 = f.v.DeniedWords()
		own, err2 = f.v.AccountWords(alice)
		auto, err3 = f.v.OrgWords()
		if err := errors.Join(err1, err2, err3); err != nil {
			t.Fatal(err)
		}
		return all, own, auto
	}
	all, own, auto := words()
	if !slices.Equal(all, []string{"works", "kyiv"}) || !slices.Equal(own, []string{"example"}) || len(auto) != 1 || auto[0].Word != "works" {
		t.Fatalf("on: %q %q %v", all, own, auto)
	}
	off := false
	if err := f.v.SetPolicyOverride(PolicyOverride{DenyOrgWords: &off, DenyWords: &[]string{"Lviv"}}); err != nil {
		t.Fatal(err)
	}
	if all, own, auto = words(); !slices.Equal(all, []string{"lviv"}) || own != nil || auto != nil {
		t.Fatalf("off: %q %q %v", all, own, auto)
	}
	if err := f.v.SetPassword(context.Background(), alice, []byte("Works-example-Battery-1"), ViaLink); err != nil {
		t.Errorf("a word of the settings with the rule off: %v", err)
	}
	if err := f.v.SetPolicyOverride(PolicyOverride{DenyWords: &[]string{}}); err != nil {
		t.Fatal(err)
	}
	if all, _, _ = words(); !slices.Equal(all, []string{"works"}) {
		t.Errorf("an empty list of the store: %q", all)
	}
	if got, err := f.v.PolicyOverride(); err != nil || !reflect.DeepEqual(got, PolicyOverride{DenyWords: &[]string{}}) {
		t.Errorf("stored: %+v %v", got, err)
	}
}

func TestPolicy_DenyWordsBounds(t *testing.T) {
	t.Parallel()
	for word, ok := range map[string]bool{"Kyiv": true, "Київ": true, "abc": false, "two words": false} {
		p := DefaultPolicy()
		p.DenyWords = []string{word}
		if err := p.Validate(); (err == nil) != ok || err != nil && !strings.Contains(err.Error(), "vault.policy.deny_words[0]") {
			t.Errorf("%q: %v", word, err)
		}
	}
}

// TestOrgWords_PasswordsInUse covers TESTING 465: a password in use is
// not checked again; one kept from another directory with such a word is
// marked «must be changed», as for the other rules.
func TestOrgWords_PasswordsInUse(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	const pw = "Works-battery-staple-1"
	var words []OrgWord
	f := newFixture(t, func(c *Config) { c.OrgWords = func() []OrgWord { return words } })
	if err := f.v.SetPassword(ctx, alice, []byte(pw), ViaLink); err != nil {
		t.Fatal(err)
	}
	words = []OrgWord{{Word: "works"}}
	if out, err := f.v.Check(ctx, alice.Key, []byte(pw)); out != OK || err != nil {
		t.Errorf("a password in use: %v %v", out, err)
	}
	if must, _ := f.v.MustChange(alice.Key); must {
		t.Error("a password in use was marked")
	}
	if must, err := f.v.CapturePassword(ctx, bob, []byte(pw)); err != nil || !must {
		t.Errorf("a captured password: must change %v, %v", must, err)
	}
	carol := Account{Key: "0000000000000000000000000000000c", Name: "carol", Names: []string{"carol", "carol@example.org"}}
	const domain = "Example-battery-staple-1"
	if _, err := f.v.ImportHash(carol, "{CRYPT}$6$rounds=5000$x$"+shaCrypt(true, []byte(domain), []byte("x"), 5000)); err != nil {
		t.Fatal(err)
	}
	if out, err := f.v.Check(ctx, carol.Key, []byte(domain)); out != OK || err != nil {
		t.Fatalf("an imported password: %v %v", out, err)
	}
	if must, _ := f.v.MustChange(carol.Key); !must {
		t.Error("an imported password with the domain of the person is not marked")
	}
}
