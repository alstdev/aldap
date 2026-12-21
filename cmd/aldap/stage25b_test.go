package main

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"aldap/internal/config"
	"aldap/internal/vault"
	webcore "aldap/internal/web/core"
	"aldap/internal/web/portal"
	"aldap/internal/web/webtest"
)

// policyCore is a core that answers the user page with one password
// policy and accepts every password link; nothing else is called.
type policyCore struct {
	portal.Core
	info webcore.PortalInfo
}

func (c *policyCore) PortalInfo(context.Context, webcore.Caller) (webcore.PortalInfo, error) {
	return c.info, nil
}

func (c *policyCore) PortalLinkCheck(context.Context, webcore.Caller, string, string) (webcore.PortalLink, error) {
	return webcore.PortalLink{}, nil
}

// script returns the script of the pages as the web container serves it.
func (u *userPage) script() []byte {
	u.t.Helper()
	m := regexp.MustCompile(`<script src="([^"]+)"`).FindStringSubmatch(u.get("/sign-in").body)
	if m == nil {
		u.t.Fatal("the page links no script")
	}
	js := u.get(m[1])
	if js.status != http.StatusOK {
		u.t.Fatalf("script: %d", js.status)
	}
	return []byte(js.body)
}

// newPasswordPageOf returns the «New password» page the user page shows
// under a policy and a generator, as the core would name them.
func newPasswordPageOf(t *testing.T, pol vault.Policy, gen vault.Generator, username string) (page string, script []byte) {
	t.Helper()
	info := webcore.PortalInfo{
		OrgName: "Example Org", Symbols: vault.Symbols,
		Policy: webcore.Policy{MinLength: pol.MinLength, MaxLength: pol.MaxLength, RequireUpper: pol.RequireUpper, RequireLower: pol.RequireLower,
			RequireDigit: pol.RequireDigit, RequireSymbol: pol.RequireSymbol, ASCIIOnly: pol.ASCIIOnly, DenyUsername: pol.DenyUsername, History: pol.History},
		Generator: webcore.Generator{Kind: gen.Kind, Words: gen.Words, Length: gen.Length},
	}
	u := userPageOf(t, &policyCore{info: info}, "https://core.example.org:8444")
	second := u.submit(u.get("/set-password"), url.Values{"username": {username}, "code": {"7KQ4-M2XD-9TPA"}})
	if second.status != http.StatusOK || !strings.Contains(second.body, `name="new-password"`) {
		t.Fatalf("the new password page: %d\n%s", second.status, second.body)
	}
	return second.body, u.script()
}

// TestStage25b_GeneratorMeetsPolicy is TESTING.md 96: for every
// combination of the rules of the password policy, both kinds of the
// generator of the page give passwords the core accepts. The page is the
// real one, the script runs as in a browser, and the check is the one the
// core applies to a new password.
func TestStage25b_GeneratorMeetsPolicy(t *testing.T) {
	const username = "kate.king"
	bounds := [][2]int{{8, 1024}, {15, 128}, {20, 20}, {24, 26}, {64, 64}, {128, 128}, {8, 13}}
	generators := []vault.Generator{
		{Kind: vault.GeneratorWords, Words: 4, Length: 20},
		{Kind: vault.GeneratorChars, Words: 3, Length: 8},
		{Kind: vault.GeneratorWords, Words: 8, Length: 128},
	}
	type policyCase struct {
		pol vault.Policy
		gen vault.Generator
	}
	const draws = 6
	var (
		all    = make([]policyCase, 0, 64*len(bounds))
		pages  = make([]webtest.ScriptCase, 0, 64*len(bounds))
		script []byte
	)
	for _, b := range bounds {
		for classes := range 16 {
			for _, ascii := range []bool{false, true} {
				pol := vault.Policy{MinLength: b[0], MaxLength: b[1], RequireUpper: classes&1 != 0, RequireLower: classes&2 != 0,
					RequireDigit: classes&4 != 0, RequireSymbol: classes&8 != 0, ASCIIOnly: ascii, DenyUsername: true}
				if err := pol.Validate(); err != nil {
					t.Fatal(err)
				}
				gen := generators[len(all)%len(generators)]
				var page string
				page, script = newPasswordPageOf(t, pol, gen, username)
				steps := make([]webtest.Step, 0, 3+3*draws)
				steps = append(steps, webtest.Step{"get", `[data-kind="words"]`, "shown"}, webtest.Step{"click", `[data-kind="chars"]`})
				for range draws {
					steps = append(steps, webtest.Step{"click", "[data-generate]"}, webtest.Step{"get", "#n", "value"}, webtest.Step{"get", "#r", "value"})
				}
				all = append(all, policyCase{pol, gen})
				pages = append(pages, webtest.ScriptCase{HTML: page, Steps: steps})
				// The words, where the page offers them.
				steps = make([]webtest.Step, 0, 3+3*draws)
				steps = append(steps, webtest.Step{"click", "[data-generate]"}, webtest.Step{"get", "#n", "value"}, webtest.Step{"get", `[data-kind="words"]`, "@aria-pressed"})
				for range draws {
					steps = append(steps, webtest.Step{"click", "[data-generate]"}, webtest.Step{"get", "#n", "value"}, webtest.Step{"get", "#r", "value"})
				}
				all = append(all, policyCase{pol, gen})
				pages = append(pages, webtest.ScriptCase{HTML: page, Steps: steps})
			}
		}
	}
	words := regexp.MustCompile(`^(?:[A-Z][a-z]{2,8}[-._+=])+[0-9]{2}$`)
	chars := regexp.MustCompile(`^[A-HJ-NP-Za-km-z2-9!#$%&*+\-.=?@_]+$`)
	offered := 0
	for i, values := range webtest.RunScript(t, script, pages) {
		c := all[i]
		name := fmt.Sprintf("policy %+v, generator %+v", c.pol, c.gen)
		// The first page of a policy draws characters, the second one the
		// kind the page starts with.
		wantWords := false
		if i%2 == 0 {
			if shown, fits := values[0].(bool), c.pol.MaxLength >= 4*c.gen.Words+2+12; fits && !shown {
				t.Errorf("%s: words are not offered", name)
			}
			values = values[1:]
		} else {
			wantWords = values[1] == "true"
			values = values[2:]
			if c.gen.Kind == vault.GeneratorWords && c.pol.MaxLength >= 10*c.gen.Words+2 && !wantWords {
				t.Errorf("%s: the page does not start with words", name)
			}
		}
		if len(values) != 2*draws {
			t.Fatalf("%s: %d values", name, len(values))
		}
		for j := 0; j < len(values); j += 2 {
			p, repeat := values[j].(string), values[j+1].(string)
			if p == "" || p != repeat {
				t.Errorf("%s: the fields hold %q and %q", name, p, repeat)
				continue
			}
			if broken := c.pol.CheckOwn([]byte(p), []string{username}); len(broken) != 0 {
				t.Errorf("%s: the core refuses the generated password %q: %v", name, p, broken)
			}
			switch {
			case wantWords:
				offered++
				if !words.MatchString(p) || strings.Count(p, p[len(p)-3:len(p)-2]) < c.gen.Words {
					t.Errorf("%s: %q is not %d words with one separator and two digits", name, p, c.gen.Words)
				}
			case !chars.MatchString(p):
				t.Errorf("%s: %q has a character outside the alphabet of the generator", name, p)
			case i%2 == 0 && utf8.RuneCountInString(p) != min(max(c.gen.Length, c.pol.MinLength), c.pol.MaxLength):
				t.Errorf("%s: %q has %d characters", name, p, utf8.RuneCountInString(p))
			}
		}
	}
	if offered < len(pages)*draws/8 {
		t.Errorf("only %d words passwords were drawn", offered)
	}
}

// TestStage25b_LiveRulesAgreeWithCore: what the page marks as met while
// a password is typed is what the core accepts, rule by rule.
func TestStage25b_LiveRulesAgreeWithCore(t *testing.T) {
	typed := []string{"a", "A", "7", "~", " ", "abc def", "Ab1!", "Maple-Tiger-Cloud-River-47", "aaaaaaaaaaaaaaaaaaaaaaaa", "AAAAAAAAAAAAAAAAAAAAAAAA",
		"123456789012345678901234", "!!!!!!!!!!!!!!!!!!!!!!!!", "Жук-Їжак-Ґава-Єнот-2026", "ǅungla ǈubav 12345678901", "٣٤٥ arabic digits here!", "ß sharp s and İ dotted I",
		"🙂🙂🙂🙂🙂🙂🙂🙂🙂🙂🙂🙂🙂🙂🙂🙂🙂🙂🙂🙂🙂🙂🙂🙂", "tab\tinside the password 1A", "é combining mark Aa1!xxxxxxxx", " no-break space Aa1 xxxxxxxxx", "x²+y²=z² and ½ of Ⅷ pages"}
	policies := []vault.Policy{
		vault.DefaultPolicy(),
		{MinLength: 24, MaxLength: 128, RequireUpper: true, RequireDigit: true},
		{MinLength: 8, MaxLength: 64, RequireLower: true, RequireSymbol: true, ASCIIOnly: true},
	}
	shown := map[vault.Rule]bool{vault.RuleMinLength: true, vault.RuleUpper: true, vault.RuleLower: true, vault.RuleDigit: true, vault.RuleSymbol: true, vault.RuleASCII: true}
	var (
		pages  = make([]webtest.ScriptCase, 0, len(typed)*len(policies))
		script []byte
	)
	for _, pol := range policies {
		var page string
		page, script = newPasswordPageOf(t, pol, vault.Generator{Kind: vault.GeneratorWords, Words: 4, Length: 20}, "kate.king")
		for _, p := range typed {
			pages = append(pages, webtest.ScriptCase{HTML: page, Steps: []webtest.Step{{"type", "#n", p}, {"all", "[data-rule]", "@data-rule"}, {"all", "[data-rule]", "@data-state"}}})
		}
	}
	for i, values := range webtest.RunScript(t, script, pages) {
		pol, p := policies[i/len(typed)], typed[i%len(typed)]
		broken := map[string]bool{}
		for _, r := range pol.Check([]byte(p), nil) {
			if shown[r] {
				broken[string(r)] = true
			}
		}
		names, states := values[0].([]any), values[1].([]any)
		if len(names) == 0 {
			t.Fatal("the page lists no rules")
		}
		for j, name := range names {
			if met := states[j] == "ok"; met == broken[name.(string)] {
				t.Errorf("policy %d, %q: the page marks %s as met=%v, the core says broken=%v", i/len(typed), p, name, met, broken[name.(string)])
			}
			delete(broken, name.(string))
		}
		if len(broken) != 0 {
			t.Errorf("policy %d, %q: the page does not show the broken rules %v", i/len(typed), p, broken)
		}
	}
}

// TestStage25b_GeneratedPasswordSignsIn: a person opens a password link
// with the code in the address, presses «Generate» and saves; an
// application signs in with the generated password. The page comes from
// the web container over the running core.
func TestStage25b_GeneratedPasswordSignsIn(t *testing.T) {
	p := startPage(t, "")
	link, err := p.ctl.UserLinkAs(context.Background(), "grace.green", "test", config.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	u := openUserPage(t, p.r, p.b.web, tPageToken)
	first := u.get("/set-password")
	// The script takes the code from the address; the person types the name.
	got := webtest.RunScript(t, u.script(), []webtest.ScriptCase{{HTML: first.body, URL: "/set-password#" + link.Code,
		Steps: []webtest.Step{{"type", "#u", "grace.green"}, {"get", "#u", "value"}, {"get", "#c", "value"}, {"location"}}}})[0]
	if got[1] != link.Code || got[2] != "/set-password" {
		t.Fatalf("the code of the link: field %q, address %q", got[1], got[2])
	}
	second := u.submit(first, url.Values{"username": {got[0].(string)}, "code": {got[1].(string)}})
	if second.status != http.StatusOK {
		t.Fatalf("step 1: %d\n%s", second.status, second.body)
	}
	for _, kind := range []string{"words", "chars"} {
		values := webtest.RunScript(t, u.script(), []webtest.ScriptCase{{HTML: second.body,
			Steps: []webtest.Step{{"click", `[data-kind="` + kind + `"]`}, {"click", "[data-generate]"}, {"get", "#n", "value"}, {"get", "#r", "value"}, {"all", "[data-rule]", "@data-state"}}}})[0]
		password := values[0].(string)
		for _, state := range values[2].([]any) {
			if state != "ok" {
				t.Fatalf("%s: the page does not mark every rule as met: %v", kind, values[2])
			}
		}
		if kind == "words" {
			// The page of the first kind is only looked at; the second one is saved.
			continue
		}
		saved := u.submit(second, url.Values{"new-password": {password}, "repeat-password": {values[1].(string)}})
		if saved.status != http.StatusSeeOther || saved.location != "/sign-in?notice=saved" {
			t.Fatalf("saving the generated password: %d %q\n%s", saved.status, saved.location, saved.body)
		}
		if err := p.r.userBind(t, "grace.green@test.aldap", password); err != nil {
			t.Fatalf("LDAP bind with the generated password: %v", err)
		}
		for _, out := range []string{p.b.logs.String(), u.logs.String()} {
			if strings.Contains(out, password) {
				t.Fatal("the generated password is in a log")
			}
		}
	}
}
