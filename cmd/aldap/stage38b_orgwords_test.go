package main

// Stage 38b: the words of the organization a new password must not
// contain (SPEC §42.13), on a running core.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/directory"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// startOrgWords is startPage with a name of an application and an address
// of the user page.
func startOrgWords(t *testing.T) (*pageRun, webapi.PortalLogin) {
	t.Helper()
	p := startPageWith(t, "title = \"Crew Rota\"\n", "base_url = \"https://portal.lighthouse.example.net\"\n")
	p.r.setDirAttr(t, "CN=Kate King,OU=Office,DC=test,DC=aldap", "mail", "kate.king@seaside.example.net")
	p.r.syncCopy(t)
	p.r.setOwnPassword(t, "kate.king", kateOwn)
	return p, p.pageSignIn(t, "kate.king", kateOwn)
}

// setWords stores a policy of the console over the API of the core.
func (p *pageRun) setWords(t *testing.T, rule *bool, words *[]string) (api.Settings, error) {
	t.Helper()
	out, _, err := p.ctl.SetSettings(api.SettingsRequest{Policy: &vault.PolicyOverride{DenyOrgWords: rule, DenyWords: words}}, "test", "")
	return out, err
}

// TestStage38b_OrgWords is TESTING.md 463: every setting that names the
// organization gives words a password must not contain, whatever their
// case, and the refusal names the word; short words and the last part of
// a host do not count; turned off, the rule is a warning.
func TestStage38b_OrgWords(t *testing.T) {
	p, kate := startOrgWords(t)
	change := func(l webapi.PortalLogin, current, password string) (int, string) {
		return p.page(t, http.MethodPost, "password/change", l, webapi.ChangePasswordRequest{Current: current, Password: password}, nil)
	}
	var passwords []string
	refused := func(what, password string, words ...string) {
		t.Helper()
		passwords = append(passwords, password)
		status, body := change(kate, kateOwn, password)
		var refusal webapi.PolicyRefusal
		if err := json.Unmarshal([]byte(body), &refusal); err != nil || status != http.StatusBadRequest || refusal.Code != "policy" {
			t.Fatalf("%s: %d %s", what, status, body)
		}
		if !slices.Equal(refusal.Rules, []vault.Rule{vault.RuleOrgWords}) || !slices.Equal(refusal.Words, words) || strings.Contains(body, password) {
			t.Errorf("%s: %v %q", what, refusal.Rules, refusal.Words)
		}
	}
	refused("the product", "S3CR3T-My-InSiGnO-Login-1", "insigno")
	refused("the technical name", "S3CR3T-My-ALDAP-Login-2", "aldap")
	refused("the name of the organization", "S3CR3T-Example-Login-3", "example")
	refused("the host of the page", "S3CR3T-LightHouse-Login-4", "lighthouse")
	refused("the domain of the UPN", "S3CR3T-tEsT-Login-5", "test")
	refused("the domain of the mail in the copy", "S3CR3T-Seaside-Login-5", "seaside")
	refused("the name of an application", "S3CR3T-CREW-and-rota-6", "crew", "rota")

	// The page looks for the same words while the password is typed.
	var info webapi.PortalInfo
	status, body := p.page(t, http.MethodGet, "info", webapi.PortalLogin{}, nil, &info)
	want(t, "info", status, body, http.StatusOK, "")
	for _, w := range []string{"insigno", "aldap", "example", "lighthouse", "test", "crew", "rota"} {
		if !slices.Contains(info.Words, w) {
			t.Errorf("the page does not know the word %q: %q", w, info.Words)
		}
	}
	if slices.Contains(info.Words, "net") || slices.Contains(info.Words, "app") || slices.Contains(info.Words, "org") {
		t.Errorf("a short word or the last part of a host counts: %q", info.Words)
	}
	var acc webapi.PortalAccount
	status, body = p.page(t, http.MethodGet, "account", kate, nil, &acc)
	want(t, "account", status, body, http.StatusOK, "")
	if !slices.Equal(acc.Words, []string{"test", "seaside", "example"}) {
		t.Errorf("words of the person: %q", acc.Words)
	}

	// "app" and "net" are no words: the password is taken.
	const short = "S3CR3T-App-and-Net-Login-7"
	status, body = change(kate, kateOwn, short)
	want(t, "short words", status, body, http.StatusNoContent, "")

	// Turned off: a warning in the settings and in «aldap check», and the
	// password with a word is taken.
	set, err := p.setWords(t, ptr(false), nil)
	if err != nil || !slices.Contains(set.Policy.Warnings, "deny_org_words") {
		t.Fatalf("the rule off: %v, warnings %v", err, set.Policy)
	}
	kate = p.pageSignIn(t, "kate.king", short)
	const named = "S3CR3T-Insigno-Login-8"
	status, body = change(kate, short, named)
	want(t, "the rule off", status, body, http.StatusNoContent, "")

	raw, err := os.ReadFile(p.b.path)
	if err != nil {
		t.Fatal(err)
	}
	for value, warns := range map[string]bool{"true": false, "false": true} {
		text := string(raw) + "\n[vault.policy]\nbreached_check = \"off\"\ndeny_org_words = " + value + "\n"
		var stdout, stderr bytes.Buffer
		run([]string{"check", "--json", "--config", writeTemp(t, text)}, &stdout, &stderr)
		if got := strings.Contains(stdout.String(), "vault.policy.deny_org_words"); got != warns {
			t.Errorf("aldap check names the rule: %v, want %v\n%s%s", got, warns, stdout.String(), stderr.String())
		}
	}

	// Neither the passwords nor the words found reach the log.
	for _, s := range append(passwords, short, named, kateOwn) {
		if strings.Contains(p.b.logs.String(), s) {
			t.Error("a password is in the log")
		}
	}
	if strings.Contains(p.b.logs.String(), `"crew`) {
		t.Error("the words found are in the log")
	}
}

// TestStage38b_OwnWords is TESTING.md 464 in the core: a word of the
// administrator refuses the next password at once, words that are no
// words are refused by name of the key, and the settings show the
// collected words with where they come from. A password in use with a
// word goes on (465).
func TestStage38b_OwnWords(t *testing.T) {
	p, kate := startOrgWords(t)
	if _, err := p.setWords(t, nil, &[]string{"Passw0rd", "Lviv"}); err != nil {
		t.Fatal(err)
	}
	status, body := p.page(t, http.MethodPost, "password/change", kate, webapi.ChangePasswordRequest{Current: kateOwn, Password: "S3CR3T-Night-in-LVIV-1"}, nil)
	var refusal webapi.PolicyRefusal
	if err := json.Unmarshal([]byte(body), &refusal); err != nil || status != http.StatusBadRequest || !slices.Equal(refusal.Words, []string{"lviv"}) {
		t.Fatalf("an own word: %d %s", status, body)
	}
	if err := p.r.userBind(t, "kate.king@test.aldap", kateOwn); err != nil {
		t.Errorf("the password in use, with the word passw0rd, no longer signs in: %v", err)
	}
	many := make([]string, 201)
	for i := range many {
		many[i] = fmt.Sprintf("word%d", i)
	}
	for name, words := range map[string][]string{"short": {"lviv", "abc"}, "two words": {"new york"}, "too many": many} {
		if _, err := p.setWords(t, nil, &words); !errors.Is(err, api.ErrBadRequest) || !strings.Contains(err.Error(), "deny_words") {
			t.Errorf("%s: %v", name, err)
		}
	}
	set, err := p.ctl.Settings()
	if err != nil || !slices.Equal(set.Policy.Effective.DenyWords, []string{"Passw0rd", "Lviv"}) {
		t.Fatalf("settings: %v %v", err, set.Policy)
	}
	sources := map[string][]string{}
	for _, w := range set.Policy.Words.Words {
		sources[w.Word] = w.Sources
	}
	for word, want := range map[string]string{"insigno": vault.SourceProduct, "example": vault.SourceOrgName, "lighthouse": vault.SourcePageHost,
		"test": vault.SourceBaseDN, "crew": vault.SourceProfile} {
		if !slices.Contains(sources[word], want) {
			t.Errorf("%s comes from %v, want %s", word, sources[word], want)
		}
	}
}

// TestStage38b_OrgWordsStandalone: over the own directory a password must
// not contain the parts of the domain of the person's mail address; the
// answer over LDAP names the rule, not the word.
func TestStage38b_OrgWordsStandalone(t *testing.T) {
	r := changeCore(t).r
	users, _, err := r.d.state.vault.dir.Users(directory.Query{})
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range users {
		if u.UID == "ann" {
			if _, err := r.d.state.vault.dir.UpdateUser(u.ID, directory.UserInput{Mail: sptr("ann@mail.lighthouse.example.net")}, "test"); err != nil {
				t.Fatal(err)
			}
		}
	}
	c := boundLDAPS(t, r, r.ldapsAddr, "ann", annOwn)
	const password = "S3CR3T-LightHouse-Login-1"
	err = passwordModify(c, "", annOwn, password)
	if ldapCode(err) != ldap.LDAPResultConstraintViolation {
		t.Fatalf("a password with the domain of the mail: %v", err)
	}
	if text := strings.ToLower(err.Error()); !strings.Contains(text, string(vault.RuleOrgWords)) || strings.Contains(text, "lighthouse") {
		t.Errorf("the answer over LDAP: %v", err)
	}
	if out, err := r.d.state.vault.pw.Check(context.Background(), r.ownAccount(t, "ann").Key, []byte(annOwn)); err != nil || out != vault.OK {
		t.Errorf("the password changed: %v %v", out, err)
	}
	if err := passwordModify(c, "", annOwn, "S3CR3T-Quiet-Harbor-Login-2"); err != nil {
		t.Errorf("a password without a word: %v", err)
	}
	if strings.Contains(r.logs.String(), password) {
		t.Error("the password is in the log")
	}
}
