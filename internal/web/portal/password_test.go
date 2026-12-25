package portal

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"aldap/internal/web/core"
)

func TestLink_Page(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	r := e.get(pathLink)
	if r.Code != http.StatusOK {
		t.Fatalf("status %d", r.Code)
	}
	e.has(r, "portal.link.title", "portal.link.lead", "connect.link.label", "portal.link.code.hint", "portal.link.submit",
		"connect.back", "portal.link.none", "portal.link.code.filled")
	for _, want := range []string{"Step 1 of 2", "IT support: [contacts from settings]", `action="/set-password"`,
		`<span class="got" id="c-got" hidden>`, `name="code"`, `autocomplete="off"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	// Without contacts in the settings the page names the IT support alone.
	e2 := newEnv(t)
	e2.core.info.SupportContacts = ""
	e2.has(e2.get(pathLink), "portal.support.none")
}

// TestLink_Flow is the way of TESTING scenario 95 through the pages: the
// link, the new password, the sign-in with it. Nothing here needs a
// script.
func TestLink_Flow(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.get(pathLink)
	r := e.post(pathLink, linkForm(" "+testUser+" ", " "+testLink+" "))
	if r.Code != http.StatusOK {
		t.Fatalf("step 1: %d\n%s", r.Code, r.body)
	}
	e.has(r, "portal.new.title", "portal.new.rules", "portal.new.repeat", "portal.new.submit", "portal.new.hint", "portal.new.note.breached")
	for _, want := range []string{"Step 2 of 2", `action="/set-password/new"`, `name="username" value="` + testUser + `"`,
		`name="code" value="` + testLink + `"`, `autocomplete="new-password"`, "At least 15 characters"} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page of step 2 lacks %q", want)
		}
	}
	if strings.Contains(r.body, `action="/sign-out"`) {
		t.Error("the page of a link offers to sign out")
	}
	r = e.post(pathLinkNew, linkPasswordForm(testUser, testLink, newPassword))
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn+"?notice=saved" {
		t.Fatalf("step 2: %d %q\n%s", r.Code, r.Header().Get("Location"), r.body)
	}
	e.has(e.get(pathSignIn+"?notice=saved"), "portal.signin.saved")
	if r := e.post(pathSignIn, signInForm(testUser, testPassword)); r.Code != http.StatusUnauthorized {
		t.Errorf("the old password: %d", r.Code)
	}
	if r := e.post(pathSignIn, signInForm(testUser, newPassword)); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome {
		t.Errorf("the new password: %d %q", r.Code, r.Header().Get("Location"))
	}
}

// TestLink_RefusalsLookTheSame: a wrong code, an unknown account, a used
// link and an empty or oversized value give the same page (SPEC §22.2).
func TestLink_RefusalsLookTheSame(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name           string
		username, code string
		used           bool
		calls          int
	}{
		{"wrong code", testUser, "0000-0000-0000", false, 1},
		{"unknown account", "nobody", testLink, false, 1},
		{"used link", testUser, testLink, true, 1},
		{"empty code", testUser, "", false, 0},
		{"empty name", "", testLink, false, 0},
		{"oversized code", testUser, strings.Repeat("7", maxLinkCode+1), false, 0},
	}
	reCode := regexp.MustCompile(`(name="code"[^>]*) value="[^"]*"`)
	var first string
	for _, tc := range cases {
		e := newEnv(t)
		e.core.linkUsed = tc.used
		r := e.post(pathLink, linkForm(tc.username, tc.code))
		if r.Code != http.StatusUnauthorized || e.core.called("link-check") != tc.calls {
			t.Fatalf("%s: status %d, %d calls", tc.name, r.Code, e.core.called("link-check"))
		}
		e.hasNot(r, "portal.new.title")
		page := strings.ReplaceAll(reCode.ReplaceAllString(untyped(r.body), "$1"), e.cookies[cookieForm], "")
		if first == "" {
			first = page
			e.has(r, "portal.link.invalid")
		} else if page != first {
			t.Errorf("%s: the page differs from the page of a wrong code", tc.name)
		}
	}
}

// TestLink_DoubleSubmit: the second «Save the password» of the same form
// changes nothing and says what to do.
func TestLink_DoubleSubmit(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	if r := e.post(pathLinkNew, linkPasswordForm(testUser, testLink, newPassword)); r.Code != http.StatusSeeOther {
		t.Fatalf("first: %d", r.Code)
	}
	r := e.post(pathLinkNew, linkPasswordForm(testUser, testLink, "Another-Password-0000"))
	if r.Code != http.StatusUnauthorized {
		t.Fatalf("second: %d", r.Code)
	}
	e.has(r, "portal.link.used", "portal.link.title")
	if e.core.password != newPassword {
		t.Error("the second form changed the password")
	}
}

func TestLink_PolicyRefusal(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		broken []string
		key    string
		bad    []string
	}{
		{"listed rules", []string{core.RuleMinLength, core.RuleDigit}, "portal.new.error.rules", []string{core.RuleMinLength, core.RuleDigit}},
		{"listed and not listed", []string{core.RuleSymbol, core.RuleBreached}, "portal.new.error.rules", []string{core.RuleSymbol}},
		{"too long", []string{core.RuleMaxLength}, "", nil},
		{"encoding", []string{core.RuleEncoding}, "portal.new.error.encoding", nil},
		{"user name", []string{core.RuleUsername}, "portal.new.error.username", nil},
		{"breached", []string{core.RuleBreached}, "portal.new.error.breached", nil},
		{"history", []string{core.RuleHistory}, "portal.new.error.history", nil},
		{"a rule the page does not know", []string{"future_rule"}, "portal.new.error.refused", nil},
		{"no rule named", nil, "portal.new.error.refused", nil},
	}
	for _, tc := range cases {
		e := newEnv(t)
		e.core.broken = tc.broken
		if tc.broken == nil {
			e.core.failWith("link-password", coreError(http.StatusBadRequest, "policy"))
		}
		r := e.post(pathLinkNew, linkPasswordForm(testUser, testLink, newPassword))
		if r.Code != http.StatusUnprocessableEntity {
			t.Fatalf("%s: status %d", tc.name, r.Code)
		}
		if tc.key != "" {
			e.has(r, tc.key)
		} else if !strings.Contains(r.body, "The password is too long: at most 128 characters.") {
			t.Errorf("%s: no message about the length", tc.name)
		}
		if strings.Contains(r.body, newPassword) {
			t.Errorf("%s: the page holds the password", tc.name)
		}
		for _, want := range []string{`name="username" value="` + testUser + `"`, `name="code" value="` + testLink + `"`, `aria-invalid="true"`} {
			if !strings.Contains(r.body, want) {
				t.Errorf("%s: the page lacks %q", tc.name, want)
			}
		}
		bad := map[string]bool{}
		for _, name := range tc.bad {
			bad[name] = true
		}
		for _, name := range []string{core.RuleMinLength, core.RuleUpper, core.RuleLower, core.RuleDigit, core.RuleSymbol, core.RuleASCII} {
			state := "ok"
			if bad[name] {
				state = "bad"
			}
			if !strings.Contains(r.body, `data-rule="`+name+`"`) || !regexp.MustCompile(`data-rule="`+name+`"[^>]* data-state="`+state+`"`).MatchString(r.body) {
				t.Errorf("%s: the rule %s is not marked %s", tc.name, name, state)
			}
		}
		if e.core.password != testPassword || e.core.linkUsed {
			t.Errorf("%s: the refused password was saved", tc.name)
		}
	}
}

func TestLink_TypedPassword(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name             string
		password, repeat string
		want             string
	}{
		{"empty", "", "", "portal.new.error.empty"},
		{"no repeat", newPassword, "", "portal.new.error.empty"},
		{"different", newPassword, newPassword + "x", "portal.new.error.mismatch"},
		{"oversized", strings.Repeat("Aa1-", maxPassword/4+1), strings.Repeat("Aa1-", maxPassword/4+1), ""},
	}
	for _, tc := range cases {
		e := newEnv(t)
		f := passwordForm(tc.password, tc.repeat)
		f.Set("username", testUser)
		f.Set("code", testLink)
		r := e.post(pathLinkNew, f)
		if r.Code != http.StatusUnprocessableEntity || e.core.called("link-password") != 0 {
			t.Fatalf("%s: status %d, %d calls", tc.name, r.Code, e.core.called("link-password"))
		}
		if tc.want != "" {
			e.has(r, tc.want)
		} else if !strings.Contains(r.body, "The password is too long: at most 128 characters.") {
			t.Errorf("%s: no message about the length", tc.name)
		}
		if tc.password != "" && strings.Contains(r.body, tc.password) {
			t.Errorf("%s: the page holds the password", tc.name)
		}
		e.has(r, "portal.new.title")
	}
}

func TestLink_CoreStatesAndToken(t *testing.T) {
	t.Parallel()
	for _, target := range []string{pathLink, pathLinkNew} {
		call := map[string]string{pathLink: "link-check", pathLinkNew: "link-password"}[target]
		for name, tc := range map[string]struct {
			err error
			key string
		}{
			"busy":        {coreError(http.StatusServiceUnavailable, "busy"), "signin.busy"},
			"unavailable": {core.ErrUnavailable, "portal.down"},
			"internal":    {coreError(http.StatusInternalServerError, "internal"), "portal.down"},
		} {
			e := newEnv(t)
			e.core.failWith(call, tc.err)
			r := e.post(target, linkPasswordForm(testUser, testLink, newPassword))
			if r.Code != http.StatusServiceUnavailable {
				t.Fatalf("%s %s: status %d", target, name, r.Code)
			}
			e.has(r, tc.key, "portal.link.title")
			if strings.Contains(r.body, newPassword) {
				t.Errorf("%s %s: the page holds the password", target, name)
			}
		}
		// A form without the token of the browser is not passed on.
		e := newEnv(t)
		e.get(pathLink)
		f := linkPasswordForm(testUser, testLink, newPassword)
		f.Set("csrf", "wrong")
		r := e.do(http.MethodPost, target, f)
		if r.Code != http.StatusForbidden || e.core.called(call) != 0 {
			t.Errorf("%s without a token: %d, %d calls", target, r.Code, e.core.called(call))
		}
		e.has(r, "error.form")
		// Without the core there is no form to send.
		e.core.set(func(f *fakeCore) { f.err = core.ErrUnavailable; f.calls = nil })
		e.set(func() { e.now = e.now.Add(2 * infoTTL) })
		if r := e.post(target, linkPasswordForm(testUser, testLink, newPassword)); r.Code != http.StatusServiceUnavailable || e.core.called(call) != 0 {
			t.Errorf("%s without the core: %d", target, r.Code)
		}
	}
}

// TestNewPage_Rules: the page lists the rules that are on, and names the
// ones a browser cannot check.
func TestNewPage_Rules(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.info.Policy = core.Policy{MinLength: 1, MaxLength: 64, DenyUsername: true, History: 5}
	e.core.info.BreachedCheck, e.core.info.Words = false, nil
	e.core.info.Generator = core.Generator{Kind: core.GeneratorChars, Words: 5, Length: 24}
	r := e.post(pathLink, linkForm(testUser, testLink))
	if r.Code != http.StatusOK {
		t.Fatalf("status %d", r.Code)
	}
	if n := strings.Count(r.body, `<li class="rule"`); n != 1 {
		t.Errorf("%d rules are listed", n)
	}
	for _, want := range []string{"At least 1 character<", `data-rule="min_length" data-limit="1"`, "The new password must differ from your 5 previous passwords.",
		`data-generator="chars" data-count="5" data-length="24" data-min="1" data-max="`, `data-kind="chars" aria-pressed="true"`, `data-kind="words" aria-pressed="false"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	e.has(r, "portal.new.note.username")
	e.hasNot(r, "portal.new.note.breached", "portal.new.rule.symbol")
	// One kind of characters an administrator asks for is one rule more.
	e.core.set(func(f *fakeCore) { f.info.Policy.RequireDigit = true })
	e.set(func() { e.now = e.now.Add(infoTTL + 1) })
	r = e.post(pathLink, linkForm(testUser, testLink))
	e.has(r, "portal.new.rule.digit")
	if n := strings.Count(r.body, `<li class="rule"`); n != 2 {
		t.Errorf("%d rules are listed with a digit required", n)
	}
	e.hasNot(r, "portal.new.rule.upper", "portal.new.rule.lower", "portal.new.rule.symbol")
	// The list of symbols is shown as the core gives it, escaped.
	e2 := newEnv(t)
	r = e2.post(pathLink, linkForm(testUser, testLink))
	if !strings.Contains(r.body, `! &#34; # $ % &amp; &#39; ( ) * &#43; , - . / : ; &lt; = &gt; ? @ [ \ ] ^ _ `+"`"+` { | } ~`) {
		t.Errorf("the list of symbols is not shown:\n%s", r.body)
	}
}

// TestNewPassword_Transition: an account that signs in with its current
// work password during the transition period may only set its own
// password (SPEC §22.2).
func TestNewPassword_Transition(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.step = core.StepSetPassword
	if to := e.signIn(); to != pathNew {
		t.Fatalf("sign-in leads to %q", to)
	}
	if r := e.get(pathHome); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathNew {
		t.Errorf("account page: %d %q", r.Code, r.Header().Get("Location"))
	}
	if n := e.core.called("account"); n != 0 {
		t.Errorf("the account was read %d times", n)
	}
	r := e.get(pathNew)
	if r.Code != http.StatusOK {
		t.Fatalf("status %d", r.Code)
	}
	e.has(r, "portal.new.title", "portal.new.rules", "top.signout")
	// The person came with the work password: the page says what the new
	// one is for (SPEC §40.4), also after a refusal.
	what := "Once you save it, you sign in with the new password to this page and to the applications that take the Insigno password. Your work password no longer works there."
	if !strings.Contains(r.body, what) {
		t.Errorf("the page does not say what the new password is for:\n%s", r.body)
	}
	if r := e.act(pathNew, firstForm(newPassword, "other")); !strings.Contains(r.body, what) {
		t.Error("the page does not say what the new password is for after a refusal")
	}
	if strings.Contains(r.body, "Step 2 of 2") || !strings.Contains(r.body, `action="/new-password"`) || strings.Contains(r.body, `name="code"`) {
		t.Errorf("the page is the one of a link:\n%s", r.body)
	}
	if strings.Contains(r.body, e.text("portal.new.required")) {
		t.Error("a first own password is not a password that must be changed")
	}
	if r := e.act(pathNew, map[string][]string{"csrf": {"wrong"}, "new-password": {newPassword}, "repeat-password": {newPassword}}); r.Code != http.StatusForbidden {
		t.Errorf("wrong token: %d", r.Code)
	}
	if r := e.act(pathNew, firstForm(newPassword, "other")); r.Code != http.StatusUnprocessableEntity {
		t.Errorf("mismatch: %d", r.Code)
	}
	e.core.set(func(f *fakeCore) { f.broken = []string{core.RuleUpper} })
	r = e.act(pathNew, firstForm(newPassword, newPassword))
	if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `data-rule="require_upper" data-state="bad"`) || strings.Contains(r.body, newPassword) {
		t.Errorf("policy: %d", r.Code)
	}
	if n := e.core.called("set-password"); n != 1 {
		t.Errorf("%d calls", n)
	}
	e.core.set(func(f *fakeCore) { f.broken = nil })
	// The password the person signed in with confirms the step; the new one
	// must differ from it.
	e.has(e.get(pathNew), "portal.change.current", "portal.password.yours", "portal.new.note.work")
	for what, current := range map[string]string{"nothing": "", "a wrong one": "Not-The-Password-7"} {
		form := firstForm(newPassword, newPassword)
		form.Set("current", current)
		if r := e.act(pathNew, form); r.Code != http.StatusUnauthorized || !strings.Contains(r.body, e.text("portal.change.failed.password")) || strings.Contains(r.body, newPassword) {
			t.Errorf("%s as the current password: %d", what, r.Code)
		}
	}
	if r := e.act(pathNew, firstForm(testPassword, testPassword)); r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, "This is your work password.") {
		t.Errorf("the work password again: %d", r.Code)
	}
	if n := e.core.called("set-password"); n != 3 {
		t.Errorf("%d calls, want 3: without a current password the core is not asked", n)
	}
	r = e.act(pathNew, firstForm(newPassword, newPassword))
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn+"?notice=saved" || e.cookies[cookieSession] != "" {
		t.Fatalf("saved: %d %q, cookie %q", r.Code, r.Header().Get("Location"), e.cookies[cookieSession])
	}
	if r := e.post(pathSignIn, signInForm(testUser, newPassword)); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome {
		t.Errorf("sign-in with the new password: %d %q", r.Code, r.Header().Get("Location"))
	}
}

func TestNewPassword_Sessions(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		var r resp
		if method == http.MethodGet {
			r = e.get(pathNew)
		} else {
			r = e.act(pathNew, firstForm(newPassword, newPassword))
		}
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn {
			t.Errorf("%s without a session: %d %q", method, r.Code, r.Header().Get("Location"))
		}
	}
	// A session that waits for nothing has no business on the page.
	e.signIn()
	if r := e.get(pathNew); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome {
		t.Errorf("signed in: %d %q", r.Code, r.Header().Get("Location"))
	}
	if r := e.act(pathNew, firstForm(newPassword, newPassword)); r.Code != http.StatusSeeOther || e.core.called("set-password") != 0 {
		t.Errorf("signed in, form: %d", r.Code)
	}
	// The session ended while the page was open.
	e.core.set(func(f *fakeCore) { f.step = core.StepSetPassword; f.signedIn = false })
	r := e.act(pathNew, firstForm(newPassword, newPassword))
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn+"?notice=ended" || e.cookies[cookieSession] != "" {
		t.Errorf("ended session: %d %q", r.Code, r.Header().Get("Location"))
	}
	// The core fails after the form was read.
	e.core.set(func(f *fakeCore) { f.step = core.StepSetPassword })
	e.signIn()
	e.core.failWith("set-password", core.ErrUnavailable)
	if r := e.act(pathNew, firstForm(newPassword, newPassword)); r.Code != http.StatusServiceUnavailable || strings.Contains(r.body, newPassword) {
		t.Errorf("core down: %d", r.Code)
	}
	e.core.failWith("set-password", coreError(http.StatusForbidden, "wrong_step"))
	if r := e.act(pathNew, firstForm(newPassword, newPassword)); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome {
		t.Errorf("wrong step: %d %q", r.Code, r.Header().Get("Location"))
	}
}
