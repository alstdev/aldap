package webapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/privacy"
	"aldap/internal/totp"
	"aldap/internal/vault"
)

// fakePrivacy is the personal data section of the tests: one version of
// the notice in force or none, the acknowledgements by account key.
type fakePrivacy struct {
	mu      sync.Mutex
	current int
	read    map[string][]int
	draft   privacy.Texts
	down    bool
	// missing are the settings that keep a version from being published.
	missing []string
	// named is the term of the trusted browsers in days a version names.
	named   map[int]int
	exports []string
	// requests are kept by privacyreq_test.go.
	requests map[string]*fakeRequest
	// confirm checks the password and the code of the person who
	// downloads a copy (privacycopy_test.go).
	confirm func(key, password, code string) (func() error, error)
	// heldRun is set once the held pass of privacyplanned_test.go ran.
	heldRun bool
	// breaches and backup are kept by privacybreach_test.go.
	breaches map[string]*privacy.Breach
	backup   *privacy.Mark
}

func newFakePrivacy(current int) *fakePrivacy {
	return &fakePrivacy{current: current, read: map[string][]int{}}
}

// inProxy is a core where nobody has an own password.
func inProxy(_ *config.Web, _ *config.Ratelimit, o *Options) { o.Mode = "proxy" }

func withPrivacy(p Privacy) envOpt {
	return func(_ *config.Web, _ *config.Ratelimit, o *Options) { o.Privacy = p }
}

var errFakeDown = errors.New("fake: the store is not available")

func (f *fakePrivacy) NoticeVersion() (*privacy.Version, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.current == 0 {
		return nil, privacy.ErrNoNotice
	}
	doc := func(lang string) privacy.Doc {
		return privacy.Doc{Lang: lang, Sections: []privacy.Section{{ID: "who", Heading: "who-" + lang, Blocks: []privacy.Block{{Para: []privacy.Run{{Text: "Example Org"}}}}}}}
	}
	return &privacy.Version{N: f.current, Published: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC),
		Docs: map[string]privacy.Doc{privacy.LangEN: doc(privacy.LangEN), privacy.LangUK: doc(privacy.LangUK)}}, nil
}

func (f *fakePrivacy) NoticePending(key string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return 0, errFakeDown
	}
	if f.current == 0 || slices.Contains(f.read[key], f.current) {
		return 0, nil
	}
	return f.current, nil
}

func (f *fakePrivacy) KnowsBrowsers(key string, days int) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return false, errFakeDown
	}
	return slices.ContainsFunc(f.read[key], func(n int) bool { return f.named[n] >= days }), nil
}

func (f *fakePrivacy) Acknowledge(key, _ string, n int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.current == 0:
		return privacy.ErrNoNotice
	case key == "":
		return privacy.ErrInvalid
	case n != f.current:
		return privacy.ErrOldVersion
	}
	if !slices.Contains(f.read[key], n) {
		f.read[key] = append(f.read[key], n)
	}
	return nil
}

func (f *fakePrivacy) NoticeAdmin(context.Context) (NoticeAdmin, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return NoticeAdmin{NoticeState: privacy.NoticeState{Draft: f.draft, Next: f.current + 1}}, nil
}

// unread are the people of the tests who have not read the notice.
var unread = []privacy.Reader{{Key: "k-1", Account: "alice", Name: "Alice Adams"}, {Key: "k-2", Account: "bob"}, {Key: "k-3", Account: "carol"}}

func (f *fakePrivacy) NoticeUnread(_ context.Context, offset, limit int) (NoticeUnread, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	lo := min(offset, len(unread))
	return NoticeUnread{Version: f.current, Items: unread[lo:min(lo+limit, len(unread))], Total: len(unread), Outside: 2, URL: "https://passwords.example.org"}, nil
}

func (f *fakePrivacy) NoticeUnreadCSV(context.Context) ([]byte, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.current == 0 {
		return nil, 0, privacy.ErrNoNotice
	}
	f.exports = append(f.exports, "unread")
	return []byte("account,name\n"), len(unread), nil
}

func (f *fakePrivacy) NoticeFile(lang string) ([]byte, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.current == 0 {
		return nil, 0, privacy.ErrNoNotice
	}
	return []byte("<!doctype html><html lang=\"" + lang + "\">"), f.current, nil
}

func (f *fakePrivacy) SetNoticeDraft(t privacy.Texts) error {
	if err := t.Validate(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.draft = t
	return nil
}

func (f *fakePrivacy) PublishNotice(_ context.Context, _ string, n int) (privacy.VersionInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.missing) > 0 {
		return privacy.VersionInfo{}, &privacy.IncompleteError{Missing: f.missing}
	}
	if n != f.current+1 {
		return privacy.VersionInfo{}, privacy.ErrOldVersion
	}
	f.current = n
	return privacy.VersionInfo{N: n}, nil
}

func (f *fakePrivacy) Acknowledgements(_ context.Context, version int, account string) ([]byte, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.exports = append(f.exports, account)
	if version > f.current {
		return nil, 0, privacy.ErrNotFound
	}
	return []byte("account,version,acknowledged_at\n"), 0, nil
}

// TestPrivacy_RoutesOnlyWithTheSection: outside vault and standalone the
// calls of the section do not exist, and the sign-in has no notice step.
func TestPrivacy_RoutesOnlyWithTheSection(t *testing.T) {
	e, _ := pageEnv(t)
	admin := e.login()
	for _, rt := range Routes() {
		if !rt.Privacy {
			continue
		}
		var r resp
		if rt.App == AppAdmin {
			r = e.as(admin, rt.Method, strings.TrimPrefix(rt.Path, adminPrefix), nil)
		} else {
			r = e.page(PortalLogin{}, rt.Method, strings.TrimPrefix(rt.Path, portalPrefix), nil)
		}
		if r.status != http.StatusNotFound || r.code() != "not_found" {
			t.Errorf("%s %s without the section: %d %s", rt.Method, rt.Path, r.status, r.body)
		}
	}
	if l := e.signIn("uma", umaPass); l.Step != "" {
		t.Errorf("sign-in without the section: step %q", l.Step)
	}
	var info PortalInfo
	if r := e.page(PortalLogin{}, "GET", "info", nil); r.status != http.StatusOK || json.Unmarshal(r.body, &info) != nil || info.Notice != 0 {
		t.Errorf("info without the section: %d %s", r.status, r.body)
	}
	var s SessionInfo
	if r := e.as(admin, "GET", "session", nil); json.Unmarshal(r.body, &s) != nil || s.Privacy {
		t.Errorf("the admin panel announces the section: %s", r.body)
	}
}

// TestPrivacy_FollowsTheConfiguration: a section that the configuration
// in force switched off answers as one that is not there, and comes back
// with the next configuration.
func TestPrivacy_FollowsTheConfiguration(t *testing.T) {
	var on atomic.Bool
	p := newFakePrivacy(1)
	e, _ := pageEnv(t, withPrivacy(p), func(_ *config.Web, _ *config.Ratelimit, o *Options) { o.PrivacyOn = on.Load })
	admin := e.login()
	check := func(want bool) {
		t.Helper()
		r := e.as(admin, "GET", "privacy/notice", nil)
		if (r.status == http.StatusOK) != want || (!want && r.code() != "not_found") {
			t.Errorf("on=%v: GET privacy/notice: %d %s", want, r.status, r.body)
		}
		var s SessionInfo
		if r := e.as(admin, "GET", "session", nil); json.Unmarshal(r.body, &s) != nil || s.Privacy != want {
			t.Errorf("on=%v: the session: %s", want, r.body)
		}
		step := ""
		if want {
			step = StepNotice
		}
		if l := e.signIn("uma", umaPass); l.Step != step {
			t.Errorf("on=%v: sign-in with step %q", want, l.Step)
		}
	}
	check(false)
	on.Store(true)
	check(true)
	on.Store(false)
	check(false)
}

// TestPrivacy_RouteRules: every call of the console is for the role admin
// with a session; the user page reads the notice with one too, and only a
// session that waits for the notice acknowledges it (SPEC §27.1, §47.4).
func TestPrivacy_RouteRules(t *testing.T) {
	n := 0
	for _, rt := range Routes() {
		if !rt.Privacy {
			if strings.Contains(rt.Path, "privacy") || strings.HasSuffix(rt.Path, "/notice") || strings.HasSuffix(rt.Path, "/notice/text") {
				t.Errorf("%s %s is not marked as a call of the section", rt.Method, rt.Path)
			}
			continue
		}
		n++
		switch rt.App {
		case AppAdmin:
			if !rt.Session || rt.MinRole != admin || rt.Sensitive {
				t.Errorf("%s %s: session %v role %q sensitive %v", rt.Method, rt.Path, rt.Session, rt.MinRole, rt.Sensitive)
			}
		case AppPortal:
			if rt.Method == http.MethodPost && rt.Path == portalPrefix+"notice" && (!rt.Session || rt.Step != StepNotice) {
				t.Errorf("acknowledgement: session %v step %q", rt.Session, rt.Step)
			}
			if rt.Method == http.MethodGet && rt.Path == portalPrefix+"notice" && (!rt.Session || rt.Step != stepAny) {
				t.Errorf("the notice: session %v step %q", rt.Session, rt.Step)
			}
			if strings.HasSuffix(rt.Path, "/copy") && (!rt.Session || rt.Step != "") {
				t.Errorf("copy: session %v step %q", rt.Session, rt.Step)
			}
		}
	}
	if n != 33 {
		t.Errorf("%d calls of the section", n)
	}
}

// TestPrivacy_NoticeStep is scenario 137: after the sign-in the page
// opens only the notice and the sign-out until «I have read it»; a new
// version asks again. The notice is read with a session only, from the step
// of the notice on (SPEC §47.4).
func TestPrivacy_NoticeStep(t *testing.T) {
	p := newFakePrivacy(3)
	e, _ := pageEnv(t, withPrivacy(p))
	var info PortalInfo
	if r := e.page(PortalLogin{}, "GET", "info", nil); json.Unmarshal(r.body, &info) != nil || info.Notice != 3 {
		t.Fatalf("info: %s", r.body)
	}
	if r := e.page(PortalLogin{}, "GET", "notice?lang=uk", nil); r.status != http.StatusUnauthorized || r.code() != "session_required" || strings.Contains(string(r.body), "Example Org") {
		t.Fatalf("the notice without a session: %d %s", r.status, r.body)
	}
	l := e.signIn("uma", umaPass)
	readable := func(when string) {
		t.Helper()
		var n Notice
		if r := e.page(l, "GET", "notice?lang=uk", nil); r.status != http.StatusOK || json.Unmarshal(r.body, &n) != nil || n.Version != 3 || n.Doc.Lang != "uk" {
			t.Errorf("%s: %d %s", when, r.status, r.body)
		}
	}
	readable("at the step of the notice")
	if r := e.page(l, "GET", "notice?lang=xx", nil); !strings.Contains(string(r.body), `"lang":"en"`) {
		t.Errorf("unknown language: %s", r.body)
	}
	if l.Step != StepNotice || e.ev.count(events.WebLoginOK, "") != 1 {
		t.Fatalf("sign-in: %+v", l.PortalSession)
	}
	for _, c := range []struct{ method, path string }{
		{"GET", "account"}, {"POST", "password/change"}, {"POST", "password/set"}, {"POST", "totp/start"}, {"POST", "login/code"},
	} {
		if r := e.page(l, c.method, c.path, nil); r.status != http.StatusForbidden || r.code() != "wrong_step" {
			t.Errorf("%s %s before reading: %d %s", c.method, c.path, r.status, r.code())
		}
	}
	// The page read an older version: it reads the one in force.
	if r := e.page(l, "POST", "notice", NoticeAckRequest{Version: 2}); r.status != http.StatusConflict || r.code() != "notice_changed" {
		t.Fatalf("old version: %d %s", r.status, r.body)
	}
	r := e.page(l, "POST", "notice", NoticeAckRequest{Version: 3})
	var s PortalSession
	if r.status != http.StatusOK || json.Unmarshal(r.body, &s) != nil || s.Step != "" {
		t.Fatalf("acknowledged: %d %s", r.status, r.body)
	}
	if r := e.page(l, "GET", "account", nil); r.status != http.StatusOK {
		t.Fatalf("account after reading: %d", r.status)
	}
	readable("after reading")
	if r := e.page(l, "POST", "notice", NoticeAckRequest{Version: 3}); r.status != http.StatusForbidden || r.code() != "wrong_step" {
		t.Errorf("a second acknowledgement: %d %s", r.status, r.code())
	}
	if again := e.signIn("uma", umaPass); again.Step != "" {
		t.Errorf("the notice is asked again: %q", again.Step)
	}
	p.mu.Lock()
	p.current = 4
	p.mu.Unlock()
	if again := e.signIn("uma", umaPass); again.Step != StepNotice {
		t.Errorf("a new version is not asked: %q", again.Step)
	}
	// The pending version cannot be read: the sign-in is refused like any
	// other, and not counted against the account.
	p.mu.Lock()
	p.down = true
	p.mu.Unlock()
	if r := e.pageLogin("uma", umaPass); r.status != http.StatusUnauthorized || e.ev.count(events.WebLoginFail, ReasonUnavailable) != 1 {
		t.Errorf("store not readable: %d %s", r.status, r.body)
	}
}

// TestPrivacy_NoticeAfterCode: with 2FA the notice comes after the code,
// and a password that must be changed after the notice.
func TestPrivacy_NoticeAfterCode(t *testing.T) {
	p := newFakePrivacy(1)
	e, page := pageEnv(t, withPrivacy(p))
	page.users["k-victor"].required = true
	first := e.signIn("victor", victorPass)
	if first.Step != StepTOTP {
		t.Fatalf("first step %q", first.Step)
	}
	r := e.page(first, "POST", "login/code", CodeRequest{Code: e.codeOf(victorSecret)})
	var l PortalLogin
	if r.status != http.StatusOK || json.Unmarshal(r.body, &l) != nil || l.Step != StepNotice || l.Required {
		t.Fatalf("after the code: %d %s", r.status, r.body)
	}
	if r := e.page(l, "POST", "password/set", SetPasswordRequest{Password: newPass}); r.code() != "wrong_step" {
		t.Errorf("password before the notice: %d %s", r.status, r.body)
	}
	r = e.page(l, "POST", "notice", NoticeAckRequest{Version: 1})
	var s PortalSession
	if json.Unmarshal(r.body, &s) != nil || s.Step != StepSetPassword || !s.Required {
		t.Fatalf("after the notice: %d %s", r.status, r.body)
	}
	// Transition period: the notice, then the first own password.
	w := e.signIn("wendy", wendyDir)
	if w.Step != StepNotice {
		t.Fatalf("wendy: %q", w.Step)
	}
	r = e.page(w, "POST", "notice", NoticeAckRequest{Version: 1})
	s = PortalSession{}
	if json.Unmarshal(r.body, &s) != nil || s.Step != StepSetPassword || s.Required {
		t.Fatalf("wendy after the notice: %s", r.body)
	}
}

// TestPrivacy_LinkFlow is scenario 238 at the level of the API: in the
// password link flow the notice comes before the new password; the
// acknowledgement checks the link like link/check and leaves it valid.
func TestPrivacy_LinkFlow(t *testing.T) {
	p := newFakePrivacy(2)
	e, page := pageEnv(t, withPrivacy(p), withLimits(4, 50))
	uma := page.users["k-uma"]
	uma.link = linkCode
	var c LinkCheck
	if r := e.page(PortalLogin{}, "POST", "link/check", LinkCheckRequest{Username: "uma", Link: linkCode}); r.status != http.StatusOK || json.Unmarshal(r.body, &c) != nil || c.Notice != 2 {
		t.Fatalf("check: %d %s", r.status, r.body)
	}
	set := func() resp {
		return e.page(PortalLogin{}, "POST", "link/password", LinkPasswordRequest{Username: "uma", Link: linkCode, Password: newPass})
	}
	if r := set(); r.status != http.StatusConflict || r.code() != "notice_required" || uma.password != umaPass {
		t.Fatalf("password before the notice: %d %s", r.status, r.body)
	}
	// A wrong code tells nothing about the notice and counts.
	before := e.ev.count(events.WebLoginFail, ReasonLinkInvalid)
	if r := e.page(PortalLogin{}, "POST", "link/password", LinkPasswordRequest{Username: "uma", Link: "ZZZZ-ZZZZ-ZZZZ", Password: newPass}); r.code() != "invalid_link" {
		t.Errorf("wrong code: %d %s", r.status, r.body)
	}
	if r := e.page(PortalLogin{}, "POST", "link/notice", LinkNoticeRequest{Username: "uma", Link: "ZZZZ-ZZZZ-ZZZZ", Version: 2}); r.code() != "invalid_link" {
		t.Errorf("acknowledgement with a wrong code: %d %s", r.status, r.body)
	}
	// The text of the notice needs the right pair as well.
	text := func(link, purpose string) resp {
		return e.page(PortalLogin{}, "POST", "link/notice/text", LinkNoticeTextRequest{Username: "uma", Link: link, Purpose: purpose, Lang: "uk"})
	}
	if r := text("ZZZZ-ZZZZ-ZZZZ", vault.PurposePassword); r.code() != "invalid_link" || strings.Contains(string(r.body), "Example Org") {
		t.Errorf("the text with a wrong code: %d %s", r.status, r.body)
	}
	if r := text(linkCode, "admin"); r.status != http.StatusBadRequest {
		t.Errorf("the text for another purpose: %d %s", r.status, r.body)
	}
	var n Notice
	if r := text(linkCode, ""); r.status != http.StatusOK || json.Unmarshal(r.body, &n) != nil || n.Version != 2 || n.Doc.Lang != "uk" || uma.link != linkCode {
		t.Errorf("the text: %d %s", r.status, r.body)
	}
	if got := e.ev.count(events.WebLoginFail, ReasonLinkInvalid); got != before+3 {
		t.Errorf("%d counted refusals", got-before)
	}
	if r := e.page(PortalLogin{}, "POST", "link/notice", LinkNoticeRequest{Username: "uma", Link: linkCode, Version: 1}); r.code() != "notice_changed" {
		t.Errorf("old version: %d %s", r.status, r.body)
	}
	if r := e.page(PortalLogin{}, "POST", "link/notice", LinkNoticeRequest{Username: "uma", Link: linkCode, Version: 2}); r.status != http.StatusNoContent || uma.link != linkCode {
		t.Fatalf("acknowledged: %d %s", r.status, r.body)
	}
	if r := set(); r.status != http.StatusNoContent || uma.password != newPass {
		t.Fatalf("password after the notice: %d %s", r.status, r.body)
	}
	// The sign-in with the new password asks nothing more.
	if l := e.signIn("uma", newPass); l.Step != "" {
		t.Errorf("sign-in after the link: %q", l.Step)
	}
}

// TestPrivacy_Console: the role admin only; publishing and exporting ask
// for a 2FA code every time, even right after a fresh one (SPEC §27.1).
func TestPrivacy_Console(t *testing.T) {
	p := newFakePrivacy(0)
	e, dir := dirEnv(t, withPrivacy(p))
	op := &fakeAdmin{key: "k-op", name: "olga", role: operator, enrolled: true}
	dir.add(op)
	if r := e.as(e.sessionOf(op), "GET", "privacy/notice", nil); r.status != http.StatusForbidden || r.code() != "forbidden" {
		t.Errorf("operator: %d %s", r.status, r.body)
	}
	l := e.login()
	var s SessionInfo
	if r := e.as(l, "GET", "session", nil); json.Unmarshal(r.body, &s) != nil || !s.Privacy {
		t.Errorf("session: %s", r.body)
	}
	draft := privacy.Texts{Where: privacy.Lang{EN: "On a server in Ukraine.", UK: "На сервері в Україні."}}
	if r := e.as(l, "PUT", "privacy/notice", draft); r.status != http.StatusOK || p.draft != draft {
		t.Fatalf("draft: %d %s", r.status, r.body)
	}
	if r := e.as(l, "PUT", "privacy/notice", privacy.Texts{Intro: privacy.Lang{EN: "a\x00b"}}); r.status != http.StatusBadRequest {
		t.Errorf("draft with a control character: %d %s", r.status, r.body)
	}
	if r := e.as(l, "POST", "privacy/notice/publish", PublishRequest{Version: 1, Code: "000000"}); r.code() != "invalid_code" || p.current != 0 {
		t.Fatalf("wrong code: %d %s", r.status, r.body)
	}
	if e.ev.count(events.WebLoginFail, ReasonStepUpInvalid) != 1 {
		t.Error("a wrong code is not in the audit")
	}
	e.clk.add(totp.Period)
	if r := e.as(l, "POST", "privacy/notice/publish", PublishRequest{Version: 1, Code: e.code()}); r.status != http.StatusOK || p.current != 1 {
		t.Fatalf("publish: %d %s", r.status, r.body)
	}
	// The same click again: a fresh code, but the number is used.
	e.clk.add(totp.Period)
	if r := e.as(l, "POST", "privacy/notice/publish", PublishRequest{Version: 1, Code: e.code()}); r.code() != "notice_changed" || p.current != 1 {
		t.Errorf("second click: %d %s", r.status, r.body)
	}
	// Within the step-up window a code is still asked.
	if r := e.as(l, "POST", "privacy/acknowledgements", AcksRequest{Version: 1}); r.code() != "invalid_code" || len(p.exports) != 0 {
		t.Errorf("export without a code: %d %s", r.status, r.body)
	}
	for _, bad := range []AcksRequest{{Code: "1"}, {Version: 1, Account: "uma", Code: "1"}} {
		if r := e.as(l, "POST", "privacy/acknowledgements", bad); r.status != http.StatusBadRequest {
			t.Errorf("%+v: %d %s", bad, r.status, r.body)
		}
	}
	e.clk.add(totp.Period)
	r := e.as(l, "POST", "privacy/acknowledgements", AcksRequest{Account: " uma ", Code: e.code()})
	if r.status != http.StatusOK || r.header.Get("Content-Type") != "text/csv; charset=utf-8" || r.header.Get("Cache-Control") != "no-store" ||
		r.header.Get("Content-Disposition") != `attachment; filename="acknowledgements-uma.csv"` || !slices.Equal(p.exports, []string{"uma"}) {
		t.Fatalf("export: %d %v %s", r.status, r.header, r.body)
	}
	var got []string
	for _, ev := range e.ev.all() {
		if ev.Event == events.AdminAction {
			got = append(got, ev.Data["action"].(string)+" "+ev.Data["target"].(string))
		}
	}
	if !slices.Equal(got, []string{"notice_draft notice", "acks_export uma"}) {
		t.Errorf("admin_action %v", got)
	}
}

// TestPrivacy_NoticeIncomplete: a notice that would not say who processes the
// data is refused with the names of the settings to fill in (SPEC §47.4).
func TestPrivacy_NoticeIncomplete(t *testing.T) {
	p := newFakePrivacy(1)
	p.missing = []string{privacy.MissingAddress, privacy.MissingContact}
	e, _ := dirEnv(t, withPrivacy(p))
	l := e.login()
	e.clk.add(totp.Period)
	r := e.as(l, "POST", "privacy/notice/publish", PublishRequest{Version: 2, Code: e.code()})
	if r.status != http.StatusConflict || r.code() != "notice_incomplete" || p.current != 1 ||
		!strings.Contains(string(r.body), "privacy.controller_address, privacy.contact") {
		t.Errorf("publish: %d %s", r.status, r.body)
	}
}

// TestPrivacy_NoticeUnread is TESTING.md 607, 608: the list of the people who
// have not read the notice comes in pages; its export asks for a 2FA code
// every time and is an action of the administrator; the version to print
// comes in both languages. Only for the role admin.
func TestPrivacy_NoticeUnread(t *testing.T) {
	p := newFakePrivacy(4)
	e, dir := dirEnv(t, withPrivacy(p))
	op := &fakeAdmin{key: "k-op", name: "olga", role: operator, enrolled: true}
	dir.add(op)
	olga := e.sessionOf(op)
	for _, c := range []struct{ method, path string }{
		{"GET", "privacy/notice/unread"}, {"POST", "privacy/notice/unread"}, {"GET", "privacy/notice/current"}, {"GET", "privacy/notice/file"},
	} {
		if r := e.as(olga, c.method, c.path, CodeRequest{Code: "000000"}); r.status != http.StatusForbidden || r.code() != "forbidden" {
			t.Errorf("operator: %s %s: %d %s", c.method, c.path, r.status, r.body)
		}
	}
	l := e.login()
	r := e.as(l, "GET", "privacy/notice/unread?page=2&per_page=2", nil)
	want := `{"version":4,"items":[{"account":"carol"}],"total":3,"page":2,"per_page":2,"outside":2,"url":"https://passwords.example.org"}`
	if got := strings.TrimSpace(string(r.body)); r.status != http.StatusOK || got != want {
		t.Errorf("list: %d %s", r.status, got)
	}
	if r := e.as(l, "GET", "privacy/notice/unread?page=0", nil); r.status != http.StatusBadRequest {
		t.Errorf("page 0: %d", r.status)
	}

	if r := e.as(l, "POST", "privacy/notice/unread", CodeRequest{}); r.code() != "invalid_code" || len(p.exports) != 0 {
		t.Errorf("export without a code: %d %s", r.status, r.body)
	}
	e.clk.add(totp.Period)
	r = e.as(l, "POST", "privacy/notice/unread", CodeRequest{Code: e.code()})
	if r.status != http.StatusOK || r.header.Get("Content-Type") != "text/csv; charset=utf-8" || r.header.Get("Cache-Control") != "no-store" ||
		r.header.Get("Content-Disposition") != `attachment; filename="notice-unread.csv"` || !slices.Equal(p.exports, []string{"unread"}) {
		t.Errorf("export: %d %v %s", r.status, r.header, r.body)
	}
	exported := 0
	for _, ev := range e.ev.all() {
		if ev.Event == events.AdminAction && ev.Data["action"] == ActionUnreadExport && ev.Data["target"] == "notice" {
			exported++
		}
	}
	if exported != 1 {
		t.Errorf("%d events of the export", exported)
	}

	for _, lang := range []string{"uk", "en"} {
		var n Notice
		if r := e.as(l, "GET", "privacy/notice/current?lang="+lang, nil); r.status != http.StatusOK || json.Unmarshal(r.body, &n) != nil || n.Version != 4 || n.Doc.Lang != lang {
			t.Errorf("%s: %d %s", lang, r.status, r.body)
		}
		r := e.as(l, "GET", "privacy/notice/file?lang="+lang, nil)
		if r.status != http.StatusOK || r.header.Get("Content-Disposition") != `attachment; filename="notice-v4-`+lang+`.html"` || !strings.Contains(string(r.body), `<html lang="`+lang+`">`) {
			t.Errorf("%s: %d %v %s", lang, r.status, r.header, r.body)
		}
	}
	p.mu.Lock()
	p.current = 0
	p.mu.Unlock()
	for _, path := range []string{"current", "file"} {
		if r := e.as(l, "GET", "privacy/notice/"+path, nil); r.status != http.StatusNotFound || r.code() != "no_notice" {
			t.Errorf("%s without a version: %d %s", path, r.status, r.body)
		}
	}
}

func TestSafeFileName(t *testing.T) {
	for in, want := range map[string]string{"acknowledgements-v3.csv": "acknowledgements-v3.csv", `a"b\r\n/../c.csv`: "a_b_r_n_.._c.csv", "Олена.csv": "_____.csv"} {
		if got := safeFileName(in); got != want {
			t.Errorf("%q = %q, want %q", in, got, want)
		}
	}
}
