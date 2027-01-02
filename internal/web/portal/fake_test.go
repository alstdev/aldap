package portal

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/ui"
	"aldap/internal/web/webtest"
)

// Example values of the tests (never real credentials).
const (
	testOrigin   = "https://password.example.org"
	testHost     = "password.example.org"
	testSession  = "c2Vzc2lvbi1pZC1mb3ItdGVzdHMtMDEyMzQ1Njc4OWFiY2RlZg"
	testCSRF     = "Y3NyZi10b2tlbi1mb3ItdGVzdHMtMDEyMzQ1Njc4OWFiY2RlZg"
	testUser     = "j.smith"
	testPassword = "S3CR3T-Horse-Battery-41"
	newPassword  = "S3CR3T-Maple-Tiger-River-47"
	testLink     = "7KQ4-M2XD-9TPA"
	testTerms    = "https://example.org/terms"
	testSymbols  = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"
	// testSession2 and testCSRF2 are the session a right 2FA code opens.
	testSession2 = "c2Vzc2lvbi1hZnRlci10aGUtY29kZS0wMTIzNDU2Nzg5YWJjZGVm"
	testCSRF2    = "Y3NyZi1hZnRlci10aGUtY29kZS0wMTIzNDU2Nzg5YWJjZGVmZ2hp"
	// testCode is the 2FA code the fake accepts; testKey is the key of
	// the mockups and testKeyURI its address.
	testCode   = "123456"
	testKey    = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	testKeyURI = "otpauth://totp/Insigno:j.smith?algorithm=SHA1&digits=6&issuer=Insigno&period=30&secret=" + testKey
)

// testNow is the clock of the pages in the tests.
var testNow = time.Date(2026, 12, 10, 10, 45, 0, 0, time.UTC)

// fakeCore is the core of the tests: one account, one password link and
// one session, with the settings of the mockups.
type fakeCore struct {
	mu   sync.Mutex
	info core.PortalInfo
	// trusted is what the core says of the key of the session.
	trusted *core.TrustedBrowser
	// gone: a system left the configuration after its page was shown.
	gone bool
	// err, when set, is returned by every call (the core is down).
	err error
	// fail holds the error of one call by its name ("login", "account").
	fail map[string]error
	// password is the own password of the account; step is what a new
	// session waits for.
	password string
	step     string
	// required marks a set_password step of a password that must be
	// changed; expired, of one whose age ended.
	required bool
	expired  bool
	// cause says why a required password must be changed.
	cause string
	// signedIn is true while the session exists.
	signedIn bool
	account  core.PortalAccount
	// linkUsed is true once the password link set a password; linkUser
	// is the account the link is for.
	linkUsed bool
	linkUser string
	// linkCode: the link asks for a code of the app connected with a
	// link (an account with a role in the console).
	linkCode bool
	// appLinkUsed is true once a link for connecting 2FA was used;
	// appSecret while its secret waits for the first code.
	appLinkUsed, appSecret bool
	// broken names the rules the next new password breaks.
	broken []string
	// found are the words of the organization in the refused password;
	// words those of the person.
	found, words []string
	// session is the identifier of the open session: the one of the
	// sign-in, or the one a right 2FA code replaced it with.
	session string
	// newer is the cookie given out instead of session and not used yet;
	// given counts them.
	newer string
	given int
	// key is the public key of the last sign-in form, asked the number of
	// challenges given and signs the signatures of the actions.
	key   string
	asked int
	signs []core.ActionProof
	// browserSigns, when set, checks a signature in place of the fake.
	browserSigns func(core.ActionProof) error
	// pending is true while a new 2FA secret waits for its first code.
	pending bool
	// enrolment, when set, is what the core answers instead of the secret
	// of the mockups.
	enrolment *core.Enrolment
	// notice is the version of the data processing notice in force (nil:
	// none); read is the version the account acknowledged; next is the
	// step after the notice.
	notice *core.Notice
	read   int
	next   string
	// privacy is the personal data section of the account page (nil:
	// the core keeps no personal data log).
	privacy *core.PortalPrivacy
	// code is the 2FA code of the last sign-in form.
	code string
	// approvals are the requests to confirm a sign-in (nil: no application
	// of the account asks for it); answers what the person answered.
	approvals *core.PortalApprovals
	answers   []string
	// calls lists the calls in order: "name arg"; callers their callers.
	calls   []string
	callers []core.Caller
}

// loadNotice returns the notice of the mockups in lang (testdata, written
// by the test of the notice in internal/privacy).
func loadNotice(t *testing.T, lang string) *core.Notice {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "notice-"+lang+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var n core.Notice
	if err := json.Unmarshal(raw, &n); err != nil {
		t.Fatal(err)
	}
	return &n
}

// pendingNotice reports that the account has not read the version in
// force.
func (f *fakeCore) pendingNotice() bool { return f.notice != nil && f.read < f.notice.Version }

// withNotice puts the notice before the step a new session waits for.
func (f *fakeCore) withNotice() {
	if f.pendingNotice() {
		f.next, f.step = f.step, core.StepNotice
	}
}

func newFakeCore() *fakeCore {
	set := testNow.Add(-12 * 24 * time.Hour)
	return &fakeCore{
		info: core.PortalInfo{
			OrgName: "Example Org", SupportContacts: "[contacts from settings]", TermsURL: testTerms,
			Policy: core.Policy{MinLength: 15, MaxLength: 128, RequireUpper: true, RequireLower: true,
				RequireDigit: true, RequireSymbol: true, ASCIIOnly: true, DenyOrgWords: true},
			Words:   []string{"insigno", "aldap", "example"},
			Symbols: testSymbols, BreachedCheck: true,
			Generator:         core.Generator{Kind: core.GeneratorWords, Words: 4, Length: 20},
			DirectoryPassword: "work", UsernameHint: core.HintComputer,
		},
		password: testPassword,
		linkUser: testUser,
		account:  core.PortalAccount{Account: testUser, Access: "active", PasswordSet: &set},
	}
}

func (f *fakeCore) note(who core.Caller, call string) error {
	f.calls = append(f.calls, call)
	f.callers = append(f.callers, who)
	if f.err != nil {
		return f.err
	}
	name, _, _ := strings.Cut(call, " ")
	return f.fail[name]
}

// failWith makes one call fail; a nil error removes the failure.
func (f *fakeCore) failWith(call string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail == nil {
		f.fail = map[string]error{}
	}
	f.fail[call] = err
}

// set changes the state of the fake under its lock.
func (f *fakeCore) set(change func(f *fakeCore)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change(f)
}

// called counts the calls of a name.
func (f *fakeCore) called(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c == name || strings.HasPrefix(c, name+" ") {
			n++
		}
	}
	return n
}

// lastCall returns the latest call and its caller.
func (f *fakeCore) lastCall() (string, core.Caller) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		return "", core.Caller{}
	}
	return f.calls[len(f.calls)-1], f.callers[len(f.callers)-1]
}

func coreError(status int, code string) error {
	return &core.Error{Status: status, Code: code, Message: "text of the core, never shown"}
}

// held checks the session of a call.
func (f *fakeCore) held(who core.Caller) error {
	if f.signedIn && f.newer != "" && who.Session == f.newer {
		f.session, f.newer = f.newer, ""
	}
	if !f.signedIn || who.Session != f.session {
		return core.ErrSession
	}
	return nil
}

// signedInStep checks the session of a call of a signed-in person.
func (f *fakeCore) signedInStep(who core.Caller) error {
	if err := f.held(who); err != nil {
		return err
	}
	if f.step != "" {
		return coreError(http.StatusForbidden, "wrong_step")
	}
	return nil
}

// accept applies the password policy of the fake.
func (f *fakeCore) accept(password string) error {
	if len(f.broken) != 0 {
		return &core.Error{Status: http.StatusBadRequest, Code: "policy", Message: "text of the core, never shown", Rules: f.broken, Words: f.found}
	}
	f.password, f.signedIn, f.step = password, false, ""
	return nil
}

func (f *fakeCore) PortalInfo(_ context.Context, who core.Caller) (core.PortalInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note(who, "info"); err != nil {
		return core.PortalInfo{}, err
	}
	info := f.info
	if f.notice != nil {
		info.Notice = f.notice.Version
	}
	return info, nil
}

func (f *fakeCore) PortalLogin(_ context.Context, who core.Caller, username, password, code, key string) (core.PortalLogin, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note(who, "login "+username); err != nil {
		return core.PortalLogin{}, err
	}
	if username != testUser || password != f.password {
		return core.PortalLogin{}, coreError(http.StatusUnauthorized, "invalid_credentials")
	}
	f.code = code
	if f.account.DirectoryPassword {
		if f.account.TOTP && code != testCode {
			return core.PortalLogin{}, coreError(http.StatusUnauthorized, "invalid_credentials")
		}
		f.step = ""
		if !f.account.TOTP {
			f.step = core.StepConnectApp
		}
	}
	f.signedIn, f.session, f.newer, f.key = true, testSession, "", key
	if f.account.TOTP && f.step == "" && code == "" {
		f.step = core.StepTOTP
	}
	if f.step != core.StepTOTP {
		f.withNotice()
	}
	return core.PortalLogin{Session: testSession, CSRF: testCSRF,
		PortalSession: core.PortalSession{Account: testUser, Step: f.step, Expires: testNow.Add(15 * time.Minute)}}, nil
}

func (f *fakeCore) PortalCode(_ context.Context, who core.Caller, code string) (core.PortalLogin, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note(who, "code"); err != nil {
		return core.PortalLogin{}, err
	}
	if err := f.held(who); err != nil {
		return core.PortalLogin{}, err
	}
	if f.step != core.StepTOTP {
		return core.PortalLogin{}, coreError(http.StatusForbidden, "wrong_step")
	}
	if code != testCode {
		return core.PortalLogin{}, coreError(http.StatusForbidden, "invalid_code")
	}
	// The session of the first step ends; a new one opens the account.
	f.step, f.session, f.newer = "", testSession2, ""
	f.withNotice()
	return core.PortalLogin{Session: testSession2, CSRF: testCSRF2,
		PortalSession: core.PortalSession{Account: testUser, Step: f.step, Expires: testNow.Add(15 * time.Minute)}}, nil
}

func (f *fakeCore) PortalSession(_ context.Context, who core.Caller) (core.PortalSession, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note(who, "session"); err != nil {
		return core.PortalSession{}, err
	}
	if err := f.held(who); err != nil {
		return core.PortalSession{}, err
	}
	// Every extension replaces the cookie (SPEC §36.6); its length stays
	// the same however many pages a test opens.
	f.given++
	base, _, _ := strings.Cut(f.session, "--")
	f.newer = base + "--" + strconv.Itoa(f.given)
	return core.PortalSession{NewSession: f.newer, Account: testUser, Step: f.step, Words: f.stepWords(), Required: f.required && f.step == core.StepSetPassword, DirectoryPassword: f.directorySession(),
		WholePage: !f.directorySession() || f.account.CreatePassword, PersonalData: f.privacy != nil,
		Expired: f.expired && f.required && f.step == core.StepSetPassword, Expires: testNow.Add(15 * time.Minute), Cause: f.causeOf(), Trusted: f.trusted}, nil
}

// directorySession reports a session the password of the directory opened.
func (f *fakeCore) directorySession() bool {
	return f.account.DirectoryPassword && f.step != core.StepConnectApp && f.next != core.StepConnectApp
}

func (f *fakeCore) PortalEnrolStart(_ context.Context, who core.Caller) (core.Enrolment, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note(who, "first-start"); err != nil {
		return core.Enrolment{}, err
	}
	if err := f.held(who); err != nil {
		return core.Enrolment{}, err
	}
	f.pending = true
	return core.Enrolment{Account: testUser, Secret: testKey, URI: testKeyURI}, nil
}

func (f *fakeCore) PortalEnrolConfirm(_ context.Context, who core.Caller, code string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note(who, "first-confirm"); err != nil {
		return err
	}
	if err := f.held(who); err != nil {
		return err
	}
	switch {
	case !f.pending:
		return coreError(http.StatusNotFound, "not_found")
	case code != testCode:
		return coreError(http.StatusForbidden, "invalid_code")
	}
	f.pending, f.signedIn, f.account.TOTP, f.step = false, false, true, ""
	return nil
}

func (f *fakeCore) PortalLogout(_ context.Context, who core.Caller) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note(who, "logout"); err != nil {
		return err
	}
	if err := f.held(who); err != nil {
		return err
	}
	f.signedIn = false
	return nil
}

func (f *fakeCore) PortalAccount(_ context.Context, who core.Caller) (core.PortalAccount, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note(who, "account"); err != nil {
		return core.PortalAccount{}, err
	}
	if err := f.held(who); err != nil {
		return core.PortalAccount{}, err
	}
	acc := f.account
	acc.Words = f.words
	if f.privacy != nil {
		priv := *f.privacy
		priv.Requests = append([]core.PortalRequest(nil), f.privacy.Requests...)
		priv.Changes = append([]core.DataChange(nil), f.privacy.Changes...)
		acc.Privacy = &priv
	}
	return acc, nil
}

// stepWords are the words of the person in the step of a new password.
func (f *fakeCore) stepWords() []string {
	if f.step != core.StepSetPassword {
		return nil
	}
	return f.words
}

// link checks a pair of a name and a code of a password link.
func (f *fakeCore) link(username, code string) error {
	if username != f.linkUser || code != testLink || f.linkUsed {
		return coreError(http.StatusForbidden, "invalid_link")
	}
	return nil
}

func (f *fakeCore) PortalLinkCheck(_ context.Context, who core.Caller, username, link string) (core.PortalLink, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note(who, "link-check "+username); err != nil {
		return core.PortalLink{}, err
	}
	if err := f.link(username, link); err != nil {
		return core.PortalLink{}, err
	}
	out := core.PortalLink{Code: f.linkCode, Words: f.words}
	if f.pendingNotice() {
		out.Notice = f.notice.Version
	}
	return out, nil
}

func (f *fakeCore) PortalLinkNotice(_ context.Context, who core.Caller, purpose, username, link string, version int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	check, name := f.link, "link-notice "
	if purpose == core.LinkTOTP {
		check, name = f.appLink, "app-link-notice "
	}
	if err := f.note(who, name+username); err != nil {
		return err
	}
	if err := check(username, link); err != nil {
		return err
	}
	if f.notice == nil || version != f.notice.Version {
		return coreError(http.StatusConflict, "notice_changed")
	}
	f.read = version
	return nil
}

func (f *fakeCore) PortalLinkNoticeText(_ context.Context, who core.Caller, purpose, username, link, lang string) (core.Notice, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	check, name := f.link, "link-notice-text "
	if purpose == core.LinkTOTP {
		check, name = f.appLink, "app-link-notice-text "
	}
	if err := f.note(who, name+lang); err != nil {
		return core.Notice{}, err
	}
	if err := check(username, link); err != nil {
		return core.Notice{}, err
	}
	if f.notice == nil {
		return core.Notice{}, coreError(http.StatusNotFound, "no_notice")
	}
	return *f.notice, nil
}

func (f *fakeCore) PortalNotice(_ context.Context, who core.Caller, lang string) (core.Notice, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note(who, "notice "+lang); err != nil {
		return core.Notice{}, err
	}
	if err := f.held(who); err != nil {
		return core.Notice{}, err
	}
	if f.step != "" && f.step != core.StepNotice {
		return core.Notice{}, coreError(http.StatusForbidden, "wrong_step")
	}
	if f.notice == nil {
		return core.Notice{}, coreError(http.StatusNotFound, "no_notice")
	}
	return *f.notice, nil
}

func (f *fakeCore) PortalNoticeAck(_ context.Context, who core.Caller, version int) (core.PortalSession, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note(who, "notice-ack"); err != nil {
		return core.PortalSession{}, err
	}
	if err := f.held(who); err != nil {
		return core.PortalSession{}, err
	}
	if f.step != core.StepNotice {
		return core.PortalSession{}, coreError(http.StatusForbidden, "wrong_step")
	}
	if f.notice == nil || version != f.notice.Version {
		return core.PortalSession{}, coreError(http.StatusConflict, "notice_changed")
	}
	f.read, f.step, f.next = version, f.next, ""
	return core.PortalSession{Account: testUser, Step: f.step, Words: f.stepWords(), Required: f.required && f.step == core.StepSetPassword,
		Expired: f.expired && f.required && f.step == core.StepSetPassword, Expires: testNow.Add(15 * time.Minute), Cause: f.causeOf(), Trusted: f.trusted}, nil
}

func (f *fakeCore) PortalLinkPassword(_ context.Context, who core.Caller, username, link, password, code string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note(who, "link-password "+username); err != nil {
		return err
	}
	if err := f.link(username, link); err != nil {
		return err
	}
	if f.pendingNotice() {
		return coreError(http.StatusConflict, "notice_required")
	}
	if err := f.accept(password); err != nil {
		return err
	}
	if f.linkCode && code != testCode {
		return coreError(http.StatusForbidden, "invalid_code")
	}
	f.linkUsed = true
	return nil
}

// appLink checks a pair of a name and a code of a link for connecting
// 2FA.
func (f *fakeCore) appLink(username, code string) error {
	if username != f.linkUser || code != testLink || f.appLinkUsed {
		return coreError(http.StatusForbidden, "invalid_link")
	}
	return nil
}

func (f *fakeCore) PortalTOTPLinkCheck(_ context.Context, who core.Caller, username, link string) (core.PortalLink, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note(who, "app-link-check "+username); err != nil {
		return core.PortalLink{}, err
	}
	if err := f.appLink(username, link); err != nil {
		return core.PortalLink{}, err
	}
	var out core.PortalLink
	if f.pendingNotice() {
		out.Notice = f.notice.Version
	}
	return out, nil
}

func (f *fakeCore) PortalTOTPLinkStart(_ context.Context, who core.Caller, username, link, password string) (core.Enrolment, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note(who, "app-link-start "+username); err != nil {
		return core.Enrolment{}, err
	}
	if err := f.appLink(username, link); err != nil {
		return core.Enrolment{}, err
	}
	if f.pendingNotice() {
		return core.Enrolment{}, coreError(http.StatusConflict, "notice_required")
	}
	if password != f.password {
		return core.Enrolment{}, coreError(http.StatusForbidden, "invalid_credentials")
	}
	f.appSecret = true
	if f.enrolment != nil {
		return *f.enrolment, nil
	}
	return core.Enrolment{Account: testUser, Secret: testKey, URI: testKeyURI}, nil
}

func (f *fakeCore) PortalTOTPLinkConfirm(_ context.Context, who core.Caller, username, link, code string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note(who, "app-link-confirm "+username); err != nil {
		return err
	}
	if err := f.appLink(username, link); err != nil {
		return err
	}
	switch {
	case !f.appSecret:
		return coreError(http.StatusConflict, "link_step")
	case code != testCode:
		return coreError(http.StatusForbidden, "invalid_code")
	}
	f.appSecret, f.appLinkUsed = false, true
	return nil
}

func (f *fakeCore) PortalCloseMerged(_ context.Context, who core.Caller) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note(who, "merged"); err != nil {
		return err
	}
	if err := f.held(who); err != nil {
		return err
	}
	f.account.Merged = false
	return nil
}

func (f *fakeCore) PortalSetPassword(_ context.Context, who core.Caller, current, password string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note(who, "set-password"); err != nil {
		return err
	}
	if err := f.held(who); err != nil {
		return err
	}
	if f.step != core.StepSetPassword {
		return coreError(http.StatusForbidden, "wrong_step")
	}
	switch {
	case f.required:
	case current == "" || current != testPassword:
		return coreError(http.StatusForbidden, "invalid_credentials")
	case password == current:
		return &core.Error{Status: http.StatusBadRequest, Code: "policy", Rules: []string{core.RuleDirectoryPassword}}
	}
	return f.accept(password)
}

func (f *fakeCore) PortalChangePassword(_ context.Context, who core.Caller, current, code, password string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note(who, "change-password"); err != nil {
		return err
	}
	if err := f.signedInStep(who); err != nil {
		return err
	}
	// One answer for a wrong password and a wrong code, as the core gives.
	if current != f.password || (f.account.TOTP && code != testCode) {
		return coreError(http.StatusForbidden, "invalid_credentials")
	}
	return f.accept(password)
}

func (f *fakeCore) PortalTOTPStart(_ context.Context, who core.Caller) (core.Enrolment, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note(who, "totp-start"); err != nil {
		return core.Enrolment{}, err
	}
	if err := f.signedInStep(who); err != nil {
		return core.Enrolment{}, err
	}
	if f.account.TOTP {
		return core.Enrolment{}, coreError(http.StatusConflict, "exists")
	}
	f.pending = true
	if f.enrolment != nil {
		return *f.enrolment, nil
	}
	return core.Enrolment{Account: testUser, Secret: testKey, URI: testKeyURI}, nil
}

func (f *fakeCore) PortalTOTPConfirm(_ context.Context, who core.Caller, password, code string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note(who, "totp-confirm"); err != nil {
		return err
	}
	if err := f.signedInStep(who); err != nil {
		return err
	}
	switch {
	case password != f.password:
		return coreError(http.StatusForbidden, "invalid_credentials")
	case f.account.TOTP:
		return coreError(http.StatusConflict, "exists")
	case !f.pending:
		return coreError(http.StatusNotFound, "not_found")
	case code != testCode:
		return coreError(http.StatusForbidden, "invalid_code")
	}
	f.account.TOTP, f.pending = true, false
	return nil
}

// env is a user page behind the checks of web.Server, as in production.
type env struct {
	t    *testing.T
	core *fakeCore
	h    *Handler
	srv  http.Handler
	logs *strings.Builder
	// cookies is the cookie jar of the browser of the test.
	cookies map[string]string
	lang    string
	// now is the clock of the pages and of the log.
	now time.Time
	// step is how far the clock goes before every request: with a minute the
	// log leaves no line out, so a test can look for what it must not hold.
	step time.Duration
	// last is the time of the last request; still: a request came no minute
	// after the one before it.
	last  time.Time
	still bool
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, core: newFakeCore(), logs: &strings.Builder{}, cookies: map[string]string{}, now: testNow}
	log := slog.New(slog.NewTextHandler(&syncWriter{w: e.logs}, nil))
	now := func() time.Time {
		e.core.mu.Lock()
		defer e.core.mu.Unlock()
		return e.now
	}
	h, err := New(Options{Core: e.core, Logger: log, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	e.h = h
	srv, err := web.NewServer(web.Options{Config: testConfig(), App: h, Fail: h.Fail, Logger: log, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	e.srv = srv.Handler()
	t.Cleanup(func() {
		if n := h.Renderer().Bundle().Missing(); n != 0 {
			t.Errorf("%d lookups of texts that no catalog has:\n%s", n, e.logs.String())
		}
	})
	return e
}

func testConfig() web.Config {
	cfg := web.Default()
	cfg.CoreURL, cfg.CoreCAFile, cfg.TokenFile = "https://core.example.org:8444", "/run/secrets/core-ca.pem", "/run/secrets/web-token"
	cfg.TLS = web.TLS{Cert: "/run/secrets/tls.crt", Key: "/run/secrets/tls.key"}
	cfg.AllowedHosts, cfg.BaseURL = []string{testHost}, testOrigin
	return cfg
}

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

// resp is an answer of the user page.
type resp struct {
	*httptest.ResponseRecorder
	body string
}

// do sends a request as the browser of the test and keeps its cookies.
func (e *env) do(method, target string, form url.Values) resp {
	e.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequestWithContext(context.Background(), method, testOrigin+target, body)
	r.RemoteAddr = "203.0.113.7:40000"
	r.Header.Set("User-Agent", "test-browser")
	if e.lang != "" {
		r.Header.Set("Accept-Language", e.lang)
	}
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		// A browser sends the origin of the page with its form and says
		// where the form comes from.
		r.Header.Set("Origin", testOrigin)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	for name, value := range e.cookies {
		r.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	e.set(func() {
		e.now = e.now.Add(e.step)
		e.still, e.last = e.still || e.now.Sub(e.last) < time.Minute, e.now
	})
	w := httptest.NewRecorder()
	e.srv.ServeHTTP(w, r)
	webtest.CheckForbidden(e.t, "portal", r.URL.Path, w.Header())
	for _, ck := range w.Result().Cookies() {
		if ck.MaxAge < 0 {
			delete(e.cookies, ck.Name)
		} else {
			e.cookies[ck.Name] = ck.Value
		}
	}
	return resp{ResponseRecorder: w, body: w.Body.String()}
}

// wholeLog is the log of a test whose clock goes a minute before every
// request: no line was left out of it.
func (e *env) wholeLog() string {
	e.t.Helper()
	logs := e.logs.String()
	if e.still || strings.Contains(logs, "suppressed=") {
		e.t.Fatalf("lines were left out of the log:\n%s", logs)
	}
	return logs
}

// setInfo changes the settings the core sends and lets the page forget
// the ones it remembers.
func (e *env) setInfo(change func(info *core.PortalInfo)) {
	e.set(func() {
		change(&e.core.info)
		e.now = e.now.Add(infoTTL)
	})
}

// set changes the state of the test browser under the lock of the clock.
func (e *env) set(change func()) {
	e.core.mu.Lock()
	defer e.core.mu.Unlock()
	change()
}

func (e *env) get(target string) resp { return e.do(http.MethodGet, target, nil) }

// post sends a form with the form token of the browser.
func (e *env) post(target string, form url.Values) resp {
	e.t.Helper()
	if form == nil {
		form = url.Values{}
	}
	if _, ok := form["csrf"]; !ok {
		if e.cookies[cookieForm] == "" {
			e.get(pathSignIn)
		}
		form.Set("csrf", e.cookies[cookieForm])
	}
	return e.do(http.MethodPost, target, form)
}

// act sends a form of a signed-in person: its hidden field carries the
// token of the session.
func (e *env) act(target string, form url.Values) resp {
	e.t.Helper()
	if form == nil {
		form = url.Values{}
	}
	if _, ok := form["csrf"]; !ok {
		form.Set("csrf", e.cookies[cookieCSRF])
	}
	return e.do(http.MethodPost, target, form)
}

// actSigned is act for a form the script of the page signed.
func (e *env) actSigned(target string, form url.Values) resp {
	e.t.Helper()
	e.core.mu.Lock()
	e.core.asked++
	n := e.core.asked
	e.core.mu.Unlock()
	form.Set("challenge", testChallenge+strconv.Itoa(n))
	form.Set("signature", testSigned)
	return e.act(target, form)
}

// holds reports whether the browser has the session id, under the cookie
// of the sign-in or one that replaced it since.
func (e *env) holds(id string) bool {
	got := e.cookies[cookieSession]
	return got == id || strings.HasPrefix(got, id+"-")
}

func signInForm(username, password string) url.Values {
	return url.Values{"username": {username}, "password": {password}}
}

// firstForm is passwordForm of the first own password: the password the
// person signed in with confirms it.
func firstForm(password, repeat string) url.Values {
	f := passwordForm(password, repeat)
	f.Set("current", testPassword)
	return f
}

func linkForm(username, code string) url.Values {
	return url.Values{"username": {username}, "code": {code}}
}

func passwordForm(password, repeat string) url.Values {
	return url.Values{"new-password": {password}, "repeat-password": {repeat}}
}

// linkPasswordForm is the form of the second step of a password link.
func linkPasswordForm(username, code, password string) url.Values {
	f := passwordForm(password, password)
	f.Set("username", username)
	f.Set("code", code)
	return f
}

// signIn signs the browser of the test in and returns where it was sent.
func (e *env) signIn() string {
	e.t.Helper()
	r := e.post(pathSignIn, signInForm(testUser, testPassword))
	if r.Code != http.StatusSeeOther {
		e.t.Fatalf("sign-in: %d\n%s", r.Code, r.body)
	}
	if r.Header().Get("Location") != pathCode {
		return r.Header().Get("Location")
	}
	// An account with an authenticator application: the second step.
	r = e.act(pathCode, url.Values{"otp": {testCode}})
	if r.Code != http.StatusSeeOther {
		e.t.Fatalf("sign-in code: %d\n%s", r.Code, r.body)
	}
	return r.Header().Get("Location")
}

// text returns a text of the catalog in the language of the test
// browser.
func (e *env) text(key string, args ...any) string {
	e.t.Helper()
	return e.h.Renderer().Bundle().Catalog(ui.PickLang("", e.lang)).T(key, args...)
}

// has fails the test unless the page shows the text of every key.
func (e *env) has(r resp, keys ...string) {
	e.t.Helper()
	for _, key := range keys {
		if !strings.Contains(r.body, template.HTMLEscapeString(e.text(key))) {
			e.t.Errorf("the page lacks %s (%q)", key, e.text(key))
		}
	}
}

// hiddenFields matches the hidden fields of the forms: their values are
// random tokens and values sent back, never a text of the page.
var hiddenFields = regexp.MustCompile(`<input type="hidden"[^>]*>`)

// hasNot fails the test when the page shows the text of a key.
func (e *env) hasNot(r resp, keys ...string) {
	e.t.Helper()
	shown := hiddenFields.ReplaceAllString(r.body, "")
	for _, key := range keys {
		if strings.Contains(shown, template.HTMLEscapeString(e.text(key))) {
			e.t.Errorf("the page shows %s (%q)", key, e.text(key))
		}
	}
}

// alert returns the message above the form of a page.
func alert(body string) string {
	m := regexp.MustCompile(`(?s)<div class="alert" id="alert" role="alert">.*?<span>(.*?)</span></div>`).FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	return m[1]
}

// Names of the cookies of the user page.
const (
	cookieSession = "__Host-aldap-portal-session"
	cookieCSRF    = "__Host-aldap-portal-csrf"
	cookieForm    = "__Host-aldap-portal-form"
)

// selfStep checks a change of the own entry as the core does: the
// session, the own entry, then the password and the code.
func (f *fakeCore) selfStep(who core.Caller, call, password, code string) error {
	if err := f.note(who, call); err != nil {
		return err
	}
	if err := f.signedInStep(who); err != nil {
		return err
	}
	if f.account.Directory == nil {
		return coreError(http.StatusNotFound, "not_found")
	}
	if password != f.password || (f.account.TOTP && code != testCode) {
		return coreError(http.StatusForbidden, "invalid_credentials")
	}
	return nil
}

// fieldRefusal is a refused value of the own entry.
func fieldRefusal(status int, code, field string) error {
	return &core.Error{Status: status, Code: code, Field: field, Message: "text of the core, never shown"}
}

// PortalKeyAdd of the fake: the fingerprint of a key is "SHA256:" and the
// key; "bad" is refused.
func (f *fakeCore) PortalKeyAdd(_ context.Context, who core.Caller, key, password, code string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.selfStep(who, "key-add "+key, password, code); err != nil {
		return err
	}
	d := f.account.Directory
	switch {
	case !d.Keys:
		return coreError(http.StatusNotFound, "not_found")
	case key == "bad":
		return fieldRefusal(http.StatusBadRequest, "invalid", "sshPublicKey")
	}
	for _, k := range d.SSHKeys {
		if k.Fingerprint == "SHA256:"+key {
			return fieldRefusal(http.StatusConflict, "exists", "sshPublicKey")
		}
	}
	d.SSHKeys = append(d.SSHKeys, core.DirSSHKey{Type: "ssh-ed25519", Fingerprint: "SHA256:" + key})
	d.Version++
	return nil
}

func (f *fakeCore) PortalKeyRemove(_ context.Context, who core.Caller, fp, password, code string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.selfStep(who, "key-remove "+fp, password, code); err != nil {
		return err
	}
	d := f.account.Directory
	for i, k := range d.SSHKeys {
		if k.Fingerprint == fp && d.Keys {
			d.SSHKeys = append(d.SSHKeys[:i:i], d.SSHKeys[i+1:]...)
			d.Version++
			return nil
		}
	}
	return coreError(http.StatusNotFound, "not_found")
}

// PortalDetails of the fake: a value "bad" is refused, an empty value of a
// required field too.
func (f *fakeCore) PortalDetails(_ context.Context, who core.Caller, fields map[string][]string, version int64, password, code string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.selfStep(who, "details", password, code); err != nil {
		return err
	}
	d := f.account.Directory
	if version != d.Version {
		return coreError(http.StatusConflict, "changed")
	}
	for i := range d.Fields {
		fd := &d.Fields[i]
		vals, ok := fields[fd.Name]
		switch {
		case !ok:
			return fieldRefusal(http.StatusBadRequest, "invalid", fd.Name)
		case slices.Contains(vals, "bad"), fd.Required && len(vals) == 0:
			return fieldRefusal(http.StatusBadRequest, "invalid", fd.Name)
		case slices.Contains(vals, "taken"):
			return fieldRefusal(http.StatusConflict, "exists", fd.Name)
		}
	}
	if len(fields) != len(d.Fields) {
		return fieldRefusal(http.StatusBadRequest, "invalid", "unknown")
	}
	for i := range d.Fields {
		d.Fields[i].Values = fields[d.Fields[i].Name]
	}
	d.Version++
	return nil
}

// testAppPassword is the password the fake generates for an application.
const testAppPassword = "Fake-app-words-staple-7"

// appStep checks the own password and the code of a change of a password
// of an application, then the application, as the core does.
func (f *fakeCore) appStep(who core.Caller, call, profile, password, code string) (*core.PortalAppPassword, error) {
	if err := f.note(who, call+" "+profile); err != nil {
		return nil, err
	}
	if err := f.signedInStep(who); err != nil {
		return nil, err
	}
	if password != f.password || (f.account.TOTP && code != testCode) {
		return nil, coreError(http.StatusForbidden, "invalid_credentials")
	}
	for i := range f.account.AppPasswords {
		if a := &f.account.AppPasswords[i]; a.Profile == profile {
			return a, nil
		}
	}
	return nil, coreError(http.StatusNotFound, "not_found")
}

// testChallenge starts the challenges of the fake, testKeyID names the key
// every session of it has and testSigned is the one signature it takes.
const (
	testChallenge = "fake-challenge-"
	testKeyID     = "fake-key-id"
	testSigned    = "fake-signature"
)

// keyID is the thumbprint of the key of the last sign-in, testKeyID
// without one.
func (f *fakeCore) keyID() string {
	raw, err := base64.RawURLEncoding.DecodeString(f.key)
	if err != nil || len(raw) != 65 {
		return testKeyID
	}
	sum := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (f *fakeCore) PortalChallenge(_ context.Context, who core.Caller) (core.PageChallenge, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note(who, "challenge"); err != nil {
		return core.PageChallenge{}, err
	}
	if err := f.signedInStep(who); err != nil {
		return core.PageChallenge{}, err
	}
	f.asked++
	return core.PageChallenge{Challenge: testChallenge + strconv.Itoa(f.asked), Key: f.keyID(), Expires: testNow.Add(10 * time.Minute)}, nil
}

// checkSign checks the signature of an action as the core does, before the
// password: any challenge of the fake, signed once.
func (f *fakeCore) checkSign(sign core.ActionProof) error {
	if f.browserSigns != nil {
		return f.browserSigns(sign)
	}
	f.signs = append(f.signs, sign)
	switch {
	case sign.Signature == "":
		return coreError(http.StatusForbidden, "action_unsigned")
	case !strings.HasPrefix(sign.Challenge, testChallenge) || slices.Contains(f.signs[:len(f.signs)-1], sign):
		return coreError(http.StatusForbidden, "challenge_invalid")
	case sign.Signature != testSigned:
		f.signedIn = false
		return core.ErrSession
	}
	return nil
}

func (f *fakeCore) PortalAppGenerate(_ context.Context, who core.Caller, profile, current, code string, sign core.ActionProof) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.checkSign(sign); err != nil {
		return "", err
	}
	a, err := f.appStep(who, "app-generate", profile, current, code)
	if err != nil {
		return "", err
	}
	if a.Mode != core.AppGenerated {
		return "", coreError(http.StatusBadRequest, "invalid")
	}
	a.Set, a.Last = ptr(testNow), nil
	return testAppPassword, nil
}

func (f *fakeCore) PortalAppSet(_ context.Context, who core.Caller, profile, current, code, _ string, sign core.ActionProof) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.checkSign(sign); err != nil {
		return err
	}
	a, err := f.appStep(who, "app-set", profile, current, code)
	if err != nil {
		return err
	}
	if a.Mode != core.AppOwn {
		return coreError(http.StatusBadRequest, "invalid")
	}
	if len(f.broken) != 0 {
		return &core.Error{Status: http.StatusBadRequest, Code: "policy", Message: "text of the core, never shown", Rules: f.broken, Words: f.found}
	}
	a.Set, a.Last = ptr(testNow), nil
	return nil
}

func (f *fakeCore) PortalAppRevoke(_ context.Context, who core.Caller, profile, current, code string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, err := f.appStep(who, "app-revoke", profile, current, code)
	if err != nil {
		return err
	}
	if a.Set == nil {
		return coreError(http.StatusNotFound, "not_found")
	}
	a.Set, a.Last = nil, nil
	return nil
}

// PortalSessionsEnd of the fake: nothing to end is no error and asks for
// no password.
func (f *fakeCore) PortalSessionsEnd(_ context.Context, who core.Caller, session, current, code string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note(who, "sessions-end "+session); err != nil {
		return err
	}
	if err := f.signedInStep(who); err != nil {
		return err
	}
	stays := slices.DeleteFunc(slices.Clone(f.account.Sessions), func(s core.OpenSession) bool {
		return !s.Current && (session == "" || s.ID == session)
	})
	if len(stays) == len(f.account.Sessions) {
		return nil
	}
	if current != f.password || (f.account.TOTP && code != testCode) {
		return coreError(http.StatusForbidden, "invalid_credentials")
	}
	f.account.Sessions = stays
	return nil
}

// PortalRestoreAccess of the fake: the code alone gives the access to an
// application back where the person may do it.
func (f *fakeCore) PortalRestoreAccess(_ context.Context, who core.Caller, profile, code string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note(who, "restore "+profile); err != nil {
		return err
	}
	if err := f.signedInStep(who); err != nil {
		return err
	}
	for i, in := range f.account.Inactivity {
		if in.Profile == "" || in.Profile != profile || !in.Locked {
			continue
		}
		switch {
		case in.Restore != core.RestoreSelf:
			return coreError(http.StatusForbidden, "restore_by_admin")
		case !f.account.TOTP:
			return coreError(http.StatusForbidden, "no_totp")
		case code != testCode:
			return coreError(http.StatusForbidden, "invalid_code")
		}
		f.account.Inactivity = append(f.account.Inactivity[:i:i], f.account.Inactivity[i+1:]...)
		return nil
	}
	return coreError(http.StatusNotFound, "not_found")
}

// ptr returns a pointer to v.
func ptr[T any](v T) *T { return &v }

// causeOf is the cause of a set_password step of a password that must be
// changed; "" otherwise.
func (f *fakeCore) causeOf() string {
	if !f.required || f.step != core.StepSetPassword {
		return ""
	}
	return f.cause
}

// PortalApprovals of the fake: the requests of the test.
func (f *fakeCore) PortalApprovals(_ context.Context, who core.Caller) (core.PortalApprovals, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note(who, "approvals"); err != nil {
		return core.PortalApprovals{}, err
	}
	if err := f.signedInStep(who); err != nil {
		return core.PortalApprovals{}, err
	}
	if f.approvals == nil {
		return core.PortalApprovals{}, coreError(http.StatusNotFound, "not_found")
	}
	out := *f.approvals
	out.Requests, out.Windows, out.SignIns = slices.Clone(out.Requests), slices.Clone(out.Windows), slices.Clone(out.SignIns)
	if !out.Coded {
		out.Requests, out.SignIns = nil, nil
		for i := range out.Windows {
			out.Windows[i].OpenUntil = nil
		}
	}
	return out, nil
}

// approvalAct is what every action about the own sign-ins checks first.
func (f *fakeCore) approvalAct(who core.Caller, call string, sign core.ActionProof) error {
	if err := f.note(who, call); err != nil {
		return err
	}
	if err := f.signedInStep(who); err != nil {
		return err
	}
	if f.approvals == nil || !f.approvals.Coded {
		return coreError(http.StatusForbidden, "session_without_code")
	}
	return f.checkSign(sign)
}

// PortalWindowSet of the fake: sign-in opens for the time of the
// application.
func (f *fakeCore) PortalWindowSet(_ context.Context, who core.Caller, app string, open bool, sign core.ActionProof) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.approvalAct(who, "window "+app+" "+strconv.FormatBool(open), sign); err != nil {
		return err
	}
	i := slices.IndexFunc(f.approvals.Windows, func(w core.PortalWindow) bool { return w.App == app })
	switch {
	case i < 0:
		return coreError(http.StatusNotFound, "not_found")
	case !open && f.approvals.Windows[i].OpenUntil == nil:
		return coreError(http.StatusConflict, "approval_gone")
	case open && f.approvals.PausedUntil != nil:
		return coreError(http.StatusConflict, "approvals_paused")
	}
	f.approvals.Windows = slices.Clone(f.approvals.Windows)
	w := &f.approvals.Windows[i]
	w.OpenUntil = nil
	if open {
		until := time.Now().Add(time.Duration(w.OpenForS) * time.Second)
		w.OpenUntil = &until
	}
	return nil
}

// PortalDisown of the fake: the sign-in leaves the list.
func (f *fakeCore) PortalDisown(_ context.Context, who core.Caller, id string, sign core.ActionProof) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.approvalAct(who, "disown", sign); err != nil {
		return err
	}
	i := slices.IndexFunc(f.approvals.SignIns, func(e core.PortalSignIn) bool { return e.ID == id })
	if i < 0 {
		return coreError(http.StatusConflict, "approval_gone")
	}
	f.approvals.SignIns = slices.Delete(slices.Clone(f.approvals.SignIns), i, i+1)
	f.answers = append(f.answers, "disown:"+id)
	return nil
}

// systemCode is the code the fake makes for the connection of a system.
const systemCode = "FAKE-4321"

// PortalSystemCode of the fake: a code for a system that is not connected.
func (f *fakeCore) PortalSystemCode(_ context.Context, who core.Caller, system, code string, sign core.ActionProof) (core.PairingCode, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note(who, "system-code "+system); err != nil {
		return core.PairingCode{}, err
	}
	if err := f.signedInStep(who); err != nil {
		return core.PairingCode{}, err
	}
	if err := f.checkSign(sign); err != nil {
		return core.PairingCode{}, err
	}
	switch {
	case f.gone || !slices.ContainsFunc(f.account.Systems, func(s core.PortalSystem) bool { return s.Name == system && s.Pairs }):
		return core.PairingCode{}, coreError(http.StatusNotFound, "not_found")
	case code != testCode:
		return core.PairingCode{}, coreError(http.StatusForbidden, "invalid_code")
	}
	return core.PairingCode{Code: systemCode, Expires: testNow.Add(10 * time.Minute)}, nil
}

// PortalSystemDisconnect of the fake ends the connection.
func (f *fakeCore) PortalSystemDisconnect(_ context.Context, who core.Caller, system string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.note(who, "system-end "+system); err != nil {
		return err
	}
	if err := f.signedInStep(who); err != nil {
		return err
	}
	for i := range f.account.Systems {
		if s := &f.account.Systems[i]; s.Name == system && s.Since != nil {
			s.Since = nil
			return nil
		}
	}
	return coreError(http.StatusNotFound, "not_found")
}

// PortalAnswer of the fake: the first answer to a request ends it.
func (f *fakeCore) PortalAnswer(_ context.Context, who core.Caller, id, answer string, sign core.ActionProof) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.approvalAct(who, "answer "+answer, sign); err != nil {
		return err
	}
	i := slices.IndexFunc(f.approvals.Requests, func(a core.PortalApproval) bool { return a.ID == id })
	if i < 0 {
		return coreError(http.StatusConflict, "approval_gone")
	}
	f.approvals.Requests = slices.Delete(slices.Clone(f.approvals.Requests), i, i+1)
	f.answers = append(f.answers, answer+":"+id)
	return nil
}
