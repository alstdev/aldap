package admin

import (
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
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
	testOrigin  = "https://admin.example.org"
	testHost    = "admin.example.org"
	testSession = "c2Vzc2lvbi1pZC1mb3ItdGVzdHMtMDEyMzQ1Njc4OWFiY2RlZg"
	testCSRF    = "Y3NyZi10b2tlbi1mb3ItdGVzdHMtMDEyMzQ1Njc4OWFiY2RlZg"
	testUser    = "j.smith"
	// testVersion is the version of the core and of the panel in the
	// mockups.
	testVersion  = "v0.19.0"
	testPassword = "correct horse battery staple 1"
	testCode     = "123456"
	testLink     = "3F8Z-QW2N-K7VB"
	testSecret   = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
)

// testNow is the clock of the pages in the tests.
var testNow = time.Date(2026, 12, 10, 10, 45, 0, 0, time.UTC)

// fakeCore is the core of the tests: it keeps one session and answers
// with the data of the mockups.
type fakeCore struct {
	mu sync.Mutex
	// renewed is the cookie of the session after a 2FA code ("" = the one
	// of the sign-in): the former one is refused at once (SPEC §43.8).
	renewed string
	// lockErr refuses every lock by hand.
	lockErr error
	// sessions are the open sessions of the administrator.
	sessions []core.OpenSession
	// seals is the state of the seals of the log of actions with personal
	// data.
	seals core.LogSeals
	// failLogVerify is the answer of a check that was not made.
	failLogVerify error
	// storeStays keeps the store locked after AdminStoreUnlock.
	storeStays bool
	// rec is the recording of the applications: nil files for an
	// application without a file for it; replay is the report of a
	// replay; recBroken marks files that are not recordings.
	rec       map[string]*fakeRecording
	replay    core.ReplayReport
	recBroken map[int]bool
	// linkURL is the address the core gives with a password link; empty
	// for a core that does not know the address of the user page.
	linkURL string
	// enrollURI and enrollSecret replace the address and the key of a
	// new 2FA secret.
	enrollURI    string
	enrollSecret string
	// browserDays is how long the core keeps the trusted browsers and
	// trusted what it says of the key of the session.
	browserDays int
	trusted     *core.TrustedBrowser
	// mode and kinds are the answer of AdminInfo.
	mode  string
	kinds []string
	// passwordName is what the core calls the password of the directory.
	passwordName string
	// role is the role of the signed-in administrator.
	role string
	// version is the version of the core.
	version string
	// signedIn is true while the session exists; kind is the kind of
	// account it was opened for.
	signedIn bool
	kind     string
	// err, when set, is returned by every call (the core is down).
	err error
	// fail holds the error of one call by its name ("login", "overview").
	fail map[string]error
	// overview is the answer of AdminOverview.
	// alerts hold besides the held updates of the overview.
	alerts   []core.Alert
	overview core.Overview
	held     map[string]core.HeldSnapshot
	users    core.UserPage
	cards    map[string]core.UserCard
	locks    []core.Lock
	blocks   []core.Block
	// approvals are the requests of people to confirm a sign-in.
	approvals []core.Approval
	events    []core.Event
	apps      []core.App
	admins    []core.Admin
	// lostAdmins are the accounts that lost their role.
	lostAdmins []core.LostAdmin
	// heldNames are the accounts that wait for a decision about their name;
	// heldLinks tells that a decision left them with a link alone.
	heldNames []core.HeldName
	heldLinks bool
	// guard and indicators are the protection of the sign-ins.
	guard      core.Guard
	indicators []core.Indicator
	settings   core.Settings
	// con is what the configuration file lets the console change and the
	// applications of the console.
	con fakeConsole
	// noStore makes the calls answer as the core does without a storage:
	// blocks are refused, nobody of the directory is an administrator, the
	// settings hold the lifetime of links alone.
	noStore bool
	// userQuery and eventQuery are the last queries of the lists.
	userQuery  core.UserQuery
	eventQuery core.EventQuery
	// eventsBuffer: the store hands no events out.
	eventsBuffer bool
	// signIns is the answer of a selection of sign-ins, signinQuery the
	// last selection and signinExports the selections exported.
	signIns       core.SigninList
	signinQuery   core.SigninQuery
	signinExports []core.SigninQuery
	// calls lists the calls in order: "name arg ...".
	calls []string
	// callers lists the caller of every call.
	callers []core.Caller
	// enrolled is true after a confirmed 2FA connection.
	enrolled bool
	// consolePassword is the console password set with a link or changed
	// on the page of the own sign-in.
	consolePassword string
	// stale is true while the last 2FA check of the session is too old
	// for a sensitive action.
	stale bool
	// put is the last set of settings the panel sent.
	put core.SettingsUpdate
	// imp is the import of the own directory.
	imp *fakeImport
	// dir is the own directory of a core in standalone.
	dir *fakeDir
	// privacy is the personal data section; nil for a core without it.
	privacy *fakePrivacy
	// breached is the state of the lists of breached passwords.
	breached core.BreachedStatus
	// ages is the list of the age of passwords and ageQuery the last
	// query of it; breachedAges the passwords found in the list of
	// breached passwords, which the query with Breached lists. step is
	// the step of the session and cause why it must change the password.
	ages         core.PasswordExpiryList
	ageQuery     core.ExpiryQuery
	breachedAges []core.PasswordExpiry
	// inactive is the list of the lock for inactivity and inactiveQuery
	// the last query of it.
	inactive      core.InactivityList
	inactiveQuery core.InactivityQuery
	step          string
	cause         string
	// keys makes the fake check the key of the browser as the core does
	// (the tests in Chromium); nil takes testBrowserKey and fixed answers.
	keys *fakeKeys
	// permit is the permission of the server of the session of the role
	// admin and the configuration it shows.
	permit fakePermit
	// drafts is the draft of the session and the values of the console.
	drafts fakeDrafts
	// extraSettings are added to the keys of every application.
	repeats       *core.RepeatedCodes
	extraSettings []core.AppSetting
}

// fakeKeys is the key of the browser the core keeps with the session:
// the public half sent at sign-in, the open one-time challenges, the
// signatures it took and the identifier of the session now.
type fakeKeys struct {
	pub        *ecdsa.PublicKey
	id         string
	challenges map[string]bool
	proofs     int
	// proofIn is the time to the next signature the core gives; refuse
	// makes it refuse every signature as one of another key.
	proofIn int
	refuse  bool
	sid     string
}

// realKeys makes the fake check the key of the browser.
func (f *fakeCore) realKeys(proofIn int) {
	f.set(func(f *fakeCore) { f.keys = &fakeKeys{challenges: map[string]bool{}, proofIn: proofIn} })
}

// proofs returns the number of signatures the fake took.
func (f *fakeCore) proofs() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.keys.proofs
}

// randomText returns n random bytes in base64url.
func randomText(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func newFakeCore() *fakeCore {
	return &fakeCore{mode: core.ModeVault, browserDays: 90, kinds: []string{core.KindEmergency, core.KindDirectory}, role: core.RoleAdmin, version: testVersion,
		overview: sampleOverview(), held: map[string]core.HeldSnapshot{},
		users: sampleUsers(), cards: map[string]core.UserCard{dnKoval: sampleCard()}, blocks: sampleBlocks(),
		locks: []core.Lock{
			{Target: core.TargetAccount, Key: "o.koval", Until: day(12, 10, 10, 46), Failures: 10, Source: "auto", Profile: "chat", Scope: core.ScopeApp},
			{Target: core.TargetIP, Key: "203.0.113.24", Until: day(12, 10, 11, 15), Source: "ids", Reason: "spray"},
		},
		events: sampleOverview().Events, apps: sampleApps(), settings: sampleSettings(),
		guard: core.Guard{Anomaly: true},
		indicators: []core.Indicator{
			{Target: core.TargetIP, Key: "198.51.100.7", Score: 42.4, Reasons: []string{"bind_fail", "recon"}, FirstSeen: day(12, 10, 9, 0), LastSeen: day(12, 10, 10, 50)},
			{Target: core.TargetAccount, Key: "o.koval", Score: 57.6, Reasons: []string{"bind_fail", "lock"}, FirstSeen: day(12, 10, 9, 30), LastSeen: day(12, 10, 10, 46), Locked: true},
		},
		admins: []core.Admin{
			{Account: "j.smith", Key: "key-j.smith", Role: core.RoleAdmin, Access: core.AccessOK, TOTP: true, TOTPOrigin: "link"},
			{Account: "m.bondar", Key: "key-m.bondar", Role: core.RoleOperator, Access: core.AccessOK,
				Link: &core.LinkInfo{Purpose: purposeConsole, By: "j.smith", Created: day(12, 10, 10, 30), Expires: day(12, 10, 11, 0)}},
			{Account: "s.lee", Key: "key-s.lee", Role: core.RoleViewer, Access: core.AccessDisabled},
		}}
}

func (f *fakeCore) note(who core.Caller, call string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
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

// lastCall returns the latest call and its caller.
func (f *fakeCore) lastCall() (string, core.Caller) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		return "", core.Caller{}
	}
	return f.calls[len(f.calls)-1], f.callers[len(f.callers)-1]
}

func (f *fakeCore) called(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

// calledWith reports whether the core got exactly this call.
func (f *fakeCore) calledWith(call string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if c == call {
			return true
		}
	}
	return false
}

// session checks the session of a caller as the core does.
func (f *fakeCore) session(who core.Caller, write bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	want := testSession
	if f.keys != nil {
		want = f.keys.sid
	}
	want = cmp.Or(f.renewed, want)
	if !f.signedIn || who.Session != want {
		return &core.Error{Status: http.StatusUnauthorized, Code: "session_required", Message: "sign in again"}
	}
	if write && who.CSRF != testCSRF {
		return &core.Error{Status: http.StatusForbidden, Code: "csrf_failed", Message: "the request does not carry the token of the session"}
	}
	return nil
}

func (f *fakeCore) AdminInfo(_ context.Context, who core.Caller) (core.Info, error) {
	if err := f.note(who, "info"); err != nil {
		return core.Info{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	password := core.PasswordConsole
	if f.mode == core.ModeProxy {
		password = core.PasswordDirectory
	}
	info := core.Info{Kinds: f.kinds, Password: password, BrowserDays: f.browserDays}
	if password == core.PasswordDirectory {
		info.DirectoryPassword = f.passwordName
	}
	return info, nil
}

func (f *fakeCore) AdminLogin(_ context.Context, who core.Caller, kind, username, password, code, key string) (core.Login, error) {
	if err := f.note(who, "login "+kind+" "+username); err != nil {
		return core.Login{}, err
	}
	f.mu.Lock()
	keys := f.keys
	f.mu.Unlock()
	var pub *ecdsa.PublicKey
	if keys == nil && key != testBrowserKey {
		return core.Login{}, &core.Error{Status: http.StatusBadRequest, Code: "no_session_key", Message: "no key"}
	}
	if keys != nil {
		raw, err := base64.RawURLEncoding.DecodeString(key)
		if err == nil {
			pub, err = ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
		}
		if err != nil {
			return core.Login{}, &core.Error{Status: http.StatusBadRequest, Code: "no_session_key", Message: "no key"}
		}
	}
	if username != testUser || password != testPassword || code != testCode {
		return core.Login{}, &core.Error{Status: http.StatusUnauthorized, Code: "invalid_credentials", Message: "sign-in failed"}
	}
	f.mu.Lock()
	f.signedIn, f.kind = true, kind
	if keys != nil {
		raw, _ := pub.Bytes()
		sum := sha256.Sum256(raw)
		keys.pub, keys.id, keys.sid = pub, base64.RawURLEncoding.EncodeToString(sum[:]), randomText(32)
	}
	f.mu.Unlock()
	sid := testSession
	if keys != nil {
		sid = keys.sid
	}
	return core.Login{Session: sid, CSRF: testCSRF, SessionInfo: f.sessionInfo(kind)}, nil
}

// testBrowserKey is the public key the page of the tests sends at sign-in.
const testBrowserKey = "BGtlee-of-the-browser-of-the-tests"

// testProofIn is the number of seconds before the next signature the
// sessions of the fake have.
const testProofIn = 120

// testNewSession is the session identifier a signature gives.
const testNewSession = "bmV3LXNlc3Npb24taWQtZm9yLXRlc3RzLTAxMjM0NTY3ODlhYmNkZWY"

func (f *fakeCore) AdminChallenge(_ context.Context, who core.Caller, action, digest string) (core.Challenge, error) {
	if err := f.note(who, "challenge "+action+" "+digest); err != nil {
		return core.Challenge{}, err
	}
	if err := f.session(who, true); err != nil {
		return core.Challenge{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.keys != nil {
		c := randomText(32)
		f.keys.challenges[c] = true
		return core.Challenge{Challenge: c, Key: f.keys.id, Expires: time.Now().Add(time.Minute)}, nil
	}
	return core.Challenge{Challenge: "challenge-1", Key: "key-id", Expires: testNow.Add(time.Minute)}, nil
}

func (f *fakeCore) AdminProof(_ context.Context, who core.Caller, challenge, signature string) (core.Proof, error) {
	if err := f.note(who, "proof "+challenge+" "+signature); err != nil {
		return core.Proof{}, err
	}
	if err := f.session(who, true); err != nil {
		return core.Proof{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if k := f.keys; k != nil {
		if !k.challenges[challenge] {
			return core.Proof{}, &core.Error{Status: http.StatusForbidden, Code: "challenge_invalid", Message: "ask again"}
		}
		delete(k.challenges, challenge)
		raw, err := base64.RawURLEncoding.DecodeString(signature)
		h := sha256.Sum256([]byte("aldap console proof\n" + challenge))
		if k.refuse || err != nil || len(raw) != 64 || !ecdsa.Verify(k.pub, h[:], new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:])) {
			f.signedIn = false
			return core.Proof{}, &core.Error{Status: http.StatusUnauthorized, Code: "session_required", Message: "sign in again"}
		}
		k.proofs++
		k.sid = randomText(32)
		return core.Proof{Session: k.sid, ProofIn: k.proofIn}, nil
	}
	if signature != "signature-1" {
		return core.Proof{}, &core.Error{Status: http.StatusConflict, Code: "old_cookie", Message: "replaced"}
	}
	return core.Proof{Session: testNewSession, ProofIn: 150}, nil
}

func (f *fakeCore) sessionInfo(kind string) core.SessionInfo {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := core.SessionInfo{Mode: f.mode, Account: testUser, Kind: kind, Role: f.role, Expires: testNow.Add(time.Hour), Version: f.version, Privacy: f.privacy != nil,
		Step: f.step, Cause: f.cause, ProofIn: testProofIn, Trusted: f.trusted}
	if f.keys != nil {
		s.ProofIn = f.keys.proofIn
	}
	if f.con.info != nil {
		info := *f.con.info
		s.Console = &info
	}
	if f.dir != nil && f.dir.confirmUntil != nil {
		until := *f.dir.confirmUntil
		s.ConfirmUntil = &until
	}
	if f.role == core.RoleAdmin {
		s.Permit = f.permit.info()
	}
	s.Alerts = f.alertsFor(f.role)
	return s
}

// alertsFor are the alerts the core answers a role with: the ones of the
// test and the held updates of the overview; below admin one of each
// cause without its details (SPEC §42.2).
func (f *fakeCore) alertsFor(role string) []core.Alert {
	all := slices.Clone(f.alerts)
	for _, rep := range f.overview.Replicas {
		if rep.Held {
			all = append(all, core.Alert{Cause: core.AlertHeld, Since: testNow.Add(-2 * time.Hour), Object: rep.Profile})
		}
	}
	if role == core.RoleAdmin {
		return all
	}
	var out []core.Alert
	seen := map[string]bool{}
	for _, a := range all {
		if !seen[a.Cause] {
			seen[a.Cause] = true
			out = append(out, core.Alert{Cause: a.Cause, Since: a.Since})
		}
	}
	return out
}

func (f *fakeCore) AdminSession(_ context.Context, who core.Caller) (core.SessionInfo, error) {
	if err := f.note(who, "session"); err != nil {
		return core.SessionInfo{}, err
	}
	if err := f.session(who, false); err != nil {
		return core.SessionInfo{}, err
	}
	f.mu.Lock()
	kind := f.kind
	f.mu.Unlock()
	if kind == "" {
		kind = core.KindDirectory
	}
	return f.sessionInfo(kind), nil
}

func (f *fakeCore) AdminLogout(_ context.Context, who core.Caller) error {
	if err := f.note(who, "logout"); err != nil {
		return err
	}
	if err := f.session(who, true); err != nil {
		return err
	}
	f.mu.Lock()
	f.signedIn = false
	f.mu.Unlock()
	return nil
}

// errLink is the refusal of a wrong name or code of a console link.
var errLink = &core.Error{Status: http.StatusForbidden, Code: "invalid_link", Message: "the name or the code of the link is not valid"}

// testConsoleMin is the least length of a console password in the fake.
const testConsoleMin = 16

// linkCall notes a step of a console link and checks the pair.
func (f *fakeCore) linkCall(who core.Caller, call, username, link string) error {
	if err := f.note(who, call+" "+username); err != nil {
		return err
	}
	if username != testUser || link != testLink {
		return errLink
	}
	return nil
}

// console reports a core that asks for a console password.
func (f *fakeCore) console() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.mode != core.ModeProxy
}

func (f *fakeCore) AdminLinkCheck(_ context.Context, who core.Caller, username, link string) (core.LinkSteps, error) {
	if err := f.linkCall(who, "link-check", username, link); err != nil {
		return core.LinkSteps{}, err
	}
	if !f.console() {
		return core.LinkSteps{Account: testUser}, nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return core.LinkSteps{Account: testUser, Password: true, Code: f.enrolled, MinLength: testConsoleMin}, nil
}

func (f *fakeCore) AdminLinkPassword(_ context.Context, who core.Caller, username, link, password, code string) (bool, error) {
	if err := f.linkCall(who, "link-password", username, link); err != nil {
		return false, err
	}
	if !f.console() {
		return false, &core.Error{Status: http.StatusConflict, Code: "link_step", Message: "start the link again"}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case len(password) < testConsoleMin:
		return false, &core.Error{Status: http.StatusBadRequest, Code: "policy", Message: "policy", Rules: []string{"min_length"}}
	case strings.Contains(password, "example"):
		return false, &core.Error{Status: http.StatusBadRequest, Code: "policy", Message: "policy", Rules: []string{"org_words"}, Words: []string{"example"}}
	case password == testPassword+" work":
		return false, &core.Error{Status: http.StatusBadRequest, Code: "policy", Message: "policy", Rules: []string{"other_password"}}
	case password == testPassword+" mail":
		return false, &core.Error{Status: http.StatusBadRequest, Code: "policy", Message: "policy", Rules: []string{"app_password"}}
	case f.enrolled && code != testCode:
		return false, &core.Error{Status: http.StatusForbidden, Code: "invalid_code", Message: "the code was not accepted"}
	}
	f.consolePassword = password
	return f.enrolled, nil
}

func (f *fakeCore) AdminLinkAppStart(_ context.Context, who core.Caller, username, link string) (core.Enrolment, error) {
	if err := f.linkCall(who, "link-app-start", username, link); err != nil {
		return core.Enrolment{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.mode != core.ModeProxy && f.consolePassword == "" {
		return core.Enrolment{}, &core.Error{Status: http.StatusConflict, Code: "link_step", Message: "start the link again"}
	}
	uri := "otpauth://totp/Insigno:" + testUser + "?secret=" + testSecret
	if f.enrollURI != "" {
		uri = f.enrollURI
	}
	secret := testSecret
	if f.enrollSecret != "" {
		secret = f.enrollSecret
	}
	return core.Enrolment{Account: testUser, Secret: secret, URI: uri}, nil
}

func (f *fakeCore) AdminLinkAppConfirm(_ context.Context, who core.Caller, username, link, code string) error {
	if err := f.linkCall(who, "link-app-confirm", username, link); err != nil {
		return err
	}
	if code != testCode {
		return &core.Error{Status: http.StatusForbidden, Code: "invalid_code", Message: "the code was not accepted"}
	}
	f.mu.Lock()
	f.enrolled = true
	f.mu.Unlock()
	return nil
}

func (f *fakeCore) AdminConsoleAccount(_ context.Context, who core.Caller) (core.ConsoleAccount, error) {
	if err := f.read(who, "console-account"); err != nil {
		return core.ConsoleAccount{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.kind == core.KindEmergency {
		return core.ConsoleAccount{Sessions: slices.Clone(f.sessions)}, nil
	}
	out := core.ConsoleAccount{PasswordApplies: f.mode != core.ModeProxy, TOTPOrigin: "link", Sessions: slices.Clone(f.sessions)}
	if out.PasswordApplies {
		out.MinLength = testConsoleMin
		set := testNow.AddDate(0, 0, -30)
		out.PasswordSet = &set
	}
	return out, nil
}

// AdminSessionsEnd of the fake ends sessions of the list with a fresh
// code; nothing to end is no error.
func (f *fakeCore) AdminSessionsEnd(_ context.Context, who core.Caller, session string) error {
	if err := f.act(who, "sessions-end "+session, core.RoleViewer, true); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sessions = slices.DeleteFunc(f.sessions, func(s core.OpenSession) bool {
		return !s.Current && (session == "" || s.ID == session)
	})
	return nil
}

func (f *fakeCore) AdminConsolePassword(_ context.Context, who core.Caller, current, code, password string) error {
	if err := f.note(who, "console-password"); err != nil {
		return err
	}
	if err := f.session(who, true); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case current != testPassword || code != testCode:
		return &core.Error{Status: http.StatusForbidden, Code: "invalid_credentials", Message: "sign-in failed"}
	case strings.Contains(password, "example"):
		return &core.Error{Status: http.StatusBadRequest, Code: "policy", Message: "policy", Rules: []string{"org_words"}, Words: []string{"example"}}
	case len(password) < testConsoleMin:
		return &core.Error{Status: http.StatusBadRequest, Code: "policy", Message: "policy", Rules: []string{"min_length"}}
	}
	f.consolePassword, f.signedIn = password, false
	return nil
}

func (f *fakeCore) AdminOverview(_ context.Context, who core.Caller) (core.Overview, error) {
	if err := f.note(who, "overview"); err != nil {
		return core.Overview{}, err
	}
	if err := f.session(who, false); err != nil {
		return core.Overview{}, err
	}
	ov := f.overview
	ov.Mode = f.mode
	if f.lower() {
		// The counts about people only.
		ov = core.Overview{Mode: ov.Mode, Users: ov.Users, WithPassword: ov.WithPassword, Blocks: ov.Blocks, LockAccounts: ov.LockAccounts,
			LockAddresses: ov.LockAddresses, PasswordAge: ov.PasswordAge, PasswordMarks: ov.PasswordMarks, Inactivity: ov.Inactivity}
	}
	return ov, nil
}

func (f *fakeCore) AdminHeld(_ context.Context, who core.Caller, profile string) (core.HeldSnapshot, error) {
	if err := f.readAdmin(who, "held "+profile); err != nil {
		return core.HeldSnapshot{}, err
	}
	h, ok := f.held[profile]
	if !ok {
		return core.HeldSnapshot{}, &core.Error{Status: http.StatusNotFound, Code: "not_held", Message: "nothing is held"}
	}
	return h, nil
}

// read notes a reading call of a signed-in administrator.
func (f *fakeCore) read(who core.Caller, call string) error {
	if err := f.note(who, call); err != nil {
		return err
	}
	return f.session(who, false)
}

// readAdmin is read of a call about the server: the core refuses it to
// every role below admin (SPEC §42.1).
func (f *fakeCore) readAdmin(who core.Caller, call string) error {
	f.mu.Lock()
	lower := f.role != core.RoleAdmin
	f.mu.Unlock()
	if lower {
		_ = f.note(who, "refused "+call)
		return coreError(http.StatusForbidden, "forbidden")
	}
	return f.read(who, call)
}

// lower reports a role below admin.
func (f *fakeCore) lower() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.role != core.RoleAdmin
}

var errNoStore = &core.Error{Status: http.StatusConflict, Code: "no_store", Message: "no store is configured"}

func (f *fakeCore) AdminUsers(_ context.Context, who core.Caller, q core.UserQuery) (core.UserPage, error) {
	if err := f.read(who, "users"); err != nil {
		return core.UserPage{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.userQuery = q
	out := f.users
	out.Page, out.PerPage = q.Page, q.PerPage
	if q.App != "" {
		out = f.appUsers(q)
	}
	if f.mode == core.ModeProxy {
		counts := map[string]int{}
		for k, v := range out.Counts {
			if k != core.FilterNoPassword {
				counts[k] = v
			}
		}
		out.Counts = counts
	}
	return out, nil
}

func (f *fakeCore) AdminUser(_ context.Context, who core.Caller, account string) (core.UserCard, error) {
	if err := f.read(who, "user "+account); err != nil {
		return core.UserCard{}, err
	}
	c, ok := f.cards[account]
	if !ok {
		return core.UserCard{}, &core.Error{Status: http.StatusNotFound, Code: "not_found", Message: "no such account"}
	}
	return shownTo(f.role, c), nil
}

// shownTo hides the role of an account, its 2FA and its links from the
// roles below admin, as the core does.
func shownTo(role string, c core.UserCard) core.UserCard {
	if role != core.RoleAdmin && c.PanelRole != "" {
		c.PanelRole, c.Restricted, c.TOTP, c.NoTOTP, c.TOTPByLink, c.Link, c.TOTPLink = "", true, false, false, false, nil, nil
		c.OwnPassword, c.PasswordSet, c.Password, c.AppPasswords = false, nil, nil, nil
	}
	return c
}

func (f *fakeCore) AdminLocks(_ context.Context, who core.Caller) ([]core.Lock, error) {
	return f.locks, f.read(who, "locks")
}

func (f *fakeCore) AdminBlocks(_ context.Context, who core.Caller) ([]core.Block, error) {
	if err := f.read(who, "blocks"); err != nil {
		return nil, err
	}
	if f.noStore {
		return nil, errNoStore
	}
	return f.blocks, nil
}

func (f *fakeCore) AdminEvents(_ context.Context, who core.Caller, q core.EventQuery) (core.EventList, error) {
	if err := f.read(who, "events"); err != nil {
		return core.EventList{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.eventQuery = q
	source := core.SourceHistory
	if f.eventsBuffer {
		source = core.SourceBuffer
	}
	return core.EventList{Source: source, Records: f.events}, nil
}

func (f *fakeCore) AdminSignins(_ context.Context, who core.Caller, q core.SigninQuery) (core.SigninList, error) {
	if err := f.read(who, "sign-ins"); err != nil {
		return core.SigninList{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signinQuery = q
	out := f.signIns
	if out.Source == "" {
		out.Source = core.SourceHistory
	}
	return out, nil
}

func (f *fakeCore) AdminSigninExport(_ context.Context, who core.Caller, q core.SigninQuery, code string) (core.SigninList, error) {
	if err := f.act(who, "signin export", core.RoleAdmin, false); err != nil {
		return core.SigninList{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if code != testCode {
		return core.SigninList{}, coreError(http.StatusForbidden, "invalid_code")
	}
	f.signinExports = append(f.signinExports, q)
	return f.signIns, nil
}

func (f *fakeCore) AdminApps(_ context.Context, who core.Caller) ([]core.App, error) {
	return f.apps, f.readAdmin(who, "apps")
}

func (f *fakeCore) AdminAppNames(_ context.Context, who core.Caller) ([]core.AppName, error) {
	out := make([]core.AppName, 0, len(f.apps))
	for _, a := range f.apps {
		out = append(out, core.AppName{Name: a.Name, Title: a.Title, Copy: a.Cache == "replica"})
	}
	return out, f.read(who, "app-names")
}

func (f *fakeCore) AdminAdmins(_ context.Context, who core.Caller) ([]core.Admin, error) {
	if err := f.readAdmin(who, "admins"); err != nil {
		return nil, err
	}
	if f.noStore {
		return []core.Admin{}, nil
	}
	return f.admins, nil
}

func (f *fakeCore) AdminLostAdmins(_ context.Context, who core.Caller) ([]core.LostAdmin, error) {
	if err := f.readAdmin(who, "admins"); err != nil {
		return nil, err
	}
	if f.noStore {
		return []core.LostAdmin{}, nil
	}
	return f.lostAdmins, nil
}

func (f *fakeCore) AdminConfirmLost(_ context.Context, who core.Caller, keys []string) ([]string, error) {
	if err := f.act(who, fmt.Sprintf("confirm lost %v", keys), core.RoleAdmin, true); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	f.lostAdmins = slices.DeleteFunc(slices.Clone(f.lostAdmins), func(l core.LostAdmin) bool {
		if gone := l.Waiting && slices.Contains(keys, l.Key); gone {
			out = append(out, l.Account)
			return true
		}
		return false
	})
	if len(out) == 0 {
		return nil, &core.Error{Status: http.StatusNotFound, Code: "not_waiting"}
	}
	return out, nil
}

func (f *fakeCore) AdminHeldNames(_ context.Context, who core.Caller) ([]core.HeldName, error) {
	if err := f.readAdmin(who, "held-names"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.heldNames), nil
}

func (f *fakeCore) AdminDecideNames(_ context.Context, who core.Caller, as string, names []core.NamePair) (core.NamesDecided, error) {
	if err := f.act(who, fmt.Sprintf("names %s %v", as, names), core.RoleAdmin, true); err != nil {
		return core.NamesDecided{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := core.NamesDecided{As: as}
	for _, n := range names {
		i := slices.IndexFunc(f.heldNames, func(h core.HeldName) bool { return h.Key == n.Key })
		if i < 0 {
			continue
		}
		h := &f.heldNames[i]
		rest := slices.DeleteFunc(slices.Clone(h.Former), func(e core.FormerEntry) bool { return e.Key == n.Former })
		if len(rest) == len(h.Former) {
			continue
		}
		h.Former = rest
		out.Decided = append(out.Decided, core.NameDecided{Account: h.Account, Key: n.Key, Former: n.Former})
		if f.heldLinks && as == core.NameSame {
			out.Links = append(out.Links, n.Key)
		}
	}
	f.heldNames = slices.DeleteFunc(f.heldNames, func(h core.HeldName) bool { return len(h.Former) == 0 })
	for _, h := range f.heldNames {
		if slices.ContainsFunc(out.Decided, func(d core.NameDecided) bool { return d.Key == h.Key }) {
			out.Waiting = append(out.Waiting, h.Key)
		}
	}
	if len(out.Decided) == 0 {
		return out, coreError(http.StatusNotFound, "not_held")
	}
	return out, nil
}

func (f *fakeCore) AdminSettings(_ context.Context, who core.Caller) (core.Settings, error) {
	if err := f.readAdmin(who, "settings"); err != nil {
		return core.Settings{}, err
	}
	s := f.settings
	s.Mode = f.mode
	if f.mode != core.ModeVault || f.noStore {
		s.Policy, s.Page = nil, nil
	}
	if f.mode == core.ModeProxy || f.noStore {
		s.NTHash = nil
	}
	if f.privacy == nil {
		s.Privacy = nil
	}
	return s, nil
}

// roleRank orders the roles (SPEC §21.1).
var roleRank = map[string]int{core.RoleViewer: 1, core.RoleOperator: 2, core.RoleAdmin: 3}

// act notes a call that changes something and checks what the core
// checks first: the session with its token, the role, and for a
// sensitive action a recent 2FA check.
func (f *fakeCore) act(who core.Caller, call, role string, sensitive bool) error {
	if err := f.session(who, true); err != nil {
		_ = f.note(who, "refused "+call)
		return err
	}
	f.mu.Lock()
	lacksRole, stale := roleRank[f.role] < roleRank[role], sensitive && f.stale
	f.mu.Unlock()
	switch {
	case lacksRole:
		_ = f.note(who, "refused "+call)
		return coreError(http.StatusForbidden, "forbidden")
	case stale:
		_ = f.note(who, "stale "+call)
		return coreError(http.StatusForbidden, "step_up_required")
	}
	return f.note(who, call)
}

func (f *fakeCore) AdminStepUp(_ context.Context, who core.Caller, code string) error {
	if err := f.session(who, true); err != nil {
		return err
	}
	if err := f.note(who, "step-up"); err != nil {
		return err
	}
	if code != testCode {
		return coreError(http.StatusForbidden, "invalid_code")
	}
	f.set(func(f *fakeCore) { f.stale, f.renewed = false, "confirmed-"+cmp.Or(f.renewed, testSession)[:40] })
	who.Renewed(f.renewed)
	return nil
}

func untilText(until *time.Time) string {
	if until == nil {
		return "-"
	}
	return until.UTC().Format(time.RFC3339)
}

func (f *fakeCore) AdminBlock(_ context.Context, who core.Caller, account, reason string, until *time.Time) error {
	if err := f.act(who, "block "+account+" | "+reason+" | "+untilText(until), core.RoleOperator, true); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.noStore {
		return coreError(http.StatusConflict, "no_store")
	}
	c, ok := f.cards[account]
	switch {
	case !ok:
		return coreError(http.StatusNotFound, "not_found")
	case c.Blocked:
		return coreError(http.StatusConflict, "exists")
	}
	c.Blocked, c.Block = true, &core.Block{Account: c.Account, DN: c.DN, Reason: reason, By: testUser, Source: "panel", Created: testNow, Until: until}
	f.cards[account] = c
	return nil
}

func (f *fakeCore) AdminUnblock(_ context.Context, who core.Caller, account string) error {
	if err := f.act(who, "unblock "+account, core.RoleOperator, true); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.cards[account]
	if !ok || !c.Blocked {
		return coreError(http.StatusNotFound, "not_found")
	}
	c.Blocked, c.Block = false, nil
	f.cards[account] = c
	return nil
}

// testLinkCode is the code of every link the fake creates; testLinkURL
// is the address of a password link of a core that knows the address of
// the user page.
const (
	testLinkCode = "7KQ4-M2XD-9TPA"
	testLinkURL  = "https://password.example.org/set-password#" + testLinkCode
)

// noCodes reports a proxy core where nobody signs in with a 2FA code.
func (f *fakeCore) noCodes(c core.UserCard) bool { return f.mode == core.ModeProxy && !c.TOTPByLink }

func (f *fakeCore) link(account, purpose string) (core.Link, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.noStore:
		return core.Link{}, coreError(http.StatusConflict, "no_store")
	case f.mode != core.ModeVault && purpose == purposePassword, purpose == core.LinkTOTP && f.noCodes(f.cards[account]):
		return core.Link{}, coreError(http.StatusConflict, "not_vault")
	}
	l := core.Link{Account: account, Code: testLinkCode, Purpose: purpose, Expires: testNow.Add(30 * time.Minute)}
	if purpose == purposePassword || purpose == core.LinkTOTP {
		l.URL = f.linkURL
		c, ok := f.cards[account]
		if !ok {
			return core.Link{}, coreError(http.StatusNotFound, "not_found")
		}
		l.Account = c.Account
		info := &core.LinkInfo{Purpose: purpose, By: testUser, Created: testNow, Expires: l.Expires}
		if purpose == core.LinkTOTP {
			c.TOTPLink = info
		} else {
			c.Link = info
		}
		f.cards[account] = c
	}
	return l, nil
}

func (f *fakeCore) AdminUserLink(_ context.Context, who core.Caller, account string) (core.Link, error) {
	if err := f.act(who, "link "+account, core.RoleOperator, true); err != nil {
		return core.Link{}, err
	}
	return f.link(account, purposePassword)
}

func (f *fakeCore) AdminUserLinkRevoke(_ context.Context, who core.Caller, account string) error {
	if err := f.act(who, "link-revoke "+account, core.RoleOperator, true); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.cards[account]
	if !ok || c.Link == nil {
		return coreError(http.StatusNotFound, "not_found")
	}
	c.Link = nil
	f.cards[account] = c
	return nil
}

func (f *fakeCore) AdminUserTOTPLink(_ context.Context, who core.Caller, account string) (core.Link, error) {
	if err := f.act(who, "totp-link "+account, core.RoleOperator, true); err != nil {
		return core.Link{}, err
	}
	return f.link(account, core.LinkTOTP)
}

func (f *fakeCore) AdminUserTOTPLinkRevoke(_ context.Context, who core.Caller, account string) error {
	if err := f.act(who, "totp-link-revoke "+account, core.RoleOperator, true); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.cards[account]
	if f.noCodes(c) {
		return coreError(http.StatusConflict, "not_vault")
	}
	if !ok || c.TOTPLink == nil {
		return coreError(http.StatusNotFound, "not_found")
	}
	c.TOTPLink = nil
	f.cards[account] = c
	return nil
}

func (f *fakeCore) AdminPasswordRemove(_ context.Context, who core.Caller, account string) error {
	if err := f.act(who, "password-remove "+account, core.RoleAdmin, true); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.cards[account]
	if !ok || !c.OwnPassword {
		return coreError(http.StatusNotFound, "not_found")
	}
	c.OwnPassword, c.PasswordSet, c.Password, c.PasswordRemovable = false, nil, nil, false
	f.cards[account] = c
	return nil
}

func (f *fakeCore) AdminTOTPReset(_ context.Context, who core.Caller, account string) error {
	if err := f.act(who, "totp-reset "+account, core.RoleOperator, true); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.cards[account]
	if f.noCodes(c) {
		return coreError(http.StatusConflict, "not_vault")
	}
	if !ok || !c.TOTP {
		return coreError(http.StatusNotFound, "not_found")
	}
	c.TOTP = false
	f.cards[account] = c
	return nil
}

func (f *fakeCore) AdminAppPasswordRevoke(_ context.Context, who core.Caller, account, profile string) error {
	what := profile
	if what == "" {
		what = "all"
	}
	if err := f.act(who, "app-password-revoke "+account+" "+what, core.RoleOperator, true); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.cards[account]
	if !ok {
		return coreError(http.StatusNotFound, "not_found")
	}
	kept := c.AppPasswords[:0:0]
	for _, a := range c.AppPasswords {
		if profile != "" && a.Profile != profile {
			kept = append(kept, a)
		}
	}
	if profile != "" && len(kept) == len(c.AppPasswords) {
		return coreError(http.StatusNotFound, "not_found")
	}
	c.AppPasswords = kept
	f.cards[account] = c
	return nil
}

// AdminRequireChange answers as the core does: the role operator does
// not act on an account with a role in the console, and an account
// without such a password is not found.
func (f *fakeCore) AdminRequireChange(_ context.Context, who core.Caller, account, kind, profile string) error {
	if err := f.act(who, strings.TrimSpace("require-change "+account+" "+kind+" "+profile), core.RoleOperator, true); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.cards[account]
	if !ok {
		return coreError(http.StatusNotFound, "not_found")
	}
	if c.PanelRole != "" && f.role != core.RoleAdmin {
		return coreError(http.StatusForbidden, "forbidden")
	}
	switch kind {
	case core.AgeKindMain:
		if !c.OwnPassword {
			return coreError(http.StatusNotFound, "not_found")
		}
		pw := core.PasswordInfo{}
		if c.Password != nil {
			pw = *c.Password
		}
		pw.Required = core.CauseAdmin
		c.Password = &pw
	case core.AgeKindConsole:
		if c.ConsolePassword == nil {
			return coreError(http.StatusNotFound, "not_found")
		}
		m := *c.ConsolePassword
		m.Required = core.CauseAdmin
		c.ConsolePassword = &m
	default:
		apps := slices.Clone(c.AppPasswords)
		i := slices.IndexFunc(apps, func(a core.UserAppPassword) bool { return a.Profile == profile })
		if i < 0 {
			return coreError(http.StatusNotFound, "not_found")
		}
		apps[i].Required = core.CauseAdmin
		c.AppPasswords = apps
	}
	f.cards[account] = c
	return nil
}

func (f *fakeCore) AdminCheckUpstreams(_ context.Context, who core.Caller) error {
	return f.act(who, "check-upstreams", core.RoleAdmin, false)
}

func (f *fakeCore) AdminReload(_ context.Context, who core.Caller) error {
	return f.act(who, "reload", core.RoleAdmin, true)
}

func (f *fakeCore) AdminBackupNow(_ context.Context, who core.Caller) (core.BackupCopy, error) {
	if err := f.act(who, "backup-now", core.RoleAdmin, true); err != nil {
		return core.BackupCopy{}, err
	}
	return core.BackupCopy{File: "aldap-store-20261210T110000Z.tar", Taken: testNow, Bytes: 4096}, nil
}

// AdminStoreUnlock is of level 3: it needs the permission of the server.
// The store opens unless storeStays.
func (f *fakeCore) AdminStoreUnlock(_ context.Context, who core.Caller) (core.Store, error) {
	if err := f.act(who, "store-unlock", core.RoleAdmin, false); err != nil {
		return core.Store{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.permit.state != core.PermitActive {
		return core.Store{}, &core.Error{Status: http.StatusForbidden, Code: "permit_required", Message: "permission"}
	}
	if f.storeStays {
		return core.Store{Mode: core.ModeVault, Configured: true, State: "locked", Reason: "keyholder_unreachable"}, nil
	}
	return core.Store{Mode: core.ModeVault, Configured: true, State: "unlocked"}, nil
}

func (f *fakeCore) AdminAdminLinkRevoke(_ context.Context, who core.Caller, account string) error {
	return f.act(who, "admin-link-revoke "+account, core.RoleAdmin, true)
}

// fakeRecording is the recording of one application of the fake.
type fakeRecording struct {
	on    bool
	files map[int]string
}

// permitted answers as the core does without the permission of the
// server; f.mu is held.
func (f *fakeCore) permitted() error {
	if f.permit.state != core.PermitActive {
		return &core.Error{Status: http.StatusForbidden, Code: "permit_required", Message: "permission"}
	}
	return nil
}

func (f *fakeCore) AdminRecording(_ context.Context, who core.Caller, app string) (core.Recording, error) {
	if err := f.act(who, "recording "+app, core.RoleAdmin, false); err != nil {
		return core.Recording{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.permitted(); err != nil {
		return core.Recording{}, err
	}
	r, ok := f.rec[app]
	if !ok {
		return core.Recording{}, coreError(http.StatusNotFound, "not_found")
	}
	out := core.Recording{Profile: app, File: r.files != nil, On: r.on, Files: []core.RecordingFile{}}
	for i := range 10 {
		if body, ok := r.files[i]; ok {
			out.Files = append(out.Files, core.RecordingFile{Index: i, Bytes: int64(len(body)), Modified: testNow.Add(-time.Duration(i) * time.Hour)})
		}
	}
	return out, nil
}

func (f *fakeCore) AdminRecord(_ context.Context, who core.Caller, app string, on bool) error {
	if err := f.act(who, fmt.Sprintf("record %s %v", app, on), core.RoleAdmin, false); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.permitted(); err != nil {
		return err
	}
	r, ok := f.rec[app]
	switch {
	case !ok:
		return coreError(http.StatusNotFound, "not_found")
	case r.files == nil:
		return coreError(http.StatusConflict, core.CodeNoRecordFile)
	}
	r.on = on
	return nil
}

func (f *fakeCore) AdminRecordingFile(_ context.Context, who core.Caller, app string, index int) (io.ReadCloser, error) {
	if err := f.act(who, fmt.Sprintf("recording-file %s %d", app, index), core.RoleAdmin, true); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.permitted(); err != nil {
		return nil, err
	}
	r, ok := f.rec[app]
	if !ok {
		return nil, coreError(http.StatusNotFound, "not_found")
	}
	body, ok := r.files[index]
	if !ok {
		return nil, coreError(http.StatusNotFound, "not_found")
	}
	return io.NopCloser(strings.NewReader(body)), nil
}

func (f *fakeCore) AdminDiagnostics(_ context.Context, who core.Caller) (io.ReadCloser, error) {
	if err := f.act(who, "diagnostics", core.RoleAdmin, true); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.permitted(); err != nil {
		return nil, err
	}
	return io.NopCloser(strings.NewReader(fakeBundle)), nil
}

// fakeBundle stands for the gzip tar archive of the core.
const fakeBundle = "\x1f\x8b a bundle"

func (f *fakeCore) AdminReplay(_ context.Context, who core.Caller, app string, index int) (core.ReplayReport, error) {
	if err := f.act(who, fmt.Sprintf("replay %s %d", app, index), core.RoleAdmin, false); err != nil {
		return core.ReplayReport{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.permitted(); err != nil {
		return core.ReplayReport{}, err
	}
	r, ok := f.rec[app]
	if !ok {
		return core.ReplayReport{}, coreError(http.StatusNotFound, "not_found")
	}
	if _, ok := r.files[index]; !ok {
		return core.ReplayReport{}, coreError(http.StatusNotFound, "not_found")
	}
	if f.recBroken[index] {
		return core.ReplayReport{}, coreError(http.StatusConflict, core.CodeRecordingInvalid)
	}
	out := f.replay
	out.Profile, out.Index = app, index
	return out, nil
}

func (f *fakeCore) AdminBreached(_ context.Context, who core.Caller) (core.BreachedStatus, error) {
	if err := f.readAdmin(who, "breached"); err != nil {
		return core.BreachedStatus{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.mode == core.ModeProxy {
		return core.BreachedStatus{}, coreError(http.StatusConflict, "not_vault")
	}
	return f.breached, nil
}

// AdminInactivity answers as the core does: the lock for inactivity
// exists with own passwords only.
func (f *fakeCore) AdminInactivity(_ context.Context, who core.Caller, q core.InactivityQuery) (core.InactivityList, error) {
	if err := f.read(who, "inactivity "+q.Kind); err != nil {
		return core.InactivityList{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inactiveQuery = q
	if f.mode == core.ModeProxy {
		return core.InactivityList{}, coreError(http.StatusConflict, "not_vault")
	}
	out := f.inactive
	out.Entries = nil
	for _, e := range f.inactive.Entries {
		if (q.Kind == "" || e.Kind == q.Kind) && (q.Account == "" || e.Account == q.Account) {
			out.Entries = append(out.Entries, e)
		}
	}
	return out, nil
}

// AdminRestoreAccess of the fake: an operator gives back an account with
// a role in the console only through an administrator; a lock that is
// not there is not found.
func (f *fakeCore) AdminRestoreAccess(_ context.Context, who core.Caller, account, profile string) error {
	if err := f.act(who, strings.TrimSpace("restore-access "+account+" "+profile), core.RoleOperator, true); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.cards[account]
	if !ok {
		return coreError(http.StatusNotFound, "not_found")
	}
	if profile == "" && c.PanelRole != "" && f.role != core.RoleAdmin {
		return coreError(http.StatusForbidden, "forbidden")
	}
	for i, e := range c.Inactivity {
		if e.State == core.InactiveLocked && e.Profile == profile {
			c.Inactivity = append(c.Inactivity[:i:i], c.Inactivity[i+1:]...)
			f.cards[account] = c
			return nil
		}
	}
	return coreError(http.StatusNotFound, "not_found")
}

// AdminPasswordExpiry answers as the core does: the list of the age of
// passwords exists with own passwords only.
func (f *fakeCore) AdminPasswordExpiry(_ context.Context, who core.Caller, q core.ExpiryQuery) (core.PasswordExpiryList, error) {
	if err := f.read(who, "password-expiry "+q.Kind); err != nil {
		return core.PasswordExpiryList{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !q.Breached {
		f.ageQuery = q
	}
	if f.mode == core.ModeProxy {
		return core.PasswordExpiryList{}, coreError(http.StatusConflict, "not_vault")
	}
	out := f.ages
	out.Passwords = nil
	list := f.ages.Passwords
	if q.Breached {
		list = f.breachedAges
	}
	for _, e := range list {
		if q.Kind == "" || e.Kind == q.Kind {
			out.Passwords = append(out.Passwords, e)
		}
	}
	return out, nil
}

// AdminBreachedUpdate refuses as the core does: the console only shows
// ([web.admin] console_read_only), or there is no link.
func (f *fakeCore) AdminBreachedUpdate(_ context.Context, who core.Caller) error {
	if err := f.act(who, "breached-update", core.RoleAdmin, false); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.con.info != nil && f.con.info.ReadOnly:
		return coreError(http.StatusForbidden, "not_allowed")
	case len(f.breached.Sources) == 0:
		return coreError(http.StatusNotFound, "not_found")
	}
	f.breached.Updating = true
	return nil
}

func (f *fakeCore) AdminGuard(_ context.Context, who core.Caller) (core.Guard, error) {
	return f.guard, f.readAdmin(who, "guard")
}

func (f *fakeCore) AdminIndicators(_ context.Context, who core.Caller) ([]core.Indicator, error) {
	return f.indicators, f.readAdmin(who, "indicators")
}

// AdminLock refuses a key the core would refuse: an address that is not
// an IP address.
func (f *fakeCore) AdminLock(_ context.Context, who core.Caller, target, key string, d time.Duration, reason string) (core.Lock, error) {
	if err := f.act(who, fmt.Sprintf("lock %s %s %s %s", target, key, d, reason), core.RoleOperator, true); err != nil {
		return core.Lock{}, err
	}
	if _, err := netip.ParseAddr(key); target == core.TargetIP && err != nil {
		return core.Lock{}, coreError(http.StatusBadRequest, "bad_request")
	}
	if f.lockErr != nil {
		return core.Lock{}, f.lockErr
	}
	l := core.Lock{Target: target, Key: key, Until: time.Now().Add(d), Source: "panel", Reason: reason}
	f.mu.Lock()
	f.locks = append(f.locks, l)
	f.mu.Unlock()
	return l, nil
}

func (f *fakeCore) AdminSetLockdown(_ context.Context, who core.Caller, on bool) error {
	if err := f.act(who, fmt.Sprintf("lockdown %t", on), core.RoleAdmin, true); err != nil {
		return err
	}
	f.mu.Lock()
	f.guard.Lockdown, f.guard.Source = on, "panel"
	f.mu.Unlock()
	return nil
}

func (f *fakeCore) AdminLearn(_ context.Context, who core.Caller, d time.Duration) (time.Time, error) {
	if err := f.act(who, "learn "+d.String(), core.RoleAdmin, true); err != nil {
		return time.Time{}, err
	}
	until := time.Now().Add(d).UTC()
	f.mu.Lock()
	f.guard.LearningUntil = &until
	f.mu.Unlock()
	return until, nil
}

func (f *fakeCore) AdminSync(_ context.Context, who core.Caller, profile string) error {
	if err := f.act(who, "sync "+profile, core.RoleOperator, false); err != nil {
		return err
	}
	for _, a := range f.apps {
		if a.Name == profile {
			if a.Cache != "replica" {
				return coreError(http.StatusConflict, "not_replica")
			}
			return nil
		}
	}
	return coreError(http.StatusNotFound, "not_found")
}

func (f *fakeCore) AdminUnlock(_ context.Context, who core.Caller, target, key, scope, profile string) error {
	what := "unlock " + target + " " + key
	if scope != "" {
		what += " " + scope + " " + profile
	}
	if err := f.act(who, what, core.RoleOperator, false); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	n := len(f.locks)
	f.locks = slices.DeleteFunc(f.locks, func(l core.Lock) bool {
		return l.Target == target && l.Key == key && (scope == "" || l.Scope == scope && l.Profile == profile)
	})
	if len(f.locks) < n {
		return nil
	}
	return coreError(http.StatusNotFound, "not_found")
}

func (f *fakeCore) AdminTransition(_ context.Context, who core.Caller, profile string, until *time.Time) error {
	if err := f.act(who, "transition "+profile+" "+untilText(until), core.RoleAdmin, true); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.mode != core.ModeVault {
		return coreError(http.StatusConflict, "not_vault")
	}
	for i, a := range f.apps {
		if a.Name == profile && a.Transition != nil {
			t := *a.Transition
			t.Overridden = until != nil
			if until != nil {
				t.Until = until
			}
			f.apps[i].Transition = &t
			return nil
		}
	}
	return coreError(http.StatusNotFound, "not_found")
}

func (f *fakeCore) AdminAdminLink(_ context.Context, who core.Caller, account string) (core.Link, error) {
	if err := f.act(who, "admin-link "+account, core.RoleAdmin, true); err != nil {
		return core.Link{}, err
	}
	return f.link(account, purposeConsole)
}

func (f *fakeCore) AdminSettingsPut(_ context.Context, who core.Caller, in core.SettingsUpdate) (core.Settings, error) {
	if err := f.act(who, "settings-put", core.RoleAdmin, true); err != nil {
		return core.Settings{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.put = in
	return f.settings, nil
}

func (f *fakeCore) AdminHeldDecide(_ context.Context, who core.Caller, profile, decision, id string) error {
	if err := f.act(who, "decide "+profile+" "+decision+" "+id, core.RoleAdmin, true); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	h, ok := f.held[profile]
	switch {
	case !ok:
		return coreError(http.StatusNotFound, "not_held")
	case h.ID != id:
		return coreError(http.StatusConflict, "held_changed")
	}
	delete(f.held, profile)
	return nil
}

func ptr[T any](v T) *T { return &v }

// Names of the sample accounts.
const (
	dnKoval   = "CN=Olena Koval,OU=Office,DC=example,DC=org"
	dnBlocked = "CN=Alex Marchenko,OU=Office,DC=example,DC=org"
)

func day(month time.Month, d, h, m int) time.Time {
	return time.Date(2026, month, d, h, m, 0, 0, time.UTC)
}

// sampleUsers is the list of docs/ui/mockups/*/admin-users.html. The
// directory copy holds no display names, so an account has its name and
// its UPN.
func sampleUsers() core.UserPage {
	user := func(name string) core.User {
		return core.User{Account: name, Key: "key-" + name, DN: "CN=" + name + ",OU=Office,DC=example,DC=org", UPN: name + "@example.org",
			Profiles: []string{"chat"}, Access: core.AccessOK}
	}
	smith := user("j.smith")
	smith.OwnPassword, smith.PasswordSet, smith.TOTP, smith.LastLogin = true, ptr(testNow.Add(-12*24*time.Hour)), true, ptr(day(12, 10, 9, 12))
	koval := user("o.koval")
	koval.DN = dnKoval
	koval.OwnPassword, koval.PasswordSet = true, ptr(testNow.Add(-92*24*time.Hour))
	koval.Locked, koval.LockedUntil, koval.LastLogin, koval.LastFailure = true, ptr(day(12, 10, 10, 46)), ptr(day(12, 9, 8, 0)), ptr(day(12, 10, 10, 31))
	bondar := user("m.bondar")
	bondar.Link = &core.LinkInfo{Purpose: "password", By: "j.smith", Created: day(12, 10, 10, 5), Expires: day(12, 10, 10, 35)}
	marchenko := user("a.marchenko")
	marchenko.DN = dnBlocked
	marchenko.Blocked, marchenko.OwnPassword, marchenko.TOTP, marchenko.LastLogin = true, true, true, ptr(day(12, 1, 16, 20))
	lee := user("s.lee")
	lee.Access, lee.OwnPassword, lee.LastLogin = core.AccessDisabled, true, ptr(day(11, 14, 11, 2))
	shevchenko := user("i.shevchenko")
	users := []core.User{smith, koval, bondar, marchenko, lee, shevchenko}
	names := []string{"Jane Smith", "Olena Koval", "Maria Bondar", "Alex Marchenko", "Sam Lee", "Iryna Shevchenko"}
	apps := [][]string{{"chat", "wiki"}, {"chat", "wiki", "crm"}, {"chat"}, {"wiki"}, {"chat", "crm"}, {"chat"}}
	for i := range users {
		users[i].Fields = []core.UserField{{Name: "displayName", Values: []string{names[i]}}, {Name: "mail", Values: []string{users[i].Account + "@example.org"}}}
		for _, a := range apps[i] {
			users[i].Apps = append(users[i].Apps, sampleUserApp(a))
		}
	}
	return core.UserPage{Users: users, Total: 1248,
		Counts: map[string]int{core.FilterAll: 1248, core.FilterBlocked: 7, core.FilterDisabled: 31, core.FilterNoPassword: 146, core.FilterLocked: 3}}
}

// sampleCard is the card of docs/ui/mockups/*/admin-user.html.
func sampleCard() core.UserCard {
	u := sampleUsers().Users[1]
	return core.UserCard{User: u, Checked: ptr(testNow.Add(-4 * time.Minute)),
		Locks: []core.Lock{{Target: core.TargetAccount, Key: "o.koval", Until: day(12, 10, 10, 46), Failures: 10, Source: "auto", Profile: "chat"}},
		History: []core.Event{
			{TS: day(9, 12, 9, 31).Format(time.RFC3339Nano), Event: "password_link_created", Account: "o.koval", Data: map[string]any{"by": "j.smith"}},
			{TS: day(9, 12, 9, 40).Format(time.RFC3339Nano), Event: "password_changed", Account: "o.koval"},
			{TS: day(12, 10, 10, 31).Format(time.RFC3339Nano), Event: "lock", Account: "o.koval", ClientIP: "198.51.100.7", Failures: ptr(10)},
		},
		SignIns: []core.Event{
			{TS: day(9, 12, 9, 38).Format(time.RFC3339Nano), Event: "web_login_ok", Account: "o.koval", ClientIP: "192.0.2.15", Data: map[string]any{"app": "portal"}},
			{TS: day(12, 10, 9, 5).Format(time.RFC3339Nano), Event: "bind_ok", Account: "o.koval", ClientIP: "192.0.2.15", Profile: "chat",
				Data: map[string]any{"count": 4.0, "last": day(12, 10, 9, 52).Format(time.RFC3339Nano)}},
			{TS: day(12, 10, 10, 30).Format(time.RFC3339Nano), Event: "bind_fail", Account: "o.koval", ClientIP: "198.51.100.7", Profile: "chat", Reason: "invalid_password"},
			{TS: day(12, 10, 10, 31).Format(time.RFC3339Nano), Event: "lock", Account: "o.koval", ClientIP: "198.51.100.7", Profile: "chat", Failures: ptr(10),
				Data: map[string]any{"scope": "app"}},
		},
		SignInsFrom: core.SourceHistory}
}

// sampleBlocks holds the block of the blocked sample account.
func sampleBlocks() []core.Block {
	return []core.Block{{Account: "a.marchenko", Key: "key-a.marchenko", DN: dnBlocked, Reason: "Left the company", By: "j.smith",
		Source: "panel", Created: day(12, 2, 14, 0)}}
}

// sampleSettings is a storage with the default values.
func sampleSettings() core.Settings {
	pol := core.Policy{MinLength: 15, MaxLength: 128, DenyUsername: true, History: 5}
	page := core.UserPageSettings{Generator: core.Generator{Kind: "words", Words: 5, Length: 20}, OrgName: "Example Org", SupportContacts: "help@example.org",
		Style: "plain", Color: "blue", Background: "soft", DirectoryPasswordName: "work", UsernameHint: core.HintSupport}
	return core.Settings{Mode: core.ModeVault, Editable: []string{core.GroupPortal, core.GroupPolicy, core.GroupGenerator, core.GroupLink, core.GroupPrivacy},
		Policy: &core.PolicySettings{Configured: pol, Effective: pol, Warnings: []string{}},
		Link:   core.LinkSettings{ConfiguredS: 1800, EffectiveS: 1800, MinS: 300, MaxS: 86400},
		Page:   &core.PageSettings{Configured: page, Effective: page}, Privacy: samplePrivacySettings()}
}

// samplePrivacySettings are the settings of personal data in the mockups;
// the core sends them only with the section.
func samplePrivacySettings() *core.PrivacySettings {
	terms := func() core.PrivacyTerms {
		return core.PrivacyTerms{ControllerName: "Example Org", ControllerAddress: "1 Example Street, Kyiv", Contact: "privacy@example.org", Days: map[string]int{
			"grace_days": 30, "anonymise_after_days": 1095, "copy_available_days": 7, "breach_log_days": 1095,
			"postpone_max_days": 30, "mass_guard": 20, "change_notice_days": 7, "signin_history_days": 90,
			"change_values_days": 90,
		}}
	}
	return &core.PrivacySettings{Configured: terms(), Effective: terms(), Stored: core.PrivacyOverride{Days: map[string]int{}},
		Ranges: []core.PrivacyRange{
			{Key: "grace_days", Min: 7, Max: 90}, {Key: "anonymise_after_days", Min: 90, Max: 3650}, {Key: "copy_available_days", Min: 1, Max: 30},
			{Key: "breach_log_days", Min: 365, Max: 3650}, {Key: "postpone_max_days", Min: 1, Max: 90}, {Key: "mass_guard", Min: 1, Max: 1000},
			{Key: "change_notice_days", Min: 1, Max: 90}, {Key: "signin_history_days", Min: 0, Max: 365},
			{Key: "change_values_days", Min: 0, Max: 3650},
		}}
}

// sampleOverview is the overview of docs/ui/mockups/*/admin-overview.html.
func sampleOverview() core.Overview {
	at := func(h, m int) string {
		return time.Date(2026, 12, 10, h, m, 0, 0, time.UTC).Format(time.RFC3339Nano)
	}
	return core.Overview{
		Mode: core.ModeVault, Version: "v0.0.0",
		Upstreams: []core.Upstream{{Name: "ad", Servers: []core.UpstreamServer{
			{URL: "ldaps://dc1.example.org:636", State: "up", LatencyMS: ptr(11.4), Since: ptr(testNow.Add(-48 * time.Hour))},
			{URL: "ldaps://dc2.example.org:636", State: "down", Since: ptr(time.Date(2026, 12, 10, 9, 41, 0, 0, time.UTC))},
		}}},
		Replicas: []core.Replica{{Profile: "chat", Synced: true, AgeS: 240, Entries: 1300, Source: "upstream"}},
		Store:    core.Store{Mode: core.ModeVault, Configured: true, State: "unlocked", Half2: "keyholder", Blocks: 7, Admins: 3},
		Blocks:   7, Locks: 8, LockAccounts: 3, LockAddresses: 5,
		Users: 1248, WithPassword: ptr(1102), GuardPercent: 20,
		Apps: []core.App{
			{Name: "chat", Listen: []string{":6636"}, Auth: "local", SecondFactor: "none", Transition: &core.Transition{Until: ptr(testNow.Add(30 * 24 * time.Hour)), Active: true, Editable: true, Later: true}, NoPassword: ptr(146), LoginsToday: 412},
			{Name: "wiki", Listen: []string{"0.0.0.0:6637"}, Auth: "local", SecondFactor: "totp", Transition: &core.Transition{Until: ptr(testNow.Add(-24 * time.Hour)), Editable: true, Later: true}, NoPassword: ptr(0), LoginsToday: 87},
			{Name: "crm", Listen: []string{"[::]:6638"}, Auth: "upstream", SecondFactor: "none", LoginsToday: 53},
		},
		Events: []core.Event{
			{TS: at(9, 41), Event: "upstream_down", Level: "medium", UpstreamServer: "ldaps://dc2.example.org:636"},
			{TS: at(10, 5), Event: "password_link_created", Level: "low", Account: "m.bondar", ClientIP: "192.0.2.15", Data: map[string]any{"by": "j.smith"}},
			{TS: at(10, 31), Event: "lock", Level: "medium", Account: "o.koval", ClientIP: "198.51.100.7", Failures: ptr(10)},
			{TS: at(10, 42), Event: "attack_start", Level: "high", Data: map[string]any{"kind": "spray", "ips": []any{"203.0.113.24"}, "accounts_count": float64(14)}},
		},
		Warnings: []core.SettingWarning{},
	}
}

// env is a panel behind the checks of web.Server, as in production.
type env struct {
	t    *testing.T
	core *fakeCore
	h    *Handler
	srv  http.Handler
	logs *strings.Builder
	// cookies is the cookie jar of the browser of the test.
	cookies map[string]string
	lang    string
	// now is the clock of the panel and of the log.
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
	now := func() time.Time { return e.now }
	h, err := New(Options{Core: e.core, Logger: log, Now: now, Version: testVersion, Origin: testOrigin})
	if err != nil {
		t.Fatal(err)
	}
	e.h = h
	srv, err := web.NewServer(web.Options{Config: testConfig(), App: h, Fail: h.Fail, Logger: log, Now: now, BodyLimits: BodyLimits, CSP: web.ConsoleContentSecurityPolicy})
	if err != nil {
		t.Fatal(err)
	}
	e.srv = srv.Handler()
	// The testing package keeps a cleanup that ran until every parallel
	// test has ended, so the cleanup drops its hold on the environment:
	// otherwise the templates of every environment stay in memory.
	ref := e
	t.Cleanup(func() {
		if n := ref.h.Renderer().Bundle().Missing(); n != 0 {
			t.Errorf("%d lookups of texts that no catalog has:\n%s", n, ref.logs.String())
		}
		ref = nil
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

// resp is an answer of the panel.
type resp struct {
	*httptest.ResponseRecorder
	body string
}

// do sends a request as the browser of the test and keeps its cookies.
func (e *env) do(method, target string, form url.Values) resp {
	e.t.Helper()
	if form == nil {
		return e.send(method, target, "", nil)
	}
	return e.send(method, target, "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
}

// send sends a request with a body of a type as the browser of the test
// and keeps its cookies; an empty type sends no body.
func (e *env) send(method, target, contentType string, body io.Reader) resp {
	e.t.Helper()
	r := httptest.NewRequestWithContext(context.Background(), method, testOrigin+target, body)
	r.RemoteAddr = "203.0.113.7:40000"
	r.Header.Set("User-Agent", "test-browser")
	if e.lang != "" {
		r.Header.Set("Accept-Language", e.lang)
	}
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
		// A browser sends the origin of the page with its form and says
		// where the form comes from.
		r.Header.Set("Origin", testOrigin)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	for name, value := range e.cookies {
		r.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	e.now = e.now.Add(e.step)
	e.still, e.last = e.still || e.now.Sub(e.last) < time.Minute, e.now
	w := httptest.NewRecorder()
	e.srv.ServeHTTP(w, r)
	webtest.CheckForbidden(e.t, "admin", r.URL.Path, w.Header())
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

func (e *env) get(target string) resp { return e.do(http.MethodGet, target, nil) }

// formToken loads a page and returns the hidden field of its forms.
func (e *env) formToken() string {
	e.t.Helper()
	e.get(pathSignIn)
	tok := e.cookies[cookieForm]
	if tok == "" {
		e.t.Fatal("the page set no form token")
	}
	return tok
}

// signIn signs the browser of the test in.
func (e *env) signIn() {
	e.t.Helper()
	r := e.do(http.MethodPost, pathSignIn, url.Values{"csrf": {e.formToken()}, "account": {core.KindDirectory},
		"username": {testUser}, "password": {testPassword}, "otp": {testCode}, "key": {testBrowserKey}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome {
		e.t.Fatalf("sign-in: %d %q\n%s", r.Code, r.Header().Get("Location"), r.body)
	}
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

// hiddenFields matches the hidden fields of the forms. Their values are
// random tokens and values sent back, never a text of the page: a short text
// such as "On" can occur in a token by chance.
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

// act sends a form of a signed-in administrator: its hidden field
// carries the token of the session.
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

// post sends a form with the form token of the browser.
func (e *env) post(target string, form url.Values) resp {
	e.t.Helper()
	if form == nil {
		form = url.Values{}
	}
	if _, ok := form["csrf"]; !ok {
		form.Set("csrf", e.cookies[cookieForm])
	}
	return e.do(http.MethodPost, target, form)
}

// Names of the cookies of the panel.
const (
	cookieSession = "__Host-aldap-admin-session"
	cookieCSRF    = "__Host-aldap-admin-csrf"
	cookieForm    = "__Host-aldap-admin-form"
)

func (f *fakeCore) Approvals(_ context.Context, who core.Caller) ([]core.Approval, error) {
	f.mu.Lock()
	out := slices.Clone(f.approvals)
	f.mu.Unlock()
	return out, f.read(who, "approvals")
}

func (f *fakeCore) CancelApproval(_ context.Context, who core.Caller, id string) error {
	if err := f.act(who, "approval-cancel "+id, core.RoleOperator, false); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	i := slices.IndexFunc(f.approvals, func(a core.Approval) bool { return a.ID == id })
	if i < 0 {
		return coreError(http.StatusNotFound, "not_found")
	}
	f.approvals = slices.Delete(f.approvals, i, i+1)
	return nil
}
