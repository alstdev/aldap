package webapi

// This file: the calls of the user page (SPEC §22): the sign-in in two
// steps, the first own password with a link or with the password of the
// directory in the transition period, the change of the password and the
// connection of 2FA. Without own passwords (server.mode = proxy) the page
// takes the password of the directory with a 2FA code and connects that
// 2FA (portaltotp.go);
// standalone adds the changes of the own entry (portaldir.go).

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"aldap/internal/api"
	"aldap/internal/browsers"
	"aldap/internal/directory"
	"aldap/internal/events"
	"aldap/internal/privacy"
	"aldap/internal/vault"
)

// Steps of a session of the user page. A session that is not signed in
// to the end opens only the calls of its step (SPEC §22.2).
const (
	// StepTOTP: the password was right and 2FA is connected; the session
	// waits for the code.
	StepTOTP = "totp"
	// StepSetPassword: the account signed in with the password of the
	// directory in the transition period; the session only sets the own
	// password.
	StepSetPassword = "set_password"
	// StepConnectApp: the account signed in with the password of the
	// directory while the window of [web.portal] self_enroll_until is
	// open; the session only connects 2FA (SPEC §35.4).
	StepConnectApp = "connect_app"
	// stepAny marks a call that every step may make.
	stepAny = "*"
)

// ReasonNoPassword is the web_login_fail reason of an account without an
// own password outside a transition period.
const ReasonNoPassword = "no_local_password"

// ReasonTOTPReplayed is the web_login_fail reason of a 2FA code that was
// used already, typed with the password of the directory.
const ReasonTOTPReplayed = "totp_replayed"

// ReasonTOTPNeighbor is the web_login_fail reason of the right 2FA code of
// the 30 seconds before or after (SPEC §43.2): it is not counted.
const ReasonTOTPNeighbor = "totp_neighbor"

// codeReason is the web_login_fail reason of a refused 2FA code.
func codeReason(err error) string {
	if errors.Is(err, ErrCodeNeighbor) {
		return ReasonTOTPNeighbor
	}
	return ReasonTOTPInvalid
}

// uncounted are the refusals of a sign-in to the page that are no failed
// attempt: a lock of the core (all applications or the directory, SPEC
// §38.1) is not one more failure of the page, and a code that could not be
// checked or belongs to the neighboring 30 seconds is none.
var uncounted = map[string]bool{ReasonBlocked: true, ReasonUnavailable: true, ReasonTOTPNeighbor: true}

// countsCode reports whether a refusal counts as a failed attempt.
func countsCode(err error) bool { return !errors.Is(err, ErrCodeNeighbor) }

// ReasonConsoleRole is the web_login_fail reason of the password of the
// directory typed by a person with a role in the console where such
// people sign in to the page with their own password only (SPEC §35.7).
const ReasonConsoleRole = "console_role"

// ReasonTOTPRequired is the web_login_fail reason of an account with a
// role in the console whose password was right but which has no 2FA
// connected with a link (SPEC §32.1): the page tells the person to ask an
// administrator for a link.
const ReasonTOTPRequired = "totp_required"

// ErrPassword reports a wrong current password of a signed-in user.
var ErrPassword = errors.New("webapi: the current password is not valid")

// Refusals of the return of access on the user page (SPEC §34.4).
var (
	// ErrRestoreByAdmin: only an operator or an administrator gives
	// access to this application back.
	ErrRestoreByAdmin = errors.New("webapi: access to this application is given back by IT")
	// ErrNoTOTP: the return of access needs a 2FA code and the account
	// has no 2FA connected.
	ErrNoTOTP = errors.New("webapi: a 2FA code is needed and 2FA is not connected")
)

// PortalInfo is what the user page shows before a session exists.
type PortalInfo struct {
	OrgName         string `json:"org_name"`
	SupportContacts string `json:"support_contacts"`
	// TermsURL is the address of the rules of use; empty = no link.
	TermsURL string `json:"terms_url"`
	// Policy is the password policy in force; Symbols lists the
	// characters require_symbol accepts.
	Policy vault.Policy `json:"policy"`
	// Words are the words of the organization a new password must not
	// contain, in lower case (SPEC §42.13); PortalWords are those of the
	// person.
	Words   []string `json:"words,omitempty"`
	Symbols string   `json:"symbols"`
	// BreachedCheck reports that new passwords are compared with a list
	// of breached ones.
	BreachedCheck bool `json:"breached_check"`
	// Generator holds the starting values of the password generator; its
	// length lies within the lengths of the policy.
	Generator vault.Generator `json:"generator"`
	// Transition reports a running transition period: an account without
	// an own password signs in with the password of the directory.
	Transition bool `json:"transition"`
	// Notice is the version of the data processing notice in force; 0
	// when none is published (the page has no link to it).
	Notice int `json:"notice"`
	// OwnPasswords: people have own passwords here (vault, standalone).
	// Without them the page only connects the 2FA of the passwords of the
	// directory (SPEC §35.5).
	OwnPasswords bool `json:"own_passwords"`
	// DirectoryCode: the page takes the password of the directory with a
	// 2FA code, so the name, the password and the code are typed on one
	// screen (SPEC §35.4). SelfEnroll: the window in which people connect
	// 2FA themselves is open.
	DirectoryCode bool `json:"directory_code"`
	SelfEnroll    bool `json:"self_enroll"`
	// Standalone: the accounts are those of the own directory. Subtitle
	// is the line under the name of the organization by language
	// ([web.portal] subtitle); without one the page writes its own
	// (SPEC §32.7).
	Standalone bool              `json:"standalone"`
	Subtitle   map[string]string `json:"subtitle,omitempty"`
	// Style, Color and Background are the look of the page (SPEC §40.3).
	Style      string `json:"style"`
	Color      string `json:"color"`
	Background string `json:"background"`
	// DirectoryPassword is what people call the password of the directory
	// (config.PortalPasswordNames, SPEC §40.4); absent where there is none
	// (standalone).
	DirectoryPassword string `json:"directory_password,omitempty"`
	// UsernameHint is the hint under the user name
	// (config.PortalUsernameHints, SPEC §40.5), UsernameHintText its text by
	// language with config.UsernameHintCustom only.
	UsernameHint     string            `json:"username_hint"`
	UsernameHintText map[string]string `json:"username_hint_text,omitempty"`
	// Install offers a signed-in person to install the page as an
	// application (SPEC §41.5).
	Install bool `json:"install"`
	// BrowserDays is how long a browser without sign-ins is kept as a
	// trusted one (SPEC §39.2); 0 where no browser is recorded.
	BrowserDays int `json:"browser_days,omitempty"`
}

// PortalUser is a user of the page.
type PortalUser struct {
	// Key identifies the account across its names.
	Key string
	// Name is the account name for the page and the audit.
	Name string
}

// UserCredentials are what a person typed to sign in to the user page.
type UserCredentials struct {
	Name     string
	Password string
	// Code is the 2FA code typed with the password; "" = none.
	Code string
	// Addr is the address of the person's browser; the zero address when
	// only the one of a proxy is known.
	Addr netip.Addr
}

// UserSignIn is the outcome of the first step of a sign-in.
type UserSignIn struct {
	User PortalUser
	// Reason is the web_login_fail reason of a refusal ("" = accepted).
	Reason string
	// Checked reports that a password check ran; its duration becomes the
	// least time a refusal takes.
	Checked bool
	// Step is what the session waits for: "" (signed in), StepTOTP,
	// StepSetPassword or StepConnectApp.
	Step string
	// DirectoryPassword: the password of the directory and a 2FA code
	// opened the session; it has no calls of own passwords (SPEC §35.4),
	// except while the page takes that password from everyone
	// (PortalDirectoryPage).
	DirectoryPassword bool
	// Coded: the 2FA code was checked together with the password.
	Coded bool
	// Required marks a password that must be changed (SPEC §26.3): the
	// session sets a new one before anything else, after the code when
	// 2FA is connected.
	Required bool
	// Expired marks a Required password whose age ended (SPEC §31.9).
	Expired bool
	// Cause is why a Required password must be changed (CauseExpired,
	// CauseAdmin, CauseBreached, CauseSeparator; SPEC §31.9); "" for a password that
	// breaks the policy (SPEC §26.3). Expired implies CauseExpired.
	Cause string
	// Then is the step after StepTOTP: StepSetPassword for the first own
	// password of an account with a role in the console (SPEC §32.1);
	// "" otherwise.
	Then string
	// Console: the account had a role in the console when the sign-in
	// began (PortalConsoleRole).
	Console bool
}

// PortalAccount is what the account screen shows.
type PortalAccount struct {
	Account string `json:"account"`
	// Access is the access state in the directory (api.User.Access).
	Access string `json:"access"`
	// Words are the words of the person a new password must not contain
	// (Portal.PortalWords).
	Words []string `json:"words,omitempty"`
	// Sessions are the sessions of the page the person has open (SPEC
	// §42.14).
	Sessions []OpenSession `json:"sessions,omitempty"`
	// Expires is when the account expires in the directory, if it does.
	Expires *time.Time `json:"expires,omitempty"`
	// PasswordSet is when the own password was set.
	PasswordSet *time.Time `json:"password_set,omitempty"`
	// PasswordExpires is when the age of the own password ends and
	// PasswordAge its state (ok, expiring, expired); both absent without
	// a limit (SPEC §31.9).
	PasswordExpires *time.Time `json:"password_expires,omitempty"`
	PasswordAge     string     `json:"password_age,omitempty"`
	// PasswordBreached: the own password was found in the list of
	// breached passwords at a sign-in; the page asks for a new one (SPEC
	// §31.9).
	PasswordBreached bool `json:"password_breached,omitempty"`
	// TOTP reports connected 2FA, TOTPOrigin how it was connected: link
	// (with a link from an administrator) or self.
	TOTP       bool   `json:"totp"`
	TOTPOrigin string `json:"totp_origin,omitempty"`
	// DirectoryPassword: the person signed in with the password of the
	// directory; there is no own password to show or change.
	DirectoryPassword bool `json:"directory_password"`
	// CreatePassword: the page offers to create an own password; nothing
	// waits for it (SPEC §35.7).
	CreatePassword bool `json:"create_password,omitempty"`
	// Console reports an account with a role in the console: its 2FA is
	// connected only with a link from an administrator (SPEC §32.1).
	Console bool `json:"console"`
	// Merged asks to show that the 2FA of the console and of this page
	// became one, until the person closes the notice.
	Merged bool `json:"merged"`
	// Directory is the own entry in server.mode = standalone; absent
	// elsewhere.
	Directory *PortalDirectory `json:"directory,omitempty"`
	// Privacy holds the data requests and the changes of the data of the
	// person, where the session opens the personal data section.
	Privacy *PortalPrivacy `json:"privacy,omitempty"`
	// AppPasswords are the applications of the person that take a
	// password of their own (SPEC §31.4).
	AppPasswords []PortalAppPassword `json:"app_passwords,omitempty"`
	// Locks are the active locks of the account after wrong passwords or
	// set by an administrator: where each applies and until when, never
	// the addresses, the number of attempts or the reason (SPEC §38.3).
	Locks []PortalLock `json:"locks,omitempty"`
	// Inactivity is the lock for inactivity of the account and of its
	// access to applications (SPEC §34.3): set or coming, with the date
	// and who gives access back.
	Inactivity []PortalInactive `json:"inactivity,omitempty"`
	// Approvals is how many requests to confirm a sign-in wait; absent
	// when no application of the person asks for approval (SPEC §36.3).
	Approvals *int `json:"approvals,omitempty"`
	// ApprovalsAhead are the titles of the applications the person opens
	// sign-in to ahead (SPEC §36.5).
	ApprovalsAhead []string `json:"approvals_ahead,omitempty"`
	// Systems are the trusted systems that show the person the requests to
	// confirm sign-ins, or that the person may connect for it (SPEC
	// §36.7).
	Systems []PortalSystem `json:"systems,omitempty"`
}

// PortalInactive is a lock for inactivity as the person sees it: Profile
// (named Title) is empty for the whole account; Locked tells a lock set,
// else the lock comes at Date. Restore is who gives access to the
// application back: self (the person with a 2FA code) or admin.
type PortalInactive struct {
	Profile string    `json:"profile,omitempty"`
	Title   string    `json:"title,omitempty"`
	Locked  bool      `json:"locked"`
	Date    time.Time `json:"date"`
	Restore string    `json:"restore,omitempty"`
}

// PortalLock is a lock of the account as the person sees it.
type PortalLock struct {
	// Scope is ScopeApp (the application Profile, named Title), ScopeAll
	// or ScopeDirectory.
	Scope   string    `json:"scope"`
	Profile string    `json:"profile,omitempty"`
	Title   string    `json:"title,omitempty"`
	Until   time.Time `json:"until"`
}

// Portal is what the daemon provides for the user page. It follows the
// running configuration. Besides ErrRefused, ErrPassword, ErrCode and a
// *vault.PolicyError its errors wrap the sentinels of internal/api.
type Portal interface {
	PortalInfo() (PortalInfo, error)
	// PortalName returns the account name and the account key of the one
	// user a typed name denotes, whatever its spelling; "" when it denotes
	// none.
	PortalName(name string) (account, key string)
	// PortalSignIn checks the name and the password. Every refusal after
	// the lookup costs one password check, so the time tells neither
	// whether the account exists nor its state (SPEC §22.2). An error
	// means the check could not be made. A code typed with the password of
	// the directory is checked before the directory is asked; one typed
	// with an own password is left to PortalCode (Step is StepTOTP).
	PortalSignIn(ctx context.Context, in UserCredentials) (UserSignIn, error)
	// PortalDirectoryPage reports whether the page takes the password of
	// the directory with a 2FA code from every person without an own
	// password ([web.portal] password = "directory", SPEC §35.7).
	PortalDirectoryPage() bool
	// PortalDirectoryTime is how long the directory takes to check a
	// password typed on the page at most, as a rule, now; 0 while the page
	// asks no directory. Every refusal of the page takes at least as long.
	PortalDirectoryTime() time.Duration
	// PortalCode checks a 2FA code of the account: nil, ErrCode,
	// ErrCodeNeighbor, or another error when it could not be checked.
	PortalCode(key, code string) error
	// PortalAccess reports whether the account may use the page now: it
	// is in a profile whose people use it, has access in the directory and
	// is not blocked here. A session opened with the password of the
	// directory also needs that this password still opens the page: 2FA
	// is connected and no own password was set.
	PortalAccess(key string, directoryPassword bool) bool
	// PortalConsoleRole reports whether the account has a role in the
	// console now. Such an account signs in to the page under stricter
	// rules, so a session opened before the role ends (SPEC §36.6).
	PortalConsoleRole(key string) bool
	PortalAccount(key string) (PortalAccount, error)
	// PortalWords are the words of the domains of the UPN and the mail of
	// the person a new password must not contain, besides PortalInfo.Words
	// (SPEC §42.13): only the person is told them.
	PortalWords(key string) []string
	// PortalLinkCheck checks the name and the code of a password link
	// without using it up and tells whether the new password needs a 2FA
	// code (an account with a role in the console and 2FA, SPEC §32.1);
	// ErrRefused for every wrong pair.
	PortalLinkCheck(ctx context.Context, name, link string) (bool, error)
	// PortalLinkPassword sets the own password with a link and returns
	// the key of the account; ErrRefused, ErrCode or a *vault.PolicyError
	// otherwise (the link stays valid after a refused password). The code
	// is used up only for a password that is accepted.
	PortalLinkPassword(ctx context.Context, name, link, password, code string) (string, error)
	// PortalTOTPLinkCheck checks the name and the code of a link for
	// connecting 2FA (SPEC §35.4) without using it up; ErrRefused for
	// every wrong pair and for an account that connects 2FA another way.
	PortalTOTPLinkCheck(ctx context.Context, name, link string) error
	// PortalTOTPLinkStart checks the password of the directory with one
	// bind after a right pair and returns a new 2FA secret to confirm:
	// ErrRefused, ErrPassword, ErrLocked or ErrDirectoryDown otherwise.
	// The password is kept nowhere.
	PortalTOTPLinkStart(ctx context.Context, name, link, password string) (Enrolment, error)
	// PortalTOTPLinkConfirm connects the secret of PortalTOTPLinkStart
	// with its first code, uses the link up and returns the key of the
	// account; ErrStep without a secret that waits, ErrCode for a wrong
	// code (the link stays valid).
	PortalTOTPLinkConfirm(ctx context.Context, name, link, code string) (string, error)
	// PortalEnrolStart returns a new 2FA secret for an account that
	// signed in with the password of the directory in the window of
	// [web.portal] self_enroll_until; ErrRefused once the window closed,
	// addr is outside its networks or the account connects 2FA another way.
	PortalEnrolStart(key string, addr netip.Addr) (Enrolment, error)
	// PortalEnrolConfirm connects the secret of PortalEnrolStart with its
	// first code: ErrRefused as there, ErrCode for a wrong code,
	// api.ErrNotFound without a secret that waits.
	PortalEnrolConfirm(key, code string, addr netip.Addr) error
	// PortalSetPassword sets the first own password of an account that
	// signed in with the password of the directory; ErrRefused when the
	// step is not open any more (a password exists, the period ended).
	// That password, current, is typed again: ErrPassword for a wrong one,
	// and a new one equal to it breaks a rule. current is not looked at
	// for a password that must be changed.
	PortalSetPassword(ctx context.Context, key, current, password string) error
	// PortalChangePassword changes the own password: ErrPassword for a
	// wrong current one, ErrCode for a wrong 2FA code of an account with
	// 2FA. The code is used up only for a password that is accepted.
	PortalChangePassword(ctx context.Context, key, current, code, password string) error
	// PortalTOTPStart returns a new 2FA secret to confirm; api.ErrExists
	// when 2FA is connected already.
	PortalTOTPStart(key string) (Enrolment, error)
	// PortalTOTPConfirm connects the secret of PortalTOTPStart once the
	// current password and a code confirm it.
	PortalTOTPConfirm(ctx context.Context, key, password, code string) error
	// PortalCloseMerged closes the notice of PortalAccount.Merged.
	PortalCloseMerged(key string) error
	// PortalKeys adds or removes an own SSH key once the current password
	// and, with 2FA, a code confirm it: ErrPassword and ErrCode as in
	// PortalChangePassword; api.ErrNotFound outside server.mode =
	// standalone or without [directory.posix] self_service_keys; the
	// errors of the own directory for a refused change. The code is used
	// up only for a change that is stored.
	PortalKeys(ctx context.Context, key, password, code string, ch directory.KeyChange) error
	// PortalDetails changes the custom fields the person changes (SPEC
	// §25.5), confirmed as PortalKeys; any other field is refused as
	// invalid.
	PortalDetails(ctx context.Context, key, password, code string, fields map[string][]string, version *int64) error
	PortalAppPasswords
	PortalApprover
	PortalConfirmer
	PortalSystems
	// PortalRestoreAccess gives the access of the signed-in person to the
	// application profile back after a lock for inactivity, with a code
	// of 2FA (SPEC §34.4): ErrRestoreByAdmin, ErrNoTOTP, ErrCode, or
	// api.ErrNotFound when it is not locked.
	PortalRestoreAccess(ctx context.Context, key, profile, code string) error
}

// PortalLoginRequest is the first step of the sign-in form.
type PortalLoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	// Code is the 2FA code of a form that asks for it with the password
	// (PortalInfo.DirectoryCode); empty = none.
	Code string `json:"code,omitempty"`
	// Key is the public half of the key the browser created for the
	// session (SPEC §36.6); empty for a browser without scripts, whose
	// session makes no action that acts as a second factor.
	Key string `json:"key,omitempty"`
}

// PortalSession describes a session of the page without its secrets.
type PortalSession struct {
	Account string `json:"account"`
	// Step is what the session waits for: "" (signed in), totp,
	// set_password, connect_app or notice.
	Step string `json:"step"`
	// Required marks a set_password step of a password that must be
	// changed, not of a first own password.
	Required bool `json:"required,omitempty"`
	// Expired marks a required password whose age ended (SPEC §31.9).
	Expired bool `json:"expired,omitempty"`
	// Cause is why a required password must be changed: expired, admin
	// (asked by an administrator) or breached (found in the list of
	// breached passwords); absent for one that breaks the policy.
	Cause string `json:"cause,omitempty"`
	// DirectoryPassword marks a session opened with the password of the
	// directory and a 2FA code: unless WholePage is set the calls of own
	// passwords answer 404.
	DirectoryPassword bool `json:"directory_password,omitempty"`
	// WholePage: the session opens every section of the page; false for
	// the password of the directory where the page takes it only from the
	// people of applications that ask for a code before it (SPEC §35.4).
	WholePage bool `json:"whole_page,omitempty"`
	// PersonalData: the session makes the calls of the personal data
	// section (requests and copies of data).
	PersonalData bool `json:"personal_data,omitempty"`
	// Words are the words of the person a new password must not contain
	// (Portal.PortalWords), in the step set_password.
	Words []string `json:"words,omitempty"`
	// Expires is when the session ends if no further call is made.
	Expires time.Time `json:"expires"`
	// Trusted: the key of the session is that of a trusted browser (SPEC
	// §39.2).
	Trusted *TrustedBrowser `json:"trusted,omitempty"`
}

// PortalExtended is the answer to the call that extends a session:
// NewSession is the identifier that replaces the one of the call, absent
// when the call came with a replaced identifier or several newer ones are
// on their way. The CSRF token does not change.
type PortalExtended struct {
	PortalSession
	NewSession string `json:"new_session,omitempty"`
}

// PortalLogin is the answer to a step of the sign-in: the only place the
// session identifier and its CSRF token appear.
type PortalLogin struct {
	Session string `json:"session"`
	CSRF    string `json:"csrf"`
	PortalSession
}

// CodeRequest carries a 2FA code.
type CodeRequest struct {
	Code string `json:"code"`
}

// LinkCheckRequest is the first screen of setting a password with a link.
type LinkCheckRequest struct {
	Username string `json:"username"`
	Link     string `json:"link"`
}

// LinkPasswordRequest sets the own password with a link; Code is needed
// when the check of the link asks for one.
type LinkPasswordRequest struct {
	Username string `json:"username"`
	Link     string `json:"link"`
	Password string `json:"password"`
	Code     string `json:"code,omitempty"`
}

// TOTPLinkStartRequest takes the password of the directory for a link for
// connecting 2FA.
type TOTPLinkStartRequest struct {
	Username string `json:"username"`
	Link     string `json:"link"`
	Password string `json:"password"`
}

// TOTPLinkConfirmRequest confirms the 2FA secret of such a link.
type TOTPLinkConfirmRequest struct {
	Username string `json:"username"`
	Link     string `json:"link"`
	Code     string `json:"code"`
}

// SetPasswordRequest sets the first own password, or a new one for a
// password that must be changed. Current is the password of the directory
// the person signed in with, for the first own password only.
type SetPasswordRequest struct {
	Current  string `json:"current,omitempty"`
	Password string `json:"password"`
}

// ChangePasswordRequest changes the own password; Code is needed when
// 2FA is connected.
type ChangePasswordRequest struct {
	Current  string `json:"current"`
	Code     string `json:"code"`
	Password string `json:"password"`
}

// TOTPConfirmRequest confirms a new 2FA secret.
type TOTPConfirmRequest struct {
	Password string `json:"password"`
	Code     string `json:"code"`
}

// PolicyRefusal is the answer to a new password the policy refuses: the
// error body with the rules that are broken.
type PolicyRefusal struct {
	Error string       `json:"error"`
	Code  string       `json:"code"`
	Rules []vault.Rule `json:"rules"`
	// Words are the words of the organization found in the password.
	Words []string `json:"words,omitempty"`
}

// portal returns the Portal or writes the refusal.
func (s *Server) portal(w http.ResponseWriter) (Portal, bool) {
	if s.o.Portal == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "the user page is not available")
		return nil, false
	}
	return s.o.Portal, true
}

// writePolicy answers a new password the policy refuses. The rules are
// names of the policy, and the words of the organization go to the person
// who typed them; nothing else of the password is repeated.
func writePolicy(w http.ResponseWriter, pe *vault.PolicyError) {
	writeJSONStatus(w, http.StatusBadRequest, PolicyRefusal{Error: "the password does not meet the policy", Code: "policy", Rules: pe.Rules, Words: pe.Words})
}

// bounded returns a password of an accepted size; a longer one becomes
// empty, which no check accepts.
func bounded(password string) string {
	if len(password) > maxPasswordBytes {
		return ""
	}
	return password
}

// personalData reports whether a session of the user page makes the calls
// of the personal data section: where people have own passwords the
// password of the directory opens the state of the 2FA alone (SPEC §35.4),
// unless the page takes it from everyone (SPEC §35.7).
func (s *Server) personalData(sess *session) bool {
	return s.section() != nil && (!s.ownPasswords() || s.wholePage(sess))
}

// wholePage reports whether a session opens every section of the user
// page: an own password opened it, or the page takes the password of the
// directory from everyone (SPEC §35.7).
func (s *Server) wholePage(sess *session) bool {
	return !sess.dirPassword || s.o.Portal != nil && s.o.Portal.PortalDirectoryPage()
}

func (s *Server) portalSession(sess *session) PortalSession {
	required := sess.required && sess.step == StepSetPassword
	out := PortalSession{Account: sess.account, Step: sess.step, Required: required, DirectoryPassword: sess.dirPassword,
		WholePage: s.wholePage(sess), PersonalData: s.personalData(sess), Expires: s.sessions.expiry(sess).UTC(), Trusted: trustedBrowser(sess)}
	if required {
		out.Cause = sess.cause
		out.Expired = sess.cause == CauseExpired
	}
	if sess.step == StepSetPassword && s.o.Portal != nil {
		out.Words = s.o.Portal.PortalWords(sess.key)
	}
	return out
}

// endAccount ends every web session of a directory account, in the page
// and in the panel: after its password was set or changed (SPEC §18.6).
func (s *Server) endAccount(key string) {
	s.sessions.endAccount(key)
}

// EndAccount ends every web session of a directory account, in the page
// and in the panel: after its password changed outside the web API, over
// LDAP (SPEC §26.4).
func (s *Server) EndAccount(key string) {
	s.endAccount(key)
}

// ForgetAccount ends the web sessions of an account and drops its
// sign-in counters under each of its names, as typed and as counted for
// an account of the directory: the secrets of an account that lost its
// access are deleted after privacy.grace_days (SPEC §27.5). It returns
// how many counters it dropped.
func (s *Server) ForgetAccount(key string, names ...string) int {
	all := make([]string, 0, 4*len(names))
	for _, n := range names {
		all = append(all, n)
		if key != "" {
			n = accountCounter(n, key)
			all = append(all, n, n+placeBrowser, n+placeNetwork)
		}
	}
	if key != "" {
		s.endAccount(key)
		s.networks.forget(key)
	}
	return s.counters.forgetAccount(all...)
}

// userEvent reports a refused check of a user of the page.
func (s *Server) userEvent(c *call, account, reason string) {
	s.o.Events.Emit(events.Event{Event: events.WebLoginFail, Level: events.LevelMedium, ClientIP: c.ip, Account: cleanName(account), Reason: reason,
		Data: map[string]any{"app": c.app, "kind": KindUser}})
}

func (s *Server) handlePortalInfo(w http.ResponseWriter, _ *http.Request, _ *call) {
	p, ok := s.portal(w)
	if !ok {
		return
	}
	info, err := p.PortalInfo()
	if err != nil {
		s.panelError(w, err)
		return
	}
	if p := s.section(); p != nil {
		switch v, err := p.NoticeVersion(); {
		case err == nil:
			info.Notice = v.N
		case !errors.Is(err, privacy.ErrNoNotice):
			s.log.Warn("the notice could not be read", "err", err)
		}
	}
	info.BrowserDays = s.learnDays(browsers.PlacePortal)
	writeJSON(w, info)
}

// handlePortalLogin is the first step of the sign-in: the name and the
// password. The answer to every refusal is the same and takes as long as
// a password check (SPEC §22.2).
func (s *Server) handlePortalLogin(w http.ResponseWriter, r *http.Request, c *call) {
	var req PortalLoginRequest
	pub, keyID, ok := s.portalKey(w, r, c, &req)
	if !ok {
		return
	}
	started := time.Now()
	now := s.o.Now()
	name, end := "", func() {}
	fail := func(reason string, counted bool) {
		if counted {
			s.countFailure(c, name, now)
		}
		end() // counted: the padding below no longer holds the attempt
		s.userEvent(c, req.Username, reason)
		s.pad(r.Context(), started, max(s.userFloor.usual(), s.portalDirectoryTime()))
		if reason == ReasonServiceRefused {
			refuseStopped(w)
			return
		}
		refuseLogin(w)
	}
	// A locked address is refused before the name is looked up, so its
	// requests stay cheap.
	if s.counters.blocked(c.app, c.ip, "", c.st.lim, now) {
		fail(ReasonBlocked, false)
		return
	}
	name = s.userCounter(c, req.Username, keyID)
	var allowed bool
	end, allowed = s.counters.begin(c.app, c.ip, name, c.st.lim, now)
	defer end()
	if !allowed {
		fail(ReasonBlocked, false)
		return
	}
	if s.o.Portal == nil {
		fail(ReasonUnavailable, true)
		return
	}
	mark := s.sessions.mark()
	res, err := s.o.Portal.PortalSignIn(r.Context(), UserCredentials{Name: strings.TrimSpace(req.Username), Password: bounded(req.Password), Code: req.Code, Addr: c.person()})
	if res.Checked {
		s.userFloor.took(time.Since(started))
	}
	if errors.Is(err, api.ErrServiceRefused) {
		// The same for every name: checked before the name is looked up.
		fail(ReasonServiceRefused, false)
		return
	}
	if err != nil {
		// The store or the directory is not available: not counted against
		// the account, answered like any refusal.
		s.log.Warn("sign-in of a user not checked", "err", err)
		fail(ReasonUnavailable, false)
		return
	}
	if res.Reason == ReasonTOTPRequired {
		// The password was right: not a failure of the account, and the
		// person learns what to do. Nothing opens without the 2FA.
		end()
		s.userEvent(c, req.Username, res.Reason)
		writeError(w, http.StatusForbidden, ReasonTOTPRequired, "an authenticator app connected with a link from an administrator is needed")
		return
	}
	s.codeAtOnce(&res, req.Code)
	if res.Reason != "" || res.User.Key == "" {
		if res.Reason == "" {
			res.Reason = ReasonInvalid
		}
		fail(res.Reason, !uncounted[res.Reason])
		return
	}
	sess := &session{app: c.app, kind: KindUser, account: res.User.Name, key: res.User.Key, ip: c.ip, agent: c.agent, step: res.Step, dirPassword: res.DirectoryPassword,
		required: res.Required, cause: causeOf(res.Expired, res.Cause), then: res.Then, pub: pub, keyID: keyID, bound: boundOf(c.addr), coded: res.Coded, console: res.Console}
	if sess.step != StepTOTP {
		// With 2FA the notice comes after the code.
		if err := s.withNotice(sess); err != nil {
			s.log.Warn("sign-in of a user not checked: the notice could not be read", "err", err)
			fail(ReasonUnavailable, false)
			return
		}
	}
	id, csrf, err := s.sessions.createSince(sess, now, mark)
	if errors.Is(err, errStale) {
		// The password changed while this one was being checked.
		fail(ReasonInvalid, false)
		return
	}
	if err != nil {
		s.log.Error("web session not created", "err", err)
		w.Header().Set("Retry-After", "1")
		writeError(w, http.StatusServiceUnavailable, "busy", "too many sessions, try again")
		return
	}
	if sess.step != StepTOTP {
		// With 2FA the sign-in is complete only after the code.
		s.signedIn(c, sess, name)
	}
	writeJSON(w, PortalLogin{Session: id, CSRF: csrf, PortalSession: s.portalSession(sess)})
}

// codeAtOnce checks a 2FA code typed together with a right own password:
// the sign-in is refused, with the same answer as for a wrong password,
// or goes on to the step after the code, with Coded set.
func (s *Server) codeAtOnce(res *UserSignIn, code string) {
	if res.Reason != "" || res.User.Key == "" || res.Step != StepTOTP || code == "" {
		return
	}
	switch err := s.o.Portal.PortalCode(res.User.Key, code); {
	case errors.Is(err, ErrCode):
		res.Reason = codeReason(err)
	case err != nil:
		s.log.Warn("2FA code of a user not checked", "err", err)
		res.Reason = ReasonUnavailable
	default:
		res.Step, res.Coded = afterCode(res.Required, res.Then), true
	}
}

// afterCode is the step a sign-in waits for once its 2FA code was right.
// A password that must be changed, or the first own password of an
// account with a role in the console, is set before anything else (SPEC
// §26.3, §32.1), once the notice is read (SPEC §27.2).
func afterCode(required bool, then string) string {
	if required || then == StepSetPassword {
		return StepSetPassword
	}
	return ""
}

// signedIn records a complete sign-in of a user.
func (s *Server) signedIn(c *call, sess *session, name string) {
	s.counters.succeed(c.app, name)
	s.learnNetwork(c, sess.key)
	s.o.Events.Emit(events.Event{Event: events.WebLoginOK, Level: events.LevelLow, ClientIP: c.ip, Account: sess.account, Key: sess.personKey(),
		Data: map[string]any{"app": c.app, "kind": KindUser}})
	s.touch(sess, false)
	s.learnBrowser(c, sess, browsers.PlacePortal)
}

// handlePortalCode is the second step of the sign-in: the 2FA code. The
// session of the first step ends and a new one is issued, so an
// identifier seen before the code never opens the account. A wrong code
// counts like a wrong password; once the account is locked its sessions
// end.
func (s *Server) handlePortalCode(w http.ResponseWriter, r *http.Request, c *call) {
	var req CodeRequest
	if !decode(w, r, &req) {
		return
	}
	now := s.o.Now()
	name := s.personCounter(c)
	refused := ErrCode
	end, allowed := s.counters.begin(c.app, c.ip, name, c.st.lim, now)
	defer end()
	if allowed && s.o.Portal != nil {
		if refused = s.o.Portal.PortalCode(c.sess.key, req.Code); refused != nil && !errors.Is(refused, ErrCode) {
			s.log.Warn("2FA code of a user not checked", "err", refused)
		}
	}
	if refused != nil {
		reason := codeReason(refused)
		if !allowed {
			reason = ReasonBlocked // the code was not looked at
		}
		s.userEvent(c, c.sess.account, reason)
		if countsCode(refused) {
			s.countUser(c, name, now)
		}
		writeError(w, http.StatusForbidden, "invalid_code", "the code was not accepted")
		return
	}
	next := &session{app: c.app, kind: KindUser, account: c.sess.account, key: c.sess.key, ip: c.ip, agent: c.agent, required: c.sess.required, cause: c.sess.cause,
		step: afterCode(c.sess.required, c.sess.then), pub: c.sess.pub, keyID: c.sess.keyID, bound: c.sess.bound, coded: true, console: c.sess.console}
	if err := s.withNotice(next); err != nil {
		s.log.Warn("the notice could not be read", "err", err)
		w.Header().Set("Retry-After", "1")
		writeError(w, http.StatusServiceUnavailable, "unavailable", "try again")
		return
	}
	id, csrf, err := s.sessions.replace(c.sid, next, now)
	if errors.Is(err, errStale) {
		// The first step ended meanwhile: the password changed.
		writeError(w, http.StatusUnauthorized, "session_required", "sign in again")
		return
	}
	if err != nil {
		s.log.Error("web session not created", "err", err)
		w.Header().Set("Retry-After", "1")
		writeError(w, http.StatusServiceUnavailable, "busy", "too many sessions, try again")
		return
	}
	s.signedIn(c, next, name)
	writeJSON(w, PortalLogin{Session: id, CSRF: csrf, PortalSession: s.portalSession(next)})
}

// countUser counts a failed check inside a session; a lock of the
// account ends its sessions of the page, so a stolen session cannot keep
// guessing.
func (s *Server) countUser(c *call, name string, now time.Time) {
	for _, b := range s.countFailure(c, name, now) {
		if b.Target == TargetAccount {
			s.EndSessions(c.app, c.sess.key)
		}
	}
}

// handlePortalSession describes the session, extends it and gives it a new
// identifier (SPEC §36.6). A replaced identifier inside its 30 seconds
// only describes it.
func (s *Server) handlePortalSession(w http.ResponseWriter, _ *http.Request, c *call) {
	id := ""
	if !c.grace {
		var err error
		if id, err = s.sessions.renew(c.sid, s.o.Now()); err != nil {
			s.log.Error("the identifier of a session was not replaced", "err", err)
			w.Header().Set("Retry-After", "1")
			writeError(w, http.StatusServiceUnavailable, "unavailable", "try again")
			return
		}
	}
	writeJSON(w, PortalExtended{PortalSession: s.portalSession(c.sess), NewSession: id})
}

func (s *Server) handlePortalAccount(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.portal(w)
	if !ok {
		return
	}
	out, err := p.PortalAccount(c.sess.key)
	if err != nil {
		s.panelError(w, err)
		return
	}
	out.DirectoryPassword, out.Words, out.Sessions = c.sess.dirPassword, p.PortalWords(c.sess.key), s.ownSessions(c)
	if err := homeApprovals(p, c.sess, &out); err != nil {
		s.panelError(w, err)
		return
	}
	if p := s.section(); p != nil && s.personalData(c.sess) {
		priv, err := p.PortalPrivacy(r.Context(), c.sess.key)
		if err != nil {
			s.privacyError(w, err)
			return
		}
		out.Privacy = &priv
	}
	writeJSON(w, out)
}

// handlePortalLinkCheck checks the name and the code of a link and tells
// whether the person reads the notice before the new password.
func (s *Server) handlePortalLinkCheck(w http.ResponseWriter, r *http.Request, c *call) {
	var req LinkCheckRequest
	if !decode(w, r, &req) {
		return
	}
	var out LinkCheck
	_, ok := s.linkStep(w, c, KindUser, s.o.Portal != nil, req.Username, s.linkCounter(c), func() (err error) {
		name := strings.TrimSpace(req.Username)
		if out.Code, err = s.o.Portal.PortalLinkCheck(r.Context(), name, req.Link); err != nil {
			return err
		}
		_, key := s.o.Portal.PortalName(name)
		out.Words = s.o.Portal.PortalWords(key)
		out.Notice, err = s.noticePending(key)
		return err
	})
	if ok {
		writeJSON(w, out)
	}
}

// handlePortalLinkPassword sets the own password with a link. Every web
// session of the account ends: the next sign-in uses the new password.
func (s *Server) handlePortalLinkPassword(w http.ResponseWriter, r *http.Request, c *call) {
	var req LinkPasswordRequest
	if !decode(w, r, &req) {
		return
	}
	key := ""
	name, ok := s.linkStep(w, c, KindUser, s.o.Portal != nil, req.Username, s.linkCounter(c), func() (err error) {
		typed := strings.TrimSpace(req.Username)
		if s.section() != nil {
			// The notice is read before the new password (SPEC §27.2); the
			// link is checked first, so the answer tells nothing about a
			// name without the right code.
			if _, err = s.o.Portal.PortalLinkCheck(r.Context(), typed, req.Link); err != nil {
				return err
			}
			_, k := s.o.Portal.PortalName(typed)
			switch n, err := s.noticePending(k); {
			case err != nil:
				return err
			case n > 0:
				return ErrNoticeRequired
			}
		}
		key, err = s.o.Portal.PortalLinkPassword(r.Context(), typed, req.Link, req.Password, req.Code)
		return err
	})
	if ok {
		s.counters.succeed(c.app, name)
		s.learnNetwork(c, key)
		s.endAccount(key)
		w.WriteHeader(http.StatusNoContent)
	}
}

// handlePortalSetPassword sets the first own password of an account that
// signed in with the password of the directory. The session ends either
// way the step closes: the person signs in again (SPEC §22.2).
func (s *Server) handlePortalSetPassword(w http.ResponseWriter, r *http.Request, c *call) {
	var req SetPasswordRequest
	if !decode(w, r, &req) {
		return
	}
	if !atSignIn(w, c) {
		return
	}
	ok := s.userStep(w, c, true, func(p Portal) error {
		return p.PortalSetPassword(r.Context(), c.sess.key, bounded(req.Current), req.Password)
	})
	if ok {
		s.endAccount(c.sess.key)
		w.WriteHeader(http.StatusNoContent)
	}
}

// atSignIn reports whether a step of the sign-in comes from the address of
// the sign-in, and refuses another one. Such a step gives the account to
// whoever holds its session, so it is held to that address, as the signed
// actions are (SPEC §36.6). The session goes on where it was opened.
func atSignIn(w http.ResponseWriter, c *call) bool {
	if c.sess.bound.Contains(c.addr) {
		return true
	}
	writeError(w, http.StatusConflict, EndAddressChanged, "the address is not the one of the sign-in; sign in again")
	return false
}

// userStep runs a step of a signed-in user that checks the current
// password or a code, behind the sign-in limits; it writes every refusal
// and reports whether the step passed. With uniform the answer to a
// wrong password and to a wrong code is the same.
func (s *Server) userStep(w http.ResponseWriter, c *call, uniform bool, step func(Portal) error) bool {
	p, ok := s.portal(w)
	if !ok {
		return false
	}
	now := s.o.Now()
	name := s.personCounter(c)
	refuse := func() {
		writeError(w, http.StatusForbidden, ReasonInvalid, "the password or the code was not accepted")
	}
	end, allowed := s.counters.begin(c.app, c.ip, name, c.st.lim, now)
	defer end()
	if !allowed {
		s.userEvent(c, c.sess.account, ReasonBlocked)
		refuse()
		return false
	}
	err := step(p)
	var pe *vault.PolicyError
	switch {
	case err == nil:
		return true
	case errors.As(err, &pe):
		writePolicy(w, pe)
	case errors.Is(err, ErrPassword):
		s.userEvent(c, c.sess.account, ReasonInvalid)
		s.countUser(c, name, now)
		refuse()
	case errors.Is(err, ErrRefused):
		// The step of the session is not open any more.
		s.sessions.end(c.sid)
		writeError(w, http.StatusUnauthorized, "session_required", "sign in again")
	case errors.Is(err, ErrRestoreByAdmin):
		writeError(w, http.StatusForbidden, "restore_by_admin", "access to this application is given back by IT")
	case errors.Is(err, ErrNoTOTP):
		writeError(w, http.StatusForbidden, "no_totp", "a 2FA code is needed and 2FA is not connected")
	case errors.Is(err, ErrCode):
		s.userEvent(c, c.sess.account, codeReason(err))
		if countsCode(err) {
			s.countUser(c, name, now)
		}
		if uniform {
			refuse()
		} else {
			writeError(w, http.StatusForbidden, "invalid_code", "the code was not accepted")
		}
	case errors.Is(err, ErrLocked):
		s.userEvent(c, c.sess.account, ReasonBlocked)
		refuse()
	case errors.Is(err, ErrDirectoryDown):
		s.log.Warn("password of the directory not checked", "err", err)
		w.Header().Set("Retry-After", "1")
		writeError(w, http.StatusServiceUnavailable, "directory_unavailable", "the directory cannot be asked, try again later")
	case isDirError(err):
		s.dirError(w, err)
	default:
		// privacyError hands the rest to panelError.
		s.privacyError(w, err)
	}
	return false
}

// handlePortalChangePassword changes the own password. Every web session
// of the account ends (SPEC §18.6).
func (s *Server) handlePortalChangePassword(w http.ResponseWriter, r *http.Request, c *call) {
	var req ChangePasswordRequest
	if !decode(w, r, &req) {
		return
	}
	ok := s.userStep(w, c, true, func(p Portal) error {
		return p.PortalChangePassword(r.Context(), c.sess.key, bounded(req.Current), req.Code, req.Password)
	})
	if ok {
		s.endAccount(c.sess.key)
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) handlePortalTOTPStart(w http.ResponseWriter, _ *http.Request, c *call) {
	p, ok := s.portal(w)
	if !ok {
		return
	}
	out, err := p.PortalTOTPStart(c.sess.key)
	if err != nil {
		s.panelError(w, err)
		return
	}
	writeJSON(w, out)
}

// handlePortalTOTPConfirm connects 2FA in a session. The other sessions
// of the account end: the next sign-in takes a code.
func (s *Server) handlePortalTOTPConfirm(w http.ResponseWriter, r *http.Request, c *call) {
	var req TOTPConfirmRequest
	if !decode(w, r, &req) {
		return
	}
	ok := s.userStep(w, c, false, func(p Portal) error {
		return p.PortalTOTPConfirm(r.Context(), c.sess.key, bounded(req.Password), req.Code)
	})
	if ok {
		// The sessions opened with the password alone end; this one goes on
		// and gets a new cookie with the next page (sessions.renew).
		s.sessions.endOthers(c.sess.key, c.sid)
		w.WriteHeader(http.StatusNoContent)
	}
}

// stillUser checks a user of the page on every call: the session ends
// once the account loses its access in the directory, is blocked here or
// gets a role in the console it did not have at the sign-in.
func (s *Server) stillUser(c *call) bool {
	if s.o.Portal != nil && s.o.Portal.PortalAccess(c.sess.key, c.sess.dirPassword) {
		if c.sess.console || !s.o.Portal.PortalConsoleRole(c.sess.key) {
			return true
		}
		// A session opened with the role already goes on.
		if n := s.sessions.endWhere(func(x *session) bool { return x.app == c.app && x.key == c.sess.key && !x.console }); n > 0 {
			s.log.Info("user got a role in the admin panel, the sessions opened before it ended", "account", c.sess.account, "sessions", n)
		}
		return false
	}
	if n := s.EndSessions(c.app, c.sess.key); n > 0 {
		s.log.Info("user lost the access, its sessions ended", "account", c.sess.account, "sessions", n)
	}
	return false
}

// handlePortalTOTPMerged closes the notice that the 2FA of the console and
// of this page became one (SPEC §32.1).
func (s *Server) handlePortalTOTPMerged(w http.ResponseWriter, _ *http.Request, c *call) {
	p, ok := s.portal(w)
	if !ok {
		return
	}
	if err := p.PortalCloseMerged(c.sess.key); err != nil {
		s.panelError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
