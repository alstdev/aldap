package core

import (
	"context"
	"net/http"
	"time"
)

const portalPrefix = "/v1/web/portal/"

// Steps a session of the user page can wait for (SPEC §22.2).
const (
	// StepTOTP: the password was right, the 2FA code is still due.
	StepTOTP = "totp"
	// StepSetPassword: the account signed in with the password of the
	// directory and may only set its own password.
	StepSetPassword = "set_password"
	// StepConnectApp: the account signed in with its work password while
	// people connect 2FA themselves; the session only connects it.
	StepConnectApp = "connect_app"
)

// Rules of the password policy a refusal names.
const (
	RuleMinLength = "min_length"
	RuleMaxLength = "max_length"
	RuleUpper     = "require_upper"
	RuleLower     = "require_lower"
	RuleDigit     = "require_digit"
	RuleSymbol    = "require_symbol"
	RuleASCII     = "ascii_only"
	RuleEncoding  = "encoding"
	RuleUsername  = "deny_username"
	// RuleOrgWords refuses the words of the organization; Error.Words are
	// those found in the password.
	RuleOrgWords  = "org_words"
	RuleSeparator = "separator"
	RuleBreached  = "breached"
	RuleHistory   = "history"
	// RuleMainPassword refuses a password of an application that is the
	// own password.
	RuleMainPassword = "main_password"
	// RuleDirectoryPassword refuses a new password that is the password
	// of the directory.
	RuleDirectoryPassword = "directory_password"
	RuleAppPassword       = "app_password"
	// RuleOtherPassword refuses a password that is that of the console, and
	// for the console the own one.
	RuleOtherPassword = "other_password"
)

// PortalInfo is what the user page shows before a session exists.
type PortalInfo struct {
	OrgName         string `json:"org_name"`
	SupportContacts string `json:"support_contacts"`
	// TermsURL is the address of the terms of use; empty = no link.
	TermsURL string `json:"terms_url"`
	// Policy is the password policy in force; Symbols lists the
	// characters that count as a symbol.
	Policy  Policy `json:"policy"`
	Symbols string `json:"symbols"`
	// Words are the words of the organization a new password must not
	// contain, in lower case; those of the person come with their session,
	// account or link (SPEC §42.13).
	Words []string `json:"words,omitempty"`
	// BreachedCheck reports that new passwords are compared with a list
	// of breached ones.
	BreachedCheck bool `json:"breached_check"`
	// Generator holds the starting values of the password generator.
	Generator Generator `json:"generator"`
	// Transition reports a running transition period: an account without
	// an own password signs in with its current work password.
	Transition bool `json:"transition"`
	// Notice is the version of the data processing notice in force; 0
	// when none, and the page shows no link to it.
	Notice int `json:"notice"`
	// OwnPasswords: people have own passwords here. Without them the page
	// only connects the 2FA of the passwords of the directory.
	OwnPasswords bool `json:"own_passwords"`
	// DirectoryCode: people sign in with the password of the directory
	// and a 2FA code, typed on one screen. SelfEnroll: for a time they
	// connect 2FA themselves after a sign-in without a code.
	DirectoryCode bool `json:"directory_code"`
	SelfEnroll    bool `json:"self_enroll"`
	// Standalone: the accounts are those of the own directory; the line
	// under the name of the organization says so unless Subtitle sets
	// one for the language of the page.
	Standalone bool              `json:"standalone"`
	Subtitle   map[string]string `json:"subtitle,omitempty"`
	// Style, Color and Background are the look of the page (SPEC §40.3).
	Style      string `json:"style"`
	Color      string `json:"color"`
	Background string `json:"background"`
	// DirectoryPassword is what people call the password of the directory
	// (SPEC §40.4); empty where there is none (standalone).
	DirectoryPassword string `json:"directory_password,omitempty"`
	// UsernameHint is the hint under the user name (SPEC §40.5) and
	// UsernameHintText its text by language with HintCustom.
	UsernameHint     string            `json:"username_hint"`
	UsernameHintText map[string]string `json:"username_hint_text,omitempty"`
	// Install offers a signed-in person to install the page as an
	// application (SPEC §41.5).
	Install bool `json:"install"`
	// BrowserDays is how long a browser without sign-ins is kept as a
	// trusted one; 0 where no browser is recorded (SPEC §39.2).
	BrowserDays int `json:"browser_days,omitempty"`
}

// PortalSession describes a session of the user page.
type PortalSession struct {
	Account string `json:"account"`
	// Step is what the session waits for: "" (signed in), StepTOTP,
	// StepNotice, StepConnectApp or StepSetPassword.
	Step string `json:"step"`
	// Required marks a StepSetPassword of a password that must be
	// changed: the page says why.
	Required bool `json:"required,omitempty"`
	// Expired marks a Required password whose age ended.
	Expired bool `json:"expired,omitempty"`
	// Cause says why a Required password must be changed: CauseExpired,
	// CauseAdmin, CauseBreached or CauseSeparator; "" for a password moved from another
	// directory.
	Cause string `json:"cause,omitempty"`
	// Words are the words of the person a new password must not contain,
	// in StepSetPassword.
	Words   []string  `json:"words,omitempty"`
	Expires time.Time `json:"expires"`
	// DirectoryPassword marks a session the password of the directory
	// opened: without WholePage it has no pages of own passwords.
	DirectoryPassword bool `json:"directory_password,omitempty"`
	// WholePage: the session opens every section of the page.
	WholePage bool `json:"whole_page,omitempty"`
	// PersonalData: the session has the pages of the personal data
	// section.
	PersonalData bool `json:"personal_data,omitempty"`
	// NewSession is the identifier that replaces the one of the call
	// (PortalSession of the client only); "" = the browser keeps its own.
	NewSession string `json:"new_session,omitempty"`
	// Trusted: the key of the session is that of a trusted browser.
	Trusted *TrustedBrowser `json:"trusted,omitempty"`
}

// TrustedBrowser is the key of a trusted browser (SPEC §39.2): the page
// keeps it until Until and signs in with it again.
type TrustedBrowser struct {
	// Key is the thumbprint of the key, by which the page finds it.
	Key   string    `json:"key"`
	Until time.Time `json:"until"`
}

// Why a password must be changed (PortalSession.Cause, Session.Cause).
const (
	CauseExpired  = "expired"
	CauseAdmin    = "admin"
	CauseBreached = "breached"
	// CauseSeparator: it ends with the separator of the 2FA code.
	CauseSeparator = "separator"
)

// PortalLogin is a new session of the user page; Session and CSRF are
// returned once.
type PortalLogin struct {
	Session string `json:"session"`
	CSRF    string `json:"csrf"`
	PortalSession
}

// PortalAccount is what the account screen shows.
type PortalAccount struct {
	Account string `json:"account"`
	// Access is the access state: active, disabled, expired, locked or
	// blocked.
	Access string `json:"access"`
	// Words are the words of the person a new password must not contain.
	Words []string `json:"words,omitempty"`
	// Sessions are the sessions of the page the person has open, that of
	// this browser first; a core without the list sends none.
	Sessions []OpenSession `json:"sessions,omitempty"`
	// Expires is when the account expires, if it does.
	Expires *time.Time `json:"expires,omitempty"`
	// PasswordSet is when the own password was set.
	PasswordSet *time.Time `json:"password_set,omitempty"`
	// PasswordExpires is when the age of the own password ends and
	// PasswordAge its state (AgeOK, AgeExpiring, AgeOver); both empty
	// without a limit.
	PasswordExpires *time.Time `json:"password_expires,omitempty"`
	PasswordAge     string     `json:"password_age,omitempty"`
	// PasswordBreached: the own password was found in the list of
	// breached passwords; the page asks for a new one.
	PasswordBreached bool `json:"password_breached,omitempty"`
	// TOTP reports a connected authenticator application, TOTPOrigin how
	// it was connected: link (with a link from an administrator) or self.
	TOTP       bool   `json:"totp"`
	TOTPOrigin string `json:"totp_origin,omitempty"`
	// DirectoryPassword: the person signed in with the password of the
	// directory and has no own password here.
	DirectoryPassword bool `json:"directory_password"`
	// CreatePassword: the page offers to create an own password.
	CreatePassword bool `json:"create_password,omitempty"`
	// Console reports an account with a role in the admin console: its
	// app is connected only with a link from an administrator.
	Console bool `json:"console"`
	// Merged asks for the notice that the 2FA codes became one.
	Merged bool `json:"merged"`
	// Directory is the own entry of a user of the own directory; nil
	// outside server.mode = standalone.
	Directory *PortalDirectory `json:"directory,omitempty"`
	// Privacy holds the data requests and the changes of the data; nil
	// without the personal data section.
	Privacy *PortalPrivacy `json:"privacy,omitempty"`
	// AppPasswords are the applications of the person that take a
	// password of their own.
	AppPasswords []PortalAppPassword `json:"app_passwords,omitempty"`
	// Locks are the active locks of the account: where each applies and
	// until when, without addresses, attempts or reasons.
	Locks []PortalLock `json:"locks,omitempty"`
	// Inactivity is the lock for inactivity of the account and of its
	// access to applications: set or coming, with the date.
	Inactivity []PortalInactive `json:"inactivity,omitempty"`
	// Approvals is how many requests to confirm a sign-in wait; nil when
	// no application of the person asks for approval.
	Approvals *int `json:"approvals,omitempty"`
	// ApprovalsAhead are the titles of the applications the person opens
	// sign-in to ahead.
	ApprovalsAhead []string `json:"approvals_ahead,omitempty"`
	// Systems are the systems that show the person the requests, or that
	// the person may connect for it.
	Systems []PortalSystem `json:"systems,omitempty"`
}

// PortalSystem is a system outside that shows the person the own sign-in
// requests.
type PortalSystem struct {
	Name string `json:"name"`
	// Decides: the person can answer the requests there.
	Decides bool `json:"decides"`
	// Fields are what the system is told about the person besides the
	// requests: login, name, mail.
	Fields []string `json:"fields,omitempty"`
	// Pairs: the person connects the system with a code; Since is when it
	// was connected, nil while it is not.
	Pairs bool       `json:"pairs,omitempty"`
	Since *time.Time `json:"since,omitempty"`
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

// Ways an application sets its password.
const (
	AppGenerated = "generated"
	AppOwn       = "own"
)

// Values of PortalAppPassword.Main.
const (
	// MainOwn: the password the person created here.
	MainOwn = "own"
	// MainDirectory: the password of the directory, for a time.
	MainDirectory = "directory"
	// MainMissing: a password created here, which the person lacks.
	MainMissing = "missing"
)

// Hints under the user name (SPEC §40.5): the values of PortalInfo and of
// UserPageSettings.
const (
	HintComputer = "computer"
	HintSupport  = "support"
	HintApps     = "apps"
	HintNone     = "none"
	HintCustom   = "custom"
)

// PortalAppPassword is an application of the person that takes a
// password of its own; never the password.
type PortalAppPassword struct {
	Profile string `json:"profile"`
	Title   string `json:"title"`
	// Mode is AppGenerated or AppOwn.
	Mode string `json:"mode"`
	// Only: the application takes no other password from the person now.
	Only bool `json:"only"`
	// Main is the other password the application takes: MainOwn,
	// MainDirectory (until MainUntil) or MainMissing; empty when it takes
	// no other (SPEC §40.4).
	Main      string     `json:"main,omitempty"`
	MainUntil *time.Time `json:"main_until,omitempty"`
	// RevokedUntil is until when the application takes the password of the
	// directory once its own is revoked; nil: it does not.
	RevokedUntil *time.Time `json:"revoked_until,omitempty"`
	// Set is when the password was set; nil without one.
	Set *time.Time `json:"set,omitempty"`
	// Last is the last sign-in with it; nil before the first.
	Last *time.Time `json:"last,omitempty"`
	// PasswordExpires is when the age of the password ends and Age its
	// state (AgeOK, AgeExpiring, AgeOver); both empty without a limit.
	PasswordExpires *time.Time `json:"password_expires,omitempty"`
	Age             string     `json:"age,omitempty"`
	// The marks of the password: found in the list of breached
	// passwords, must be changed.
	PasswordMarks
}

// PortalDirectory is the own entry of a user of the own directory.
type PortalDirectory struct {
	// Name is the display name of the entry.
	Name string `json:"name,omitempty"`
	// Version is the version of the entry a change of the fields names.
	Version int64 `json:"version"`
	// Keys reports that the person adds and removes the own SSH keys;
	// SSHKeys are listed only then.
	Keys    bool        `json:"keys"`
	SSHKeys []DirSSHKey `json:"ssh_keys,omitempty"`
	// Fields are the custom fields the person changes, with their values.
	Fields []PortalField `json:"fields,omitempty"`
}

// PortalField is a custom field the person changes on the user page.
type PortalField struct {
	Name      string    `json:"name"`
	Labels    DirLabels `json:"labels"`
	Type      string    `json:"type"`
	Multi     bool      `json:"multi"`
	Required  bool      `json:"required"`
	MaxLength int       `json:"max_length,omitempty"`
	Values    []string  `json:"values,omitempty"`
}

// PortalInfo returns the texts and the password rules of the user page.
func (c *Client) PortalInfo(ctx context.Context, who Caller) (PortalInfo, error) {
	var out PortalInfo
	return out, c.do(ctx, who, http.MethodGet, portalPrefix+"info", nil, &out)
}

// PortalLogin is the first step of a sign-in: the name, the password and,
// on a page that asks for all three at once (PortalInfo.DirectoryCode),
// the 2FA code; "" = none. Every refusal is ErrCredentials. The session of
// the answer may wait for a step (PortalSession.Step). key is the public
// half of the key the page created in the browser; "" = none (SPEC §36.6).
func (c *Client) PortalLogin(ctx context.Context, who Caller, username, password, code, key string) (PortalLogin, error) {
	in := struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Code     string `json:"code,omitempty"`
		Key      string `json:"key,omitempty"`
	}{username, password, code, key}
	var out PortalLogin
	return out, c.do(ctx, who, http.MethodPost, portalPrefix+"login", in, &out)
}

// PortalCode is the second step of a sign-in: the 2FA code. The answer
// is a new session; the one of the first step ends. ErrCode: the code was
// not accepted.
func (c *Client) PortalCode(ctx context.Context, who Caller, code string) (PortalLogin, error) {
	in := struct {
		Code string `json:"code"`
	}{code}
	var out PortalLogin
	return out, c.do(ctx, who, http.MethodPost, portalPrefix+"login/code", in, &out)
}

// PortalSession returns the session of the caller; the call counts as
// activity.
func (c *Client) PortalSession(ctx context.Context, who Caller) (PortalSession, error) {
	var out PortalSession
	return out, c.do(ctx, who, http.MethodGet, portalPrefix+"session", nil, &out)
}

// PortalLogout ends the session of the caller.
func (c *Client) PortalLogout(ctx context.Context, who Caller) error {
	return c.do(ctx, who, http.MethodPost, portalPrefix+"logout", struct{}{}, nil)
}

// PortalAccount returns the account of the signed-in user.
func (c *Client) PortalAccount(ctx context.Context, who Caller) (PortalAccount, error) {
	var out PortalAccount
	return out, c.do(ctx, who, http.MethodGet, portalPrefix+"account", nil, &out)
}

// Purposes of the links of the user page.
const (
	LinkPassword = "password"
	// LinkTOTP connects 2FA to an account that signs in with the password
	// of the directory.
	LinkTOTP = "totp"
)

// PortalLink is what the check of a link tells.
type PortalLink struct {
	// Notice is the version of the notice the person reads before the
	// next step, 0 when none.
	Notice int `json:"notice"`
	// Code tells that the new password needs a 2FA code.
	Code bool `json:"code"`
	// Words are the words of the person a new password must not contain.
	Words []string `json:"words,omitempty"`
}

// PortalLinkCheck checks the name and the code of a password link
// without using the link up. ErrLink for every wrong pair.
func (c *Client) PortalLinkCheck(ctx context.Context, who Caller, username, link string) (PortalLink, error) {
	in := struct {
		Username string `json:"username"`
		Link     string `json:"link"`
	}{username, link}
	var out PortalLink
	return out, c.do(ctx, who, http.MethodPost, portalPrefix+"link/check", in, &out)
}

// PortalLinkPassword sets the own password with a password link; code is
// needed when PortalLink.Code. ErrLink for a wrong pair; ErrPolicy for a
// password the policy refuses (the link stays valid); ErrCode for a wrong
// code; ErrNoticeRequired while the notice is not read.
func (c *Client) PortalLinkPassword(ctx context.Context, who Caller, username, link, password, code string) error {
	in := struct {
		Username string `json:"username"`
		Link     string `json:"link"`
		Password string `json:"password"`
		Code     string `json:"code,omitempty"`
	}{username, link, password, code}
	return c.do(ctx, who, http.MethodPost, portalPrefix+"link/password", in, nil)
}

// PortalTOTPLinkCheck checks the name and the code of a link for
// connecting 2FA without using it up. ErrLink for every wrong pair.
func (c *Client) PortalTOTPLinkCheck(ctx context.Context, who Caller, username, link string) (PortalLink, error) {
	in := struct {
		Username string `json:"username"`
		Link     string `json:"link"`
	}{username, link}
	var out PortalLink
	return out, c.do(ctx, who, http.MethodPost, portalPrefix+"totp-link/check", in, &out)
}

// PortalTOTPLinkStart sends the current work password of the person and
// returns a new 2FA secret, once. ErrLink for a wrong pair,
// ErrCredentials for a password the directory refused, ErrNoticeRequired
// while the notice is not read.
func (c *Client) PortalTOTPLinkStart(ctx context.Context, who Caller, username, link, password string) (Enrolment, error) {
	in := struct {
		Username string `json:"username"`
		Link     string `json:"link"`
		Password string `json:"password"`
	}{username, link, password}
	var out Enrolment
	return out, c.do(ctx, who, http.MethodPost, portalPrefix+"totp-link/start", in, &out)
}

// PortalTOTPLinkConfirm connects the secret of PortalTOTPLinkStart with
// its first code and uses the link up. ErrCode for a wrong code, ErrStep
// when the secret waited too long.
func (c *Client) PortalTOTPLinkConfirm(ctx context.Context, who Caller, username, link, code string) error {
	in := struct {
		Username string `json:"username"`
		Link     string `json:"link"`
		Code     string `json:"code"`
	}{username, link, code}
	return c.do(ctx, who, http.MethodPost, portalPrefix+"totp-link/confirm", in, nil)
}

// PortalSetPassword sets the own password of a session that waits for
// StepSetPassword: the first one, with the password current the person
// signed in with, or a new one (current empty). ErrCredentials: current
// was not accepted; ErrPolicy for a password the policy refuses;
// ErrAddress for another address than that of the sign-in; ErrSession when
// the step is not open any more.
func (c *Client) PortalSetPassword(ctx context.Context, who Caller, current, password string) error {
	in := struct {
		Current  string `json:"current,omitempty"`
		Password string `json:"password"`
	}{current, password}
	return c.do(ctx, who, http.MethodPost, portalPrefix+"password/set", in, nil)
}

// PortalChangePassword changes the own password. ErrCredentials: the
// current password or the 2FA code was not accepted; ErrPolicy: the
// policy refuses the new password.
func (c *Client) PortalChangePassword(ctx context.Context, who Caller, current, code, password string) error {
	in := struct {
		Current  string `json:"current"`
		Code     string `json:"code"`
		Password string `json:"password"`
	}{current, code, password}
	return c.do(ctx, who, http.MethodPost, portalPrefix+"password/change", in, nil)
}

// SignAppPassword is the action the browser signs to make a password for an
// application; its digest is the profile (SPEC §36.6).
const SignAppPassword = "app_password"

// PageChallenge is a one-time challenge of a page whose action the browser
// signs; Key is the thumbprint of the key of the session.
type PageChallenge struct {
	Challenge string    `json:"challenge"`
	Key       string    `json:"key"`
	Expires   time.Time `json:"expires"`
}

// ActionProof is the signature of the browser over a challenge, the name
// of an action and the digest of its object.
type ActionProof struct {
	Challenge string `json:"challenge"`
	Signature string `json:"signature"`
}

// PortalChallenge returns a challenge for the actions of a page that act
// as a second factor. ErrSessionKey: the session has no key of the
// browser; ErrAddress: the browser has another address than at sign-in.
// Both need a new sign-in.
func (c *Client) PortalChallenge(ctx context.Context, who Caller) (PageChallenge, error) {
	var out PageChallenge
	return out, c.do(ctx, who, http.MethodPost, portalPrefix+"session/challenge", struct{}{}, &out)
}

// PortalAppGenerate makes a new password for an application and returns
// it: it is shown once. ErrCredentials: the current password or the 2FA
// code was not accepted; ErrNotFound: no such application of the person;
// the refusals of PortalChallenge, ErrUnsigned and ErrChallenge for the
// signature sign.
func (c *Client) PortalAppGenerate(ctx context.Context, who Caller, profile, current, code string, sign ActionProof) (string, error) {
	in := struct {
		Profile string `json:"profile"`
		Current string `json:"current"`
		Code    string `json:"code"`
		ActionProof
	}{profile, current, code, sign}
	var out struct {
		Password string `json:"password"`
	}
	return out.Password, c.do(ctx, who, http.MethodPost, portalPrefix+"app-passwords/generate", in, &out)
}

// PortalAppSet keeps the password the person chose for an application.
// ErrCredentials as PortalAppGenerate; ErrPolicy: the policy refuses it.
func (c *Client) PortalAppSet(ctx context.Context, who Caller, profile, current, code, password string, sign ActionProof) error {
	in := struct {
		Profile  string `json:"profile"`
		Current  string `json:"current"`
		Code     string `json:"code"`
		Password string `json:"password"`
		ActionProof
	}{profile, current, code, password, sign}
	return c.do(ctx, who, http.MethodPost, portalPrefix+"app-passwords/set", in, nil)
}

// PortalAppRevoke revokes the password of an application. ErrCredentials
// as PortalAppGenerate.
func (c *Client) PortalAppRevoke(ctx context.Context, who Caller, profile, current, code string) error {
	in := struct {
		Profile string `json:"profile"`
		Current string `json:"current"`
		Code    string `json:"code"`
	}{profile, current, code}
	return c.do(ctx, who, http.MethodPost, portalPrefix+"app-passwords/revoke", in, nil)
}

// PortalSessionsEnd ends other sessions of the page: the one with the ID
// session, or all of them, the unfinished sign-ins included, when session
// is empty. A session that is gone already is no error. ErrCredentials as
// PortalAppGenerate.
func (c *Client) PortalSessionsEnd(ctx context.Context, who Caller, session, current, code string) error {
	in := struct {
		sessionsEnd
		Current string `json:"current"`
		Code    string `json:"code,omitempty"`
	}{endOf(session), current, code}
	return c.do(ctx, who, http.MethodPost, portalPrefix+"sessions/end", in, nil)
}

// PairingCode is a code that connects a system, shown once.
type PairingCode struct {
	Code    string    `json:"code"`
	Expires time.Time `json:"expires"`
}

// PortalSystemCode makes the code that connects a system. ErrCode: the 2FA
// code was not accepted; ErrNoTOTP: no authenticator application is
// connected; ErrNotFound: no such system to connect; the refusals of the
// signature as PortalAppGenerate.
func (c *Client) PortalSystemCode(ctx context.Context, who Caller, system, code string, sign ActionProof) (PairingCode, error) {
	in := struct {
		System string `json:"system"`
		Code   string `json:"code"`
		ActionProof
	}{system, code, sign}
	var out PairingCode
	return out, c.do(ctx, who, http.MethodPost, portalPrefix+"systems/code", in, &out)
}

// PortalSystemDisconnect ends the connection of a system. ErrNotFound: it is
// not connected.
func (c *Client) PortalSystemDisconnect(ctx context.Context, who Caller, system string) error {
	in := struct {
		System string `json:"system"`
	}{system}
	return c.do(ctx, who, http.MethodPost, portalPrefix+"systems/disconnect", in, nil)
}

// PortalTOTPStart returns a new 2FA secret to confirm. ErrConflict: an
// authenticator application is connected already.
func (c *Client) PortalTOTPStart(ctx context.Context, who Caller) (Enrolment, error) {
	var out Enrolment
	return out, c.do(ctx, who, http.MethodPost, portalPrefix+"totp/start", struct{}{}, &out)
}

// PortalTOTPConfirm connects the secret of PortalTOTPStart. ErrCredentials:
// the current password was not accepted; ErrCode: the 2FA code was not.
func (c *Client) PortalTOTPConfirm(ctx context.Context, who Caller, password, code string) error {
	in := struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}{password, code}
	return c.do(ctx, who, http.MethodPost, portalPrefix+"totp/confirm", in, nil)
}

// PortalEnrolStart returns a new 2FA secret, once, for a session that
// waits for StepConnectApp. ErrSession when the step is not open any more.
func (c *Client) PortalEnrolStart(ctx context.Context, who Caller) (Enrolment, error) {
	var out Enrolment
	return out, c.do(ctx, who, http.MethodPost, portalPrefix+"login/totp/start", struct{}{}, &out)
}

// PortalEnrolConfirm connects the secret of PortalEnrolStart with its
// first code and ends the session: the person signs in with a code.
// ErrCode for a wrong code, ErrNotFound when the secret waited too long.
func (c *Client) PortalEnrolConfirm(ctx context.Context, who Caller, code string) error {
	in := struct {
		Code string `json:"code"`
	}{code}
	return c.do(ctx, who, http.MethodPost, portalPrefix+"login/totp/confirm", in, nil)
}

// PortalCloseMerged closes the notice that the 2FA codes became one.
func (c *Client) PortalCloseMerged(ctx context.Context, who Caller) error {
	return c.do(ctx, who, http.MethodPost, portalPrefix+"totp/merged", struct{}{}, nil)
}

// PortalKeyAdd adds an own SSH key: key is one line of a .pub file.
// ErrCredentials: the current password or the 2FA code was not accepted;
// an *Error with code invalid or exists names the key as its Field;
// ErrNotFound: the person does not change the own keys.
func (c *Client) PortalKeyAdd(ctx context.Context, who Caller, key, password, code string) error {
	in := struct {
		Key      string `json:"key"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}{key, password, code}
	return c.do(ctx, who, http.MethodPost, portalPrefix+"keys", in, nil)
}

// PortalKeyRemove removes the own SSH key with the SHA256 fingerprint
// fp; the refusals are those of PortalKeyAdd, ErrNotFound also for a key
// the person does not have.
func (c *Client) PortalKeyRemove(ctx context.Context, who Caller, fp, password, code string) error {
	in := struct {
		Fingerprint string `json:"fingerprint"`
		Password    string `json:"password"`
		Code        string `json:"code"`
	}{fp, password, code}
	return c.do(ctx, who, http.MethodPost, portalPrefix+"keys/remove", in, nil)
}

// PortalDetails changes the custom fields the person changes; version is
// PortalDirectory.Version of the form. ErrCredentials as PortalKeyAdd; an
// *Error with code invalid names the refused field; code changed: the
// entry changed since the form was shown.
func (c *Client) PortalDetails(ctx context.Context, who Caller, fields map[string][]string, version int64, password, code string) error {
	in := struct {
		Fields   map[string][]string `json:"fields"`
		Version  int64               `json:"version"`
		Password string              `json:"password"`
		Code     string              `json:"code"`
	}{fields, version, password, code}
	return c.do(ctx, who, http.MethodPost, portalPrefix+"details", in, nil)
}
