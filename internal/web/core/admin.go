package core

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

const adminPrefix = "/v1/web/admin/"

// Kinds of an administrator account.
const (
	KindDirectory = "directory"
	KindEmergency = "emergency"
)

// Modes of the service.
const (
	ModeProxy      = "proxy"
	ModeVault      = "vault"
	ModeStandalone = "standalone"
)

// OwnPasswords reports a mode with own passwords: vault and standalone.
func OwnPasswords(mode string) bool { return mode == ModeVault || mode == ModeStandalone }

// Administrator roles (SPEC §21.1).
const (
	RoleViewer   = "viewer"
	RoleOperator = "operator"
	RoleAdmin    = "admin"
)

// Info is what the sign-in page of the panel needs. It never names the
// mode (SPEC §32.6).
type Info struct {
	// Kinds lists the account kinds that can sign in.
	Kinds []string `json:"kinds"`
	// Password is what an account of the directory signs in with:
	// PasswordConsole or PasswordDirectory.
	Password string `json:"password"`
	// DirectoryPassword names that password with PasswordDirectory (SPEC
	// §40.4).
	DirectoryPassword string `json:"directory_password,omitempty"`
	// BrowserDays is how long a browser without sign-ins is kept as a
	// trusted one; 0 where no browser is recorded (SPEC §39.2).
	BrowserDays int `json:"browser_days,omitempty"`
}

// What an account of the directory signs in to the console with.
const (
	// PasswordConsole: the console password, set with a link.
	PasswordConsole = "console"
	// PasswordDirectory: the work password.
	PasswordDirectory = "directory"
)

// SessionInfo describes a signed-in administrator.
type SessionInfo struct {
	// Mode is the mode of the service, shown after sign-in only.
	Mode    string    `json:"mode"`
	Account string    `json:"account"`
	Kind    string    `json:"kind"`
	Role    string    `json:"role"`
	Expires time.Time `json:"expires"`
	// StepUpRequired says that a sensitive action would ask for a fresh
	// 2FA code now.
	StepUpRequired bool `json:"step_up_required"`
	// Version is the version of the core.
	Version string `json:"version"`
	// ConfirmUntil is, with the own directory, until when a deletion or a
	// mass action needs no 2FA code.
	ConfirmUntil *time.Time `json:"confirm_until,omitempty"`
	// Privacy tells that the section of personal data exists (vault and
	// standalone).
	Privacy bool `json:"privacy,omitempty"`
	// DirectoryPassword is what people call the password of the directory
	// (SPEC §40.4); empty with the own directory.
	DirectoryPassword string `json:"directory_password,omitempty"`
	// Step is StepSetPassword when the console password is past its age
	// or must be changed: the session opens the page of the own console
	// sign-in, the change of the password and the sign-out only.
	Step string `json:"step,omitempty"`
	// Cause says why with StepSetPassword: CauseExpired, CauseAdmin or
	// CauseBreached.
	Cause string `json:"cause,omitempty"`
	// Console is what the configuration file lets the console change.
	Console *ConsoleInfo `json:"console,omitempty"`
	// ProofIn is how many seconds the page may wait before it signs a
	// challenge with the key of the session (SPEC §33.7).
	ProofIn int `json:"proof_in"`
	// Permit is the permission of the server of a session of the role
	// admin (SPEC §33.4); nil for the other roles.
	Permit *Permit `json:"permit,omitempty"`
	// Trusted: the key of the session is that of a trusted browser.
	Trusted *TrustedBrowser `json:"trusted,omitempty"`
	// Alerts are the states in which the server cannot work as it should
	// or is under attack (SPEC §42.2); for the roles below admin only
	// Cause and Since are set.
	Alerts []Alert `json:"alerts,omitempty"`
}

// Causes of an alert.
const (
	AlertDirectory   = "directory_down"
	AlertStoreLocked = "store_locked"
	AlertBackup      = "backup_failed"
	AlertLockdown    = "lockdown"
	AlertAttack      = "attack"
	AlertHeld        = "sync_held"
	AlertDisk        = "disk_low"
	AlertSeal        = "log_seal"
	AlertEnded       = "ended_access"
	AlertBreached    = "breached_list"
	AlertTechnical   = "technical_login"
	AlertProxy       = "proxy_address"
	AlertRecords     = "account_records"
	AlertNames       = "directory_names"
	AlertTerms       = "privacy_term"
	AlertRecipients  = "recipients_closed"
)

// Alert is one of them: what it is about (a directory, an application, a
// kind of attack or a volume) and why.
type Alert struct {
	Cause       string    `json:"cause"`
	Since       time.Time `json:"since"`
	Object      string    `json:"object,omitempty"`
	Names       []string  `json:"names,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	Accounts    int       `json:"accounts,omitempty"`
	Addresses   int       `json:"addresses,omitempty"`
	Address     string    `json:"address,omitempty"`
	Failures    int       `json:"failures,omitempty"`
	FreePercent *int      `json:"free_percent,omitempty"`
}

// States of a permission of the server.
const (
	PermitNone     = "none"
	PermitPending  = "pending"
	PermitRejected = "rejected"
	PermitActive   = "active"
)

// Permit is the permission of the server of the session (SPEC §33.4).
type Permit struct {
	// State is none, pending, rejected or active.
	State string `json:"state"`
	// Code is the code of the request of the session while it waits for
	// an answer or after it was rejected.
	Code    string     `json:"code,omitempty"`
	Expires *time.Time `json:"expires,omitempty"`
	// Until is when an active permission ends.
	Until *time.Time `json:"until,omitempty"`
	// Store tells that the store is configured.
	Store bool `json:"store"`
}

// Active reports a permission in force.
func (p *Permit) Active() bool { return p != nil && p.State == PermitActive }

// RequestSession is the kind of a request for the permission of the
// server for the session that asks.
const RequestSession = "session"

// ActionRequest is the action the browser signs to create a request; the
// digest is its kind.
const ActionRequest = "request"

// AdminPermitRequest asks the core for a permission of the server for the
// session, with the signature of the browser over a challenge that names
// the action (ActionRequest) and the kind.
func (c *Client) AdminPermitRequest(ctx context.Context, who Caller, kind, challenge, signature string) (Permit, error) {
	in := struct {
		Kind      string `json:"kind"`
		Challenge string `json:"challenge"`
		Signature string `json:"signature"`
	}{kind, challenge, signature}
	var out Permit
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"requests", in, &out)
}

// ConfigKey is one key of the configuration in force.
type ConfigKey struct {
	Key string `json:"key"`
	// Pattern is the key as the documentation of the configuration names
	// it: the key of its hint.
	Pattern string `json:"pattern,omitempty"`
	Value   string `json:"value,omitempty"`
	Origin  string `json:"origin,omitempty"`
	Secret  bool   `json:"secret,omitempty"`
	// Empty marks a key with no value in force; a secret that is not set.
	Empty bool `json:"empty,omitempty"`
	// Edit is the key the console changes for this one; empty when it
	// cannot.
	Edit string `json:"edit,omitempty"`
}

// ConfigIssue is one finding of the check of the configuration.
type ConfigIssue struct {
	Path string `json:"path"`
	Msg  string `json:"msg"`
}

// ConfigView is the configuration of the core in force (level 3).
type ConfigView struct {
	Keys     []ConfigKey   `json:"keys"`
	Errors   []ConfigIssue `json:"errors"`
	Warnings []ConfigIssue `json:"warnings"`
}

// AdminConfig returns the configuration in force with the origin of every
// key; ErrPermit without the permission of the server.
func (c *Client) AdminConfig(ctx context.Context, who Caller) (ConfigView, error) {
	var out ConfigView
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"config", nil, &out)
}

// ChangesQuery selects records of the log of values: of a key or of the
// keys of a section, older than the record Before.
type ChangesQuery struct {
	Key, Before string
	Limit       int
}

// ValueChanges are values of settings before and after their changes, the
// newest first (level 3).
type ValueChanges struct {
	// Days is the term of the records; 0: none are written.
	Days    int           `json:"days"`
	Entries []ValueChange `json:"entries"`
	// More: older records follow the last.
	More bool `json:"more"`
}

// ByServer is ValueChange.By of a change made with aldapctl on the
// server.
const ByServer = "ipc"

// ValueChange is one change of a setting. From and To are JSON text;
// empty: no value.
type ValueChange struct {
	ID     string    `json:"id"`
	Time   time.Time `json:"time"`
	Key    string    `json:"key"`
	From   string    `json:"from,omitempty"`
	To     string    `json:"to,omitempty"`
	Secret bool      `json:"secret,omitempty"`
	// Origin is OriginConsole, or OriginFile when the value of the
	// configuration file applies again.
	Origin string `json:"origin,omitempty"`
	By     string `json:"by,omitempty"`
	IP     string `json:"ip,omitempty"`
}

// AdminConfigChanges returns the records of the log of values; ErrPermit
// without the permission of the server.
func (c *Client) AdminConfigChanges(ctx context.Context, who Caller, q ChangesQuery) (ValueChanges, error) {
	v := url.Values{"limit": {strconv.Itoa(q.Limit)}}
	if q.Key != "" {
		v.Set("key", q.Key)
	}
	if q.Before != "" {
		v.Set("before", q.Before)
	}
	var out ValueChanges
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"config/changes?"+v.Encode(), nil, &out)
}

// Login is a new session; Session and CSRF are returned once.
type Login struct {
	Session string `json:"session"`
	CSRF    string `json:"csrf"`
	SessionInfo
}

// Enrolment is what an authenticator application needs.
type Enrolment struct {
	Account string `json:"account"`
	Secret  string `json:"secret"`
	URI     string `json:"uri"`
}

// Overview is the first page of the panel.
type Overview struct {
	Mode    string `json:"mode"`
	Version string `json:"version"`
	// Experimental: the core runs on Windows, where it is not tested
	// (SPEC §42.10).
	Experimental bool `json:"experimental"`

	Upstreams []Upstream `json:"upstreams"`
	Replicas  []Replica  `json:"replicas"`
	Store     Store      `json:"store"`
	// Blocks counts the blocks set here; Locks the temporary locks,
	// LockAccounts and LockAddresses split them by target.
	Blocks        int `json:"blocks"`
	Locks         int `json:"locks"`
	LockAccounts  int `json:"lock_accounts"`
	LockAddresses int `json:"lock_addresses"`
	// Users counts the accounts of the directory copy; WithPassword those
	// with an own password (nil when the storage cannot tell).
	Users        int  `json:"users"`
	WithPassword *int `json:"with_password,omitempty"`
	// GuardPercent is the share of lost accounts above which an update
	// of the directory copy is held.
	GuardPercent int              `json:"guard_percent"`
	Apps         []App            `json:"apps"`
	Events       []Event          `json:"events"`
	Warnings     []SettingWarning `json:"warnings"`
	// Twice names the keys set in the configuration file and, with another
	// value, in the panel, which decides them.
	Twice []string `json:"twice,omitempty"`
	// Keys are notes about the record keys of the generic directories.
	Keys []KeyNote `json:"keys,omitempty"`
	// KeyExchange counts the client TLS handshakes of the last day.
	KeyExchange KeyExchangeDay `json:"key_exchange"`
	// WebContainers tells what of the outgoing connections of each web
	// container is limited; for the role admin.
	WebContainers []WebContainer `json:"web_containers,omitempty"`
	// CopyOnRefusal: the applications whose directory refuses the
	// service account keep signing in from their copies.
	CopyOnRefusal bool `json:"copy_on_refusal"`
	// Breached is the state of the lists of breached passwords; nil
	// without own passwords.
	Breached *BreachedStatus `json:"breached,omitempty"`
	// PasswordAge counts the passwords whose age ends soon or ended; nil
	// without a limit of the age.
	PasswordAge *OverviewAge `json:"password_age,omitempty"`
	// PasswordMarks counts the passwords that must be changed and those
	// found in the list of breached passwords; nil outside vault and
	// standalone.
	PasswordMarks *OverviewMarks `json:"password_marks,omitempty"`
	// Inactivity counts the accounts and accesses that lose access soon
	// or lost it for inactivity; absent without a rule and a lock.
	Inactivity *OverviewInactive `json:"inactivity,omitempty"`
}

// KeyNote is a state of the record keys of a directory: moving, held,
// left or no_key.
type KeyNote struct {
	Upstream  string `json:"upstream"`
	State     string `json:"state"`
	Attribute string `json:"attribute,omitempty"`
	Count     int    `json:"count,omitempty"`
	Total     int    `json:"total,omitempty"`
}

// Upstream is one directory with its servers.
type Upstream struct {
	Name    string           `json:"name"`
	Servers []UpstreamServer `json:"servers"`
	// Refused: the directory refuses the service account.
	Refused bool `json:"refused,omitempty"`
}

// Cause tells why a directory server cannot be used: Class is dns,
// connect_refused, timeout, connect, tls, service_bind, stronger_auth or
// error; ADData is the data code of Active Directory of a refused bind.
type Cause struct {
	Class      string `json:"class"`
	ResultCode int    `json:"reason_code,omitempty"`
	ADData     string `json:"ad_data,omitempty"`
}

// Classes of Cause that are refusals of the service account.
const (
	CauseServiceBind  = "service_bind"
	CauseStrongerAuth = "stronger_auth"
)

// WebContainer is a web container and the limit of its outgoing
// connections: tcp_udp, tcp or none.
type WebContainer struct {
	Name   string `json:"name"`
	App    string `json:"app"`
	Egress string `json:"egress"`
}

// KeyExchangeDay counts the client TLS handshakes of the last day by kind
// of key exchange.
type KeyExchangeDay struct {
	PostQuantum int `json:"post_quantum"`
	Classic     int `json:"classic"`
}

// UpstreamServer is one directory server; State is up, down or unknown.
type UpstreamServer struct {
	URL   string `json:"url"`
	State string `json:"state"`
	// LatencyMS is the median answer time; nil before the first request.
	LatencyMS *float64 `json:"latency_ms,omitempty"`
	// Since is when the state last changed; nil before the first check.
	Since *time.Time `json:"since,omitempty"`
	// Cause tells why the server cannot be used; Suspended: the binds of
	// the service account are stopped after a refusal of its password.
	Cause     *Cause `json:"cause,omitempty"`
	Suspended bool   `json:"suspended,omitempty"`
	// KeyExchange is the key exchange group of the last TLS handshake.
	KeyExchange string `json:"key_exchange,omitempty"`
}

// Replica is the directory copy of one application.
type Replica struct {
	Profile string `json:"profile"`
	Synced  bool   `json:"synced"`
	AgeS    int64  `json:"age_s"`
	Entries int    `json:"entries"`
	Source  string `json:"source,omitempty"`
	Held    bool   `json:"held"`
}

// Store is the state of the password storage; State is none, locked or
// unlocked.
type Store struct {
	Mode       string `json:"mode"`
	Configured bool   `json:"configured"`
	State      string `json:"state"`
	Reason     string `json:"reason,omitempty"`
	// Half2 is where the second key half comes from: file or keyholder.
	Half2  string `json:"half2,omitempty"`
	Schema int    `json:"schema,omitempty"`
	Blocks int    `json:"blocks"`
	Admins int    `json:"admins"`
	// Backup is the state of the scheduled copies; nil while they are
	// off.
	Backup *StoreBackup `json:"backup,omitempty"`
}

// StoreBackup is the state of the scheduled copies of the storage.
type StoreBackup struct {
	Every string `json:"every"`
	Keep  int    `json:"keep"`
	// Last is the last successful copy; nil while there is none.
	Last *time.Time `json:"last,omitempty"`
	// Stale: the last successful copy is older than twice the interval.
	Stale bool `json:"stale"`
	// Failed is the reason of the last run when it failed.
	Failed string `json:"failed,omitempty"`
	// Ahead counts the copies named with a time after the clock of the
	// server: they count as no copy and are not removed.
	Ahead int `json:"ahead,omitempty"`
}

// App is one application (profile) without secrets.
type App struct {
	Name        string          `json:"name"`
	Mode        string          `json:"mode"`
	Transport   string          `json:"transport"`
	Listen      []string        `json:"listen"`
	Upstream    string          `json:"upstream,omitempty"`
	VirtualBase string          `json:"virtual_base"`
	Bases       []string        `json:"bases"`
	Sources     json.RawMessage `json:"sources,omitempty"`
	Cache       string          `json:"cache"`
	// Title is the name of the application for people.
	Title string `json:"title,omitempty"`
	// Auth is where passwords are checked: upstream or local.
	Auth string `json:"auth"`
	// SecondFactor is off, optional or required.
	SecondFactor string      `json:"second_factor"`
	Transition   *Transition `json:"transition,omitempty"`
	// NoPassword counts the accounts without an own password; nil when
	// the storage cannot tell.
	NoPassword *int `json:"no_password,omitempty"`
	// LoginsToday counts the successful sign-ins of the current day.
	LoginsToday int `json:"logins_today"`
	// People is the number of people in the copy; nil without a copy.
	People *int `json:"people,omitempty"`
	// Origin is file or console; Editable: the console may change it.
	Origin   string `json:"origin"`
	Editable bool   `json:"editable"`
	// NotApplied marks an application of the console that does not
	// apply; it has no page.
	NotApplied bool `json:"not_applied,omitempty"`
	// Closed is why the application gets no data of people (the Problem of
	// a Recipient); "" when it does.
	Closed string `json:"closed,omitempty"`
}

// Transition is the transition period of an application.
type Transition struct {
	Configured *time.Time `json:"configured"`
	Stored     *time.Time `json:"stored"`
	Until      *time.Time `json:"until"`
	Overridden bool       `json:"overridden"`
	Active     bool       `json:"active"`
	// Editable: the console may set the end; Later: also one later than the
	// end in force.
	Editable bool `json:"editable"`
	Later    bool `json:"later"`
}

// Event is one record of the event buffer.
type Event struct {
	Schema         string   `json:"schema"`
	TS             string   `json:"ts"`
	ID             string   `json:"id"`
	Seq            uint64   `json:"seq"`
	Event          string   `json:"event"`
	Level          string   `json:"level"`
	Host           string   `json:"host"`
	Profile        string   `json:"profile,omitempty"`
	ConnID         string   `json:"conn_id,omitempty"`
	ClientIP       string   `json:"client_ip,omitempty"`
	ClientPort     int      `json:"client_port,omitempty"`
	TLS            *bool    `json:"tls,omitempty"`
	Account        string   `json:"account,omitempty"`
	AccountHash    string   `json:"account_hash,omitempty"`
	Reason         string   `json:"reason,omitempty"`
	Failures       *int     `json:"failures,omitempty"`
	Upstream       string   `json:"upstream,omitempty"`
	UpstreamServer string   `json:"upstream_server,omitempty"`
	DurationMS     *float64 `json:"duration_ms,omitempty"`
	// Truncated says that the event was cut to a bounded size.
	Truncated bool           `json:"truncated,omitempty"`
	Data      map[string]any `json:"data"`
	// Detail holds the values a role below admin gets in place of Data;
	// the client moves them there.
	Detail map[string]any `json:"detail,omitempty"`
}

// Time parses the time of the event; the zero time when it is not valid.
func (e Event) Time() time.Time {
	t, err := time.Parse(time.RFC3339Nano, e.TS)
	if err != nil {
		return time.Time{}
	}
	return t
}

// SettingWarning names a setting that is weaker than recommended. Message
// is the English text of the core.
type SettingWarning struct {
	Key     string `json:"key"`
	Message string `json:"message"`
}

// HeldSnapshot is an update of the directory copy that waits for a
// decision: what it would change.
type HeldSnapshot struct {
	Profile  string       `json:"profile"`
	ID       string       `json:"id"`
	SyncedAt time.Time    `json:"synced_at"`
	Before   int          `json:"before"`
	After    int          `json:"after"`
	Lost     int          `json:"lost"`
	Percent  float64      `json:"percent"`
	Changes  []HeldChange `json:"changes"`
	Decision string       `json:"decision,omitempty"`
}

// HeldChange is one account a held update removes or disables.
type HeldChange struct {
	Account string `json:"account"`
	DN      string `json:"dn"`
	// Change is removed, disabled, expired or locked_in_ad.
	Change string `json:"change"`
}

// AdminInfo asks what the sign-in page shows; no session.
func (c *Client) AdminInfo(ctx context.Context, who Caller) (Info, error) {
	var out Info
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"info", nil, &out)
}

// AdminLogin signs an administrator in. Every refusal is ErrCredentials.
func (c *Client) AdminLogin(ctx context.Context, who Caller, kind, username, password, code, key string) (Login, error) {
	in := struct {
		Kind     string `json:"kind"`
		Username string `json:"username"`
		Password string `json:"password"`
		Code     string `json:"code"`
		Key      string `json:"key"`
	}{kind, username, password, code, key}
	var out Login
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"login", in, &out)
}

// Challenge is a one-time challenge for the key of the session; Key is
// the thumbprint of that key.
type Challenge struct {
	Challenge string    `json:"challenge"`
	Key       string    `json:"key"`
	Expires   time.Time `json:"expires"`
	ProofIn   int       `json:"proof_in"`
}

// Proof is the answer to a valid signature: the new session identifier
// and the seconds until the next signature.
type Proof struct {
	Session string `json:"session"`
	ProofIn int    `json:"proof_in"`
}

// AdminChallenge asks for a one-time challenge: action and digest empty
// to extend the session, or the action and the digest of its object.
func (c *Client) AdminChallenge(ctx context.Context, who Caller, action, digest string) (Challenge, error) {
	in := struct {
		Action string `json:"action,omitempty"`
		Digest string `json:"digest,omitempty"`
	}{action, digest}
	var out Challenge
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"session/challenge", in, &out)
}

// AdminProof extends the session with a signature over a challenge; the
// answer carries the new session identifier.
func (c *Client) AdminProof(ctx context.Context, who Caller, challenge, signature string) (Proof, error) {
	in := struct {
		Challenge string `json:"challenge"`
		Signature string `json:"signature"`
	}{challenge, signature}
	var out Proof
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"session/proof", in, &out)
}

// AdminSession returns the session of the caller; the call counts as
// activity.
func (c *Client) AdminSession(ctx context.Context, who Caller) (SessionInfo, error) {
	var out SessionInfo
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"session", nil, &out)
}

// AdminLogout ends the session of the caller.
func (c *Client) AdminLogout(ctx context.Context, who Caller) error {
	return c.do(ctx, who, http.MethodPost, adminPrefix+"logout", struct{}{}, nil)
}

// LinkSteps tells which steps a console link takes.
type LinkSteps struct {
	Account string `json:"account"`
	// Password: the link sets the console password.
	Password bool `json:"password"`
	// Code: the step of the password asks for a code from the app
	// connected with a link, and the link takes no step for the app.
	Code bool `json:"code"`
	// MinLength is the least length of a console password.
	MinLength int `json:"min_length,omitempty"`
}

// linkStep is the body of every step of a console link.
type linkStep struct {
	Username string `json:"username"`
	Link     string `json:"link"`
	Password string `json:"password,omitempty"`
	Code     string `json:"code,omitempty"`
}

// AdminLinkCheck checks the name and the code of a console link and
// tells its steps; the link stays valid.
func (c *Client) AdminLinkCheck(ctx context.Context, who Caller, username, link string) (LinkSteps, error) {
	var out LinkSteps
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"link/check", linkStep{Username: username, Link: link}, &out)
}

// AdminLinkPassword takes the new console password of a link, with a
// code when LinkSteps.Code; done reports that the link is used up.
func (c *Client) AdminLinkPassword(ctx context.Context, who Caller, username, link, password, code string) (bool, error) {
	var out struct {
		Done bool `json:"done"`
	}
	err := c.do(ctx, who, http.MethodPost, adminPrefix+"link/password", linkStep{Username: username, Link: link, Password: password, Code: code}, &out)
	return out.Done, err
}

// AdminLinkAppStart returns a new secret for the authenticator app.
func (c *Client) AdminLinkAppStart(ctx context.Context, who Caller, username, link string) (Enrolment, error) {
	var out Enrolment
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"link/app/start", linkStep{Username: username, Link: link}, &out)
}

// AdminLinkAppConfirm connects the app with a code of the new secret and
// uses the link up.
func (c *Client) AdminLinkAppConfirm(ctx context.Context, who Caller, username, link, code string) error {
	return c.do(ctx, who, http.MethodPost, adminPrefix+"link/app/confirm", linkStep{Username: username, Link: link, Code: code}, nil)
}

// ConsoleAccount is the console sign-in of the signed-in administrator.
type ConsoleAccount struct {
	// PasswordApplies: the console asks for a console password.
	PasswordApplies bool       `json:"password_applies"`
	PasswordSet     *time.Time `json:"password_set,omitempty"`
	// TOTPOrigin is link or self; "" without an app.
	TOTPOrigin string `json:"totp_origin,omitempty"`
	// MinLength is the least length of a console password.
	MinLength int `json:"min_length,omitempty"`
	// Sessions are the sessions of the console the person has open, that
	// of this browser first; absent while the console password must be
	// changed first.
	Sessions []OpenSession `json:"sessions,omitempty"`
}

// AdminConsoleAccount returns the console sign-in of the caller.
func (c *Client) AdminConsoleAccount(ctx context.Context, who Caller) (ConsoleAccount, error) {
	var out ConsoleAccount
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"account", nil, &out)
}

// AdminSessionsEnd ends other sessions of the caller in the console, as
// PortalSessionsEnd; the core asks for a fresh 2FA code (ErrStepUp).
func (c *Client) AdminSessionsEnd(ctx context.Context, who Caller, session string) error {
	return c.do(ctx, who, http.MethodPost, adminPrefix+"account/sessions/end", endOf(session), nil)
}

// AdminConsolePassword changes the console password of the caller; every
// session of the account ends.
func (c *Client) AdminConsolePassword(ctx context.Context, who Caller, current, code, password string) error {
	in := struct {
		Current  string `json:"current"`
		Code     string `json:"code"`
		Password string `json:"password"`
	}{current, code, password}
	return c.do(ctx, who, http.MethodPost, adminPrefix+"account/password", in, nil)
}

// AdminOverview returns the first page of the panel.
func (c *Client) AdminOverview(ctx context.Context, who Caller) (Overview, error) {
	var out Overview
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"overview", nil, &out)
}

// AdminHeld returns the held update of the directory copy of an
// application; ErrNotFound when nothing is held.
func (c *Client) AdminHeld(ctx context.Context, who Caller, profile string) (HeldSnapshot, error) {
	var out HeldSnapshot
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"sync/"+seg(profile)+"/held", nil, &out)
}
