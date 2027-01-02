package webapi

// This file: the calls of the administrator panel (SPEC §21). The roles
// and the sensitive actions are in the route table; here are the data of
// the pages and the actions, each of which is audited with admin_action.

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/signin"
	"aldap/internal/upstream"
	"aldap/internal/vdir"
)

// Actions of admin_action (SPEC §21.1).
const (
	ActionBlock      = "block"
	ActionUnblock    = "unblock"
	ActionLinkCreate = "link_create"
	ActionLinkRevoke = "link_revoke"
	ActionTOTPReset  = "totp_reset"
	// ActionPasswordRemove removes the own password of an account (SPEC
	// §35.7).
	ActionPasswordRemove = "password_remove"
	// ActionTOTPLinkCreate and ActionTOTPLinkRevoke make and end the link
	// for connecting 2FA of an account (SPEC §35.4).
	ActionTOTPLinkCreate  = "totp_link_create"
	ActionTOTPLinkRevoke  = "totp_link_revoke"
	ActionUnlock          = "unlock"
	ActionTransitionSet   = "transition_set"
	ActionTransitionReset = "transition_reset"
	ActionAdminLink       = "admin_link_create"
	// ActionAdminLinkRevoke ends the valid link of an administrator.
	ActionAdminLinkRevoke = "admin_link_revoke"
	ActionSettings        = "settings_change"
	ActionSyncApprove     = "sync_approve"
	ActionSyncReject      = "sync_reject"
	// ActionNameSame and ActionNameOther decide whether an account with a name
	// that belonged to another entry is the same person (SPEC §50.3).
	ActionNameSame  = "name_same"
	ActionNameOther = "name_other"
	// ActionRoleLossConfirm confirms that an account lost its role after a
	// reading of the role groups that was not complete (SPEC §50.2, rule 8).
	ActionRoleLossConfirm = "role_loss_confirm"
	ActionUpstreamCheck   = "upstream_check"
	// ActionAppPasswordRevoke revokes one or every password of
	// applications of an account (SPEC §31.5).
	ActionAppPasswordRevoke = "app_password_revoke"
	// ActionRequireChange asks for a new password of an account before
	// its next use (SPEC §31.8, §31.9).
	ActionRequireChange = "require_change"
	// ActionRestoreAccess gives an account or its access to an
	// application back after a lock for inactivity (SPEC §34.4).
	ActionRestoreAccess = "restore_access"
)

// Filters of the list of users (SPEC §21.3).
const (
	FilterAll        = "all"
	FilterBlocked    = "blocked"
	FilterDisabled   = "disabled"
	FilterNoPassword = "no_password"
	FilterLocked     = "locked"
	// FilterMovedNoPassword: users moved from another directory without
	// a password here (server.mode = standalone, SPEC §26.3).
	FilterMovedNoPassword = "moved_no_password"
	// FilterInactive: locked for inactivity, the account or (with App)
	// its access to the application (SPEC §34.5).
	FilterInactive = "inactive"
	// FilterNoTOTP: people of the applications that ask for a 2FA code
	// who have not connected 2FA (SPEC §35.1).
	FilterNoTOTP = "no_totp"
)

// Bounds of the lists.
const (
	DefaultPerPage    = 50
	MaxPerPage        = 200
	DefaultEventLimit = 200
	MaxEventLimit     = 1000
	maxQueryLen       = 256
	maxReasonLen      = 512
	maxEventTypes     = 64
)

// Panel is what the daemon provides for the pages of the panel. It
// follows the running configuration. Its errors wrap the sentinels of
// internal/api, which select the answer.
type Panel interface {
	Overview(ctx context.Context) (Overview, error)
	// TechnicalLogin reports whether a name is the DN of client_bind of an
	// application, whatever its spelling.
	TechnicalLogin(name string) bool
	// Alerts lists the alerts that hold now (SPEC §42.2).
	Alerts() []api.Alert
	UserList(ctx context.Context, q UserQuery) (UserPage, error)
	UserCard(ctx context.Context, account string) (UserCard, error)
	// UserBlock and UserUnblock act for role: only the role admin blocks
	// an account with a role in the console, lifts its block or a block an
	// administrator set (api.ErrAdminOnly, SPEC §43.11).
	UserBlock(ctx context.Context, account string, req BlockRequest, by, role string) (api.Block, error)
	UserUnblock(ctx context.Context, account, by, role string) error
	// UserLinkAs creates the link for setting a password (vault only) for
	// an administrator of the console with the given role: for an account
	// with a role in the console only the role admin may (SPEC §18.5,
	// §32.5).
	UserLinkAs(ctx context.Context, account, by, role string) (api.UserLink, error)
	UserLinkRevoke(ctx context.Context, account, by string) error
	// UserTOTPLink creates the link for connecting 2FA to an account that
	// signs in with the password of the directory; UserTOTPLinkRevoke
	// ends the valid one (SPEC §35.4).
	UserTOTPLink(ctx context.Context, account, by string) (api.UserLink, error)
	UserTOTPLinkRevoke(ctx context.Context, account, by string) error
	// UserTOTPResetAs resets the 2FA of an account for an administrator
	// of the console with the given role: for an account with a role in
	// the console only the role admin may (SPEC §32.1).
	UserTOTPResetAs(ctx context.Context, account, by, role string) error
	// UserPasswordRemove removes the own password of an account: the
	// person signs in to the user page with the password of the directory
	// again (SPEC §35.7).
	UserPasswordRemove(ctx context.Context, account, by string) error
	// UserAppPasswordRevoke revokes the password of the application of
	// profile, or every one with profile "" (SPEC §31.5), and returns how
	// many.
	UserAppPasswordRevoke(ctx context.Context, account, profile, by string) (int, error)
	// UserRequireChangeAs asks for a new password of kind (main, console,
	// app with profile) before its next use, for an administrator of the
	// console with the given role: for an account with a role in the
	// console only the role admin may (SPEC §31.9, §32.1).
	UserRequireChangeAs(ctx context.Context, account, kind, profile, by, role string) error
	Locks() []Lock
	// Unlock removes the locks of an address or an account: every lock
	// when scope is empty, otherwise the one in scope (app with profile,
	// all, directory).
	// ErrAdminOnly: an administrator set the lock by hand and role is
	// below admin.
	Unlock(target, key, scope, profile, role string) error
	Blocks() ([]api.Block, error)
	// Approvals lists the requests of people to confirm a sign-in that
	// wait, oldest first; ApprovalCancel ends one, so the sign-in is
	// refused (SPEC §36.3). Nothing here approves one.
	Approvals() []api.Approval
	ApprovalCancel(id string) (api.Approval, error)
	// Events are the events q selects and where they come from:
	// api.EventsFromHistory, those kept in the store, or
	// api.EventsFromBuffer, the recent ones in memory.
	Events(q EventQuery) (recs []events.Record, source string)
	// SignIns answers a selection of sign-ins (SPEC §38.5): from the
	// history kept in the store, else from the buffer of events. A
	// selection by a person is an entry of the log of actions with
	// personal data of the account; an export is an entry of every
	// account in the answer.
	SignIns(ctx context.Context, q signin.Query, export bool) (SigninList, error)
	Apps() []App
	// AppNames lists the applications in use by their names only.
	AppNames() []AppName
	// AppPage describes one application for its page (SPEC §32.9):
	// ErrNotFound for an unknown name.
	AppPage(name string) (AppPage, error)
	// TechLogins lists the technical logins of the applications.
	TechLogins() []api.TechLogin
	// TestProfile runs a search as a client of the profile would.
	TestProfile(ctx context.Context, profile string, req vdir.TestRequest) (vdir.TestResult, error)
	// Recording is the recording of the client searches of a profile:
	// ErrNotFound for an unknown profile.
	Recording(ctx context.Context, profile string) (Recording, error)
	// Record starts or stops the recording of a profile; ErrNoRecordFile
	// without record.file.
	Record(ctx context.Context, profile string, on bool) error
	// RecordingOpen opens a file of the recording of a profile: index 0
	// is the file being written, i the rotated file i; ErrNotFound when
	// there is no such file.
	RecordingOpen(ctx context.Context, profile string, index int) (io.ReadSeekCloser, error)
	// RecordingPeople writes the action act (privacy.ActExport,
	// privacy.ActView) into the log of actions with personal data of
	// every person whose entry of the profile one of dns names.
	// With an error the recording is not handed out.
	RecordingPeople(ctx context.Context, profile string, dns []string, act string) error
	// Diagnostics collects the diagnostic bundle with the last n events
	// (SPEC §33.3, level 3); DiagnosticsPeople writes an export into the
	// log of actions with personal data of every person the events recs
	// are about or name.
	Diagnostics(ctx context.Context, n int) (api.Bundle, error)
	// With an error the bundle is not handed out.
	DiagnosticsPeople(ctx context.Context, recs []events.Record) error
	// ConfigView is the configuration in force with the origin of every
	// key and the result of its check (SPEC §33.3, level 3).
	ConfigView() (ConfigView, error)
	// ValueLog is the log of values (SPEC §42.3, level 3).
	api.ValueLog
	// SetTransition keeps the end of the transition period of a profile
	// in the store; nil removes it, so the configuration applies again.
	SetTransition(profile string, until *time.Time, by, ip string) (App, error)
	Admins() ([]Admin, error)
	// LostAdmins lists the accounts that lost their role with traces of
	// activity (SPEC §32.3).
	LostAdmins() ([]LostAdmin, error)
	// ConfirmLost confirms the loss of a role that waits (SPEC §50.2, rule 8).
	ConfirmLost(ctx context.Context, keys []string, by string) ([]string, error)
	// HeldNames lists the accounts that wait for a decision about their name
	// (SPEC §50.3), DecideNames takes it.
	api.HeldNames
	// AdminLink creates the link an administrator from the directory
	// connects 2FA with.
	AdminLink(ctx context.Context, account, by string) (api.UserLink, error)
	// AdminLinkRevoke ends the valid link of an administrator.
	AdminLinkRevoke(ctx context.Context, account, by string) error
	// Reload reads the configuration file again; ErrInvalidConfig keeps
	// the configuration in force.
	Reload(ctx context.Context) error
	// BackupNow writes a copy of the store into store.backup.dir at once.
	BackupNow(ctx context.Context) (api.BackupCopy, error)
	// StoreUnlock asks for the second key half of the store once more.
	StoreUnlock(ctx context.Context) (api.StoreStatus, error)
	Settings() (Settings, error)
	// DirectoryPassword is what people call the password of the directory
	// (SPEC §40.4): one of config.PortalPasswordNames; "" without such a
	// password (standalone).
	DirectoryPassword() string
	// SetSettings replaces the values kept in the store and returns the
	// keys whose stored value changed. The log of values (SPEC §42.3)
	// names by and ip, here and in every change of a setting.
	SetSettings(req SettingsRequest, by, ip string) (Settings, []string, error)
	Held(profile string) (api.HeldSnapshot, error)
	DecideHeld(profile string, approve bool, id, by string) (api.HeldSnapshot, error)
	// DirInfo is the part of the configuration the pages of the own
	// directory show (server.mode = standalone).
	DirInfo() DirInfo
	// UserLog returns a page of the log of actions with personal data of
	// an account (SPEC §27.6).
	UserLog(ctx context.Context, account string, offset, limit int) (api.PrivacyLog, error)
	// LogVerifier checks that log against its seals (SPEC §42.4).
	api.LogVerifier
	// CardViewed records a view of the card of a user of the own
	// directory in the log; with an error the card is not shown.
	CardViewed(ctx context.Context, dirID string) error
	// CheckUpstreams checks every directory again at once, also after it
	// refused the service account (SPEC §32.4, «Check now»).
	CheckUpstreams() error
	// Lock locks an address or an account by hand for d, like
	// POST /v1/locks; the key is taken in any form of the name.
	// ErrAdminOnly: the account has a role in the console and role is
	// below admin.
	Lock(target, key string, d time.Duration, reason, role string) (Lock, error)
	// Guard reports the protection mode and the learning of the usual
	// activity.
	Guard() Guard
	// SetLockdown switches the protection mode.
	SetLockdown(on bool) error
	// Indicators lists the suspicious addresses and accounts.
	Indicators() []Indicator
	// SyncProfile starts an update of the directory copy of a profile.
	SyncProfile(ctx context.Context, profile string) error
	// Learn starts learning the baseline of the detectors again for d and
	// returns the end of the learning; the baseline is one for the process.
	Learn(d time.Duration) (time.Time, error)
	// BreachedStatus is the state of the lists of breached passwords
	// (SPEC §31.8); asked in server.mode = vault or standalone only.
	BreachedStatus() api.BreachedStatus
	// BreachedUpdate starts the download of every list by link now;
	// ErrNotFound without a link.
	BreachedUpdate() error
	// PasswordExpiry lists the passwords whose age ends soon or ended
	// (SPEC §31.9); asked in server.mode = vault or standalone only.
	PasswordExpiry(ctx context.Context, q api.ExpiryQuery) (api.PasswordExpiryList, error)
	// Inactivity lists the accounts that lose access soon or lost it for
	// inactivity (SPEC §34.3); ErrNotVault outside vault and standalone.
	Inactivity(ctx context.Context, q api.InactivityQuery) (api.InactivityList, error)
	// InactivityRestoreAs gives an account (profile "") or its access to
	// an application back (SPEC §34.4); the role operator does not give
	// back an account with a role in the console (ErrForbidden).
	InactivityRestoreAs(ctx context.Context, account, profile, by, source, role string) error
	Consoles
}

// Overview is the first page of the panel.
type Overview struct {
	Mode    string `json:"mode"`
	Version string `json:"version"`
	// Experimental: the core runs on an operating system it is not tested
	// on, which is Windows (SPEC §42.10).
	Experimental bool `json:"experimental,omitempty"`

	Upstreams []OverviewUpstream  `json:"upstreams"`
	Replicas  []api.ReplicaStatus `json:"replicas"`
	Store     api.StoreStatus     `json:"store"`
	// Blocks counts the blocks set here, Locks the temporary ones;
	// LockAccounts and LockAddresses split the temporary ones by target.
	Blocks        int `json:"blocks"`
	Locks         int `json:"locks"`
	LockAccounts  int `json:"lock_accounts"`
	LockAddresses int `json:"lock_addresses"`
	// Users counts the accounts of the directory copy; WithPassword those
	// of them with an own password (nil when the store cannot tell: no
	// own passwords, or the store is locked).
	Users        int  `json:"users"`
	WithPassword *int `json:"with_password,omitempty"`
	// WithPasswordLower is WithPassword for a role below admin: without the
	// accounts with a role in the console.
	WithPasswordLower int `json:"-"`
	// GuardPercent is directory.guard_percent: the share of lost accounts
	// above which an update of the copy is held.
	GuardPercent int   `json:"guard_percent"`
	Apps         []App `json:"apps"`
	// Events are the latest events, oldest first.
	Events []events.Record `json:"events"`
	// Warnings name the settings that are weaker than recommended.
	Warnings []Warning `json:"warnings"`
	// Twice names the keys set in two places with two values, in the
	// configuration file and in the panel, that the panel decides; for the
	// role admin.
	Twice []string `json:"twice,omitempty"`
	// KeyExchange counts the client TLS handshakes of the last day by
	// kind of key exchange (SPEC §9).
	KeyExchange KeyExchangeDay `json:"key_exchange"`
	// WebContainers tells what of the outgoing connections of each web
	// container is limited (SPEC §43.5); for the role admin.
	WebContainers []api.WebContainer `json:"web_containers,omitempty"`
	// CopyOnRefusal: the applications whose directory refuses the service
	// account keep signing in from their copies (on_service_refusal =
	// use_copy, SPEC §32.4).
	CopyOnRefusal bool `json:"copy_on_refusal"`
	// Breached is the state of the lists of breached passwords (SPEC
	// §31.8); absent outside vault and standalone.
	Breached *api.BreachedStatus `json:"breached,omitempty"`
	// PasswordAge counts the passwords whose age ends soon or ended
	// (SPEC §31.9); absent without a limit.
	PasswordAge *OverviewAge `json:"password_age,omitempty"`
	// PasswordMarks counts the passwords that must be changed and those
	// found in the list of breached passwords (SPEC §31.9); absent
	// outside vault and standalone.
	PasswordMarks *OverviewMarks `json:"password_marks,omitempty"`
	// Inactivity counts the accounts and accesses that lose access soon
	// or lost it for inactivity (SPEC §34.3); absent without a rule and a
	// lock.
	Inactivity *OverviewInactive `json:"inactivity,omitempty"`
}

// OverviewInactive counts the lock for inactivity.
type OverviewInactive struct {
	Soon   int `json:"soon"`
	Locked int `json:"locked"`
}

// OverviewAge counts the passwords by the state of their age.
type OverviewAge struct {
	Expiring int `json:"expiring"`
	Expired  int `json:"expired"`
}

// OverviewMarks counts the passwords by their marks.
type OverviewMarks struct {
	MustChange int `json:"must_change"`
	Breached   int `json:"breached"`
}

// KeyExchangeDay counts client TLS handshakes of the last 24 hours with a
// post-quantum and with a classic key exchange.
type KeyExchangeDay struct {
	PostQuantum int `json:"post_quantum"`
	Classic     int `json:"classic"`
}

// OverviewUpstream is one directory with the state of its servers.
type OverviewUpstream struct {
	Name    string           `json:"name"`
	Servers []UpstreamServer `json:"servers"`
	// Refused: the directory refuses the service account; nobody signs in
	// through it unless the copy is allowed (SPEC §32.4).
	Refused bool `json:"refused,omitempty"`
}

// UpstreamServer is one server of a directory.
type UpstreamServer struct {
	URL   string `json:"url"`
	State string `json:"state"`
	// LatencyMS is the median answer time of the latest requests; absent
	// before the first one.
	LatencyMS *float64 `json:"latency_ms,omitempty"`
	// Since is when the state last changed; absent before the first check.
	Since *time.Time `json:"since,omitempty"`
	// Cause tells why the server cannot be used (SPEC §32.4); Suspended:
	// the binds of the service account are stopped after a refusal of its
	// credentials.
	Cause     *upstream.Cause `json:"cause,omitempty"`
	Suspended bool            `json:"suspended,omitempty"`
	// KeyExchange is the key exchange group of the last TLS handshake
	// with the server.
	KeyExchange string `json:"key_exchange,omitempty"`
}

// Warning names a configuration key and what is weak about it.
type Warning struct {
	Key     string `json:"key"`
	Message string `json:"message"`
}

// UserQuery selects a page of the list of users.
type UserQuery struct {
	// Q is a part of the account name, the UPN or the DN.
	Q      string
	Filter string
	// App keeps the accounts of one application (profile); empty: all.
	App     string
	Page    int
	PerPage int
	// Lower: a role below admin asks. The state of the 2FA and the passwords
	// of an account with a role in the console is for the role admin only,
	// so such an account is in no filter of them (SPEC §43.11).
	Lower bool
}

// UserRow is one account in the list.
type UserRow struct {
	api.User
	// Locked reports a temporary lock of the account (SPEC §5).
	Locked bool `json:"locked"`
	// LockedUntil is the end of the temporary lock.
	LockedUntil *time.Time `json:"locked_until,omitempty"`
	// InactiveAccount reports the account locked for inactivity,
	// InactiveApps the applications whose access was taken away (SPEC
	// §34).
	InactiveAccount bool     `json:"inactive_account,omitempty"`
	InactiveApps    []string `json:"inactive_apps,omitempty"`
	// NoTOTP reports an account of an application that asks for a 2FA code
	// without 2FA connected: the application refuses it (SPEC §35.1).
	NoTOTP bool `json:"no_totp,omitempty"`
	// LastLogin is the last successful bind found in the event buffer.
	LastLogin *time.Time `json:"last_login,omitempty"`
	// LastFailure is the last refused bind found in the event buffer.
	LastFailure *time.Time `json:"last_failure,omitempty"`
	// PasswordSet is when the own password was set. The list answers it
	// for the accounts of the returned page only.
	PasswordSet *time.Time `json:"password_set,omitempty"`
	// ID is the entryUUID of a user of the own directory (server.mode =
	// standalone): its card is the card of the directory.
	ID string `json:"id,omitempty"`
	// PanelRole is the role the account has in the panel by the groups of
	// the directory ("" without one): a password link for it needs the
	// role admin (SPEC §18.5). The roles below admin get the mark that
	// the actions of the account are not for them instead (SPEC §42.1).
	PanelRole string `json:"panel_role,omitempty"`
	// Apps are the applications of the account and how it is included
	// (SPEC §32.9); Fields are the attributes of [web.admin] user_fields
	// the copies keep (SPEC §32.10). The list answers them for the
	// accounts of the returned page only.
	Apps   []api.UserApp   `json:"apps,omitempty"`
	Fields []api.UserField `json:"fields,omitempty"`
}

// UserPage is one page of the list of users.
type UserPage struct {
	Users []UserRow `json:"users"`
	// Counts holds, per filter, how many accounts match the search text.
	// The filter no_password is counted only with own passwords, no_totp
	// only with an application that asks for a 2FA code.
	Counts  map[string]int `json:"counts"`
	Total   int            `json:"total"`
	Page    int            `json:"page"`
	PerPage int            `json:"per_page"`
}

// UserCard is one account with everything the card shows.
type UserCard struct {
	UserRow
	// Checked is when the newest directory copy that holds the account
	// was synced.
	Checked *time.Time `json:"checked,omitempty"`
	// Block is the block set here, if any.
	Block *api.Block `json:"block,omitempty"`
	// Locks are the temporary locks of the account.
	Locks []Lock `json:"locks"`
	// History holds the events of the account in the event buffer.
	History []events.Record `json:"history"`
	// SignIns are the newest sign-ins of the account, its refusals, locks
	// and their removal (SPEC §38.5), oldest first; SignInsFrom names
	// where they come from, like SigninList.Source.
	SignIns     []events.Record `json:"sign_ins"`
	SignInsFrom string          `json:"sign_ins_from"`
	// Password describes the own password, if any (vault and standalone).
	Password *PasswordInfo `json:"password,omitempty"`
	// PasswordRemovable: an administrator with the role admin may remove
	// the own password, and the person signs in to the user page with the
	// password of the directory again (SPEC §35.7).
	PasswordRemovable bool `json:"password_removable,omitempty"`
	// Moved reports a user moved from another directory (server.mode =
	// standalone, SPEC §26.3).
	Moved bool `json:"moved,omitempty"`
	// CaptureUntil is the end of keeping passwords at sign-in, for a moved
	// user without a password while it runs.
	CaptureUntil *time.Time `json:"capture_until,omitempty"`
	// AppPasswords are the passwords of applications of the account
	// (SPEC §31.5); never a password or a hash.
	AppPasswords []api.UserAppPassword `json:"app_passwords,omitempty"`
	// TOTPByLink: the person connects 2FA with a link for it, not after a
	// sign-in with an own password (SPEC §35.4).
	TOTPByLink bool `json:"totp_by_link,omitempty"`
	// ConsolePassword holds the marks of the console password (SPEC
	// §31.9); absent without one.
	ConsolePassword *api.PasswordMarks `json:"console_password,omitempty"`
	// Inactivity is where the account stands under the lock for
	// inactivity (SPEC §34): the locks set and those that come within
	// the warning period.
	Inactivity []api.InactiveEntry `json:"inactivity,omitempty"`
}

// PasswordInfo is how the own password was set; never the hash.
type PasswordInfo struct {
	// Via is link, self_enroll, change, ldap, capture or import.
	Via string `json:"via,omitempty"`
	// Imported: it is still the hash of another directory, replaced at
	// the first sign-in.
	Imported bool `json:"imported,omitempty"`
	// MustChange: it breaks the password policy or is breached, and the
	// user page asks for a new one.
	MustChange bool `json:"must_change,omitempty"`
	// The marks of SPEC §31.9.
	api.PasswordMarks
}

// BlockRequest is the form for blocking an account here.
type BlockRequest struct {
	Reason string     `json:"reason"`
	Until  *time.Time `json:"until"`
}

// Lock is one temporary lock of an address or an account.
type Lock struct {
	Target   string    `json:"target"`
	Key      string    `json:"key"`
	Until    time.Time `json:"until"`
	Failures int       `json:"failures"`
	Source   string    `json:"source"`
	Reason   string    `json:"reason,omitempty"`
	Profile  string    `json:"profile,omitempty"`
	// Scope is where a lock of an account applies: app (the application
	// in Profile), all (every application) or directory (every
	// application that checks the directory password).
	Scope string `json:"scope,omitempty"`
	// AdminOnly: an administrator set it by hand, so only one lifts it.
	AdminOnly bool `json:"admin_only,omitempty"`
}

// Scopes of a lock (Lock.Scope, the scope query of an unlock).
const (
	ScopeApp       = "app"
	ScopeAll       = "all"
	ScopeDirectory = "directory"
)

// EventQuery selects events.
type EventQuery struct {
	// After is the sequence number the records come after.
	After uint64
	Limit int
	Types []string
	// Tail returns the newest Limit records instead of the oldest.
	Tail bool
	// Keep selects the records the role of the session sees (nil = all);
	// the others do not count towards Limit.
	Keep func(r *events.Record) bool
}

// AppName is one application as every role sees it: what the lists of
// people name it, and whether it answers from a copy of the directory
// (SPEC §42.1).
type AppName struct {
	Name  string `json:"name"`
	Title string `json:"title,omitempty"`
	Copy  bool   `json:"copy,omitempty"`
}

// App is one profile as the panel shows it: no secret, no filter text.
type App struct {
	api.ProfileInfo
	// Auth is who checks the passwords: upstream or local.
	Auth         string `json:"auth"`
	SecondFactor string `json:"second_factor"`
	// Transition describes the transition period (auth = local only).
	Transition *Transition `json:"transition,omitempty"`
	// NoPassword counts the accounts of the copy without an own password
	// (auth = local only).
	NoPassword *int `json:"no_password,omitempty"`
	// LoginsToday counts the successful sign-ins of the current day that
	// are still in the event buffer.
	LoginsToday int `json:"logins_today"`
	// People is the number of people in the copy of the profile; absent
	// without a copy (SPEC §32.9).
	People *int `json:"people,omitempty"`
	// Origin is where the application comes from: file or console.
	Origin string `json:"origin"`
	// Editable: the configuration file lets the console change it.
	Editable bool `json:"editable"`
	// NotApplied marks an application of the console that does not apply
	// (SPEC §32.11); it has no page.
	NotApplied bool `json:"not_applied,omitempty"`
	// Closed is why the application gets no data of people (SPEC §47.5): the
	// problem of config.Recipient; "" when it does.
	Closed string `json:"closed,omitempty"`
}

// AppPage is the page of one application (SPEC §32.9): its settings
// with where each value comes from, who it includes, the rules of the
// fields it sees and its technical login. No secret, no password.
type AppPage struct {
	App
	Settings  []api.Setting   `json:"settings"`
	Selection api.Selection   `json:"selection"`
	Fields    []api.FieldRule `json:"fields"`
	TechLogin *api.TechLogin  `json:"tech_login,omitempty"`
	// RepeatedCodes tells of an application that repeats a sign-in with a
	// used 2FA code (SPEC §35.1).
	RepeatedCodes *api.RepeatedCodes `json:"repeated_codes,omitempty"`
	// Console is what the console may do with the application.
	Console AppConsole `json:"console"`
}

// Transition is the end of the transition period of a profile.
type Transition struct {
	// Configured is the value of the configuration, Stored the one set in
	// the panel, Until the one in force; nil = none.
	Configured *time.Time `json:"configured"`
	Stored     *time.Time `json:"stored"`
	Until      *time.Time `json:"until"`
	// Overridden reports a value set in the panel.
	Overridden bool `json:"overridden"`
	Active     bool `json:"active"`
	// Editable: the value set in the panel decides, so the panel may set it
	// (SPEC §32.11). Later: also an end later than the one in force, without
	// a change confirmed on the server.
	Editable bool `json:"editable"`
	Later    bool `json:"later"`
}

// TransitionRequest sets the end of the transition period of a profile.
type TransitionRequest struct {
	Until *time.Time `json:"until"`
}

// Admin is one account that has a role by the groups of the directory.
type Admin = api.Admin

// LostAdmin is an account that lost its role (SPEC §32.3).
type LostAdmin = api.LostAdmin

// HeldName is an account that waits for a decision about its name (SPEC §50.3).
type HeldName = api.HeldName

// NameDecision is the decision about such accounts.
type NameDecision = api.NameDecision

// NamesDecided is what became of it.
type NamesDecided = api.NamesDecided

// Settings are the values the panel may change (api.Settings): the same
// set aldapctl settings reads and changes through /v1/settings.
type Settings = api.Settings

// NTHashSettings is the state of [vault.nt_hash]; never a hash.
type NTHashSettings = api.NTHashSettings

// PageSettings are the settings of the user page (api.PageSettings).
type PageSettings = api.PageSettings

// PolicySettings is the password policy (api.PolicySettings).
type PolicySettings = api.PolicySettings

// LinkSettings is the lifetime of new links (api.LinkSettings).
type LinkSettings = api.LinkSettings

// SettingsRequest is the full set of values kept in the store
// (api.SettingsRequest).
type SettingsRequest = api.SettingsRequest

// HeldDecision approves or rejects a held snapshot.
type HeldDecision struct {
	Decision string `json:"decision"`
	ID       string `json:"id,omitempty"`
}

// panel returns the Panel or writes the refusal.
func (s *Server) panel(w http.ResponseWriter) (Panel, bool) {
	if s.o.Panel == nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "the admin panel is not available")
		return nil, false
	}
	return s.o.Panel, true
}

// nameConflict is the code of a name that does not say who is meant; "" for
// any other error.
func nameConflict(err error) string {
	switch {
	case errors.Is(err, api.ErrAmbiguous):
		return "ambiguous"
	case errors.Is(err, api.ErrByKey):
		return "by_key"
	}
	return ""
}

// notWaiting is the code of a decision about what does not wait for one; ""
// for any other error.
func notWaiting(err error) string {
	switch {
	case errors.Is(err, api.ErrNotHeld), errors.Is(err, api.ErrNotWaiting):
		return "not_held"
	case errors.Is(err, api.ErrLossKnown):
		return "not_waiting"
	}
	return ""
}

// panelError maps the errors of a Panel to answers, like the API does.
func (s *Server) panelError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, api.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", err.Error())
	case notWaiting(err) != "":
		writeError(w, http.StatusNotFound, notWaiting(err), err.Error())
	case errors.Is(err, api.ErrHeldChanged):
		writeError(w, http.StatusConflict, "held_changed", err.Error())
	case errors.Is(err, api.ErrNotReplica):
		writeError(w, http.StatusConflict, "not_replica", err.Error())
	case errors.Is(err, api.ErrNoStore):
		writeError(w, http.StatusConflict, "no_store", err.Error())
	case errors.Is(err, api.ErrNotVault):
		writeError(w, http.StatusConflict, "not_vault", err.Error())
	case errors.Is(err, api.ErrNotStandalone):
		writeError(w, http.StatusNotFound, "not_standalone", err.Error())
	case errors.Is(err, api.ErrStoreLocked):
		writeError(w, http.StatusServiceUnavailable, "store_locked", err.Error())
	case errors.Is(err, api.ErrExists):
		writeError(w, http.StatusConflict, "exists", err.Error())
	case nameConflict(err) != "":
		writeError(w, http.StatusConflict, nameConflict(err), err.Error())
	case errors.Is(err, api.ErrUnavailable):
		writeError(w, http.StatusServiceUnavailable, "unavailable", err.Error())
	case errors.Is(err, api.ErrBadRequest):
		var fe *FieldError
		if errors.As(err, &fe) {
			writeJSONStatus(w, http.StatusBadRequest, dirFieldError{Error: err.Error(), Code: "bad_request", Field: fe.Field})
			return
		}
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
	case errors.Is(err, api.ErrForbidden):
		writeError(w, http.StatusForbidden, "forbidden", err.Error())
	case errors.Is(err, api.ErrNotAllowed):
		writeError(w, http.StatusForbidden, "not_allowed", err.Error())
	case errors.Is(err, api.ErrNoRecordFile):
		writeError(w, http.StatusConflict, "no_record_file", err.Error())
	case errors.Is(err, api.ErrNoBackupDir):
		writeError(w, http.StatusConflict, "no_backup_dir", err.Error())
	case errors.Is(err, api.ErrBackupRecent):
		writeError(w, http.StatusConflict, "backup_recent", err.Error())
	case errors.Is(err, api.ErrInvalidConfig):
		// The findings name files and values: the console sends the
		// administrator to aldap check on the server instead.
		s.log.Warn("panel reload refused", "err", err)
		writeError(w, http.StatusConflict, "invalid_config", "the configuration file has errors: the configuration in force stays; run aldap check on the server")
	default:
		s.log.Error("panel call failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal", "internal error")
	}
}

// denied reports a call or a change refused because of the role of the
// session (SPEC §21.1): action names it, target what it was about, when
// that adds anything.
func (s *Server) denied(c *call, action, target string) {
	data := map[string]any{"action": action, "by": c.sess.account, "role": c.sess.role}
	if target != "" {
		data["target"] = cleanName(target)
	}
	s.log.Warn("action refused by the role of the admin panel", "action", action, "account", c.sess.account, "role", c.sess.role, "client_ip", c.ip)
	s.o.Events.Emit(events.Event{Event: events.AdminDenied, Level: events.LevelMedium, ClientIP: c.ip, Data: data})
}

// actionFailed answers a failed action. One the core refused because of the role
// of the session is reported like one the route refuses.
func (s *Server) actionFailed(w http.ResponseWriter, c *call, action, target string, err error) {
	if errors.Is(err, api.ErrAdminOnly) {
		s.denied(c, action, target)
	}
	s.panelError(w, err)
}

// action reports a change of state made in the panel (SPEC §21.1).
func (s *Server) action(c *call, action, target string) {
	s.o.Events.Emit(events.Event{Event: events.AdminAction, Level: events.LevelMedium, ClientIP: c.ip,
		Data: map[string]any{"action": action, "target": cleanName(target), "by": c.sess.account, "role": c.sess.role}})
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	out, err := p.Overview(r.Context())
	if err != nil {
		s.panelError(w, err)
		return
	}
	if out.WithPassword != nil && c.lowerRole() {
		out.WithPassword = &out.WithPasswordLower
	}
	if s.ownPasswords() {
		// The overview warns about a list that is out of date (SPEC
		// §31.8).
		st := p.BreachedStatus()
		out.Breached = &st
		if ages, err := p.PasswordExpiry(r.Context(), api.ExpiryQuery{Console: true, Lower: c.lowerRole()}); err == nil {
			if ages.On {
				out.PasswordAge = &OverviewAge{Expiring: ages.Expiring, Expired: ages.Expired}
			}
			out.PasswordMarks = &OverviewMarks{MustChange: ages.MustChange, Breached: ages.Breached}
		}
	}
	if in, err := p.Inactivity(r.Context(), api.InactivityQuery{}); err == nil && (in.On || in.Locked > 0) {
		out.Inactivity = &OverviewInactive{Soon: in.Soon, Locked: in.Locked}
	}
	writeJSON(w, out)
}

// intParam reads a whole number of the query from 1 to hi.
func intParam(w http.ResponseWriter, r *http.Request, name string, def, hi int) (int, bool) {
	const lo = 1
	v := r.URL.Query().Get(name)
	if v == "" {
		return def, true
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		writeError(w, http.StatusBadRequest, "bad_request", name+" must be "+strconv.Itoa(lo)+"-"+strconv.Itoa(hi))
		return 0, false
	}
	return n, true
}

// pageParams reads the page and the size of a page of a list.
func pageParams(w http.ResponseWriter, r *http.Request) (page, perPage int, ok bool) {
	if page, ok = intParam(w, r, "page", 1, 1<<20); !ok {
		return 0, 0, false
	}
	perPage, ok = intParam(w, r, "per_page", DefaultPerPage, MaxPerPage)
	return page, perPage, ok
}

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	q := UserQuery{Q: strings.TrimSpace(r.URL.Query().Get("q")), Filter: r.URL.Query().Get("filter"), App: r.URL.Query().Get("app"), Lower: c.lowerRole()}
	if len(q.App) > maxParamLen {
		writeError(w, http.StatusBadRequest, "bad_request", "app is too long")
		return
	}
	if q.Filter == "" {
		q.Filter = FilterAll
	}
	switch q.Filter {
	case FilterAll, FilterBlocked, FilterDisabled, FilterNoPassword, FilterLocked, FilterMovedNoPassword, FilterInactive, FilterNoTOTP:
	default:
		writeError(w, http.StatusBadRequest, "bad_request", "filter must be all, blocked, disabled, no_password, locked, moved_no_password, inactive or no_totp")
		return
	}
	if q.Filter == FilterNoTOTP && !c.seesWeakness() || q.Filter == FilterMovedNoPassword && c.lowerRole() {
		s.refuseView(w, c, "users", q.Filter)
		return
	}
	if len(q.Q) > maxQueryLen {
		writeError(w, http.StatusBadRequest, "bad_request", "q is too long")
		return
	}
	if q.Page, q.PerPage, ok = pageParams(w, r); !ok {
		return
	}
	out, err := p.UserList(r.Context(), q)
	if err != nil {
		s.panelError(w, err)
		return
	}
	writeJSON(w, out)
}

func (s *Server) handleUser(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	out, err := p.UserCard(r.Context(), c.params["account"])
	if err != nil {
		s.panelError(w, err)
		return
	}
	writeJSON(w, out)
}

func (s *Server) handleUserBlock(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	var req BlockRequest
	if !decode(w, r, &req) {
		return
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if req.Reason == "" || len(req.Reason) > maxReasonLen {
		writeError(w, http.StatusBadRequest, "bad_request", "reason is required (at most 512 bytes)")
		return
	}
	if req.Until != nil && !req.Until.After(s.o.Now()) {
		writeError(w, http.StatusBadRequest, "bad_request", "until must be in the future")
		return
	}
	b, err := p.UserBlock(r.Context(), c.params["account"], req, c.sess.account, c.sess.role)
	if err != nil {
		s.actionFailed(w, c, ActionBlock, c.params["account"], err)
		return
	}
	s.action(c, ActionBlock, b.Account)
	writeJSON(w, b)
}

// change runs an action without an answer body and audits it.
func (s *Server) change(w http.ResponseWriter, c *call, action, target string, do func(Panel) error) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	if err := do(p); err != nil {
		s.actionFailed(w, c, action, target, err)
		return
	}
	s.action(c, action, target)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleUserUnblock(w http.ResponseWriter, r *http.Request, c *call) {
	acct := c.params["account"]
	s.change(w, c, ActionUnblock, acct, func(p Panel) error { return p.UserUnblock(r.Context(), acct, c.sess.account, c.sess.role) })
}

func (s *Server) handleUserLink(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	l, err := p.UserLinkAs(r.Context(), c.params["account"], c.sess.account, c.sess.role)
	if err != nil {
		s.actionFailed(w, c, ActionLinkCreate, c.params["account"], err)
		return
	}
	s.action(c, ActionLinkCreate, l.Account)
	writeJSON(w, l)
}

func (s *Server) handleUserTOTPLink(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	l, err := p.UserTOTPLink(r.Context(), c.params["account"], c.sess.account)
	if err != nil {
		s.panelError(w, err)
		return
	}
	s.action(c, ActionTOTPLinkCreate, l.Account)
	writeJSON(w, l)
}

func (s *Server) handleUserTOTPLinkRevoke(w http.ResponseWriter, r *http.Request, c *call) {
	acct := c.params["account"]
	s.change(w, c, ActionTOTPLinkRevoke, acct, func(p Panel) error { return p.UserTOTPLinkRevoke(r.Context(), acct, c.sess.account) })
}

func (s *Server) handleUserLinkRevoke(w http.ResponseWriter, r *http.Request, c *call) {
	acct := c.params["account"]
	s.change(w, c, ActionLinkRevoke, acct, func(p Panel) error { return p.UserLinkRevoke(r.Context(), acct, c.sess.account) })
}

func (s *Server) handleUserTOTPReset(w http.ResponseWriter, r *http.Request, c *call) {
	acct := c.params["account"]
	s.change(w, c, ActionTOTPReset, acct, func(p Panel) error { return p.UserTOTPResetAs(r.Context(), acct, c.sess.account, c.sess.role) })
}

func (s *Server) handleUserPasswordRemove(w http.ResponseWriter, r *http.Request, c *call) {
	acct := c.params["account"]
	s.change(w, c, ActionPasswordRemove, acct, func(p Panel) error { return p.UserPasswordRemove(r.Context(), acct, c.sess.account) })
}

func (s *Server) handleUserAppPasswordRevoke(w http.ResponseWriter, r *http.Request, c *call) {
	acct, profile := c.params["account"], c.params["profile"]
	s.change(w, c, ActionAppPasswordRevoke, acct, func(p Panel) error {
		_, err := p.UserAppPasswordRevoke(r.Context(), acct, profile, c.sess.account)
		return err
	})
}

func (s *Server) handleUserRequireChange(w http.ResponseWriter, r *http.Request, c *call) {
	var body api.RequireChange
	if !decode(w, r, &body) {
		return
	}
	acct := c.params["account"]
	s.change(w, c, ActionRequireChange, acct, func(p Panel) error {
		return p.UserRequireChangeAs(r.Context(), acct, body.Kind, body.Profile, c.sess.account, c.sess.role)
	})
}

// handleRestoreAccess gives an account or its access to an application
// back after a lock for inactivity (SPEC §34.4).
func (s *Server) handleRestoreAccess(w http.ResponseWriter, r *http.Request, c *call) {
	var body api.RestoreAccess
	if !decode(w, r, &body) {
		return
	}
	if len(body.Profile) > maxParamLen {
		writeError(w, http.StatusBadRequest, "bad_request", "profile is too long")
		return
	}
	acct := c.params["account"]
	target := acct
	if body.Profile != "" {
		target = acct + "@" + body.Profile
	}
	s.change(w, c, ActionRestoreAccess, target, func(p Panel) error {
		return p.InactivityRestoreAs(r.Context(), acct, body.Profile, c.sess.account, api.RestoreSourcePanel, c.sess.role)
	})
}

// handleInactivity lists the lock for inactivity (SPEC §34.3).
func (s *Server) handleInactivity(w http.ResponseWriter, r *http.Request, _ *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	q, err := api.ParseInactivityQuery(r)
	if err != nil {
		s.panelError(w, err)
		return
	}
	out, err := p.Inactivity(r.Context(), q)
	if err != nil {
		s.panelError(w, err)
		return
	}
	writeJSON(w, out)
}

func (s *Server) handleUserAppPasswordsRevoke(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	acct := c.params["account"]
	n, err := p.UserAppPasswordRevoke(r.Context(), acct, "", c.sess.account)
	if err != nil {
		s.panelError(w, err)
		return
	}
	s.action(c, ActionAppPasswordRevoke, acct)
	writeJSON(w, api.AppPasswordsRevoked{Revoked: n})
}

func (s *Server) handleLocks(w http.ResponseWriter, _ *http.Request, _ *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	out := p.Locks()
	if out == nil {
		out = []Lock{}
	}
	writeJSON(w, out)
}

func (s *Server) handleUnlock(w http.ResponseWriter, r *http.Request, c *call) {
	target, key := c.params["target"], c.params["key"]
	if target != TargetIP && target != TargetAccount {
		writeError(w, http.StatusBadRequest, "bad_request", "target must be ip or account")
		return
	}
	q := r.URL.Query()
	scope, profile := q.Get("scope"), q.Get("profile")
	if !unlockScopeValid(scope, profile) {
		writeError(w, http.StatusBadRequest, "bad_request", "scope must be app with a profile, all or directory")
		return
	}
	what := target + ":" + key
	if scope != "" {
		what += ":" + scope
	}
	if profile != "" {
		what += ":" + profile
	}
	s.change(w, c, ActionUnlock, what, func(p Panel) error { return p.Unlock(target, key, scope, profile, c.sess.role) })
}

// unlockScopeValid reports whether scope and profile name every lock of a
// key (both empty), the lock in one application (app and its profile), or
// the lock in all applications or in the directory (no profile).
func unlockScopeValid(scope, profile string) bool {
	switch scope {
	case "":
		return profile == ""
	case ScopeApp:
		return profile != "" && len(profile) <= maxParamLen
	case ScopeAll, ScopeDirectory:
		return profile == ""
	}
	return false
}

func (s *Server) handleBlocks(w http.ResponseWriter, _ *http.Request, _ *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	out, err := p.Blocks()
	if err != nil {
		s.panelError(w, err)
		return
	}
	if out == nil {
		out = []api.Block{}
	}
	writeJSON(w, out)
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	q := r.URL.Query()
	eq := EventQuery{Tail: q.Get("tail") == "true"}
	if v := q.Get("tail"); v != "" && v != "true" && v != "false" {
		writeError(w, http.StatusBadRequest, "bad_request", "tail must be true or false")
		return
	}
	if v := q.Get("after"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "after must be a sequence number")
			return
		}
		eq.After = n
	}
	if eq.Limit, ok = intParam(w, r, "limit", DefaultEventLimit, MaxEventLimit); !ok {
		return
	}
	for _, t := range strings.Split(q.Get("types"), ",") {
		if t = strings.TrimSpace(t); t != "" {
			eq.Types = append(eq.Types, t)
		}
	}
	if len(eq.Types) > maxEventTypes {
		writeError(w, http.StatusBadRequest, "bad_request", "too many types")
		return
	}
	if c.lowerRole() {
		weak := c.seesWeakness()
		if len(eq.Types) > 0 && !slices.ContainsFunc(eq.Types, func(t string) bool { return (&personRecord{event: t}).shown(weak) }) {
			s.refuseView(w, c, "events", "")
			return
		}
		eq.Keep = s.personEvent(weak)
	}
	out, source := p.Events(eq)
	if out == nil {
		out = []events.Record{}
	}
	w.Header().Set(api.EventsSourceHeader, source)
	writeJSON(w, out)
}

// refuseView refuses a selection that the role does not see (SPEC §42.1).
func (s *Server) refuseView(w http.ResponseWriter, c *call, what, target string) {
	s.denied(c, http.MethodGet+" "+what, target)
	writeError(w, http.StatusForbidden, "forbidden", "the role does not see this selection")
}

func (s *Server) handleAppNames(w http.ResponseWriter, _ *http.Request, _ *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	writeJSON(w, p.AppNames())
}

func (s *Server) handleApps(w http.ResponseWriter, _ *http.Request, _ *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	out := p.Apps()
	if out == nil {
		out = []App{}
	}
	writeJSON(w, out)
}

func (s *Server) handleApp(w http.ResponseWriter, _ *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	out, err := p.AppPage(c.params["profile"])
	if err != nil {
		s.panelError(w, err)
		return
	}
	out.Settings = settingsFor(out.Settings, c.sess.permitted(s.o.Now()))
	writeJSON(w, out)
}

// settingsFor gives the values of the keys of level 3 to a session with
// the permission of the server only. Without it such a key keeps its
// name and pattern, the same whether it is set or not: the page does not
// show that secrets, their files and the trap accounts exist (SPEC §33.3,
// §33.10).
func settingsFor(in []api.Setting, permitted bool) []api.Setting {
	out := make([]api.Setting, 0, len(in))
	for _, x := range in {
		if x.Level3 && !permitted {
			x = api.Setting{Key: x.Key, Pattern: x.Pattern, Level3: true, Hidden: true}
		}
		if x.Secret {
			x.Value = ""
		}
		out = append(out, x)
	}
	return out
}

func (s *Server) handleTechLogins(w http.ResponseWriter, _ *http.Request, _ *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	out := p.TechLogins()
	if out == nil {
		out = []api.TechLogin{}
	}
	writeJSON(w, out)
}

func (s *Server) handleAppTest(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	var req api.TestRequest
	if !decode(w, r, &req) {
		return
	}
	tr, ok := api.ParseTest(&req)
	if !ok || len(req.Filter) > maxFilterLen || len(req.Base) > maxParamLen || len(req.Attrs) > maxTestAttrs {
		writeError(w, http.StatusBadRequest, "bad_request", "filter is required, scope is base, one or sub, size_limit is not negative")
		return
	}
	permitted := c.sess.permitted(s.o.Now())
	tr.By, tr.Quiet = c.sess.account, permitted
	res, err := p.TestProfile(r.Context(), c.params["profile"], tr)
	if err != nil {
		s.panelError(w, err)
		return
	}
	s.action(c, ActionAppTest, c.params["profile"])
	out := api.TestResponseOf(&res)
	if !permitted {
		// Without the permission of the server the test does not tell a
		// decoy entry from another: the alarm went off as for an
		// application (SPEC §33.3).
		out.Honeytoken = ""
	}
	writeJSON(w, out)
}

// Limits of a test of an application.
const (
	maxFilterLen = 4096
	maxTestAttrs = 64
)

func (s *Server) handleTransitionSet(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	var req TransitionRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Until == nil {
		writeError(w, http.StatusBadRequest, "bad_request", "until is required")
		return
	}
	app, err := p.SetTransition(c.params["profile"], req.Until, c.sess.account, c.ip)
	if err != nil {
		s.panelError(w, err)
		return
	}
	s.action(c, ActionTransitionSet, app.Name)
	writeJSON(w, app)
}

func (s *Server) handleTransitionReset(w http.ResponseWriter, _ *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	app, err := p.SetTransition(c.params["profile"], nil, c.sess.account, c.ip)
	if err != nil {
		s.panelError(w, err)
		return
	}
	s.action(c, ActionTransitionReset, app.Name)
	writeJSON(w, app)
}

func (s *Server) handleAdmins(w http.ResponseWriter, _ *http.Request, _ *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	out, err := p.Admins()
	if err != nil {
		s.panelError(w, err)
		return
	}
	if out == nil {
		out = []Admin{}
	}
	writeJSON(w, out)
}

func (s *Server) handleLostAdmins(w http.ResponseWriter, _ *http.Request, _ *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	out, err := p.LostAdmins()
	if err != nil {
		s.panelError(w, err)
		return
	}
	if out == nil {
		out = []LostAdmin{}
	}
	writeJSON(w, out)
}

func (s *Server) handleConfirmLost(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	var req api.LossConfirm
	if !decode(w, r, &req) {
		return
	}
	if text := req.Check(); text != "" {
		writeError(w, http.StatusBadRequest, "bad_request", text)
		return
	}
	out, err := p.ConfirmLost(r.Context(), req.Keys, c.sess.account)
	if err != nil {
		s.panelError(w, err)
		return
	}
	for _, name := range out {
		s.action(c, ActionRoleLossConfirm, name)
	}
	writeJSON(w, api.LossConfirmed{Confirmed: out})
}

func (s *Server) handleHeldNames(w http.ResponseWriter, _ *http.Request, _ *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	out, err := p.HeldNames()
	if err != nil {
		s.panelError(w, err)
		return
	}
	if out == nil {
		out = []HeldName{}
	}
	writeJSON(w, out)
}

func (s *Server) handleDecideNames(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	var req NameDecision
	if !decode(w, r, &req) {
		return
	}
	if text := req.Check(); text != "" {
		writeError(w, http.StatusBadRequest, "bad_request", text)
		return
	}
	out, err := p.DecideNames(r.Context(), req, c.sess.account, api.BlockSourcePanel)
	action := ActionNameOther
	if req.As == api.NameSame {
		action = ActionNameSame
	}
	for _, n := range out.Decided {
		s.action(c, action, n.Account)
	}
	if err != nil {
		s.panelError(w, err)
		return
	}
	writeJSON(w, out)
}

func (s *Server) handleAdminLink(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	l, err := p.AdminLink(r.Context(), c.params["account"], c.sess.account)
	if err != nil {
		s.panelError(w, err)
		return
	}
	s.action(c, ActionAdminLink, l.Account)
	writeJSON(w, l)
}

func (s *Server) handleAdminLinkRevoke(w http.ResponseWriter, r *http.Request, c *call) {
	acct := c.params["account"]
	s.change(w, c, ActionAdminLinkRevoke, acct, func(p Panel) error { return p.AdminLinkRevoke(r.Context(), acct, c.sess.account) })
}

func (s *Server) handleSettings(w http.ResponseWriter, _ *http.Request, _ *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	out, err := p.Settings()
	if err != nil {
		s.panelError(w, err)
		return
	}
	writeJSON(w, out)
}

func (s *Server) handleSettingsPut(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	var req SettingsRequest
	if !decode(w, r, &req) {
		return
	}
	out, keys, err := p.SetSettings(req, c.sess.account, c.ip)
	var names *api.HintNamesError
	if errors.As(err, &names) {
		writeJSONStatus(w, http.StatusConflict, names.Refusal())
		return
	}
	if err != nil {
		s.panelError(w, err)
		return
	}
	if len(keys) > 0 {
		// The names of the changed keys only: values stay in the store.
		s.o.Events.Emit(events.Event{Event: events.SettingsChanged, Level: events.LevelMedium, ClientIP: c.ip,
			Data: map[string]any{"keys": keys, "by": c.sess.account}})
		s.action(c, ActionSettings, strings.Join(keys, ","))
	}
	writeJSON(w, out)
}

func (s *Server) handleHeld(w http.ResponseWriter, _ *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	out, err := p.Held(c.params["profile"])
	if err != nil {
		s.panelError(w, err)
		return
	}
	writeJSON(w, out)
}

func (s *Server) handleHeldDecide(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	var req HeldDecision
	if !decode(w, r, &req) {
		return
	}
	if req.Decision != api.DecisionApprove && req.Decision != api.DecisionReject {
		writeError(w, http.StatusBadRequest, "bad_request", "decision must be approve or reject")
		return
	}
	if len(req.ID) > 64 {
		writeError(w, http.StatusBadRequest, "bad_request", "id is too long")
		return
	}
	out, err := p.DecideHeld(c.params["profile"], req.Decision == api.DecisionApprove, req.ID, c.sess.account)
	if err != nil {
		s.panelError(w, err)
		return
	}
	out.Decision = req.Decision
	action := ActionSyncApprove
	if req.Decision == api.DecisionReject {
		action = ActionSyncReject
	}
	s.action(c, action, out.Profile)
	writeJSON(w, out)
}

// handleUpstreamCheck checks the directory servers again at once (SPEC
// §32.4, «Check now»).
func (s *Server) handleUpstreamCheck(w http.ResponseWriter, _ *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	if err := p.CheckUpstreams(); err != nil {
		s.panelError(w, err)
		return
	}
	s.action(c, ActionUpstreamCheck, "")
	w.WriteHeader(http.StatusNoContent)
}

// ConfigView is the configuration of the core in force, for the
// permission of the server only (SPEC §33.3): every key with its value
// and origin, a secret without its value, and the findings of the check
// that aldap check makes.
type ConfigView struct {
	Keys     []config.KeyView `json:"keys"`
	Errors   []config.Issue   `json:"errors"`
	Warnings []config.Issue   `json:"warnings"`
}

func (s *Server) handleConfigChanges(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	q, msg := api.ParseChangesQuery(r.URL.Query())
	if msg != "" {
		writeError(w, http.StatusBadRequest, "bad_request", msg)
		return
	}
	out, err := p.ValueChanges(q)
	switch {
	case errors.Is(err, api.ErrNoStore):
		writeError(w, http.StatusNotFound, "no_store", api.ErrNoStore.Error())
	case err != nil:
		s.panelError(w, err)
	default:
		s.action(c, ActionConfigView, targetChanges)
		writeJSON(w, out)
	}
}

func (s *Server) handleConfigView(w http.ResponseWriter, _ *http.Request, c *call) {
	p, ok := s.panel(w)
	if !ok {
		return
	}
	out, err := p.ConfigView()
	if err != nil {
		s.panelError(w, err)
		return
	}
	for i := range out.Keys {
		if out.Keys[i].Secret {
			out.Keys[i].Value = ""
		}
	}
	if out.Keys == nil {
		out.Keys = []config.KeyView{}
	}
	if out.Errors == nil {
		out.Errors = []config.Issue{}
	}
	if out.Warnings == nil {
		out.Warnings = []config.Issue{}
	}
	s.action(c, ActionConfigView, "")
	writeJSON(w, out)
}
