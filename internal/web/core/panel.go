package core

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Filters of the list of users.
const (
	FilterAll        = "all"
	FilterBlocked    = "blocked"
	FilterDisabled   = "disabled"
	FilterNoPassword = "no_password"
	FilterLocked     = "locked"
	FilterNoTOTP     = "no_totp"
	// FilterMovedNoPassword: users moved from another directory without a
	// password here (standalone).
	FilterMovedNoPassword = "moved_no_password"
	// FilterInactive: locked for inactivity, the account or (with the
	// application) its access to it.
	FilterInactive = "inactive"
)

// Access states of an account in the directory.
const (
	AccessOK       = "ok"
	AccessDisabled = "disabled"
	AccessExpired  = "expired"
	AccessLockedAD = "locked_in_ad"
	// AccessGone and AccessLeft: an account with traces of activity that
	// left every copy: deleted in the directory, or out of the
	// applications while the directory keeps it.
	AccessGone = "gone"
	AccessLeft = "left"
)

// Targets of a temporary lock.
const (
	TargetAccount = "account"
	TargetIP      = "ip"
)

// Scopes of a temporary lock of an account: one application, every
// application, or every application that checks the directory password.
const (
	ScopeApp       = "app"
	ScopeAll       = "all"
	ScopeDirectory = "directory"
)

// LinkInfo describes a valid one-time link without its code.
type LinkInfo struct {
	Purpose string    `json:"purpose"`
	By      string    `json:"by"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
}

// User is one account of the directory copies.
type User struct {
	Account  string   `json:"account"`
	Key      string   `json:"key"`
	DN       string   `json:"dn"`
	UPN      string   `json:"upn,omitempty"`
	Profiles []string `json:"profiles"`
	// Access is the state in the directory: ok, disabled, expired or
	// locked_in_ad.
	Access  string     `json:"access"`
	Expires *time.Time `json:"expires,omitempty"`
	// Left is when an account with traces of activity left every copy:
	// its card is for reading only.
	Left *time.Time `json:"left,omitempty"`
	// Blocked reports a block set here.
	Blocked bool `json:"blocked"`
	// Held: the account waits for a decision about its name.
	Held        bool      `json:"held"`
	OwnPassword bool      `json:"own_password"`
	TOTP        bool      `json:"totp"`
	Link        *LinkInfo `json:"link,omitempty"`
	// TOTPLink is the valid link for connecting 2FA to an account that
	// signs in with the password of the directory.
	TOTPLink *LinkInfo `json:"totp_link,omitempty"`
	// Locked reports a temporary lock.
	Locked      bool       `json:"locked"`
	LockedUntil *time.Time `json:"locked_until,omitempty"`
	// InactiveAccount: the account is locked for inactivity;
	// InactiveApps: the applications whose access was taken away.
	InactiveAccount bool     `json:"inactive_account,omitempty"`
	InactiveApps    []string `json:"inactive_apps,omitempty"`
	// NoTOTP: an application of the person asks for a 2FA code and the
	// person has not connected 2FA.
	NoTOTP      bool       `json:"no_totp,omitempty"`
	LastLogin   *time.Time `json:"last_login,omitempty"`
	LastFailure *time.Time `json:"last_failure,omitempty"`
	PasswordSet *time.Time `json:"password_set,omitempty"`
	// ID is the entryUUID of a user of the own directory: the panel opens
	// the card of the directory for it.
	ID string `json:"id,omitempty"`
	// Apps are the applications of the person and how the person is
	// included; Fields the attributes of the copies the list shows.
	Apps   []UserApp   `json:"apps,omitempty"`
	Fields []UserField `json:"fields,omitempty"`
	// PanelRole is the role of the account in the panel ("" for none);
	// a role below admin gets Restricted instead: the 2FA and the links
	// of the account are for the role admin.
	PanelRole  string `json:"panel_role,omitempty"`
	Restricted bool   `json:"restricted,omitempty"`
}

// UserQuery selects a page of the list of users.
type UserQuery struct {
	Q      string
	Filter string
	// App keeps the people of one application; empty: all.
	App     string
	Page    int
	PerPage int
}

// UserPage is one page of the list of users.
type UserPage struct {
	Users []User `json:"users"`
	// Counts holds, per filter, how many accounts match the search text.
	Counts  map[string]int `json:"counts"`
	Total   int            `json:"total"`
	Page    int            `json:"page"`
	PerPage int            `json:"per_page"`
}

// Block is a block of an account set here.
type Block struct {
	Account  string     `json:"account"`
	Key      string     `json:"key"`
	DN       string     `json:"dn,omitempty"`
	Upstream string     `json:"upstream,omitempty"`
	Reason   string     `json:"reason"`
	By       string     `json:"by"`
	Source   string     `json:"source"`
	Created  time.Time  `json:"created"`
	Until    *time.Time `json:"until"`
	// AdminOnly: only an administrator lifts it (SPEC §43.11).
	AdminOnly bool `json:"admin_only,omitempty"`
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
	// Scope is where the lock applies: app, all or directory.
	Scope string `json:"scope,omitempty"`
	// AdminOnly: an administrator set it, and only one lifts it.
	AdminOnly bool `json:"admin_only,omitempty"`
}

// Guard is the state of the protection of the sign-ins: the protection
// mode, who switched it last (api, panel, or ids when an attack
// switched it on), and the learning of the usual activity.
type Guard struct {
	Lockdown bool   `json:"lockdown"`
	Source   string `json:"source,omitempty"`
	// Anomaly reports the detector of unusual activity on; LearningUntil
	// is the end of its learning, nil when it does not learn.
	Anomaly       bool       `json:"anomaly"`
	LearningUntil *time.Time `json:"learning_until,omitempty"`
	// Approvals: an application asks people to confirm their sign-ins
	// (SPEC §36).
	Approvals bool `json:"approvals,omitempty"`
}

// Indicator is one suspicious address or account of the detectors.
type Indicator struct {
	Target    string    `json:"target"`
	Key       string    `json:"key"`
	Score     float64   `json:"score"`
	Reasons   []string  `json:"reasons"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Locked    bool      `json:"locked"`
}

// UserCard is one account with everything its page shows.
type UserCard struct {
	User
	// Checked is when the directory copy with the account was synced.
	Checked *time.Time `json:"checked,omitempty"`
	Block   *Block     `json:"block,omitempty"`
	Locks   []Lock     `json:"locks"`
	History []Event    `json:"history"`
	// SignIns are the newest sign-ins of the account, oldest first;
	// SignInsFrom is SourceHistory or SourceBuffer.
	SignIns     []Event `json:"sign_ins"`
	SignInsFrom string  `json:"sign_ins_from"`
	// Password is how the own password was set, if there is one.
	Password *PasswordInfo `json:"password,omitempty"`
	// PasswordRemovable: the role admin may remove the own password.
	PasswordRemovable bool `json:"password_removable,omitempty"`
	// Moved reports a user moved from another directory.
	Moved bool `json:"moved,omitempty"`
	// CaptureUntil is the end of keeping passwords at sign-in, for a moved
	// user without a password while it runs.
	CaptureUntil *time.Time `json:"capture_until,omitempty"`
	// AppPasswords are the passwords of applications of the account.
	AppPasswords []UserAppPassword `json:"app_passwords,omitempty"`
	// ConsolePassword holds the marks of the console password; nil
	// without one.
	ConsolePassword *PasswordMarks `json:"console_password,omitempty"`
	// Inactivity is where the account stands under the lock for
	// inactivity: the locks set and those that come soon.
	Inactivity []InactiveEntry `json:"inactivity,omitempty"`
	// TOTPByLink: the person connects the app with a link for it, not
	// after a sign-in with an own password.
	TOTPByLink bool `json:"totp_by_link,omitempty"`
}

// PasswordMarks are the marks of one password.
type PasswordMarks struct {
	// Breached: found in the list of breached passwords at a sign-in.
	Breached bool `json:"breached,omitempty"`
	// Required is CauseAdmin, CauseBreached or CauseSeparator: the password must be
	// changed before its next use.
	Required string `json:"required,omitempty"`
}

// UserAppPassword is a password of an application of an account; never
// the password or its hash.
type UserAppPassword struct {
	Profile string `json:"profile"`
	Title   string `json:"title"`
	// Kind is generated or own.
	Kind string    `json:"kind"`
	Set  time.Time `json:"set"`
	// Last is the last sign-in with it; nil before the first.
	Last *time.Time `json:"last,omitempty"`
	// Unused: the application no longer takes it.
	Unused bool `json:"unused"`
	PasswordMarks
}

// Origins of an own password.
const (
	ViaCapture = "capture"
	ViaImport  = "import"
)

// PasswordInfo is how the own password was set.
type PasswordInfo struct {
	Via        string `json:"via,omitempty"`
	Imported   bool   `json:"imported,omitempty"`
	MustChange bool   `json:"must_change,omitempty"`
	PasswordMarks
}

// EventQuery selects events.
type EventQuery struct {
	Limit int
	Types []string
}

// Admin is one account with a role in the panel.
type Admin struct {
	Account string `json:"account"`
	Key     string `json:"key"`
	Role    string `json:"role"`
	// Access is the state in the directory.
	Access  string `json:"access"`
	Blocked bool   `json:"blocked"`
	// Held: the account waits for a decision about its name.
	Held bool `json:"held"`
	// TOTP reports a connected authenticator app, TOTPOrigin how it was
	// connected: link (the only one the console accepts) or self.
	TOTP       bool   `json:"totp"`
	TOTPOrigin string `json:"totp_origin,omitempty"`
	// ConsolePassword is when the console password was set;
	// ConsolePasswordApplies tells that the console asks for one.
	ConsolePassword        *time.Time `json:"console_password,omitempty"`
	ConsolePasswordApplies bool       `json:"console_password_applies"`
	// Link is the valid link for signing in to the console.
	Link *LinkInfo `json:"link,omitempty"`
	// LastConsole is the last sign-in to the console.
	LastConsole *time.Time `json:"last_console,omitempty"`
}

// States of an account that lost its role: still active in the
// directory (out of its role group), disabled, past its end, or gone.
const (
	LostActive   = "active"
	LostDisabled = "disabled"
	LostExpired  = "expired"
	LostGone     = "gone"
)

// LostAdmin is an account that lost its role in the console and has
// traces of activity.
type LostAdmin struct {
	Account string     `json:"account"`
	Key     string     `json:"key"`
	Role    string     `json:"role"`
	Group   string     `json:"group,omitempty"`
	Waiting bool       `json:"waiting"`
	State   string     `json:"state,omitempty"`
	Since   time.Time  `json:"since"`
	Checked *time.Time `json:"checked,omitempty"`
	Deletes *time.Time `json:"deletes,omitempty"`
}

// HeldName is an account with a name that belonged to another entry of the
// directory: it waits for a decision.
type HeldName struct {
	Account  string        `json:"account"`
	Key      string        `json:"key"`
	DN       string        `json:"dn"`
	Upstream string        `json:"upstream"`
	Since    time.Time     `json:"since"`
	Former   []FormerEntry `json:"former"`
}

// FormerEntry is the entry the name belonged to, with what is kept of it.
type FormerEntry struct {
	Key      string     `json:"key"`
	Account  string     `json:"account,omitempty"`
	Unasked  bool       `json:"unasked"`
	Blocked  bool       `json:"blocked"`
	Reason   string     `json:"reason,omitempty"`
	Until    *time.Time `json:"until,omitempty"`
	Inactive bool       `json:"inactive"`
	Password bool       `json:"password"`
	TOTP     bool       `json:"totp"`
	Erased   bool       `json:"erased"`
	Role     string     `json:"role,omitempty"`
}

// Decisions about a name.
const (
	NameSame  = "same"
	NameOther = "other"
)

// NamePair is an account that waits and the entry it is compared with.
type NamePair struct {
	Key    string `json:"key"`
	Former string `json:"former,omitempty"`
}

// NamesDecided is the result of a decision about names.
type NamesDecided struct {
	As      string        `json:"as"`
	Decided []NameDecided `json:"decided"`
	// Waiting are the keys of the accounts that still wait, Links of those
	// that start with a link.
	Waiting []string `json:"waiting"`
	Links   []string `json:"links"`
}

// NameDecided is a pair the decision was made about.
type NameDecided struct {
	Account string `json:"account"`
	Key     string `json:"key"`
	Former  string `json:"former"`
}

// Policy is the password policy.
type Policy struct {
	MinLength     int  `json:"min_length"`
	MaxLength     int  `json:"max_length"`
	RequireUpper  bool `json:"require_upper"`
	RequireLower  bool `json:"require_lower"`
	RequireDigit  bool `json:"require_digit"`
	RequireSymbol bool `json:"require_symbol"`
	ASCIIOnly     bool `json:"ascii_only"`
	DenyUsername  bool `json:"deny_username"`
	History       int  `json:"history"`
	// DenyOrgWords refuses the words of the organization the core
	// collects and DenyWords those of the administrator.
	DenyOrgWords bool     `json:"deny_org_words"`
	DenyWords    []string `json:"deny_words,omitempty"`
}

// PolicyOverride holds the policy values kept in the storage.
type PolicyOverride struct {
	MinLength     *int  `json:"min_length,omitempty"`
	MaxLength     *int  `json:"max_length,omitempty"`
	RequireUpper  *bool `json:"require_upper,omitempty"`
	RequireLower  *bool `json:"require_lower,omitempty"`
	RequireDigit  *bool `json:"require_digit,omitempty"`
	RequireSymbol *bool `json:"require_symbol,omitempty"`
	ASCIIOnly     *bool `json:"ascii_only,omitempty"`
	DenyUsername  *bool `json:"deny_username,omitempty"`
	History       *int  `json:"history,omitempty"`
	// The words of the organization.
	DenyOrgWords *bool     `json:"deny_org_words,omitempty"`
	DenyWords    *[]string `json:"deny_words,omitempty"`
	// The lists of breached passwords by link; a link is given as
	// https://<host>/… (BreachedSettings).
	BreachedURLs       *[]string `json:"breached_urls,omitempty"`
	BreachedRefresh    *int64    `json:"breached_refresh_s,omitempty"`
	BreachedMaxEntries *int      `json:"breached_max_entries,omitempty"`
	// The age of passwords in seconds; 0 = no limit (AgeSettings).
	MaxAge        *int64 `json:"max_age_s,omitempty"`
	ConsoleMaxAge *int64 `json:"console_max_age_s,omitempty"`
	ExpireWarning *int64 `json:"expire_warning_s,omitempty"`
	// BreachedOnSignIn is warn or off (BreachedSettings.OnSignIn).
	BreachedOnSignIn *string `json:"breached_on_sign_in,omitempty"`
	// The lock for inactivity in seconds; 0 = off, for the warning too
	// (InactivitySettings).
	InactiveLockAfter *int64 `json:"inactive_lock_after_s,omitempty"`
	AppInactiveAfter  *int64 `json:"app_inactive_after_s,omitempty"`
	InactiveWarning   *int64 `json:"inactive_warning_s,omitempty"`
}

// PolicySettings is the password policy: the configuration, the values
// kept in the storage and what applies.
type PolicySettings struct {
	Configured Policy         `json:"configured"`
	Stored     PolicyOverride `json:"stored"`
	Effective  Policy         `json:"effective"`
	// Warnings names the values weaker than recommended.
	Warnings []string `json:"warnings"`
	// Breached are the lists of breached passwords by link.
	Breached BreachedSettings `json:"breached"`
	// Age is the age of passwords.
	Age AgeSettings `json:"age"`
	// Inactivity is the lock for inactivity.
	Inactivity InactivitySettings `json:"inactivity"`
	// Words are the words of the organization the core collected.
	Words OrgWordsSettings `json:"words"`
}

// OrgWordsSettings are the words the core collected from the settings,
// with where each comes from, and the bounds of deny_words.
type OrgWordsSettings struct {
	Words     []OrgWord `json:"words"`
	MaxWords  int       `json:"max_words"`
	MinLength int       `json:"min_length"`
	MaxLength int       `json:"max_length"`
}

// OrgWord is a word the core collected; Sources are the settings it comes
// from: product, org_name, controller_name, page_host, base_dn, profile.
type OrgWord struct {
	Word    string   `json:"word"`
	Sources []string `json:"sources"`
}

// LinkSettings is the lifetime of new links, in seconds.
type LinkSettings struct {
	ConfiguredS int64  `json:"configured_s"`
	StoredS     *int64 `json:"stored_s"`
	EffectiveS  int64  `json:"effective_s"`
	MinS        int64  `json:"min_s"`
	MaxS        int64  `json:"max_s"`
}

// Generator holds the starting values of the password generator.
type Generator struct {
	Kind   string `json:"kind"`
	Words  int    `json:"words"`
	Length int    `json:"length"`
}

// GeneratorOverride holds the generator values kept in the storage.
type GeneratorOverride struct {
	Kind   *string `json:"kind,omitempty"`
	Words  *int    `json:"words,omitempty"`
	Length *int    `json:"length,omitempty"`
}

// UserPageSettings are the settings of the user page.
type UserPageSettings struct {
	Generator       Generator `json:"generator"`
	OrgName         string    `json:"org_name"`
	SupportContacts string    `json:"support_contacts"`
	TermsURL        string    `json:"terms_url"`
	// SubtitleUK and SubtitleEN are the line under the name of the
	// organization; empty: the line of the mode.
	SubtitleUK string `json:"subtitle_uk"`
	SubtitleEN string `json:"subtitle_en"`
	// Password is which password opens the page: PagePasswordAldap or
	// PagePasswordDirectory; "" where there is no choice.
	Password string `json:"password,omitempty"`
	// Style, Color and Background are the look of the page (SPEC §40.3).
	Style      string `json:"style"`
	Color      string `json:"color"`
	Background string `json:"background"`
	// DirectoryPasswordName is what people call the password of the
	// directory (SPEC §40.4): one of PasswordNames; "" where there is no
	// such password (standalone).
	DirectoryPasswordName string `json:"directory_password_name,omitempty"`
	// UsernameHint is the hint under the user name (SPEC §40.5): one of
	// UsernameHints; UsernameHintUK and UsernameHintEN are its own text with
	// HintCustom.
	UsernameHint   string `json:"username_hint"`
	UsernameHintUK string `json:"username_hint_uk"`
	UsernameHintEN string `json:"username_hint_en"`
	// Install offers a signed-in person to install the page as an
	// application (SPEC §41.5).
	Install bool `json:"install"`
}

// The passwords that open the user page (UserPageSettings.Password).
const (
	PagePasswordAldap     = "aldap"
	PagePasswordDirectory = "directory"
)

// The styles of the user page (UserPageSettings.Style): PageStylePlain is
// flat cards, PageStyleGlass cards of frosted glass.
const (
	PageStylePlain = "plain"
	PageStyleGlass = "glass"
)

// PageStyles, PageColors and PageBackgrounds are the values of the look of the user
// page (UserPageSettings.Style, Color, Background) in the order the console
// offers them; the first is the default.
var (
	PageStyles = []string{PageStylePlain, PageStyleGlass}
	PageColors = []string{"blue", "pine", "grass", "graphite", "ocean", "violet", "plum", "copper", "amber", "olive", "night", "azure", "coffee"}
	// PasswordNames and UsernameHints are the values of
	// DirectoryPasswordName and UsernameHint in that order; the first name
	// is the default.
	PasswordNames   = []string{"work", "computer", "mail", "computer_mail", "remote_desktop", "vpn", "wifi"}
	UsernameHints   = []string{HintComputer, HintSupport, HintApps, HintNone, HintCustom}
	PageBackgrounds = []string{"soft", "dawn", "halo", "aurora", "sunset", "diagonal", "pearl", "deep", "flat"}
)

// UserPageOverride holds the settings of the user page kept in the
// storage.
type UserPageOverride struct {
	Generator       GeneratorOverride `json:"generator"`
	OrgName         *string           `json:"org_name,omitempty"`
	SupportContacts *string           `json:"support_contacts,omitempty"`
	TermsURL        *string           `json:"terms_url,omitempty"`
	SubtitleUK      *string           `json:"subtitle_uk,omitempty"`
	SubtitleEN      *string           `json:"subtitle_en,omitempty"`
	Password        *string           `json:"password,omitempty"`
	Style           *string           `json:"style,omitempty"`
	Color           *string           `json:"color,omitempty"`
	Background      *string           `json:"background,omitempty"`

	DirectoryPasswordName *string `json:"directory_password_name,omitempty"`
	UsernameHint          *string `json:"username_hint,omitempty"`
	UsernameHintUK        *string `json:"username_hint_uk,omitempty"`
	UsernameHintEN        *string `json:"username_hint_en,omitempty"`
	Install               *bool   `json:"install,omitempty"`
}

// PageSettings is the settings of the user page: the configuration, the
// values kept in the storage and what applies.
type PageSettings struct {
	Configured UserPageSettings `json:"configured"`
	Stored     UserPageOverride `json:"stored"`
	Effective  UserPageSettings `json:"effective"`
}

// Settings is what the settings page shows. Policy and Page are nil
// without own passwords.
type Settings struct {
	Mode string `json:"mode"`
	// Editable names the groups of settings in which the console may change
	// a key.
	Editable []string `json:"editable"`
	// Closed names the keys of the groups the console may not change and what
	// gives each its value: OriginFile, OriginEnvironment, or "" while the
	// console only shows.
	Closed map[string]string `json:"closed,omitempty"`
	Policy *PolicySettings   `json:"policy,omitempty"`
	Link   LinkSettings      `json:"link"`
	Page   *PageSettings     `json:"page,omitempty"`
	NTHash *NTHash           `json:"nt_hash,omitempty"`
	// Privacy is nil without the personal data section.
	Privacy *PrivacySettings `json:"privacy,omitempty"`
	// Origins says where the value of each key of the groups comes from:
	// OriginConsole, OriginFile or OriginEnvironment by the key of the
	// configuration; a key that is not in it has its default.
	Origins map[string]string `json:"origins,omitempty"`
}

// NTHash is the state of the NT hashes, set in the configuration file.
type NTHash struct {
	Enabled  bool   `json:"enabled"`
	Group    string `json:"group,omitempty"`
	Accounts int    `json:"accounts"`
}

// AdminUsers returns a page of the list of users.
func (c *Client) AdminUsers(ctx context.Context, who Caller, q UserQuery) (UserPage, error) {
	v := url.Values{}
	if q.Q != "" {
		v.Set("q", q.Q)
	}
	if q.Filter != "" {
		v.Set("filter", q.Filter)
	}
	if q.App != "" {
		v.Set("app", q.App)
	}
	if q.Page > 0 {
		v.Set("page", strconv.Itoa(q.Page))
	}
	if q.PerPage > 0 {
		v.Set("per_page", strconv.Itoa(q.PerPage))
	}
	var out UserPage
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"users"+query(v), nil, &out)
}

// AdminUser returns the card of an account; ErrNotFound when the
// directory copies hold no such account.
func (c *Client) AdminUser(ctx context.Context, who Caller, account string) (UserCard, error) {
	var out UserCard
	err := c.do(ctx, who, http.MethodGet, adminPrefix+"users/"+seg(account), nil, &out)
	out.detailed()
	return out, err
}

// AdminLocks returns the temporary locks.
func (c *Client) AdminLocks(ctx context.Context, who Caller) ([]Lock, error) {
	var out []Lock
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"locks", nil, &out)
}

// AdminGuard returns the protection mode and the learning of the usual
// activity.
func (c *Client) AdminGuard(ctx context.Context, who Caller) (Guard, error) {
	var out Guard
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"guard", nil, &out)
}

// AdminIndicators returns the suspicious addresses and accounts.
func (c *Client) AdminIndicators(ctx context.Context, who Caller) ([]Indicator, error) {
	var out []Indicator
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"indicators", nil, &out)
}

// AdminBlocks returns the blocks set here.
func (c *Client) AdminBlocks(ctx context.Context, who Caller) ([]Block, error) {
	var out []Block
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"blocks", nil, &out)
}

// EventList are events and where they come from: SourceHistory or
// SourceBuffer.
type EventList struct {
	Source  string
	Records []Event
}

// eventsSourceHeader names the source of the events of an answer.
const eventsSourceHeader = "ALDAP-Events-Source"

// AdminEvents returns the newest events, the oldest of them first: those
// kept in the store, else the recent ones in the memory of the core.
func (c *Client) AdminEvents(ctx context.Context, who Caller, q EventQuery) (EventList, error) {
	v := url.Values{"tail": {"true"}}
	if q.Limit > 0 {
		v.Set("limit", strconv.Itoa(q.Limit))
	}
	if len(q.Types) > 0 {
		v.Set("types", strings.Join(q.Types, ","))
	}
	var out EventList
	err := c.do(ctx, who, http.MethodGet, adminPrefix+"events"+query(v), nil, &out)
	detailed(out.Records)
	return out, err
}

// detailed gives the events a role below admin gets, which carry the
// values of their line only, the form of the full ones.
func detailed(list []Event) {
	for i := range list {
		if list[i].Data == nil {
			list[i].Data = list[i].Detail
		}
		list[i].Detail = nil
	}
}

// detailed does it for the events of a card.
func (u *UserCard) detailed() {
	detailed(u.History)
	detailed(u.SignIns)
}

// Sources of sign-ins: the history kept in the store, or the recent
// events in memory only.
const (
	SourceHistory = "history"
	SourceBuffer  = "buffer"
)

// SigninQuery is a selection of sign-ins (SPEC §38.5); empty fields
// select nothing. Since and Until are RFC 3339 times.
type SigninQuery struct {
	Account string `json:"account,omitempty"`
	Address string `json:"address,omitempty"`
	App     string `json:"app,omitempty"`
	Result  string `json:"result,omitempty"`
	Since   string `json:"since,omitempty"`
	Until   string `json:"until,omitempty"`
	// Limit bounds the records of a list; an export has its own bound.
	Limit int `json:"-"`
}

// values writes the selection as query parameters.
func (q SigninQuery) values() url.Values {
	v := url.Values{}
	for k, s := range map[string]string{"account": q.Account, "address": q.Address, "app": q.App, "result": q.Result, "since": q.Since, "until": q.Until} {
		if s != "" {
			v.Set(k, s)
		}
	}
	if q.Limit > 0 {
		v.Set("limit", strconv.Itoa(q.Limit))
	}
	return v
}

// SigninList is the answer of a selection of sign-ins.
type SigninList struct {
	Source  string  `json:"source"`
	Records []Event `json:"records"`
}

// AdminSignins returns a selection of sign-ins, the newest q.Limit of
// them, oldest first.
func (c *Client) AdminSignins(ctx context.Context, who Caller, q SigninQuery) (SigninList, error) {
	var out SigninList
	err := c.do(ctx, who, http.MethodGet, adminPrefix+"sign-ins"+query(q.values()), nil, &out)
	detailed(out.Records)
	return out, err
}

// AdminSigninExport returns a selection of sign-ins for a file after the
// 2FA code of the administrator.
func (c *Client) AdminSigninExport(ctx context.Context, who Caller, q SigninQuery, code string) (SigninList, error) {
	in := struct {
		SigninQuery
		Code string `json:"code"`
	}{q, code}
	var out SigninList
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"sign-ins/export", in, &out)
}

// AppName is one application as every role sees it.
type AppName struct {
	Name string `json:"name"`
	// Title is the name of the application for people.
	Title string `json:"title,omitempty"`
	// Copy: the application answers from a copy of the directory.
	Copy bool `json:"copy,omitempty"`
}

// AdminAppNames returns the names of the applications in use.
func (c *Client) AdminAppNames(ctx context.Context, who Caller) ([]AppName, error) {
	var out []AppName
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"app-names", nil, &out)
}

// AdminApps returns the applications without secrets.
func (c *Client) AdminApps(ctx context.Context, who Caller) ([]App, error) {
	var out []App
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"apps", nil, &out)
}

// AdminAdmins returns the accounts with a role in the panel.
func (c *Client) AdminAdmins(ctx context.Context, who Caller) ([]Admin, error) {
	var out []Admin
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"admins", nil, &out)
}

// AdminLostAdmins returns the accounts that lost their role with traces
// of activity.
func (c *Client) AdminLostAdmins(ctx context.Context, who Caller) ([]LostAdmin, error) {
	var out []LostAdmin
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"admins/lost", nil, &out)
}

// AdminConfirmLost confirms that the accounts with the keys lost their role and
// returns the names of those that waited for it.
func (c *Client) AdminConfirmLost(ctx context.Context, who Caller, keys []string) ([]string, error) {
	in := struct {
		Keys []string `json:"keys"`
	}{keys}
	var out struct {
		Confirmed []string `json:"confirmed"`
	}
	err := c.do(ctx, who, http.MethodPost, adminPrefix+"admins/lost", in, &out)
	return out.Confirmed, err
}

// AdminHeldNames returns the accounts that wait for a decision about their
// name.
func (c *Client) AdminHeldNames(ctx context.Context, who Caller) ([]HeldName, error) {
	var out []HeldName
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"held-names", nil, &out)
}

// AdminDecideNames decides about accounts that wait: NameSame or NameOther.
func (c *Client) AdminDecideNames(ctx context.Context, who Caller, as string, names []NamePair) (NamesDecided, error) {
	in := struct {
		As    string     `json:"as"`
		Names []NamePair `json:"names"`
	}{as, names}
	var out NamesDecided
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"held-names", in, &out)
}

// AdminSettings returns the settings kept in the storage.
func (c *Client) AdminSettings(ctx context.Context, who Caller) (Settings, error) {
	var out Settings
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"settings", nil, &out)
}

// query writes the query of a call; empty without values.
func query(v url.Values) string {
	if len(v) == 0 {
		return ""
	}
	return "?" + v.Encode()
}
