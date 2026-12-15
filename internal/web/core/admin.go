package core

import (
	"context"
	"encoding/json"
	"net/http"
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

// Info is what the sign-in page of the panel needs.
type Info struct {
	Mode string `json:"mode"`
	// Kinds lists the account kinds that can sign in.
	Kinds []string `json:"kinds"`
}

// SessionInfo describes a signed-in administrator.
type SessionInfo struct {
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
	Mode      string     `json:"mode"`
	Version   string     `json:"version"`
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
	// Keys are notes about the record keys of the generic directories.
	Keys []KeyNote `json:"keys,omitempty"`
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
}

// UpstreamServer is one directory server; State is up, down or unknown.
type UpstreamServer struct {
	URL   string `json:"url"`
	State string `json:"state"`
	// LatencyMS is the median answer time; nil before the first request.
	LatencyMS *float64 `json:"latency_ms,omitempty"`
	// Since is when the state last changed; nil before the first check.
	Since *time.Time `json:"since,omitempty"`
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
}

// Transition is the transition period of an application.
type Transition struct {
	Configured *time.Time `json:"configured"`
	Stored     *time.Time `json:"stored"`
	Until      *time.Time `json:"until"`
	Overridden bool       `json:"overridden"`
	Active     bool       `json:"active"`
}

// Event is one record of the event buffer.
type Event struct {
	Schema         string         `json:"schema"`
	TS             string         `json:"ts"`
	ID             string         `json:"id"`
	Seq            uint64         `json:"seq"`
	Event          string         `json:"event"`
	Level          string         `json:"level"`
	Host           string         `json:"host"`
	Profile        string         `json:"profile,omitempty"`
	ConnID         string         `json:"conn_id,omitempty"`
	ClientIP       string         `json:"client_ip,omitempty"`
	ClientPort     int            `json:"client_port,omitempty"`
	TLS            *bool          `json:"tls,omitempty"`
	Account        string         `json:"account,omitempty"`
	AccountHash    string         `json:"account_hash,omitempty"`
	Reason         string         `json:"reason,omitempty"`
	Failures       *int           `json:"failures,omitempty"`
	Upstream       string         `json:"upstream,omitempty"`
	UpstreamServer string         `json:"upstream_server,omitempty"`
	DurationMS     *float64       `json:"duration_ms,omitempty"`
	Data           map[string]any `json:"data"`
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
func (c *Client) AdminLogin(ctx context.Context, who Caller, kind, username, password, code string) (Login, error) {
	in := struct {
		Kind     string `json:"kind"`
		Username string `json:"username"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}{kind, username, password, code}
	var out Login
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"login", in, &out)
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

// AdminEnrollStart is the first step of connecting 2FA by a link: the
// answer holds a new secret.
func (c *Client) AdminEnrollStart(ctx context.Context, who Caller, username, link string) (Enrolment, error) {
	in := struct {
		Username string `json:"username"`
		Link     string `json:"link"`
	}{username, link}
	var out Enrolment
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"enroll/start", in, &out)
}

// AdminEnrollConfirm connects 2FA with a code of the new secret.
func (c *Client) AdminEnrollConfirm(ctx context.Context, who Caller, username, link, code string) error {
	in := struct {
		Username string `json:"username"`
		Link     string `json:"link"`
		Code     string `json:"code"`
	}{username, link, code}
	return c.do(ctx, who, http.MethodPost, adminPrefix+"enroll/confirm", in, nil)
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
