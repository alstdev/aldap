package core

// This file: the applications of the console and the values the console
// keeps that do not apply.

import (
	"context"
	"net/http"
	"time"
)

// Where an application comes from.
const (
	AppFromFile    = "file"
	AppFromConsole = "console"
)

// Kinds of a value that does not apply.
const (
	UnappliedGroup      = "group"
	UnappliedTwice      = "twice"
	UnappliedUnknown    = "unknown"
	UnappliedTransition = "transition"
	UnappliedEdit       = "edit"
	UnappliedApp        = "app"
	UnappliedAppName    = "app_name"
	UnappliedAppListen  = "app_listen"
	UnappliedInvalid    = "invalid"
	UnappliedLocked     = "locked"
	UnappliedPlaintext  = "plaintext"
	UnappliedAPIAddress = "api_address"
	UnappliedAPIClosed  = "api_closed"
)

// Groups of settings the configuration file lets the console change.
const (
	GroupPortal    = "portal"
	GroupPolicy    = "policy"
	GroupGenerator = "generator"
	GroupLink      = "link"
	GroupPrivacy   = "privacy"
)

// ConsoleInfo is what the configuration file lets the console change and
// the notice of the values that do not apply.
type ConsoleInfo struct {
	Apps     bool           `json:"apps"`
	Groups   []string       `json:"groups"`
	ReadOnly bool           `json:"read_only"`
	Notice   *ConsoleNotice `json:"notice,omitempty"`
}

// MayEdit reports whether the console may change a key of the group of
// settings.
func (c *ConsoleInfo) MayEdit(group string) bool {
	if c == nil {
		return false
	}
	for _, g := range c.Groups {
		if g == group {
			return true
		}
	}
	return false
}

// ConsoleNotice lists the values kept that do not apply.
type ConsoleNotice struct {
	Items       []Unapplied `json:"items"`
	Fingerprint string      `json:"fingerprint"`
}

// Twice reports a value the file or the environment gives too, and decides.
func (u Unapplied) Twice() bool { return u.Origin != "" }

// Unapplied is one value kept that does not apply.
type Unapplied struct {
	Kind     string `json:"kind"`
	Group    string `json:"group,omitempty"`
	Profile  string `json:"profile,omitempty"`
	Key      string `json:"key,omitempty"`
	Value    string `json:"value,omitempty"`
	ReadOnly bool   `json:"read_only,omitempty"`
	// Origin (OriginFile or OriginEnvironment) decides instead of the value;
	// Keys are the keys set in both places; File and Stored are the ends of a
	// transition period, the one in force and the one kept.
	Origin string     `json:"origin,omitempty"`
	Keys   []string   `json:"keys,omitempty"`
	File   *time.Time `json:"file,omitempty"`
	Stored *time.Time `json:"stored,omitempty"`
	Detail string     `json:"detail,omitempty"`
}

// ConsoleApp is an application created in the console.
type ConsoleApp struct {
	Name         string   `json:"name"`
	Title        string   `json:"title"`
	Listen       string   `json:"listen"`
	Base         string   `json:"base"`
	Group        string   `json:"group,omitempty"`
	Filter       string   `json:"filter,omitempty"`
	Attrs        []string `json:"attrs"`
	SecondFactor bool     `json:"second_factor,omitempty"`
	BindDN       string   `json:"bind_dn"`
	// DataLocation and TransferBasis are where the application keeps the
	// data of people.
	DataLocation  string    `json:"data_location,omitempty"`
	TransferBasis string    `json:"transfer_basis,omitempty"`
	Created       time.Time `json:"created"`
	CreatedBy     string    `json:"created_by"`
	Changed       time.Time `json:"changed"`
	ChangedBy     string    `json:"changed_by"`
}

// AppRequest creates or changes an application of the console.
type AppRequest struct {
	Name         string   `json:"name,omitempty"`
	Title        string   `json:"title"`
	Listen       string   `json:"listen"`
	Base         string   `json:"base"`
	Group        string   `json:"group"`
	Filter       string   `json:"filter"`
	Attrs        []string `json:"attrs"`
	SecondFactor bool     `json:"second_factor"`
	BindDN       string   `json:"bind_dn"`
	// DataLocation and TransferBasis are where the application keeps the
	// data of people.
	DataLocation  string `json:"data_location,omitempty"`
	TransferBasis string `json:"transfer_basis,omitempty"`
}

// AppPassword is a technical password, given once.
type AppPassword struct {
	Name     string `json:"name"`
	BindDN   string `json:"bind_dn"`
	Password string `json:"password"`
}

// AppValues are the values the console changes over an application of
// the file; nil: not set.
type AppValues struct {
	Title        *string `json:"title,omitempty"`
	Group        *string `json:"group,omitempty"`
	SecondFactor *bool   `json:"second_factor,omitempty"`
	// Password is the password the application takes (AppTakesMain,
	// AppTakesPerProfile, AppTakesMainOrProfile), AppPassword how its own
	// password is set (AppGenerated, AppOwn) and AppPasswordMaxAgeS the
	// age of that password in seconds (0 = no limit): an application that
	// checks the passwords itself (AppConsole.Passwords).
	Password           *string `json:"password,omitempty"`
	AppPassword        *string `json:"app_password,omitempty"`
	AppPasswordMaxAgeS *int64  `json:"app_password_max_age_s,omitempty"`
	// InactiveAfter, InactiveWarning and InactiveRestore are the keys of
	// the lock for inactivity of the application as the file writes them:
	// empty (the general value), "off" or a duration; RestoreSelf or
	// RestoreAdmin (AppConsole.Inactivity).
	InactiveAfter   *string `json:"inactive_after,omitempty"`
	InactiveWarning *string `json:"inactive_warning,omitempty"`
	InactiveRestore *string `json:"inactive_restore,omitempty"`
	// DataLocation and TransferBasis are where the application keeps the
	// data of people (AppConsole.Recipient).
	DataLocation  *string `json:"data_location,omitempty"`
	TransferBasis *string `json:"transfer_basis,omitempty"`
}

// AppConsole is what the console may do with an application.
type AppConsole struct {
	Origin       string      `json:"origin"`
	Editable     bool        `json:"editable"`
	Key          string      `json:"key,omitempty"`
	ReadOnly     bool        `json:"read_only,omitempty"`
	App          *ConsoleApp `json:"app,omitempty"`
	File         *AppValues  `json:"file,omitempty"`
	Stored       *AppValues  `json:"stored,omitempty"`
	GroupFixed   bool        `json:"group_fixed,omitempty"`
	SecretInFile bool        `json:"secret_in_file,omitempty"`
	Listen       []string    `json:"listen,omitempty"`
	TOTP         bool        `json:"totp"`
	// SecondFactor is second_factor of the configuration file.
	SecondFactor string `json:"second_factor,omitempty"`
	// Passwords: the application checks the passwords itself; the console
	// may set which passwords it takes.
	Passwords bool `json:"passwords,omitempty"`
	// Inactivity: the console may set the lock for inactivity of the
	// application.
	Inactivity bool `json:"inactivity,omitempty"`
	// Recipient: the application gets data of people, so it has a place.
	Recipient bool `json:"recipient,omitempty"`
}

// AppForm is what the form of a new application offers.
type AppForm struct {
	Listen []string `json:"listen"`
	TOTP   bool     `json:"totp"`
	// Place: the application needs a place of the data of people.
	Place bool `json:"place,omitempty"`
}

// AppExport is an application of the console as a table of the
// configuration file.
type AppExport struct {
	Name string `json:"name"`
	TOML string `json:"toml"`
}

// AdminAppForm returns what the form of a new application offers.
func (c *Client) AdminAppForm(ctx context.Context, who Caller) (AppForm, error) {
	var out AppForm
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"console/app-form", nil, &out)
}

// AdminAppCreate creates an application of the console and returns its
// technical password, the only time it is given.
func (c *Client) AdminAppCreate(ctx context.Context, who Caller, req AppRequest) (AppPassword, error) {
	var out AppPassword
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"apps", req, &out)
}

// AdminAppUpdate changes an application of the console.
func (c *Client) AdminAppUpdate(ctx context.Context, who Caller, name string, req AppRequest) (App, error) {
	var out App
	return out, c.do(ctx, who, http.MethodPut, adminPrefix+"apps/"+seg(name), req, &out)
}

// AdminAppEdit sets the values of the console over an application of the
// file.
func (c *Client) AdminAppEdit(ctx context.Context, who Caller, name string, req AppValues) (App, error) {
	var out App
	return out, c.do(ctx, who, http.MethodPut, adminPrefix+"apps/"+seg(name)+"/console", req, &out)
}

// AdminAppDelete deletes an application of the console.
func (c *Client) AdminAppDelete(ctx context.Context, who Caller, name string) error {
	return c.do(ctx, who, http.MethodDelete, adminPrefix+"apps/"+seg(name), nil, nil)
}

// AdminAppPassword reissues the technical password of an application of
// the console; the old one stops at once.
func (c *Client) AdminAppPassword(ctx context.Context, who Caller, name string) (AppPassword, error) {
	var out AppPassword
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"apps/"+seg(name)+"/password", nil, &out)
}

// AdminAppExport returns an application of the console as a table of the
// configuration file.
func (c *Client) AdminAppExport(ctx context.Context, who Caller, name string) (AppExport, error) {
	var out AppExport
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"apps/"+seg(name)+"/toml", nil, &out)
}

// AdminNoticeReset takes out of the store the values of the notice that
// are set in two places.
func (c *Client) AdminNoticeReset(ctx context.Context, who Caller, fingerprint string) error {
	in := struct {
		Fingerprint string `json:"fingerprint"`
	}{fingerprint}
	return c.do(ctx, who, http.MethodPost, adminPrefix+"console/notice/reset", in, nil)
}

// AdminNoticeClose closes the notice of the values that do not apply.
func (c *Client) AdminNoticeClose(ctx context.Context, who Caller, fingerprint string) error {
	in := struct {
		Fingerprint string `json:"fingerprint"`
	}{fingerprint}
	return c.do(ctx, who, http.MethodPost, adminPrefix+"console/notice/close", in, nil)
}
