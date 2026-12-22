package core

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// Decisions about a held update of a directory copy.
const (
	DecisionApprove = "approve"
	DecisionReject  = "reject"
)

// Link is a created one-time link. Code is in this answer only. URL is
// the address that opens the user page with the code; empty when the
// core does not know the address of the user page.
type Link struct {
	Account string    `json:"account"`
	Code    string    `json:"code"`
	Purpose string    `json:"purpose"`
	Expires time.Time `json:"expires"`
	URL     string    `json:"url"`
}

// SettingsUpdate is the full set of values kept in the storage: a value
// that is absent goes back to the configuration.
type SettingsUpdate struct {
	Policy   *PolicyOverride   `json:"policy,omitempty"`
	LinkTTLS *int64            `json:"link_ttl_s,omitempty"`
	Page     *UserPageOverride `json:"page,omitempty"`
	Privacy  *PrivacyOverride  `json:"privacy,omitempty"`
	// ConfirmNames are the user names the administrator keeps in the own
	// hint under the user name (code confirm, Error.Names).
	ConfirmNames []string `json:"confirm_names,omitempty"`
}

// AdminStepUp checks a fresh 2FA code of the signed-in administrator; a
// sensitive action needs it when the last check is too old. ErrCode: the
// code was not accepted (it counts as a failed sign-in).
func (c *Client) AdminStepUp(ctx context.Context, who Caller, code string) error {
	in := struct {
		Code string `json:"code"`
	}{code}
	return c.do(ctx, who, http.MethodPost, adminPrefix+"step-up", in, nil)
}

// AdminBlock blocks an account here; a nil until blocks it until an
// administrator removes the block. ErrConflict: it is blocked already.
func (c *Client) AdminBlock(ctx context.Context, who Caller, account, reason string, until *time.Time) error {
	in := struct {
		Reason string     `json:"reason"`
		Until  *time.Time `json:"until"`
	}{reason, until}
	return c.do(ctx, who, http.MethodPost, adminPrefix+"users/"+seg(account)+"/block", in, nil)
}

// AdminUnblock removes the block of an account.
func (c *Client) AdminUnblock(ctx context.Context, who Caller, account string) error {
	return c.do(ctx, who, http.MethodDelete, adminPrefix+"users/"+seg(account)+"/block", nil, nil)
}

// AdminUserLink creates the link for setting the password of an account;
// a new link replaces the previous one.
func (c *Client) AdminUserLink(ctx context.Context, who Caller, account string) (Link, error) {
	var out Link
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"users/"+seg(account)+"/link", nil, &out)
}

// AdminUserLinkRevoke cancels the link of an account.
func (c *Client) AdminUserLinkRevoke(ctx context.Context, who Caller, account string) error {
	return c.do(ctx, who, http.MethodDelete, adminPrefix+"users/"+seg(account)+"/link", nil, nil)
}

// AdminUserTOTPLink creates the link for connecting 2FA of an account; a
// new link replaces the previous one. ErrConflict: 2FA is connected.
func (c *Client) AdminUserTOTPLink(ctx context.Context, who Caller, account string) (Link, error) {
	var out Link
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"users/"+seg(account)+"/totp-link", nil, &out)
}

// AdminUserTOTPLinkRevoke cancels that link.
func (c *Client) AdminUserTOTPLinkRevoke(ctx context.Context, who Caller, account string) error {
	return c.do(ctx, who, http.MethodDelete, adminPrefix+"users/"+seg(account)+"/totp-link", nil, nil)
}

// AdminPasswordRemove removes the own password of an account: the person
// signs in to the user page with the password of the directory again.
func (c *Client) AdminPasswordRemove(ctx context.Context, who Caller, account string) error {
	return c.do(ctx, who, http.MethodDelete, adminPrefix+"users/"+seg(account)+"/password", nil, nil)
}

// AdminTOTPReset disconnects the 2FA an account uses for applications.
func (c *Client) AdminTOTPReset(ctx context.Context, who Caller, account string) error {
	return c.do(ctx, who, http.MethodDelete, adminPrefix+"users/"+seg(account)+"/totp", nil, nil)
}

// AdminAppPasswordRevoke revokes the password of the application of
// profile of an account, or every one with profile "".
func (c *Client) AdminAppPasswordRevoke(ctx context.Context, who Caller, account, profile string) error {
	path := adminPrefix + "users/" + seg(account) + "/app-passwords"
	if profile != "" {
		path += "/" + seg(profile)
	}
	return c.do(ctx, who, http.MethodDelete, path, nil, nil)
}

// AdminRequireChange asks for a new password of an account before its
// next use: kind is AgeKindMain, AgeKindConsole or AgeKindApp with the
// profile of the application. ErrNotFound: the account has no such
// password; ErrForbidden: the role of the session does not act on an
// account with a role in the console.
func (c *Client) AdminRequireChange(ctx context.Context, who Caller, account, kind, profile string) error {
	in := struct {
		Kind    string `json:"kind"`
		Profile string `json:"profile,omitempty"`
	}{kind, profile}
	return c.do(ctx, who, http.MethodPost, adminPrefix+"users/"+seg(account)+"/require-change", in, nil)
}

// AdminUnlock removes the temporary locks of an account or an address:
// every lock when scope is empty, otherwise the one in scope (ScopeApp
// with profile, ScopeAll, ScopeDirectory).
func (c *Client) AdminUnlock(ctx context.Context, who Caller, target, key, scope, profile string) error {
	path := adminPrefix + "locks/" + seg(target) + "/" + seg(key)
	if scope != "" {
		q := url.Values{"scope": {scope}}
		if profile != "" {
			q.Set("profile", profile)
		}
		path += "?" + q.Encode()
	}
	return c.do(ctx, who, http.MethodDelete, path, nil, nil)
}

// AdminLock locks an address or an account by hand for d; the reason is
// optional. ErrInvalid: the address or the account name is not valid.
func (c *Client) AdminLock(ctx context.Context, who Caller, target, key string, d time.Duration, reason string) (Lock, error) {
	in := struct {
		Target   string `json:"target"`
		Key      string `json:"key"`
		Duration string `json:"duration"`
		Reason   string `json:"reason,omitempty"`
	}{target, key, d.String(), reason}
	var out Lock
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"locks", in, &out)
}

// AdminSetLockdown switches the protection mode on or off.
func (c *Client) AdminSetLockdown(ctx context.Context, who Caller, on bool) error {
	in := struct {
		State string `json:"state"`
	}{"off"}
	if on {
		in.State = "on"
	}
	return c.do(ctx, who, http.MethodPost, adminPrefix+"lockdown", in, nil)
}

// AdminSync starts an update of the directory copy of an application.
func (c *Client) AdminSync(ctx context.Context, who Caller, profile string) error {
	return c.do(ctx, who, http.MethodPost, adminPrefix+"apps/"+seg(profile)+"/sync", nil, nil)
}

// AdminLearn starts learning the normal activity again for d and returns
// the end of the learning.
func (c *Client) AdminLearn(ctx context.Context, who Caller, d time.Duration) (time.Time, error) {
	in := struct {
		Duration string `json:"duration"`
	}{d.String()}
	var out struct {
		Until time.Time `json:"until"`
	}
	return out.Until, c.do(ctx, who, http.MethodPost, adminPrefix+"baseline/learn", in, &out)
}

// AdminCheckUpstreams checks every directory again at once («Check
// now»).
func (c *Client) AdminCheckUpstreams(ctx context.Context, who Caller) error {
	return c.do(ctx, who, http.MethodPost, adminPrefix+"upstreams/check", nil, nil)
}

// AdminTransition sets the end of the transition period of an
// application; a nil until returns it to the configuration.
func (c *Client) AdminTransition(ctx context.Context, who Caller, profile string, until *time.Time) error {
	path := adminPrefix + "apps/" + seg(profile) + "/transition"
	if until == nil {
		return c.do(ctx, who, http.MethodDelete, path, nil, nil)
	}
	in := struct {
		Until *time.Time `json:"until"`
	}{until}
	return c.do(ctx, who, http.MethodPut, path, in, nil)
}

// AdminAdminLink creates the link with which an administrator from the
// directory connects the 2FA of the panel.
func (c *Client) AdminAdminLink(ctx context.Context, who Caller, account string) (Link, error) {
	var out Link
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"admins/"+seg(account)+"/link", nil, &out)
}

// AdminAdminLinkRevoke cancels the console link of an administrator
// that is not used yet.
func (c *Client) AdminAdminLinkRevoke(ctx context.Context, who Caller, account string) error {
	return c.do(ctx, who, http.MethodDelete, adminPrefix+"admins/"+seg(account)+"/link", nil, nil)
}

// Codes of the refusals of the actions on the service.
const (
	// CodeInvalidConfig: the configuration file has errors; nothing
	// changed.
	CodeInvalidConfig = "invalid_config"
	// CodeNoBackupDir: the scheduled copies of the store are off.
	CodeNoBackupDir = "no_backup_dir"
	// CodeBackupRecent: a copy was written a moment ago.
	CodeBackupRecent = "backup_recent"
	// CodeBackupFailed: the copy failed on the server.
	CodeBackupFailed = "backup_failed"
)

// AdminReload reads the configuration file again; a refusal with
// CodeInvalidConfig leaves the configuration in force as it was.
func (c *Client) AdminReload(ctx context.Context, who Caller) error {
	return c.do(ctx, who, http.MethodPost, adminPrefix+"reload", nil, nil)
}

// BackupCopy is a copy of the store written on the server; File is its
// name in the directory of the scheduled copies.
type BackupCopy struct {
	File  string    `json:"file"`
	Taken time.Time `json:"taken"`
	Bytes int64     `json:"bytes"`
}

// AdminBackupNow writes a copy of the store into the directory of the
// scheduled copies at once; refusals with CodeNoBackupDir,
// CodeBackupRecent and CodeBackupFailed.
func (c *Client) AdminBackupNow(ctx context.Context, who Caller) (BackupCopy, error) {
	var out BackupCopy
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"store/backup", nil, &out)
}

// AdminStoreUnlock asks for the second key half of the store once more
// and returns the state of the store: locked when the half did not come.
func (c *Client) AdminStoreUnlock(ctx context.Context, who Caller) (Store, error) {
	var out Store
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"store/unlock", nil, &out)
}

// AdminSettingsPut replaces the values kept in the storage and returns
// the settings in force. ErrInvalid: a value is out of bounds and nothing
// was written.
func (c *Client) AdminSettingsPut(ctx context.Context, who Caller, in SettingsUpdate) (Settings, error) {
	var out Settings
	return out, c.do(ctx, who, http.MethodPut, adminPrefix+"settings", in, &out)
}

// AdminHeldDecide approves or rejects the held update of a directory
// copy. id names the update the administrator looked at: ErrConflict
// when another one is held by now.
func (c *Client) AdminHeldDecide(ctx context.Context, who Caller, profile, decision, id string) error {
	in := struct {
		Decision string `json:"decision"`
		ID       string `json:"id,omitempty"`
	}{decision, id}
	return c.do(ctx, who, http.MethodPost, adminPrefix+"sync/"+seg(profile)+"/held", in, nil)
}

// Bounds of the settings, as the core checks them. The forms of the
// panel show them next to the fields and refuse other values before the
// core is asked; the core checks every value again.
const (
	PolicyMinLength    = 8
	PolicyMaxMinLength = 128
	PolicyMaxLength    = 1024
	PolicyMaxHistory   = 24
	GeneratorMinWords  = 3
	GeneratorMaxWords  = 8
	GeneratorMinLength = 8
	GeneratorMaxLength = 128
	OrgNameMaxLen      = 128
	UsernameHintMaxLen = 128
	SupportMaxLen      = 512
	// TermsMaxLen bounds the address of the terms of use, in bytes.
	TermsMaxLen = 2048
	// Kinds of the password generator.
	GeneratorWords = "words"
	GeneratorChars = "chars"
)
