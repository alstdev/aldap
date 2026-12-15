package main

// This file: the administrators from the directory for the web API (SPEC
// §19.2): the sign-in against the administrator selection of the store,
// the connection of 2FA with a link and the role of a signed-in account.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"aldap/internal/api"
	"aldap/internal/dirstate"
	"aldap/internal/store"
	"aldap/internal/totp"
	"aldap/internal/upstream"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// adminKeyPrefix separates the panel 2FA and the admin_2fa link of an
// account from its own 2FA and password link: a user cannot give itself
// the 2FA of the panel (SPEC §19.2).
const adminKeyPrefix = "admin:"

// enrolTTL is how long a 2FA secret shown for confirmation stays valid.
const enrolTTL = 15 * time.Minute

// totpIssuer names ALDAP in the authenticator application.
const totpIssuer = "ALDAP"

// errProbe stops RedeemLink after the check of the code: the link stays.
var errProbe = errors.New("link checked")

// pendingSecret is a 2FA secret shown to an administrator and not yet
// confirmed. It lives in memory only.
type pendingSecret struct {
	secret  []byte
	expires time.Time
}

// enrolments holds the pending secrets by administrator key.
type enrolments struct {
	mu sync.Mutex
	m  map[string]pendingSecret
}

func (e *enrolments) put(key string, secret []byte, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.m == nil {
		e.m = map[string]pendingSecret{}
	}
	for k, p := range e.m {
		if !now.Before(p.expires) {
			wipe(p.secret)
			delete(e.m, k)
		}
	}
	if old, ok := e.m[key]; ok {
		wipe(old.secret)
	}
	e.m[key] = pendingSecret{secret: secret, expires: now.Add(enrolTTL)}
}

// get returns a copy of the pending secret of key.
func (e *enrolments) get(key string, now time.Time) ([]byte, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p, ok := e.m[key]
	if !ok || !now.Before(p.expires) {
		return nil, false
	}
	return append([]byte(nil), p.secret...), true
}

func (e *enrolments) drop(key string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if p, ok := e.m[key]; ok {
		wipe(p.secret)
		delete(e.m, key)
	}
}

// adminVaultAccount names the panel 2FA of an administrator for
// internal/vault.
func adminVaultAccount(a *dirstate.Account) vault.Account {
	return vault.Account{Key: adminKeyPrefix + a.Key(), Name: a.Name()}
}

// adminStore returns the open store of a configuration with role groups.
func (c *controller) adminStore() (*daemon, *vaultState, error) {
	d := c.daemon()
	v := d.state.vault
	switch {
	case v == nil:
		return d, nil, api.ErrNoStore
	case len(d.cfg.Web.Admin.Groups()) == 0:
		return d, nil, fmt.Errorf("%w: [web.admin] has no role group", api.ErrNotFound)
	case v.Locked():
		return d, nil, api.ErrStoreLocked
	case v.keys.moving(d.cfg.Web.Admin.UpstreamName(d.cfg)):
		return d, nil, errKeysMoving
	}
	return d, v, nil
}

// findAdmin finds the one administrator a name denotes in the selection.
func (v *vaultState) findAdmin(name string) (dirstate.Admin, bool, error) {
	admins, err := v.selection()
	if err != nil {
		return dirstate.Admin{}, false, err
	}
	match := accountMatcher(name)
	var found *dirstate.Admin
	for i := range admins {
		if !match(&admins[i].Account) {
			continue
		}
		if found != nil {
			return dirstate.Admin{}, false, nil // two accounts: none is meant
		}
		found = &admins[i]
	}
	if found == nil {
		return dirstate.Admin{}, false, nil
	}
	return *found, true, nil
}

// adminAllowed reports whether the directory and the blocks here let the
// administrator in.
func (d *daemon) adminAllowed(v *vaultState, a *dirstate.Account) bool {
	return a.Refusal(v.now(), d.cfg.Directory.RespectLockout) == "" && !v.blocks.BlockedAccount(a)
}

// AdminsEnabled implements webapi.Directory.
func (c *controller) AdminsEnabled() bool {
	d := c.daemon()
	return d.state.vault != nil && len(d.cfg.Web.Admin.Groups()) > 0
}

// AdminName implements webapi.Directory.
func (c *controller) AdminName(name string) (string, string) {
	_, v, err := c.adminStore()
	if err != nil {
		return "", ""
	}
	adm, ok, err := v.findAdmin(name)
	if err != nil || !ok {
		return "", ""
	}
	return adm.Account.Name(), adm.Account.Key()
}

// AdminSignIn implements webapi.Directory. The order is that of SPEC
// §19.2: the role, the access state, connected 2FA, the password, the
// code. Without connected 2FA the password is not looked at, so
// membership in a group alone opens nothing; the code is checked last,
// so a guess of the password never uses up a code.
func (c *controller) AdminSignIn(ctx context.Context, name, password, code string) (webapi.SignIn, error) {
	d, v, err := c.adminStore()
	if err != nil {
		return webapi.SignIn{}, err
	}
	if d.adminRefused() {
		// Before the name is looked up: the answer is the same for every
		// name (SPEC §32.4).
		return webapi.SignIn{}, errServiceRefused
	}
	adm, ok, err := v.findAdmin(name)
	if err != nil {
		return webapi.SignIn{}, err
	}
	if !ok {
		// In vault mode an unknown name costs one hash, like a wrong password.
		if v.pw != nil && password != "" {
			if err := v.pw.Dummy(ctx, []byte(password)); err != nil {
				return webapi.SignIn{}, err
			}
			return webapi.SignIn{Reason: webapi.ReasonInvalid, Checked: true}, nil
		}
		return webapi.SignIn{Reason: webapi.ReasonInvalid}, nil
	}
	acct := &adm.Account
	if !d.adminAllowed(v, acct) {
		return webapi.SignIn{Reason: webapi.ReasonNoAccess}, nil
	}
	twoFA := adminVaultAccount(acct)
	enrolled, err := v.twofa.TOTPEnrolled(twoFA.Key)
	if err != nil {
		return webapi.SignIn{}, err
	}
	if !enrolled {
		return webapi.SignIn{Reason: webapi.ReasonNotEnrolled}, nil
	}
	if password == "" {
		return webapi.SignIn{Reason: webapi.ReasonInvalid}, nil
	}
	passOK, err := c.adminPassword(ctx, d, v, acct, password)
	if err != nil {
		return webapi.SignIn{}, err
	}
	if !passOK {
		return webapi.SignIn{Reason: webapi.ReasonInvalid, Checked: true}, nil
	}
	codeOK, err := v.twofa.CheckTOTP(twoFA.Key, code)
	if err != nil {
		return webapi.SignIn{}, err
	}
	if !codeOK {
		return webapi.SignIn{Reason: webapi.ReasonTOTPInvalid, Checked: true}, nil
	}
	return webapi.SignIn{Admin: webapi.DirAdmin{Key: acct.Key(), Name: acct.Name(), Role: adm.Role}, Checked: true}, nil
}

// adminPassword checks the password of an administrator: the own password
// in vault mode, a bind to the directory of [web.admin] in proxy mode
// (SPEC §19.2). The password of the directory is used for this one bind
// and kept nowhere.
func (c *controller) adminPassword(ctx context.Context, d *daemon, v *vaultState, a *dirstate.Account, password string) (bool, error) {
	if v.pw != nil {
		out, err := v.pw.Check(ctx, a.Key(), []byte(password))
		if err != nil {
			return false, err
		}
		if out == vault.NoPassword {
			// No own password yet: the same cost as a wrong one.
			if err := v.pw.Dummy(ctx, []byte(password)); err != nil {
				return false, err
			}
		}
		return out == vault.OK, nil
	}
	up := d.upstreams[d.cfg.Web.Admin.UpstreamName(d.cfg)]
	if up == nil {
		return false, fmt.Errorf("%w: the directory of [web.admin] is not configured", api.ErrUnavailable)
	}
	err := up.UserBind(ctx, a.DN, password)
	var be *upstream.BindError
	switch {
	case err == nil:
		return true, nil
	case errors.As(err, &be) && be.Reason != upstream.ReasonUpstreamError:
		return false, nil
	}
	return false, fmt.Errorf("%w: %v", api.ErrUnavailable, err) //nolint:errorlint // one sentinel, the cause as text
}

// AdminCode implements webapi.Directory.
func (c *controller) AdminCode(key, code string) bool {
	_, v, err := c.adminStore()
	if err != nil {
		return false
	}
	ok, err := v.twofa.CheckTOTP(adminKeyPrefix+key, code)
	return err == nil && ok
}

// AdminRole implements webapi.Directory: the role of the selection while
// the account has access; "" otherwise.
func (c *controller) AdminRole(key string) string {
	d, v, err := c.adminStore()
	if err != nil {
		return ""
	}
	admins, err := v.selection()
	if err != nil {
		return ""
	}
	for i := range admins {
		if a := &admins[i]; a.Account.Key() == key {
			if !d.adminAllowed(v, &a.Account) {
				return ""
			}
			return a.Role
		}
	}
	return ""
}

// panelRole returns the role an account of the directory copy has in the
// panel by the groups of the directory ("" for none), whatever its access
// state: a blocked or disabled administrator gets the role back with its
// access. Without [web.admin] role groups no account has one. A selection
// that cannot be read is an error, never "no role".
func (d *daemon) panelRole(a *dirstate.Account) (string, error) {
	v := d.state.vault
	if v == nil || len(d.cfg.Web.Admin.Groups()) == 0 {
		return "", nil
	}
	if v.Locked() {
		return "", api.ErrStoreLocked
	}
	admins, err := v.selection()
	if err != nil {
		return "", vaultAPIError(err)
	}
	key := a.Key()
	for i := range admins {
		if admins[i].Account.Key() == key {
			return admins[i].Role, nil
		}
	}
	return "", nil
}

// enrolAccount resolves the administrator of a link: nil for a name that
// denotes no administrator with access, which RedeemLink answers like a
// wrong code.
func (c *controller) enrolAccount(name string) (*vaultState, *vault.Account, error) {
	d, v, err := c.adminStore()
	if err != nil {
		return nil, nil, err
	}
	adm, ok, err := v.findAdmin(name)
	if err != nil {
		return nil, nil, err
	}
	if !ok || !d.adminAllowed(v, &adm.Account) {
		return v, nil, nil
	}
	a := adminVaultAccount(&adm.Account)
	return v, &a, nil
}

// enrolError maps the errors of a link to those of the web API.
func enrolError(err error) error {
	switch {
	case errors.Is(err, vault.ErrLink), errors.Is(err, vault.ErrNotFound):
		return webapi.ErrRefused
	case errors.Is(err, vault.ErrCode):
		return webapi.ErrCode
	case errors.Is(err, store.ErrLocked):
		return api.ErrStoreLocked
	}
	return err
}

// EnrollStart implements webapi.Directory: the link is checked and stays
// valid; a new secret waits in memory for its confirmation.
func (c *controller) EnrollStart(_ context.Context, name, link string) (webapi.Enrolment, error) {
	v, acct, err := c.enrolAccount(name)
	if err != nil {
		return webapi.Enrolment{}, err
	}
	err = v.twofa.RedeemLink(acct, link, vault.PurposeAdmin2FA, func() error { return errProbe })
	if !errors.Is(err, errProbe) {
		if err == nil {
			err = webapi.ErrRefused // never: the probe always stops the redemption
		}
		return webapi.Enrolment{}, enrolError(err)
	}
	secret, err := totp.NewSecret()
	if err != nil {
		return webapi.Enrolment{}, err
	}
	text := totp.EncodeSecret(secret)
	c.pending.put(acct.Key, secret, v.now())
	return webapi.Enrolment{Account: acct.Name, Secret: text, URI: totp.KeyURI(totpIssuer, acct.Name, text)}, nil
}

// EnrollConfirm implements webapi.Directory: the code confirms the
// secret of EnrollStart, the secret is kept and the link is used up.
func (c *controller) EnrollConfirm(_ context.Context, name, link, code string) (string, error) {
	v, acct, err := c.enrolAccount(name)
	if err != nil {
		return "", err
	}
	var secret []byte
	if acct != nil {
		secret, _ = c.pending.get(acct.Key, v.now())
	}
	defer wipe(secret)
	err = v.twofa.RedeemLink(acct, link, vault.PurposeAdmin2FA, func() error {
		if secret == nil {
			return webapi.ErrRefused // the page was not opened with this link
		}
		return v.twofa.EnrollTOTP(*acct, secret, code, acct.Name)
	})
	if err != nil {
		return "", enrolError(err)
	}
	c.pending.drop(acct.Key)
	// The sessions know the account by its key without the prefix of
	// adminVaultAccount.
	return strings.TrimPrefix(acct.Key, adminKeyPrefix), nil
}
