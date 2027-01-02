package main

// This file: the administrators from the directory for the web API (SPEC
// §19.2): the sign-in against the administrator selection of the store,
// the connection of 2FA with a link and the role of a signed-in account.

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"aldap/internal/api"
	"aldap/internal/dirstate"
	"aldap/internal/ratelimit"
	"aldap/internal/store"
	"aldap/internal/totp"
	"aldap/internal/upstream"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// adminKeyPrefix is the key prefix the console 2FA and its links were
// kept under before one 2FA per account (SPEC §32.1). vault.MergeTOTP
// moves them at the unlock; the erasure and the move of keys still cover
// a store it could not move.
const adminKeyPrefix = "admin:"

// enrolTTL is how long a step of a console link waits for the next one.
const enrolTTL = 15 * time.Minute

// errProbe stops RedeemLink after the check of the code: the link stays.
var errProbe = errors.New("link checked")

// pendingLink is a console link half taken: the hash of the console
// password of its first step (server.mode = vault or standalone) and the
// 2FA secret shown for confirmation. It lives in memory only.
type pendingLink struct {
	hash    string
	secret  []byte
	expires time.Time
}

// enrolments holds the console links half taken by administrator key.
type enrolments struct {
	mu sync.Mutex
	m  map[string]pendingLink
}

// sweep drops what expired. e.mu is held.
func (e *enrolments) sweep(now time.Time) {
	for k, p := range e.m {
		if !now.Before(p.expires) {
			wipe(p.secret)
			delete(e.m, k)
		}
	}
}

// putHash keeps the console password of the first step; a secret shown
// before it is dropped, so the step of the app starts again.
func (e *enrolments) putHash(key, hash string, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.m == nil {
		e.m = map[string]pendingLink{}
	}
	e.sweep(now)
	if old, ok := e.m[key]; ok {
		wipe(old.secret)
	}
	e.m[key] = pendingLink{hash: hash, expires: now.Add(enrolTTL)}
}

// putSecret keeps the 2FA secret shown, next to the console password of
// the first step.
func (e *enrolments) putSecret(key string, secret []byte, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.m == nil {
		e.m = map[string]pendingLink{}
	}
	e.sweep(now)
	p := e.m[key]
	wipe(p.secret)
	p.secret, p.expires = secret, now.Add(enrolTTL)
	e.m[key] = p
}

// get returns the half-taken link of key with a copy of its secret.
func (e *enrolments) get(key string, now time.Time) (pendingLink, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p, ok := e.m[key]
	if !ok || !now.Before(p.expires) {
		return pendingLink{}, false
	}
	p.secret = append([]byte(nil), p.secret...)
	return p, true
}

func (e *enrolments) drop(key string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if p, ok := e.m[key]; ok {
		wipe(p.secret)
		delete(e.m, key)
	}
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
// administrator in, who waits for no decision about the name (SPEC §50.3).
func (d *daemon) adminAllowed(v *vaultState, a *dirstate.Account) bool {
	return a.Refusal(v.now(), d.cfg.Directory.RespectLockout) == "" && !v.blocks.BlockedAccount(a) && !v.names.held(a.Key())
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
// §19.2: the role, the access state, the 2FA connected with a link, the
// password, the code. Without that 2FA the password is not looked at, so
// membership in a group alone opens nothing, and a 2FA the person
// connected on the user page opens nothing here (SPEC §32.1); the code is
// checked last, so a guess of the password never uses up a code.
func (c *controller) AdminSignIn(ctx context.Context, name, password, code string) (webapi.SignIn, error) {
	d, v, err := c.adminStore()
	if err != nil {
		return webapi.SignIn{}, err
	}
	refused := d.adminRefused()
	if refused && v.pw == nil {
		// proxy: the password is checked in the directory that refuses
		// ALDAP, so the refusal comes before the name is looked up, the
		// same for every name (SPEC §32.4).
		return webapi.SignIn{}, errServiceRefused
	}
	adm, ok, err := v.findAdmin(name)
	if err != nil {
		return webapi.SignIn{}, err
	}
	if !ok {
		return v.adminUnseen(ctx, password, d.unknownReason(name))
	}
	acct := &adm.Account
	if !d.adminAllowed(v, acct) {
		return v.adminUnseen(ctx, password, v.noAccessReason(acct))
	}
	linked, err := v.linkedTOTP(acct.Key())
	if err != nil {
		return webapi.SignIn{}, err
	}
	if !linked {
		return v.adminUnseen(ctx, password, webapi.ReasonNotEnrolled)
	}
	if password == "" {
		return webapi.SignIn{Reason: webapi.ReasonInvalid}, nil
	}
	out, err := c.adminPassword(ctx, d, v, acct, password)
	if errors.Is(err, webapi.ErrLocked) {
		return webapi.SignIn{Reason: webapi.ReasonBlocked}, nil
	}
	if reason := unboundReason(err); reason != "" {
		return webapi.SignIn{Reason: reason}, nil
	}
	if err != nil {
		return webapi.SignIn{}, err
	}
	switch out {
	case vault.OK:
	case vault.NoPassword:
		return webapi.SignIn{Reason: webapi.ReasonNoConsolePassword, Checked: true}, nil
	case vault.Wrong:
		return webapi.SignIn{Reason: webapi.ReasonInvalid, Checked: true}, nil
	}
	switch state, err := v.twofa.CheckTOTP(acct.Key(), code); {
	case err != nil:
		return webapi.SignIn{}, err
	case state == vault.CodeNeighbor:
		return webapi.SignIn{Reason: webapi.ReasonTOTPNeighbor, Checked: true}, nil
	case state != vault.CodeGood:
		return webapi.SignIn{Reason: webapi.ReasonTOTPInvalid, Checked: true}, nil
	}
	if refused {
		// After the console password and the code: only an administrator
		// learns why the sign-in stopped; a wrong password or code gets
		// the common refusal above and counts (mockup
		// admin-sign-in-stopped).
		return webapi.SignIn{Checked: true}, api.ErrServiceRefused
	}
	return v.adminSignedIn(acct, adm.Role, password), nil
}

// AdminDirectoryTime implements webapi.Directory: the directory of
// [web.admin] checks the passwords in proxy mode alone; with console
// passwords every refusal costs a hash instead (adminUnseen).
func (c *controller) AdminDirectoryTime() time.Duration {
	d := c.daemon()
	if d == nil || d.state.vault == nil || d.state.vault.pw != nil {
		return 0
	}
	return d.passwordTime(d.cfg.Web.Admin.UpstreamName(d.cfg))
}

// adminUnseen is the refusal of a sign-in whose password is not looked at.
// With a store of passwords it costs the same hash as a wrong password, so
// its time does not tell the name of an administrator from an unknown one.
func (v *vaultState) adminUnseen(ctx context.Context, password, reason string) (webapi.SignIn, error) {
	if v.pw == nil || password == "" {
		return webapi.SignIn{Reason: reason}, nil
	}
	if err := v.pw.Dummy(ctx, []byte(password)); err != nil {
		return webapi.SignIn{}, err
	}
	return webapi.SignIn{Reason: reason, Checked: true}, nil
}

// adminSignedIn is the answer to a right console password and code. It is
// compared with the breached list after the code: under must_change a
// breached console password opens only its change in this very session;
// the answer says when the password is past its age or must be changed
// (SPEC §31.9).
func (v *vaultState) adminSignedIn(acct *dirstate.Account, role, password string) webapi.SignIn {
	v.checkSignIn(vaultAccount(*acct), vault.AgeConsole, []byte(password), true)
	res := webapi.SignIn{Admin: webapi.DirAdmin{Key: acct.Key(), Name: acct.Name(), Role: role}, Checked: true,
		Expired: v.passwordExpired(acct.Key(), vault.AgeConsole)}
	if f, err := v.consoleFlags(acct.Key()); err == nil && !res.Expired {
		res.Cause = f.Required
	}
	return res
}

// linkedTOTP reports whether the account has a 2FA connected with a link
// from an administrator: the only one the console accepts (SPEC §32.1).
func (v *vaultState) linkedTOTP(key string) (bool, error) {
	t, ok, err := v.twofa.TOTPOf(key)
	if err != nil {
		return false, err
	}
	return ok && t.Origin == vault.OriginLink, nil
}

// adminPassword checks the password of an administrator: the console
// password in vault and standalone mode (SPEC §32.2), a bind to the
// directory of [web.admin] in proxy mode (SPEC §19.2). The password of the
// directory is used for this one bind and kept nowhere. The lock of the
// directory applies to it and a refused one counts towards that lock, as
// for a bind (SPEC §38.1): webapi.ErrLocked while the account is locked. The
// errors of unboundReason say that no password was sent.
func (c *controller) adminPassword(ctx context.Context, d *daemon, v *vaultState, a *dirstate.Account, password string) (vault.Outcome, error) {
	if v.pw != nil {
		out, err := v.pw.CheckConsolePassword(ctx, a.Key(), []byte(password))
		if err != nil {
			return vault.Wrong, err
		}
		if out == vault.NoPassword {
			// No console password yet: the same cost as a wrong one.
			if err := v.pw.Dummy(ctx, []byte(password)); err != nil {
				return vault.Wrong, err
			}
		}
		return out, nil
	}
	uname := d.cfg.Web.Admin.UpstreamName(d.cfg)
	up := d.upstreams[uname]
	if up == nil {
		return vault.Wrong, fmt.Errorf("%w: the directory of [web.admin] is not configured", api.ErrUnavailable)
	}
	page, err := d.state.limiter.UserPage(d.cfg.Ratelimit)
	if err != nil {
		return vault.Wrong, fmt.Errorf("%w: %v", api.ErrUnavailable, err) //nolint:errorlint // one sentinel, the cause as text
	}
	try, ok := page.PageTry(ratelimit.AccountKey(a.Name()), true)
	if !ok {
		return vault.Wrong, webapi.ErrLocked
	}
	defer try.Done()
	_, err = up.BindPerson(ctx, d.entryOf(uname, a), password)
	var be *upstream.BindError
	switch {
	case err == nil:
		return vault.OK, nil
	case errors.As(err, &be) && be.Reason != upstream.ReasonUpstreamError:
		try.Failed(true)
		return vault.Wrong, nil
	case errors.Is(err, upstream.ErrNotThere), errors.Is(err, errEntryBlocked):
		try.Failed(false) // the directory checked no password
		return vault.Wrong, err
	case errors.Is(err, upstream.ErrNoAnswer):
		try.NoAnswer()
	}
	return vault.Wrong, fmt.Errorf("%w: %v", api.ErrUnavailable, err) //nolint:errorlint // one sentinel, the cause as text
}

// AdminCode implements webapi.Directory: a code of the 2FA connected with
// a link.
func (c *controller) AdminCode(key, code string) error {
	_, v, err := c.adminStore()
	if err != nil {
		return webapi.ErrCode
	}
	if linked, err := v.linkedTOTP(key); err != nil || !linked {
		return webapi.ErrCode
	}
	state, err := v.twofa.CheckTOTP(key, code)
	if err != nil {
		return webapi.ErrCode
	}
	return codeRefusal(state)
}

// codeRefusal is the refusal of a 2FA code in the web API; nil for a good
// one.
func codeRefusal(state vault.CodeState) error {
	switch state {
	case vault.CodeGood:
		return nil
	case vault.CodeNeighbor:
		return webapi.ErrCodeNeighbor
	default:
		return webapi.ErrCode
	}
}

// codeError maps vault.ErrCode to the refusal of the web API and leaves
// every other error as it is.
func codeError(err error) error {
	switch {
	case errors.Is(err, vault.ErrCodeNeighbor):
		return webapi.ErrCodeNeighbor
	case errors.Is(err, vault.ErrCode):
		return webapi.ErrCode
	}
	return err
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
// access. A role whose loss is not confirmed still counts: the limits of the
// account go by it.
func (d *daemon) panelRole(a *dirstate.Account) (string, error) {
	roles, err := d.panelRoles()
	return roles[a.Key()], err
}

// panelRoles returns the roles in the panel by account key. Without
// [web.admin] role groups no account has one. A selection that cannot be
// read is an error, never "no role".
func (d *daemon) panelRoles() (map[string]string, error) {
	v := d.state.vault
	if v == nil || len(d.cfg.Web.Admin.Groups()) == 0 {
		return nil, nil //nolint:nilnil // nobody has a role
	}
	if v.Locked() {
		return nil, api.ErrStoreLocked
	}
	admins, err := v.guarded()
	if err != nil {
		return nil, vaultAPIError(err)
	}
	roles := make(map[string]string, len(admins))
	for i := range admins {
		roles[admins[i].Account.Key()] = admins[i].Had()
	}
	return roles, nil
}

// enrolAccount resolves the administrator of a console link: nil for a
// name that denotes no administrator with access, which RedeemLink
// answers like a wrong code.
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
	a := d.passwordAccount(adm.Account)
	return v, &a, nil
}

// enrolError maps the errors of a link to those of the web API.
func enrolError(err error) error {
	switch {
	case errors.Is(err, vault.ErrLink), errors.Is(err, vault.ErrNotFound):
		return webapi.ErrRefused
	case errors.Is(err, store.ErrLocked):
		return api.ErrStoreLocked
	}
	return codeError(err)
}

// probeLink checks the pair of name and code of a link of a purpose and
// runs check with the account, leaving the link valid.
func probeLink(v *vaultState, acct *vault.Account, link, purpose string, check func() error) error {
	err := v.twofa.RedeemLink(acct, link, purpose, func() error {
		if err := check(); err != nil {
			return err
		}
		return errProbe
	})
	switch {
	case err == nil:
		return webapi.ErrRefused // never: the probe always stops the redemption
	case errors.Is(err, errProbe):
		return nil
	}
	return enrolError(err)
}

// linkBy is who made the link of a purpose of the account: the events of
// the new console password and 2FA name that administrator.
func linkBy(v *vaultState, key, purpose string) string {
	if l, ok, err := v.twofa.LinkOf(key, purpose); err == nil && ok {
		return l.By
	}
	return ""
}

// LinkCheck implements webapi.Directory: the link is checked and stays
// valid.
func (c *controller) LinkCheck(_ context.Context, name, link string) (webapi.LinkSteps, error) {
	v, acct, err := c.enrolAccount(name)
	if err != nil {
		return webapi.LinkSteps{}, err
	}
	var steps webapi.LinkSteps
	err = probeLink(v, acct, link, vault.PurposeConsole, func() error {
		steps.Account = acct.Name
		steps.Password = v.pw != nil
		if !steps.Password {
			return nil
		}
		pol, err := v.pw.ConsolePolicy()
		if err != nil {
			return err
		}
		steps.MinLength = pol.MinLength
		steps.Code, err = v.linkedTOTP(acct.Key)
		return err
	})
	if err != nil {
		return webapi.LinkSteps{}, err
	}
	return steps, nil
}

// LinkPassword implements webapi.Directory: the console password of the
// link (server.mode = vault or standalone). With the app connected with a
// link the code confirms the person, the password is kept and the link is
// used up; otherwise the password waits in memory for the step of the
// app.
func (c *controller) LinkPassword(ctx context.Context, name, link, password, code string) (string, error) {
	v, acct, err := c.enrolAccount(name)
	if err != nil {
		return "", err
	}
	if v.pw == nil {
		// Proxy mode signs in with the password of the directory: the link
		// takes the step of the app only.
		err = probeLink(v, acct, link, vault.PurposeConsole, func() error { return webapi.ErrStep })
		return "", err
	}
	if acct == nil {
		// A name that denotes no account: the answer of a wrong code.
		return "", probeLink(v, nil, link, vault.PurposeConsole, func() error { return nil })
	}
	linked, err := v.linkedTOTP(acct.Key)
	if err != nil {
		return "", err
	}
	var hash string
	err = v.twofa.RedeemLink(acct, link, vault.PurposeConsole, func() error {
		h, err := v.pw.ConsoleHash(ctx, *acct, []byte(password))
		if err != nil {
			return err
		}
		if !linked {
			hash = h
			return errProbe
		}
		state, err := v.pw.CheckTOTP(acct.Key, code)
		if err == nil {
			err = codeRefusal(state)
		}
		if err != nil {
			return err
		}
		return v.pw.PutConsolePassword(*acct, h, linkBy(v, acct.Key, vault.PurposeConsole))
	})
	switch {
	case errors.Is(err, errProbe):
		c.pending.putHash(acct.Key, hash, v.now())
		return "", nil
	case err != nil:
		return "", enrolError(err)
	}
	c.pending.drop(acct.Key)
	return acct.Key, nil
}

// LinkAppStart implements webapi.Directory: the link is checked and stays
// valid; a new secret waits in memory for its confirmation. In vault and
// standalone mode the console password of the link comes first.
func (c *controller) LinkAppStart(_ context.Context, name, link string) (webapi.Enrolment, error) {
	v, acct, err := c.enrolAccount(name)
	if err != nil {
		return webapi.Enrolment{}, err
	}
	err = probeLink(v, acct, link, vault.PurposeConsole, func() error {
		if v.pw == nil {
			return nil
		}
		p, ok := c.pending.get(acct.Key, v.now())
		wipe(p.secret)
		if !ok || p.hash == "" {
			return webapi.ErrStep
		}
		return nil
	})
	if err != nil {
		return webapi.Enrolment{}, err
	}
	secret, err := totp.NewSecret()
	if err != nil {
		return webapi.Enrolment{}, err
	}
	text := totp.EncodeSecret(secret)
	c.pending.putSecret(acct.Key, secret, v.now())
	return webapi.Enrolment{Account: acct.Name, Secret: text, URI: totp.KeyURI(totp.Issuer, acct.Name, text)}, nil
}

// LinkAppConfirm implements webapi.Directory: the code confirms the secret
// of LinkAppStart before anything is kept; then the console password of
// LinkPassword and the secret are kept and the link is used up.
func (c *controller) LinkAppConfirm(_ context.Context, name, link, code string) (string, error) {
	v, acct, err := c.enrolAccount(name)
	if err != nil {
		return "", err
	}
	var p pendingLink
	if acct != nil {
		p, _ = c.pending.get(acct.Key, v.now())
	}
	defer wipe(p.secret)
	err = v.twofa.RedeemLink(acct, link, vault.PurposeConsole, func() error {
		if len(p.secret) == 0 || (v.pw != nil && p.hash == "") {
			return webapi.ErrStep // the steps before were not taken with this link
		}
		if err := codeRefusal(v.twofa.SecretCode(p.secret, code)); err != nil {
			return err
		}
		by := linkBy(v, acct.Key, vault.PurposeConsole)
		if v.pw != nil {
			if err := v.pw.PutConsolePassword(*acct, p.hash, by); err != nil {
				return err
			}
		}
		return v.twofa.EnrollTOTP(*acct, p.secret, code, by, vault.OriginLink)
	})
	if err != nil {
		return "", enrolError(err)
	}
	c.pending.drop(acct.Key)
	return acct.Key, nil
}

// ConsoleAccount implements webapi.Directory.
func (c *controller) ConsoleAccount(key string) (webapi.ConsoleAccount, error) {
	_, v, err := c.adminStore()
	if err != nil {
		return webapi.ConsoleAccount{}, err
	}
	var out webapi.ConsoleAccount
	if t, ok, err := v.twofa.TOTPOf(key); err != nil {
		return webapi.ConsoleAccount{}, vaultAPIError(err)
	} else if ok {
		out.TOTPOrigin = t.Origin
	}
	if v.pw == nil {
		return out, nil
	}
	out.PasswordApplies = true
	pol, err := v.pw.ConsolePolicy()
	if err != nil {
		return webapi.ConsoleAccount{}, vaultAPIError(err)
	}
	out.MinLength = pol.MinLength
	at, ok, err := v.pw.ConsolePasswordSetAt(key)
	if err != nil {
		return webapi.ConsoleAccount{}, vaultAPIError(err)
	}
	if ok {
		out.PasswordSet = &at
	}
	return out, nil
}

// ConsolePasswordChange implements webapi.Directory: the console password
// in force, then the new one against the policy, then a code of the 2FA
// connected with a link (SPEC §32.2). The code is checked last, so a
// refused password never uses it up.
func (c *controller) ConsolePasswordChange(ctx context.Context, key, current, code, password string) error {
	d, v, err := c.adminStore()
	if err != nil {
		return err
	}
	if v.pw == nil {
		return fmt.Errorf("%w: server.mode = proxy signs in to the admin panel with the password of the directory", api.ErrBadRequest)
	}
	a, err := d.adminAccount(v, key)
	if err != nil {
		return err
	}
	out, err := v.pw.CheckConsolePassword(ctx, key, []byte(current))
	if err != nil {
		return vaultAPIError(err)
	}
	switch out {
	case vault.OK:
	case vault.NoPassword:
		if err := v.pw.Dummy(ctx, []byte(current)); err != nil {
			return err
		}
		return webapi.ErrPassword
	case vault.Wrong:
		return webapi.ErrPassword
	}
	hash, err := v.pw.ConsoleHash(ctx, a, []byte(password))
	if err != nil {
		return vaultAPIError(err)
	}
	if linked, err := v.linkedTOTP(key); err != nil {
		return vaultAPIError(err)
	} else if !linked {
		return webapi.ErrCode
	}
	state, err := v.pw.CheckTOTP(key, code)
	if err != nil {
		return vaultAPIError(err)
	}
	if err := codeRefusal(state); err != nil {
		return err
	}
	return vaultAPIError(v.pw.PutConsolePassword(a, hash, a.Name))
}

// adminAccount returns the administrator of the selection with key.
func (d *daemon) adminAccount(v *vaultState, key string) (vault.Account, error) {
	admins, err := v.selection()
	if err != nil {
		return vault.Account{}, vaultAPIError(err)
	}
	for i := range admins {
		if admins[i].Account.Key() == key {
			return d.passwordAccount(admins[i].Account), nil
		}
	}
	return vault.Account{}, fmt.Errorf("administrator: %w", api.ErrNotFound)
}
