package main

// This file: the links for connecting 2FA to an account that signs in
// with the password of the directory (SPEC §35.4): who gets one, and its
// steps on the user page. The password of the directory is used for one
// bind and kept nowhere; the 2FA secret waits in memory for its first
// code.

import (
	"context"
	"errors"
	"fmt"

	"aldap/internal/api"
	"aldap/internal/privacy"
	"aldap/internal/ratelimit"
	"aldap/internal/upstream"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// accountStore returns the open store of a running configuration that
// keeps something of people: own passwords (vault and standalone) or the
// 2FA of a profile that asks for a code before the password of the
// directory (SPEC §35.1).
func (c *controller) accountStore() (*vaultState, error) {
	v, err := c.vault()
	if err != nil {
		return nil, err
	}
	if v.pw == nil && !c.daemon().cfg.DirectoryCodes() {
		return nil, api.ErrNotVault
	}
	if v.Locked() {
		return nil, api.ErrStoreLocked
	}
	return v, nil
}

// totpLinkApplies says why the 2FA of an account is not connected with a
// link for it; nil when it is.
func (d *daemon) totpLinkApplies(v *vaultState, ca *copyAccount) error {
	name := ca.acct.Name()
	if !v.directorySignsIn(ca) {
		return fmt.Errorf("%w: account %q does not sign in to the user page with the password of the directory: it is in no profile with auth = \"upstream\" and a second_factor, and [web.portal] password is not \"directory\"", api.ErrBadRequest, name)
	}
	role, err := d.panelRole(&ca.acct)
	switch {
	case err != nil:
		return err
	case role != "":
		// The console accepts only a 2FA connected with a console link
		// (SPEC §32.1, §35.4).
		return fmt.Errorf("%w: account %q has a role in the admin panel; its 2FA is connected with an admin panel link (aldapctl admin link)", api.ErrForbidden, name)
	}
	own, err := v.ownSignIn(ca)
	switch {
	case err != nil:
		return err
	case own:
		return fmt.Errorf("%w: account %q has an Insigno password and connects 2FA on the user page", api.ErrBadRequest, name)
	}
	return nil
}

// totpByLink is totpLinkApplies for the card of an account.
func (d *daemon) totpByLink(ca *copyAccount) (bool, error) {
	v := d.state.vault
	if v == nil || v.Locked() || ca.lost != nil || !v.directorySignsIn(ca) {
		return false, nil
	}
	switch err := d.totpLinkApplies(v, ca); {
	case err == nil:
		return true, nil
	case errors.Is(err, api.ErrBadRequest), errors.Is(err, api.ErrForbidden):
		return false, nil
	default:
		return false, err
	}
}

// directorySignsIn reports whether the user page takes the password of the
// directory with a 2FA code from the account while it has no own password
// (pageProfile).
func (v *vaultState) directorySignsIn(ca *copyAccount) bool {
	return ca.codes || ca.local && v.directoryPage()
}

// ownSignIn reports whether the account signs in to the user page with an
// own password: it connects 2FA there itself.
func (v *vaultState) ownSignIn(ca *copyAccount) (bool, error) {
	if v.pw == nil || !ca.local && !ca.admin && !v.directoryPage() {
		return false, nil
	}
	has, err := v.pw.Has(ca.acct.Key())
	return has, vaultAPIError(err)
}

// UserTOTPLink implements api.Vault and webapi.Panel.
func (c *controller) UserTOTPLink(ctx context.Context, account, by string) (api.UserLink, error) {
	v, err := c.accountStore()
	if err != nil {
		return api.UserLink{}, err
	}
	d := c.daemon()
	ca, err := d.findCopyAccount(account)
	if err != nil {
		return api.UserLink{}, err
	}
	if err := d.totpLinkApplies(v, &ca); err != nil {
		return api.UserLink{}, err
	}
	enrolled, err := v.twofa.TOTPEnrolled(ca.acct.Key())
	switch {
	case err != nil:
		return api.UserLink{}, vaultAPIError(err)
	case enrolled:
		return api.UserLink{}, fmt.Errorf("%w: 2FA of account %q is connected; reset it first", api.ErrExists, ca.acct.Name())
	}
	l, err := v.twofa.CreateLink(vaultAccount(ca.acct), vault.PurposeTOTP, by)
	if err != nil {
		return api.UserLink{}, vaultAPIError(err)
	}
	d.recordData(ctx, ca.acct.Key(), privacy.LogEntry{Action: privacy.ActLink, What: []string{privacy.LinkTOTP}})
	return api.UserLink{Account: ca.acct.Name(), Code: l.Code, Purpose: l.Purpose, Expires: l.Expires,
		URL: totpLinkURL(d.cfg.Web.Portal.BaseURL, l.Code)}, nil
}

// totpLinkPath is the page of the user page a link for connecting 2FA
// opens; the code follows "#", like that of a password link.
const totpLinkPath = "/connect-app"

func totpLinkURL(base, code string) string {
	if base == "" {
		return ""
	}
	return base + totpLinkPath + "#" + code
}

// UserTOTPLinkRevoke implements api.Vault and webapi.Panel.
func (c *controller) UserTOTPLinkRevoke(_ context.Context, account, by string) error {
	v, err := c.accountStore()
	if err != nil {
		return err
	}
	ca, err := c.daemon().findCopyAccount(account)
	if err != nil {
		return err
	}
	if err := v.twofa.RevokeLink(vaultAccount(ca.acct), vault.PurposeTOTP, by); err != nil {
		if errors.Is(err, vault.ErrNotFound) {
			return fmt.Errorf("link for connecting the 2FA of %q: %w", ca.acct.Name(), api.ErrNotFound)
		}
		return vaultAPIError(err)
	}
	return nil
}

// totpLinkAccount resolves the account of a link for connecting 2FA: nil
// for a name that denotes no account with access that may still connect
// 2FA with one, which the vault answers like a wrong code.
func (c *controller) totpLinkAccount(name string) (*vaultState, *portalUser, *vault.Account, error) {
	v, err := c.accountStore()
	if err != nil {
		return nil, nil, nil, err
	}
	d := c.daemon()
	u := d.portalByName(name)
	if u == nil || !d.portalAllowed(v, &u.acct) {
		return v, nil, nil, nil
	}
	ca := copyAccount{acct: u.acct}
	for _, sp := range u.profiles {
		ca.local = ca.local || sp.cfg.Auth == authLocal
		ca.codes = ca.codes || sp.cfg.DirectoryCode()
	}
	ok, err := d.totpByLink(&ca)
	if err != nil {
		return nil, nil, nil, err
	}
	a := vaultAccount(u.acct)
	enrolled, err := v.twofa.TOTPEnrolled(a.Key)
	switch {
	case err != nil:
		return nil, nil, nil, vaultAPIError(err)
	case !ok, enrolled:
		return v, nil, nil, nil
	}
	return v, u, &a, nil
}

// PortalTOTPLinkCheck implements webapi.Portal.
func (c *controller) PortalTOTPLinkCheck(_ context.Context, name, link string) error {
	v, _, acct, err := c.totpLinkAccount(name)
	if err != nil {
		return err
	}
	return probeLink(v, acct, link, vault.PurposeTOTP, func() error { return nil })
}

// PortalTOTPLinkStart implements webapi.Portal. The link is checked before
// the password goes to the directory, so the page cannot try passwords
// without a link. The lock of the directory applies and a refused
// password counts towards it, as for a bind (SPEC §38.1).
func (c *controller) PortalTOTPLinkStart(ctx context.Context, name, link, password string) (webapi.Enrolment, error) {
	v, u, acct, err := c.totpLinkAccount(name)
	if err != nil {
		return webapi.Enrolment{}, err
	}
	if err := probeLink(v, acct, link, vault.PurposeTOTP, func() error { return nil }); err != nil {
		return webapi.Enrolment{}, err
	}
	if password == "" {
		return webapi.Enrolment{}, webapi.ErrPassword
	}
	if err := c.directoryPassword(ctx, u, password); err != nil {
		return webapi.Enrolment{}, err
	}
	return newEnrolment(v, &c.linkTOTP, acct.Key, acct.Name)
}

// directoryPassword checks the password of the directory of an account the
// user page takes it from (pageProfile), with one bind:
// webapi.ErrPassword for a refused one, webapi.ErrLocked while the
// account is locked.
func (c *controller) directoryPassword(ctx context.Context, u *portalUser, password string) error {
	return c.passwordOf(ctx, c.daemon().state.vault.pageProfile(u), u, password)
}

// passwordOf is directoryPassword with the directory of the profile sp.
func (c *controller) passwordOf(ctx context.Context, sp *servedProfile, u *portalUser, password string) error {
	d := c.daemon()
	var up *upstream.Upstream
	if sp != nil {
		up = d.upstreams[sp.cfg.Upstream]
	}
	if up == nil {
		return fmt.Errorf("%w: the directory of the account is not configured", webapi.ErrDirectoryDown)
	}
	page, err := d.state.limiter.UserPage(d.cfg.Ratelimit)
	if err != nil {
		return fmt.Errorf("%w: %v", api.ErrUnavailable, err) //nolint:errorlint // one sentinel, the cause as text
	}
	try, ok := page.PageTry(ratelimit.AccountKey(u.acct.Name()), true)
	if !ok {
		return webapi.ErrLocked
	}
	defer try.Done()
	_, err = up.BindPerson(ctx, d.entryOf(sp.cfg.Upstream, &u.acct), password)
	var be *upstream.BindError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &be) && be.Reason != upstream.ReasonUpstreamError:
		try.Failed(true)
		return webapi.ErrPassword
	case errors.Is(err, upstream.ErrNotThere), errors.Is(err, errEntryBlocked):
		try.Failed(false) // the directory checked no password
		return webapi.ErrPassword
	case errors.Is(err, upstream.ErrNoAnswer):
		try.NoAnswer()
	}
	return fmt.Errorf("%w: %v", webapi.ErrDirectoryDown, err) //nolint:errorlint // one sentinel, the cause as text
}

// PortalTOTPLinkConfirm implements webapi.Portal: the first code of the
// secret of PortalTOTPLinkStart connects it and uses the link up.
func (c *controller) PortalTOTPLinkConfirm(_ context.Context, name, link, code string) (string, error) {
	v, _, acct, err := c.totpLinkAccount(name)
	if err != nil {
		return "", err
	}
	var p pendingLink
	if acct != nil {
		p, _ = c.linkTOTP.get(acct.Key, v.now())
	}
	defer wipe(p.secret)
	err = v.twofa.RedeemLink(acct, link, vault.PurposeTOTP, func() error {
		if len(p.secret) == 0 {
			return webapi.ErrStep // the password was not checked, or too long ago
		}
		return v.twofa.EnrollTOTP(*acct, p.secret, code, linkBy(v, acct.Key, vault.PurposeTOTP), vault.OriginUserLink)
	})
	if err != nil {
		return "", enrolError(err)
	}
	c.linkTOTP.drop(acct.Key)
	return acct.Key, nil
}
