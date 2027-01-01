package main

// This file: the user page of [web.portal] password = "directory" (SPEC
// §35.7) for a person without an own password: what confirms a change, the
// first own password, which the page offers and never demands, and the
// removal of an own password by an administrator.

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"

	"aldap/internal/api"
	"aldap/internal/events"
	"aldap/internal/privacy"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// PortalDirectoryPage implements webapi.Portal.
func (c *controller) PortalDirectoryPage() bool {
	v, err := c.accountStore()
	return err == nil && v.directoryPage()
}

// ownConfirms reports whether the own password confirms the changes of a
// signed-in person: always, except for an account without one where the
// page takes the password of the directory.
func (v *vaultState) ownConfirms(key string) (bool, error) {
	if v.pw == nil {
		return false, nil
	}
	if !v.directoryPage() {
		return true, nil
	}
	has, err := v.pw.Has(key)
	return has, vaultAPIError(err)
}

// confirmSelf checks the password the person signs in to the page with
// and, when 2FA is connected, that the code is valid; the returned
// confirmation uses the code up (nil without 2FA), as portalConfirm does.
func (c *controller) confirmSelf(ctx context.Context, v *vaultState, u *portalUser, current, code string) (func() error, error) {
	switch own, err := v.ownConfirms(u.acct.Key()); {
	case err != nil:
		return nil, err
	case own:
		return portalConfirm(ctx, v, u.acct.Key(), current, code)
	}
	return c.directoryConfirm(ctx, v, u, current, code)
}

// PortalConfirm implements webapi.Portal: the password that opened the
// session and a code, which is used up.
func (c *controller) PortalConfirm(ctx context.Context, key string, directoryPassword bool, current, code string) error {
	v, u, err := c.portalPerson(key)
	if err != nil {
		return err
	}
	var confirm func() error
	if directoryPassword || v.pw == nil {
		confirm, err = c.directoryConfirm(ctx, v, u, current, code)
	} else {
		confirm, err = portalConfirm(ctx, v, key, current, code)
	}
	if err != nil || confirm == nil {
		return err
	}
	return confirm()
}

// directoryConfirm is confirmSelf with the password of the directory: the
// code is checked first, so a wrong one never reaches the directory, then
// the password with one bind (SPEC §35.5).
func (c *controller) directoryConfirm(ctx context.Context, v *vaultState, u *portalUser, current, code string) (func() error, error) {
	key := u.acct.Key()
	step, reason, err := v.goodCode(key, code)
	switch {
	case err != nil:
		return nil, vaultAPIError(err)
	case reason == webapi.ReasonTOTPNeighbor:
		return nil, webapi.ErrCodeNeighbor
	case reason != "":
		return nil, webapi.ErrCode
	case current == "":
		return nil, webapi.ErrPassword
	}
	if err := c.directoryPassword(ctx, u, current); err != nil {
		return nil, err
	}
	return func() error {
		ok, err := v.twofa.UseTOTP(key, step)
		switch {
		case err != nil && !errors.Is(err, vault.ErrNotFound):
			return vaultAPIError(err)
		case !ok:
			return webapi.ErrCode // used or reset meanwhile
		}
		return nil
	}, nil
}

// mayCreatePassword reports whether the page offers the account to create
// an own password: an application takes own passwords, so it opens more
// than the page.
func (v *vaultState) mayCreatePassword(u *portalUser) bool {
	return v.directoryPage() && u.local()
}

// createPassword sets the first own password of a person who signs in with
// the password of the directory. That password and a code confirm it.
func (c *controller) createPassword(ctx context.Context, v *vaultState, u *portalUser, current, code, password string) error {
	key := u.acct.Key()
	if !v.mayCreatePassword(u) {
		return fmt.Errorf("the Insigno password: %w", api.ErrNotFound)
	}
	confirm, err := c.directoryConfirm(ctx, v, u, current, code)
	if err != nil {
		return err
	}
	if err := v.notDirectoryPassword(key, current, password); err != nil {
		return err
	}
	if err := v.pw.SetPasswordAfter(ctx, c.daemon().passwordAccount(u.acct), []byte(password), vault.ViaSelfEnroll, confirm); err != nil {
		if errors.Is(err, vault.ErrHasPassword) {
			return webapi.ErrRefused // set meanwhile: the person signs in with it
		}
		return portalError(err)
	}
	c.daemon().state.Emit(events.Event{Event: events.SelfEnrolled, Level: events.LevelMedium, Account: u.acct.Name(), Data: map[string]any{"profile": u.localProfile()}})
	return nil
}

// localProfile names the first profile of the account with own passwords.
func (u *portalUser) localProfile() string {
	for _, sp := range u.profiles {
		if sp.cfg.Auth == authLocal {
			return sp.name
		}
	}
	return ""
}

// notDirectoryPassword refuses a new password equal to the password of the
// directory that confirmed the change: the store keeps nothing of that
// password, not even its hash.
func (v *vaultState) notDirectoryPassword(key, current, password string) error {
	switch own, err := v.ownConfirms(key); {
	case err != nil:
		return err
	case !own && subtle.ConstantTimeCompare([]byte(current), []byte(password)) == 1:
		return &vault.PolicyError{Rules: []vault.Rule{vault.RuleDirectoryPassword}}
	}
	return nil
}

// UserPasswordRemove implements api.Vault and webapi.Panel: the person
// signs in to the user page with the password of the directory again (SPEC
// §35.7). It needs that mode of the page, or the person could not sign in
// at all; an account with a role in the console keeps its own password.
func (c *controller) UserPasswordRemove(ctx context.Context, account, by string) error {
	v, err := c.ownPasswords()
	if err != nil {
		return err
	}
	if !v.directoryPage() {
		return fmt.Errorf("%w: an Insigno password is removed only while the user page takes the password of the directory ([web.portal] password = \"directory\")", api.ErrBadRequest)
	}
	d := c.daemon()
	ca, err := d.findCopyAccount(account)
	if err != nil {
		return err
	}
	name, key := ca.acct.Name(), ca.acct.Key()
	switch role, err := d.panelRole(&ca.acct); {
	case err != nil:
		return err
	case role != "":
		return fmt.Errorf("%w: account %q has a role in the admin panel and signs in to the user page with its Insigno password only", api.ErrForbidden, name)
	}
	if err := v.pw.RemovePassword(vaultAccount(ca.acct), by); err != nil {
		if errors.Is(err, vault.ErrNotFound) {
			return fmt.Errorf("the Insigno password of %q: %w", name, api.ErrNotFound)
		}
		return vaultAPIError(err)
	}
	d.endWebSessions(key)
	d.recordData(ctx, key, privacy.LogEntry{Action: privacy.ActDelete, What: []string{whatPassword}})
	return nil
}

// endWebSessions ends every session of the account in the console and on
// the user page: what they were opened with is no longer in force. A
// sign-in under way opens none either.
func (d *daemon) endWebSessions(key string) { d.state.endWebSessions(key) }

func (rs *runtimeState) endWebSessions(key string) {
	if w := rs.web.Load(); w != nil {
		w.EndAccount(key)
	}
}
