package main

// This file: the sign-in to the user page with the password of the
// directory (SPEC §35.4, §35.5): with a 2FA code, checked before the
// directory is asked, and, in the window of [web.portal]
// self_enroll_until, without one, to connect 2FA. The password is used
// for one bind and kept nowhere.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/ratelimit"
	"aldap/internal/totp"
	"aldap/internal/upstream"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// codeProfile returns the first profile of the account that checks a 2FA
// code before the password of the directory; nil when none does.
func (u *portalUser) codeProfile() *servedProfile {
	for _, sp := range u.profiles {
		if sp.cfg.DirectoryCode() {
			return sp
		}
	}
	return nil
}

// pageProfile returns the profile whose directory checks the password an
// account without an own password signs in to the page with: the first one
// that checks a 2FA code before that password; where the page takes the
// password of the directory from everyone (SPEC §35.7), else the first one
// of the account. nil: the page does not take that password.
func (v *vaultState) pageProfile(u *portalUser) *servedProfile {
	if sp := u.codeProfile(); sp != nil {
		return sp
	}
	if v.directoryPage() && len(u.profiles) > 0 {
		return u.profiles[0]
	}
	return nil
}

// local reports a profile with own passwords among those of the account.
func (u *portalUser) local() bool {
	for _, sp := range u.profiles {
		if sp.cfg.Auth == authLocal {
			return true
		}
	}
	return false
}

// takesOwnPassword reports whether the page checks an own password of the
// account: not in proxy, and not for a person whose every application
// asks the directory, unless the person has a role in the console (SPEC
// §32.5) or the page is set to the password of the directory: there an
// own password, once set, is the only one (SPEC §35.7).
func (v *vaultState) takesOwnPassword(u *portalUser) (bool, error) {
	if v.pw == nil {
		return false, nil
	}
	if u.codeProfile() == nil || u.local() || v.directoryPage() {
		return true, nil
	}
	role, _, err := v.consoleTOTP(u.acct.Key())
	return role, vaultAPIError(err)
}

// refuseHashed answers a sign-in with a reason after one hash computation,
// what a wrong own password costs (SPEC §22.2).
func (v *vaultState) refuseHashed(ctx context.Context, password, reason string) (webapi.UserSignIn, error) {
	if err := v.twofa.Dummy(ctx, []byte(password)); err != nil {
		return webapi.UserSignIn{}, portalError(err)
	}
	return webapi.UserSignIn{Reason: reason, Checked: true}, nil
}

// directorySignIn is the sign-in of an account without an own password.
// While a transition period runs the session sets the own password (SPEC
// §18.2); a person whose password of the directory opens the page with a
// 2FA code (pageProfile) signs in with one, or, in the window of
// self_enroll_until, connects 2FA. In any other case
// the password is not sent to the directory. A wrong code and a refused
// password count towards the locks of the account key (SPEC §38.1).
func (c *controller) directorySignIn(ctx context.Context, d *daemon, v *vaultState, u *portalUser, in webapi.UserCredentials, try *ratelimit.PageAttempt) (webapi.UserSignIn, error) {
	if !try.Directory() {
		return v.refuseHashed(ctx, in.Password, webapi.ReasonBlocked)
	}
	enrolled, err := v.twofa.TOTPEnrolled(u.acct.Key())
	if err != nil {
		return webapi.UserSignIn{}, vaultAPIError(err)
	}
	role, err := d.panelRole(&u.acct)
	if err != nil {
		return webapi.UserSignIn{}, err
	}
	codes, transition := v.pageProfile(u), u.transitionOf(v)
	var res webapi.UserSignIn
	switch {
	case role != "" && v.pw != nil && transition == nil && (codes != nil || v.directoryPage()):
		// Where people have own passwords, a person with a role in the
		// console signs in with theirs only (SPEC §35.7).
		return v.refuseHashed(ctx, in.Password, webapi.ReasonConsoleRole)
	case enrolled && codes != nil:
		res, err = d.codeSignIn(ctx, v, u, codes, in)
	case enrolled && transition != nil && in.Code != "":
		res, err = d.codeSignIn(ctx, v, u, transition, in)
	case codes == nil, transition != nil:
		res, err = d.portalDirectorySignIn(ctx, v, u, in.Password)
	default:
		res, err = d.enrolSignIn(ctx, v, u, codes, role, in)
	}
	switch {
	case errors.Is(err, upstream.ErrNoAnswer):
		try.NoAnswer()
	case err != nil:
	case res.Reason == webapi.ReasonInvalid:
		try.Failed(true)
	case res.Reason == webapi.ReasonTOTPInvalid, res.Reason == webapi.ReasonTOTPReplayed, res.Reason == webapi.ReasonEntryGone:
		try.Failed(false) // the directory checked no password
	}
	return res, err
}

// codeSignIn is a sign-in with the password of the directory and a 2FA
// code: the code first, then one bind to the directory of the profile sp,
// then the code is used up. A wrong code never reaches the directory.
func (d *daemon) codeSignIn(ctx context.Context, v *vaultState, u *portalUser, sp *servedProfile, in webapi.UserCredentials) (webapi.UserSignIn, error) {
	step, reason, err := v.goodCode(u.acct.Key(), in.Code)
	switch {
	case err != nil:
		return webapi.UserSignIn{}, vaultAPIError(err)
	case reason != "":
		return v.refuseHashed(ctx, in.Password, reason)
	}
	res, err := d.directoryBind(ctx, v, sp, u, in.Password)
	if err != nil || res.Reason != "" {
		return res, err
	}
	switch ok, err := v.twofa.UseTOTP(u.acct.Key(), step); {
	case errors.Is(err, vault.ErrNotFound), err == nil && !ok:
		// Another sign-in used the code meanwhile, or 2FA was reset.
		return webapi.UserSignIn{Reason: webapi.ReasonTOTPReplayed, Checked: true}, nil
	case err != nil:
		return webapi.UserSignIn{}, vaultAPIError(err)
	}
	res.Coded = true
	if u.transitionOf(v) != nil {
		res.Step = webapi.StepSetPassword
	} else {
		res.DirectoryPassword = true
	}
	return res, nil
}

// enrolSignIn is a sign-in with the password of the directory of an
// account without 2FA: only in the window, from its networks, without a
// role in the console (its app is connected with a console link, SPEC
// §32.1), without a code, and not one that starts with a link alone (SPEC
// §50.3). The session connects 2FA and does nothing else.
func (d *daemon) enrolSignIn(ctx context.Context, v *vaultState, u *portalUser, sp *servedProfile, role string, in webapi.UserCredentials) (webapi.UserSignIn, error) {
	if role != "" || in.Code != "" || !d.selfEnrolFrom(v, in.Addr) || v.names.linkOnly(u.acct.Key()) {
		return v.refuseHashed(ctx, in.Password, webapi.ReasonNotEnrolled)
	}
	res, err := d.directoryBind(ctx, v, sp, u, in.Password)
	if err == nil && res.Reason == "" {
		res.Step = webapi.StepConnectApp
	}
	return res, err
}

// portalDirectorySignIn checks an account without an own password in the
// directory while a transition period runs: the session it opens only
// sets the own password. The password of the directory is used for this
// one bind and kept nowhere.
func (d *daemon) portalDirectorySignIn(ctx context.Context, v *vaultState, u *portalUser, password string) (webapi.UserSignIn, error) {
	sp := u.transitionOf(v)
	if sp == nil || d.upstreams[sp.cfg.Upstream] == nil {
		return v.refuseHashed(ctx, password, webapi.ReasonNoPassword)
	}
	res, err := d.directoryBind(ctx, v, sp, u, password)
	if err != nil || res.Reason != "" {
		return res, err
	}
	return portalSignedIn(v, res.User, false, webapi.StepSetPassword)
}

// goodCode looks at a code typed with the password of the directory: its
// step, to be used once the directory accepted the password, or the
// reason of the refusal. An account with a role in the console needs the
// 2FA connected with a console link (SPEC §32.1).
func (v *vaultState) goodCode(key, code string) (step uint64, reason string, err error) {
	role, linked, err := v.consoleTOTP(key)
	switch {
	case err != nil:
		return 0, "", err
	case role && !linked:
		return 0, webapi.ReasonNotEnrolled, nil
	case code == "":
		return 0, webapi.ReasonTOTPInvalid, nil
	}
	state, step, err := v.twofa.LookTOTP(key, code)
	switch {
	case errors.Is(err, vault.ErrNotFound):
		return 0, webapi.ReasonNotEnrolled, nil // reset meanwhile
	case err != nil:
		return 0, "", err
	case state == vault.CodeNeighbor:
		return 0, webapi.ReasonTOTPNeighbor, nil
	case state == vault.CodeUsed:
		return 0, webapi.ReasonTOTPReplayed, nil
	case state != vault.CodeGood:
		return 0, webapi.ReasonTOTPInvalid, nil
	}
	return step, "", nil
}

// directoryBind checks a password in the directory with one bind. The
// bind runs beside one hash computation, so the answer takes as long as
// that of an account with an own password whenever the directory answers
// faster than a hash is computed. The answer names the user when the
// directory accepted the password.
func (d *daemon) directoryBind(ctx context.Context, v *vaultState, sp *servedProfile, u *portalUser, password string) (webapi.UserSignIn, error) {
	up := d.upstreams[sp.cfg.Upstream]
	if up == nil {
		return webapi.UserSignIn{}, fmt.Errorf("%w: the directory of the account is not configured", api.ErrUnavailable)
	}
	bound := make(chan error, 1)
	go func() {
		_, err := up.BindPerson(ctx, d.entryOf(sp.cfg.Upstream, &u.acct), password)
		bound <- err
	}()
	dummyErr := v.twofa.Dummy(ctx, []byte(password))
	bindErr := <-bound
	var be *upstream.BindError
	switch refused := errors.As(bindErr, &be) && be.Reason != upstream.ReasonUpstreamError; {
	case errors.Is(bindErr, upstream.ErrNoAnswer):
		// Before the hash, for the same reason: a lost answer is counted.
		return webapi.UserSignIn{Checked: dummyErr == nil}, directoryDown(bindErr)
	case refused:
		// Counted as a failed sign-in even when the hash beside the bind
		// did not run, or a client that keeps the queue busy would try
		// passwords on the directory uncounted.
		return webapi.UserSignIn{Reason: webapi.ReasonInvalid, Checked: dummyErr == nil}, nil
	case dummyErr != nil:
		return webapi.UserSignIn{}, portalError(dummyErr)
	case unboundReason(bindErr) != "":
		return webapi.UserSignIn{Reason: unboundReason(bindErr), Checked: true}, nil
	case bindErr != nil:
		return webapi.UserSignIn{Checked: true}, directoryDown(bindErr)
	}
	return webapi.UserSignIn{User: webapi.PortalUser{Key: u.acct.Key(), Name: u.acct.Name()}, Checked: true}, nil
}

// directoryDown is the answer to a sign-in the directory did not check. It
// keeps upstream.ErrNoAnswer, which the caller counts, and the rest of the
// cause as text.
func directoryDown(err error) error {
	if errors.Is(err, upstream.ErrNoAnswer) {
		return fmt.Errorf("%w: %w", api.ErrUnavailable, upstream.ErrNoAnswer)
	}
	return fmt.Errorf("%w: %v", api.ErrUnavailable, err) //nolint:errorlint // one sentinel, the cause as text
}

// selfEnrolFrom reports whether the window in which people connect 2FA
// themselves is open to an address (SPEC §35.4).
func (d *daemon) selfEnrolFrom(v *vaultState, addr netip.Addr) bool {
	w := &d.cfg.Web.Portal
	return w.SelfEnrollOpen(v.now()) && w.SelfEnrollFrom(addr)
}

// selfEnrolAccount returns the account of a session that connects 2FA in
// the window; webapi.ErrRefused once the window closed or the account
// connects 2FA another way.
func (c *controller) selfEnrolAccount(key string, addr netip.Addr) (*vaultState, *portalUser, error) {
	v, u, err := c.portalPerson(key)
	switch {
	case errors.Is(err, api.ErrNotFound):
		return nil, nil, webapi.ErrRefused
	case err != nil:
		return nil, nil, err
	}
	d := c.daemon()
	if v.pageProfile(u) == nil || !d.selfEnrolFrom(v, addr) || v.names.linkOnly(key) {
		return nil, nil, webapi.ErrRefused
	}
	role, err := d.panelRole(&u.acct)
	if err != nil {
		return nil, nil, err
	}
	enrolled, err := v.twofa.TOTPEnrolled(key)
	switch {
	case err != nil:
		return nil, nil, vaultAPIError(err)
	case role != "", enrolled:
		return nil, nil, webapi.ErrRefused
	}
	switch own, err := v.ownConfirms(key); {
	case err != nil:
		return nil, nil, err
	case own && v.directoryPage():
		return nil, nil, webapi.ErrRefused // an own password was set meanwhile
	}
	return v, u, nil
}

// PortalEnrolStart implements webapi.Portal.
func (c *controller) PortalEnrolStart(key string, addr netip.Addr) (webapi.Enrolment, error) {
	v, u, err := c.selfEnrolAccount(key, addr)
	if err != nil {
		return webapi.Enrolment{}, err
	}
	return newEnrolment(v, &c.selfTOTP, key, u.acct.Name())
}

// newEnrolment creates a 2FA secret that waits in the memory of waiting
// for its first code.
func newEnrolment(v *vaultState, waiting *enrolments, key, name string) (webapi.Enrolment, error) {
	secret, err := totp.NewSecret()
	if err != nil {
		return webapi.Enrolment{}, err
	}
	text := totp.EncodeSecret(secret)
	waiting.putSecret(key, secret, v.now())
	return webapi.Enrolment{Account: name, Secret: text, URI: totp.KeyURI(totp.Issuer, name, text)}, nil
}

// PortalEnrolConfirm implements webapi.Portal: administrators learn about
// every app connected without a link.
func (c *controller) PortalEnrolConfirm(key, code string, addr netip.Addr) error {
	v, u, err := c.selfEnrolAccount(key, addr)
	if err != nil {
		return err
	}
	p, ok := c.selfTOTP.get(key, v.now())
	defer wipe(p.secret)
	if !ok || len(p.secret) == 0 {
		return fmt.Errorf("%w: no 2FA secret waits for a confirmation; start again", api.ErrNotFound)
	}
	acct := vaultAccount(u.acct)
	if err := v.twofa.EnrollTOTP(acct, p.secret, code, acct.Name, vault.OriginWindow); err != nil {
		if errors.Is(err, vault.ErrCode) {
			return codeError(err)
		}
		return vaultAPIError(err)
	}
	c.selfTOTP.drop(key)
	c.daemon().state.Emit(events.Event{Event: events.TOTPSelfEnrolled, Level: events.LevelMedium, Account: acct.Name, ClientIP: addr.String(),
		Data: map[string]any{"profile": v.pageProfile(u).name}})
	return nil
}

// warningHolds reports whether a warning of the configuration still
// holds: the one about the window only while it is open.
func (d *daemon) warningHolds(w config.Issue) bool {
	v := d.state.vault
	return w.Path != config.KeySelfEnrollUntil || v == nil || d.cfg.Web.Portal.SelfEnrollOpen(v.now())
}
