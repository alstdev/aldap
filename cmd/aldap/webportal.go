package main

// This file: the user page for the web API (SPEC §22): the sign-in with
// the own password or, in the transition period, with the password of the
// directory, the first own password, its change and the connection of
// 2FA. Accounts are read from the copies of the profiles with own
// passwords, so the page works without the upstream; only the sign-in of
// an account without an own password asks the directory.

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/migrate"
	"aldap/internal/ratelimit"
	"aldap/internal/store"
	"aldap/internal/totp"
	"aldap/internal/upstream"
	"aldap/internal/vault"
	"aldap/internal/vdir"
	"aldap/internal/webapi"
)

// authLocal is profile.<name>.auth of a profile with own passwords.
const authLocal = "local"

// onUserPage reports whether the people of a profile use the user page:
// those with own passwords, and those who connect 2FA for the password of
// the directory (SPEC §35.4).
func onUserPage(p *config.Profile) bool {
	return p.Auth == authLocal || p.DirectoryCode()
}

// portalUser is an account of the copies of the profiles whose people use
// the user page.
type portalUser struct {
	acct dirstate.Account
	// profiles are those profiles that hold it (onUserPage), in the order
	// of the configuration.
	profiles []*servedProfile
}

// portalUsers returns the accounts find returns from the copies of the
// profiles whose people use the page, merged by account key. find looks in the
// indexes of a copy, so a request of the page costs the same whatever the
// size of the copies (every copy is asked).
func (d *daemon) portalUsers(find func(data any) []dirstate.Account) []portalUser {
	var out []portalUser
	index := map[string]int{}
	for _, sp := range d.profiles {
		if !onUserPage(sp.cfg) || sp.cache == nil || sp.cache.replica == nil {
			continue
		}
		data, _, ok := sp.cache.replica.Current()
		if !ok {
			continue
		}
		for _, a := range find(data) {
			at, seen := index[a.Key()]
			if !seen {
				at = len(out)
				index[a.Key()] = at
				out = append(out, portalUser{acct: a})
			}
			out[at].profiles = append(out[at].profiles, sp)
		}
	}
	return out
}

// portalFinder returns the lookup of "the person typed the name of this
// account": the account name, DOMAIN\name or the UPN. A DN or an account
// key is not a name of the sign-in form.
func portalFinder(name string) func(data any) []dirstate.Account {
	name = strings.TrimSpace(name)
	bare := name
	if i := strings.LastIndex(bare, `\`); i >= 0 {
		bare = bare[i+1:]
	}
	return func(data any) []dirstate.Account {
		if name == "" {
			return nil
		}
		return vdir.ReplicaAccountsNamed(data, bare, name)
	}
}

// portalByName finds the one account a typed name denotes; two accounts
// under one name denote none. In server.mode = standalone it is an
// account of the whole own directory (SPEC §25.7).
func (d *daemon) portalByName(name string) *portalUser {
	if x := d.state.vault.ownIndex(); x != nil {
		a, ok := x.named(name)
		return d.ownPortalUser(a, ok)
	}
	found := d.portalUsers(portalFinder(name))
	found = d.portalSelection(found, selectionNamed(name))
	if len(found) != 1 {
		return nil
	}
	return &found[0]
}

// selectionNamed is portalFinder for the accounts of the administrator
// selection.
func selectionNamed(name string) func(a *dirstate.Account) bool {
	name = strings.TrimSpace(name)
	bare := name
	if i := strings.LastIndex(bare, `\`); i >= 0 {
		bare = bare[i+1:]
	}
	return func(a *dirstate.Account) bool {
		return name != "" && (bare != "" && strings.EqualFold(a.Name(), bare) || a.UPN != "" && strings.EqualFold(a.UPN, name))
	}
}

// portalSelection adds to found the accounts of the administrator
// selection match takes that no copy holds: in vault mode an
// administrator without applications uses the page too (SPEC §32.5).
func (d *daemon) portalSelection(found []portalUser, match func(a *dirstate.Account) bool) []portalUser {
	v := d.state.vault
	if v == nil || v.pw == nil || len(d.cfg.Web.Admin.Groups()) == 0 {
		return found
	}
	admins, err := v.selection()
	if err != nil {
		return found
	}
	for i := range admins {
		a := admins[i].Account
		if a.NoID || !match(&a) {
			continue
		}
		seen := false
		for j := range found {
			seen = seen || found[j].acct.Key() == a.Key()
		}
		if !seen {
			found = append(found, portalUser{acct: a})
		}
	}
	return found
}

// portalByKey finds an account by its key.
func (d *daemon) portalByKey(key string) *portalUser {
	if x := d.state.vault.ownIndex(); x != nil {
		a, ok := x.byKeyOf(key)
		return d.ownPortalUser(a, ok)
	}
	found := d.portalUsers(func(data any) []dirstate.Account {
		if a, ok := vdir.ReplicaAccount(data, key); ok {
			return []dirstate.Account{a}
		}
		return nil
	})
	found = d.portalSelection(found, func(a *dirstate.Account) bool { return a.Key() == key })
	if len(found) != 1 {
		return nil
	}
	return &found[0]
}

// ownPortalUser is an account of the own directory for the page.
func (d *daemon) ownPortalUser(a dirstate.Account, ok bool) *portalUser {
	if !ok {
		return nil
	}
	return &portalUser{acct: a, profiles: d.ownServed(a.Key())}
}

// portalAllowed reports whether the directory, the blocks and the lock
// for inactivity here let the account use the page (SPEC §17.2, §22.2,
// §34.1).
func (d *daemon) portalAllowed(v *vaultState, a *dirstate.Account) bool {
	if a.Refusal(v.now(), d.cfg.Directory.RespectLockout) != "" || v.blocks.BlockedAccount(a) {
		return false
	}
	_, inactive := v.inactive.AccountLocked(a.Key())
	return !inactive
}

// portalMoving reports whether the records of the accounts of a profile
// whose people use the page are moving to new keys (SPEC §16.1). The page then
// answers unavailable to everyone, so the answer does not tell whose
// records move.
func (d *daemon) portalMoving(v *vaultState) bool {
	for _, sp := range d.profiles {
		if onUserPage(sp.cfg) && v.keys.moving(sp.cfg.Upstream) {
			return true
		}
	}
	return false
}

// transitionOf returns the first profile of the account whose transition
// period is running (SPEC §18.2); nil when none is.
func (u *portalUser) transitionOf(v *vaultState) *servedProfile {
	now := v.now()
	for _, sp := range u.profiles {
		if sp.cfg.Auth != authLocal {
			continue // its people keep the password of the directory
		}
		if t := v.pw.Transition(sp.name, sp.cfg.Transition()); !t.IsZero() && now.Before(t) {
			return sp
		}
	}
	return nil
}

// portalError maps the errors of internal/vault and the store for the
// page: the busy hash queue and a locked store are service failures.
func portalError(err error) error {
	switch {
	case errors.Is(err, vault.ErrBusy):
		return fmt.Errorf("%w: too many password checks in progress", api.ErrUnavailable)
	case errors.Is(err, store.ErrLocked):
		return api.ErrStoreLocked
	}
	return err
}

// pageSettings maps [vault.generator] and the texts of [web.portal].
func pageSettings(cfg *config.Config) vault.Page {
	g := cfg.Vault.Generator
	return vault.Page{Generator: vault.Generator{Kind: g.Kind, Words: g.Words, Length: g.Length},
		OrgName: cfg.Web.Portal.OrgName, SupportContacts: cfg.Web.Portal.SupportContacts, TermsURL: cfg.Web.Portal.TermsURL,
		SubtitleUK: cfg.Web.Portal.Subtitle.UK, SubtitleEN: cfg.Web.Portal.Subtitle.EN}
}

// PortalInfo implements webapi.Portal.
func (c *controller) PortalInfo() (webapi.PortalInfo, error) {
	v, err := c.accountStore()
	if err != nil {
		return webapi.PortalInfo{}, err
	}
	d := c.daemon()
	page, err := v.twofa.Page()
	if err != nil {
		return webapi.PortalInfo{}, vaultAPIError(err)
	}
	texts := webapi.PortalInfo{OrgName: page.OrgName, SupportContacts: page.SupportContacts, TermsURL: page.TermsURL,
		Subtitle: config.Subtitle{UK: page.SubtitleUK, EN: page.SubtitleEN}.Map()}
	if v.pw == nil {
		return texts, nil
	}
	pol, err := v.pw.Policy()
	if err != nil {
		return webapi.PortalInfo{}, vaultAPIError(err)
	}
	// A password of random characters is never shorter or longer than
	// the policy allows, whatever the generator is set to.
	page.Generator.Length = min(max(page.Generator.Length, pol.MinLength), pol.MaxLength)
	info := texts
	info.OwnPasswords, info.Policy, info.Symbols, info.Generator = true, pol, vault.Symbols, page.Generator
	info.BreachedCheck = d.cfg.Vault.Policy.BreachedCheck != "off"
	info.Standalone = d.cfg.Server.Mode == "standalone"
	now := v.now()
	for _, sp := range d.profiles {
		if sp.cfg.Auth != authLocal {
			continue
		}
		if t := v.pw.Transition(sp.name, sp.cfg.Transition()); !t.IsZero() && now.Before(t) {
			info.Transition = true
		}
	}
	return info, nil
}

// PortalName implements webapi.Portal.
func (c *controller) PortalName(name string) (string, string) {
	if u := c.daemon().portalByName(name); u != nil {
		return u.acct.Name(), u.acct.Key()
	}
	return "", ""
}

// PortalSignIn implements webapi.Portal. The order is that of SPEC
// §18.1: the account in the copy, its access state, the own password;
// an account without one is checked in the directory while a transition
// period of one of its profiles runs (SPEC §18.2), or on the server of
// [migration] until migration.capture_until (SPEC §26.3). Every answer
// after the lookup costs one hash computation. A password that breaks
// the rules opens only the step that sets a new one.
func (c *controller) PortalSignIn(ctx context.Context, name, password string) (webapi.UserSignIn, error) {
	v, err := c.ownPasswords()
	if err != nil {
		return webapi.UserSignIn{}, err
	}
	d := c.daemon()
	if d.portalMoving(v) {
		return webapi.UserSignIn{}, errKeysMoving
	}
	if d.portalRefused() {
		// Before the name is looked up: the same answer for every name,
		// and it does not tell behind which directory an account is.
		return webapi.UserSignIn{}, api.ErrServiceRefused
	}
	refuse := func(reason string) (webapi.UserSignIn, error) {
		if err := v.pw.Dummy(ctx, []byte(password)); err != nil {
			return webapi.UserSignIn{}, portalError(err)
		}
		return webapi.UserSignIn{Reason: reason, Checked: true}, nil
	}
	// The counters of all applications and of the directory close the
	// page too (SPEC §38.1); a lock is answered like any refusal, after
	// one hash computation.
	page, err := d.state.limiter.UserPage(d.cfg.Ratelimit)
	if err != nil {
		return webapi.UserSignIn{}, fmt.Errorf("%w: %v", api.ErrUnavailable, err) //nolint:errorlint // one sentinel, the cause as text
	}
	key := ratelimit.AccountKey(name)
	if _, locked := page.PageLocked(key, false); locked {
		return refuse(webapi.ReasonBlocked)
	}
	u := d.portalByName(name)
	switch {
	case u == nil, password == "":
		page.PageFailed(key, false)
		return refuse(webapi.ReasonInvalid)
	case !d.portalAllowed(v, &u.acct):
		return refuse(webapi.ReasonNoAccess)
	}
	if k := ratelimit.AccountKey(u.acct.Name()); k != key {
		if _, locked := page.PageLocked(k, false); locked {
			return refuse(webapi.ReasonBlocked)
		}
		key = k
	}
	user := webapi.PortalUser{Key: u.acct.Key(), Name: u.acct.Name()}
	out, err := v.pw.Check(ctx, user.Key, []byte(password))
	switch {
	case err != nil:
		return webapi.UserSignIn{}, portalError(err)
	case out == vault.Wrong:
		page.PageFailed(key, false)
		return webapi.UserSignIn{Reason: webapi.ReasonInvalid, Checked: true}, nil
	case out == vault.NoPassword:
		// The password goes to the directory (or to the server the
		// account moves from): the directory lock keeps it there.
		if _, locked := page.PageLocked(key, true); locked {
			return refuse(webapi.ReasonBlocked)
		}
		var res webapi.UserSignIn
		if capture := d.captureOf(); capture.Applies(u.acct.ID) {
			res, err = portalCaptureSignIn(ctx, capture, v, u, user, password)
		} else {
			res, err = c.portalDirectorySignIn(ctx, d, v, u, user, password)
		}
		if err == nil && res.Reason == webapi.ReasonInvalid {
			page.PageFailed(key, true)
		}
		return res, err
	}
	// Checked before the state is read: under must_change a breached
	// password asks for a new one in this very session (SPEC §31.9).
	v.checkSignIn(vaultAccount(u.acct), vault.AgeMain, []byte(password), true)
	must, cause, err := v.mustChange(user.Key)
	if err != nil {
		return webapi.UserSignIn{}, vaultAPIError(err)
	}
	res, err := portalSignedIn(v, user, must, "")
	if res.Required {
		res.Cause, res.Expired = cause, cause == webapi.CauseExpired
	}
	return res, err
}

// portalSignedIn is the answer to a right password: the 2FA step first
// when 2FA is connected; a password that must be changed opens only the
// step that sets a new one, then (Then) the step after the code. An
// account with a role in the console goes on only with a 2FA connected
// with a link (SPEC §32.1).
func portalSignedIn(v *vaultState, user webapi.PortalUser, must bool, then string) (webapi.UserSignIn, error) {
	role, linked, err := v.consoleTOTP(user.Key)
	if err != nil {
		return webapi.UserSignIn{}, vaultAPIError(err)
	}
	enrolled, err := v.pw.TOTPEnrolled(user.Key)
	if err != nil {
		return webapi.UserSignIn{}, vaultAPIError(err)
	}
	res := webapi.UserSignIn{User: user, Checked: true, Required: must}
	switch {
	case role && !linked:
		return webapi.UserSignIn{Reason: webapi.ReasonTOTPRequired, Checked: true}, nil
	case enrolled:
		res.Step, res.Then = webapi.StepTOTP, then
	case must, then != "":
		res.Step = webapi.StepSetPassword
	}
	return res, nil
}

// consoleTOTP reports whether the account has a role in the console and
// whether its 2FA is connected with a link (SPEC §32.1). A selection that
// cannot be read is an error, never "no role".
func (v *vaultState) consoleTOTP(key string) (role, linked bool, err error) {
	admins, err := v.selection()
	if err != nil {
		return false, false, err
	}
	for i := range admins {
		if admins[i].Account.Key() == key {
			role = true
			break
		}
	}
	if !role {
		return false, false, nil
	}
	linked, err = v.linkedTOTP(key)
	return role, linked, err
}

// portalCaptureSignIn checks an account moved from the server of
// [migration] that has no own password yet on that server, and keeps
// the password when the server accepts it (SPEC §26.3). The check runs
// beside one hash computation, so a refusal takes as long as that of an
// account with a password whenever the server answers faster than a hash
// is computed.
func portalCaptureSignIn(ctx context.Context, capture *migrate.Capture, v *vaultState, u *portalUser, user webapi.PortalUser, password string) (webapi.UserSignIn, error) {
	type result struct {
		must bool
		err  error
	}
	checked := make(chan result, 1)
	go func() {
		must, err := capture.Check(ctx, u.acct.ID, vaultAccount(u.acct), []byte(password), migrate.CaptureViaWeb, "")
		checked <- result{must, err}
	}()
	dummyErr := v.pw.Dummy(ctx, []byte(password))
	r := <-checked
	var be *upstream.BindError
	refused := errors.As(r.err, &be) && be.Reason != upstream.ReasonUpstreamError
	switch {
	case r.err == nil:
		return portalSignedIn(v, user, r.must, "")
	case refused:
		// The server refused the password: a failed sign-in, counted
		// even when the hash beside the check did not run.
		return webapi.UserSignIn{Reason: webapi.ReasonInvalid, Checked: dummyErr == nil}, nil
	case dummyErr != nil:
		return webapi.UserSignIn{}, portalError(dummyErr)
	case errors.Is(r.err, migrate.ErrNotInSource), errors.Is(r.err, vault.ErrHasPassword):
		return webapi.UserSignIn{Reason: webapi.ReasonNoPassword, Checked: true}, nil
	case errors.Is(r.err, vault.ErrBusy), errors.Is(r.err, store.ErrLocked):
		return webapi.UserSignIn{}, portalError(r.err)
	}
	return webapi.UserSignIn{Checked: true}, fmt.Errorf("%w: %v", api.ErrUnavailable, r.err) //nolint:errorlint // one sentinel, the cause as text
}

// portalDirectorySignIn checks an account without an own password in the
// directory while a transition period runs: the session it opens only
// sets the own password. The password of the directory is used for this
// one bind and kept nowhere. The bind runs beside one hash computation,
// so the answer takes as long as that of an account with a password
// whenever the directory answers faster than a hash is computed.
func (c *controller) portalDirectorySignIn(ctx context.Context, d *daemon, v *vaultState, u *portalUser, user webapi.PortalUser, password string) (webapi.UserSignIn, error) {
	sp := u.transitionOf(v)
	var up *upstream.Upstream
	if sp != nil {
		up = d.upstreams[sp.cfg.Upstream]
	}
	if up == nil {
		if err := v.pw.Dummy(ctx, []byte(password)); err != nil {
			return webapi.UserSignIn{}, portalError(err)
		}
		return webapi.UserSignIn{Reason: webapi.ReasonNoPassword, Checked: true}, nil
	}
	bound := make(chan error, 1)
	go func() { bound <- up.UserBind(ctx, u.acct.DN, password) }()
	dummyErr := v.pw.Dummy(ctx, []byte(password))
	bindErr := <-bound
	var be *upstream.BindError
	refused := errors.As(bindErr, &be) && be.Reason != upstream.ReasonUpstreamError
	if dummyErr != nil {
		if refused {
			// The directory refused the password: it counts as a failed
			// sign-in although the hash beside the bind did not run, or a
			// client that keeps the queue busy would try passwords on the
			// directory uncounted.
			return webapi.UserSignIn{Reason: webapi.ReasonInvalid}, nil
		}
		return webapi.UserSignIn{}, portalError(dummyErr)
	}
	switch {
	case bindErr == nil:
		return portalSignedIn(v, user, false, webapi.StepSetPassword)
	case refused:
		return webapi.UserSignIn{Reason: webapi.ReasonInvalid, Checked: true}, nil
	}
	return webapi.UserSignIn{Checked: true}, fmt.Errorf("%w: %v", api.ErrUnavailable, bindErr) //nolint:errorlint // one sentinel, the cause as text
}

// PortalCode implements webapi.Portal: an account with a role in the
// console signs in only with a code of the 2FA connected with a link.
func (c *controller) PortalCode(key, code string) (bool, error) {
	v, err := c.ownPasswords()
	if err != nil {
		return false, err
	}
	role, linked, err := v.consoleTOTP(key)
	if err != nil {
		return false, vaultAPIError(err)
	}
	if role && !linked {
		return false, nil
	}
	ok, err := v.pw.CheckTOTP(key, code)
	if errors.Is(err, vault.ErrNotFound) {
		return false, nil // reset meanwhile: the person signs in again
	}
	return ok, vaultAPIError(err)
}

// PortalAccess implements webapi.Portal.
func (c *controller) PortalAccess(key string) bool {
	v, err := c.ownPasswords()
	if err != nil {
		return false
	}
	d := c.daemon()
	if d.portalMoving(v) {
		return false
	}
	u := d.portalByKey(key)
	return u != nil && d.portalAllowed(v, &u.acct)
}

// portalSelf returns the account of a signed-in user with access.
func (c *controller) portalSelf(key string) (*vaultState, *portalUser, error) {
	v, err := c.ownPasswords()
	if err != nil {
		return nil, nil, err
	}
	d := c.daemon()
	if d.portalMoving(v) {
		return nil, nil, errKeysMoving
	}
	u := d.portalByKey(key)
	if u == nil || !d.portalAllowed(v, &u.acct) {
		return nil, nil, fmt.Errorf("account: %w", api.ErrNotFound)
	}
	return v, u, nil
}

// PortalAccount implements webapi.Portal.
func (c *controller) PortalAccount(key string) (webapi.PortalAccount, error) {
	v, u, err := c.portalSelf(key)
	if err != nil {
		return webapi.PortalAccount{}, err
	}
	out := webapi.PortalAccount{Account: u.acct.Name(), Access: api.AccessOK}
	if t, ok := u.acct.ExpiresAt(); ok {
		out.Expires = &t
	}
	set, has, err := v.pw.PasswordSetAt(key)
	if err != nil {
		return webapi.PortalAccount{}, vaultAPIError(err)
	}
	if has {
		out.PasswordSet = &set
		out.PasswordExpires, out.PasswordAge = v.ageOf(vault.AgeMain, set)
		f, err := v.pw.FlagsOf(key, vault.AgeMain)
		if err != nil && !errors.Is(err, vault.ErrNotFound) {
			return webapi.PortalAccount{}, vaultAPIError(err)
		}
		out.PasswordBreached = f.Breached
	}
	t, enrolled, err := v.pw.TOTPOf(key)
	if err != nil {
		return webapi.PortalAccount{}, vaultAPIError(err)
	}
	out.TOTP, out.TOTPOrigin, out.Merged = enrolled, t.Origin, t.Merged
	if out.Console, _, err = v.consoleTOTP(key); err != nil {
		return webapi.PortalAccount{}, vaultAPIError(err)
	}
	if out.Directory, err = c.portalDirectory(v, u); err != nil {
		return webapi.PortalAccount{}, err
	}
	if out.AppPasswords, err = portalApps(v, u); err != nil {
		return webapi.PortalAccount{}, err
	}
	out.Locks = c.daemon().portalLocks(&u.acct)
	out.Inactivity = c.daemon().portalInactivity(v, key)
	return out, nil
}

// portalLocks lists the active locks of an account for the person: where
// each applies and until when (SPEC §38.3).
func (d *daemon) portalLocks(a *dirstate.Account) []webapi.PortalLock {
	names := map[string]bool{}
	for _, n := range accountNames(a) {
		names[n] = true
	}
	var out []webapi.PortalLock
	for _, l := range d.state.limiter.Locks() {
		if l.Target != ratelimit.TargetAccount || !names[l.Key] {
			continue
		}
		pl := webapi.PortalLock{Scope: l.Scope, Until: l.Until.UTC()}
		switch {
		case l.Scope == "" && l.Profile == "":
			// A lock kept from before the scopes: every application.
			pl.Scope = webapi.ScopeAll
		case l.Scope == ratelimit.ScopeApp || l.Scope == "":
			pl.Scope, pl.Profile, pl.Title = webapi.ScopeApp, l.Profile, l.Profile
			if p := d.cfg.Profiles[l.Profile]; p != nil && p.Title != "" {
				pl.Title = p.Title
			}
		}
		out = append(out, pl)
	}
	return out
}

// portalLinkAccount resolves the account of a password link: nil for a
// name that denotes no account with access, which the vault answers
// like a wrong code (SPEC §18.5, §22.2).
func (c *controller) portalLinkAccount(name string) (*vaultState, *vault.Account, error) {
	v, err := c.ownPasswords()
	if err != nil {
		return nil, nil, err
	}
	d := c.daemon()
	if d.portalMoving(v) {
		return nil, nil, errKeysMoving
	}
	u := d.portalByName(name)
	if u == nil || !d.portalAllowed(v, &u.acct) {
		return v, nil, nil
	}
	a := vaultAccount(u.acct)
	return v, &a, nil
}

// portalLinkError maps the errors of a password link to those of the web
// API; a refused password passes as it is.
func portalLinkError(err error) error {
	if errors.Is(err, vault.ErrLink) || errors.Is(err, vault.ErrNotFound) {
		return webapi.ErrRefused
	}
	return portalError(err)
}

// PortalLinkCheck implements webapi.Portal: the pair is checked and the
// link stays valid. The new password of an account with a role in the
// console and 2FA needs a code (SPEC §32.1).
func (c *controller) PortalLinkCheck(_ context.Context, name, link string) (bool, error) {
	v, acct, err := c.portalLinkAccount(name)
	if err != nil {
		return false, err
	}
	code := false
	err = v.pw.RedeemLink(acct, link, vault.PurposePassword, func() error {
		var err error
		code, err = v.linkNeedsCode(acct.Key)
		if err != nil {
			return err
		}
		return errProbe
	})
	if errors.Is(err, errProbe) {
		return code, nil
	}
	if err == nil {
		return false, webapi.ErrRefused // never: the probe always stops the redemption
	}
	return false, portalLinkError(err)
}

// linkNeedsCode reports whether a password link of the account needs a
// 2FA code: any change of the password of an account with a role in the
// console is confirmed with a code once its 2FA is connected (SPEC
// §32.1).
func (v *vaultState) linkNeedsCode(key string) (bool, error) {
	role, _, err := v.consoleTOTP(key)
	if err != nil || !role {
		return false, err
	}
	return v.pw.TOTPEnrolled(key)
}

// PortalLinkPassword implements webapi.Portal: the code, when the link
// needs one, is checked after the new password passed every rule.
func (c *controller) PortalLinkPassword(ctx context.Context, name, link, password, code string) (string, error) {
	v, acct, err := c.portalLinkAccount(name)
	if err != nil {
		return "", err
	}
	err = v.pw.RedeemLink(acct, link, vault.PurposePassword, func() error {
		need, err := v.linkNeedsCode(acct.Key)
		if err != nil {
			return err
		}
		confirm := func() error { return nil }
		if need {
			confirm = func() error {
				ok, err := v.pw.CheckTOTP(acct.Key, code)
				switch {
				case err != nil:
					return err
				case !ok:
					return webapi.ErrCode
				}
				return nil
			}
		}
		return v.pw.SetPasswordAfter(ctx, *acct, []byte(password), vault.ViaLink, confirm)
	})
	if err != nil {
		return "", portalLinkError(err)
	}
	return acct.Key, nil
}

// PortalSetPassword implements webapi.Portal: the first own password of
// an account that signed in with the password of the directory, or the
// new password of an account whose password must be changed. The step
// is open only while the account has no own password and a transition
// period of one of its profiles runs, or while its password must be
// changed.
func (c *controller) PortalSetPassword(ctx context.Context, key, password string) error {
	v, u, err := c.portalSelf(key)
	if err != nil {
		return webapi.ErrRefused
	}
	must, _, err := v.mustChange(key)
	if err != nil {
		return vaultAPIError(err)
	}
	if must {
		// Checked again once the new password passed every rule, beside
		// the record it replaces: a password changed meanwhile closes
		// the step.
		still := func() error {
			if must, _, err := v.mustChange(key); err != nil || !must {
				return webapi.ErrRefused
			}
			return nil
		}
		return portalError(v.pw.SetPasswordAfter(ctx, vaultAccount(u.acct), []byte(password), vault.ViaChange, still))
	}
	has, err := v.pw.Has(key)
	if err != nil {
		return vaultAPIError(err)
	}
	sp := u.transitionOf(v)
	if has || sp == nil {
		return webapi.ErrRefused
	}
	if err := v.pw.SetPassword(ctx, vaultAccount(u.acct), []byte(password), vault.ViaSelfEnroll); err != nil {
		if errors.Is(err, vault.ErrHasPassword) {
			return webapi.ErrRefused
		}
		return portalError(err)
	}
	c.daemon().state.Emit(events.Event{Event: events.SelfEnrolled, Level: events.LevelMedium, Account: u.acct.Name(), Data: map[string]any{"profile": sp.name}})
	return nil
}

// PortalChangePassword implements webapi.Portal. The current password is
// checked first, then the 2FA code, so the answer about the new password
// comes only to someone who has both. The code is used up last, after the
// new password passed every rule: a refused new password does not cost a
// code.
func (c *controller) PortalChangePassword(ctx context.Context, key, current, code, password string) error {
	v, u, err := c.portalSelf(key)
	if err != nil {
		return err
	}
	confirm, err := portalConfirm(ctx, v, key, current, code)
	if err != nil {
		return err
	}
	return portalError(v.pw.SetPasswordAfter(ctx, vaultAccount(u.acct), []byte(password), vault.ViaChange, confirm))
}

// portalConfirm checks the current password and, when 2FA is connected,
// that the code is valid; the returned confirmation uses the code up
// (nil without 2FA). A step that changes something runs it last, once
// the change passed every check.
func portalConfirm(ctx context.Context, v *vaultState, key, current, code string) (func() error, error) {
	out, err := v.pw.Check(ctx, key, []byte(current))
	if err != nil {
		return nil, portalError(err)
	}
	if out != vault.OK || current == "" {
		return nil, webapi.ErrPassword
	}
	enrolled, err := v.pw.TOTPEnrolled(key)
	if err != nil {
		return nil, vaultAPIError(err)
	}
	role, linked, err := v.consoleTOTP(key)
	if err != nil {
		return nil, vaultAPIError(err)
	}
	if role && !linked {
		// Every change of an account with a role in the console is
		// confirmed with a code of the 2FA connected with a link (SPEC
		// §32.1).
		return nil, webapi.ErrCode
	}
	if !enrolled {
		return nil, nil
	}
	ok, err := v.pw.TOTPValid(key, code)
	if err != nil && !errors.Is(err, vault.ErrNotFound) {
		return nil, vaultAPIError(err)
	}
	if !ok {
		return nil, webapi.ErrCode
	}
	return func() error {
		ok, err := v.pw.CheckTOTP(key, code)
		switch {
		case err != nil && !errors.Is(err, vault.ErrNotFound):
			return vaultAPIError(err)
		case !ok:
			return webapi.ErrCode
		}
		return nil
	}, nil
}

// PortalTOTPStart implements webapi.Portal: a new secret waits in memory
// for its confirmation. An account with 2FA gets none: a connected
// secret is replaced only after an administrator resets it (SPEC §19.4),
// so a stolen session cannot move the 2FA to another device.
func (c *controller) PortalTOTPStart(key string) (webapi.Enrolment, error) {
	v, u, err := c.portalSelf(key)
	if err != nil {
		return webapi.Enrolment{}, err
	}
	if err := v.ownTOTPAllowed(key); err != nil {
		return webapi.Enrolment{}, err
	}
	enrolled, err := v.pw.TOTPEnrolled(key)
	if err != nil {
		return webapi.Enrolment{}, vaultAPIError(err)
	}
	if enrolled {
		return webapi.Enrolment{}, fmt.Errorf("%w: 2FA is connected; an administrator resets it", api.ErrExists)
	}
	secret, err := totp.NewSecret()
	if err != nil {
		return webapi.Enrolment{}, err
	}
	page, err := v.pw.Page()
	if err != nil {
		return webapi.Enrolment{}, vaultAPIError(err)
	}
	text := totp.EncodeSecret(secret)
	c.ownTOTP.putSecret(key, secret, v.now())
	return webapi.Enrolment{Account: u.acct.Name(), Secret: text, URI: totp.KeyURI(userIssuer(page.OrgName), u.acct.Name(), text)}, nil
}

// userIssuer names the entry of a user in the authenticator application:
// the organization from the settings. The user page names no product
// (SPEC §22.2), so without that name the entry has the account alone. A
// colon would end the name in the label of the entry.
func userIssuer(org string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(org, ":", " ")), " ")
}

// PortalTOTPConfirm implements webapi.Portal: the current password and a
// code of the new secret connect it (SPEC §19.4).
func (c *controller) PortalTOTPConfirm(ctx context.Context, key, password, code string) error {
	v, u, err := c.portalSelf(key)
	if err != nil {
		return err
	}
	out, err := v.pw.Check(ctx, key, []byte(password))
	if err != nil {
		return portalError(err)
	}
	if out != vault.OK || password == "" {
		return webapi.ErrPassword
	}
	if err := v.ownTOTPAllowed(key); err != nil {
		return err
	}
	enrolled, err := v.pw.TOTPEnrolled(key)
	if err != nil {
		return vaultAPIError(err)
	}
	if enrolled {
		return fmt.Errorf("%w: 2FA is connected; an administrator resets it", api.ErrExists)
	}
	p, ok := c.ownTOTP.get(key, v.now())
	defer wipe(p.secret)
	if !ok || len(p.secret) == 0 {
		return fmt.Errorf("%w: no 2FA secret waits for a confirmation; start again", api.ErrNotFound)
	}
	acct := vaultAccount(u.acct)
	if err := v.pw.EnrollTOTP(acct, p.secret, code, acct.Name, vault.OriginSelf); err != nil {
		if errors.Is(err, vault.ErrCode) {
			return webapi.ErrCode
		}
		return vaultAPIError(err)
	}
	c.ownTOTP.drop(key)
	return nil
}

// ownTOTPAllowed refuses the own connection of 2FA to an account with a
// role in the console: it is connected only with a link from an
// administrator (SPEC §32.1).
func (v *vaultState) ownTOTPAllowed(key string) error {
	role, _, err := v.consoleTOTP(key)
	switch {
	case err != nil:
		return vaultAPIError(err)
	case role:
		return fmt.Errorf("%w: an account with a role in the console connects 2FA with a link from an administrator", api.ErrForbidden)
	}
	return nil
}

// PortalCloseMerged implements webapi.Portal.
func (c *controller) PortalCloseMerged(key string) error {
	v, _, err := c.portalSelf(key)
	if err != nil {
		return err
	}
	return vaultAPIError(v.pw.CloseMerged(key))
}
