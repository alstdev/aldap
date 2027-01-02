package main

// This file: the user page for the web API (SPEC §22): the sign-in with
// the own password or, in the transition period, with the password of the
// directory, the first own password, its change and the connection of
// 2FA. Accounts are read from the copies of the profiles with own
// passwords, so the page works without the upstream; only the sign-in of
// an account without an own password asks the directory.

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/identity"
	"aldap/internal/migrate"
	"aldap/internal/ratelimit"
	"aldap/internal/store"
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
	name, bare := typedName(name)
	return func(data any) []dirstate.Account {
		if name == "" {
			return nil
		}
		return vdir.ReplicaAccountsNamed(data, bare, name)
	}
}

// typedName returns a name as typed in a sign-in form and the account name in
// it: DOMAIN\name has both.
func typedName(name string) (typed, bare string) {
	typed = strings.TrimSpace(name)
	return typed, typed[strings.LastIndex(typed, `\`)+1:]
}

// unknownReason tells the event why nobody is found under a name: an entry
// without an identifier of its own has it, or nobody does. The person gets the
// same answer.
func (d *daemon) unknownReason(name string) string {
	typed, bare := typedName(name)
	for _, sp := range d.profiles {
		if sp.cache == nil || sp.cache.replica == nil {
			continue
		}
		if data, _, ok := sp.cache.replica.Current(); ok && vdir.ReplicaNamesKeyless(data, bare, typed) {
			return webapi.ReasonNoID
		}
	}
	if v := d.state.vault; v != nil && len(d.cfg.Web.Admin.Groups()) > 0 {
		match := selectionNamed(name)
		if admins, err := v.fullSelection(); err == nil && slices.ContainsFunc(admins, func(a dirstate.Admin) bool { return a.Account.Shared && match(&a.Account) }) {
			return webapi.ReasonNoID
		}
	}
	return webapi.ReasonInvalid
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
	name, bare := typedName(name)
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
// §34.1), and it waits for no decision about its name (SPEC §50.3).
func (d *daemon) portalAllowed(v *vaultState, a *dirstate.Account) bool {
	if a.Refusal(v.now(), d.cfg.Directory.RespectLockout) != "" || v.blocks.BlockedAccount(a) || v.names.held(a.Key()) {
		return false
	}
	_, inactive := v.inactive.AccountLocked(a.Key())
	return !inactive
}

// noAccessReason tells the event why an account that portalAllowed or
// adminAllowed refuses has no access. The person gets the same answer.
func (v *vaultState) noAccessReason(a *dirstate.Account) string {
	if v.names.held(a.Key()) {
		return webapi.ReasonNameHeld
	}
	return webapi.ReasonNoAccess
}

// directoryPage reports whether a person without an own password signs in
// to the user page with the password of the directory and a 2FA code
// ([web.portal] password = "directory", SPEC §35.7): the value kept in the
// store, else that of the configuration. While the settings cannot be read
// the answer is no.
func (v *vaultState) directoryPage() bool {
	if v.pw == nil || v.own != nil {
		return false
	}
	p, err := v.pw.Page()
	return err == nil && p.Password == config.PortalPasswordDirectory
}

// PortalDirectoryTime implements webapi.Portal: the longest of the
// directories the page may ask to check a password. A name that no directory
// is asked about is refused after as long (SPEC §3.4, §22.2).
func (c *controller) PortalDirectoryTime() time.Duration {
	d := c.daemon()
	if d == nil || d.state.vault == nil {
		return 0
	}
	v, longest := d.state.vault, time.Duration(0)
	for _, sp := range d.profiles {
		if v.pageAsksDirectory(sp) {
			longest = max(longest, d.passwordTime(sp.cfg.Upstream))
		}
	}
	if c := d.captureOf(); c != nil {
		longest = max(longest, captureTime(c, d.migration.up))
	}
	return longest
}

// pageAsksDirectory reports whether the page may check the password of a
// person of the profile in the directory now: with a code (SPEC §35.4,
// §35.7) or in the transition period (SPEC §18.2).
func (v *vaultState) pageAsksDirectory(sp *servedProfile) bool {
	if sp.cfg.DirectoryCode() || v.directoryPage() {
		return true
	}
	return sp.cfg.Auth == authLocal && v.pw != nil && v.now().Before(v.transitionUntil(sp.name, sp.cfg))
}

// passwordTime is how long a page takes to check a password in the directory
// uname: the bind, what finds the entry before it (Upstream.BindPerson) and one
// request to spare, as for a bind of an application (vdir); 0 without that
// directory.
func (d *daemon) passwordTime(uname string) time.Duration {
	if d.upstreams[uname] == nil {
		return 0
	}
	p := upstream.Person{Scheme: identity.Of(d.cfg.Upstreams[uname].Kind), Bases: d.entryBases(uname)}
	return requestsTime(d.upstreams[uname], p.Requests()+1)
}

// requestsTime is how long a directory takes to answer n requests at most, as
// a rule; 0 without a directory.
func requestsTime(up *upstream.Upstream, n int) time.Duration {
	if up == nil {
		return 0
	}
	return time.Duration(n) * up.RequestTime()
}

// transitionUntil returns the end of the transition period in which the
// application of a profile takes the password of the directory (SPEC
// §18.2); the zero time: none.
func (v *vaultState) transitionUntil(name string, p *config.Profile) time.Time {
	if !v.transitionApplies(p) {
		return time.Time{}
	}
	return v.pw.Transition(name, p.Transition())
}

// transitionApplies reports whether an auth = "local" profile may have a
// transition period: one with passwords of the application alone has none,
// except while the page takes the password of the directory too (SPEC
// §31.2, §35.7).
func (v *vaultState) transitionApplies(p *config.Profile) bool {
	return p.Password != config.PasswordPerProfile || v.directoryPage()
}

// transitionOf returns the first profile of the account whose transition
// period opens the page to set the first own password (SPEC §18.2); nil
// when none does. Where the page takes the password of the directory with
// a code, no transition period concerns it (SPEC §35.7), nor one that starts
// with a link alone (SPEC §50.3).
func (u *portalUser) transitionOf(v *vaultState) *servedProfile {
	if v.pw == nil || v.directoryPage() || v.names.linkOnly(u.acct.Key()) {
		return nil
	}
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
		SubtitleUK: cfg.Web.Portal.Subtitle.UK, SubtitleEN: cfg.Web.Portal.Subtitle.EN, Password: pagePassword(cfg),
		Style: cfg.Web.Portal.Style, Color: cfg.Web.Portal.Color, Background: cfg.Web.Portal.Background,
		DirectoryPasswordName: directoryPasswordName(cfg), UsernameHint: cfg.PortalUsernameHint(),
		UsernameHintUK: cfg.Web.Portal.UsernameHintText.UK, UsernameHintEN: cfg.Web.Portal.UsernameHintText.EN, Install: cfg.Web.Portal.Install}
}

// directoryPasswordName is what the configuration calls the password of
// the directory; "" in standalone, which has no such password (SPEC §40.4).
func directoryPasswordName(cfg *config.Config) string {
	if cfg.Server.Mode == "standalone" {
		return ""
	}
	return cfg.Web.Portal.DirectoryPasswordName
}

// pagePassword is the password the configuration opens the user page with;
// "" where there is no choice (outside vault mode, SPEC §35.7).
func pagePassword(cfg *config.Config) string {
	if cfg.Server.Mode != "vault" {
		return ""
	}
	return cfg.Web.Portal.Password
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
		Subtitle: config.Subtitle{UK: page.SubtitleUK, EN: page.SubtitleEN}.Map(), Style: page.Style, Color: page.Color, Background: page.Background,
		DirectoryPassword: page.DirectoryPasswordName, UsernameHint: page.UsernameHint,
		UsernameHintText: config.Subtitle{UK: page.UsernameHintUK, EN: page.UsernameHintEN}.Map(), Install: page.Install}
	directory := v.directoryPage()
	texts.DirectoryCode = directory || d.cfg.DirectoryCodes()
	texts.SelfEnroll = texts.DirectoryCode && d.cfg.Web.Portal.SelfEnrollOpen(v.now())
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
	if texts.Words, err = v.pw.DeniedWords(); err != nil {
		return webapi.PortalInfo{}, vaultAPIError(err)
	}
	info := texts
	info.OwnPasswords, info.Policy, info.Symbols, info.Generator = true, pol, vault.Symbols, page.Generator
	info.Policy.DenyWords = nil // Words has them
	info.BreachedCheck = d.cfg.Vault.Policy.BreachedCheck != "off"
	info.Standalone = d.cfg.Server.Mode == "standalone"
	now := v.now()
	for _, sp := range d.profiles {
		if sp.cfg.Auth != authLocal || directory {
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
// an account without one signs in with the password of the directory
// (directorySignIn), or on the server of [migration] until
// migration.capture_until (SPEC §26.3). Every answer after the lookup
// costs one hash computation. A password that breaks the rules opens only
// the step that sets a new one.
func (c *controller) PortalSignIn(ctx context.Context, in webapi.UserCredentials) (webapi.UserSignIn, error) {
	// Read before the checks: a role given while they run is not one the
	// sign-in went by, and the first call of the session ends it.
	roles, rolesErr := c.daemon().panelRoles()
	res, err := c.portalSignIn(ctx, in)
	res.Console = rolesErr == nil && roles[res.User.Key] != ""
	return res, err
}

// PortalConsoleRole implements webapi.Portal. A selection that cannot be
// read counts as a role: the person signs in again.
func (c *controller) PortalConsoleRole(key string) bool {
	roles, err := c.daemon().panelRoles()
	return err != nil || roles[key] != ""
}

// portalSignIn checks the credentials of a sign-in to the user page.
func (c *controller) portalSignIn(ctx context.Context, in webapi.UserCredentials) (webapi.UserSignIn, error) {
	v, err := c.accountStore()
	if err != nil {
		return webapi.UserSignIn{}, err
	}
	d := c.daemon()
	if d.portalRefused() {
		// Before the name is looked up: the same answer for every name,
		// and it does not tell behind which directory an account is.
		return webapi.UserSignIn{}, api.ErrServiceRefused
	}
	refuse := func(reason string) (webapi.UserSignIn, error) { return v.refuseHashed(ctx, in.Password, reason) }
	// The counters of all applications and of the directory close the
	// page too (SPEC §38.1); a lock is answered like any refusal, after
	// one hash computation.
	page, err := d.state.limiter.UserPage(d.cfg.Ratelimit)
	if err != nil {
		return webapi.UserSignIn{}, fmt.Errorf("%w: %v", api.ErrUnavailable, err) //nolint:errorlint // one sentinel, the cause as text
	}
	try, ok := page.PageTry(ratelimit.AccountKey(in.Name), false)
	if !ok {
		return refuse(webapi.ReasonBlocked)
	}
	defer try.Done()
	u := d.portalByName(in.Name)
	switch {
	case u == nil:
		try.Failed(false)
		return refuse(d.unknownReason(in.Name))
	case in.Password == "":
		try.Failed(false)
		return refuse(webapi.ReasonInvalid)
	case !d.portalAllowed(v, &u.acct):
		return refuse(v.noAccessReason(&u.acct))
	}
	if !try.Resolve(ratelimit.AccountKey(u.acct.Name())) {
		return refuse(webapi.ReasonBlocked)
	}
	user := webapi.PortalUser{Key: u.acct.Key(), Name: u.acct.Name()}
	own, err := v.takesOwnPassword(u)
	if err != nil {
		return webapi.UserSignIn{}, err
	}
	out := vault.NoPassword
	if own {
		out, err = v.pw.Check(ctx, user.Key, []byte(in.Password))
	}
	switch {
	case err != nil:
		return webapi.UserSignIn{}, portalError(err)
	case out == vault.Wrong:
		try.Failed(false)
		return webapi.UserSignIn{Reason: webapi.ReasonInvalid, Checked: true}, nil
	case out == vault.NoPassword:
		return c.signInElsewhere(ctx, d, v, u, in, try)
	}
	// Checked before the state is read: under must_change a breached
	// password asks for a new one in this very session (SPEC §31.9).
	v.checkSignIn(vaultAccount(u.acct), vault.AgeMain, []byte(in.Password), true)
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

// signInElsewhere is the sign-in of an account without an own password:
// the server it moves from checks the password until
// migration.capture_until, otherwise the directory does.
func (c *controller) signInElsewhere(ctx context.Context, d *daemon, v *vaultState, u *portalUser, in webapi.UserCredentials, try *ratelimit.PageAttempt) (webapi.UserSignIn, error) {
	capture := d.captureOf()
	if !capture.Applies(u.acct.ID) {
		return c.directorySignIn(ctx, d, v, u, in, try)
	}
	// The directory lock keeps the password there.
	if !try.Directory() {
		return v.refuseHashed(ctx, in.Password, webapi.ReasonBlocked)
	}
	user := webapi.PortalUser{Key: u.acct.Key(), Name: u.acct.Name()}
	res, err := portalCaptureSignIn(ctx, capture, v, u, user, in.Password)
	switch {
	case errors.Is(err, upstream.ErrNoAnswer):
		try.NoAnswer()
	case err == nil && res.Reason == webapi.ReasonInvalid:
		try.Failed(true)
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
	admins, err := v.guarded()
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
	case errors.Is(r.err, upstream.ErrNoAnswer):
		return webapi.UserSignIn{Checked: dummyErr == nil}, directoryDown(r.err)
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
	return webapi.UserSignIn{Checked: true}, directoryDown(r.err)
}

// PortalCode implements webapi.Portal: an account with a role in the
// console signs in only with a code of the 2FA connected with a link.
func (c *controller) PortalCode(key, code string) error {
	v, err := c.ownPasswords()
	if err != nil {
		return err
	}
	role, linked, err := v.consoleTOTP(key)
	if err != nil {
		return vaultAPIError(err)
	}
	if role && !linked {
		return webapi.ErrCode
	}
	state, err := v.pw.CheckTOTP(key, code)
	if err != nil && !errors.Is(err, vault.ErrNotFound) {
		return vaultAPIError(err)
	}
	return codeRefusal(state) // wrong when reset meanwhile: the person signs in again
}

// PortalAccess implements webapi.Portal.
func (c *controller) PortalAccess(key string, directoryPassword bool) bool {
	v, err := c.accountStore()
	if err != nil {
		return false
	}
	d := c.daemon()
	u := d.portalByKey(key)
	if u == nil || !d.portalAllowed(v, &u.acct) {
		return false
	}
	return !directoryPassword || v.directoryPasswordOpens(u)
}

// directoryPasswordOpens reports whether the password of the directory
// with a 2FA code still opens the page for an account (SPEC §35.4, §35.7):
// the page takes it, 2FA is connected and no own password was set.
func (v *vaultState) directoryPasswordOpens(u *portalUser) bool {
	if v.pageProfile(u) == nil {
		return false
	}
	if enrolled, err := v.twofa.TOTPEnrolled(u.acct.Key()); err != nil || !enrolled {
		return false
	}
	if v.pw == nil {
		return true
	}
	// Where people have own passwords, one that was set and a role in the
	// console both end it (SPEC §35.4, §35.7).
	if role, _, err := v.consoleTOTP(u.acct.Key()); err != nil || role {
		return false
	}
	if !u.local() && !v.directoryPage() {
		return true
	}
	has, err := v.pw.Has(u.acct.Key())
	return err == nil && !has
}

// portalPerson returns the account of a signed-in user with access.
func (c *controller) portalPerson(key string) (*vaultState, *portalUser, error) {
	v, err := c.accountStore()
	if err != nil {
		return nil, nil, err
	}
	d := c.daemon()
	u := d.portalByKey(key)
	if u == nil || !d.portalAllowed(v, &u.acct) {
		return nil, nil, fmt.Errorf("account: %w", api.ErrNotFound)
	}
	return v, u, nil
}

// portalSelf is portalPerson for the calls of own passwords:
// api.ErrNotVault in proxy.
func (c *controller) portalSelf(key string) (*vaultState, *portalUser, error) {
	if _, err := c.ownPasswords(); err != nil {
		return nil, nil, err
	}
	return c.portalPerson(key)
}

// PortalAccount implements webapi.Portal.
func (c *controller) PortalAccount(key string) (webapi.PortalAccount, error) {
	v, u, err := c.portalPerson(key)
	if err != nil {
		return webapi.PortalAccount{}, err
	}
	out := webapi.PortalAccount{Account: u.acct.Name(), Access: api.AccessOK}
	if t, ok := u.acct.ExpiresAt(); ok {
		out.Expires = &t
	}
	if v.pw != nil {
		if err := v.portalPasswords(u, &out); err != nil {
			return webapi.PortalAccount{}, err
		}
	}
	t, enrolled, err := v.twofa.TOTPOf(key)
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
	if out.Systems, err = c.daemon().portalSystems(v, u); err != nil {
		return webapi.PortalAccount{}, err
	}
	out.Locks = c.daemon().portalLocks(&u.acct)
	out.Inactivity = c.daemon().portalInactivity(v, key)
	return out, nil
}

// portalPasswords adds the own passwords of the account: when the main
// one was set, its age, and the applications with one of their own.
func (v *vaultState) portalPasswords(u *portalUser, out *webapi.PortalAccount) error {
	key := u.acct.Key()
	set, has, err := v.pw.PasswordSetAt(key)
	if err != nil {
		return vaultAPIError(err)
	}
	if has {
		out.PasswordSet = &set
		out.PasswordExpires, out.PasswordAge = v.ageOf(vault.AgeMain, set)
		f, err := v.pw.FlagsOf(key, vault.AgeMain)
		if err != nil && !errors.Is(err, vault.ErrNotFound) {
			return vaultAPIError(err)
		}
		out.PasswordBreached = f.Breached
	} else {
		out.CreatePassword = v.mayCreatePassword(u)
	}
	out.AppPasswords, err = portalApps(v, u)
	return err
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
	u := d.portalByName(name)
	if u == nil || !d.portalAllowed(v, &u.acct) {
		return v, nil, nil
	}
	a := d.passwordAccount(u.acct)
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
				state, err := v.pw.CheckTOTP(acct.Key, code)
				if err != nil {
					return err
				}
				return codeRefusal(state)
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
// changed. The first own password is set with the password of the
// directory, current, typed again: it confirms the step, and the new
// password must differ from it. The core keeps nothing of the password of
// the directory, not even from the sign-in, so it cannot compare without
// it.
func (c *controller) PortalSetPassword(ctx context.Context, key, current, password string) error {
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
		return portalError(v.pw.SetPasswordAfter(ctx, c.daemon().passwordAccount(u.acct), []byte(password), vault.ViaChange, still))
	}
	has, err := v.pw.Has(key)
	if err != nil {
		return vaultAPIError(err)
	}
	sp := u.transitionOf(v)
	if has || sp == nil {
		return webapi.ErrRefused
	}
	if current == "" {
		return webapi.ErrPassword
	}
	if err := c.passwordOf(ctx, sp, u, current); err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(current), []byte(password)) == 1 {
		return &vault.PolicyError{Rules: []vault.Rule{vault.RuleDirectoryPassword}}
	}
	if err := v.pw.SetPassword(ctx, c.daemon().passwordAccount(u.acct), []byte(password), vault.ViaSelfEnroll); err != nil {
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
	switch own, err := v.ownConfirms(key); {
	case err != nil:
		return err
	case !own:
		return c.createPassword(ctx, v, u, current, code, password)
	}
	confirm, err := portalConfirm(ctx, v, key, current, code)
	if err != nil {
		return err
	}
	return portalError(v.pw.SetPasswordAfter(ctx, c.daemon().passwordAccount(u.acct), []byte(password), vault.ViaChange, confirm))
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
	state, err := v.pw.TOTPValid(key, code)
	if err != nil && !errors.Is(err, vault.ErrNotFound) {
		return nil, vaultAPIError(err)
	}
	if err := codeRefusal(state); err != nil {
		return nil, err
	}
	return func() error {
		state, err := v.pw.CheckTOTP(key, code)
		if err != nil && !errors.Is(err, vault.ErrNotFound) {
			return vaultAPIError(err)
		}
		return codeRefusal(state)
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
	return newEnrolment(v, &c.ownTOTP, key, u.acct.Name())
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
			return codeError(err)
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
		return fmt.Errorf("%w: an account with a role in the admin panel connects 2FA with a link from an administrator", api.ErrForbidden)
	}
	return nil
}

// PortalCloseMerged implements webapi.Portal.
func (c *controller) PortalCloseMerged(key string) error {
	v, _, err := c.portalPerson(key)
	if err != nil {
		return err
	}
	return vaultAPIError(v.twofa.CloseMerged(key))
}
