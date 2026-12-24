package main

// This file: the accounts of the directory copies for the API (SPEC
// §23.2): their access state, whether they have an own password and 2FA,
// the link for setting a password and the reset of 2FA. Accounts are read
// from the copies, so the calls work without the upstream; in
// server.mode = standalone from the whole own directory (own.go).

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/ldapfilter"
	"aldap/internal/privacy"
	"aldap/internal/store"
	"aldap/internal/vault"
	"aldap/internal/vdir"
)

// copyAccount is one account of the directory copies.
type copyAccount struct {
	acct     dirstate.Account
	profiles []string
	// upstream is the directory of the first profile that holds it.
	upstream string
	// local reports a profile with auth = "local" among them.
	local bool
	// codes reports a profile among them that checks a 2FA code before
	// the password of the directory (SPEC §35.1).
	codes bool
	// moved reports a user moved from another directory (server.mode =
	// standalone, SPEC §26.3).
	moved bool
	// admin reports an account of the administrator selection: it gets
	// a password link and an own password whatever its profiles (SPEC
	// §32.5).
	admin bool
	// lost is the record of an account with traces of activity that left
	// every copy (SPEC §32.3): it is listed, never acted for.
	lost *dirstate.LostAccount
}

// ownPasswords returns the store and the own passwords of a running
// vault configuration with an open store.
func (c *controller) ownPasswords() (*vaultState, error) {
	v, err := c.vault()
	if err != nil {
		return nil, err
	}
	if v.pw == nil {
		return nil, api.ErrNotVault
	}
	if v.Locked() {
		return nil, api.ErrStoreLocked
	}
	return v, nil
}

// copyAccounts merges the accounts of every directory copy by account
// key, sorted by name. In server.mode = standalone they are the accounts
// of the whole own directory (SPEC §25.7).
func (d *daemon) copyAccounts() []copyAccount {
	if x := d.state.vault.ownIndex(); x != nil {
		return d.ownCopyAccounts(x)
	}
	byKey := map[string]*copyAccount{}
	for _, sp := range d.profiles {
		if sp.cache == nil || sp.cache.replica == nil {
			continue
		}
		data, _, ok := sp.cache.replica.Current()
		if !ok {
			continue
		}
		for _, a := range vdir.ReplicaAccounts(data) {
			if a.NoID {
				continue // no record key: unknown to ALDAP (SPEC §16.1)
			}
			ca := byKey[a.Key()]
			if ca == nil {
				ca = &copyAccount{acct: a, upstream: sp.cfg.Upstream}
				byKey[a.Key()] = ca
			}
			ca.profiles = append(ca.profiles, sp.name)
			ca.local = ca.local || sp.cfg.Auth == "local"
			ca.codes = ca.codes || sp.cfg.DirectoryCode()
		}
	}
	d.addSelection(byKey)
	out := make([]copyAccount, 0, len(byKey))
	for _, ca := range byKey {
		sort.Strings(ca.profiles)
		out = append(out, *ca)
	}
	sortAccounts(out)
	return out
}

// addSelection adds the accounts of the administrator selection to the
// accounts of the copies where the personal data section works: the core
// keeps the 2FA, and in vault mode the own password, of an administrator
// without applications too (SPEC §32.5).
func (d *daemon) addSelection(byKey map[string]*copyAccount) {
	v := d.state.vault
	if v == nil || v.section() == nil || v.Locked() || len(d.cfg.Web.Admin.Groups()) == 0 {
		return
	}
	admins, err := v.selection()
	if err != nil {
		return
	}
	for i := range admins {
		a := admins[i].Account
		if a.NoID {
			continue
		}
		ca := byKey[a.Key()]
		if ca == nil {
			ca = &copyAccount{acct: a, upstream: d.cfg.Web.Admin.UpstreamName(d.cfg)}
			byKey[a.Key()] = ca
		}
		ca.admin = true
	}
}

// lostCopyAccounts lists the accounts with traces of activity that left
// every copy (SPEC §32.3), sorted by name.
func (d *daemon) lostCopyAccounts(inCopies []copyAccount) []copyAccount {
	v := d.state.vault
	if v == nil || !v.followsLoss() || v.Locked() {
		return nil
	}
	list, err := dirstate.ListLost(v.st)
	if err != nil {
		v.logger().Warn("records of lost access not read", "err", err)
		return nil
	}
	in := make(map[string]bool, len(inCopies))
	for i := range inCopies {
		in[inCopies[i].acct.Key()] = true
	}
	var out []copyAccount
	for _, l := range list {
		if !l.Apps || in[l.Key] {
			continue
		}
		rec := l.LostAccount
		out = append(out, copyAccount{acct: rec.Account, profiles: append([]string{}, rec.Profiles...), upstream: rec.Upstream, lost: &rec})
	}
	sortAccounts(out)
	return out
}

// listedAccounts are the accounts the lists of users show: those of the
// copies, then those with traces of activity that left them.
func (d *daemon) listedAccounts() []copyAccount {
	accts := d.copyAccounts()
	return append(accts, d.lostCopyAccounts(accts)...)
}

// findListedAccount finds an account of the copies, else one with traces
// of activity that left them: for reading only.
func (d *daemon) findListedAccount(name string) (copyAccount, error) {
	ca, err := d.findCopyAccount(name)
	if !errors.Is(err, api.ErrNotFound) {
		return ca, err
	}
	match := accountMatcher(strings.TrimSpace(name))
	var found []copyAccount
	for _, la := range d.lostCopyAccounts(nil) {
		if match(&la.acct) {
			found = append(found, la)
		}
	}
	switch len(found) {
	case 0:
		return copyAccount{}, err
	case 1:
		return found[0], nil
	}
	return copyAccount{}, fmt.Errorf("account %q: %w", name, api.ErrAmbiguous)
}

// sortAccounts sorts accounts by name, then key.
func sortAccounts(out []copyAccount) {
	sort.Slice(out, func(i, j int) bool {
		a, b := strings.ToLower(out[i].acct.Name()), strings.ToLower(out[j].acct.Name())
		if a != b {
			return a < b
		}
		return out[i].acct.Key() < out[j].acct.Key()
	})
}

// accountMatcher returns the test "name denotes this account": its
// account key, account name, UPN (mail) or upstream DN; DOMAIN\user is
// taken as user.
func accountMatcher(name string) func(a *dirstate.Account) bool {
	name = strings.TrimSpace(name)
	var dn *ldapfilter.DN
	if strings.Contains(name, "=") {
		dn, _ = ldapfilter.ParseDN(name) //nolint:errcheck // not a DN: compared as a name
	}
	bare := name
	if i := strings.LastIndex(bare, `\`); i >= 0 && dn == nil {
		bare = bare[i+1:]
	}
	return func(a *dirstate.Account) bool {
		switch {
		case name == "":
			return false
		case a.Key() == name, strings.EqualFold(a.SAM, bare) && bare != "", strings.EqualFold(a.UPN, name):
			return true
		case dn != nil:
			p, err := ldapfilter.ParseDN(a.DN)
			return err == nil && p.Equal(dn)
		}
		return false
	}
}

// findCopyAccount finds the one account a name denotes in the copies
// (accountMatcher).
func (d *daemon) findCopyAccount(name string) (copyAccount, error) {
	name = strings.TrimSpace(name)
	match := accountMatcher(name)
	var found []copyAccount
	for _, ca := range d.copyAccounts() {
		if match(&ca.acct) {
			found = append(found, ca)
		}
	}
	switch len(found) {
	case 0:
		return copyAccount{}, fmt.Errorf("account %q: %w", name, api.ErrNotFound)
	case 1:
		if v := d.state.vault; v != nil && v.keys.moving(found[0].upstream) {
			return copyAccount{}, errKeysMoving
		}
		return found[0], nil
	}
	return copyAccount{}, fmt.Errorf("account %q: %w", name, api.ErrAmbiguous)
}

// vaultAccount names an account of the copies for internal/vault.
func vaultAccount(a dirstate.Account) vault.Account {
	return vault.Account{Key: a.Key(), Name: a.Name(), Names: []string{a.SAM, a.UPN}}
}

// userRecords is what the store knows about the accounts, by account key.
type userRecords struct {
	passwords, totps map[string]bool
	// links set a password, totpLinks connect 2FA (SPEC §35.4).
	links, totpLinks map[string]vault.LinkInfo
}

// linkInfo describes the link of an account among links; nil without one.
func linkInfo(links map[string]vault.LinkInfo, key string) *api.UserLinkInfo {
	l, ok := links[key]
	if !ok {
		return nil
	}
	return &api.UserLinkInfo{Purpose: l.Purpose, By: l.By, Created: l.Created, Expires: l.Expires}
}

// userView renders an account for the API.
func (d *daemon) userView(v *vaultState, ca copyAccount, rec userRecords) api.User {
	a := ca.acct
	u := api.User{Account: a.Name(), Key: a.Key(), DN: a.DN, UPN: a.UPN, Profiles: ca.profiles, Access: api.AccessOK,
		Blocked: v.blocks.BlockedAccount(&a), OwnPassword: rec.passwords[a.Key()], TOTP: rec.totps[a.Key()],
		Link: linkInfo(rec.links, a.Key()), TOTPLink: linkInfo(rec.totpLinks, a.Key())}
	if r := a.Refusal(v.now(), d.cfg.Directory.RespectLockout); r != "" {
		u.Access = r
	}
	if ca.lost != nil {
		u.Access = lostAccess(ca.lost.State)
		left := ca.lost.Since.UTC()
		u.Left = &left
	}
	if t, ok := a.ExpiresAt(); ok {
		u.Expires = &t
	}
	return u
}

// userState reads what the store knows about the accounts; in proxy mode
// there are no own passwords and no links for them.
func userState(v *vaultState) (rec userRecords, err error) {
	if v.pw != nil {
		if rec.passwords, err = v.pw.PasswordKeys(); err != nil {
			return userRecords{}, vaultAPIError(err)
		}
		if rec.links, err = v.pw.Links(vault.PurposePassword); err != nil {
			return userRecords{}, vaultAPIError(err)
		}
	}
	if rec.totps, err = v.twofa.TOTPKeys(); err != nil {
		return userRecords{}, vaultAPIError(err)
	}
	if rec.totpLinks, err = v.twofa.Links(vault.PurposeTOTP); err != nil {
		return userRecords{}, vaultAPIError(err)
	}
	return rec, nil
}

// vaultAPIError maps the errors of internal/vault and the store.
func vaultAPIError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrLocked):
		return api.ErrStoreLocked
	case errors.Is(err, vault.ErrNotFound):
		return api.ErrNotFound
	}
	return err
}

// Users implements api.Vault.
func (c *controller) Users(context.Context) ([]api.User, error) {
	v, err := c.accountStore()
	if err != nil {
		return nil, err
	}
	rec, err := userState(v)
	if err != nil {
		return nil, err
	}
	d := c.daemon()
	accts := d.listedAccounts()
	out := make([]api.User, 0, len(accts))
	for _, ca := range accts {
		out = append(out, d.userView(v, ca, rec))
	}
	return out, nil
}

// User implements api.Vault.
func (c *controller) User(ctx context.Context, account string) (api.User, error) {
	v, err := c.accountStore()
	if err != nil {
		return api.User{}, err
	}
	d := c.daemon()
	ca, err := d.findListedAccount(account)
	if err != nil {
		return api.User{}, err
	}
	if err := d.recordRead(ctx, privacy.LogEntry{Action: privacy.ActView}, ca.acct.Key()); err != nil {
		return api.User{}, err
	}
	rec, err := userState(v)
	if err != nil {
		return api.User{}, err
	}
	return d.userView(v, ca, rec), nil
}

// UserLink implements api.Vault. A client of the API (aldapctl, a
// token) has no role in the panel, so it gets no link for an account
// that has one (SPEC §18.5).
func (c *controller) UserLink(ctx context.Context, account, by string) (api.UserLink, error) {
	return c.UserLinkAs(ctx, account, by, "")
}

// UserLinkAs implements webapi.Panel: a link for setting a password is
// made only for an account some auth = "local" profile serves or one of
// the administrator selection — elsewhere an own password would open
// nothing — and, for an account with a role in the console, only by the
// role admin (SPEC §18.5, §21.1, §32.5).
func (c *controller) UserLinkAs(ctx context.Context, account, by, role string) (api.UserLink, error) {
	v, err := c.ownPasswords()
	if err != nil {
		return api.UserLink{}, err
	}
	d := c.daemon()
	ca, err := d.findCopyAccount(account)
	if err != nil {
		return api.UserLink{}, err
	}
	if !ca.local && !ca.admin {
		return api.UserLink{}, fmt.Errorf("%w: account %q is in no profile with auth = \"local\"", api.ErrBadRequest, ca.acct.Name())
	}
	if role != config.RoleAdmin {
		held, err := d.panelRole(&ca.acct)
		if err != nil {
			return api.UserLink{}, err
		}
		if held != "" {
			return api.UserLink{}, fmt.Errorf("%w: account %q has a role in the panel; only an administrator with the role admin creates its password link in the panel", api.ErrForbidden, ca.acct.Name())
		}
	}
	l, err := v.pw.CreateLink(vaultAccount(ca.acct), vault.PurposePassword, by)
	if err != nil {
		return api.UserLink{}, vaultAPIError(err)
	}
	d.recordData(ctx, ca.acct.Key(), privacy.LogEntry{Action: privacy.ActLink, What: []string{privacy.LinkPassword}})
	return api.UserLink{Account: ca.acct.Name(), Code: l.Code, Purpose: l.Purpose, Expires: l.Expires,
		URL: portalLinkURL(d.cfg.Web.Portal.BaseURL, l.Code)}, nil
}

// portalLinkPath is the page of the user page a password link opens
// (aldap-web portal). The code follows "#": a browser never sends that
// part of an address to a server.
const portalLinkPath = "/set-password"

// portalLinkURL returns a password link as a full address, or nothing
// when the address of the user page is not configured.
func portalLinkURL(base, code string) string {
	if base == "" {
		return ""
	}
	return base + portalLinkPath + "#" + code
}

// UserTOTPReset implements api.Vault: the 2FA of an account with a role
// in the console is reset only in the console (UserTOTPResetAs).
func (c *controller) UserTOTPReset(ctx context.Context, account, by string) error {
	return c.UserTOTPResetAs(ctx, account, by, "")
}

// UserTOTPResetAs implements webapi.Panel: the 2FA of an account with a
// role in the console is reset only by the role admin (SPEC §32.1): it
// opens the console.
func (c *controller) UserTOTPResetAs(ctx context.Context, account, by, role string) error {
	v, err := c.accountStore()
	if err != nil {
		return err
	}
	d := c.daemon()
	ca, err := d.findCopyAccount(account)
	if err != nil {
		return err
	}
	if role != config.RoleAdmin {
		held, err := d.panelRole(&ca.acct)
		if err != nil {
			return err
		}
		if held != "" {
			return fmt.Errorf("%w: account %q has a role in the console; only an administrator with the role admin resets its 2FA in the console", api.ErrForbidden, ca.acct.Name())
		}
	}
	if err := v.twofa.ResetTOTP(vaultAccount(ca.acct), by); err != nil {
		if errors.Is(err, vault.ErrNotFound) {
			return fmt.Errorf("2FA of %q: %w", ca.acct.Name(), api.ErrNotFound)
		}
		return vaultAPIError(err)
	}
	// A session opened with the lost 2FA does not outlive it.
	d.endWebSessions(ca.acct.Key())
	d.recordData(ctx, ca.acct.Key(), privacy.LogEntry{Action: privacy.ActDelete, What: []string{whatTOTP}})
	return nil
}
