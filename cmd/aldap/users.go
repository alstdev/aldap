package main

// This file: the accounts of the directory copies for the API (SPEC
// §23.2): their access state, whether they have an own password and 2FA,
// the link for setting a password and the reset of 2FA. Accounts are read
// from the copies, so the calls work without the upstream.

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"aldap/internal/api"
	"aldap/internal/dirstate"
	"aldap/internal/ldapfilter"
	"aldap/internal/store"
	"aldap/internal/vault"
	"aldap/internal/vdir"
)

// copyAccount is one account of the directory copies.
type copyAccount struct {
	acct     dirstate.Account
	profiles []string
	// local reports a profile with auth = "local" among them.
	local bool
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
// key, sorted by name.
func (d *daemon) copyAccounts() []copyAccount {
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
			ca := byKey[a.Key()]
			if ca == nil {
				ca = &copyAccount{acct: a}
				byKey[a.Key()] = ca
			}
			ca.profiles = append(ca.profiles, sp.name)
			ca.local = ca.local || sp.cfg.Auth == "local"
		}
	}
	out := make([]copyAccount, 0, len(byKey))
	for _, ca := range byKey {
		sort.Strings(ca.profiles)
		out = append(out, *ca)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := strings.ToLower(out[i].acct.Name()), strings.ToLower(out[j].acct.Name())
		if a != b {
			return a < b
		}
		return out[i].acct.Key() < out[j].acct.Key()
	})
	return out
}

// findCopyAccount finds the one account a name denotes in the copies: its
// account key, account name, UPN (mail) or upstream DN; DOMAIN\user is
// taken as user.
func (d *daemon) findCopyAccount(name string) (copyAccount, error) {
	name = strings.TrimSpace(name)
	var dn *ldapfilter.DN
	if strings.Contains(name, "=") {
		dn, _ = ldapfilter.ParseDN(name) //nolint:errcheck // not a DN: compared as a name
	}
	bare := name
	if i := strings.LastIndex(bare, `\`); i >= 0 && dn == nil {
		bare = bare[i+1:]
	}
	var found []copyAccount
	for _, ca := range d.copyAccounts() {
		a := ca.acct
		switch {
		case a.Key() == name, strings.EqualFold(a.SAM, bare) && bare != "", strings.EqualFold(a.UPN, name) && name != "":
			found = append(found, ca)
		case dn != nil:
			if p, err := ldapfilter.ParseDN(a.DN); err == nil && p.Equal(dn) {
				found = append(found, ca)
			}
		}
	}
	switch len(found) {
	case 0:
		return copyAccount{}, fmt.Errorf("account %q: %w", name, api.ErrNotFound)
	case 1:
		return found[0], nil
	}
	return copyAccount{}, fmt.Errorf("account %q: %w", name, api.ErrAmbiguous)
}

// vaultAccount names an account of the copies for internal/vault.
func vaultAccount(a dirstate.Account) vault.Account {
	return vault.Account{Key: a.Key(), Name: a.Name(), Names: []string{a.SAM, a.UPN}}
}

// userView renders an account for the API.
func (d *daemon) userView(v *vaultState, ca copyAccount, passwords, totps map[string]bool, links map[string]vault.LinkInfo) api.User {
	a := ca.acct
	u := api.User{Account: a.Name(), Key: a.Key(), DN: a.DN, UPN: a.UPN, Profiles: ca.profiles, Access: api.AccessOK,
		Blocked: v.blocks.Blocked(a.GUID, a.DN), OwnPassword: passwords[a.Key()], TOTP: totps[a.Key()]}
	if r := a.Refusal(v.now(), d.cfg.Directory.RespectLockout); r != "" {
		u.Access = r
	}
	if t, ok := a.ExpiresAt(); ok {
		u.Expires = &t
	}
	if l, ok := links[a.Key()]; ok {
		u.Link = &api.UserLinkInfo{Purpose: l.Purpose, By: l.By, Created: l.Created, Expires: l.Expires}
	}
	return u
}

// userState reads what the store knows about the accounts.
func userState(v *vaultState) (passwords, totps map[string]bool, links map[string]vault.LinkInfo, err error) {
	if passwords, err = v.pw.PasswordKeys(); err != nil {
		return nil, nil, nil, vaultAPIError(err)
	}
	if totps, err = v.pw.TOTPKeys(); err != nil {
		return nil, nil, nil, vaultAPIError(err)
	}
	if links, err = v.pw.Links(); err != nil {
		return nil, nil, nil, vaultAPIError(err)
	}
	return passwords, totps, links, nil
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
	v, err := c.ownPasswords()
	if err != nil {
		return nil, err
	}
	passwords, totps, links, err := userState(v)
	if err != nil {
		return nil, err
	}
	d := c.daemon()
	accts := d.copyAccounts()
	out := make([]api.User, 0, len(accts))
	for _, ca := range accts {
		out = append(out, d.userView(v, ca, passwords, totps, links))
	}
	return out, nil
}

// User implements api.Vault.
func (c *controller) User(_ context.Context, account string) (api.User, error) {
	v, err := c.ownPasswords()
	if err != nil {
		return api.User{}, err
	}
	d := c.daemon()
	ca, err := d.findCopyAccount(account)
	if err != nil {
		return api.User{}, err
	}
	passwords, totps, links, err := userState(v)
	if err != nil {
		return api.User{}, err
	}
	return d.userView(v, ca, passwords, totps, links), nil
}

// UserLink implements api.Vault: a link for setting a password is made
// only for an account some auth = "local" profile serves — elsewhere an
// own password would open nothing.
func (c *controller) UserLink(_ context.Context, account, by string) (api.UserLink, error) {
	v, err := c.ownPasswords()
	if err != nil {
		return api.UserLink{}, err
	}
	ca, err := c.daemon().findCopyAccount(account)
	if err != nil {
		return api.UserLink{}, err
	}
	if !ca.local {
		return api.UserLink{}, fmt.Errorf("%w: account %q is in no profile with auth = \"local\"", api.ErrBadRequest, ca.acct.Name())
	}
	l, err := v.pw.CreateLink(vaultAccount(ca.acct), vault.PurposePassword, by)
	if err != nil {
		return api.UserLink{}, vaultAPIError(err)
	}
	return api.UserLink{Account: ca.acct.Name(), Code: l.Code, Purpose: l.Purpose, Expires: l.Expires}, nil
}

// UserTOTPReset implements api.Vault.
func (c *controller) UserTOTPReset(_ context.Context, account, by string) error {
	v, err := c.ownPasswords()
	if err != nil {
		return err
	}
	ca, err := c.daemon().findCopyAccount(account)
	if err != nil {
		return err
	}
	if err := v.pw.ResetTOTP(vaultAccount(ca.acct), by); err != nil {
		if errors.Is(err, vault.ErrNotFound) {
			return fmt.Errorf("2FA of %q: %w", ca.acct.Name(), api.ErrNotFound)
		}
		return vaultAPIError(err)
	}
	return nil
}
