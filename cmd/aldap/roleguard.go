package main

// This file: what a role below admin does not touch (SPEC §21.1, §43.11):
// the accounts with a role in the console, and what an administrator
// blocked or locked. The console and the API ask the same functions; a
// token without the scope admin counts as the role operator.

import (
	"fmt"
	"slices"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/ldapfilter"
	"aldap/internal/ratelimit"
)

// adminOnly refuses a role below admin for an account with a role in the
// console; does says what only the role admin does to it.
func (d *daemon) adminOnly(a *dirstate.Account, role, does string) error {
	if role == config.RoleAdmin {
		return nil
	}
	held, err := d.panelRole(a)
	if err != nil {
		return err
	}
	if held != "" {
		return fmt.Errorf("%w: account %q has a role in the admin panel; only an administrator with the role admin %s", api.ErrAdminOnly, a.Name(), does)
	}
	return nil
}

// adminOnlyKey is adminOnly for a record key of an account.
func (d *daemon) adminOnlyKey(key, name, role, does string) error {
	if role == config.RoleAdmin {
		return nil
	}
	roles, err := d.panelRoles()
	if err != nil {
		return err
	}
	if roles[key] != "" {
		return fmt.Errorf("%w: account %q has a role in the admin panel; only an administrator with the role admin %s", api.ErrAdminOnly, name, does)
	}
	return nil
}

// blockLiftable refuses a role below admin for the block of an account
// with a role and for a block an administrator set. A block without a role
// was set before version 0.102.0 and counts as the administrator's.
func (d *daemon) blockLiftable(b *dirstate.Block, role string) error {
	if err := d.adminOnlyKey(b.Key, b.Account, role, "lifts its block"); err != nil {
		return err
	}
	if role != config.RoleAdmin && b.Role != config.RoleOperator {
		return fmt.Errorf("%w: an administrator with the role admin blocked account %q; only one lifts the block", api.ErrAdminOnly, b.Account)
	}
	return nil
}

// LockAllowed implements api.LockGuard and serves the console: a role
// below admin does not lock an account with a role in the console by hand.
// key is an account in the form the sign-ins count it under.
func (c *controller) LockAllowed(key, role string) error {
	if role == config.RoleAdmin {
		return nil
	}
	d := c.daemon()
	v := d.state.vault
	if v == nil || len(d.cfg.Web.Admin.Groups()) == 0 {
		return nil // nobody has a role
	}
	if v.Locked() {
		return api.ErrStoreLocked
	}
	admins, err := v.selection()
	if err != nil {
		return vaultAPIError(err)
	}
	for i := range admins {
		if a := &admins[i].Account; slices.Contains(accountNames(a), ratelimit.AccountKey(key)) {
			return fmt.Errorf("%w: account %q has a role in the admin panel; only an administrator with the role admin locks it", api.ErrAdminOnly, a.Name())
		}
	}
	return nil
}

// TechnicalLogin implements webapi.Panel.
func (c *controller) TechnicalLogin(name string) bool {
	dn, err := ldapfilter.ParseDN(name)
	if err != nil {
		return false
	}
	for _, sp := range c.daemon().profiles {
		if sp.dir.Rules().IsClientBindDN(dn) {
			return true
		}
	}
	return false
}
