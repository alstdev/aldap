package main

import (
	"context"
	"time"

	"aldap/internal/dirstate"
	"aldap/internal/vault"
	"aldap/internal/vdir"
)

// ldapChange changes the own password of an account over LDAP (SPEC
// §26.4): as a change on the user page, so the policy, the breached list
// and the history apply; then every web session of the account ends.
type ldapChange struct {
	v  *vaultState
	st *runtimeState
}

// ChangeOwn implements vdir.PasswordChanger. The vault compares the password
// in force with the one set at the time set last, under the lock of the
// account.
func (c ldapChange) ChangeOwn(ctx context.Context, a *dirstate.Account, password []byte, set time.Time, _ string) (time.Time, error) {
	changed, err := c.v.pw.ReplacePassword(ctx, vaultAccount(*a), password, vault.ViaLDAP, set)
	if err != nil {
		return changed, err
	}
	if w := c.st.web.Load(); w != nil {
		w.EndAccount(a.Key())
	}
	return changed, nil
}

// SetAt implements vdir.PasswordChanger.
func (c ldapChange) SetAt(key string) time.Time {
	set, _, err := c.v.pw.PasswordSetAt(key)
	if err != nil {
		return time.Time{} // the change is refused then
	}
	return set
}

// NeedsCode implements vdir.PasswordChanger (SPEC §26.4, §32.1).
func (c ldapChange) NeedsCode(key string) (bool, error) {
	role, _, err := c.v.consoleTOTP(key)
	if err != nil || role {
		return role, err
	}
	return c.v.pw.TOTPEnrolled(key)
}

// passwordChanger returns the change of the own password over LDAP when
// directory.local.ldap_password_change is on (standalone only, SPEC
// §26.4), else nil: the change stays refused as a write.
func (d *daemon) passwordChanger() vdir.PasswordChanger {
	v := d.state.vault
	if v == nil || v.own == nil || v.pw == nil || !d.cfg.Directory.Local.LDAPPasswordChange {
		return nil
	}
	return ldapChange{v: v, st: d.state}
}
