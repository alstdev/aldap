package main

import (
	"context"

	"aldap/internal/dirstate"
	"aldap/internal/vault"
	"aldap/internal/vdir"
)

// ldapChange changes the own password of an account over LDAP (SPEC
// §26.4): as a change on the user page, so the policy, the breached list
// and the history apply; then every web session of the account ends.
type ldapChange struct {
	pw *vault.Vault
	st *runtimeState
}

// ChangeOwn implements vdir.PasswordChanger.
func (c ldapChange) ChangeOwn(ctx context.Context, a *dirstate.Account, password []byte, _ string) error {
	if err := c.pw.SetPassword(ctx, vaultAccount(*a), password, vault.ViaLDAP); err != nil {
		return err
	}
	if w := c.st.web.Load(); w != nil {
		w.EndAccount(a.Key())
	}
	return nil
}

// passwordChanger returns the change of the own password over LDAP when
// directory.local.ldap_password_change is on (standalone only, SPEC
// §26.4), else nil: the change stays refused as a write.
func (d *daemon) passwordChanger() vdir.PasswordChanger {
	v := d.state.vault
	if v == nil || v.own == nil || v.pw == nil || !d.cfg.Directory.Local.LDAPPasswordChange {
		return nil
	}
	return ldapChange{pw: v.pw, st: d.state}
}
