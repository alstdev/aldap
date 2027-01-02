//go:build integration

package main

import (
	"testing"

	"github.com/go-ldap/ldap/v3"
)

// TestStage38b_InactiveEveryApplication: an account locked for inactivity
// is refused by an application without a copy of the directory too,
// whatever form of its name is typed.
func TestStage38b_InactiveEveryApplication(t *testing.T) {
	for _, kind := range bothKinds {
		t.Run(kind, func(t *testing.T) {
			clk := inactiveEnv(t, kind == "generic")
			vaultMode(t)
			r := startDaemonApp(t, newStoreKeys(t).fileTOML(), replicaApp)
			names := []string{"bob.brown", `TEST\bob.brown`, "bob.brown@test.aldap"}
			if kind == "generic" {
				r.genericUsers(t)
				names = names[:1]
			}
			r.syncCopy(t)
			if err := r.plainBind(t, "bob.brown", "bob.brown-pass"); err != nil {
				t.Fatalf("before the lock: %v", err)
			}
			lockInactive(r, clk)
			for _, name := range names {
				if err := r.plainBind(t, name, "bob.brown-pass"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
					t.Errorf("%s: %v", name, err)
				}
			}
		})
	}
}
