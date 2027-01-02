package main

import (
	"strings"
	"testing"

	"aldap/internal/api"
)

// TestAlertText: every cause of the list has its own text with what the
// alert is about, and an unknown cause is still shown.
func TestAlertText(t *testing.T) {
	free := 7
	want := map[string]string{
		api.AlertDirectory:   "directory corp: no server can be used",
		api.AlertStoreLocked: "the store is locked (keyholder_connect)",
		api.AlertBackup:      "the last scheduled copy of the store failed (write)",
		api.AlertLockdown:    "the protection mode (lockdown) is on",
		api.AlertAttack:      "attack: spray, accounts 14, addresses 3",
		api.AlertHeld:        "a snapshot of app waits for review: aldapctl sync review app",
		api.AlertDisk:        "disk space is running out: volume store, 7% free",
		api.AlertSeal:        "the logs do not match: aldapctl log verify",
		api.AlertEnded:       "the list of deleted and blocked people is not written: check the volume of privacy.seal_dir",
		api.AlertTechnical:   "application wiki: 7 wrong passwords of its technical login from its address 192.0.2.10, which stays open: check the password set in the application; if it is right, somebody types the name into its sign-in form",
		api.AlertProxy:       "web container portal: the address of a proxy, 192.0.2.10, arrives instead of the addresses of people, who share one limit of failed sign-ins: let the proxy send X-Forwarded-For, or take the address out of trusted_proxies",
		api.AlertRecords:     "directory corp: 2 accounts have no identifier that the service account can read, so these people cannot sign in: give it the right to read entryUUID, or objectGUID in Active Directory; where it has the right, the entries have none, and the directory has to create it",
		api.AlertNames:       "the own directory has no group cn=admins,ou=groups, a role group of [web.admin]: nobody has its role; create the group or correct the DN",
		api.AlertTerms:       "requests about personal data without an answer, near or past the term to consider them: 2; the earliest term: 2026-12-17",
		api.AlertRecipients:  "2 recipients of data get none, their settings do not say where they keep it (wiki, \"si\\x1bem\"): aldapctl privacy recipients",
		api.AlertBreached:    "no list of breached passwords yet, so new passwords are accepted without this check: aldapctl breached status",
	}
	in := map[string]alertView{
		api.AlertDirectory:   {Object: "corp"},
		api.AlertStoreLocked: {Reason: "keyholder_connect"},
		api.AlertBackup:      {Reason: "write"},
		api.AlertRecipients:  {Accounts: 2, Names: []string{"wiki", "si\x1bem"}},
		api.AlertAttack:      {Object: "spray", Accounts: 14, Addresses: 3},
		api.AlertHeld:        {Object: "app"},
		api.AlertDisk:        {Object: "store", FreePercent: &free},
		api.AlertSeal:        {Reason: api.SealMismatch},
		api.AlertEnded:       {Reason: api.EndedUnavailable},
		api.AlertTechnical:   {Object: "wiki", Address: "192.0.2.10", Failures: 7},
		api.AlertProxy:       {Object: "portal", Address: "192.0.2.10"},
		api.AlertRecords:     {Object: "corp", Reason: api.RecordsNoKey, Accounts: 2},
		api.AlertNames:       {Object: "cn=admins,ou=groups", Reason: api.NamesNoRoleGroup},
		api.AlertTerms:       {Object: "2026-12-17", Reason: api.TermsRequests, Accounts: 2},
	}
	for _, cause := range api.AlertCauses {
		a := in[cause]
		a.Cause = cause
		if got := alertText(a); got != want[cause] || got == "" {
			t.Errorf("%s: %q, want %q", cause, got, want[cause])
		}
	}
	for _, c := range []struct {
		a    alertView
		want string
	}{
		{alertView{Cause: api.AlertDirectory, Object: "corp", Reason: "refused"}, "directory corp: the service account is refused"},
		{alertView{Cause: api.AlertBackup, Reason: api.BackupStale}, "the scheduled copies of the store are late"},
		{alertView{Cause: api.AlertBackup, Reason: api.BackupAhead}, "a copy of the store is named with a time after the clock of the server"},
		{alertView{Cause: api.AlertSeal, Reason: api.SealNotSet}, "the logs get no seals, and a restore from a backup lets deleted and blocked people in again: set privacy.seal_dir"},
		{alertView{Cause: api.AlertEnded, Reason: api.EndedDamaged}, "the list of deleted and blocked people has lines this server did not write"},
		{alertView{Cause: api.AlertEnded, Reason: api.EndedMissing}, "the list of deleted and blocked people was gone: after a restore"},
		{alertView{Cause: api.AlertEnded, Reason: api.EndedOther}, "the list of deleted and blocked people is another one than the server knew"},
		{alertView{Cause: api.AlertSeal, Reason: api.SealUnchecked, Object: api.LogOfValues}, "the log «values of settings» cannot be read"},
		{alertView{Cause: api.AlertSeal, Reason: api.SealUnavailable}, "the seal of the logs is not written: check the volume of privacy.seal_dir"},
		{alertView{Cause: api.AlertNames, Object: "ou=\uff53ales", Reason: api.NamesLookAlike, Accounts: 3}, "names of the own directory hold letters LDAP reads as others, 3 in all: ou="},
		{alertView{Cause: api.AlertRecords, Object: "corp, plant", Names: []string{"ann", "bob\x1b[2J"}, Reason: api.RecordsTwoDirectories, Accounts: 4}, "several people have the same identifier (directories: \"corp, plant\"), 4 identifiers in all, \"ann, bob\\x1b[2J\" among these people"},
		{alertView{Cause: api.AlertRecords, Object: "corp", Names: []string{"ann", "bob\x1b[2J"}, Reason: api.RecordsNameHeld, Accounts: 7}, "directory corp: 7 accounts have a name that belonged to another entry, \"ann, bob\\x1b[2J\" among them"},
		{alertView{Cause: api.AlertRecords, Object: "cn=admins", Reason: api.RecordsAdmins, Accounts: 2}, "the groups of the administrators were not read in full (cn=admins): 2 accounts lost their role"},
		{alertView{Cause: api.AlertRecords, Object: "chat", Reason: api.RecordsCopyLoss, Accounts: 45}, "application chat: the first copy of the directory after a change of settings lacks 45 accounts"},
		{alertView{Cause: api.AlertTerms, Object: "2026-12-21T00:00:00Z", Reason: api.TermsBreaches, Accounts: 1}, "data breaches whose 72 hours end soon or are over: 1; the earliest end: 2026-12-21T00:00:00Z"},
		{alertView{Cause: "newer", Object: "x\x1b[2J"}, "newer "},
	} {
		if got := alertText(c.a); !strings.HasPrefix(got, c.want) || strings.Contains(got, "\x1b") {
			t.Errorf("%+v: %q, want %q", c.a, got, c.want)
		}
	}
}
