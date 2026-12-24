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
	}
	in := map[string]alertView{
		api.AlertDirectory:   {Object: "corp"},
		api.AlertStoreLocked: {Reason: "keyholder_connect"},
		api.AlertBackup:      {Reason: "write"},
		api.AlertAttack:      {Object: "spray", Accounts: 14, Addresses: 3},
		api.AlertHeld:        {Object: "app"},
		api.AlertDisk:        {Object: "store", FreePercent: &free},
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
		{alertView{Cause: "newer", Object: "x\x1b[2J"}, "newer "},
	} {
		if got := alertText(c.a); !strings.HasPrefix(got, c.want) || strings.Contains(got, "\x1b") {
			t.Errorf("%+v: %q, want %q", c.a, got, c.want)
		}
	}
}
