package webapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
)

// TestAlerts_Roles covers TESTING.md 446: the role admin gets every alert
// with its details, the roles below it one of each cause with the
// earliest time and nothing more.
func TestAlerts_Roles(t *testing.T) {
	since := time.Date(2026, 12, 24, 8, 0, 0, 0, time.UTC)
	free := 7
	alerts := []api.Alert{
		{Cause: api.AlertDirectory, Since: since.Add(time.Hour), Object: "corp-two"},
		{Cause: api.AlertDirectory, Since: since, Object: "corp-one", Reason: "refused"},
		{Cause: api.AlertAttack, Since: since, Object: "spray", Accounts: 14, Addresses: 3},
		{Cause: api.AlertDisk, Since: since, Object: "store", FreePercent: &free},
		// Of the log of actions with personal data the role admin alone.
		{Cause: api.AlertSeal, Since: since, Reason: api.SealMismatch},
		{Cause: api.AlertEnded, Since: since, Reason: api.EndedMissing},
		{Cause: api.AlertBreached, Since: since},
		{Cause: api.AlertRecords, Since: since, Object: "bob (corp), robert (two)", Reason: api.RecordsTwoDirectories, Accounts: 2},
	}
	panel := &fakePanel{alerts: alerts}
	e, dir := dirEnv(t, withPanel(panel))
	for role, want := range map[string]int{config.RoleAdmin: 8, config.RoleOperator: 3, config.RoleViewer: 3} {
		dir.mu.Lock()
		dir.admins["k-alice"].role = role
		dir.mu.Unlock()
		r := e.as(e.sessionOf(dir.admins["k-alice"]), "GET", "session", nil)
		var info SessionInfo
		if r.status != http.StatusOK || json.Unmarshal(r.body, &info) != nil || len(info.Alerts) != want {
			t.Fatalf("%s: %d %s", role, r.status, r.body)
		}
		if role == config.RoleAdmin {
			if info.Alerts[1].Object != "corp-one" || info.Alerts[3].FreePercent == nil {
				t.Errorf("the role admin sees %s", r.body)
			}
			continue
		}
		if a := info.Alerts[0]; a.Cause != api.AlertDirectory || !a.Since.Equal(since) {
			t.Errorf("%s: %+v, want the earliest time", role, a)
		}
		shown := string(r.body[strings.Index(string(r.body), `"alerts"`):])
		for _, no := range []string{"corp", "object", "reason", "accounts", "addresses", "free_percent", "spray", "log_seal", "ended_access", "breached_list", "account_records", "bob"} {
			if strings.Contains(shown, no) {
				t.Errorf("%s: the answer has %q: %s", role, no, r.body)
			}
		}
	}
}
