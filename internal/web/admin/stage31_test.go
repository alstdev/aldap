package admin

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
)

// TestCompliance_ScheduledBackups: with scheduled copies of the storage
// the item of the backup explains itself (the last copy, none yet, failing
// copies) and the mark of the administrator is not offered.
func TestCompliance_ScheduledBackups(t *testing.T) {
	t.Parallel()
	e := privacyEnv(t, "en")
	e.now = mockupToday
	last := mockupToday.Add(-26 * time.Hour)
	for _, c := range []struct {
		item core.ComplianceItem
		want string
	}{
		{core.ComplianceItem{ID: core.CheckBackup, State: core.StateDone, Scheduled: true, LastBackup: &last}, "Copies are made on a schedule; the last one on 13 Dec 2026."},
		{core.ComplianceItem{ID: core.CheckBackup, State: core.StateDone, Scheduled: true}, "Copies are made on a schedule; there is none yet."},
		{core.ComplianceItem{ID: core.CheckBackup, State: core.StateAction, Scheduled: true, LastBackup: &last}, "Scheduled copies have been failing; the last successful one was on 13 Dec 2026. Check the directory of copies."},
		{core.ComplianceItem{ID: core.CheckBackup, State: core.StateAction, Scheduled: true}, "Scheduled copies are on, but none has succeeded yet. Check the directory of copies."},
	} {
		e.core.set(func(f *fakeCore) {
			f.privacy.breaches.compliance = core.Compliance{Items: []core.ComplianceItem{c.item}}
		})
		r := e.get(pathCompliance)
		if r.Code != http.StatusOK {
			t.Fatalf("page: %d", r.Code)
		}
		if !strings.Contains(r.body, c.want) {
			t.Errorf("the page lacks %q", c.want)
		}
		if strings.Contains(r.body, `action="/privacy/compliance/backup"`) {
			t.Errorf("the mark is offered beside scheduled copies (%q)", c.want)
		}
	}
}
