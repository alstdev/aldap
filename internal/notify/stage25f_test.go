package notify

import (
	"strings"
	"testing"

	"aldap/internal/events"
)

// TestStage25f_DefaultChannel_SyncExpiryWarning: a channel without its own
// event list delivers sync_expiry_warning (SPEC §17.3, scenario 152).
func TestStage25f_DefaultChannel_SyncExpiryWarning(t *testing.T) {
	tg := newMockHTTP(t, `{"ok":true,"result":{}}`, false)
	e := newEnv(t, nil)
	e.configure(t, tgChannel(tg.srv.URL))
	e.n.Handle(e.record(events.Event{Event: events.SyncExpiryWarning, Level: events.LevelHigh, Profile: "app",
		Data: map[string]any{"profile": "app", "before": 100, "changed": 30, "percent": 30.0, "earliest": "2027-03-01T00:00:00Z"}}))
	waitFor(t, func() bool { return tg.n() == 1 })
	if !strings.Contains(string(tg.body(0)), `sync\\_expiry\\_warning`) {
		t.Fatalf("message without the event: %s", tg.body(0))
	}
}
