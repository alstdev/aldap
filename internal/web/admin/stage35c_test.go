package admin

import (
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

// TestEventText_Inactivity: a sign-in refused for inactivity reads apart
// from a lock after failed sign-ins, and the locks for inactivity have
// their own texts, in both languages (SPEC §34.5).
func TestEventText_Inactivity(t *testing.T) {
	t.Parallel()
	b, err := ui.LoadBundle(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range ui.Langs {
		cat := b.Catalog(lang)
		for _, c := range []struct {
			ev   core.Event
			want string
		}{
			{core.Event{Event: "bind_blocked", Reason: "account_inactive"}, cat.T("event.bind_blocked_account_inactive")},
			{core.Event{Event: "bind_blocked", Reason: "app_inactive"}, cat.T("event.bind_blocked_app_inactive")},
			{core.Event{Event: "bind_blocked", Reason: "account_locked"}, cat.T("event.bind_blocked")},
			{core.Event{Event: "account_inactive_locked", Data: map[string]any{"after": "2160h"}}, cat.T("event.account_inactive_locked")},
			{core.Event{Event: "app_access_inactive", Profile: "chat", Data: map[string]any{"after": "720h"}}, cat.T("event.app_access_inactive")},
		} {
			if got := eventText(cat, c.ev); got != c.want || strings.HasPrefix(got, "event.") {
				t.Errorf("%s %s %s: %q, want %q", lang, c.ev.Event, c.ev.Reason, got, c.want)
			}
		}
		if cat.T("event.bind_blocked_account_inactive") == cat.T("event.bind_blocked") {
			t.Errorf("%s: a refusal for inactivity reads as a lock", lang)
		}
	}
}
