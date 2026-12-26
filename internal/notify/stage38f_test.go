package notify

import (
	"slices"
	"testing"

	"aldap/internal/config"
	"aldap/internal/events"
)

// TestStage38f_EveryEventHasAKey: what tells two events of one type apart is
// decided for every type, so a new type cannot fall silently under the key
// that knows nothing of its data.
func TestStage38f_EveryEventHasAKey(t *testing.T) {
	for _, kind := range config.EventKinds {
		if _, ok := subjects[kind]; !ok {
			t.Errorf("%s: say in subjects what makes two of them the same incident", kind)
		}
	}
	for kind := range subjects {
		if !slices.Contains(config.EventKinds, kind) {
			t.Errorf("%s is not a type of event", kind)
		}
	}
}

// TestStage38f_CooldownTellsIncidentsApart: within the cooldown a channel
// tells of every incident and of none twice. A reminder of a term comes
// once, so none is held back.
func TestStage38f_CooldownTellsIncidentsApart(t *testing.T) {
	reminder := events.Event{Event: events.DataRequestReminder, Level: events.LevelMedium, Data: map[string]any{"type": "erase", "term": "consider", "date": "2026-11-02"}}
	change := events.Event{Event: events.ConfigChanged, Level: events.LevelMedium, ClientIP: "192.0.2.7", Account: "keeper",
		Data: map[string]any{"origin": "console", "keys": []string{"web.title"}, "by": "keeper"}}
	settings := events.Event{Event: events.SettingsChanged, Level: events.LevelMedium, ClientIP: "192.0.2.7", Account: "keeper", Data: map[string]any{"by": "keeper"}}
	lock := func(scope, profile string) events.Event {
		return events.Event{Event: events.Lock, Level: events.LevelMedium, ClientIP: "192.0.2.7", Data: map[string]any{"target": "ip", "key": "192.0.2.7", "scope": scope, "profile": profile}}
	}
	created := events.Event{Event: events.DataRequestCreated, Level: events.LevelMedium, Data: map[string]any{"type": "erase", "source": "page"}}
	for name, tc := range map[string]struct {
		first, second events.Event
		want          int
	}{
		"reminders with the same words":   {reminder, reminder, 2},
		"requests of the same type":       {created, created, 2},
		"changes of the same setting":     {change, change, 2},
		"changes on one page":             {settings, settings, 2},
		"a lock of another application":   {lock("app", "mail"), lock("app", "wiki"), 2},
		"a lock everywhere besides":       {lock("app", "mail"), lock("all", ""), 2},
		"one lock":                        {lock("app", "mail"), lock("app", "mail"), 1},
		"breaches":                        {about(events.BreachReminder, "id", "b-1"), about(events.BreachReminder, "id", "b-2"), 2},
		"breaches told of":                {about(events.BreachCreated, "id", "b-1"), about(events.BreachCreated, "id", "b-2"), 2},
		"volumes":                         {about(events.DiskLow, "volume", "store"), about(events.DiskLow, "volume", "seals"), 2},
		"one volume":                      {about(events.DiskLow, "volume", "store"), about(events.DiskLow, "volume", "store"), 1},
		"a reload that works and one not": {about(events.ConfigReload, "ok", true), about(events.ConfigReload, "ok", false), 2},
		"logs":                            {about(events.LogMismatch, "log", "actions"), about(events.LogMismatch, "log", "events_file"), 2},
		"logs of personal data":           {about(events.PrivacyLogMismatch, "log", "actions"), about(events.PrivacyLogMismatch, "log", "seals"), 2},
		"one log":                         {about(events.LogMismatch, "log", "actions"), about(events.LogMismatch, "log", "actions"), 1},
		"applications held":               {about(events.SyncHeld, "profile", "mail"), about(events.SyncHeld, "profile", "wiki"), 2},
		"servers of a directory":          {about(events.UpstreamServiceBindSuspended, "server", "ldaps://dc1.example.org"), about(events.UpstreamServiceBindSuspended, "server", "ldaps://dc2.example.org"), 2},
	} {
		t.Run(name, func(t *testing.T) {
			hook := newMockHTTP(t, `{}`, false)
			e := newEnv(t, nil)
			c := webhookChannel(hook.srv.URL)
			c.MinLevel, c.Events = "low", []string{tc.first.Event}
			e.configure(t, c)
			e.n.Handle(e.record(tc.first))
			e.n.Handle(e.record(tc.second))
			e.n.Close()
			if hook.n() != tc.want {
				t.Errorf("%d messages, want %d", hook.n(), tc.want)
			}
		})
	}
}

func about(kind, name string, value any) events.Event {
	return events.Event{Event: kind, Level: events.LevelMedium, Data: map[string]any{name: value}}
}
