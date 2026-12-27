package config

import "fmt"

// Keys of the weaker settings of the logs (SPEC §47.6).
const (
	KeySigninHistoryDays = "privacy.signin_history_days"
	KeyEventsSyslog      = "events.syslog"
)

// ForwardsEvents reports whether the events go to another system: a syslog
// server or a webhook.
func (e *Events) ForwardsEvents() bool { return e.Syslog.Enabled || len(e.Webhooks) > 0 }

// OfLogs reports an issue of LogIssues.
func (i Issue) OfLogs() bool { return i.Path == KeySigninHistoryDays || i.Path == KeyEventsSyslog }

// LogIssues are the weaker settings of the logs kept in the store when the
// events are kept for days. Without the store there are none: what proxy
// keeps is up to the receivers of its events.
func (c *Config) LogIssues(days int) []Issue {
	if !c.Store.Enabled() {
		return nil
	}
	var out []Issue
	switch {
	case days <= 0:
		out = append(out, Issue{Path: KeySigninHistoryDays, Msg: "0: no events and no sign-ins are kept in the store"})
	case days < DefaultSigninHistoryDays:
		out = append(out, Issue{Path: KeySigninHistoryDays, Msg: fmt.Sprintf("%d: the events and the sign-ins are kept for less than %d days", days, DefaultSigninHistoryDays)})
	}
	if !c.Events.ForwardsEvents() {
		out = append(out, Issue{Path: KeyEventsSyslog, Msg: "neither [events.syslog] nor [[events.webhook]] is set: no copy of the logs is kept on another system"})
	}
	return out
}
