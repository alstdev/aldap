package config

import (
	"fmt"
	"slices"
)

// Keys of the weaker settings of the logs (SPEC §47.6).
const (
	KeySigninHistoryDays = "privacy.signin_history_days"
	KeyEventsSyslog      = "events.syslog"
)

// ForwardsEvents reports whether the events go to another system: a syslog
// server or a webhook that is not closed (SPEC §47.5).
func (c *Config) ForwardsEvents() bool {
	return slices.ContainsFunc(c.Recipients(), func(r Recipient) bool {
		return r.Kind == RecipientEvents && r.Path != "events.stdout" && (r.Problem == "" || !c.ClosesRecipients())
	})
}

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
	if !c.ForwardsEvents() {
		out = append(out, Issue{Path: KeyEventsSyslog, Msg: "neither [events.syslog] nor [[events.webhook]] gets the events: no copy of the logs is kept on another system"})
	}
	return out
}
