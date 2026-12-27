package main

// This file: the recipients of data of people that get none, because the
// settings do not say where they keep it (SPEC §47.5). The generation that
// serves decides who is closed; what was refused, and what the log and the
// events told already, outlives a reload.

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/upstream"
	"aldap/internal/vdir"
	"aldap/internal/webapi"
)

// recipientReport is how often the log of the server repeats who gets no
// data and how much was refused.
const recipientReport = time.Hour

// recipientKey names a recipient across configurations.
type recipientKey struct{ table, name string }

func keyOfRecipient(r *config.Recipient) recipientKey { return recipientKey{r.Table(), r.Name} }

// closedRecipient is what is known of a recipient that gets no data.
type closedRecipient struct {
	// problem is the cause the events told last; since is when the recipient
	// was closed.
	problem string
	since   time.Time
	// refused counts what it was refused since told, all since it is closed.
	refused, all atomic.Uint64
}

// closedRecipients are the recipients of the configuration in force that get
// no data.
type closedRecipients struct {
	mu   sync.Mutex
	m    map[recipientKey]*closedRecipient
	told time.Time
}

// refusal returns what counts a refusal of the recipient.
func (c *closedRecipients) refusal(r *config.Recipient) func() {
	x := c.get(r)
	return func() { x.refused.Add(1); x.all.Add(1) }
}

// get returns the count of the recipient, a new one when there is none.
func (c *closedRecipients) get(r *config.Recipient) *closedRecipient {
	c.mu.Lock()
	defer c.mu.Unlock()
	x := c.m[keyOfRecipient(r)]
	if x == nil {
		x = &closedRecipient{}
		if c.m == nil {
			c.m = map[recipientKey]*closedRecipient{}
		}
		c.m[keyOfRecipient(r)] = x
	}
	return x
}

// refuser gives, by the table of a recipient of this configuration, what
// counts its refusals; nil for one that gets its data. The applications, the
// API and the bus of events ask it.
func (d *daemon) refuser() func(path string) func() {
	in := d.cfg.ClosedRecipients()
	return func(path string) func() {
		for i := range in {
			if in[i].Path == path {
				return d.state.closed.refusal(&in[i])
			}
		}
		return nil
	}
}

// closeApp makes the application answer as to a person without access to it
// when its settings do not say where it keeps the data of people.
func (d *daemon) closeApp(name string, up vdir.Searcher, o *vdir.Options) {
	if o.Refusals = d.refuser()("profile." + name); o.Refusals == nil {
		return
	}
	o.Closed = true
	if u, ok := up.(*upstream.Upstream); ok {
		o.LookupTime = func() time.Duration { return lookupTime(u.Status()) }
	}
}

// lookupTime is how long a search took of late in the server that answers
// the requests: the first one that is up.
func lookupTime(servers []upstream.ServerStatus) time.Duration {
	for i := range servers {
		if servers[i].State == upstream.StateUp {
			return servers[i].P50
		}
	}
	return 0
}

// tellRecipients writes who gets no data into the log of the server at a
// start and after a reload, and sends an event for each recipient that was
// not closed for this cause before.
func (d *daemon) tellRecipients(now time.Time) {
	in := d.cfg.ClosedRecipients()
	fresh := d.state.closed.commit(in, now)
	for i := range in {
		logClosed(d.log, &in[i], nil)
	}
	for i := range fresh {
		d.recipientBlocked(&fresh[i], 0)
	}
}

// commit keeps in as the recipients that get no data and returns those that
// were not closed for their cause before.
func (c *closedRecipients) commit(in []config.Recipient, now time.Time) []config.Recipient {
	was := make([]*closedRecipient, len(in))
	for i := range in {
		was[i] = c.get(&in[i])
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	maps.DeleteFunc(c.m, func(k recipientKey, _ *closedRecipient) bool {
		return !slices.ContainsFunc(in, func(r config.Recipient) bool { return keyOfRecipient(&r) == k })
	})
	var fresh []config.Recipient
	for i, x := range was {
		if x.problem != in[i].Problem {
			fresh = append(fresh, in[i])
		}
		x.problem = in[i].Problem
		if x.since.IsZero() {
			x.since = now
		}
	}
	if len(in) == 0 || c.told.IsZero() {
		c.told = now
	}
	return fresh
}

// repeatRecipients repeats once an hour who gets no data, with the number of
// refusals since the last time; an event tells of those that were refused
// something.
func (d *daemon) repeatRecipients(now time.Time) {
	c := &d.state.closed
	c.mu.Lock()
	due := now.Sub(c.told) >= recipientReport
	if due {
		c.told = now
	}
	c.mu.Unlock()
	if !due {
		return
	}
	in := d.cfg.ClosedRecipients()
	for i := range in {
		n := c.get(&in[i]).refused.Swap(0)
		logClosed(d.log, &in[i], &n)
		if n > 0 {
			d.recipientBlocked(&in[i], n)
		}
	}
}

// logClosed writes the line of the log of a recipient that gets no data. The
// value of a setting is not in it: transfer_basis may name a contract.
func logClosed(log *slog.Logger, r *config.Recipient, refused *uint64) {
	args := []any{"kind", r.Kind, "name", r.Name, "key", r.ProblemKey(), "why", r.ProblemText()}
	if refused != nil {
		args = append(args, "refused", *refused)
	}
	log.Error("a recipient gets no data of people: its settings do not say where it keeps them", args...)
}

// recipientBlocked sends the event of a recipient that gets no data.
func (d *daemon) recipientBlocked(r *config.Recipient, refused uint64) {
	d.events.Emit(events.Event{Event: events.RecipientBlocked, Level: events.LevelHigh,
		Data: map[string]any{"kind": r.Kind, "name": r.Name, "reason": r.Problem, "key": r.ProblemKey(), "refused": refused}})
}

// recipientsChanged sends an event for every recipient whose place is
// another one than before the reload, by whoever changed it; "" is the file
// of the configuration. While the store of one of the two is locked, what
// the console sets is missing from it: nobody changed that.
func (d *daemon) recipientsChanged(old *daemon, by, ip string) {
	if d.console.waits || old.console.waits {
		return
	}
	was := old.cfg.Recipients()
	for _, r := range d.cfg.Recipients() {
		i := slices.IndexFunc(was, func(o config.Recipient) bool { return r.Same(&o) })
		var last config.Recipient
		if i >= 0 {
			last = was[i]
		}
		if last.Location == r.Location && last.Basis == r.Basis {
			continue
		}
		data := map[string]any{"kind": r.Kind, "name": r.Name}
		if by != "" {
			data["by"] = by
		}
		d.events.Emit(events.Event{Event: events.RecipientChanged, Level: events.LevelMedium, Account: by, ClientIP: ip, Data: data})
	}
}

// recipientAlerts is the alert about the recipients that get no data: one
// for all of them.
func (d *daemon) recipientAlerts() []api.Alert {
	in := d.cfg.ClosedRecipients()
	if len(in) == 0 {
		return nil
	}
	a := api.Alert{Accounts: len(in)}
	c := &d.state.closed
	for i := range in {
		if len(a.Names) < notedNames {
			a.Names = append(a.Names, in[i].Name)
		}
		x := c.get(&in[i])
		c.mu.Lock()
		if !x.since.IsZero() && (a.Since.IsZero() || x.since.Before(a.Since)) {
			a.Since = x.since
		}
		c.mu.Unlock()
	}
	return []api.Alert{a}
}

// Recipients implements api.Privacy and webapi.Privacy: everybody the
// settings in force give data of people to.
func (c *controller) Recipients(context.Context) (api.Recipients, error) {
	d := c.daemon()
	if !d.cfg.ClosesRecipients() {
		return api.Recipients{}, api.ErrNotVault
	}
	file := d.fileConfig()
	inFile := file.Recipients()
	out := api.Recipients{Items: []api.Recipient{}, Unread: d.console.waits}
	for _, r := range d.cfg.Recipients() {
		item := api.Recipient{Recipient: r, Key: r.ProblemKey()}
		if r.Problem != "" && r.Kind != config.RecipientHosting {
			item.Refused = d.state.closed.get(&r).all.Load()
		}
		item.Console = !slices.ContainsFunc(inFile, func(o config.Recipient) bool {
			return r.Same(&o) && r.Location == o.Location && r.Basis == o.Basis
		})
		if r.Kind == config.RecipientApp {
			item.Title = d.cfg.Profiles[r.Name].Title
			item.Form = !file.Web.Admin.ConsoleReadOnly && (file.Profiles[r.Name] == nil || file.ConsoleMayEdit(r.Name))
		}
		if !item.Form {
			item.Edit = consoleKeyOf(file, item.Key)
		}
		out.Items = append(out.Items, item)
	}
	return out, nil
}

// consoleKeyOf is the key the settings of the console set in place of key: a
// table of an array is set with the whole array. "" when the file does not
// let the console set it.
func consoleKeyOf(file *config.Config, key string) string {
	key, _, _ = strings.Cut(key, "[")
	if _, err := file.ConsoleKey(key); err != nil || file.Web.Admin.ConsoleReadOnly {
		return ""
	}
	return key
}

// newlyUnplaced are the findings of needPlaces for the checks of a draft and
// of a whole file.
func newlyUnplaced(before, after *config.Config) []config.Issue {
	in := after.NewlyUnplaced(before)
	out := make([]config.Issue, 0, len(in))
	for i := range in {
		r := &in[i]
		out = append(out, config.Issue{Path: r.ProblemKey(), Msg: r.ProblemText()})
	}
	return out
}

// needPlaces refuses a change that would save a recipient without a place:
// a new one, or one whose place it takes away or spoils (SPEC §47.5).
func needPlaces(before, after *config.Config) error {
	in := after.NewlyUnplaced(before)
	if len(in) == 0 {
		return nil
	}
	r := &in[0]
	return &webapi.FieldError{Field: strings.TrimPrefix(r.ProblemKey(), r.Path+"."),
		Err: fmt.Errorf("%w: %s: %s", api.ErrBadRequest, r.ProblemKey(), r.ProblemText())}
}
