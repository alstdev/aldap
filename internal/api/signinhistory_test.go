package api

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/events"
	"aldap/internal/signin"
)

// fakeSignins is the history of the core: it records the selections and
// answers from recs while kept.
type fakeSignins struct {
	kept     bool
	recs     []events.Record
	err      error
	prepared []signin.Query
	found    []signin.Query
}

func (f *fakeSignins) PrepareSignins(_ context.Context, q signin.Query) (signin.Query, error) {
	if q.Person() {
		q.Accounts = append(q.Accounts, "CN=Alice Adams,OU=Staff,DC=example,DC=org")
	}
	f.prepared = append(f.prepared, q)
	return q, nil
}

func (f *fakeSignins) FindSignins(q signin.Query) ([]events.Record, bool, error) {
	f.found = append(f.found, q)
	if f.err != nil {
		return nil, false, f.err
	}
	if !f.kept {
		return nil, false, nil
	}
	return f.recs, true, nil
}

// TestEvents_SigninQuery: the parameters of a selection of sign-ins reach
// the history; the history answers while kept, else the buffer of events
// with the same selection, and the answer names its source.
func TestEvents_SigninQuery(t *testing.T) {
	e := newEnv(t, nil)
	f := &fakeSignins{kept: true, recs: []events.Record{{Event: events.BindOK, Account: "alice.adams", Data: map[string]any{"count": 3}}}}
	e.s.o.SigninHistory = f
	now := e.clk.now()
	w := e.do("GET", "/v1/events?account=alice.adams&address=192.0.2.0/24&app=wiki&result=ok&since=7d&until=2026-10-23T11:00:00Z&limit=5", tokEvents, "")
	if w.Code != http.StatusOK || w.Header().Get(EventsSourceHeader) != EventsFromHistory {
		t.Fatalf("history: %d %q %s", w.Code, w.Header().Get(EventsSourceHeader), w.Body.String())
	}
	if got := decode[[]events.Record](t, w); len(got) != 1 || got[0].Account != "alice.adams" {
		t.Fatalf("answer: %+v", got)
	}
	q := f.found[0]
	want := signin.Query{Accounts: []string{"alice.adams", "CN=Alice Adams,OU=Staff,DC=example,DC=org"}, Address: netip.MustParsePrefix("192.0.2.0/24"),
		App: "wiki", Result: signin.ResultOK, Since: now.Add(-7 * 24 * time.Hour), Until: time.Date(2026, 10, 23, 11, 0, 0, 0, time.UTC), Limit: 5}
	if !slices.Equal(q.Accounts, want.Accounts) || q.Address != want.Address || q.App != want.App || q.Result != want.Result ||
		!q.Since.Equal(want.Since) || !q.Until.Equal(want.Until) || q.Limit != want.Limit {
		t.Fatalf("selection: %+v, want %+v", q, want)
	}

	// Without the history the buffer answers the same selection.
	f.kept = false
	e.bus.Emit(events.Event{Event: events.BindFail, Account: "alice.adams", Profile: "wiki", ClientIP: "192.0.2.10", Reason: "invalid_password"})
	e.bus.Emit(events.Event{Event: events.BindFail, Account: "bob.brown", Profile: "wiki", ClientIP: "192.0.2.11", Reason: "invalid_password"})
	e.bus.Emit(events.Event{Event: events.BindFail, Account: "CN=Alice Adams,OU=Staff,DC=example,DC=org", Profile: "crm", ClientIP: "198.51.100.7"})
	e.bus.Emit(events.Event{Event: events.Lockdown, Account: "alice.adams", Data: map[string]any{"state": "on", "source": "api"}})
	for _, tt := range []struct {
		q    string
		want []string
	}{
		{"account=ALICE.ADAMS", []string{"alice.adams", "CN=Alice Adams,OU=Staff,DC=example,DC=org"}},
		{"address=192.0.2.11", []string{"bob.brown"}},
		{"app=crm", []string{"CN=Alice Adams,OU=Staff,DC=example,DC=org"}},
		{"result=fail&limit=1", []string{"CN=Alice Adams,OU=Staff,DC=example,DC=org"}},
		{"result=ok", nil},
		{"since=1h", []string{"alice.adams", "bob.brown", "CN=Alice Adams,OU=Staff,DC=example,DC=org"}},
		{"until=1h", nil},
		{"account=alice.adams&types=bind_fail", []string{"alice.adams", "CN=Alice Adams,OU=Staff,DC=example,DC=org"}},
	} {
		w := e.do("GET", "/v1/events?"+tt.q, tokEvents, "")
		if w.Code != http.StatusOK || w.Header().Get(EventsSourceHeader) != EventsFromBuffer {
			t.Fatalf("%s: %d %q", tt.q, w.Code, w.Header().Get(EventsSourceHeader))
		}
		var got []string
		for _, r := range decode[[]events.Record](t, w) {
			got = append(got, r.Account)
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("%s: %v, want %v", tt.q, got, tt.want)
		}
	}

	// The records of the buffer without a selection keep their meaning.
	w = e.do("GET", "/v1/events?after=0&types=lockdown", tokEvents, "")
	if got := decode[[]events.Record](t, w); len(got) != 1 || w.Header().Get(EventsSourceHeader) != EventsFromBuffer {
		t.Errorf("the buffer after a number: %d records, source %q", len(got), w.Header().Get(EventsSourceHeader))
	}

	// An error of the history is the answer.
	f.err = errors.Join(ErrUnavailable)
	if w := e.do("GET", "/v1/events?account=alice.adams", tokEvents, ""); w.Code != http.StatusServiceUnavailable {
		t.Errorf("an error of the history: %d", w.Code)
	}
	f.err = nil

	// Without the history of the core the buffer answers.
	e.s.o.SigninHistory = nil
	if w := e.do("GET", "/v1/events?account=bob.brown", tokEvents, ""); w.Header().Get(EventsSourceHeader) != EventsFromBuffer || len(decode[[]events.Record](t, w)) != 1 {
		t.Errorf("no history: %q", w.Header().Get(EventsSourceHeader))
	}
}

// TestEvents_Newest: without after the newest events come from the store,
// those the memory holds too with their numbers; after a number, for a
// diagnostic file, for a kind that is not kept and without the store the
// memory answers.
func TestEvents_Newest(t *testing.T) {
	e := newEnv(t, nil)
	f := &fakeSignins{kept: true}
	e.s.o.SigninHistory = f
	for _, k := range []string{events.Startup, events.Search, events.UpstreamDown} {
		e.bus.Emit(events.Event{Event: k})
	}
	var live events.Record
	e.bus.Each(0, func(r events.Record) bool { live = r; return true })
	f.recs = []events.Record{{ID: "before-the-restart", Event: events.Startup}, {ID: live.ID, Event: live.Event}}
	get := func(q string) ([]events.Record, string) {
		t.Helper()
		f.found = nil
		w := e.do("GET", "/v1/events"+q, tokEvents, "")
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", q, w.Code, w.Body.String())
		}
		return decode[[]events.Record](t, w), w.Header().Get(EventsSourceHeader)
	}
	if got, source := get("?limit=7"); source != EventsFromHistory || len(got) != 2 || got[0].Seq != 0 || got[1].Seq != live.Seq || live.Seq != 3 {
		t.Errorf("the newest: %+v from %q", got, source)
	}
	if q := f.found[0]; !q.All || q.Limit != 7 || len(q.Types) != 0 {
		t.Errorf("the selection: %+v", q)
	}
	if _, source := get("?types=startup,lock"); source != EventsFromHistory || f.found[0].All || !slices.Equal(f.found[0].Types, []string{"lock", "startup"}) {
		t.Errorf("of two kinds: %+v from %q", f.found, source)
	}
	for q, want := range map[string]int{"?after=0": 3, "?after=2": 1, "?types=search": 1, "?types=search,startup": 2, "?bundle=true": 3} {
		if got, source := get(q); source != EventsFromBuffer || len(got) != want || len(f.found) != 0 {
			t.Errorf("%s: %d records from %q", q, len(got), source)
		}
	}
	f.kept = false
	if got, source := get(""); source != EventsFromBuffer || len(got) != 3 {
		t.Errorf("a locked store: %d records from %q", len(got), source)
	}
	f.err = errors.Join(ErrUnavailable)
	if w := e.do("GET", "/v1/events", tokEvents, ""); w.Code != http.StatusServiceUnavailable {
		t.Errorf("an error of the store: %d", w.Code)
	}
	// A selection by time of the kinds that are no sign-ins.
	f.err, f.kept, f.found = nil, true, nil
	if w := e.do("GET", "/v1/events?since=24h&types=startup", tokEvents, ""); w.Code != http.StatusOK || len(f.found) != 1 || !slices.Equal(f.found[0].Types, []string{"startup"}) {
		t.Errorf("by time: %d, %+v", w.Code, f.found)
	}
}

// TestEvents_SigninQueryRefused: every parameter that cannot be read is
// refused with a text that says what it takes; a sequence number in
// since names after.
func TestEvents_SigninQueryRefused(t *testing.T) {
	e := newEnv(t, nil)
	f := &fakeSignins{kept: true}
	e.s.o.SigninHistory = f
	for _, tt := range []struct{ q, text string }{
		{"since=12", "after"},
		{"since=yesterday", "since must be"},
		{"since=-1h", "since must be"},
		{"since=99999d", "since must be"},
		{"until=x", "until must be"},
		{"since=1h&until=2h", "before until"},
		{"address=192.0.2.300", "address must be"},
		{"address=192.0.2.0/33", "address must be"},
		{"result=success", "result must be"},
		{"account=" + strings.Repeat("a", 257), "account is too long"},
		{"app=" + strings.Repeat("a", 257), "app is too long"},
		{"account=alice&after=3", "does not go with"},
		{"account=alice&types=search", "search is not kept"},
		{"since=1h&types=nothing", "there is no event"},
		{"result=ok&types=lock,startup", "result goes with"},
		{"after=x", "after must be"},
	} {
		w := e.do("GET", "/v1/events?"+tt.q, tokEvents, "")
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), tt.text) {
			t.Errorf("%.40s: %d %s", tt.q, w.Code, w.Body.String())
		}
	}
	if len(f.prepared) != 0 {
		t.Errorf("a refused selection reached the history: %+v", f.prepared)
	}
	if w := e.do("GET", "/v1/events?account=alice", tokLocksR, ""); w.Code != http.StatusForbidden {
		t.Errorf("another scope: %d", w.Code)
	}
}

// TestParseEventTime_Cases: a time of RFC 3339, a duration of Go and days
// back from now.
func TestParseEventTime_Cases(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		in   string
		want time.Time
		ok   bool
	}{
		{"2026-12-20T10:00:00+02:00", time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC), true},
		{"90m", now.Add(-90 * time.Minute), true},
		{"7d", now.AddDate(0, 0, -7), true},
		{"0d", now, true},
		{"3650d", now.Add(-3650 * 24 * time.Hour), true},
		{"3651d", time.Time{}, false},
		{"-5m", time.Time{}, false},
		{"d", time.Time{}, false},
		{"2026-12-20", time.Time{}, false},
	} {
		got, err := ParseEventTime(tt.in, now)
		if (err == nil) != tt.ok || !got.Equal(tt.want) {
			t.Errorf("%s: %v, %v", tt.in, got, err)
		}
	}
}

// TestParseAddress_Cases: an address, a network and an IPv4 address
// written as IPv6.
func TestParseAddress_Cases(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"192.0.2.10": "192.0.2.10/32", "192.0.2.10/24": "192.0.2.0/24", "2001:db8::1": "2001:db8::1/128",
		"::ffff:192.0.2.10": "192.0.2.10/32", "::ffff:192.0.2.0/120": "192.0.2.0/24",
	} {
		if p, err := parseAddress(in); err != nil || p.String() != want {
			t.Errorf("%s: %v, %v", in, p, err)
		}
	}
}
