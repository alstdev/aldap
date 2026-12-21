package main

import (
	"slices"
	"testing"
	"time"

	"aldap/internal/events"
	"aldap/internal/upstream"
)

// TestRepeatedCodes covers TESTING 309: a refusal of a used code counts
// only soon after a sign-in of the same person from the same address to
// the same application.
func TestRepeatedCodes(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 1, 5, 8, 0, 0, 0, time.UTC)
	replayed := string(upstream.ReasonTOTPReplayed)
	rec := func(after time.Duration, kind, profile, account, ip, reason string) events.Record {
		return events.Record{TS: start.Add(after).Format(time.RFC3339Nano), Event: kind, Profile: profile, Account: account, ClientIP: ip, Reason: reason}
	}
	signIn := rec(0, events.BindOK, "app", "a", "192.0.2.1", "")
	for _, tt := range []struct {
		name string
		recs []events.Record
		want int
	}{
		{"nothing", nil, 0},
		{"no sign-in before", []events.Record{rec(time.Minute, events.BindFail, "app", "a", "192.0.2.1", replayed)}, 0},
		{"another address", []events.Record{signIn, rec(time.Minute, events.BindFail, "app", "a", "192.0.2.2", replayed)}, 0},
		{"another person", []events.Record{signIn, rec(time.Minute, events.BindFail, "app", "b", "192.0.2.1", replayed)}, 0},
		{"another application", []events.Record{signIn, rec(time.Minute, events.BindFail, "other", "a", "192.0.2.1", replayed)}, 0},
		{"another reason", []events.Record{signIn, rec(time.Minute, events.BindFail, "app", "a", "192.0.2.1", string(upstream.ReasonTOTPInvalid))}, 0},
		{"too late", []events.Record{signIn, rec(repeatWindow+time.Second, events.BindFail, "app", "a", "192.0.2.1", replayed)}, 0},
		{"a broken time", []events.Record{signIn, {TS: "yesterday", Event: events.BindFail, Profile: "app", Account: "a", ClientIP: "192.0.2.1", Reason: replayed}}, 0},
		{"soon after", []events.Record{signIn, rec(repeatWindow, events.BindFail, "app", "a", "192.0.2.1", replayed)}, 1},
	} {
		got := repeatedCodes("app", func(fn func(events.Record) bool) {
			slices.All(tt.recs)(func(_ int, r events.Record) bool { return fn(r) })
		})
		switch {
		case tt.want == 0 && got != nil:
			t.Errorf("%s: %+v, want none", tt.name, got)
		case tt.want > 0 && (got == nil || got.Refusals != tt.want || got.People != 1 || !got.Last.Equal(start.Add(repeatWindow))):
			t.Errorf("%s: %+v, want %d", tt.name, got, tt.want)
		}
	}
}
