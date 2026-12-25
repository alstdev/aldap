//go:build integration

package main

import (
	"context"
	"testing"
	"time"

	"aldap/internal/events"
	"aldap/internal/ratelimit"
	"aldap/internal/signin"
)

// TestStage38b_SigninKeys: an event of a sign-in carries the record key of
// the account, whatever form the name has and whether the bind got as far
// as the directory; a name no copy knows has none. The card of the account
// shows the events with its key (SPEC §38.5).
func TestStage38b_SigninKeys(t *testing.T) {
	r, ctl := startLocal(t, "", "")
	r.setOwnPassword(t, "alice.adams", aliceOwn)
	alice, err := r.d.findCopyAccount("alice.adams")
	if err != nil {
		t.Fatal(err)
	}
	key := alice.acct.Key()
	if err := r.userBind(t, "alice.adams@test.aldap", aliceOwn); err != nil {
		t.Fatal(err)
	}
	_ = r.userBind(t, `TEST\alice.adams`, "wrong-password")
	_ = r.userBind(t, "nobody@test.aldap", "wrong-password")
	if !r.d.state.limiter.Lock(ratelimit.TargetAccount, "alice.adams", time.Now().Add(time.Hour), ratelimit.SourceAPI, "", false) {
		t.Fatal("not locked")
	}
	_ = r.userBind(t, "alice.adams@test.aldap", aliceOwn)
	keys := map[string]string{}
	waitFor(t, func() bool {
		r.d.state.bus.Each(0, func(e events.Record) bool {
			if signin.ResultOf(e.Event) != "" {
				keys[e.Event+" "+e.Account] = e.Key
			}
			return true
		})
		return len(keys) == 5
	})
	for name, got := range keys {
		want := key
		if name == "bind_fail nobody@test.aldap" {
			want = ""
		}
		if got != want {
			t.Errorf("%s: key %q, want %q", name, got, want)
		}
	}
	card, err := ctl.UserCard(context.Background(), "alice.adams")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range card.History {
		seen[e.Event] = true
	}
	for _, kind := range []string{events.BindOK, events.BindFail, events.Lock, events.BindBlocked} {
		if !seen[kind] {
			t.Errorf("the card lacks %s: %v", kind, seen)
		}
	}
	for _, tc := range []struct{ profile, name, want string }{
		{"app", "ALICE.ADAMS", key}, {"", `TEST\alice.adams`, key}, {"app", "nobody", ""}, {"no-such-app", "alice.adams", ""},
	} {
		if got := r.d.signinKey(tc.profile, tc.name); got != tc.want {
			t.Errorf("signinKey(%q, %q) = %q, want %q", tc.profile, tc.name, got, tc.want)
		}
	}
}
