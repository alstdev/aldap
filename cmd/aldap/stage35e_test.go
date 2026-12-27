//go:build integration

package main

// Stage 35e: the sign-in history in the store and the selections of the
// API (SPEC §38.5).

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/events"
	"aldap/internal/privacy"
	"aldap/internal/signin"
	"aldap/internal/store"
)

// ipcEvents asks GET /v1/events?q over the IPC socket: the records and
// where a selection of sign-ins came from.
func ipcEvents(t *testing.T, r *running, q url.Values) ([]events.Record, string) {
	t.Helper()
	sock := r.d.cfg.Server.IPCSocket
	c := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://aldap/v1/events?"+q.Encode(), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("events?%s: %d %s", q.Encode(), resp.StatusCode, b)
	}
	var out []events.Record
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("decode %s: %v", b, err)
	}
	return out, resp.Header.Get(api.EventsSourceHeader)
}

// serveAPI starts the API of the core (with its IPC socket) for r.
func serveAPI(t *testing.T, r *running) {
	t.Helper()
	ctl := r.controller()
	web, err := startWeb(context.Background(), r.d, ctl)
	if err != nil {
		t.Fatalf("web: %v", err)
	}
	t.Cleanup(web.stop)
	a, err := startAPI(context.Background(), r.d, ctl, web)
	if err != nil {
		t.Fatalf("api: %v", err)
	}
	t.Cleanup(a.stop)
}

// historyOf is the history kept in the store for q.
func historyOf(t *testing.T, ctl *controller, q signin.Query) []events.Record {
	t.Helper()
	if q.Limit == 0 {
		q.Limit = 1000
	}
	recs, kept, err := ctl.FindSignins(q)
	if err != nil || !kept {
		t.Fatalf("history: kept %v, %v", kept, err)
	}
	return recs
}

// signinLines writes records as "event account count".
func signinLines(recs []events.Record) []string {
	out := make([]string, 0, len(recs))
	for _, r := range recs {
		line := r.Event + " " + r.Account
		if n, ok := r.Data[signin.DataCount]; ok {
			b, _ := json.Marshal(n)
			line += " " + string(b)
		}
		out = append(out, line)
	}
	slices.Sort(out)
	return out
}

// boundAs is the name the bind_ok events of the people carry: the
// history keeps the name of the event.
func boundAs(t *testing.T, r *running, prefix string) string {
	t.Helper()
	var name string
	waitFor(t, func() bool {
		for _, e := range eventsOf(r) {
			if e.Event == events.BindOK && strings.HasPrefix(e.Account, prefix) {
				name = e.Account
				return true
			}
		}
		return false
	})
	return name
}

// TestStage35e_ProxyStore is TESTING.md 354 in proxy with [store]: the
// sign-ins are kept with the successes of an hour joined, the API
// selects them by person, address, application and result, a restart
// keeps them, and the pass of deletion removes those past the term with
// data_deleted.
func TestStage35e_ProxyStore(t *testing.T) {
	k := newStoreKeys(t)
	r := startDaemon(t, k.fileTOML())
	serveAPI(t, r)
	ctl := r.controller()
	for _, pw := range []string{"alice.adams-pass", "alice.adams-pass"} {
		if err := r.userBind(t, "alice.adams@test.aldap", pw); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.userBind(t, "alice.adams@test.aldap", "not-the-password"); err == nil {
		t.Fatal("a wrong password let alice in")
	}
	if err := r.userBind(t, "bob.brown@test.aldap", "bob.brown-pass"); err != nil {
		t.Fatal(err)
	}
	alice, bob := boundAs(t, r, "alice"), boundAs(t, r, "bob")
	all := signin.Query{}
	waitFor(t, func() bool { return len(historyOf(t, ctl, all)) == 3 })
	want := []string{"bind_fail " + alice, "bind_ok " + alice + " 2", "bind_ok " + bob + " 1"}
	recs := historyOf(t, ctl, all)
	if got := signinLines(recs); !slices.Equal(got, want) {
		t.Fatalf("history: %q, want %q", got, want)
	}
	for _, rec := range recs {
		if rec.Seq != 0 || rec.Profile != "app" || !strings.HasPrefix(rec.ClientIP, "127.") {
			t.Errorf("record: %+v", rec)
		}
	}

	// The API selects from the history and says so.
	for _, c := range []struct {
		q    url.Values
		want []string
	}{
		{url.Values{"account": {alice}}, want[:2]},
		{url.Values{"account": {strings.ToUpper(alice)}}, want[:2]},
		{url.Values{"result": {"fail"}, "address": {"127.0.0.0/8"}}, want[:1]},
		{url.Values{"app": {"app"}, "result": {"ok"}}, want[1:]},
		{url.Values{"app": {"plain"}}, []string{}},
		{url.Values{"address": {"192.0.2.0/24"}}, []string{}},
		{url.Values{"since": {"1h"}, "until": {time.Now().Add(time.Minute).UTC().Format(time.RFC3339)}}, want},
		{url.Values{"until": {"1h"}}, []string{}},
	} {
		got, src := ipcEvents(t, r, c.q)
		if lines := signinLines(got); src != api.EventsFromHistory || !slices.Equal(lines, c.want) {
			t.Errorf("events?%s: %s %q, want %q", c.q.Encode(), src, lines, c.want)
		}
	}
	// The buffer after a sequence number is not a selection.
	if got, src := ipcEvents(t, r, url.Values{"after": {"0"}, "types": {"bind_ok"}}); src != api.EventsFromBuffer || len(got) != 3 || got[0].Seq == 0 {
		t.Errorf("after=0: %s %+v", src, got)
	}

	// A restart keeps the history.
	r.d.stop()
	r.d.state.close()
	r2 := restart(t, r)
	ctl = r2.controller()
	if got := signinLines(historyOf(t, ctl, all)); !slices.Equal(got, want) {
		t.Fatalf("after a restart: %q", got)
	}

	// The other events are there too, those of both starts.
	waitFor(t, func() bool { return len(historyOf(t, ctl, signin.Query{Types: []string{events.Startup}})) == 2 })

	// The pass of deletion removes the records past the term. A record that
	// still waits in memory is seconds old, never past the term: write it.
	v := r2.d.state.vault
	if err := v.history.h.Flush(); err != nil {
		t.Fatal(err)
	}
	v.passMu.Lock()
	v.signinPass(time.Now().Add(364 * day))
	v.passMu.Unlock()
	if got := historyOf(t, ctl, all); len(got) != 3 {
		t.Fatalf("deleted within the term: %+v", got)
	}
	v.passMu.Lock()
	v.signinPass(time.Now().Add(366 * day))
	v.passMu.Unlock()
	if got := historyOf(t, ctl, all); len(got) != 0 {
		t.Fatalf("kept past the term: %+v", got)
	}
	// The other events of the store, such as the start, go with the sign-ins.
	waitEvents(t, r2, "data_deleted", events.DataDeleted, func(e events.Record) bool {
		n, _ := e.Data["count"].(float64)
		return e.Data["kind"] == privacy.DeletedSigninHistory && e.Data["rule"] == privacy.RuleSigninHistory && n > 3
	})
	if got := historyOf(t, ctl, signin.Query{Types: []string{events.Startup}}); len(got) != 0 {
		t.Errorf("events past the term: %+v", got)
	}
}

// TestStage35e_ProxyStoreOff: with signin_history_days = 0 nothing is
// written to the store, and a selection answers from the buffer and
// says so.
func TestStage35e_ProxyStoreOff(t *testing.T) {
	k := newStoreKeys(t)
	r := startDaemon(t, k.fileTOML()+"\n[privacy]\nsignin_history_days = 0\n")
	serveAPI(t, r)
	if err := r.userBind(t, "alice.adams@test.aldap", "alice.adams-pass"); err != nil {
		t.Fatal(err)
	}
	alice := boundAs(t, r, "alice")
	got, src := ipcEvents(t, r, url.Values{"account": {alice}})
	if src != api.EventsFromBuffer || len(got) != 1 || got[0].Seq == 0 || got[0].Event != events.BindOK {
		t.Fatalf("selection without a history: %s %+v", src, got)
	}
	if _, kept, err := r.controller().FindSignins(signin.Query{Limit: 10}); kept || err != nil {
		t.Fatalf("history kept: %v %v", kept, err)
	}
	time.Sleep(1500 * time.Millisecond) // past a flush of the history
	if keys, err := r.d.state.vault.st.Keys(store.BucketSigninHistory); err != nil || len(keys) != 0 {
		t.Fatalf("records in the store: %d %v", len(keys), err)
	}
}

// TestStage35e_VaultPerson is TESTING.md 356 in vault: a selection by any
// name of a person finds the sign-ins under the others and is an entry of
// the log of actions with personal data; anonymisation removes the names
// from the history; 0 days stops keeping and the pass deletes the rest.
func TestStage35e_VaultPerson(t *testing.T) {
	s := startStage35cWith(t, nil, replicaApp, "\n[web.admin]\nconsole_edit = [\"privacy\"]\n")
	r, ctl := s.r, s.ctl
	serveAPI(t, r)
	for _, who := range []string{"alice.adams", "bob.brown"} {
		if err := r.userBind(t, who+"@test.aldap", who+"-pass"); err != nil {
			t.Fatal(err)
		}
	}
	alice, bob := boundAs(t, r, "alice"), boundAs(t, r, "bob")
	waitFor(t, func() bool { return len(historyOf(t, ctl, signin.Query{})) == 2 })
	for _, name := range []string{"alice.adams", "alice.adams@test.aldap", "CN=Alice Adams,OU=Office,DC=test,DC=aldap", alice} {
		got, src := ipcEvents(t, r, url.Values{"account": {name}})
		if lines := signinLines(got); src != api.EventsFromHistory || !slices.Equal(lines, []string{"bind_ok " + alice + " 1"}) {
			t.Errorf("account=%s: %s %q", name, src, lines)
		}
	}
	waitFor(t, func() bool {
		for _, e := range entriesOf(t, r, "alice.adams") {
			if e.Action == privacy.ActView && slices.Contains(e.What, whatSigninHistory) {
				return true
			}
		}
		return false
	})
	// A selection without a person is no entry of anybody.
	ipcEvents(t, r, url.Values{"result": {"ok"}})
	for _, e := range entriesOf(t, r, "bob.brown") {
		// Reading the log here is a view of its own.
		if e.Action == privacy.ActView && !slices.Contains(e.What, privacy.ViewLog) {
			t.Errorf("a view of bob: %+v", e)
		}
	}

	v := r.d.state.vault
	ca, err := r.d.findCopyAccount(bob)
	if err != nil {
		t.Fatal(err)
	}
	// The record has the key of the account: the login alone is enough.
	if err := v.forgetSignins(ca.acct.Key(), v.signinNames(privacy.Planned{Account: "bob.brown"})); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { // written to the store
		keys, err := v.st.Keys(store.BucketSigninHistory)
		return err == nil && len(keys) == len(historyOf(t, ctl, signin.Query{All: true}))
	})
	got := signinLines(historyOf(t, ctl, signin.Query{}))
	if !slices.Equal(got, []string{"bind_ok  1", "bind_ok " + alice + " 1"}) {
		t.Fatalf("after anonymising bob: %q", got)
	}

	if _, _, err := ctl.SetPrivacySettings(privacy.TermsOverride{Days: map[string]int{"signin_history_days": 0}}, "test", ""); err != nil {
		t.Fatal(err)
	}
	if _, kept, err := ctl.FindSignins(signin.Query{Limit: 10}); kept || err != nil {
		t.Fatalf("history after 0 days: %v %v", kept, err)
	}
	if got, src := ipcEvents(t, r, url.Values{"account": {"alice.adams"}}); src != api.EventsFromBuffer || len(got) != 1 {
		t.Errorf("0 days: %s %+v", src, got)
	}
	left, err := v.st.Keys(store.BucketSigninHistory)
	if err != nil || len(left) < 2 {
		t.Fatalf("records before the pass: %d %v", len(left), err)
	}
	n, err := v.pruneSignins(time.Now())
	if err != nil || n != len(left) {
		t.Fatalf("pass after 0 days: %d of %d %v", n, len(left), err)
	}
	if keys, err := v.st.Keys(store.BucketSigninHistory); err != nil || len(keys) != 0 {
		t.Fatalf("records left: %d %v", len(keys), err)
	}
}
