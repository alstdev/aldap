//go:build integration

package main

import (
	"context"
	"errors"
	"maps"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/testdir"
)

const kateDN = "CN=Kate King,OU=Office,DC=test,DC=aldap"

// attr gives an entry of the directory the values, or takes the attribute away
// without values.
func (r *running) attr(t *testing.T, dn, name string, values ...string) {
	t.Helper()
	e := &testdir.Entry{DN: dn}
	for _, a := range r.dc.Dir.Lookup(dn).Clone().Attrs {
		e.Add(a.Name, a.Values...)
	}
	e.Set(name, values...)
	r.upsert(t, e)
}

// TestStage38o_PlannedDeletion is TESTING.md 684: a person whose name stands
// with an entry without an identifier is neither gone nor here, so their data
// waits, and the rest is deleted by its term. The block of somebody whose entry
// is in the directory stays, and an answer that did not come decides nothing.
// «Waits for a decision» ends with no term.
func TestStage38o_PlannedDeletion(t *testing.T) {
	const day = 24 * time.Hour
	for _, mode := range []string{"vault", "proxy"} {
		for _, kind := range bothKinds {
			t.Run(mode+"/"+kind, func(t *testing.T) {
				if kind == "generic" {
					genericEnv(t)
				}
				// In vault mode the copies of every profile tell who has access.
				p := startCodePage(t, mode, dataTerms+"[profile.plain.cache]\nmode = \"replica\"\n")
				if kind == "generic" {
					p.r.genericUsers(t)
				}
				sync := func() {
					t.Helper()
					p.r.syncCopy(t)
					p.r.syncProfile(t, "plain")
				}
				sync()
				ctx, v := context.Background(), p.r.d.state.vault
				idAttr := map[string]string{"ad": "objectGUID", "generic": "entryUUID"}[kind]
				// The clock starts in the past: the copies read now are current
				// at the end of the terms too.
				p.b.clk.add(-200 * day)
				people := map[string]string{"bob.brown": bobDN, "dan.davis": danDN, "kate.king": kateDN}
				keys, ids, classes := map[string]string{}, map[string]string{}, p.r.dc.Dir.Lookup(bobDN).Get("objectClass")
				for name, dn := range people {
					keys[name], ids[name] = p.r.keyOf(t, kind, dn), p.r.dc.Dir.Lookup(dn).First(idAttr)
					p.connect(t, name, name+"-pass")
				}
				if _, err := p.ctl.BlockSet(ctx, api.BlockRequest{Account: "bob.brown", Reason: "left"}, "test", api.BlockSourceAPI, "admin"); err != nil {
					t.Fatal(err)
				}
				// out takes an entry out of the copies and leaves it in the
				// directory; in puts it back.
				out := func(name string) { p.r.attr(t, people[name], "objectClass", "top", "person") }
				in := func(name string) { p.r.attr(t, people[name], "objectClass", classes...) }
				pass := func(after time.Duration) {
					t.Helper()
					p.b.clk.add(after)
					v.passMu.Lock()
					v.passAt = time.Time{}
					v.passMu.Unlock()
					v.plannedTick(ctx)
				}
				has := func(name string, want bool, what string) {
					t.Helper()
					if ok, err := v.secretKeys(); err != nil || ok[keys[name]] != want {
						t.Errorf("%s: 2FA of %s: %v, want %v (%v)", what, name, ok[keys[name]], want, err)
					}
				}
				waits := func() map[string]bool {
					t.Helper()
					view, err := p.ctl.PlannedDeletion(ctx)
					if err != nil {
						t.Fatal(err)
					}
					out := map[string]bool{}
					for _, it := range view.Items {
						out[it.Account] = out[it.Account] || it.Waits
					}
					return out
				}

				gone := func(names ...string) {
					t.Helper()
					sync()
					for _, name := range names {
						eventually(t, "record of the lost access of "+name, func() bool {
							_, ok, err := dirstate.LoadLost(v.st, keys[name])
							return err == nil && ok
						})
					}
				}

				pass(0)
				out("bob.brown")
				out("dan.davis")
				gone("bob.brown", "dan.davis")
				pass(0)
				pass(day) // the list shows the steps of the next seven days
				if was := waits(); !maps.Equal(was, map[string]bool{"bob.brown": false, "dan.davis": false}) {
					t.Fatalf("planned: %v", was)
				}

				in("dan.davis")
				for _, name := range []string{"dan.davis", "kate.king"} {
					p.r.attr(t, people[name], idAttr)
				}
				sync()
				pass(0)
				if now := waits(); !maps.Equal(now, map[string]bool{"bob.brown": false, "dan.davis": true}) {
					t.Errorf("planned while two entries have no identifier: %v", now)
				}
				pass(7 * day)
				has("bob.brown", false, "the term is over")
				has("dan.davis", true, "nobody knows whether the account is gone")
				has("kate.king", true, "nobody knows whether the account is gone")
				if !v.names.linkOnly(keys["bob.brown"]) || v.names.linkOnly(keys["dan.davis"]) {
					t.Error("who lost the 2FA by its term starts with a link alone, and nobody else")
				}

				for _, name := range []string{"dan.davis", "kate.king"} {
					p.r.attr(t, people[name], idAttr, ids[name])
				}
				out("dan.davis")
				gone("dan.davis")
				pass(day)
				has("dan.davis", false, "it is known that the account has no access")
				has("kate.king", true, "the account has access")

				// The entry of dan is deleted, and somebody gets the name.
				p.r.remove(t, danDN)
				p.r.addPerson(t, danDN, "dan.davis", "4242")
				p.r.attr(t, danDN, "objectGUID", "second-dan-of-16")
				p.r.attr(t, danDN, "entryUUID", testdir.UUID("the second dan"))
				sync()
				second := p.r.keyOf(t, kind, danDN)
				if !v.names.held(second) {
					t.Fatal("the new account with the name of somebody who had 2FA does not wait")
				}

				// A directory that does not answer decides nothing about a block.
				hooks := *v.planned.Load()
				silent := hooks
				silent.there = func(context.Context, string) (bool, error) { return false, errors.New("no answer") }
				v.planned.Store(&silent)
				pass(90 * day)
				if _, ok := waits()["bob.brown"]; !ok {
					t.Error("anonymised without an answer of the directory")
				}
				v.planned.Store(&hooks)
				pass(day)
				if left := waits(); len(left) != 0 {
					t.Errorf("planned after the anonymisation: %v", left)
				}
				if rec, ok := v.blocks.Find(keys["bob.brown"]); !ok || rec.Reason != "left" {
					t.Error("the block of an entry that is in the directory ended with the anonymisation")
				}
				erased := 0.0 // in proxy both wait for the answer and go with one pass
				for _, e := range p.events(events.DataAnonymised, nil) {
					n, _ := e.Data["count"].(float64)
					erased += n
				}
				if erased != 2 {
					t.Errorf("%v accounts anonymised", erased)
				}
				if v.names.linkOnly(keys["bob.brown"]) != (mode == "proxy") || v.names.linkOnly(keys["dan.davis"]) {
					t.Error("only in proxy whoever is in the directory goes on with a link alone")
				}
				if !v.names.held(second) {
					t.Error("nobody has to decide any more once the former account is anonymised")
				}
				if _, _, l, binds := p.codeLogin(t, "dan.davis", "dan.davis-pass", "123456"); l.Session != "" || binds != 0 {
					t.Errorf("the account that waits: %d binds", binds)
				}
			})
		}
	}
}
