package signin

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"aldap/internal/events"
	"aldap/internal/ratelimit"
)

// schemaReasons are the reasons the schema of the events lists for a kind.
func schemaReasons(t *testing.T, kind string) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "events.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	type props struct {
		Properties map[string]struct {
			Const string   `json:"const"`
			Enum  []string `json:"enum"`
		} `json:"properties"`
	}
	var schema struct {
		AllOf []struct {
			If   props `json:"if"`
			Then props `json:"then"`
		} `json:"allOf"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, rule := range schema.AllOf {
		if rule.If.Properties["event"].Const == kind {
			out = append(out, rule.Then.Properties["reason"].Enum...)
		}
	}
	if len(out) == 0 {
		t.Fatalf("the schema lists no reason of %s", kind)
	}
	return out
}

// TestRefusals_EveryReasonHasAClass: every reason of a refused sign-in says
// whether the password was looked at, so a new one cannot take the room of the
// wrong passwords unseen.
func TestRefusals_EveryReasonHasAClass(t *testing.T) {
	for kind, reasons := range looked {
		listed := map[string]bool{}
		for _, reason := range schemaReasons(t, kind) {
			listed[reason] = true
			if _, ok := reasons[reason]; !ok {
				t.Errorf("%s: the reason %q has no class", kind, reason)
			}
		}
		for reason := range reasons {
			if !listed[reason] {
				t.Errorf("%s: no event has the reason %q", kind, reason)
			}
		}
	}
	for _, kind := range Kinds {
		if ResultOf(kind) == ResultFail && looked[kind] == nil {
			t.Errorf("the reasons of %s have no classes", kind)
		}
	}
}

// TestRefusals_LeaveRoomForWrongPasswords: a flood of refusals before the
// password is looked at, for any reason and in any number, leaves the wrong
// passwords of the same account and of the same address their records.
func TestRefusals_LeaveRoomForWrongPasswords(t *testing.T) {
	t.Parallel()
	const own, other = "198.51.100.1", "203.0.113.77"
	for _, kind := range []string{events.BindFail, events.WebLoginFail} {
		for _, reason := range schemaReasons(t, kind) {
			if looked[kind][reason] {
				continue
			}
			for _, key := range []string{"key-of-uma", events.KeyEmergency, ""} {
				t.Run(fmt.Sprintf("%s %s %q", kind, reason, key), func(t *testing.T) {
					t.Parallel()
					f := newFixture(t)
					f.h.o.MaxPending, f.h.o.MaxPendingBytes = 1<<20, 1<<30
					note := func(why, ip string) {
						r := rec(kind, "uma", "", ip, t0)
						r.Reason, r.Key = why, key
						f.h.Note(r)
					}
					for range maxWrongFrom + 10 {
						note(reason, own)
					}
					wrong := map[string]string{events.BindFail: "invalid_password", events.WebLoginFail: "invalid_credentials"}[kind]
					note(wrong, own)
					note(wrong, other)
					found := map[string]int{}
					for _, r := range f.all(t) {
						if r.Reason == wrong && r.Account == "uma" && r.Key == key && r.Data[DataOthers] == nil {
							found[r.ClientIP]++
						}
					}
					if found[own] != 1 || found[other] != 1 {
						t.Errorf("records of the wrong passwords by address: %v", found)
					}
				})
			}
		}
	}
}

// TestRefusals_WebJoined: the web sign-ins of one name refused for one reason
// before the password was looked at are one record with their count; those of
// too many names have none.
func TestRefusals_WebJoined(t *testing.T) {
	f := newFixture(t)
	note := func(name, reason, app string) {
		r := rec(events.WebLoginFail, name, "", "192.0.2.10", t0)
		r.Reason, r.Data["app"] = reason, app
		f.h.Note(r)
	}
	for range 4 {
		note("uma", "blocked", "portal")
		note("uma", "no_session_key", "portal")
		note("uma", "blocked", "admin")
		note("uma", "invalid_credentials", "portal")
	}
	joined, apart := 0, 0
	for _, r := range f.all(t) {
		switch {
		case r.Reason == "invalid_credentials" && r.Data[DataCount] == nil:
			apart++
		case r.Data[DataCount] == 4 && r.Account == "uma":
			joined++
		default:
			t.Errorf("%+v", r)
		}
	}
	if joined != 3 || apart != 4 {
		t.Errorf("%d joined records and %d of their own", joined, apart)
	}
	f = newFixture(t)
	for i := range maxNames + 50 {
		note(fmt.Sprint("name", i), "blocked", "portal")
	}
	recs, others := f.all(t), 0
	for _, r := range recs {
		if r.Data[DataOthers] == true {
			others++
			if r.Account != "" || r.Data[DataCount] != 50 || r.Reason != "blocked" || r.ClientIP != "192.0.2.10" {
				t.Errorf("the other names: %+v", r)
			}
		}
	}
	if len(recs) != maxNames+1 || others != 1 {
		t.Errorf("%d records, %d of the other names", len(recs), others)
	}
}

// TestFlood_KeepsLocksAndActions: neither refused sign-ins nor the locks of
// the user page take the name out of a lock of the console or of an action of
// an administrator, and a long import of one hides none of another.
func TestFlood_KeepsLocksAndActions(t *testing.T) {
	event := func(kind, ip string, data map[string]any) events.Record {
		r := rec(kind, "", "", ip, t0)
		r.Data = data
		return r
	}
	lock := func(app, name string) events.Record {
		r := event(events.WebBlocked, "192.0.2.10", map[string]any{"app": app, "target": "account", "key": name})
		r.Account = name
		return r
	}
	change := func(kind, by, action string, i int) events.Record {
		return event(kind, "192.0.2.20", map[string]any{"action": action, "target": fmt.Sprint("user", i), "by": by})
	}
	for _, c := range []struct {
		name  string
		flood func(note func(events.Record))
	}{
		{"refusals", func(note func(events.Record)) {
			for a := range 2 * maxRefused / maxRefusedFrom {
				for i := range maxRefusedFrom {
					r := refused(ratelimit.ReasonIPLocked, fmt.Sprint("n", i), fmt.Sprint("198.51.100.", a), t0)
					r.Data["bind_kind"], r.Reason = "client", []string{ratelimit.ReasonIPLocked, "account_inactive"}[i%2]
					note(r)
				}
			}
		}},
		{"locks of the user page", func(note func(events.Record)) {
			for i := range maxLocks + 100 {
				note(lock("portal", fmt.Sprint("n", i)))
			}
		}},
		{"an import of another administrator", func(note func(events.Record)) {
			for i := range maxEach + 100 {
				note(change(events.DirChanged, "alice", "create", i))
				note(change(events.AdminAction, "alice", "dir_import", i))
				note(change(events.AdminDenied, "alice", "dir_import", i))
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			f.h.o.MaxPending, f.h.o.MaxPendingBytes = 1<<20, 1<<30
			c.flood(f.h.Note)
			f.h.Note(lock("admin", "carol"))
			want := map[string]bool{events.WebBlocked: true}
			for _, kind := range []string{events.DirChanged, events.AdminAction, events.AdminDenied} {
				f.h.Note(change(kind, "bob", "create", 1))
				f.h.Note(change(kind, "alice", "delete", 1))
				want[kind+" bob create"], want[kind+" alice delete"] = true, true
			}
			for _, r := range f.every(t) {
				if r.Data[DataOthers] != nil {
					continue
				}
				delete(want, fmt.Sprint(r.Event, " ", r.Data["by"], " ", r.Data["action"]))
				if r.Event == events.WebBlocked && r.Account == "carol" {
					delete(want, events.WebBlocked)
				}
			}
			if len(want) != 0 {
				t.Errorf("without a record of their own: %v", want)
			}
		})
	}
}

// TestHour_ClockPutBack: after the clock was put back the counters of the
// hour begin anew, and equal events join within their own hour.
func TestHour_ClockPutBack(t *testing.T) {
	for _, step := range []time.Duration{time.Hour, 24 * time.Hour, 400 * 24 * time.Hour} {
		t.Run(step.String(), func(t *testing.T) {
			f := newFixture(t)
			f.h.o.MaxPending, f.h.o.MaxPendingBytes = 1<<20, 1<<30
			f.now = t0.Add(step)
			f.h.Note(rec(events.BindOK, "uma", "mail", "192.0.2.1", f.now))
			for hour := range 7 {
				f.now = t0.Add(time.Duration(hour) * time.Hour)
				for i := range maxWrongFrom {
					f.h.Note(rec(events.BindFail, fmt.Sprint("n", hour, "-", i), "mail", "192.0.2.10", f.now))
				}
				for range 3 {
					f.h.Note(rec(events.BindOK, "uma", "mail", "192.0.2.1", f.now))
				}
				f.flush(t)
			}
			counts := map[string]int{}
			wrong := 0
			for _, r := range f.every(t) {
				switch {
				case r.Event == events.BindFail && r.Data[DataOthers] == nil:
					wrong++
				case r.Event == events.BindOK:
					counts[fmt.Sprint(r.Data[DataCount])]++
				default:
					t.Errorf("%+v", r)
				}
			}
			if wrong != 7*maxWrongFrom {
				t.Errorf("%d wrong passwords have records of their own, want %d", wrong, 7*maxWrongFrom)
			}
			if counts["3"] != 7 && (step != time.Hour || counts["3"] != 6) {
				t.Errorf("the joined sign-ins by their count: %v", counts)
			}
		})
	}
}

// TestHour_LateEvent: an event of the hour before that comes late does not
// begin the counters of the present hour anew.
func TestHour_LateEvent(t *testing.T) {
	f := newFixture(t)
	f.now = t0
	for i := range maxWrongFrom {
		f.h.Note(rec(events.BindFail, fmt.Sprint("n", i), "mail", "192.0.2.10", t0))
	}
	f.h.Note(rec(events.BindFail, "late", "mail", "192.0.2.11", t0.Add(-time.Hour)))
	f.h.Note(rec(events.BindFail, "above", "mail", "192.0.2.10", t0))
	if got := f.find(t, Query{Accounts: []string{"above"}}); len(got) != 0 {
		t.Errorf("the bound of the hour began anew: %v", got)
	}
	if got := f.find(t, Query{Accounts: []string{"late"}}); len(got) != 1 {
		t.Errorf("the late event: %v", got)
	}
}
