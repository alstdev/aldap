package ids

import (
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"aldap/internal/config"
	"aldap/internal/events"
)

const stage38fIP = "192.0.2.7"

func stage38fEngine(now *time.Time, o Options) *Engine {
	o.Now, o.Logger = func() time.Time { return *now }, slog.New(slog.DiscardHandler)
	cfg := config.Default().Intrusion
	cfg.Fingerprint.Enabled = true
	return New(cfg, o)
}

var stage38fStart = time.Date(2026, 12, 26, 9, 0, 0, 0, time.UTC)

// TestStage38f_BaselineBounded: what the baseline keeps of a search and of a
// fingerprint does not depend on their length, and values out of the
// baseline take a bounded room, each reported once.
func TestStage38f_BaselineBounded(t *testing.T) {
	for _, learning := range []bool{true, false} {
		t.Run(fmt.Sprintf("learning=%v", learning), func(t *testing.T) {
			now := stage38fStart
			n, longest := 0, 0
			e := stage38fEngine(&now, Options{Events: sinkFunc(func(ev events.Event) {
				if ev.Event == events.Anomaly {
					n++
					longest = max(longest, len(ev.Data["observed"].(string)))
				}
			})})
			if !learning {
				now = now.Add(25 * time.Hour)
			}
			const searches = 200
			for range 2 {
				for i := range searches {
					attrs := make([]string, 60)
					for j := range attrs {
						attrs[j] = fmt.Sprintf("a%d-%d-%s", i, j, strings.Repeat("щ", 300))
					}
					pad := strings.Repeat("x", 2000)
					e.Search(SearchObs{Profile: "app", IP: stage38fIP, Base: fmt.Sprintf("dc=%d%s", i, pad), Scope: "base", FilterNorm: fmt.Sprintf("(a%d%s=*)", i, pad), Attrs: attrs, BaseKind: "outside"})
					e.Fingerprint("app", stage38fIP, "c", fmt.Sprint(i, pad))
				}
			}
			keys, size := 0, 0
			for _, b := range e.baselines {
				for _, m := range []map[string]bool{b.ips, b.attrs, b.bases, b.filters, b.fingerprints, b.reported, b.before} {
					for k := range m {
						keys++
						size += len(k)
					}
				}
			}
			if keys != 4*searches+1 || size != 16*keys {
				t.Errorf("the baseline keeps %d values, %d bytes", keys, size)
			}
			if want := map[bool]int{true: 0, false: 4*searches + 1}[learning]; n < want || n > want+1 { // and the rate
				t.Errorf("%d anomalies", n)
			}
			if !learning && longest != maxObserved && longest != maxObserved-1 {
				t.Errorf("an anomaly holds %d bytes of a value", longest)
			}
		})
	}
	b := newBaseline()
	for i := range maxBaseline + 10 {
		learn(b.attrs, digest(fmt.Sprint(i)))
	}
	if len(b.attrs) != maxBaseline {
		t.Errorf("a set of %d values", len(b.attrs))
	}
	for i := range 3*maxReported + 10 {
		if !b.report(digest(fmt.Sprint(i))) {
			t.Fatalf("value %d is not reported", i)
		}
	}
	if n := len(b.reported) + len(b.before); n > 2*maxReported {
		t.Errorf("%d reported values are kept", n)
	}
	if b.report(digest(fmt.Sprint(3*maxReported-1))) || b.report(digest(fmt.Sprint(3*maxReported+9))) {
		t.Error("a value is reported twice in a row")
	}
}

type sinkFunc func(events.Event)

func (f sinkFunc) Emit(e events.Event) { f(e) }

// TestStage38f_AttrsWhole: every attribute of a request counts for the
// baseline and for the signatures, wherever it stands.
func TestStage38f_AttrsWhole(t *testing.T) {
	many := make([]string, 200)
	for i := range many {
		many[i] = fmt.Sprintf("a%03d", i)
	}
	other := append([]string{"nTSecurityDescriptor"}, many[1:]...)
	if attrSetKey(many) == attrSetKey(append(many[:199:199], "zz")) {
		t.Error("the last attribute does not count")
	}
	now := stage38fStart
	var got events.Event
	e := stage38fEngine(&now, Options{Events: sinkFunc(func(ev events.Event) {
		if ev.Event == events.Recon {
			got = ev
		}
	})})
	last := slices.Concat(many[1:200], []string{"nTSecurityDescriptor", strings.Repeat("x", 300)})
	e.Search(SearchObs{Profile: "app", IP: stage38fIP, Base: "ou=" + strings.Repeat("x", 9000), Scope: "sub", Attrs: last, BaseKind: "users"})
	if got.Data["signature"] != SigSDDump {
		t.Fatalf("event: %+v", got)
	}
	if attrs := got.Data["attrs"].([]string); len(attrs) != maxReconAttrs || len(got.Data["base"].(string)) > maxObserved {
		t.Errorf("the event holds %d attributes and %d bytes of the base", len(attrs), len(got.Data["base"].(string)))
	}
	now = now.Add(time.Hour)
	other[0], other[1] = strings.Repeat("щ", 100), "nTSecurityDescriptor"
	e.Search(SearchObs{Profile: "app", IP: stage38fIP, Base: "ou=x", Scope: "sub", Attrs: other, BaseKind: "users"})
	if a := got.Data["attrs"].([]string)[0]; len(a) > maxReconAttr || !utf8.ValidString(a) || !strings.HasSuffix(a, "щ…") {
		t.Errorf("a long name: %q", a)
	}
}

// TestStage38f_StreakBounded: the names an address tried since its last
// right bind are bounded in number and in length.
func TestStage38f_StreakBounded(t *testing.T) {
	now := stage38fStart
	e := stage38fEngine(&now, Options{})
	s := e.src(stage38fIP)
	for i := range maxAttempts + 5000 {
		now = now.Add(time.Second)
		if len(s.attempts) > 100 { // the attempts are not under test: keep the run short
			s.attempts = nil
		}
		e.Bind(BindObs{Profile: "app", IP: stage38fIP, Account: fmt.Sprintf("n%d", i), PwHash: "h", Reason: "rate_limited"})
	}
	if n := len(s.streak); n != maxAttempts {
		t.Errorf("%d names", n)
	}
	long := strings.Repeat("щ", 512)
	a, b := accountKey(" "+strings.ToUpper(long)+"1"), accountKey(long+"2")
	if a == b || len(a) > maxName || len(b) > maxName || !utf8.ValidString(a) || a != accountKey(long+"1") {
		t.Errorf("long names: %q, %q", a, b)
	}
	src := &source{attempts: make([]attempt, maxAttempts+5)}
	for i := range src.attempts {
		src.attempts[i] = attempt{t: now, account: fmt.Sprintf("n%d", i)}
	}
	if src.prune(now, time.Hour); len(src.attempts) != maxAttempts || src.attempts[0].account != "n5" {
		t.Errorf("%d attempts, the oldest %s", len(src.attempts), src.attempts[0].account)
	}
	if got := accountKey(" Alice.Adams "); got != "alice.adams" {
		t.Errorf("a name: %q", got)
	}
	e.Bind(BindObs{Profile: "app", IP: "192.0.2.8", Account: long, PwHash: "h"})
	if !slices.ContainsFunc(e.Indicators(0), func(in Indicator) bool { return in.Key == accountKey(long) }) {
		t.Error("the indicators do not have the long name as it is kept")
	}
}

// TestStage38f_IdleSourceForgotten: the history of an address goes with the
// longest window of a detector, the hashes of passwords with the windows
// that compare them, and an address of an attack that lasts stays.
func TestStage38f_IdleSourceForgotten(t *testing.T) {
	now := stage38fStart
	e := stage38fEngine(&now, Options{})
	cfg := config.Default().Intrusion
	hashes, all := max(cfg.Spray.Window.D(), cfg.Stuffing.Window.D()), maxWindow(cfg)
	if hashes >= all {
		t.Fatalf("windows: %v %v", hashes, all)
	}
	e.Bind(BindObs{Profile: "app", IP: stage38fIP, Account: "alice.adams", PwHash: "h"})
	e.Search(SearchObs{Profile: "app", IP: "192.0.2.9", Scope: "sub", BaseKind: "outside"})
	e.Search(SearchObs{Profile: "app", IP: "192.0.2.10", Scope: "sub", Attrs: []string{"nTSecurityDescriptor"}, BaseKind: "users"})
	if len(e.sources["192.0.2.10"].lastRecon) != 1 {
		t.Fatalf("a search for access lists: %+v", e.sources["192.0.2.10"])
	}
	e.attacks[KindSlowBrute] = &attack{Attack: Attack{LastSeen: now.Add(2 * all)}, ips: map[string]bool{"192.0.2.9": true}, lastSummary: now.Add(2 * all)}
	s := e.sources[stage38fIP]
	now = now.Add(hashes - time.Second)
	e.Tick()
	if len(s.attempts) != 1 || s.attempts[0].pwHash != "h" || len(s.streak) != 1 {
		t.Fatalf("inside the windows: %+v", s)
	}
	now = now.Add(sweepEvery / 2)
	e.Tick() // a sweep a minute
	if s.attempts[0].pwHash != "h" {
		t.Error("the sources are swept at every tick")
	}
	now = now.Add(sweepEvery)
	e.Tick()
	if len(s.attempts) != 1 || s.attempts[0].pwHash != "" || s.attempts[0].tagged || s.attempts[0].pwTag != 0 {
		t.Errorf("after the windows that compare passwords: %+v", s.attempts)
	}
	now = now.Add(all)
	e.Tick()
	if len(e.sources) != 1 || e.sources["192.0.2.9"] == nil {
		t.Errorf("sources after the longest window: %v", e.sources)
	}
}

// TestStage38f_RightPasswordNotKept: the hash of a right password does not
// stay with the detectors; the first bits of it that do tell a success that
// is a part of a spray.
func TestStage38f_RightPasswordNotKept(t *testing.T) {
	now := stage38fStart
	attacks := 0
	e := stage38fEngine(&now, Options{OnAttack: func(Attack) { attacks++ }})
	bind := func(ip, account, hash string, ok bool) {
		now = now.Add(time.Second)
		e.Bind(BindObs{Profile: "app", IP: ip, Account: account, PwHash: hash, OK: ok})
	}
	bind(stage38fIP, "alice.adams", "typo", false)
	bind(stage38fIP, "alice.adams", "right", true)
	bind(stage38fIP, "alice.adams", "typo", true) // of the same account
	for _, a := range e.sources[stage38fIP].attempts[1:] {
		if a.pwHash != "" || a.pwTag != tagOf("right") && a.pwTag != tagOf("typo") {
			t.Errorf("of a right password is kept: %+v", a)
		}
	}
	const ip = "192.0.2.8"
	n := config.Default().Intrusion.Spray.MinAccounts
	for i := range n {
		if attacks != 0 {
			t.Fatalf("an attack after %d accounts", i)
		}
		bind(ip, fmt.Sprintf("n%d", i), "same", i == 1)
	}
	if attacks != 1 {
		t.Errorf("%d attacks: the account the password opened does not count", attacks)
	}
}
