package approve

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"aldap/internal/events"
)

// sink records the events in order.
type sink struct {
	mu  sync.Mutex
	all []events.Event
}

func (s *sink) Emit(e events.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.all = append(s.all, e)
}

// lines are the events as «event[/decision or cause][/by] level».
func (s *sink) lines() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.all))
	for _, e := range s.all {
		l := e.Event
		for _, k := range []string{"decision", "cause", "by"} {
			if v, ok := e.Data[k].(string); ok {
				l += "/" + v
			}
		}
		out = append(out, l+" "+e.Level)
	}
	return out
}

func (s *sink) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.all = nil
}

var defaults = Settings{UnansweredLimit: 5, DeniedLimit: 3, Pause: 15 * time.Minute}

func newQueue(set Settings) (*Queue, *sink) {
	s := &sink{}
	q := New(Options{Events: s})
	q.Configure(set)
	return q, s
}

// askOf is a sign-in of the account to app from the first test address.
func askOf(account string) Ask {
	return Ask{Key: "k-" + account, Account: account, Profile: "app", IP: "192.0.2.10", By: []string{ByPortal}, Timeout: 30 * time.Second}
}

// open opens a request that waits.
func open(t *testing.T, q *Queue, a Ask) *Waiting {
	t.Helper()
	w, d, err := q.Open(a)
	if err != nil || w == nil {
		t.Fatalf("Open(%s) = %v %q %v, want a request that waits", a.Account, w, d, err)
	}
	return w
}

// refused wants a final decision without a request.
func refused(t *testing.T, q *Queue, a Ask, want Decision) {
	t.Helper()
	if w, d, err := q.Open(a); w != nil || d != want || err != nil {
		t.Errorf("Open(%s) = %v %q %v, want %q at once", a.Account, w, d, err, want)
	}
}

// wait runs Wait in the background.
func wait(ctx context.Context, w *Waiting) <-chan Decision {
	c := make(chan Decision, 1)
	go func() { c <- w.Wait(ctx) }()
	return c
}

// decide answers a request and wants the bind to hear it.
func decide(t *testing.T, q *Queue, a Ask, d Decision) {
	t.Helper()
	w := open(t, q, a)
	c := wait(t.Context(), w)
	if r, err := q.Decide(w.ID, a.Key, d, ByPortal); err != nil || r.ID != w.ID {
		t.Fatalf("Decide(%s) = %+v %v", d, r, err)
	}
	if got := <-c; got != d {
		t.Fatalf("the bind heard %q, want %q", got, d)
	}
}

// TestQueue_Decide covers TESTING 310, 312 and 322: the bind waits for the
// answer; a request is answered once, only for its own account, and an
// unknown, an answered and a foreign one are refused alike.
func TestQueue_Decide(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q, s := newQueue(defaults)
		for _, d := range []Decision{Approved, Denied, NotMe} {
			a := askOf("alice-" + string(d))
			w := open(t, q, a)
			c := wait(t.Context(), w)
			synctest.Wait()
			select {
			case got := <-c:
				t.Fatalf("the bind did not wait: %q", got)
			default:
			}
			if l := q.List(a.Key); len(l) != 1 || l[0].ID != w.ID || l[0].Profile != "app" || l[0].IP != a.IP || l[0].Until.Sub(l[0].At) != a.Timeout {
				t.Fatalf("List = %+v", l)
			}
			if l := q.List("k-bob"); len(l) != 0 {
				t.Errorf("another person sees %+v", l)
			}
			if _, err := q.Decide(w.ID, "k-bob", Approved, ByPortal); !errors.Is(err, ErrGone) {
				t.Errorf("decided by another person: %v", err)
			}
			if _, err := q.Decide(w.ID, a.Key, d, ByPortal); err != nil {
				t.Fatal(err)
			}
			if got := <-c; got != d {
				t.Errorf("the bind heard %q, want %q", got, d)
			}
			for _, id := range []string{w.ID, "", "unknown", strings.Repeat("A", 22)} {
				if _, err := q.Decide(id, a.Key, Approved, ByPortal); !errors.Is(err, ErrGone) {
					t.Errorf("Decide(%q) after the answer: %v", id, err)
				}
				if _, err := q.Cancel(id); !errors.Is(err, ErrGone) {
					t.Errorf("Cancel(%q) after the answer: %v", id, err)
				}
			}
		}
		want := []string{
			"approval_requested low", "approval_decided/approved/portal low",
			"approval_requested low", "approval_decided/denied/portal medium",
			"approval_requested low", "approval_decided/not_me/portal high",
		}
		if got := s.lines(); !slices.Equal(got, want) {
			t.Errorf("events:\n%s", strings.Join(got, "\n"))
		}
		for _, e := range s.all {
			if e.ClientIP != "192.0.2.10" || e.Profile != "app" || !strings.HasPrefix(e.Account, "alice-") || e.Data["id"] == "" {
				t.Errorf("event %+v", e)
			}
		}
	})
}

// TestQueue_DecideOnlyPerson: an answer is one of the three of a person,
// from a channel the application takes (TESTING 313, 315).
func TestQueue_DecideOnlyPerson(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q, _ := newQueue(defaults)
		a := askOf("alice")
		a.By = []string{"api:helper"}
		w := open(t, q, a)
		c := wait(t.Context(), w)
		for _, d := range []Decision{Timeout, Canceled, Busy, Paused, "", "yes"} {
			if _, err := q.Decide(w.ID, a.Key, d, "api:helper"); err == nil {
				t.Errorf("the answer %q was taken", d)
			}
		}
		for _, by := range []string{ByPortal, ByAdmin, byCore, "", "api:other"} {
			if _, err := q.Decide(w.ID, a.Key, Approved, by); !errors.Is(err, ErrChannel) {
				t.Errorf("an answer by %q: %v", by, err)
			}
		}
		if len(q.All()) != 1 {
			t.Fatal("the request went with a refused answer")
		}
		if _, err := q.Decide(w.ID, a.Key, Approved, "api:helper"); err != nil || <-c != Approved {
			t.Errorf("the named channel: %v", err)
		}
	})
}

// TestQueue_Timeout: after its term a request is refused and cannot be
// answered (TESTING 310).
func TestQueue_Timeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q, s := newQueue(defaults)
		a, from := askOf("alice"), time.Now()
		w := open(t, q, a)
		c := wait(t.Context(), w)
		time.Sleep(a.Timeout - time.Millisecond)
		synctest.Wait()
		if len(q.List(a.Key)) != 1 {
			t.Fatal("the request ended before its term")
		}
		if got := <-c; got != Timeout || time.Since(from) != a.Timeout {
			t.Errorf("%q after %s", got, time.Since(from))
		}
		if _, err := q.Decide(w.ID, a.Key, Approved, ByPortal); !errors.Is(err, ErrGone) {
			t.Errorf("an answer after the term: %v", err)
		}
		if got := s.lines(); got[len(got)-1] != "approval_decided/timeout low" {
			t.Errorf("events %v", got)
		}
	})
}

// TestQueue_Expired: a request past its term is refused even before the
// bind that waits has noticed.
func TestQueue_Expired(t *testing.T) {
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	q := New(Options{Now: func() time.Time { return now }})
	q.Configure(defaults)
	w := open(t, q, askOf("alice"))
	now = w.Until
	if _, err := q.Decide(w.ID, w.Key, Approved, ByPortal); !errors.Is(err, ErrGone) {
		t.Errorf("Decide = %v", err)
	}
	if _, err := q.Cancel(w.ID); !errors.Is(err, ErrGone) {
		t.Errorf("Cancel = %v", err)
	}
	if l := q.All(); len(l) != 0 {
		t.Errorf("All = %+v", l)
	}
}

// TestQueue_Repeat covers TESTING 316: for 30 seconds an approval covers
// the same account, application and address, and nothing else.
func TestQueue_Repeat(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q, s := newQueue(defaults)
		a := askOf("alice")
		decide(t, q, a, Approved)
		s.reset()
		refused(t, q, a, Approved)
		if len(s.lines()) != 0 {
			t.Errorf("a repeated sign-in raised %v", s.lines())
		}
		for name, change := range map[string]func(*Ask){
			"address": func(a *Ask) { a.IP = "192.0.2.11" },
			"app":     func(a *Ask) { a.Profile = "other" },
			"account": func(a *Ask) { a.Key, a.Account = "k-bob", "bob" },
		} {
			x := a
			change(&x)
			w := open(t, q, x)
			if _, err := q.Cancel(w.ID); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
		time.Sleep(RepeatFor - time.Millisecond)
		refused(t, q, a, Approved)
		time.Sleep(time.Millisecond)
		// «This is not me» ends the 30 seconds of the other sign-ins too.
		decide(t, q, a, Approved)
		b := a
		b.IP = "192.0.2.11"
		decide(t, q, b, NotMe)
		w := open(t, q, a)
		if _, err := q.Cancel(w.ID); err != nil {
			t.Error(err)
		}
	})
}

// TestQueue_Busy covers TESTING 317 and 324: a fourth request of an
// account and one over the bound of the core are refused at once.
func TestQueue_Busy(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q, _ := newQueue(defaults)
		a := askOf("alice")
		var all []*Waiting
		for range MaxPerAccount {
			all = append(all, open(t, q, a))
		}
		refused(t, q, a, Busy)
		for i := len(all); i < MaxWaiting; i++ {
			x := askOf("p" + strings.Repeat("x", i))
			all = append(all, open(t, q, x))
		}
		refused(t, q, askOf("bob"), Busy)
		if len(q.All()) != MaxWaiting {
			t.Errorf("%d requests wait", len(q.All()))
		}
		if _, err := q.Cancel(all[0].ID); err != nil {
			t.Fatal(err)
		}
		w := open(t, q, askOf("bob"))
		if _, err := q.Cancel(w.ID); err != nil {
			t.Fatal(err)
		}
		open(t, q, a)
		if ids := q.List(a.Key); len(ids) != MaxPerAccount || ids[0].ID == all[0].ID {
			t.Errorf("List = %+v", ids)
		}
	})
}

// TestQueue_Pause covers TESTING 317: runs without an answer and runs of
// denials stop the approvals of the account for the pause, then they work
// again.
func TestQueue_Pause(t *testing.T) {
	gone := errors.New("gone")
	unanswered := func(t *testing.T, q *Queue, a Ask) {
		t.Helper()
		if d := <-wait(t.Context(), open(t, q, a)); d != Timeout {
			t.Fatalf("decision %q", d)
		}
	}
	left := func(t *testing.T, q *Queue, a Ask) {
		t.Helper()
		ctx, cancel := context.WithCancelCause(t.Context())
		c := wait(ctx, open(t, q, a))
		cancel(gone)
		if d := <-c; d != Canceled {
			t.Fatalf("decision %q", d)
		}
	}
	denied := func(d Decision) func(*testing.T, *Queue, Ask) {
		return func(t *testing.T, q *Queue, a Ask) { t.Helper(); decide(t, q, a, d) }
	}
	for _, tc := range []struct {
		name, cause string
		run         []func(*testing.T, *Queue, Ask)
	}{
		{"unanswered", CauseUnanswered, []func(*testing.T, *Queue, Ask){unanswered, unanswered, unanswered}},
		{"left by the client", CauseUnanswered, []func(*testing.T, *Queue, Ask){left, unanswered, left}},
		{"denied", CauseDenied, []func(*testing.T, *Queue, Ask){denied(Denied), denied(NotMe)}},
		{"denied with others between", CauseDenied, []func(*testing.T, *Queue, Ask){denied(Denied), unanswered, denied(Denied)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				q, s := newQueue(Settings{UnansweredLimit: 3, DeniedLimit: 2, Pause: time.Hour})
				a := askOf("alice")
				decide(t, q, a, Approved)
				time.Sleep(RepeatFor)
				for i, step := range tc.run {
					if until, _ := q.PausedUntil(a.Key); !until.IsZero() {
						t.Fatalf("paused before step %d", i)
					}
					step(t, q, a)
				}
				until, cause := q.PausedUntil(a.Key)
				if time.Until(until) != time.Hour || cause != tc.cause {
					t.Fatalf("paused until %s by %q", until, cause)
				}
				if got := s.lines(); got[len(got)-1] != "approval_paused/"+tc.cause+" high" {
					t.Errorf("events %v", got)
				}
				refused(t, q, a, Paused)
				b := a
				b.IP, b.Profile = "192.0.2.11", "other"
				refused(t, q, b, Paused)
				open(t, q, askOf("bob"))
				time.Sleep(time.Hour)
				if until, _ := q.PausedUntil(a.Key); !until.IsZero() {
					t.Errorf("still paused until %s", until)
				}
				decide(t, q, a, Approved)
			})
		})
	}
}

// TestQueue_RunsEnd: an approval ends both runs, a denial the run without
// an answer; a request ended by an administrator or by the core counts in
// neither.
func TestQueue_RunsEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q, _ := newQueue(Settings{UnansweredLimit: 2, DeniedLimit: 2, Pause: time.Hour})
		a := askOf("alice")
		none := func() { t.Helper(); <-wait(t.Context(), open(t, q, a)) }
		none()
		decide(t, q, a, Denied)
		none()
		decide(t, q, a, Approved)
		time.Sleep(RepeatFor)
		none()
		for range 3 {
			w := open(t, q, a)
			c := wait(t.Context(), w)
			if _, err := q.Cancel(w.ID); err != nil || <-c != Canceled {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			c = wait(ctx, open(t, q, a))
			cancel()
			if d := <-c; d != Canceled {
				t.Fatalf("decision %q", d)
			}
		}
		if until, cause := q.PausedUntil(a.Key); !until.IsZero() {
			t.Fatalf("paused by %q", cause)
		}
		none()
		if until, _ := q.PausedUntil(a.Key); until.IsZero() {
			t.Error("two in a row without an answer did not pause")
		}
	})
}

// TestQueue_PauseOnce: the requests that waited when the pause began do
// not make it longer, and an old run is forgotten.
func TestQueue_PauseOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q, s := newQueue(Settings{UnansweredLimit: 1, DeniedLimit: 2, Pause: time.Hour})
		a := askOf("alice")
		first := wait(t.Context(), open(t, q, a))
		time.Sleep(10 * time.Second)
		second := wait(t.Context(), open(t, q, a))
		<-first
		until, _ := q.PausedUntil(a.Key)
		<-second
		if again, _ := q.PausedUntil(a.Key); !again.Equal(until) {
			t.Errorf("the pause moved from %s to %s", until, again)
		}
		if n := len(slices.DeleteFunc(s.lines(), func(l string) bool { return !strings.HasPrefix(l, "approval_paused") })); n != 1 {
			t.Errorf("%d events of the pause", n)
		}
		b := askOf("bob")
		decide(t, q, b, Denied)
		time.Sleep(runMemory)
		decide(t, q, b, Denied)
		if until, _ := q.PausedUntil(b.Key); !until.IsZero() {
			t.Error("a denial of the day before counted")
		}
	})
}

// TestQueue_Cancel covers TESTING 315 and 324: an administrator and the
// client end a request; the event names who.
func TestQueue_Cancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q, s := newQueue(defaults)
		w := open(t, q, askOf("alice"))
		c := wait(t.Context(), w)
		if r, err := q.Cancel(w.ID); err != nil || r.Account != "alice" || <-c != Canceled {
			t.Fatalf("Cancel = %+v %v", r, err)
		}
		ctx, cancel := context.WithCancelCause(t.Context())
		c = wait(ctx, open(t, q, askOf("alice")))
		cancel(errors.New("gone"))
		if d := <-c; d != Canceled || len(q.All()) != 0 {
			t.Errorf("after the client left: %q, %+v", d, q.All())
		}
		want := []string{"approval_requested low", "approval_decided/canceled/admin low", "approval_requested low", "approval_decided/canceled low"}
		if got := s.lines(); !slices.Equal(got, want) {
			t.Errorf("events %v", got)
		}
	})
}

// TestQueue_Close: the core that stops refuses the binds that wait and the
// later ones, and pauses nobody.
func TestQueue_Close(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q, s := newQueue(Settings{UnansweredLimit: 1, DeniedLimit: 1, Pause: time.Hour})
		a := askOf("alice")
		c := wait(t.Context(), open(t, q, a))
		q.Close()
		if d := <-c; d != Canceled {
			t.Errorf("decision %q", d)
		}
		refused(t, q, a, Canceled)
		if got := s.lines(); !slices.Equal(got, []string{"approval_requested low", "approval_decided/canceled low"}) {
			t.Errorf("events %v", got)
		}
	})
}

// TestQueue_Race: of answers given at once exactly one stands, and the
// bind hears that one.
func TestQueue_Race(t *testing.T) {
	q, s := newQueue(Settings{UnansweredLimit: 1000, DeniedLimit: 1000, Pause: time.Hour})
	for range 200 {
		a := askOf("alice")
		a.Timeout = time.Minute
		w := open(t, q, a)
		c := wait(t.Context(), w)
		var wg sync.WaitGroup
		var mu sync.Mutex
		var stood []Decision
		note := func(d Decision, err error) {
			if err == nil {
				mu.Lock()
				stood = append(stood, d)
				mu.Unlock()
			}
		}
		for _, d := range []Decision{Denied, NotMe} {
			wg.Go(func() { _, err := q.Decide(w.ID, a.Key, d, ByPortal); note(d, err) })
		}
		wg.Go(func() { _, err := q.Cancel(w.ID); note(Canceled, err) })
		wg.Wait()
		if d := <-c; len(stood) != 1 || d != stood[0] {
			t.Fatalf("the bind heard %q, the answers that stood: %v", d, stood)
		}
	}
	if n := len(s.lines()); n != 400 {
		t.Errorf("%d events", n)
	}
}

// TestQueue_ID covers TESTING 322: the identifier is 128 random bits.
func TestQueue_ID(t *testing.T) {
	q := New(Options{Rand: bytes.NewReader(bytes.Repeat([]byte{7}, 16))})
	w := open(t, q, askOf("alice"))
	if w.ID != strings.Repeat("07", 16) {
		t.Errorf("identifier %q", w.ID)
	}
	if w, d, err := q.Open(askOf("bob")); w != nil || d == Approved || err == nil {
		t.Errorf("without random bits: %v %q %v", w, d, err)
	}
	seen, _ := newQueue(defaults)
	if a, b := open(t, seen, askOf("alice")), open(t, seen, askOf("alice")); a.ID == b.ID {
		t.Error("two requests share an identifier")
	}
}

// TestQueue_Changed covers TESTING 314: whoever waits for the next change
// of the list hears of a new request and of the end of one, and of nothing
// else; a request is read by its identifier while it waits.
func TestQueue_Changed(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		q, _ := newQueue(defaults)
		told := func(ch <-chan struct{}) bool {
			select {
			case <-ch:
				return true
			default:
				return false
			}
		}
		ch := q.Changed()
		if _, err := q.Get("0"); !errors.Is(err, ErrGone) || told(ch) {
			t.Fatalf("no request: %v", err)
		}
		a := askOf("kate")
		w := open(t, q, a)
		if r, err := q.Get(w.ID); err != nil || r.Key != a.Key || !told(ch) {
			t.Fatalf("a new request: %+v %v", r, err)
		}
		if ch = q.Changed(); told(ch) {
			t.Error("a change nobody made")
		}
		if _, err := q.Decide(w.ID, a.Key, Approved, ByPortal); err != nil {
			t.Fatal(err)
		}
		if _, err := q.Get(w.ID); !errors.Is(err, ErrGone) || !told(ch) {
			t.Errorf("the end of a request: %v", err)
		}
		other := open(t, q, askOf("tom"))
		time.Sleep(a.Timeout)
		if _, err := q.Get(other.ID); !errors.Is(err, ErrGone) {
			t.Errorf("a request after its time: %v", err)
		}
	})
}
