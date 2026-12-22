package approve

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

const ahead = 2 * time.Minute

// openWindow opens sign-in of the account of a to its application.
func openWindow(t *testing.T, q *Queue, a Ask) Window {
	t.Helper()
	w, err := q.OpenWindow(a.Key, a.Account, a.Profile, ByPortal, ahead)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// enter wants the decision about a sign-in opened ahead.
func enter(t *testing.T, q *Queue, a Ask, want Decision) {
	t.Helper()
	if d, err := q.Enter(a, time.Time{}); d != want || err != nil {
		t.Errorf("Enter(%s, %s) = %q %v, want %q", a.Account, a.Profile, d, err, want)
	}
}

// TestWindow_Term covers TESTING 350: without a window nobody gets in; an
// open one lets the account into its application only, until it ends or the
// person closes it.
func TestWindow_Term(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		q, s := newQueue(defaults)
		a, other, foreign := askOf("kate"), askOf("kate"), askOf("tom")
		other.Profile = "router"
		enter(t, q, a, WindowClosed)
		if w := openWindow(t, q, a); !w.Until.Equal(time.Now().Add(ahead)) || w.By != ByPortal {
			t.Errorf("window %+v", w)
		}
		enter(t, q, a, Approved)
		enter(t, q, a, Approved) // as often as the person signs in
		enter(t, q, other, WindowClosed)
		enter(t, q, foreign, WindowClosed)
		time.Sleep(ahead - time.Nanosecond)
		enter(t, q, a, Approved)
		s.reset()
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		// The end is reported in time, without a sign-in that asks.
		if got := s.lines(); !slices.Equal(got, []string{"approval_window_closed low"}) || s.all[0].Data["reason"] != EndExpired {
			t.Errorf("the end of the time: %q %+v", got, s.all)
		}
		enter(t, q, a, WindowClosed)
		if len(q.Windows(a.Key)) != 0 {
			t.Error("the window is still listed")
		}

		openWindow(t, q, a)
		s.reset()
		if err := q.CloseWindow(foreign.Key, a.Profile); !errors.Is(err, ErrGone) {
			t.Errorf("another person closes it: %v", err)
		}
		if err := q.CloseWindow(a.Key, a.Profile); err != nil {
			t.Fatal(err)
		}
		if s.all[0].Data["reason"] != EndPerson {
			t.Errorf("closed by the person: %+v", s.all)
		}
		enter(t, q, a, WindowClosed)
		if err := q.CloseWindow(a.Key, a.Profile); !errors.Is(err, ErrGone) {
			t.Errorf("closed twice: %v", err)
		}
		s.reset()
		time.Sleep(ahead)
		synctest.Wait()
		if got := s.lines(); len(got) != 0 {
			t.Errorf("the timer of a closed window: %q", got)
		}
	})
}

// TestWindow_Again: opened anew, the time starts anew; the timer of the
// first opening ends nothing.
func TestWindow_Again(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		q, s := newQueue(defaults)
		a := askOf("kate")
		openWindow(t, q, a)
		time.Sleep(ahead - time.Second)
		openWindow(t, q, a)
		time.Sleep(ahead - time.Second)
		enter(t, q, a, Approved)
		if len(q.Windows(a.Key)) != 1 {
			t.Errorf("windows %+v", q.Windows(a.Key))
		}
		time.Sleep(time.Second)
		synctest.Wait()
		enter(t, q, a, WindowClosed)
		if got := s.lines(); !slices.Equal(got, []string{"approval_window_opened/portal low", "approval_window_opened/portal low", "approval_window_used low", "approval_window_closed low"}) {
			t.Errorf("events %q", got)
		}
	})
}

// TestWindow_AnotherTOTP: a window opened with a 2FA that was replaced
// since lets nobody in.
func TestWindow_AnotherTOTP(t *testing.T) {
	t.Parallel()
	q, _ := newQueue(defaults)
	a := askOf("kate")
	w := openWindow(t, q, a)
	if d, err := q.Enter(a, w.Opened.Add(time.Nanosecond)); d != WindowClosed || err != nil {
		t.Errorf("2FA connected after the window opened: %q %v", d, err)
	}
	if d, err := q.Enter(a, w.Opened); d != Approved || err != nil {
		t.Errorf("2FA connected before: %q %v", d, err)
	}
}

// TestWindow_Entries: the person sees the sign-ins and the attempts, newest
// first; repeats are one entry, so an application or a guesser with the
// password cannot push the others out; after a day they are forgotten.
func TestWindow_Entries(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		q, _ := newQueue(defaults)
		a := askOf("kate")
		a.IP = "192.0.2.77"
		enter(t, q, a, WindowClosed)
		first := q.Entries(a.Key)[0]
		for i := range MaxEntries + 3 {
			b := askOf("kate")
			b.IP = fmt.Sprintf("192.0.2.%d", i+1)
			if i > 0 && i < MaxEntries-1 {
				enter(t, q, b, WindowClosed)
			}
			enter(t, q, a, WindowClosed)
			time.Sleep(time.Second)
		}
		l := q.Entries(a.Key)
		if len(l) != MaxEntries-1 || l[0].ID != first.ID || l[0].IP != a.IP || l[0].Count != MaxEntries+4 || !l[0].Refused || !l[0].At.After(l[1].At) {
			t.Fatalf("entries %+v", l)
		}
		openWindow(t, q, a)
		enter(t, q, a, Approved)
		if l = q.Entries(a.Key); len(l) != MaxEntries || l[0].Refused || l[0].Count != 1 || l[0].ID == first.ID {
			t.Errorf("a sign-in is another entry than an attempt: %+v", l[0])
		}
		for i := range 5 {
			b := askOf("kate")
			b.IP = fmt.Sprintf("198.51.100.%d", i+1)
			enter(t, q, b, Approved)
		}
		if l = q.Entries(a.Key); len(l) != MaxEntries || l[0].IP != "198.51.100.5" {
			t.Errorf("%d entries, the newest %+v", len(l), l[0])
		}
		if n := len(q.Entries("k-tom")); n != 0 {
			t.Errorf("another person sees %d", n)
		}
		time.Sleep(EntryMemory)
		if n := len(q.Entries(a.Key)); n != 0 {
			t.Errorf("%d entries after a day", n)
		}
	})
}

// TestWindow_Disown covers TESTING 351: «This was not me» about a sign-in
// or an attempt closes the window of its application with an alarm; only
// the person of the entry says it, once.
func TestWindow_Disown(t *testing.T) {
	t.Parallel()
	for _, refused := range []bool{false, true} {
		q, s := newQueue(defaults)
		a, other := askOf("kate"), askOf("kate")
		other.Profile = "router"
		if refused {
			enter(t, q, a, WindowClosed)
		}
		openWindow(t, q, a)
		openWindow(t, q, other)
		if !refused {
			enter(t, q, a, Approved)
		}
		id := q.Entries(a.Key)[0].ID
		s.reset()
		if _, err := q.Disown(id, "k-tom", ByPortal); !errors.Is(err, ErrGone) {
			t.Errorf("another person: %v", err)
		}
		e, err := q.Disown(id, a.Key, ByPortal)
		if err != nil || e.IP != a.IP || e.Profile != a.Profile || e.Refused != refused {
			t.Fatalf("%+v %v", e, err)
		}
		if got := s.lines(); !slices.Equal(got, []string{"approval_window_closed low", "approval_decided/not_me/portal high"}) || s.all[0].Data["reason"] != EndNotMe || s.all[1].Data["id"] != id {
			t.Errorf("events %q %+v", got, s.all)
		}
		enter(t, q, a, WindowClosed)
		enter(t, q, other, Approved)
		if _, err := q.Disown(id, a.Key, ByPortal); !errors.Is(err, ErrGone) {
			t.Errorf("a second time: %v", err)
		}
	}
}

// TestWindow_Pause: a pause of the approvals refuses sign-ins and new
// windows; denials of entries count towards it, opening one ends the run.
func TestWindow_Pause(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		q, s := newQueue(defaults)
		a := askOf("kate")
		disown := func() {
			enter(t, q, a, WindowClosed)
			if _, err := q.Disown(q.Entries(a.Key)[0].ID, a.Key, ByPortal); err != nil {
				t.Fatal(err)
			}
		}
		disown()
		disown()
		openWindow(t, q, a)
		disown2 := func() { // the window is open: the sign-in got in
			enter(t, q, a, Approved)
			if _, err := q.Disown(q.Entries(a.Key)[0].ID, a.Key, ByPortal); err != nil {
				t.Fatal(err)
			}
		}
		disown2()
		disown()
		if until, _ := q.PausedUntil(a.Key); !until.IsZero() {
			t.Fatal("paused after two in a row")
		}
		disown()
		if until, cause := q.PausedUntil(a.Key); !until.Equal(time.Now().Add(defaults.Pause)) || cause != CauseDenied {
			t.Fatalf("pause until %s, %q", until, cause)
		}
		s.reset()
		enter(t, q, a, Paused)
		if _, err := q.OpenWindow(a.Key, a.Account, a.Profile, ByPortal, ahead); !errors.Is(err, ErrPaused) {
			t.Errorf("a window during the pause: %v", err)
		}
		if got := s.lines(); len(got) != 0 {
			t.Errorf("events during the pause: %q", got)
		}
		time.Sleep(defaults.Pause)
		openWindow(t, q, a)
		enter(t, q, a, Approved)
		q.Close()
	})
}

// TestWindow_Close: the end of the core closes the windows and lets nobody
// in.
func TestWindow_Close(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		q, s := newQueue(defaults)
		a := askOf("kate")
		openWindow(t, q, a)
		s.reset()
		q.Close()
		enter(t, q, a, Canceled)
		if _, err := q.OpenWindow(a.Key, a.Account, a.Profile, ByPortal, ahead); err == nil {
			t.Error("a window opened after the end")
		}
		time.Sleep(time.Hour)
		synctest.Wait()
		if got := s.lines(); len(got) != 0 {
			t.Errorf("events %q", got)
		}
	})
}

// TestWindow_Channel: a window lets the account in only while the
// application still takes the answers of the channel it was opened from
// and the person may use it (TESTING 350).
func TestWindow_Channel(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		q, _ := newQueue(defaults)
		a := askOf("kate")
		a.By = []string{ByPortal, ByAPI + "messenger"}
		if _, err := q.OpenWindow(a.Key, a.Account, a.Profile, ByAPI+"messenger", ahead); err != nil {
			t.Fatal(err)
		}
		enter(t, q, a, Approved)
		a.By = []string{ByPortal}
		enter(t, q, a, WindowClosed)
		a.By = nil
		enter(t, q, a, WindowClosed)
		if err := q.CloseWindow(a.Key, a.Profile); err != nil {
			t.Errorf("the person closes it: %v", err)
		}
	})
}
