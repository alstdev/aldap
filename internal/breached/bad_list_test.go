package breached

import (
	"context"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestUpdater_OtherFile: an answer that is no list, or that is only a part
// of one, does not replace the stored list, and the status says why.
func TestUpdater_OtherFile(t *testing.T) {
	const good = "a-long-breached-password-0001\nCorrect-Horse-Battery-1\nSummer-Holiday-2026!\n"
	const page = "<!DOCTYPE html>\n<html><head><title>Sign in to the network</title></head>\n<body>Please sign in</body></html>\n"
	type answer struct{ kind, body string }
	var now atomic.Value
	srv := newTLSServer(t, func(w http.ResponseWriter, _ *http.Request) {
		a, _ := now.Load().(answer)
		if a.kind != "" {
			w.Header().Set("Content-Type", a.kind)
		}
		_, _ = io.WriteString(w, a.body)
	})
	for _, c := range []struct {
		name   string
		answer answer
		reason string // "" = the new list is stored
	}{
		{"page", answer{"text/html; charset=utf-8", page}, ReasonFormat},
		{"page called text", answer{"text/plain", "\n  " + page}, ReasonFormat},
		{"xhtml", answer{"application/xhtml+xml", good}, ReasonFormat},
		{"xml", answer{"text/plain", `<?xml version="1.0"?>` + "\n<e/>\n"}, ReasonFormat},
		{"one line", answer{"", "x\n"}, ReasonShrunk},
		{"half", answer{"", "Correct-Horse-Battery-1\nSummer-Holiday-2026!\n"}, ""},
		{"longer than the look at it", answer{"", strings.Repeat("another-long-breached-password\n", 40)}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, ClientOptions{CAFile: srv.caFile, AllowPrivate: true}, "")
			now.Store(answer{"", good})
			e.run(t, with(srv.link("/l.txt")))
			now.Store(c.answer)
			e.u.UpdateNow()
			e.u.runDue(context.Background())
			want := good
			if c.reason == "" {
				want = c.answer.body
			}
			if raw, err := os.ReadFile(e.u.Copies()[0].Path); err != nil || string(raw) != want {
				t.Errorf("the stored list is %.40q (%v), want %.40q", raw, err, want)
			}
			if r, s := e.last(t), e.u.Status().Sources[0]; r.Reason != c.reason || s.Error != c.reason {
				t.Errorf("result %+v, status %+v", r, s)
			}
			if c.reason != "" { // tried again soon, not in a week
				if wait, _ := e.u.untilNext(); wait > RetryAfter {
					t.Errorf("the next download is in %s", wait)
				}
			}
			e.noLink(t)
		})
	}
	// Without a stored list there is nothing to compare with, and a link
	// deleted and added again begins anew.
	e := newEnv(t, ClientOptions{CAFile: srv.caFile, AllowPrivate: true}, "")
	now.Store(answer{"", good})
	e.run(t, with(srv.link("/l.txt")))
	now.Store(answer{"", "x\n"})
	e.u.Configure(week())
	e.run(t, with(srv.link("/l.txt")))
	if r := e.last(t); r.Reason != "" || r.Entries != 1 {
		t.Errorf("the link added again: %+v", r)
	}
}

// TestUpdater_DamagedCopy: a stored list that cannot be read is told once,
// downloaded again at once and whole, also when the server says that the
// list did not change.
func TestUpdater_DamagedCopy(t *testing.T) {
	srv := newTLSServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"v1"`)
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_, _ = io.WriteString(w, testList)
	})
	damaged := func(t *testing.T) (*env, string) {
		t.Helper()
		e := newEnv(t, ClientOptions{CAFile: srv.caFile, AllowPrivate: true}, "")
		e.run(t, with(srv.link("/l.txt")))
		p := e.u.Copies()[0].Path
		if err := os.WriteFile(p, []byte("damaged\x00\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return e, p
	}
	whole := func(t *testing.T, e *env, p string) {
		t.Helper()
		if _, err := checkFile(p, 0); err != nil {
			t.Errorf("the damaged copy stays: %v; last result %+v", err, e.last(t))
		}
		if s := e.u.Status().Sources[0]; s.Error != "" || s.LastSuccess == nil || s.Entries != 3 {
			t.Errorf("source = %+v", s)
		}
	}
	t.Run("asked for", func(t *testing.T) {
		e, p := damaged(t)
		e.u.UpdateNow()
		e.u.runDue(context.Background())
		whole(t, e, p)
	})
	t.Run("found at the start", func(t *testing.T) {
		old, p := damaged(t)
		e := newEnv(t, ClientOptions{CAFile: srv.caFile, AllowPrivate: true}, old.dir)
		e.u.Configure(with(srv.link("/l.txt")))
		id := e.u.Copies()[0].ID
		e.u.Damaged("another")
		e.u.Damaged(id)
		e.u.Damaged(id)
		e.u.SetUsed(nil)
		e.mu.Lock()
		results := append([]Result(nil), e.results...)
		e.mu.Unlock()
		if len(results) != 1 || results[0].Reason != ReasonDamaged || results[0].Host == "" {
			t.Errorf("results = %+v", results)
		}
		if s := e.u.Status().Sources[0]; s.Error != ReasonDamaged || s.LastSuccess != nil || s.Entries != 0 {
			t.Errorf("source = %+v", s)
		}
		// The last download was a moment ago: a disk that damages every
		// copy must not start one after the other.
		if wait, _ := e.u.untilNext(); wait > RetryAfter || wait < RetryAfter-time.Minute {
			t.Errorf("the next download is in %s", wait)
		}
		if got := Stale(old.dir, []string{srv.link("/l.txt")}, 168*time.Hour, time.Now()); len(got) != 1 {
			t.Errorf("the check of the configuration does not name it: %q", got)
		}
		e.u.o.Now = func() time.Time { return time.Now().Add(RetryAfter + time.Second) }
		if wait, _ := e.u.untilNext(); wait != 0 {
			t.Errorf("an hour later the next download is in %s", wait)
		}
		e.u.runDue(context.Background())
		whole(t, e, p)
	})
}
