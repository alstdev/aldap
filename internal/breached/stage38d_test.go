package breached

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

// etagServer answers the whole list, or 304 to a conditional request.
type etagServer struct {
	*tlsServer
	list      string
	confirmed atomic.Int32
	down      atomic.Bool
}

func newETagServer(t *testing.T) *etagServer {
	t.Helper()
	s := &etagServer{list: strings.Repeat("some-breached-password-0001\nanother-breached-one-0002\nthird-breached-word-0003\n", 100)}
	s.tlsServer = newTLSServer(t, func(w http.ResponseWriter, r *http.Request) {
		if s.down.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		if r.Header.Get("If-None-Match") == `"v1"` {
			s.confirmed.Add(1)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_, _ = io.WriteString(w, s.list)
	})
	return s
}

func (e *env) again(t *testing.T) {
	t.Helper()
	e.u.UpdateNow()
	e.u.runDue(context.Background())
}

// TestStage38d_DamagedCopyNotConfirmed (N17): the server confirms the list
// it sent, not what is left of it on the disk: a copy that was cut or
// changed is downloaded again whole.
func TestStage38d_DamagedCopyNotConfirmed(t *testing.T) {
	t.Parallel()
	for name, damage := range map[string]func(list string) string{
		"cut":     func(list string) string { return list[:28] },
		"changed": func(list string) string { return strings.Replace(list, "0001", "0009", 1) },
		"longer":  func(list string) string { return list + "one-more-line-0004\n" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := newETagServer(t)
			e := newEnv(t, ClientOptions{CAFile: srv.caFile, AllowPrivate: true}, "")
			e.run(t, with(srv.link("/l.txt")))
			e.again(t)
			if n := srv.confirmed.Load(); n != 1 {
				t.Fatalf("an intact copy: %d answers without the list, want 1", n)
			}
			p := e.u.Copies()[0].Path
			if err := os.WriteFile(p, []byte(damage(srv.list)), 0o600); err != nil {
				t.Fatal(err)
			}
			e.again(t)
			raw, err := os.ReadFile(p)
			if err != nil || string(raw) != srv.list {
				t.Errorf("the copy has %d bytes of %d after «download now»: %v", len(raw), len(srv.list), err)
			}
			if r := e.last(t); r.Reason != "" || r.NotModified {
				t.Errorf("result %+v", r)
			}
		})
	}
}

// TestStage38d_CopyRead (N17): reading tells a copy that is not what was
// downloaded and still gives what is left of it; one without a known sum is
// asked for again whole.
func TestStage38d_CopyRead(t *testing.T) {
	t.Parallel()
	srv := newETagServer(t)
	e := newEnv(t, ClientOptions{CAFile: srv.caFile, AllowPrivate: true}, "")
	e.run(t, with(srv.link("/l.txt")))
	c := e.u.Copies()[0]
	if l, err := c.Read(0); err != nil || l.Len() != 3 {
		t.Fatalf("an intact copy: %v", err)
	}
	if l, err := c.Read(1); err != nil || l.Len() != 1 {
		t.Fatalf("an intact copy within a limit: %v", err)
	}
	if err := os.Truncate(c.Path, 28); err != nil {
		t.Fatal(err)
	}
	c = e.u.Copies()[0]
	l, err := c.Read(0)
	if !errors.Is(err, ErrChanged) || l.Len() != 1 || !l.Contains([]byte("some-breached-password-0001")) {
		t.Fatalf("a cut copy: %v", err)
	}
	// The server is down: what is left stays, and it is told once.
	srv.down.Store(true)
	e.u.Damaged(c.ID)
	e.u.Damaged(c.ID)
	if r := e.last(t); r.Reason != ReasonDamaged {
		t.Errorf("result %+v", r)
	}
	e.again(t)
	if r := e.last(t); r.Reason != ReasonStatus {
		t.Errorf("result %+v", r)
	}
	c = e.u.Copies()[0]
	if l, err := c.Read(0); err != nil || l.Len() != 1 {
		t.Errorf("a copy known as damaged: %v", err)
	}
	srv.down.Store(false)
	e.again(t)
	if n := srv.confirmed.Load(); n != 0 {
		t.Errorf("%d conditional requests for a damaged copy", n)
	}
	c = e.u.Copies()[0]
	if l, err := c.Read(0); err != nil || l.Len() != 3 {
		t.Errorf("after the download: %v", err)
	}
	// A copy of an earlier version has no sum.
	id := ID(srv.link("/l.txt"))
	m := e.u.readMeta(id)
	if m.Sum == "" || m.Size != int64(len(srv.list)) {
		t.Fatalf("meta %+v", m)
	}
	m.Sum = ""
	if err := e.u.writeMeta(id, m); err != nil {
		t.Fatal(err)
	}
	e2 := newEnv(t, ClientOptions{CAFile: srv.caFile, AllowPrivate: true}, e.dir)
	e2.u.Configure(with(srv.link("/l.txt")))
	if c := e2.u.Copies()[0]; c.WantSum != "" || c.WantSize != m.Size {
		t.Errorf("copy %+v", c)
	}
	e2.again(t)
	if n := srv.confirmed.Load(); n != 0 || e2.u.readMeta(id).Sum == "" {
		t.Errorf("without a sum: %d conditional requests", n)
	}
}
