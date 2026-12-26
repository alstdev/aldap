package listener

import (
	"context"
	"crypto/sha256"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

// loginHandler opens "app" as the technical login and anything else as a
// person; a bind waits for gate when it is set.
type loginHandler struct {
	fakeHandler
	started, gate chan struct{}
}

func (h *loginHandler) Bind(ctx context.Context, c *Conn, name string, password []byte) Result {
	if h.gate != nil {
		close(h.started)
		<-h.gate
	}
	if name != "app" {
		return h.fakeHandler.Bind(ctx, c, name, password)
	}
	c.SetBound(Bound{Kind: BindClient, Name: name})
	return Success
}

// TestStage38f_TechnicalLoginChanges: a connection opened with a technical
// login ends with a notice once the login is another one; the connection of
// a person, one without a bind and one opened with the login in force stay.
func TestStage38f_TechnicalLoginChanges(t *testing.T) {
	was, now := sha256.Sum256([]byte("was")), sha256.Sum256([]byte("now"))
	config := func(ts *testServer, h Handler, login [sha256.Size]byte) Config {
		cfg := Config{Profile: "p", Transport: TransportLDAP, Handler: h, ClientLogin: login}
		if ts != nil {
			cfg.Events = ts.ev
		}
		return cfg
	}
	for name, tt := range map[string]struct {
		bind string
		next [sha256.Size]byte
		ends bool
	}{
		"technical login, replaced":  {bind: "app", next: now, ends: true},
		"technical login, taken out": {bind: "app", next: [sha256.Size]byte{}, ends: true},
		"technical login, the same":  {bind: "app", next: was},
		"person":                     {bind: "ok", next: now},
		"no bind":                    {next: now},
	} {
		t.Run(name, func(t *testing.T) {
			h := &loginHandler{}
			ts := start(t, config(nil, h, was))
			conn, rd := rawConn(t, ts.addr)
			if tt.bind != "" {
				if _, err := conn.Write(bindPacket(1, 3, tt.bind, "pw")); err != nil {
					t.Fatal(err)
				}
				readUntil(t, rd, ldap.ApplicationBindResponse)
			} else {
				waitFor(t, func() bool { return ts.ConnCount() == 1 })
			}
			if _, err := ts.Reconfigure(config(ts, h, tt.next)); err != nil {
				t.Fatal(err)
			}
			if tt.ends {
				m := readRaw(t, rd)
				if m.ID != 0 || resultCode(t, m) != ldap.LDAPResultUnavailable || diagnostic(t, m) != reasonLogin {
					t.Errorf("notice = %+v", m)
				}
				if err := closed(rd); err != nil {
					t.Error(err)
				}
				return
			}
			if _, err := conn.Write(searchPacket(2)); err != nil {
				t.Fatal(err)
			}
			readUntil(t, rd, ldap.ApplicationSearchResultDone)
			// A bind under the configuration in force holds with it.
			if _, err := conn.Write(bindPacket(3, 3, "app", "pw")); err != nil {
				t.Fatal(err)
			}
			readUntil(t, rd, ldap.ApplicationBindResponse)
			if _, err := conn.Write(searchPacket(4)); err != nil {
				t.Fatal(err)
			}
			readUntil(t, rd, ldap.ApplicationSearchResultDone)
			if got := searchCount(&h.fakeHandler); got != 2 {
				t.Errorf("%d searches", got)
			}
		})
	}
}

// TestStage38f_TechnicalLoginChangesDuringBind: a bind checked against the
// former login while the configuration changed opens nothing.
func TestStage38f_TechnicalLoginChangesDuringBind(t *testing.T) {
	h := &loginHandler{started: make(chan struct{}), gate: make(chan struct{})}
	ts := start(t, Config{Profile: "p", Handler: h, ClientLogin: sha256.Sum256([]byte("was"))})
	conn, rd := rawConn(t, ts.addr)
	if _, err := conn.Write(bindPacket(1, 3, "app", "pw")); err != nil {
		t.Fatal(err)
	}
	<-h.started
	next := &loginHandler{}
	if _, err := ts.Reconfigure(Config{Profile: "p", Transport: TransportLDAP, Handler: next, Events: ts.ev, ClientLogin: sha256.Sum256([]byte("now"))}); err != nil {
		t.Fatal(err)
	}
	close(h.gate)
	readUntil(t, rd, ldap.ApplicationBindResponse)
	if _, err := conn.Write(searchPacket(2)); err != nil {
		t.Fatal(err)
	}
	if m := readRaw(t, rd); m.ID != 0 || diagnostic(t, m) != reasonLogin {
		t.Errorf("the search is answered with %+v", m)
	}
	if n := searchCount(&next.fakeHandler) + searchCount(&h.fakeHandler); n != 0 {
		t.Errorf("%d searches served", n)
	}
}
