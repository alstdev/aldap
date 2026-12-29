package upstream

import (
	"context"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/ldapfilter"
)

// slowServer makes a fake server take its time on the clock now.
type slowServer struct {
	clock              atomic.Int64
	dial, bind, search time.Duration
}

func (s *slowServer) spend(d time.Duration) { s.clock.Add(int64(d)) }

func (s *slowServer) now() time.Time { return time.Unix(0, s.clock.Load()) }

type slowConn struct {
	ldapConn
	s *slowServer
}

func (c slowConn) Bind(name, password string) error {
	c.s.spend(c.s.bind)
	return c.ldapConn.Bind(name, password)
}

func (c slowConn) Search(r *ldap.SearchRequest) (*ldap.SearchResult, error) {
	c.s.spend(c.s.search)
	return c.ldapConn.Search(r)
}

// TestRequestTime: the time of one request of a bind is that of the binds of
// people, known from the first health check without the connection it opens,
// not moved by a long search and kept over a reload (N121).
func TestRequestTime(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, kind := range []string{"rootdse", "bind", "search"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			s := &slowServer{dial: 100 * time.Millisecond, bind: 20 * time.Millisecond, search: 10 * time.Millisecond}
			fs := newFakeServer(1)
			times := &Times{}
			open := func(name string) *Upstream {
				cfg := testConfig("ldap://a")
				cfg.HealthCheck = kind
				u, err := New(name, cfg, "svc-pw", Options{Logger: slog.New(slog.DiscardHandler), Now: s.now, Times: times,
					dial: func(context.Context, ServerURL) (ldapConn, error) {
						s.spend(s.dial)
						return slowConn{&fakeConn{srv: fs}, s}, nil
					}})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(u.Close)
				return u
			}
			u := open("ad")
			if got := u.RequestTime(); got != 0 {
				t.Fatalf("%s before any request", got)
			}
			u.healthCheck(ctx, u.servers[0])
			if got := u.RequestTime(); got != s.bind {
				t.Fatalf("%s after a health check, want %s", got, s.bind)
			}
			s.bind = 30 * time.Millisecond
			for range 40 {
				_ = u.UserBind(ctx, "cn=user,dc=x", "a wrong one")
			}
			s.search = 5 * time.Second
			for range 40 {
				if _, err := u.Search(ctx, SearchRequest{Base: "dc=x", Scope: ScopeSub, Filter: ldapfilter.True()}); err != nil {
					t.Fatal(err)
				}
			}
			u.healthCheck(ctx, u.servers[0])
			if got := u.RequestTime(); got != s.bind {
				t.Errorf("%s after the binds of people and long searches, want %s", got, s.bind)
			}
			if got := open("ad").RequestTime(); got != s.bind {
				t.Errorf("%s after a reload, want %s", got, s.bind)
			}
			// The searches for the names count too, and neither kind hides the
			// other, however many there are of it.
			lookup := func(took time.Duration) {
				s.search = took
				for range 2 * latencyWindow {
					if _, err := u.Search(ctx, SearchRequest{Base: "dc=x", Scope: ScopeSub, Filter: ldapfilter.True(), OfBind: true}); err != nil {
						t.Fatal(err)
					}
				}
			}
			lookup(5 * time.Millisecond)
			if got := u.RequestTime(); got != s.bind {
				t.Errorf("%s after many names nobody has, want %s", got, s.bind)
			}
			lookup(40 * time.Millisecond)
			if got := u.RequestTime(); got != s.search {
				t.Errorf("%s with searches slower than the checks of passwords, want %s", got, s.search)
			}
			if got := open("another").RequestTime(); got != 0 {
				t.Errorf("another directory takes the time of this one: %s", got)
			}
		})
	}
}
