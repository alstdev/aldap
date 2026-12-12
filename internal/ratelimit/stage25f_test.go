package ratelimit

import (
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// TestRekeyOrStay_Cases: a bind under another name of an auth = "local"
// account that is locked, or whose pair is cached, keeps its reservation
// under the presented key and is recorded there (SPEC §18.1, E-22);
// otherwise RekeyOrStay moves the bind like Rekey.
func TestRekeyOrStay_Cases(t *testing.T) {
	const ip = "192.0.2.7"
	t.Run("free account", func(t *testing.T) {
		l, p, _, _ := newTest(t, nil)
		h := l.HashPassword([]byte("pw"))
		if v := p.PreBind(ip, "a.adams", h); !v.Allowed {
			t.Fatal(v)
		}
		if v := p.RekeyOrStay(ip, "a.adams", "alice", h); !v.Allowed || v.Stay {
			t.Fatalf("free account: %+v", v)
		}
		p.PostBind(ip, "alice", h, false, "invalid_password", time.Millisecond)
		if _, n := p.Failures(ip, "alice"); n != 1 {
			t.Fatalf("failures under the account = %d", n)
		}
		if _, n := p.Failures(ip, "a.adams"); n != 0 {
			t.Fatalf("failures under the presented name = %d", n)
		}
	})
	t.Run("locked account", func(t *testing.T) {
		l, p, _, cl := newTest(t, nil)
		l.LockAccount("alice", cl.now().Add(time.Hour), SourceAPI)
		h := l.HashPassword([]byte("pw"))
		if v := p.PreBind(ip, "a.adams", h); !v.Allowed {
			t.Fatal(v)
		}
		v := p.RekeyOrStay(ip, "a.adams", "alice", h)
		if v.Allowed || !v.Stay || v.Reason != ReasonAccountLocked || v.Code != ldap.LDAPResultInvalidCredentials {
			t.Fatalf("locked account: %+v", v)
		}
		// The reservation is still under the presented key: the same pair
		// in flight is refused, and PostBind releases it.
		if w := p.PreBind(ip, "a.adams", h); w.Allowed || w.Reason != ReasonNegativeCache {
			t.Fatalf("same pair in flight: %+v", w)
		}
		p.PostBind(ip, "a.adams", h, false, "unknown_account", time.Millisecond)
		if ipN, n := p.Failures(ip, "a.adams"); ipN != 1 || n != 1 {
			t.Fatalf("counted %d under the address, %d under the presented name", ipN, n)
		}
		if w := p.PreBind(ip, "a.adams", h); w.Allowed || w.Reason != ReasonNegativeCache {
			t.Fatalf("repeat: %+v", w)
		}
		if w := p.PreBind(ip, "a.adams", l.HashPassword([]byte("other"))); !w.Allowed {
			t.Fatalf("another password after the release: %+v", w)
		}
	})
	t.Run("cached pair", func(t *testing.T) {
		l, p, _, _ := newTest(t, nil)
		h := l.HashPassword([]byte("pw"))
		if v := p.PreBind(ip, "alice", h); !v.Allowed {
			t.Fatal(v)
		}
		p.PostBind(ip, "alice", h, false, "invalid_password", time.Millisecond)
		if v := p.PreBind(ip, "a.adams", h); !v.Allowed {
			t.Fatal(v)
		}
		if v := p.RekeyOrStay(ip, "a.adams", "alice", h); !v.Stay || v.Reason != ReasonNegativeCache {
			t.Fatalf("cached pair: %+v", v)
		}
	})
	t.Run("same key", func(t *testing.T) {
		_, p, _, _ := newTest(t, nil)
		if v := p.RekeyOrStay(ip, "Alice", "alice", "h"); !v.Allowed {
			t.Fatalf("same key: %+v", v)
		}
	})
}
