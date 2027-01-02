package vdir

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/listener"
	"aldap/internal/upstream"
)

// cutDisabled is an upstream that cuts only the search of the disabled
// accounts (disabled_filter) at its size limit.
type cutDisabled struct{ Searcher }

func (s cutDisabled) Search(ctx context.Context, req upstream.SearchRequest) (*upstream.Result, error) {
	r, err := s.Searcher.Search(ctx, req)
	if !slices.Equal(req.Attrs, []string{"1.1"}) {
		return r, err
	}
	return cutAt(r, err, req, 0)
}

// TestStage38b_CutDisabledList: the list of the disabled accounts of a
// generic directory is complete or the sync fails, so nobody disabled
// signs in with a password of their own.
func TestStage38b_CutDisabledList(t *testing.T) {
	f := accessFixture(t, false)
	f.disabledFilter(t)
	f.setAttr(t, aliceUp, "nsAccountLock", "TRUE")
	if _, n, err := f.d.SyncReplica(context.Background()); err != nil || n == 0 {
		t.Fatalf("complete sync: %d, %v", n, err)
	}
	f.d.up = cutDisabled{f.d.up}
	if _, n, err := f.d.SyncReplica(context.Background()); !errors.Is(err, errTruncated) {
		t.Fatalf("a cut list of the disabled accounts gave a copy of %d accounts, err=%v; want errTruncated", n, err)
	}
}

// TestStage38b_DirectoryLockLikeUnknownName: in the transition period an
// account whose password no longer goes to the directory is refused as an
// unknown name is, after the same hash computations (SPEC §18.1).
func TestStage38b_DirectoryLockLikeUnknownName(t *testing.T) {
	f, fl := localFixture(t)
	fl.until = time.Now().Add(time.Hour)
	g := testGuard(t, f.ev, func(c *config.Ratelimit) {
		c.IP.MaxFailures, c.Account.MaxFailures, c.AccountTotal.MaxFailures = 1000, 1000, 1000
		c.NegativeCacheTTL = 0
	})
	g.SetDirectory(true, false)
	sl := &sleeps{}
	f.d.o.Guard, f.d.o.Sleep = g, sl.sleep
	for i := 0; !g.DirectoryLocked("bob.brown"); i++ {
		if i > 20 {
			t.Fatal("the directory lock was not set: the test proves nothing")
		}
		f.bindFrom("192.0.2."+string(rune('1'+i%9)), "bob.brown", "wrong-"+string(rune('a'+i)))
	}
	refused := func(ip, name string) (listener.Result, int) {
		fl.hashes()
		res, _, _ := f.bindFrom(ip, name, "wrong-zz")
		checks, dummies := fl.hashes()
		return res, checks + dummies
	}
	before := f.userBinds()
	locked, lockedHashes := refused("198.51.100.1", "bob.brown")
	unknown, unknownHashes := refused("198.51.100.2", "nobody.here")
	if locked.Code != ldap.LDAPResultInvalidCredentials || locked.Code != unknown.Code || locked.Diagnostic != unknown.Diagnostic {
		t.Errorf("locked %v, unknown name %v", locked, unknown)
	}
	if lockedHashes != unknownHashes || unknownHashes == 0 {
		t.Errorf("%d hashes for the locked account, %d for the unknown name", lockedHashes, unknownHashes)
	}
	if f.userBinds() != before {
		t.Error("the password reached the directory")
	}
}
