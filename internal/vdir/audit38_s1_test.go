package vdir

// Tests of Stage 38b, finding S1-1: the entries of a directory copy and of a
// mock directory are shared by every connection, so evaluating a filter only
// reads them. The race detector of `make test` watches the parallel searches.

import (
	"context"
	"sync"
	"testing"

	"aldap/internal/config"
	"aldap/internal/ldapfilter"
	"aldap/internal/listener"
	"aldap/internal/upstream"
)

// parallel runs f in eight goroutines that start together.
func parallel(f func()) {
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			<-start
			f()
		})
	}
	close(start)
	wg.Wait()
}

// TestAudit38_S1_ConcurrentMemberOfFilter: searches with filters on every
// DN-syntax attribute run at the same time on a fresh copy, one read from
// the directory and one restored from the store, and each finds its people.
func TestAudit38_S1_ConcurrentMemberOfFilter(t *testing.T) {
	f, _ := ownFixture(t, func(p *config.Profile) { p.Limits.MaxFilterLen = 4096 })
	filter := "(&(objectClass=inetOrgPerson)(memberOf=cn=everyone," + groupsDN + ")(!(manager=cn=x,dc=y))(!(distinguishedName=cn=x,dc=y))(!(member=cn=x,dc=y)))"
	for round := range 100 {
		data, _, err := f.d.SyncReplica(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if round%2 == 1 {
			raw, err := f.d.EncodeReplica(data)
			if err != nil {
				t.Fatal(err)
			}
			if data, _, err = f.d.DecodeReplica(raw); err != nil {
				t.Fatal(err)
			}
		}
		f.d.o.Replica = staticReplica{data: data}
		var mu sync.Mutex
		found := map[int]int{}
		parallel(func() {
			col := &collector{}
			f.d.Search(context.Background(), boundZeroConn(), &listener.SearchRequest{Base: usersDN, Scope: listener.ScopeSub, Filter: filter, Attrs: []string{"uid"}}, col)
			mu.Lock()
			defer mu.Unlock()
			found[len(col.entries)]++
		})
		if len(found) != 1 || found[0] != 0 {
			t.Fatalf("round %d: entries found → searches = %v, want the same non-empty answer for all", round, found)
		}
	}
}

// TestAudit38_S1_ConcurrentMock: the same for the entries of a mock
// directory.
func TestAudit38_S1_ConcurrentMock(t *testing.T) {
	filter, err := ldapfilter.Parse("(&(memberOf=cn=staff,dc=x)(!(manager=cn=x,dc=y))(!(member=cn=x,dc=y)))")
	if err != nil {
		t.Fatal(err)
	}
	for range 100 {
		m := &Mock{base: "dc=x"}
		if err := m.add(map[string]any{"cn": "kim", "memberOf": "CN=Staff, dc=x"}); err != nil {
			t.Fatal(err)
		}
		parallel(func() {
			r, err := m.Search(context.Background(), upstream.SearchRequest{Base: "dc=x", Scope: upstream.ScopeSub, Filter: filter})
			if err != nil || len(r.Entries) != 1 {
				t.Errorf("search: %v, %+v", err, r)
			}
		})
	}
}
