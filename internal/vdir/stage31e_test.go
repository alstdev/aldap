package vdir

import (
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/ldapfilter"
	"aldap/internal/upstream"
)

// copyNames lists the account names of the current copy of the fixture.
func (f *fixture) copyNames(t *testing.T) map[string]bool {
	t.Helper()
	rd, err := f.d.replicaData()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, u := range rd.users {
		// The CN of the test directory is the name with a space: the proxy
		// mode keeps no service fields.
		cn := strings.TrimPrefix(strings.SplitN(u.up, ",", 2)[0], "CN=")
		out[strings.ToLower(strings.ReplaceAll(cn, " ", "."))] = true
	}
	return out
}

// TestReplica_LeavesOutDisabled covers TESTING.md 225 for the copy: in
// vault mode a profile whose filter would take disabled accounts still
// leaves them out of the copy, and so the accounts past their end;
// include_disabled keeps both with their state; the proxy mode and the
// clause of a generic directory follow.
func TestReplica_LeavesOutDisabled(t *testing.T) {
	end := strconv.FormatInt(dirstate.ToFileTime(time.Now().Add(-time.Hour)), 10)
	for _, tt := range []struct {
		name    string
		access  *AccessOptions
		carol   bool // disabled in the test directory
		expired bool // alice, past her end
	}{
		{"vault", &AccessOptions{}, false, false},
		{"vault_include_disabled", &AccessOptions{IncludeDisabled: true}, true, true},
		{"proxy", nil, true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, func(p *config.Profile) { p.Filter = allUsers })
			f.d.o.Access = tt.access
			f.setAttr(t, aliceUp, "accountExpires", end)
			f.resync(t)
			got := f.copyNames(t)
			if got["carol.clark"] != tt.carol || got["alice.adams"] != tt.expired || !got["bob.brown"] {
				t.Fatalf("copy: carol=%v alice=%v bob=%v", got["carol.clark"], got["alice.adams"], got["bob.brown"])
			}
		})
	}
	t.Run("generic", func(t *testing.T) {
		f := newFixture(t, func(p *config.Profile) { p.Filter = allUsers })
		f.d.o.Access = &AccessOptions{}
		f.disabledFilter(t)
		f.setAttr(t, aliceUp, "nsAccountLock", "TRUE")
		f.resync(t)
		rd, err := f.d.replicaData()
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range rd.users {
			if strings.EqualFold(u.up, aliceUp) {
				t.Fatal("an account the disabled_filter matches is in the copy")
			}
		}
	})
}

// TestReplica_DisabledClause: the clause of a sync of Active Directory is
// the bit of ACCOUNTDISABLE, AND-ed to the filter of the source.
func TestReplica_DisabledClause(t *testing.T) {
	f := newFixture(t, nil)
	if got := f.d.withoutDisabled(nil).String(); got != "(!(userAccountControl:1.2.840.113556.1.4.803:=2))" {
		t.Errorf("no source filter: %s", got)
	}
	src, err := ldapfilter.Parse("(department=Sales)")
	if err != nil {
		t.Fatal(err)
	}
	if got := f.d.withoutDisabled(src).String(); got != "(&(department=Sales)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))" {
		t.Errorf("with a source filter: %s", got)
	}
	f.d.rules.Kind = "generic"
	if f.d.withoutDisabled(nil) != nil {
		t.Error("generic without disabled_filter: a clause")
	}
}

// lostIndex is a fake of the accounts the core keeps out of the copy.
type lostIndex struct {
	mu    sync.Mutex
	names map[string]string
	keys  map[string]string
	asked []string
}

func (l *lostIndex) lost(key, name string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.asked = append(l.asked, key+"|"+name)
	if r, ok := l.keys[key]; ok && key != "" {
		return r
	}
	return l.names[strings.ToLower(name)]
}

// TestLost_BindReason covers TESTING.md 210 and 226 after SPEC §32.3: an
// account left out of the copy is refused as unknown, but one the core
// keeps with traces of activity is refused with the state the directory
// told, also with an own password; the password never reaches the
// directory.
func TestLost_BindReason(t *testing.T) {
	t.Run("own_password", func(t *testing.T) {
		f, fl := localFixture(t)
		fl.pw[f.key(t, "carol.clark")] = ownPW
		f.d.o.Access.IncludeDisabled = false
		f.resync(t)
		if f.copyNames(t)["carol.clark"] {
			t.Fatal("disabled carol in the copy")
		}
		if res, reason, reached := f.bindAs(t, "carol.clark", ownPW); res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonUnknownAccount) || reached {
			t.Fatalf("without a record: %v %q %v", res, reason, reached)
		}
		idx := &lostIndex{names: map[string]string{"carol.clark": dirstate.ReasonDisabled}}
		f.d.o.Access.Lost = idx.lost
		if res, reason, reached := f.bindAs(t, "carol.clark", ownPW); res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonDisabled) || reached {
			t.Fatalf("with a record: %v %q %v", res, reason, reached)
		}
		idx.names["carol.clark"] = dirstate.StateActive // out of the selection only
		if _, reason, _ := f.bindAs(t, "carol.clark", ownPW); reason != string(upstream.ReasonUnknownAccount) {
			t.Fatalf("out of the selection: %q", reason)
		}
	})
	t.Run("directory_password", func(t *testing.T) {
		f := accessFixture(t, false)
		f.d.o.Access.IncludeDisabled = false
		f.resync(t)
		idx := &lostIndex{names: map[string]string{"carol.clark": dirstate.ReasonExpired}}
		f.d.o.Access.Lost = idx.lost
		if res, reason, reached := f.bindAs(t, "carol.clark", "carol.clark-pass"); res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonExpired) || reached {
			t.Fatalf("out of the copy with a record: %v %q %v", res, reason, reached)
		}
	})
}

// TestLocal_ActivityMarked: a bind with the own password marks the
// activity of the account; a refused one does not.
func TestLocal_ActivityMarked(t *testing.T) {
	f, fl := localFixture(t)
	key := f.key(t, "alice.adams")
	fl.pw[key] = ownPW
	var mu sync.Mutex
	var marked []string
	f.d.o.Local.Activity = func(k string) {
		mu.Lock()
		marked = append(marked, k)
		mu.Unlock()
	}
	if res, _, _ := f.bindAs(t, "alice.adams", "wrong"+ownPW); res.Code == ldap.LDAPResultSuccess {
		t.Fatal("wrong password accepted")
	}
	if res, _, _ := f.bindAs(t, "alice.adams", ownPW); res.Code != ldap.LDAPResultSuccess {
		t.Fatalf("own password: %v", res)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(marked) != 1 || marked[0] != key {
		t.Fatalf("marked %v, want [%s]", marked, key)
	}
}
