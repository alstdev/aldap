package vdir

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/listener"
	"aldap/internal/upstream"
)

const aliceUp = "CN=Alice Adams,OU=Office,DC=test,DC=aldap"

// fakeBlocks blocks upstream DNs (case-insensitive) and records the
// objectGUID it was asked about.
type fakeBlocks struct {
	// unread: a block may be of anybody.
	unread bool
	mu     sync.Mutex
	dns    map[string]bool
	guids  map[string]string // lower DN → guid seen
	keys   map[string]bool   // account keys of blocked accounts keyed by id_attribute
	any    bool
}

func newFakeBlocks(dns ...string) *fakeBlocks {
	b := &fakeBlocks{dns: map[string]bool{}, guids: map[string]string{}, keys: map[string]bool{}, any: true}
	for _, dn := range dns {
		b.dns[strings.ToLower(dn)] = true
	}
	return b
}

func (b *fakeBlocks) Blocked(guid, dn string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.guids[strings.ToLower(dn)] = guid
	return b.dns[strings.ToLower(dn)]
}

// BlockedAccount matches an account keyed by id_attribute by its keys, the
// present and the former one (keys), and any other as Blocked.
func (b *fakeBlocks) Unread() bool { return b.unread }

func (b *fakeBlocks) BlockedAccount(a *dirstate.Account) bool {
	if a.ID == "" {
		return b.Blocked(a.GUID, a.DN)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.keys[a.Key()] || a.PrevKey != "" && b.keys[a.PrevKey]
}

func (b *fakeBlocks) Any() bool { return b.any }

func (b *fakeBlocks) guid(dn string) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.guids[strings.ToLower(dn)]
}

type storeState bool

func (s storeState) Locked() bool { return bool(s) }

// userBinds counts the binds the test directory saw, without the service
// account's.
func (f *fixture) userBinds() int64 {
	c := f.dc.Calls()
	return c.Binds - c.ServiceBinds
}

func TestBlocks_Bind(t *testing.T) {
	f := newFixture(t, nil)
	bl := newFakeBlocks(aliceUp)
	f.d.o.Blocks = bl
	ctx := context.Background()
	for _, name := range []string{"alice.adams@test.aldap", `TEST\alice.adams`, "alice.adams", "cn=alice.adams," + usersDN} {
		before := f.userBinds()
		res := f.d.Bind(ctx, &listener.Conn{}, name, []byte("alice.adams-pass"))
		if res.Code != ldap.LDAPResultInvalidCredentials || res.Diagnostic != "" {
			t.Fatalf("%s: %v", name, res)
		}
		if ev := f.ev.last(events.BindFail); ev == nil || ev.Reason != string(upstream.ReasonBlockedLocal) {
			t.Fatalf("%s: event %+v", name, ev)
		}
		if f.userBinds() != before {
			t.Fatalf("%s: the password reached the upstream", name)
		}
	}
	if bl.guid(aliceUp) == "" {
		t.Fatal("objectGUID not fetched for the block check")
	}
	for _, name := range []string{"bob.brown@test.aldap", `TEST\bob.brown`, "bob.brown", "cn=bob.brown," + usersDN} {
		if res := f.d.Bind(ctx, &listener.Conn{}, name, []byte("bob.brown-pass")); res.Code != 0 {
			t.Fatalf("%s: %v", name, res)
		}
	}
	// With blocks in force a UPN is pinned to the account checked.
	c := &listener.Conn{}
	if res := f.d.Bind(ctx, c, "bob.brown@test.aldap", []byte("bob.brown-pass")); res.Code != 0 || c.Bound().UpstreamDN == "" {
		t.Fatalf("upn not pinned: %v %+v", res, c.Bound())
	}
	// A UPN that resolves to no account is refused before the upstream.
	before := f.userBinds()
	if res := f.d.Bind(ctx, &listener.Conn{}, "nobody@test.aldap", []byte("x")); res.Code != ldap.LDAPResultInvalidCredentials ||
		f.ev.last(events.BindFail).Reason != string(upstream.ReasonUnknownAccount) || f.userBinds() != before {
		t.Fatalf("unresolved upn: %v", res)
	}
	// Lifted: alice binds again.
	bl.mu.Lock()
	bl.dns = map[string]bool{}
	bl.mu.Unlock()
	if res := f.d.Bind(ctx, &listener.Conn{}, "alice.adams@test.aldap", []byte("alice.adams-pass")); res.Code != 0 {
		t.Fatalf("after unblock: %v", res)
	}
}

func TestBlocks_UPNLookupError(t *testing.T) {
	up := &fakeUp{searchErr: upstream.ErrUnavailable}
	d, ev := fakeDirectory(t, up, openBind)
	d.o.Blocks = newFakeBlocks()
	res := d.Bind(context.Background(), &listener.Conn{}, "alice@test.aldap", []byte("x"))
	if res.Code != ldap.LDAPResultUnavailable || ev.last(events.BindFail).Reason != string(upstream.ReasonUpstreamError) || len(up.binds) != 0 {
		t.Fatalf("lookup error: %v, binds %v", res, up.binds)
	}
	// Without blocks the UPN goes to the directory as before.
	d.o.Blocks = &fakeBlocks{}
	up.searchErr = nil
	if res := d.Bind(context.Background(), &listener.Conn{}, "alice@test.aldap", []byte("x")); res.Code != 0 || strings.Join(up.binds, ";") != "alice@test.aldap" {
		t.Fatalf("no blocks: %v, binds %v", res, up.binds)
	}
}

func TestBlocks_Search(t *testing.T) {
	groups := func(p *config.Profile) {
		p.Groups = map[string]config.Group{
			"all":   {ObjectClass: "groupOfNames"},
			"posix": {ObjectClass: "posixGroup", GIDNumber: 5000},
		}
	}
	f := newFixture(t, groups)
	f.d.o.Blocks = newFakeBlocks(aliceUp)
	res, es := f.search(t, usersDN, listener.ScopeSub, "(objectClass=*)", "uid")
	if res.Code != 0 || len(es) == 0 {
		t.Fatalf("search: %v %d", res, len(es))
	}
	for _, e := range es {
		if strings.Contains(strings.ToLower(e.DN), "alice") {
			t.Fatalf("blocked account listed: %s", e.DN)
		}
	}
	if _, es := f.search(t, "cn=alice.adams,"+usersDN, listener.ScopeBase, "(objectClass=*)"); len(es) != 0 {
		t.Fatalf("blocked account found by DN: %v", dns(es))
	}
	_, gs := f.search(t, vb, listener.ScopeSub, "(|(cn=all)(cn=posix))", "member", "memberUid")
	if len(gs) != 2 {
		t.Fatalf("groups = %v", dns(gs))
	}
	for _, g := range gs {
		vals := append(attr(g, "member"), attr(g, "memberUid")...)
		if len(attr(g, "member")) == 0 {
			t.Fatalf("%s has no members", g.DN)
		}
		for _, v := range vals {
			if strings.Contains(strings.ToLower(v), "alice") {
				t.Fatalf("%s lists the blocked account: %v", g.DN, vals)
			}
		}
	}
	if _, gs := f.search(t, vb, listener.ScopeSub, "(member=cn=alice.adams,"+usersDN+")", "cn"); len(gs) != 0 {
		t.Fatalf("group found by blocked member: %v", dns(gs))
	}

	// Without blocks alice is back.
	f.d.o.Blocks = &fakeBlocks{}
	if _, es := f.search(t, "cn=alice.adams,"+usersDN, listener.ScopeBase, "(objectClass=*)"); len(es) != 1 {
		t.Fatalf("unblocked account missing: %v", dns(es))
	}
}

func TestBlocks_Replica(t *testing.T) {
	f := newFixture(t, nil)
	data, n, err := f.d.SyncReplica(context.Background())
	if err != nil || n == 0 {
		t.Fatalf("sync: %v %d", err, n)
	}
	f.d.o.Replica = staticReplica{data: data}
	f.d.o.Blocks = newFakeBlocks(aliceUp)
	_, es := f.search(t, usersDN, listener.ScopeSub, "(objectClass=*)", "uid")
	if len(es) != n-1 {
		t.Fatalf("replica entries = %d, want %d", len(es), n-1)
	}
	for _, e := range es {
		if strings.Contains(strings.ToLower(e.DN), "alice") {
			t.Fatalf("blocked account listed: %s", e.DN)
		}
	}
}

func TestBlocks_LocalAuth(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, func(p *config.Profile) { p.Auth = "local" })
	before := f.dc.Calls()
	for _, name := range []string{"alice.adams@test.aldap", "nobody@test.aldap", "cn=alice.adams," + usersDN} {
		res := f.d.Bind(ctx, &listener.Conn{}, name, []byte("alice.adams-pass"))
		if res.Code != ldap.LDAPResultUnavailable || f.ev.last(events.BindFail).Reason != string(upstream.ReasonStoreLocked) {
			t.Fatalf("%s without store: %v", name, res)
		}
	}
	f.d.o.Store = storeState(true)
	if res := f.d.Bind(ctx, &listener.Conn{}, "alice.adams@test.aldap", []byte("alice.adams-pass")); res.Code != ldap.LDAPResultUnavailable {
		t.Fatalf("locked: %v", res)
	}
	if after := f.dc.Calls(); after.Binds != before.Binds || after.Searches != before.Searches {
		t.Fatal("a locked local profile reached the upstream")
	}
	// An open store without a copy of the directory: still no verdict.
	f.d.o.Store = storeState(false)
	f.d.o.Local = &LocalOptions{Passwords: &fakeLocal{}}
	f.d.o.Access = &AccessOptions{}
	if res := f.d.Bind(ctx, &listener.Conn{}, "alice.adams@test.aldap", []byte("alice.adams-pass")); res.Code != ldap.LDAPResultUnavailable {
		t.Fatalf("no copy: %v", res)
	}
	f.resync(t)
	binds := f.userBinds()
	res := f.d.Bind(ctx, &listener.Conn{}, "alice.adams@test.aldap", []byte("alice.adams-pass"))
	if res.Code != ldap.LDAPResultInvalidCredentials || f.ev.last(events.BindFail).Reason != string(upstream.ReasonNoLocalPassword) {
		t.Fatalf("unlocked: %v", res)
	}
	if f.userBinds() != binds {
		t.Fatal("a local profile sent the password to the upstream")
	}
	// The client bind of a local profile is ALDAP's own and still works.
	if res := f.d.Bind(ctx, &listener.Conn{}, clientDN, []byte(clientPW)); res.Code != 0 {
		t.Fatalf("client bind: %v", res)
	}
}
