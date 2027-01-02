package vdir

import (
	"testing"

	"aldap/internal/dirstate"
	"aldap/internal/identity"
	"aldap/internal/testdir"
	"aldap/internal/upstream"
)

// TestStage38f_InactivityOfShared: a lock for inactivity under the key of
// two people keeps both out, like a block.
func TestStage38f_InactivityOfShared(t *testing.T) {
	f, _ := localFixture(t)
	in := newFakeInactive()
	one, two := testdir.UUID("one"), testdir.UUID("two")
	in.lock(identity.UUIDKey(one), "")
	f.d.o.Inactive = in
	for id, want := range map[string]upstream.Reason{one: upstream.ReasonAccountInactive, two: ""} {
		a := dirstate.Account{DN: bobUp, ID: id}
		a.Share(true)
		if r := f.d.inactiveRefusal(&a); r != want {
			t.Errorf("%s: %q, want %q", id, r, want)
		}
	}
}

// TestStage38f_ShareKeys: an account that shares its key is in the copy
// without one: no bind finds it, only who looks for the holder of the key
// does. The copy in use stays as it is, and the marks go away again.
func TestStage38f_ShareKeys(t *testing.T) {
	for _, kind := range []string{"ad", "generic"} {
		t.Run(kind, func(t *testing.T) { shareKeys(t, kind) })
	}
}

func shareKeys(t *testing.T, kind string) {
	t.Helper()
	f := newFixture(t, nil)
	f.d.rules.Kind, f.d.o.Access = kind, &AccessOptions{}
	f.setAttr(t, bobUp, "uid", "bob.brown")
	data, n, err := f.d.SyncReplica(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	key := f.ownKey(t, bobUp)
	only := func(k string) bool { return k == key }
	none := func(string) bool { return false }
	if same, changed := ShareKeys(data, none); changed || same != data {
		t.Error("a copy without a common key was replaced")
	}
	marked, changed := ShareKeys(data, only)
	if !changed || len(ReplicaAccounts(marked)) != n {
		t.Fatalf("changed %v, accounts %d of %d", changed, len(ReplicaAccounts(marked)), n)
	}
	if a, ok := ReplicaAccount(data, key); !ok || a.Shared {
		t.Errorf("the copy in use: %+v %v", a, ok)
	}
	if a, ok := ReplicaAccount(marked, key); ok {
		t.Errorf("found by its key: %+v", a)
	}
	a, ok := ReplicaHolder(marked, key)
	if !ok || !a.Shared || !a.NoID || a.Key() != "" || a.OwnKey() != key {
		t.Errorf("the holder: %+v %v", a, ok)
	}
	if h, ok := ReplicaHolder(data, key); !ok || h.Shared {
		t.Errorf("the holder in the copy in use: %+v %v", h, ok)
	}
	rd := marked.(*replicaData)
	if len(rd.people.byName["bob.brown"]) != 0 || len(rd.byKey) != n-1 {
		t.Errorf("a bind finds it: %v, %d keys", rd.people.byName["bob.brown"], len(rd.byKey))
	}
	if list := ReplicaShared(marked); len(list) != 1 || list[0].DN != a.DN || len(ReplicaShared(data)) != 0 {
		t.Errorf("shared: %+v", list)
	}

	// On disk the mark stays; the guard counts a person whose key another
	// entry has now as one who loses access, and not once more afterwards.
	raw, err := f.d.EncodeReplica(marked)
	if err != nil {
		t.Fatal(err)
	}
	back, _, err := f.d.DecodeReplica(raw)
	if err != nil || len(ReplicaShared(back)) != 1 {
		t.Errorf("from disk: %+v, %v", ReplicaShared(back), err)
	}
	if d := GuardDiff(data, marked, f.d.now(), false); d.Lost != 1 {
		t.Errorf("the guard when the key is repeated: %+v", d)
	}
	if d := GuardDiff(marked, data, f.d.now(), false); d.Lost != 0 || d.Before != n-1 {
		t.Errorf("the guard afterwards: %+v", d)
	}
	if again, changed := ShareKeys(marked, only); changed || again != marked {
		t.Error("marked twice")
	}
	clean, changed := ShareKeys(marked, none)
	if b, ok := ReplicaAccount(clean, key); !changed || !ok || b.NoID || len(ReplicaShared(clean)) != 0 {
		t.Errorf("after the mark: %+v %v", b, ok)
	}
}
