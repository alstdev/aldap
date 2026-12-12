package vdir

import (
	"testing"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/dirstate"
	"aldap/internal/upstream"
)

// genericKeys makes the fixture a kind = "generic" directory whose records
// are keyed by employeeNumber (scheme) and gives alice the names of such
// a directory and the value id.
func (f *fixture) genericKeys(t *testing.T, scheme *dirstate.KeyScheme, id ...string) {
	t.Helper()
	f.d.rules.Kind = "generic"
	f.d.o.Access.Keys = func() dirstate.KeyScheme { return *scheme }
	f.setAttr(t, aliceUp, "uid", "alice.adams")
	f.setAttr(t, aliceUp, "employeeNumber", id...)
	f.resync(t)
}

// TestStage25f_IDAttributeLocal is TESTING.md 156 for a profile with own
// passwords: the records are found under the key of id_attribute; a DN
// given again to another account does not take the password or the block
// of its former holder; an account without one value of the attribute is
// unknown; while the records move the bind is unavailable.
func TestStage25f_IDAttributeLocal(t *testing.T) {
	f, fl := localFixture(t)
	scheme := dirstate.KeyScheme{Attr: "employeeNumber"}
	f.genericKeys(t, &scheme, "E-1")
	key := f.key(t, "alice.adams")
	if key != dirstate.IDKey("E-1") {
		t.Fatalf("key = %s, want the key of employeeNumber", key)
	}
	fl.pw[key] = ownPW
	if res, _, _ := f.bindAs(t, "alice.adams@test.aldap", ownPW); res.Code != ldap.LDAPResultSuccess {
		t.Fatalf("own password under the key of the attribute: %v", res)
	}
	// The block of the account; its record names the DN too.
	b := newFakeBlocks(aliceUp)
	b.keys[key] = true
	f.d.o.Blocks = b
	if _, reason, _ := f.bindAs(t, "alice.adams@test.aldap", ownPW); reason != string(upstream.ReasonBlockedLocal) {
		t.Fatalf("blocked account: %q", reason)
	}

	// The DN now belongs to another account: neither the password nor the
	// block of the former holder applies.
	f.setAttr(t, aliceUp, "employeeNumber", "E-2")
	f.resync(t)
	if _, reason, _ := f.bindAs(t, "alice.adams@test.aldap", ownPW); reason != string(upstream.ReasonNoLocalPassword) {
		t.Fatalf("new holder of the DN: %q", reason)
	}

	// No value or several: unknown.
	for _, vals := range [][]string{{"E-2", "E-3"}, nil} {
		f.setAttr(t, aliceUp, "employeeNumber", vals...)
		f.resync(t)
		if res, reason, _ := f.bindAs(t, "alice.adams@test.aldap", ownPW); res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonUnknownAccount) {
			t.Fatalf("employeeNumber %v: %v %q", vals, res, reason)
		}
	}

	// While the records move to new keys, the bind is unavailable.
	f.setAttr(t, aliceUp, "employeeNumber", "E-1")
	f.resync(t)
	scheme = dirstate.KeyScheme{Attr: "employeeNumber", Moving: true}
	if res, reason, _ := f.bindAs(t, "alice.adams@test.aldap", ownPW); res.Code != ldap.LDAPResultUnavailable || reason != string(upstream.ReasonKeysMoving) {
		t.Fatalf("records moving: %v %q", res, reason)
	}
}

// TestStage25f_IDAttributeDirectoryBlocks: in a profile whose passwords
// the directory checks, an account keyed by id_attribute takes the ALDAP
// block of its key only, not one recorded for its DN (TESTING.md 156);
// without the scheme the DN still decides.
func TestStage25f_IDAttributeDirectoryBlocks(t *testing.T) {
	f := accessFixture(t, false)
	scheme := dirstate.KeyScheme{Attr: "employeeNumber"}
	f.genericKeys(t, &scheme, "E-2")
	b := newFakeBlocks(aliceUp) // the block of the former holder of the DN
	b.keys[dirstate.IDKey("E-1")] = true
	f.d.o.Blocks = b
	if res, reason, _ := f.bindAs(t, "alice.adams@test.aldap", "alice.adams-pass"); res.Code != ldap.LDAPResultSuccess {
		t.Fatalf("new holder of a blocked DN: %v %q", res, reason)
	}
	b.keys[dirstate.IDKey("E-2")] = true
	if _, reason, _ := f.bindAs(t, "alice.adams@test.aldap", "alice.adams-pass"); reason != string(upstream.ReasonBlockedLocal) {
		t.Fatalf("blocked by its key: %q", reason)
	}
	delete(b.keys, dirstate.IDKey("E-2"))
	scheme = dirstate.KeyScheme{}
	f.resync(t)
	if _, reason, _ := f.bindAs(t, "alice.adams@test.aldap", "alice.adams-pass"); reason != string(upstream.ReasonBlockedLocal) {
		t.Fatalf("blocked by DN without id_attribute: %q", reason)
	}
}
