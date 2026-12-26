package migrate

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/ldapfilter"
	"aldap/internal/testdir"
	"aldap/internal/upstream"
	"aldap/internal/vault"
)

// keeper is the vault of a capture: it keeps the passwords it is given.
type keeper struct {
	mu   sync.Mutex
	kept map[string]string
	has  map[string]bool
}

func (k *keeper) CapturePassword(_ context.Context, a vault.Account, password []byte) (bool, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.has[a.Key] {
		return false, vault.ErrHasPassword
	}
	k.kept[a.Key] = string(password)
	return len(password) < 16, nil
}

// TestCapture covers TESTING 122 and 124 on the side of the server: a
// password the server accepts for the entry the user was moved from is
// kept and reported; a wrong one keeps nothing; after the period, for a
// user that was not moved, an entry the server lost or one outside its
// base the server is not asked.
func TestCapture(t *testing.T) {
	dc, up, m := sourceServer(t)
	f := newFixture(t)
	f.use(sourceOf(t, up, m))
	f.applyLDAP(t)
	f.ev.take()
	alice := f.users(t)["alice.adams"]
	users, _ := m.Filters()
	uf, err := ldapfilter.Parse(users)
	if err != nil {
		t.Fatal(err)
	}
	k := &keeper{kept: map[string]string{}, has: map[string]bool{}}
	until := f.now.Add(time.Hour)
	c := &Capture{Server: up, Kind: "ad", BaseDN: srcBase, Users: uf, Until: func() time.Time { return until }, SourceOf: f.d.SourceOf,
		Vault: k, Events: f.ev, Now: func() time.Time { return f.now }}
	acct := vault.Account{Key: "k-" + alice.ID, Name: "alice.adams"}
	ctx := context.Background()
	if !c.Running() || !c.Applies(alice.ID) {
		t.Fatal("the capture does not apply to a moved user in the period")
	}
	dc.ResetCalls()

	var be *upstream.BindError
	if _, err := c.Check(ctx, alice.ID, acct, []byte("not-the-password"), CaptureViaLDAP, "app"); !errors.As(err, &be) {
		t.Fatalf("a wrong password: %v", err)
	}
	if len(k.kept) != 0 || len(f.ev.take()) != 0 {
		t.Fatal("a wrong password is kept or reported")
	}
	must, err := c.Check(ctx, alice.ID, acct, []byte("alice.adams-pass"), CaptureViaWeb, "")
	if err != nil || must || k.kept[acct.Key] != "alice.adams-pass" {
		t.Fatalf("the password of the server: must %v, %v, kept %v", must, err, k.kept)
	}
	evs := f.ev.take()
	schematest.CheckEvents(t, evs...)
	if len(evs) != 1 || evs[0].Event != events.PasswordCaptured || evs[0].Level != events.LevelMedium || evs[0].Account != "alice.adams" || evs[0].Data["via"] != CaptureViaWeb {
		t.Fatalf("events: %+v", evs)
	}
	if calls := dc.Calls(); calls.Others != 0 || calls.UserBinds() != 2 {
		t.Errorf("requests to the server: %+v (two user binds, no write)", calls)
	}

	k.has[acct.Key] = true
	if _, err := c.Check(ctx, alice.ID, acct, []byte("alice.adams-pass"), CaptureViaLDAP, "app"); !errors.Is(err, vault.ErrHasPassword) {
		t.Errorf("a password set meanwhile: %v", err)
	}

	// The entry is not under the base, or the server has no such entry.
	out := *c
	out.BaseDN = "OU=Elsewhere," + srcBase
	if _, err := out.Check(ctx, alice.ID, acct, []byte("alice.adams-pass"), CaptureViaLDAP, "app"); !errors.Is(err, ErrNotInSource) {
		t.Errorf("an entry outside the base: %v", err)
	}
	gone := *c
	gone.SourceOf = func(string) string { return "01234567-89ab-cdef-0123-456789abcdef" }
	if _, err := gone.Check(ctx, alice.ID, acct, []byte("alice.adams-pass"), CaptureViaLDAP, "app"); !errors.Is(err, ErrNotInSource) {
		t.Errorf("an entry the server lost: %v", err)
	}
	bad := *c
	bad.SourceOf = func(string) string { return "not-a-guid>,dc=x" }
	if _, err := bad.Check(ctx, alice.ID, acct, []byte("alice.adams-pass"), CaptureViaLDAP, "app"); !errors.Is(err, ErrNotInSource) {
		t.Errorf("a source identifier that is not a GUID: %v", err)
	}

	// Not moved, or after the period: nothing is asked.
	n := dc.Calls()
	if c.Applies("no-such-user") || c.Applies("") {
		t.Error("the capture applies to a user that was not moved")
	}
	until = f.now
	if c.Applies(alice.ID) {
		t.Error("the capture applies after the period")
	}
	if _, err := c.Check(ctx, alice.ID, acct, []byte("alice.adams-pass"), CaptureViaLDAP, "app"); !errors.Is(err, ErrNotInSource) {
		t.Errorf("after the period: %v", err)
	}
	if dc.Calls() != n {
		t.Error("the server was asked after the period")
	}
	var none *Capture
	if none.Running() {
		t.Error("no capture runs")
	}

	until = f.now.Add(time.Hour)
	dc.Kill()
	if _, err := c.Check(ctx, alice.ID, acct, []byte("alice.adams-pass"), CaptureViaLDAP, "app"); !errors.Is(err, upstream.ErrUnavailable) {
		t.Errorf("server down: %v", err)
	}
}

// TestCapture_Generic: a server other than AD finds the entry by
// entryUUID.
func TestCapture_Generic(t *testing.T) {
	const id = "5f0c6a1e-8d47-4f1b-9a52-0e3d7c2b9a10"
	dc, up, m := sourceServer(t)
	if err := dc.Dir.Upsert(&testdir.Entry{DN: "uid=gen,OU=Office," + srcBase, Attrs: []testdir.Attribute{
		{Name: "objectClass", Values: []string{"top", "person", "inetOrgPerson"}}, {Name: "uid", Values: []string{"gen"}},
		{Name: "sn", Values: []string{"Gen"}}, {Name: "entryUUID", Values: []string{id}}, {Name: "userPassword", Values: []string{"gen-pass"}},
	}}); err != nil {
		t.Fatal(err)
	}
	m.Kind = "generic"
	users, _ := m.Filters()
	uf, err := ldapfilter.Parse(users)
	if err != nil {
		t.Fatal(err)
	}
	k := &keeper{kept: map[string]string{}, has: map[string]bool{}}
	c := &Capture{Server: up, Kind: "generic", BaseDN: srcBase, Users: uf, Until: func() time.Time { return time.Now().Add(time.Hour) },
		SourceOf: func(string) string { return id }, Vault: k}
	if _, err := c.Check(context.Background(), "local-id", vault.Account{Key: "k", Name: "gen"}, []byte("gen-pass"), CaptureViaLDAP, "app"); err != nil {
		t.Fatalf("generic: %v", err)
	}
	if k.kept["k"] != "gen-pass" {
		t.Errorf("kept: %v", k.kept)
	}
	c.SourceOf = func(string) string { return "bad\x01id" }
	if _, err := c.Check(context.Background(), "local-id", vault.Account{Key: "k2", Name: "gen"}, []byte("gen-pass"), CaptureViaLDAP, "app"); !errors.Is(err, ErrNotInSource) {
		t.Errorf("an identifier that is not printable: %v", err)
	}
}

// TestGUIDForm: the source identifier of AD is written and read back.
func TestGUIDForm(t *testing.T) {
	raw := []byte{0x2f, 0xf5, 0x09, 0x8e, 0xc7, 0xe8, 0x51, 0xcf, 0xa6, 0x23, 0x88, 0x92, 0x05, 0x91, 0x1a, 0xe3}
	s := guidString(raw)
	if !guidForm(s) || s != "8e09f52f-e8c7-cf51-a623-889205911ae3" {
		t.Fatalf("guidString = %q", s)
	}
	for _, bad := range []string{"", "8e09f52f-e8c7-cf51-a623-889205911ae", "8e09f52fxe8c7-cf51-a623-889205911ae3", "8e09f52f-e8c7-cf51-a623-889205911aeg"} {
		if guidForm(bad) {
			t.Errorf("%q is a GUID", bad)
		}
	}
}
