package vault

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"aldap/internal/events"
	"aldap/internal/store"
	"aldap/internal/totp"
)

func newSecret(t *testing.T) []byte {
	t.Helper()
	s, err := totp.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// codeAt returns the code of the secret at the time of the fixture.
func (f *fixture) code(secret []byte) string {
	return totp.Code(secret, totp.Step(f.clk.now()))
}

func (f *fixture) enroll(t *testing.T, a Account) []byte {
	t.Helper()
	secret := newSecret(t)
	if err := f.v.EnrollTOTP(a, secret, f.code(secret), a.Name, OriginSelf); err != nil {
		t.Fatal(err)
	}
	return secret
}

func TestTOTP_Enroll(t *testing.T) {
	f := newFixture(t)
	if ok, err := f.v.TOTPEnrolled(alice.Key); ok || err != nil {
		t.Fatalf("before: %v %v", ok, err)
	}
	if _, err := f.v.CheckTOTP(alice.Key, "000000"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("code of an account without 2FA: %v", err)
	}
	secret := newSecret(t)
	// The secret is kept only once a code confirms it.
	wrong := "000000"
	if wrong == f.code(secret) {
		wrong = "000001"
	}
	for _, c := range []string{wrong, "", "12345", "1234567", "abcdef"} {
		if err := f.v.EnrollTOTP(alice, secret, c, alice.Name, OriginSelf); !errors.Is(err, ErrCode) {
			t.Fatalf("code %q: %v", c, err)
		}
	}
	if ok, _ := f.v.TOTPEnrolled(alice.Key); ok {
		t.Fatal("an unconfirmed secret was kept")
	}
	if len(f.ev.take()) != 0 {
		t.Fatal("event for an unconfirmed secret")
	}
	if err := f.v.EnrollTOTP(alice, secret[:10], f.code(secret), alice.Name, OriginSelf); err == nil {
		t.Fatal("short secret accepted")
	}
	if err := f.v.EnrollTOTP(Account{Name: "x"}, secret, f.code(secret), "x", OriginSelf); err == nil {
		t.Fatal("account without a key accepted")
	}
	code := f.code(secret)
	if err := f.v.EnrollTOTP(alice, secret, code, alice.Name, OriginSelf); err != nil {
		t.Fatal(err)
	}
	evs := f.ev.take()
	schematestCheck(t, evs)
	if len(evs) != 1 || evs[0].Event != events.TOTPEnrolled || evs[0].Account != alice.Name ||
		!reflect.DeepEqual(evs[0].Data, map[string]any{"by": alice.Name, "origin": OriginSelf}) {
		t.Fatalf("events: %+v", evs)
	}
	if ok, _ := f.v.TOTPEnrolled(alice.Key); !ok {
		t.Fatal("not enrolled")
	}
	if keys, err := f.v.TOTPKeys(); err != nil || !reflect.DeepEqual(keys, map[string]bool{alice.Key: true}) {
		t.Fatalf("TOTPKeys: %v %v", keys, err)
	}
	// The code that confirmed the secret is used.
	if state, err := f.v.CheckTOTP(alice.Key, code); state == CodeGood || err != nil {
		t.Fatalf("the confirming code again: %v %v", state, err)
	}

	if err := f.v.ResetTOTP(alice, "admin"); err != nil {
		t.Fatal(err)
	}
	evs = f.ev.take()
	schematestCheck(t, evs)
	if len(evs) != 1 || evs[0].Event != events.TOTPReset || evs[0].Level != events.LevelMedium ||
		!reflect.DeepEqual(evs[0].Data, map[string]any{"by": "admin", "origin": OriginSelf}) {
		t.Fatalf("events of a reset: %+v", evs)
	}
	if ok, _ := f.v.TOTPEnrolled(alice.Key); ok {
		t.Fatal("still enrolled after the reset")
	}
	if err := f.v.ResetTOTP(alice, "admin"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("reset of nothing: %v", err)
	}
	if len(f.ev.take()) != 0 {
		t.Fatal("event for a reset of nothing")
	}
}

// TestTOTP_StepUsedOnce covers TESTING 81: a code works once, and with a
// tolerance of 1 a neighboring step is accepted.
func TestTOTP_StepUsedOnce(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.CodeTolerance = 1 })
	secret := f.enroll(t, alice)
	f.clk.add(5 * time.Minute)
	code := f.code(secret)
	if state, err := f.v.CheckTOTP(alice.Key, code); state != CodeGood || err != nil {
		t.Fatalf("fresh code: %v %v", state, err)
	}
	if state, err := f.v.CheckTOTP(alice.Key, code); state == CodeGood || err != nil {
		t.Fatalf("the same code again: %v %v", state, err)
	}
	// The used step is kept in the store: a restart does not bring the
	// code back.
	if state, _ := f.open(t, f.st).CheckTOTP(alice.Key, code); state == CodeGood {
		t.Fatal("a used code accepted after a restart")
	}
	// A code of the step before the last accepted one is refused too.
	f.clk.add(totp.Period)
	if state, _ := f.v.CheckTOTP(alice.Key, code); state == CodeGood {
		t.Fatal("an older step accepted")
	}
	// The clock of the phone one step behind or ahead.
	f.clk.add(5 * time.Minute)
	step := totp.Step(f.clk.now())
	if state, _ := f.v.CheckTOTP(alice.Key, totp.Code(secret, step-1)); state != CodeGood {
		t.Fatal("previous step refused")
	}
	if state, _ := f.v.CheckTOTP(alice.Key, totp.Code(secret, step+1)); state != CodeGood {
		t.Fatal("next step refused")
	}
	// After the next step was used, the current one is behind it.
	if state, _ := f.v.CheckTOTP(alice.Key, totp.Code(secret, step)); state == CodeGood {
		t.Fatal("a step behind the last used one accepted")
	}
	f.clk.add(5 * time.Minute)
	step = totp.Step(f.clk.now())
	for _, far := range []uint64{step - 2, step + 2} {
		if state, _ := f.v.CheckTOTP(alice.Key, totp.Code(secret, far)); state == CodeGood {
			t.Fatalf("step %+d accepted", int64(far)-int64(step))
		}
	}
	// A code of another account.
	other := f.enroll(t, bob)
	f.clk.add(time.Minute)
	if state, _ := f.v.CheckTOTP(alice.Key, f.code(other)); state == CodeGood && f.code(other) != f.code(secret) {
		t.Fatal("the code of another account accepted")
	}
	// A wrong code does not use the step.
	if state, _ := f.v.CheckTOTP(alice.Key, f.code(secret)); state != CodeGood {
		t.Fatal("right code after a wrong one refused")
	}
	// The secret is in the sealed record, not in the list of keys.
	raw, err := f.st.Get(store.BucketTOTP, alice.Key)
	if err != nil || !strings.Contains(string(raw), `"secret"`) {
		t.Fatalf("record: %v", err)
	}
}

// TestTOTP_ReuseWindow covers the vault side of TESTING 80.
func TestTOTP_ReuseWindow(t *testing.T) {
	const window = 8 * time.Hour
	f := newFixture(t)
	secret := f.enroll(t, alice)
	f.clk.add(5 * time.Minute)
	code := f.code(secret)
	bound := []byte(goodPW + code)
	scope := "apps|192.0.2.10"
	if state, err := f.v.CheckTOTPReuse(alice.Key, scope, bound, code, window); state != CodeGood || err != nil {
		t.Fatalf("first bind: %v %v", state, err)
	}
	// The same string again, from the same address, inside the window.
	f.clk.add(window - time.Second)
	if state, err := f.v.CheckTOTPReuse(alice.Key, scope, bound, code, window); state != CodeGood || err != nil {
		t.Fatalf("the same string inside the window: %v %v", state, err)
	}
	for name, tc := range map[string]struct {
		scope string
		bound []byte
	}{
		"another address":  {"apps|192.0.2.11", bound},
		"another profile":  {"other|192.0.2.10", bound},
		"another password": {scope, []byte(goodPW2 + code)},
		"another code":     {scope, []byte(goodPW + "000000")},
	} {
		if state, err := f.v.CheckTOTPReuse(alice.Key, tc.scope, tc.bound, code, window); state == CodeGood || err != nil {
			t.Errorf("%s: %v %v", name, state, err)
		}
	}
	// A profile without a window refuses the repeated string.
	if state, _ := f.v.CheckTOTPReuse(alice.Key, scope, bound, code, 0); state == CodeGood {
		t.Fatal("window 0s: a used code accepted")
	}
	// The window does not slide: it ends eight hours after the accepted
	// code.
	f.clk.add(time.Second)
	if state, _ := f.v.CheckTOTPReuse(alice.Key, scope, bound, code, window); state == CodeGood {
		t.Fatal("the same string after the window")
	}
	// A fresh code opens a new window.
	code = f.code(secret)
	bound = []byte(goodPW + code)
	if state, _ := f.v.CheckTOTPReuse(alice.Key, scope, bound, code, window); state != CodeGood {
		t.Fatal("fresh code after the window refused")
	}
	// Another account with the same string and scope is not let in.
	other := f.enroll(t, bob)
	_ = other
	if state, _ := f.v.CheckTOTPReuse(bob.Key, scope, bound, code, window); state == CodeGood && code != f.code(other) {
		t.Fatal("the string of another account accepted")
	}
	// A reset 2FA forgets the string, also after a new enrolment.
	if err := f.v.ResetTOTP(alice, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.CheckTOTPReuse(alice.Key, scope, bound, code, window); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after the reset: %v", err)
	}
	f.enroll(t, alice)
	if state, _ := f.v.CheckTOTPReuse(alice.Key, scope, bound, code, window); state == CodeGood {
		t.Fatal("the string from before the reset accepted")
	}
	// The window is kept in memory only: a restart asks for a fresh code.
	secret = f.enroll(t, alice)
	f.clk.add(5 * time.Minute)
	code = f.code(secret)
	bound = []byte(goodPW + code)
	if state, _ := f.v.CheckTOTPReuse(alice.Key, scope, bound, code, window); state != CodeGood {
		t.Fatal("fresh code refused")
	}
	if state, _ := f.open(t, f.st).CheckTOTPReuse(alice.Key, scope, bound, code, window); state == CodeGood {
		t.Fatal("the string accepted after a restart")
	}
	raw, _ := f.st.Get(store.BucketTOTP, alice.Key)
	if strings.Contains(string(raw), goodPW) {
		t.Fatal("the record holds the password")
	}
}

func TestReuseCache_Bounded(t *testing.T) {
	var c reuseCache
	if err := c.init(); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 10, 23, 12, 0, 0, 0, time.UTC)
	secret, bound := []byte("secret"), []byte("bound")
	c.remember("a", "s1", secret, bound, now, now.Add(time.Minute))
	c.remember("a", "s2", secret, bound, now, now.Add(time.Hour))
	c.remember("b", "s1", secret, bound, now, now.Add(time.Hour))
	c.remember("b", "s1", secret, bound, now, now.Add(time.Hour))
	if c.n != 3 {
		t.Fatalf("%d entries", c.n)
	}
	if !c.seen("a", "s1", secret, bound, now, time.Hour) || c.seen("a", "s1", []byte("other"), bound, now, time.Hour) || c.seen("c", "s1", secret, bound, now, time.Hour) {
		t.Fatal("seen")
	}
	// An expired entry is dropped when it is looked at.
	if c.seen("a", "s1", secret, bound, now.Add(time.Minute), time.Hour) || c.n != 2 {
		t.Fatalf("expired entry: %d entries", c.n)
	}
	c.drop("a")
	if c.n != 1 || c.seen("a", "s2", secret, bound, now, time.Hour) {
		t.Fatalf("after drop: %d entries", c.n)
	}
	// Full: the expired entries go first, then everything.
	c.n = reuseMaxEntries
	c.remember("d", "s1", secret, bound, now.Add(2*time.Hour), now.Add(3*time.Hour))
	if len(c.m) != 1 || !c.seen("d", "s1", secret, bound, now.Add(2*time.Hour), time.Hour) {
		t.Fatalf("after a sweep of a full cache: %d accounts", len(c.m))
	}
	c.n = reuseMaxEntries
	c.remember("e", "s1", secret, bound, now.Add(2*time.Hour), now.Add(3*time.Hour))
	if len(c.m) != 1 || c.n != 1 || !c.seen("e", "s1", secret, bound, now.Add(2*time.Hour), time.Hour) {
		t.Fatalf("a cache still full is emptied: %d accounts, n=%d", len(c.m), c.n)
	}
}

func TestTOTP_StoreFailures(t *testing.T) {
	f := newFixture(t)
	if err := f.st.Put(store.BucketTOTP, alice.Key, []byte(`{"secret":""}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.TOTPEnrolled(alice.Key); !errors.Is(err, store.ErrCorrupted) {
		t.Fatalf("TOTPEnrolled: %v", err)
	}
	if _, err := f.v.CheckTOTP(alice.Key, "000000"); !errors.Is(err, store.ErrCorrupted) {
		t.Fatalf("CheckTOTP: %v", err)
	}
	st, _, _, _ := newStore(t)
	v := f.open(t, st)
	secret := newSecret(t)
	if err := v.EnrollTOTP(alice, secret, f.code(secret), alice.Name, OriginSelf); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("EnrollTOTP, locked: %v", err)
	}
	if _, err := v.TOTPEnrolled(alice.Key); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("TOTPEnrolled, locked: %v", err)
	}
	if _, err := v.CheckTOTP(alice.Key, "000000"); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("CheckTOTP, locked: %v", err)
	}
	if err := v.ResetTOTP(alice, "admin"); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("ResetTOTP, locked: %v", err)
	}
	if keys, err := v.TOTPKeys(); err != nil || len(keys) != 0 {
		t.Fatalf("TOTPKeys, locked: %v %v", keys, err)
	}
}

// TestTOTP_Valid: TOTPValid tells whether a code would be accepted and
// leaves it usable.
func TestTOTP_Valid(t *testing.T) {
	f := newFixture(t)
	if _, err := f.v.TOTPValid(alice.Key, "000000"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an account without 2FA: %v", err)
	}
	secret := f.enroll(t, alice)
	f.clk.add(totp.Period)
	code := f.code(secret)
	wrong := "000000"
	if code == wrong {
		wrong = "000001"
	}
	if state, err := f.v.TOTPValid(alice.Key, wrong); state == CodeGood || err != nil {
		t.Fatalf("a wrong code: %v %v", state, err)
	}
	for i := 0; i < 2; i++ {
		if state, err := f.v.TOTPValid(alice.Key, code); state != CodeGood || err != nil {
			t.Fatalf("a right code, look %d: %v %v", i, state, err)
		}
	}
	if state, err := f.v.CheckTOTP(alice.Key, code); state != CodeGood || err != nil {
		t.Fatalf("the code after TOTPValid: %v %v", state, err)
	}
	if state, err := f.v.TOTPValid(alice.Key, code); state == CodeGood || err != nil {
		t.Fatalf("a used code: %v %v", state, err)
	}
}

// TestTOTP_LookAndUse covers TESTING 299 and 300: looking at a code does
// not use its step; a used one is told from a wrong one however long ago
// it was used; a step is marked once, also after a restart.
func TestTOTP_LookAndUse(t *testing.T) {
	f := newFixture(t)
	if _, _, err := f.v.LookTOTP(alice.Key, "000000"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a code of an account without 2FA: %v", err)
	}
	if _, err := f.v.UseTOTP(alice.Key, 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a step of an account without 2FA: %v", err)
	}
	secret := f.enroll(t, alice)
	f.clk.add(5 * time.Minute)
	now := totp.Step(f.clk.now())
	look := func(what, code string, want CodeState) uint64 {
		t.Helper()
		state, step, err := f.v.LookTOTP(alice.Key, code)
		if err != nil || state != want {
			t.Fatalf("%s: state %d, %v, want %d", what, state, err, want)
		}
		return step
	}
	code := totp.Code(secret, now)
	for range 2 {
		if step := look("a fresh code", code, CodeGood); step != now {
			t.Fatalf("step %d, want %d", step, now)
		}
	}
	look("a short code", code[:5], CodeWrong)
	look("a code of long ago", totp.Code(secret, now-5), CodeWrong)
	if ok, err := f.v.UseTOTP(alice.Key, now); !ok || err != nil {
		t.Fatalf("the first use: %v %v", ok, err)
	}
	if ok, err := f.v.UseTOTP(alice.Key, now); ok || err != nil {
		t.Fatalf("the second use: %v %v", ok, err)
	}
	if ok, err := f.v.UseTOTP(alice.Key, now-1); ok || err != nil {
		t.Fatalf("an older step: %v %v", ok, err)
	}
	look("the used code", code, CodeUsed)
	look("the step before it", totp.Code(secret, now-1), CodeUsed)
	look("the next code", totp.Code(secret, now+1), CodeNeighbor)
	f.clk.add(3 * time.Hour)
	look("the used code hours later", code, CodeUsed)
	if state, _, err := f.open(t, f.st).LookTOTP(alice.Key, code); err != nil || state != CodeUsed {
		t.Fatalf("after a restart: %d %v", state, err)
	}
}
