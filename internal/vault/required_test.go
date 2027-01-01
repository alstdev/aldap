package vault

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"aldap/internal/events"
)

// TestMarkBreached covers TESTING 252: a password found in the breached
// list at a sign-in is marked once (a later sign-in sends nothing, a new
// password may be marked again); a generated password of an application
// and a password changed since the sign-in are not marked; the events
// carry the kind, never the password.
func TestMarkBreached(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if err := f.v.SetPassword(ctx, alice, []byte(goodPW), ViaLink); err != nil {
		t.Fatal(err)
	}
	setConsole(t, f, alice, consolePW)
	if err := f.v.SetAppPassword(ctx, alice, "mail", []byte(goodPW2), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.GenerateAppPassword(ctx, alice, "chat"); err != nil {
		t.Fatal(err)
	}
	f.ev.take()
	signIn := f.clk.now().Add(time.Second)

	if ok, err := f.v.MarkBreached(alice, AgeMain, f.clk.now().Add(-time.Hour), false); ok || err != nil {
		t.Fatalf("a password set after the sign-in: %v %v", ok, err)
	}
	if ok, err := f.v.MarkBreached(alice, AgeMain, signIn, false); !ok || err != nil {
		t.Fatalf("main: %v %v", ok, err)
	}
	if ok, err := f.v.MarkBreached(alice, AgeMain, signIn, false); ok || err != nil {
		t.Fatalf("main again: %v %v", ok, err)
	}
	if ok, err := f.v.MarkBreached(alice, AgeApp("chat"), signIn, true); ok || err != nil {
		t.Fatalf("a generated password: %v %v", ok, err)
	}
	if ok, err := f.v.MarkBreached(alice, AgeApp("mail"), signIn, true); !ok || err != nil {
		t.Fatalf("own password of an application: %v %v", ok, err)
	}
	if ok, err := f.v.MarkBreached(alice, AgeConsole, signIn, false); !ok || err != nil {
		t.Fatalf("console: %v %v", ok, err)
	}
	if _, err := f.v.MarkBreached(bob, AgeMain, signIn, false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an account without a password: %v", err)
	}
	evs := f.ev.take()
	schematestCheck(t, evs)
	want := []string{
		events.PasswordBreached + " main ",
		events.PasswordBreached + " app mail",
		events.PasswordMustChange + " app mail breached",
		events.PasswordBreached + " console ",
	}
	if len(evs) != len(want) {
		t.Fatalf("events: %+v", evs)
	}
	for i, e := range evs {
		got := e.Event + " " + e.Data["kind"].(string) + " " + e.Profile
		if c, ok := e.Data["cause"]; ok {
			got += " " + c.(string)
		}
		if got != want[i] || e.Account != alice.Name {
			t.Errorf("event %d = %q (%s), want %q", i, got, e.Account, want[i])
		}
		for _, v := range e.Data {
			if s, ok := v.(string); ok && (strings.Contains(s, goodPW) || strings.Contains(s, goodPW2) || strings.Contains(s, "argon2")) {
				t.Errorf("event %d carries a secret: %+v", i, e)
			}
		}
	}
	for kind, want := range map[string]Flags{
		AgeMain:        {Breached: true},
		AgeConsole:     {Breached: true},
		AgeApp("mail"): {Breached: true, Required: RequiredBreached},
		AgeApp("chat"): {},
	} {
		if got, err := f.v.FlagsOf(alice.Key, kind); err != nil || got != want {
			t.Errorf("flags of %s = %+v %v, want %+v", kind, got, err, want)
		}
	}

	// A new password clears the marks and may be marked again.
	f.clk.add(time.Minute)
	if err := f.v.SetPassword(ctx, alice, []byte(goodPW2+"x"), ViaChange); err != nil {
		t.Fatal(err)
	}
	if got, err := f.v.FlagsOf(alice.Key, AgeMain); err != nil || got != (Flags{}) {
		t.Fatalf("after a change: %+v %v", got, err)
	}
	if ok, err := f.v.MarkBreached(alice, AgeMain, f.clk.now().Add(time.Second), false); !ok || err != nil {
		t.Fatalf("new password: %v %v", ok, err)
	}
	if err := f.v.SetAppPassword(ctx, alice, "mail", []byte(goodPW+"y"), nil); err != nil {
		t.Fatal(err)
	}
	if got, err := f.v.FlagsOf(alice.Key, AgeApp("mail")); err != nil || got != (Flags{}) {
		t.Fatalf("application after a change: %+v %v", got, err)
	}
	setConsole(t, f, alice, consolePW+"z")
	if got, err := f.v.FlagsOf(alice.Key, AgeConsole); err != nil || got != (Flags{}) {
		t.Fatalf("console after a change: %+v %v", got, err)
	}
	set, err := f.v.SetTimes(map[string]bool{AgeMain: true})
	if err != nil || len(set) != 1 || !set[0].Flags.Breached {
		t.Fatalf("set times: %+v %v", set, err)
	}
}

// TestRequireChange covers TESTING 252: an administrator asks for a new
// password of any kind, with password_must_change{cause: admin, by}; a
// password that already must be changed keeps its cause and sends
// nothing; a change of the password clears it.
func TestRequireChange(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if err := f.v.SetPassword(ctx, alice, []byte(goodPW), ViaLink); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.GenerateAppPassword(ctx, alice, "chat"); err != nil {
		t.Fatal(err)
	}
	f.ev.take()
	if err := f.v.RequireChange(alice, AgeMain, "anna.admin"); err != nil {
		t.Fatal(err)
	}
	if err := f.v.RequireChange(alice, AgeMain, "anna.admin"); err != nil {
		t.Fatal(err)
	}
	if err := f.v.RequireChange(alice, AgeApp("chat"), "anna.admin"); err != nil {
		t.Fatal(err)
	}
	if err := f.v.RequireChange(alice, AgeConsole, "anna.admin"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no admin panel password: %v", err)
	}
	if err := f.v.RequireChange(alice, "other", "anna.admin"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown kind: %v", err)
	}
	evs := f.ev.take()
	schematestCheck(t, evs)
	if len(evs) != 2 || evs[0].Event != events.PasswordMustChange || evs[0].Data["cause"] != RequiredAdmin || evs[0].Data["by"] != "anna.admin" ||
		evs[0].Data["kind"] != EventKindMain || evs[1].Data["kind"] != EventKindApp || evs[1].Profile != "chat" {
		t.Fatalf("events: %+v", evs)
	}
	// Found in the list afterwards: the cause stays admin.
	if ok, err := f.v.MarkBreached(alice, AgeMain, f.clk.now().Add(time.Second), true); !ok || err != nil {
		t.Fatalf("mark: %v %v", ok, err)
	}
	if evs := f.ev.take(); len(evs) != 1 || evs[0].Event != events.PasswordBreached {
		t.Fatalf("events of the mark: %+v", evs)
	}
	if got, _ := f.v.FlagsOf(alice.Key, AgeMain); got != (Flags{Breached: true, Required: RequiredAdmin}) {
		t.Fatalf("flags: %+v", got)
	}
	if st, ok, err := f.v.PasswordStateOf(alice.Key); !ok || err != nil || st.Flags.Required != RequiredAdmin || st.MustChange {
		t.Fatalf("state: %+v %v %v", st, ok, err)
	}
	if apps, err := f.v.AppPasswords(alice.Key); err != nil || len(apps) != 1 || apps[0].Flags.Required != RequiredAdmin {
		t.Fatalf("applications: %+v %v", apps, err)
	}
	if _, err := f.v.GenerateAppPassword(ctx, alice, "chat"); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.v.FlagsOf(alice.Key, AgeApp("chat")); got != (Flags{}) {
		t.Fatalf("a new generated password: %+v", got)
	}
}

// TestSeparator is TESTING.md 302 for the vault: a new password work
// applications take does not end with the separator of the 2FA code, a
// generated one never does; an older one is marked «must be changed»
// after a sign-in, unless it was replaced meanwhile.
func TestSeparator(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	bad := []byte(goodPW + "@")
	if got := rules(f.v.SetPassword(ctx, alice, bad, ViaLink)); !reflect.DeepEqual(got, []Rule{RuleSeparator}) {
		t.Fatalf("own password: %v", got)
	}
	if got := rules(f.v.SetAppPassword(ctx, alice, "mail", bad, nil)); !reflect.DeepEqual(got, []Rule{RuleSeparator}) {
		t.Fatalf("password of an application: %v", got)
	}
	// The console has a field of its own for the code.
	if _, err := f.v.ConsoleHash(ctx, alice, bad); err != nil {
		t.Fatalf("admin panel password: %v", err)
	}
	for range 200 {
		pw, err := generateChars(12)
		if err != nil || strings.HasSuffix(pw, "@") {
			t.Fatalf("generated %q, %v", pw, err)
		}
	}
	// A kept password of the directory must be changed.
	if must, err := f.v.CapturePassword(ctx, bob, bad); !must || err != nil {
		t.Fatalf("kept password: %v %v", must, err)
	}

	if err := f.v.SetPassword(ctx, alice, []byte(goodPW), ViaLink); err != nil {
		t.Fatal(err)
	}
	f.ev.take()
	if err := f.v.RequireSeparatorChange(alice, AgeMain, f.clk.now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.v.FlagsOf(alice.Key, AgeMain); got != (Flags{}) || len(f.ev.take()) != 0 {
		t.Fatalf("a password set after the sign-in: %+v", got)
	}
	for range 2 {
		if err := f.v.RequireSeparatorChange(alice, AgeMain, f.clk.now()); err != nil {
			t.Fatal(err)
		}
	}
	evs := f.ev.take()
	schematestCheck(t, evs)
	if len(evs) != 1 || evs[0].Event != events.PasswordMustChange || evs[0].Data["cause"] != RequiredSeparator || evs[0].Data["by"] != nil {
		t.Fatalf("events: %+v", evs)
	}
	if got, _ := f.v.FlagsOf(alice.Key, AgeMain); got != (Flags{Required: RequiredSeparator}) {
		t.Fatalf("flags: %+v", got)
	}
}

// TestIsBreached: the list in force decides; without one nothing is
// breached.
func TestIsBreached(t *testing.T) {
	t.Parallel()
	breached, err := readBreached(strings.NewReader("Breached-password-long-1\n"), 0)
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, func(c *Config) { c.Breached = breached })
	if !f.v.IsBreached([]byte("Breached-password-long-1")) || f.v.IsBreached([]byte(goodPW)) {
		t.Fatal("the list")
	}
	if newFixture(t).v.IsBreached([]byte("Breached-password-long-1")) {
		t.Fatal("without a list")
	}
}
