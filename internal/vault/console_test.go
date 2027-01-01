package vault

import (
	"context"
	"errors"
	"slices"
	"testing"

	"aldap/internal/events"
)

// consolePW is a console password the default policy accepts.
const consolePW = "Console-pass-phrase-77"

func setConsole(t *testing.T, f *fixture, a Account, password string) {
	t.Helper()
	h, err := f.v.ConsoleHash(context.Background(), a, []byte(password))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.v.PutConsolePassword(a, h, "admin"); err != nil {
		t.Fatal(err)
	}
}

func policyRules(err error) []Rule {
	var pe *PolicyError
	if errors.As(err, &pe) {
		return pe.Rules
	}
	return nil
}

// TestConsolePassword_Set covers TESTING 224: the console password is kept
// apart from the own password, checked on its own, reported without the
// password, and kept with its history.
func TestConsolePassword_Set(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if out, err := f.v.CheckConsolePassword(ctx, alice.Key, []byte(consolePW)); out != NoPassword || err != nil {
		t.Fatalf("no admin panel password: %v, %v", out, err)
	}
	f.ev.take()
	setConsole(t, f, alice, consolePW)
	evs := f.ev.take()
	schematestCheck(t, evs)
	if len(evs) != 1 || evs[0].Event != events.ConsolePasswordSet || evs[0].Account != alice.Name || evs[0].Data["by"] != "admin" {
		t.Fatalf("events: %+v", evs)
	}
	if out, _ := f.v.CheckConsolePassword(ctx, alice.Key, []byte(consolePW)); out != OK {
		t.Fatalf("right admin panel password: %v", out)
	}
	if out, _ := f.v.CheckConsolePassword(ctx, alice.Key, []byte(goodPW)); out != Wrong {
		t.Fatalf("wrong admin panel password: %v", out)
	}
	// The console password is not an own password.
	if out, _ := f.v.Check(ctx, alice.Key, []byte(consolePW)); out != NoPassword {
		t.Fatalf("own password after an admin panel password: %v", out)
	}
	if _, ok, _ := f.v.ConsolePasswordSetAt(alice.Key); !ok {
		t.Fatal("no time of the admin panel password")
	}
	if all, _ := f.v.ConsolePasswords(); len(all) != 1 {
		t.Fatalf("admin panel passwords: %v", all)
	}
	// The history refuses the one in force.
	if _, err := f.v.ConsoleHash(ctx, alice, []byte(consolePW)); !slices.Equal(policyRules(err), []Rule{RuleHistory}) {
		t.Fatalf("repeated admin panel password: %v", err)
	}
	setConsole(t, f, alice, consolePW+"x")
	if _, err := f.v.ConsoleHash(ctx, alice, []byte(consolePW)); !slices.Equal(policyRules(err), []Rule{RuleHistory}) {
		t.Fatalf("earlier admin panel password: %v", err)
	}
	if err := f.v.DeleteConsolePassword(alice.Key); err != nil {
		t.Fatal(err)
	}
	if err := f.v.DeleteConsolePassword(alice.Key); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second deletion: %v", err)
	}
}

// TestConsolePassword_Policy: at least 16 characters whatever the policy
// says, the rules of the policy, and never the own password — in both
// directions.
func TestConsolePassword_Policy(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.Policy.MinLength = 8 })
	ctx := context.Background()
	if pol, _ := f.v.ConsolePolicy(); pol.MinLength != ConsoleMinLength {
		t.Fatalf("console policy: %+v", pol)
	}
	if _, err := f.v.ConsoleHash(ctx, alice, []byte("Short-pass-1")); !slices.Contains(policyRules(err), RuleMinLength) {
		t.Fatalf("15 characters: %v", err)
	}
	if _, err := f.v.ConsoleHash(ctx, alice, []byte("alice.adams-Console-77")); !slices.Contains(policyRules(err), RuleUsername) {
		t.Fatalf("the user name: %v", err)
	}
	// The own password in force cannot become the console password.
	if err := f.v.SetPassword(ctx, alice, []byte(goodPW), ViaLink); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.ConsoleHash(ctx, alice, []byte(goodPW)); !slices.Equal(policyRules(err), []Rule{RuleOtherPassword}) {
		t.Fatalf("own password as the admin panel password: %v", err)
	}
	// Nor the console password the own one.
	setConsole(t, f, alice, consolePW)
	if err := f.v.SetPassword(ctx, alice, []byte(consolePW), ViaChange); !slices.Equal(policyRules(err), []Rule{RuleOtherPassword}) {
		t.Fatalf("admin panel password as the own password: %v", err)
	}
	if out, _ := f.v.Check(ctx, alice.Key, []byte(goodPW)); out != OK {
		t.Fatalf("own password changed by a refused one: %v", out)
	}
	// Another account is not compared.
	if _, err := f.v.ConsoleHash(ctx, bob, []byte(goodPW)); err != nil {
		t.Fatalf("another account: %v", err)
	}
}

// TestConsolePassword_Erased: the secrets of an account that lost access
// include its console password and console link.
func TestConsolePassword_Erased(t *testing.T) {
	f := newFixture(t)
	setConsole(t, f, alice, consolePW)
	if _, err := f.v.CreateLink(alice, PurposeConsole, "admin"); err != nil {
		t.Fatal(err)
	}
	if keys, _ := f.v.SecretKeys(); !keys[alice.Key] {
		t.Fatalf("secret keys: %v", keys)
	}
	if ok, err := f.v.DeleteSecrets(alice.Key); !ok || err != nil {
		t.Fatalf("delete: %v, %v", ok, err)
	}
	if has, _ := f.v.HasSecrets(alice.Key); has {
		t.Fatal("secrets left")
	}
	if _, ok, _ := f.v.ConsolePasswordSetAt(alice.Key); ok {
		t.Fatal("admin panel password left")
	}
	if _, ok, _ := f.v.LinkOf(alice.Key, PurposeConsole); ok {
		t.Fatal("admin panel link left")
	}
}

// TestConsolePassword_RoleLost: the console password and the console link
// of an account that lost its role are removed with an event; those of an
// account that keeps its role stay (SPEC §32.2).
func TestConsolePassword_RoleLost(t *testing.T) {
	f := newFixture(t)
	setConsole(t, f, alice, consolePW)
	setConsole(t, f, bob, consolePW)
	if _, err := f.v.CreateLink(alice, PurposeConsole, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.CreateLink(bob, PurposeConsole, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.CreateLink(bob, PurposePassword, "admin"); err != nil {
		t.Fatal(err)
	}
	f.ev.take()
	keep := func(key string) bool { return key == alice.Key }
	name := func(key string) string {
		if key == bob.Key {
			return bob.Name
		}
		return key
	}
	n, err := f.v.DropConsole(keep, name)
	if err != nil || n != 1 {
		t.Fatalf("removed %d: %v", n, err)
	}
	evs := f.ev.take()
	schematestCheck(t, evs)
	kinds := make([]string, 0, len(evs))
	for _, e := range evs {
		if e.Account != bob.Name {
			t.Fatalf("event of another account: %+v", e)
		}
		kinds = append(kinds, e.Event+"/"+e.Data["reason"].(string))
	}
	slices.Sort(kinds)
	if want := []string{"console_password_removed/role", "password_link_revoked/role"}; !slices.Equal(kinds, want) {
		t.Fatalf("events %v, want %v", kinds, want)
	}
	if _, ok, _ := f.v.ConsolePasswordSetAt(bob.Key); ok {
		t.Fatal("the admin panel password of an account without a role stays")
	}
	if _, ok, _ := f.v.LinkOf(bob.Key, PurposeConsole); ok {
		t.Fatal("the admin panel link of an account without a role stays")
	}
	if _, ok, _ := f.v.LinkOf(bob.Key, PurposePassword); !ok {
		t.Fatal("the password link was removed")
	}
	if _, ok, _ := f.v.ConsolePasswordSetAt(alice.Key); !ok {
		t.Fatal("the admin panel password of an account with a role was removed")
	}
	if _, ok, _ := f.v.LinkOf(alice.Key, PurposeConsole); !ok {
		t.Fatal("the admin panel link of an account with a role was removed")
	}
	// A second pass finds nothing.
	if n, err := f.v.DropConsole(keep, name); err != nil || n != 0 {
		t.Fatalf("second pass: %d, %v", n, err)
	}
}
