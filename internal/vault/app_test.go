package vault

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/events"
	"aldap/internal/store"
)

// TestAppPassword_Generated covers TESTING 216: a generated password is
// 24 characters of the generator alphabet with every class, accepted only
// for its profile, kept as a hash, reported without the password.
func TestAppPassword_Generated(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.ev.take()
	pw, err := f.v.GenerateAppPassword(ctx, alice, "mail")
	if err != nil {
		t.Fatal(err)
	}
	if len(pw) != AppGeneratedLen || !strings.ContainsAny(pw, genUpper) || !strings.ContainsAny(pw, genLower) ||
		!strings.ContainsAny(pw, genDigits) || !strings.ContainsAny(pw, genSymbols) {
		t.Fatalf("generated password %q", pw)
	}
	for _, c := range pw {
		if !strings.ContainsRune(genUpper+genLower+genDigits+genSymbols, c) {
			t.Fatalf("character %q outside the alphabet", c)
		}
	}
	evs := f.ev.take()
	schematestCheck(t, evs)
	if len(evs) != 1 || evs[0].Event != events.AppPasswordSet || evs[0].Account != alice.Name || evs[0].Profile != "mail" || evs[0].Data["kind"] != AppGenerated {
		t.Fatalf("events: %+v", evs)
	}
	if out, err := f.v.CheckApp(ctx, alice.Key, "mail", []byte(pw)); out != OK || err != nil {
		t.Fatalf("right password: %v, %v", out, err)
	}
	if out, _ := f.v.CheckApp(ctx, alice.Key, "mail", []byte(goodPW)); out != Wrong {
		t.Fatalf("wrong password: %v", out)
	}
	if out, _ := f.v.CheckApp(ctx, alice.Key, "chat", []byte(pw)); out != NoPassword {
		t.Fatalf("other profile: %v", out)
	}
	// Neither the own password nor the console password.
	if out, _ := f.v.Check(ctx, alice.Key, []byte(pw)); out != NoPassword {
		t.Fatalf("own password: %v", out)
	}
	raw, err := f.st.Get(store.BucketAppPasswords, alice.Key)
	if err != nil || strings.Contains(string(raw), pw) || !strings.Contains(string(raw), "$argon2id$") {
		t.Fatalf("record %q, %v", raw, err)
	}
	// A new one replaces it at once.
	pw2, err := f.v.GenerateAppPassword(ctx, alice, "mail")
	if err != nil || pw2 == pw {
		t.Fatalf("second password %q, %v", pw2, err)
	}
	if out, _ := f.v.CheckApp(ctx, alice.Key, "mail", []byte(pw)); out != Wrong {
		t.Fatalf("replaced password: %v", out)
	}
}

// TestAppPassword_Own covers TESTING 217: a chosen password follows the
// policy, the breached list and the history of its profile, and differs
// from the own password.
func TestAppPassword_Own(t *testing.T) {
	breached, err := readBreached(strings.NewReader("Breached-password-long-1\n"), 0)
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, func(c *Config) { c.Breached = breached })
	ctx := context.Background()
	if err := f.v.SetPassword(ctx, alice, []byte(goodPW), ViaLink); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		pw   string
		rule Rule
	}{
		{"too short", "Short-1", RuleMinLength},
		{"breached", "Breached-password-long-1", RuleBreached},
		{"the own password", goodPW, RuleMainPassword},
		{"user name", "alice.adams-application-1", RuleUsername},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := f.v.SetAppPassword(ctx, alice, "mail", []byte(tc.pw), nil)
			if !slices.Contains(policyRules(err), tc.rule) {
				t.Fatalf("err = %v, want rule %s", err, tc.rule)
			}
		})
	}
	f.ev.take()
	if err := f.v.SetAppPassword(ctx, alice, "mail", []byte(goodPW2), nil); err != nil {
		t.Fatal(err)
	}
	evs := f.ev.take()
	if len(evs) != 1 || evs[0].Event != events.AppPasswordSet || evs[0].Data["kind"] != AppOwn {
		t.Fatalf("events: %+v", evs)
	}
	// The history of the profile: the same password again is refused;
	// another profile has its own history.
	if err := f.v.SetAppPassword(ctx, alice, "mail", []byte(goodPW2), nil); !slices.Contains(policyRules(err), RuleHistory) {
		t.Fatalf("same password again: %v", err)
	}
	if err := f.v.SetAppPassword(ctx, alice, "chat", []byte(goodPW2), nil); err != nil {
		t.Fatalf("other profile: %v", err)
	}
	// A failed confirmation keeps nothing.
	stop := errors.New("no code")
	if err := f.v.SetAppPassword(ctx, bob, "mail", []byte(goodPW2), func() error { return stop }); !errors.Is(err, stop) {
		t.Fatalf("confirm: %v", err)
	}
	if has, _ := f.v.HasApp(bob.Key, "mail"); has {
		t.Fatal("kept although the confirmation failed")
	}
}

// TestAppPassword_MainOrApp covers TESTING 215 on the side of the hashes:
// every check spends exactly two computations, whichever passwords the
// account has and whichever matched.
func TestAppPassword_MainOrApp(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if err := f.v.SetPassword(ctx, alice, []byte(goodPW), ViaLink); err != nil {
		t.Fatal(err)
	}
	appPW, err := f.v.GenerateAppPassword(ctx, alice, "mail")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.v.SetPassword(ctx, bob, []byte(goodPW), ViaLink); err != nil {
		t.Fatal(err)
	}
	carol := Account{Key: "0000000000000000000000000000000c", Name: "carol.clark"}
	carolPW, err := f.v.GenerateAppPassword(ctx, carol, "mail")
	if err != nil {
		t.Fatal(err)
	}
	dan := Account{Key: "0000000000000000000000000000000d", Name: "dan.davis"}
	tests := []struct {
		name      string
		key, pw   string
		main, app Outcome
	}{
		{"both, own", alice.Key, goodPW, OK, Wrong},
		{"both, application", alice.Key, appPW, Wrong, OK},
		{"both, wrong", alice.Key, goodPW2, Wrong, Wrong},
		{"own only, own", bob.Key, goodPW, OK, NoPassword},
		{"own only, wrong", bob.Key, goodPW2, Wrong, NoPassword},
		{"application only, its own", carol.Key, carolPW, NoPassword, OK},
		{"application only, wrong", carol.Key, goodPW, NoPassword, Wrong},
		{"none", dan.Key, goodPW, NoPassword, NoPassword},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := f.v.h.derived.Load()
			main, app, err := f.v.CheckMainOrApp(ctx, tc.key, "mail", []byte(tc.pw))
			if err != nil || main != tc.main || app != tc.app {
				t.Fatalf("got %v, %v, %v; want %v, %v", main, app, err, tc.main, tc.app)
			}
			if n := f.v.h.derived.Load() - before; n != 2 {
				t.Fatalf("%d hash computations, want 2", n)
			}
		})
	}
}

// TestAppPassword_RevokeAndList covers TESTING 218: the list holds the
// profile, the dates and the kind without a hash; a revocation stops the
// password at once and is reported with who revoked it.
func TestAppPassword_RevokeAndList(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	mailPW, err := f.v.GenerateAppPassword(ctx, alice, "mail")
	if err != nil {
		t.Fatal(err)
	}
	f.clk.add(time.Hour)
	if err := f.v.SetAppPassword(ctx, alice, "chat", []byte(goodPW2), nil); err != nil {
		t.Fatal(err)
	}
	list, err := f.v.AppPasswords(alice.Key)
	if err != nil || len(list) != 2 || list[0].Profile != "chat" || list[0].Kind != AppOwn || list[1].Profile != "mail" || list[1].Kind != AppGenerated ||
		!list[1].Set.Equal(list[0].Set.Add(-time.Hour)) || !list[0].Last.IsZero() {
		t.Fatalf("list: %+v, %v", list, err)
	}
	f.clk.add(time.Minute)
	f.v.TouchApp(alice.Key, "mail")
	if list, _ := f.v.AppPasswords(alice.Key); !list[1].Last.Equal(f.clk.now().UTC()) {
		t.Fatalf("last sign-in: %+v", list[1])
	}
	f.ev.take()
	if err := f.v.RevokeAppPassword(alice, "mail", "admin"); err != nil {
		t.Fatal(err)
	}
	evs := f.ev.take()
	schematestCheck(t, evs)
	if len(evs) != 1 || evs[0].Event != events.AppPasswordRevoked || evs[0].Profile != "mail" || evs[0].Data["by"] != "admin" {
		t.Fatalf("events: %+v", evs)
	}
	if out, _ := f.v.CheckApp(ctx, alice.Key, "mail", []byte(mailPW)); out != NoPassword {
		t.Fatalf("revoked password: %v", out)
	}
	if err := f.v.RevokeAppPassword(alice, "mail", "admin"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked twice: %v", err)
	}
	if n, err := f.v.RevokeAppPasswords(alice, alice.Name); n != 1 || err != nil {
		t.Fatalf("revoke all: %d, %v", n, err)
	}
	if _, err := f.st.Get(store.BucketAppPasswords, alice.Key); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("empty record kept: %v", err)
	}
	if n, err := f.v.RevokeAppPasswords(alice, alice.Name); n != 0 || err != nil {
		t.Fatalf("revoke all without any: %d, %v", n, err)
	}
}

// TestAppPassword_TouchBounded: the last sign-in is written at most once
// an hour.
func TestAppPassword_TouchBounded(t *testing.T) {
	f := newFixture(t)
	if _, err := f.v.GenerateAppPassword(context.Background(), alice, "mail"); err != nil {
		t.Fatal(err)
	}
	f.v.TouchApp(alice.Key, "mail")
	first := f.clk.now().UTC()
	f.clk.add(30 * time.Minute)
	f.v.TouchApp(alice.Key, "mail")
	if list, _ := f.v.AppPasswords(alice.Key); !list[0].Last.Equal(first) {
		t.Fatalf("written again within the hour: %+v", list[0])
	}
	f.clk.add(31 * time.Minute)
	f.v.TouchApp(alice.Key, "mail")
	if list, _ := f.v.AppPasswords(alice.Key); !list[0].Last.Equal(f.clk.now().UTC()) {
		t.Fatalf("not written after the hour: %+v", list[0])
	}
}

// TestAppPassword_Erased covers TESTING 219: the passwords of
// applications are secrets of the account and go with them.
func TestAppPassword_Erased(t *testing.T) {
	f := newFixture(t)
	if _, err := f.v.GenerateAppPassword(context.Background(), alice, "mail"); err != nil {
		t.Fatal(err)
	}
	if has, err := f.v.HasSecrets(alice.Key); !has || err != nil {
		t.Fatalf("HasSecrets: %v, %v", has, err)
	}
	if keys, _ := f.v.SecretKeys(); !keys[alice.Key] {
		t.Fatalf("SecretKeys: %v", keys)
	}
	if deleted, err := f.v.DeleteSecrets(alice.Key); !deleted || err != nil {
		t.Fatalf("DeleteSecrets: %v, %v", deleted, err)
	}
	if has, _ := f.v.HasApp(alice.Key, "mail"); has {
		t.Fatal("password of the application kept")
	}
}

// TestAppPassword_CostsLearned: the placeholder learns the costs of the
// hashes of applications too, so a wrong name is not faster than a wrong
// password of an application with slower costs.
func TestAppPassword_CostsLearned(t *testing.T) {
	f := newFixture(t)
	slow := Params{Memory: fastParams.Memory * 2, Time: fastParams.Time, Threads: fastParams.Threads}
	f.v.h.p = slow
	if _, err := f.v.GenerateAppPassword(context.Background(), alice, "mail"); err != nil {
		t.Fatal(err)
	}
	f.v.h.p = fastParams
	if err := f.v.Configure(f.defaultsConfig); err != nil {
		t.Fatal(err)
	}
	f.v.h.p = fastParams
	f.v.learnCosts()
	if got := f.v.h.placeholder(); got.work() < slow.work() {
		t.Fatalf("placeholder %+v cheaper than the stored hash %+v", got, slow)
	}
}

// TestAppPassword_NoNTHash covers TESTING 219 on the vault side: a member
// of the group of [vault.nt_hash] gets no NT hash for a password of an
// application, set or used; the NT hash of the own password stays.
func TestAppPassword_NoNTHash(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.v.SetNT("cn=radius,ou=groups,dc=example,dc=org", map[string]struct{}{alice.Key: {}})
	if err := f.v.SetPassword(ctx, alice, []byte(goodPW), ViaLink); err != nil {
		t.Fatal(err)
	}
	gen, err := f.v.GenerateAppPassword(ctx, alice, "mail")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.v.SetAppPassword(ctx, alice, "vpn", []byte(goodPW2), nil); err != nil {
		t.Fatal(err)
	}
	if out, err := f.v.CheckApp(ctx, alice.Key, "mail", []byte(gen)); out != OK || err != nil {
		t.Fatalf("CheckApp: %v %v", out, err)
	}
	if _, app, err := f.v.CheckMainOrApp(ctx, alice.Key, "vpn", []byte(goodPW2)); app != OK || err != nil {
		t.Fatalf("CheckMainOrApp: %v %v", app, err)
	}
	if got := f.ntOfRecord(t, alice.Key); got != ntHash([]byte(goodPW)) {
		t.Errorf("NT hash of the own password = %q", got)
	}
	raw, err := f.v.st.Get(store.BucketAppPasswords, alice.Key)
	if err != nil {
		t.Fatal(err)
	}
	for _, pw := range []string{gen, goodPW2} {
		if strings.Contains(string(raw), ntHash([]byte(pw))) {
			t.Errorf("an NT hash of a password of an application in %s", raw)
		}
	}
	if n, err := f.v.NTCount(); n != 1 || err != nil {
		t.Fatalf("NTCount = %d %v", n, err)
	}
}

// TestAppPassword_RevokedByReset covers TESTING 218 on the vault side: a
// password set with a link of an administrator revokes the passwords of
// applications (by the administrator); a change by the person and a
// console link do not.
func TestAppPassword_RevokedByReset(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if err := f.v.SetPassword(ctx, alice, []byte(goodPW), ViaLink); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.GenerateAppPassword(ctx, alice, "mail"); err != nil {
		t.Fatal(err)
	}
	if err := f.v.SetAppPassword(ctx, alice, "chat", []byte("Chat-staple-battery-3"), nil); err != nil {
		t.Fatal(err)
	}
	if err := f.v.SetPassword(ctx, alice, []byte(goodPW2), ViaChange); err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.CreateLink(alice, PurposeConsole, "admin"); err != nil {
		t.Fatal(err)
	}
	if list, err := f.v.AppPasswords(alice.Key); len(list) != 2 || err != nil {
		t.Fatalf("after a change by the person: %+v %v", list, err)
	}
	l, err := f.v.CreateLink(alice, PurposePassword, "anna.admin")
	if err != nil {
		t.Fatal(err)
	}
	f.ev.take()
	if err := f.v.SetPasswordByLink(ctx, &alice, l.Code, []byte("Reset-staple-battery-4")); err != nil {
		t.Fatal(err)
	}
	if list, err := f.v.AppPasswords(alice.Key); len(list) != 0 || err != nil {
		t.Fatalf("after a reset: %+v %v", list, err)
	}
	var revoked []string
	for _, e := range f.ev.take() {
		if e.Event == events.AppPasswordRevoked {
			if e.Data["by"] != "anna.admin" {
				t.Errorf("revoked by %v", e.Data["by"])
			}
			revoked = append(revoked, e.Profile)
		}
	}
	if !slices.Equal(revoked, []string{"chat", "mail"}) {
		t.Fatalf("revoked %v", revoked)
	}
}
