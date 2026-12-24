package vault

import (
	"slices"
	"testing"
)

// TestChanged_EverySecret: Options.Changed is told of every secret that was
// set or removed, after the change and with no lock held, and not of a
// refused change.
func TestChanged_EverySecret(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	var got []string
	f.v.onChange = func(a Account, secret, by string) {
		// A lock still held would stop this.
		if _, err := f.v.HasOwn(a.Key); err != nil {
			t.Error(err)
		}
		f.v.passwords.lock(a.Key)()
		f.v.totpMu.Lock()
		got = append(got, a.Key+" "+secret+" "+by)
		f.v.totpMu.Unlock()
	}
	want := func(what string, w ...string) {
		t.Helper()
		if !slices.Equal(got, w) {
			t.Errorf("%s: %q, want %q", what, got, w)
		}
		got = nil
	}
	ctx := t.Context()
	k := alice.Key
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	refused := func(err error) {
		t.Helper()
		if err == nil {
			t.Error("the change was not refused")
		}
	}
	refused(f.v.SetPassword(ctx, alice, []byte("short"), ViaSelfEnroll))
	refused(f.v.RemovePassword(alice, "keeper"))
	refused(f.v.ResetTOTP(alice, "keeper"))
	refused(f.v.RevokeAppPassword(alice, "vpn", "keeper"))
	refused(f.v.SetAppPassword(ctx, alice, "vpn", []byte("short"), nil))
	refused(f.v.DeleteConsolePassword(k))
	if _, err := f.v.GenerateAppPassword(ctx, alice, ""); err == nil {
		t.Error("no profile: the change was not refused")
	}
	n, err := f.v.RevokeAppPasswords(alice, "keeper")
	ok(err)
	if n != 0 {
		t.Errorf("%d passwords of applications", n)
	}
	want("refused")

	ok(f.v.SetPassword(ctx, alice, []byte(goodPW), ViaSelfEnroll))
	want("password", k+" password "+alice.Name)
	secret := f.enroll(t, alice)
	want("totp", k+" totp "+alice.Name)
	refused(f.v.EnrollTOTP(alice, secret, "000000", alice.Name, OriginSelf))
	_, err = f.v.GenerateAppPassword(ctx, alice, "vpn")
	ok(err)
	ok(f.v.SetAppPassword(ctx, alice, "mail", []byte(goodPW2), nil))
	want("applications", k+" app_password "+alice.Name, k+" app_password "+alice.Name)
	ok(f.v.RevokeAppPassword(alice, "vpn", "keeper"))
	_, err = f.v.RevokeAppPasswords(alice, "keeper")
	ok(err)
	want("revoked", k+" app_password keeper", k+" app_password keeper")
	h, err := f.v.ConsoleHash(ctx, alice, []byte(consolePW))
	ok(err)
	ok(f.v.PutConsolePassword(alice, h, "keeper"))
	want("console", k+" console_password keeper")
	ok(f.v.ResetTOTP(alice, "keeper"))
	ok(f.v.RemovePassword(alice, "keeper"))
	want("removed", k+" totp keeper", k+" password keeper")
	ok(f.v.SetPassword(ctx, alice, []byte(goodPW), ViaSelfEnroll))
	got = nil
	deleted, err := f.v.DeleteSecrets(k, "admin:"+k)
	ok(err)
	if !deleted {
		t.Error("nothing deleted")
	}
	want("deleted", k+" password ", k+" console_password ")
}
