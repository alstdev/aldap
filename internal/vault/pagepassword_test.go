package vault

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/store"
)

// TestRemovePassword covers SPEC §35.7: the own password goes with its
// history, the passwords of applications and the 2FA stay, and the event
// names the administrator.
func TestRemovePassword(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if err := f.v.RemovePassword(alice, "admin"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("without an own password: %v", err)
	}
	for _, pw := range []string{goodPW2, goodPW} {
		if err := f.v.SetPassword(ctx, alice, []byte(pw), ViaLink); err != nil {
			t.Fatal(err)
		}
	}
	app, err := f.v.GenerateAppPassword(ctx, alice, "mail")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.v.GenerateAppPassword(ctx, bob, "chat"); err != nil {
		t.Fatal(err)
	}
	keys, err := f.v.AppPasswordKeys()
	if want := map[string]map[string]bool{"mail": {alice.Key: true}, "chat": {bob.Key: true}}; err != nil || !reflect.DeepEqual(keys, want) {
		t.Fatalf("accounts with passwords of applications: %v %v, want %v", keys, err, want)
	}
	f.ev.take()
	if err := f.v.RemovePassword(alice, "admin"); err != nil {
		t.Fatal(err)
	}
	evs := f.ev.take()
	schematestCheck(t, evs)
	if len(evs) != 1 || evs[0].Event != events.PasswordRemoved || evs[0].Account != alice.Name || !reflect.DeepEqual(evs[0].Data, map[string]any{"by": "admin"}) {
		t.Fatalf("events: %+v", evs)
	}
	if _, err := f.st.Get(store.BucketPasswords, alice.Key); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the record stays: %v", err)
	}
	if out, err := f.v.Check(ctx, alice.Key, []byte(goodPW)); out != NoPassword || err != nil {
		t.Errorf("the removed password: %v %v", out, err)
	}
	if out, err := f.v.CheckApp(ctx, alice.Key, "mail", []byte(app)); out != OK || err != nil {
		t.Errorf("the password of the application: %v %v", out, err)
	}
}

// TestPage_Password: the stored choice of the password that opens the
// page is in force only where there is one, and no other value is.
func TestPage_Password(t *testing.T) {
	directory := config.PortalPasswordDirectory
	for configured, want := range map[string]string{"": "", config.PortalPasswordAldap: directory, directory: directory} {
		f := newFixture(t, func(c *Config) {
			c.Page = Page{Generator: Generator{Kind: GeneratorWords, Words: 4, Length: 20}, Password: configured}
		})
		if err := f.v.SetPageOverride(PageOverride{Password: &directory}); err != nil {
			t.Fatal(err)
		}
		if got, err := f.v.Page(); err != nil || got.Password != want {
			t.Errorf("configured %q: %q %v, want %q", configured, got.Password, err, want)
		}
	}
	for _, v := range []string{"", "ldap", "Directory"} {
		if err := (PageOverride{Password: &v}).Validate(); err == nil {
			t.Errorf("%q is accepted", v)
		}
	}
}
