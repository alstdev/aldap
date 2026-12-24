package vault

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"aldap/internal/store"
)

// TestPolicy_StoreOverride covers TESTING 77: a value kept in the store
// wins over the configuration, and a reset returns to it.
func TestPolicy_StoreOverride(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	p, err := f.v.Policy()
	if err != nil || !reflect.DeepEqual(p, DefaultPolicy()) {
		t.Fatalf("policy of the configuration: %+v %v", p, err)
	}
	if o, err := f.v.PolicyOverride(); err != nil || !o.Empty() {
		t.Fatalf("no override yet: %+v %v", o, err)
	}
	n, off := 20, false
	if err := f.v.SetPolicyOverride(PolicyOverride{MinLength: &n, RequireSymbol: &off}); err != nil {
		t.Fatal(err)
	}
	want := DefaultPolicy()
	want.MinLength, want.RequireSymbol = 20, false
	if p, _ := f.v.Policy(); !reflect.DeepEqual(p, want) {
		t.Fatalf("policy with the override: %+v", p)
	}
	// The override is what applies to a new password.
	if got := rules(f.v.SetPassword(ctx, alice, []byte("Abcdefghijklmno-1"), ViaLink)); !reflect.DeepEqual(got, []Rule{RuleMinLength}) {
		t.Fatalf("17 characters under min_length 20: %v", got)
	}
	if err := f.v.SetPassword(ctx, alice, []byte("Abcdefghijklmnopqrs1"), ViaLink); err != nil {
		t.Fatalf("no symbol under the override: %v", err)
	}
	// A reload changes the configuration below the override: the stored
	// values still win, the others follow the file.
	c := f.defaultsConfig
	c.Policy.MinLength, c.Policy.History = 30, 9
	if err := f.v.Configure(c); err != nil {
		t.Fatal(err)
	}
	if p, _ := f.v.Policy(); p.MinLength != 20 || p.History != 9 {
		t.Fatalf("after a reload: %+v", p)
	}
	// It survives a restart: another vault over the same store.
	if p, _ := f.open(t, f.st).Policy(); p.MinLength != 20 || p.RequireSymbol {
		t.Fatalf("after a restart: %+v", p)
	}
	if o, _ := f.v.PolicyOverride(); o.MinLength == nil || *o.MinLength != 20 || o.RequireSymbol == nil || *o.RequireSymbol || o.History != nil {
		t.Fatalf("stored override: %+v", o)
	}

	// An override that makes the policy invalid is refused and changes
	// nothing.
	low := 7
	if err := f.v.SetPolicyOverride(PolicyOverride{MinLength: &low}); err == nil {
		t.Fatal("min_length 7 accepted")
	}
	short := 10
	if err := f.v.SetPolicyOverride(PolicyOverride{MaxLength: &short}); err == nil {
		t.Fatal("max_length below min_length accepted")
	}
	if p, _ := f.v.Policy(); p.MinLength != 20 {
		t.Fatalf("a refused override changed the policy: %+v", p)
	}

	if err := f.v.ResetPolicy(); err != nil {
		t.Fatal(err)
	}
	if p, _ := f.v.Policy(); !reflect.DeepEqual(p, c.Policy) {
		t.Fatalf("after the reset: %+v", p)
	}
	if _, err := f.st.Get(store.BucketSettings, settingPolicy); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the reset left the record: %v", err)
	}
	if err := f.v.ResetPolicy(); err != nil {
		t.Fatalf("second reset: %v", err)
	}
	// An empty override is a reset.
	if err := f.v.SetPolicyOverride(PolicyOverride{MinLength: &n}); err != nil {
		t.Fatal(err)
	}
	if err := f.v.SetPolicyOverride(PolicyOverride{}); err != nil {
		t.Fatal(err)
	}
	if o, _ := f.v.PolicyOverride(); !o.Empty() {
		t.Fatalf("after an empty override: %+v", o)
	}
}

func TestTransition_Settings(t *testing.T) {
	f := newFixture(t)
	configured := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	if got := f.v.Transition("local", configured); !got.Equal(configured) {
		t.Fatalf("no stored value: %s", got)
	}
	if got := f.v.Transition("local", time.Time{}); !got.IsZero() {
		t.Fatalf("nothing configured: %s", got)
	}
	if _, ok, err := f.v.TransitionOverride("local"); ok || err != nil {
		t.Fatalf("no stored value: %v %v", ok, err)
	}
	until := time.Date(2027, 1, 31, 10, 0, 0, 0, time.FixedZone("x", 7200))
	if err := f.v.SetTransition("local", until); err != nil {
		t.Fatal(err)
	}
	if got := f.v.Transition("local", configured); !got.Equal(until) {
		t.Fatalf("stored value: %s", got)
	}
	if got, ok, err := f.v.TransitionOverride("local"); !ok || err != nil || !got.Equal(until) || got.Location() != time.UTC {
		t.Fatalf("stored value: %s %v %v", got, ok, err)
	}
	// Per profile.
	if got := f.v.Transition("other", configured); !got.Equal(configured) {
		t.Fatalf("another profile: %s", got)
	}
	// It survives a restart.
	if got := f.open(t, f.st).Transition("local", configured); !got.Equal(until) {
		t.Fatalf("after a restart: %s", got)
	}
	// A stored zero ends the period whatever the file says.
	if err := f.v.SetTransition("local", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if got := f.v.Transition("local", configured); !got.IsZero() {
		t.Fatalf("stored end: %s", got)
	}
	if err := f.v.ResetTransition("local"); err != nil {
		t.Fatal(err)
	}
	if got := f.v.Transition("local", configured); !got.Equal(configured) {
		t.Fatalf("after the reset: %s", got)
	}
	for _, bad := range []string{"", "a/b", "a\x00"} {
		if err := f.v.SetTransition(bad, until); err == nil {
			t.Errorf("profile name %q accepted", bad)
		}
	}
}

// TestCapture_Settings: the end of keeping passwords at sign-in kept in
// the store takes precedence over the configuration until it is reset; a
// stored zero ends it whatever the file says.
func TestCapture_Settings(t *testing.T) {
	f := newFixture(t)
	configured := time.Date(2026, 12, 31, 18, 0, 0, 0, time.UTC)
	if got := f.v.CaptureUntil(configured); !got.Equal(configured) {
		t.Fatalf("no stored value: %s", got)
	}
	if _, ok, err := f.v.CaptureOverride(); ok || err != nil {
		t.Fatalf("no stored value: %v %v", ok, err)
	}
	until := time.Date(2027, 1, 31, 23, 59, 59, 0, time.FixedZone("x", 7200))
	if err := f.v.SetCaptureUntil(until); err != nil {
		t.Fatal(err)
	}
	if got := f.v.CaptureUntil(configured); !got.Equal(until) {
		t.Fatalf("stored value: %s", got)
	}
	if got := f.v.CaptureUntil(time.Time{}); !got.Equal(until) {
		t.Fatalf("stored value, nothing configured: %s", got)
	}
	if got, ok, err := f.v.CaptureOverride(); !ok || err != nil || !got.Equal(until) || got.Location() != time.UTC {
		t.Fatalf("stored value: %s %v %v", got, ok, err)
	}
	if got := f.open(t, f.st).CaptureUntil(configured); !got.Equal(until) {
		t.Fatalf("after a restart: %s", got)
	}
	// The transition period of a profile is another setting.
	if got := f.v.Transition("local", configured); !got.Equal(configured) {
		t.Fatalf("transition: %s", got)
	}
	if err := f.v.SetCaptureUntil(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if got := f.v.CaptureUntil(configured); !got.IsZero() {
		t.Fatalf("stored end: %s", got)
	}
	if err := f.v.ResetCaptureUntil(); err != nil {
		t.Fatal(err)
	}
	if got := f.v.CaptureUntil(configured); !got.Equal(configured) {
		t.Fatalf("after the reset: %s", got)
	}
	if _, ok, err := f.v.CaptureOverride(); ok || err != nil {
		t.Fatalf("after the reset: %v %v", ok, err)
	}
}

func TestSettings_StoreFailures(t *testing.T) {
	// A locked store: no transition period (own passwords only) and no
	// policy.
	f := newFixture(t)
	st, _, _, _ := newStore(t)
	v := f.open(t, st)
	configured := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	if got := v.Transition("local", configured); !got.IsZero() {
		t.Fatalf("locked store: transition until %s", got)
	}
	if got := v.CaptureUntil(configured); !got.IsZero() {
		t.Fatalf("locked store: passwords kept until %s", got)
	}
	if _, _, err := v.CaptureOverride(); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("CaptureOverride, locked: %v", err)
	}
	if err := v.SetCaptureUntil(configured); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("SetCaptureUntil, locked: %v", err)
	}
	if _, _, err := v.TransitionOverride("local"); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("TransitionOverride, locked: %v", err)
	}
	if _, err := v.PolicyOverride(); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("PolicyOverride, locked: %v", err)
	}
	n := 20
	if err := v.SetPolicyOverride(PolicyOverride{MinLength: &n}); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("SetPolicyOverride, locked: %v", err)
	}
	if err := v.SetTransition("local", configured); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("SetTransition, locked: %v", err)
	}
	if err := v.ResetPolicy(); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("ResetPolicy, locked: %v", err)
	}

	// Unreadable settings are an error, not the defaults.
	for _, key := range []string{settingPolicy, settingTransitionPrefix + "local", settingCapture} {
		g := newFixture(t)
		if err := g.st.Put(store.BucketSettings, key, []byte("{")); err != nil {
			t.Fatal(err)
		}
		if _, err := g.v.Policy(); !errors.Is(err, store.ErrCorrupted) {
			t.Fatalf("%s: %v", key, err)
		}
		if err := g.v.SetPassword(context.Background(), alice, []byte(goodPW), ViaLink); !errors.Is(err, store.ErrCorrupted) {
			t.Fatalf("%s: SetPassword: %v", key, err)
		}
		if got := g.v.Transition("local", configured); !got.IsZero() {
			t.Fatalf("%s: transition until %s", key, got)
		}
		if got := g.v.CaptureUntil(configured); !got.IsZero() {
			t.Fatalf("%s: passwords kept until %s", key, got)
		}
	}
	// A key of a later version is left alone.
	g := newFixture(t)
	if err := g.st.Put(store.BucketSettings, "later", []byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := g.v.Policy(); err != nil {
		t.Fatalf("unknown setting: %v", err)
	}
}

func TestLinkTTL_Settings(t *testing.T) {
	f := newFixture(t)
	configured := f.defaultsConfig.LinkTTL
	if got := f.v.LinkTTL(); got != configured {
		t.Fatalf("no stored value: %s", got)
	}
	if _, ok, err := f.v.LinkTTLOverride(); ok || err != nil {
		t.Fatalf("no stored value: %v %v", ok, err)
	}
	for _, bad := range []time.Duration{0, MinLinkTTL - time.Second, MaxLinkTTL + time.Second, MinLinkTTL + time.Millisecond} {
		if err := f.v.SetLinkTTL(bad); err == nil {
			t.Errorf("lifetime %s accepted", bad)
		}
	}
	if err := f.v.SetLinkTTL(2 * time.Hour); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := f.v.LinkTTLOverride(); !ok || err != nil || got != 2*time.Hour {
		t.Fatalf("stored value: %s %v %v", got, ok, err)
	}
	// A new link lives as long as the store says; it survives a restart.
	l, err := f.open(t, f.st).CreateLink(alice, PurposePassword, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if want := f.clk.now().Add(2 * time.Hour); !l.Expires.Equal(want) {
		t.Fatalf("link expires %s, want %s", l.Expires, want)
	}
	if err := f.v.ResetLinkTTL(); err != nil {
		t.Fatal(err)
	}
	if got := f.v.LinkTTL(); got != configured {
		t.Fatalf("after the reset: %s", got)
	}
	// A stored value outside the bounds is ignored.
	if err := f.st.Put(store.BucketSettings, settingLink, []byte(`{"ttl_s":1}`)); err != nil {
		t.Fatal(err)
	}
	f.v.forget()
	if got := f.v.LinkTTL(); got != configured {
		t.Fatalf("stored value out of bounds: %s", got)
	}
	// Unreadable: the configuration applies to links, the error is reported.
	if err := f.st.Put(store.BucketSettings, settingLink, []byte("{")); err != nil {
		t.Fatal(err)
	}
	f.v.forget()
	if _, _, err := f.v.LinkTTLOverride(); !errors.Is(err, store.ErrCorrupted) {
		t.Fatalf("unreadable setting: %v", err)
	}
	if got := f.v.LinkTTL(); got != configured {
		t.Fatalf("unreadable setting: %s", got)
	}
	// A locked store.
	st, _, _, _ := newStore(t)
	v := f.open(t, st)
	if err := v.SetLinkTTL(time.Hour); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("SetLinkTTL, locked: %v", err)
	}
	if err := v.ResetLinkTTL(); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("ResetLinkTTL, locked: %v", err)
	}
}
