package vault

import (
	"context"
	"errors"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"aldap/internal/events"
	"aldap/internal/store"
)

var codeForm = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$`)

func TestCode_FormatParse(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		c, err := newCode()
		if err != nil {
			t.Fatal(err)
		}
		shown := FormatCode(c)
		if !codeForm.MatchString(shown) {
			t.Fatalf("code %q", shown)
		}
		back, err := ParseCode(shown)
		if err != nil || back != c {
			t.Fatalf("ParseCode(%q) = %q, %v", shown, back, err)
		}
		seen[c] = true
	}
	if len(seen) != 200 {
		t.Fatalf("%d different codes of 200", len(seen))
	}
	if FormatCode("short") != "short" {
		t.Fatal("FormatCode of a string that is not a code")
	}
	tests := []struct {
		in, want string
	}{
		{"0123-4567-89AB", "0123456789AB"},
		{"0123456789ab", "0123456789AB"},
		{" 0123 4567-89ab ", "0123456789AB"},
		{"OIL0-oil1-ZZZZ", "01100111ZZZZ"},
		{"----0123456789AB", "0123456789AB"},
		{"", ""},
		{"0123-4567-89A", ""},
		{"0123-4567-89ABC", ""},
		{"0123-4567-89AU", ""},
		{"0123-4567-89A!", ""},
		{"0123_4567_89AB", ""},
		{"0123-4567-89A\x00", ""},
		{"0123-4567-89Aї", ""},
		{strings.Repeat("-", maxCodeInput) + "0123456789AB", ""},
	}
	for _, tc := range tests {
		got, err := ParseCode(tc.in)
		if tc.want == "" {
			if !errors.Is(err, errCodeFormat) || got != "" {
				t.Errorf("ParseCode(%q) = %q, %v", tc.in, got, err)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("ParseCode(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
}

// FuzzParseCode: the reader of link codes never panics, reads a bounded
// input, and what it accepts is a canonical code that reads as itself.
func FuzzParseCode(f *testing.F) {
	for _, s := range []string{"", "0123-4567-89AB", "oil0-OIL1-zzzz", " 0123 4567 89ab", "0123-4567-89AU", strings.Repeat("0", 65), "\xff\x00-"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		c, err := ParseCode(s)
		if err != nil {
			if c != "" {
				t.Fatalf("refused input returned %q", c)
			}
			return
		}
		if len(s) > maxCodeInput {
			t.Fatalf("accepted %d bytes", len(s))
		}
		if len(c) != codeSymbols || strings.Trim(c, codeAlphabet) != "" {
			t.Fatalf("not canonical: %q", c)
		}
		if again, err := ParseCode(FormatCode(c)); err != nil || again != c {
			t.Fatalf("canonical form reads as %q, %v", again, err)
		}
	})
}

// wrongCode returns a well-formed code that is not code.
func wrongCode(code string) string {
	if code[0] == '0' {
		return "1" + code[1:]
	}
	return "0" + code[1:]
}

// TestLink_OneUse covers TESTING 78: a link works once.
func TestLink_OneUse(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	l, err := f.v.CreateLink(alice, PurposePassword, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if !codeForm.MatchString(l.Code) || l.Purpose != PurposePassword || !l.Expires.Equal(f.clk.now().Add(30*time.Minute)) {
		t.Fatalf("link %+v", l)
	}
	evs := f.ev.take()
	if len(evs) != 1 || evs[0].Event != events.PasswordLinkCreated || evs[0].Level != events.LevelMedium || evs[0].Account != alice.Name ||
		!reflect.DeepEqual(evs[0].Data, map[string]any{"purpose": "password", "by": "admin", "expires": "2026-10-23T12:30:00Z"}) {
		t.Fatalf("events: %+v", evs)
	}
	// Only an HMAC of the code is kept.
	raw, err := f.st.Get(store.BucketLinks, alice.Key)
	if err != nil {
		t.Fatal(err)
	}
	canonical, _ := ParseCode(l.Code)
	if strings.Contains(string(raw), l.Code) || strings.Contains(string(raw), canonical) {
		t.Fatal("the record holds the code")
	}
	info, ok, err := f.v.LinkOf(alice.Key, PurposePassword)
	if err != nil || !ok || info != (LinkInfo{Purpose: PurposePassword, By: "admin", Created: f.clk.now(), Expires: l.Expires}) {
		t.Fatalf("LinkOf: %+v %v %v", info, ok, err)
	}
	if all, err := f.v.Links(PurposePassword); err != nil || len(all) != 1 || all[alice.Key] != info {
		t.Fatalf("Links: %+v %v", all, err)
	}
	if _, ok, _ := f.v.LinkOf(bob.Key, PurposePassword); ok {
		t.Fatal("LinkOf an account without a link")
	}

	// A password the policy refuses does not cost the link.
	if got := rules(f.v.SetPasswordByLink(ctx, &alice, l.Code, []byte("short"))); len(got) == 0 {
		t.Fatal("weak password accepted")
	}
	if len(f.ev.take()) != 0 {
		t.Fatal("event for a refused password")
	}
	// The code as people type it.
	typed := " " + strings.ToLower(strings.ReplaceAll(l.Code, "-", " "))
	if err := f.v.SetPasswordByLink(ctx, &alice, typed, []byte(goodPW)); err != nil {
		t.Fatal(err)
	}
	if got := f.ev.kinds(t); !reflect.DeepEqual(got, []string{events.PasswordSet, events.PasswordLinkUsed}) {
		t.Fatalf("events of a used link: %v", got)
	}
	if out, _ := f.v.Check(ctx, alice.Key, []byte(goodPW)); out != OK {
		t.Fatal("the password set by the link does not work")
	}
	// The second use is refused.
	if err := f.v.SetPasswordByLink(ctx, &alice, l.Code, []byte(goodPW2)); !errors.Is(err, ErrLink) {
		t.Fatalf("second use: %v", err)
	}
	if out, _ := f.v.Check(ctx, alice.Key, []byte(goodPW2)); out != Wrong {
		t.Fatal("a used link set a password")
	}
	if _, ok, _ := f.v.LinkOf(alice.Key, PurposePassword); ok {
		t.Fatal("a used link is still listed")
	}
	if len(f.ev.take()) != 0 {
		t.Fatal("event for a link that does not exist")
	}
}

// TestLink_Lifetime covers TESTING 78: the lifetime and the sweep.
func TestLink_Lifetime(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	l, err := f.v.CreateLink(alice, PurposePassword, "admin")
	if err != nil {
		t.Fatal(err)
	}
	f.clk.add(30*time.Minute - time.Second)
	if _, ok, _ := f.v.LinkOf(alice.Key, PurposePassword); !ok {
		t.Fatal("link gone before its time")
	}
	if n := f.v.SweepLinks(f.clk.now()); n != 0 {
		t.Fatalf("sweep removed %d valid links", n)
	}
	f.clk.add(time.Second)
	if _, ok, _ := f.v.LinkOf(alice.Key, PurposePassword); ok {
		t.Fatal("expired link listed")
	}
	if all, _ := f.v.Links(PurposePassword); len(all) != 0 {
		t.Fatal("expired link in Links")
	}
	f.ev.take()
	if err := f.v.SetPasswordByLink(ctx, &alice, l.Code, []byte(goodPW)); !errors.Is(err, ErrLink) {
		t.Fatalf("expired link: %v", err)
	}
	if has, _ := f.v.Has(alice.Key); has {
		t.Fatal("an expired link set a password")
	}
	evs := f.ev.take()
	if len(evs) != 1 || evs[0].Event != events.PasswordLinkRevoked || evs[0].Data["reason"] != RevokedExpired || evs[0].Level != events.LevelLow {
		t.Fatalf("events: %+v", evs)
	}
	if _, err := f.st.Get(store.BucketLinks, alice.Key); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expired link kept: %v", err)
	}

	// The sweep removes what expired and nothing else.
	if _, err := f.v.CreateLink(alice, PurposePassword, "admin"); err != nil {
		t.Fatal(err)
	}
	f.clk.add(20 * time.Minute)
	if _, err := f.v.CreateLink(bob, PurposeConsole, "admin"); err != nil {
		t.Fatal(err)
	}
	f.clk.add(15 * time.Minute)
	f.ev.take()
	if n := f.v.SweepLinks(f.clk.now()); n != 1 {
		t.Fatalf("sweep removed %d links", n)
	}
	evs = f.ev.take()
	schematestCheck(t, evs)
	if len(evs) != 1 || evs[0].Account != alice.Name || evs[0].Data["reason"] != RevokedExpired {
		t.Fatalf("events of the sweep: %+v", evs)
	}
	if all, _ := f.v.Links(PurposePassword); len(all) != 0 {
		t.Fatalf("password links after the sweep: %+v", all)
	}
	if all, _ := f.v.Links(PurposeConsole); len(all) != 1 || all[bob.Key].Purpose != PurposeConsole {
		t.Fatalf("admin panel links after the sweep: %+v", all)
	}

	// The lifetime follows the configuration in force.
	c := f.defaultsConfig
	c.LinkTTL = 5 * time.Minute
	if err := f.v.Configure(c); err != nil {
		t.Fatal(err)
	}
	l, err = f.v.CreateLink(alice, PurposePassword, "admin")
	if err != nil || !l.Expires.Equal(f.clk.now().Add(5*time.Minute)) {
		t.Fatalf("link after a reload: %+v %v", l, err)
	}
}

func schematestCheck(t *testing.T, evs []events.Event) {
	t.Helper()
	s := &sink{ev: evs}
	s.kinds(t)
}

// TestLink_Replace covers TESTING 78: a new link revokes the old one.
func TestLink_Replace(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	old, err := f.v.CreateLink(alice, PurposePassword, "admin")
	if err != nil {
		t.Fatal(err)
	}
	f.ev.take()
	fresh, err := f.v.CreateLink(alice, PurposePassword, "other-admin")
	if err != nil {
		t.Fatal(err)
	}
	if old.Code == fresh.Code {
		t.Fatal("the same code twice")
	}
	evs := f.ev.take()
	schematestCheck(t, evs)
	if len(evs) != 2 || evs[0].Event != events.PasswordLinkRevoked || evs[0].Data["reason"] != RevokedReplaced ||
		evs[0].Data["by"] != "other-admin" || evs[1].Event != events.PasswordLinkCreated {
		t.Fatalf("events: %+v", evs)
	}
	if err := f.v.SetPasswordByLink(ctx, &alice, old.Code, []byte(goodPW)); !errors.Is(err, ErrLink) {
		t.Fatalf("replaced link: %v", err)
	}
	if err := f.v.SetPasswordByLink(ctx, &alice, fresh.Code, []byte(goodPW)); err != nil {
		t.Fatalf("new link: %v", err)
	}

	// An administrator revokes a link.
	l, err := f.v.CreateLink(bob, PurposePassword, "admin")
	if err != nil {
		t.Fatal(err)
	}
	f.ev.take()
	if err := f.v.RevokeLink(bob, PurposePassword, "admin"); err != nil {
		t.Fatal(err)
	}
	evs = f.ev.take()
	schematestCheck(t, evs)
	if len(evs) != 1 || evs[0].Event != events.PasswordLinkRevoked || evs[0].Data["reason"] != RevokedByAdmin || evs[0].Data["by"] != "admin" {
		t.Fatalf("events of a revocation: %+v", evs)
	}
	if err := f.v.SetPasswordByLink(ctx, &bob, l.Code, []byte(goodPW)); !errors.Is(err, ErrLink) {
		t.Fatalf("revoked link: %v", err)
	}
	if err := f.v.RevokeLink(bob, PurposePassword, "admin"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoking nothing: %v", err)
	}
}

// TestLink_Attempts covers TESTING 78: five wrong codes revoke the link,
// and a wrong name answers like a wrong code.
func TestLink_Attempts(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	l, err := f.v.CreateLink(alice, PurposePassword, "admin")
	if err != nil {
		t.Fatal(err)
	}
	f.ev.take()
	bad := wrongCode(l.Code)

	// One answer for every wrong pair.
	wrongName := f.v.SetPasswordByLink(ctx, nil, l.Code, []byte(goodPW))
	otherAccount := f.v.SetPasswordByLink(ctx, &bob, l.Code, []byte(goodPW))
	malformed := f.v.SetPasswordByLink(ctx, nil, "not a code", []byte(goodPW))
	for name, err := range map[string]error{"unknown name": wrongName, "account without a link": otherAccount, "unknown name, malformed code": malformed} {
		if !errors.Is(err, ErrLink) || err.Error() != ErrLink.Error() {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if len(f.ev.take()) != 0 {
		t.Fatal("events for a name without a link")
	}
	// Those did not count against the link of alice.
	if r, _ := f.v.link(store.BucketLinks, alice.Key); r.Attempts != 0 {
		t.Fatalf("attempts after wrong names: %d", r.Attempts)
	}

	for i := 1; i <= 4; i++ {
		code := bad
		if i == 2 {
			code = "garbage" // a malformed code counts as well
		}
		err := f.v.SetPasswordByLink(ctx, &alice, code, []byte(goodPW))
		if !errors.Is(err, ErrLink) || err.Error() != wrongName.Error() {
			t.Fatalf("wrong code %d: %v", i, err)
		}
		if r, _ := f.v.link(store.BucketLinks, alice.Key); r == nil || r.Attempts != i {
			t.Fatalf("after wrong code %d: %+v", i, r)
		}
	}
	if len(f.ev.take()) != 0 {
		t.Fatal("events before the limit")
	}
	if err := f.v.SetPasswordByLink(ctx, &alice, bad, []byte(goodPW)); !errors.Is(err, ErrLink) {
		t.Fatalf("fifth wrong code: %v", err)
	}
	evs := f.ev.take()
	schematestCheck(t, evs)
	if len(evs) != 1 || evs[0].Event != events.PasswordLinkRevoked || evs[0].Data["reason"] != RevokedAttempts || evs[0].Level != events.LevelMedium {
		t.Fatalf("events at the limit: %+v", evs)
	}
	// The right code no longer works.
	if err := f.v.SetPasswordByLink(ctx, &alice, l.Code, []byte(goodPW)); !errors.Is(err, ErrLink) {
		t.Fatalf("right code after the limit: %v", err)
	}
	if has, _ := f.v.Has(alice.Key); has {
		t.Fatal("a revoked link set a password")
	}

	// Four wrong codes, then the right one: the link works.
	l, err = f.v.CreateLink(alice, PurposePassword, "admin")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 4; i++ {
		_ = f.v.SetPasswordByLink(ctx, &alice, wrongCode(l.Code), []byte(goodPW))
	}
	if err := f.v.SetPasswordByLink(ctx, &alice, l.Code, []byte(goodPW)); err != nil {
		t.Fatalf("right code after four wrong ones: %v", err)
	}

	// The limit follows the configuration.
	c := f.defaultsConfig
	c.LinkMaxAttempts = 1
	if err := f.v.Configure(c); err != nil {
		t.Fatal(err)
	}
	f.v.h.p = fastParams
	l, _ = f.v.CreateLink(bob, PurposePassword, "admin")
	_ = f.v.SetPasswordByLink(ctx, &bob, wrongCode(l.Code), []byte(goodPW))
	if _, err := f.st.Get(store.BucketLinks, bob.Key); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("max_attempts = 1: link kept after a wrong code: %v", err)
	}
}

// TestLink_Purpose covers TESTING 79: a link works for its purpose only,
// and the links of two purposes of one account live side by side.
func TestLink_Purpose(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	pw, err := f.v.CreateLink(alice, PurposePassword, "admin")
	if err != nil {
		t.Fatal(err)
	}
	l, err := f.v.CreateLink(alice, PurposeConsole, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.v.SetPasswordByLink(ctx, &alice, l.Code, []byte(goodPW)); !errors.Is(err, ErrLink) {
		t.Fatalf("a 2FA link set a password: %v", err)
	}
	if has, _ := f.v.Has(alice.Key); has {
		t.Fatal("a 2FA link set a password")
	}
	ran := false
	if err := f.v.RedeemLink(&alice, l.Code, PurposeConsole, func() error { ran = true; return nil }); err != nil || !ran {
		t.Fatalf("link for its own purpose: %v, action ran: %v", err, ran)
	}
	if _, ok, _ := f.v.LinkOf(alice.Key, PurposeConsole); ok {
		t.Fatal("a used link is kept")
	}
	if _, ok, _ := f.v.LinkOf(alice.Key, PurposePassword); !ok {
		t.Fatal("the admin panel link removed the password link")
	}
	if err := f.v.SetPasswordByLink(ctx, &alice, pw.Code, []byte(goodPW)); err != nil {
		t.Fatalf("password link beside an admin panel link: %v", err)
	}

	l, err = f.v.CreateLink(bob, PurposePassword, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.v.RedeemLink(&bob, l.Code, PurposeConsole, func() error { t.Error("action ran"); return nil }); !errors.Is(err, ErrLink) {
		t.Fatalf("a password link used for 2FA: %v", err)
	}
	// An action that fails keeps the link.
	failed := errors.New("action failed")
	if err := f.v.RedeemLink(&bob, l.Code, PurposePassword, func() error { return failed }); !errors.Is(err, failed) {
		t.Fatalf("failing action: %v", err)
	}
	if err := f.v.SetPasswordByLink(ctx, &bob, l.Code, []byte(goodPW)); err != nil {
		t.Fatalf("link after a failed action: %v", err)
	}

	// The three links of an account live side by side, and none of them
	// passes for another.
	codes := map[string]string{}
	for _, purpose := range []string{PurposePassword, PurposeConsole, PurposeTOTP} {
		l, err := f.v.CreateLink(alice, purpose, "admin")
		if err != nil {
			t.Fatal(err)
		}
		codes[purpose] = l.Code
	}
	for own, code := range codes {
		for purpose := range codes {
			if purpose == own {
				continue
			}
			if err := f.v.RedeemLink(&alice, code, purpose, func() error { t.Error("action ran"); return nil }); !errors.Is(err, ErrLink) {
				t.Fatalf("a link for %s used for %s: %v", own, purpose, err)
			}
		}
	}
	for own, code := range codes {
		if err := f.v.RedeemLink(&alice, code, own, func() error { return nil }); err != nil {
			t.Fatalf("a link for %s: %v", own, err)
		}
	}

	if _, err := f.v.CreateLink(alice, "login", "admin"); err == nil {
		t.Fatal("unknown purpose accepted")
	}
	if err := f.v.RedeemLink(&alice, l.Code, "login", func() error { return nil }); err == nil || errors.Is(err, ErrLink) {
		t.Fatalf("unknown purpose: %v", err)
	}
	if _, err := f.v.CreateLink(Account{Name: "x"}, PurposePassword, "admin"); err == nil {
		t.Fatal("account without a key accepted")
	}
}

// TestLink_BoundToStore: a code is checked under a key of the store, so
// the record of one account does not verify for another.
func TestLink_BoundToStore(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	l, err := f.v.CreateLink(alice, PurposePassword, "admin")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := f.st.Get(store.BucketLinks, alice.Key)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.Put(store.BucketLinks, bob.Key, raw); err != nil {
		t.Fatal(err)
	}
	if err := f.v.SetPasswordByLink(ctx, &bob, l.Code, []byte(goodPW)); !errors.Is(err, ErrLink) {
		t.Fatalf("a record copied to another account verified: %v", err)
	}
}

func TestLink_StoreFailures(t *testing.T) {
	f := newFixture(t)
	if err := f.st.Put(store.BucketLinks, alice.Key, []byte("{")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.v.LinkOf(alice.Key, PurposePassword); !errors.Is(err, store.ErrCorrupted) {
		t.Fatalf("LinkOf: %v", err)
	}
	if _, err := f.v.Links(PurposePassword); !errors.Is(err, store.ErrCorrupted) {
		t.Fatalf("Links: %v", err)
	}
	if _, err := f.v.CreateLink(alice, PurposePassword, "admin"); !errors.Is(err, store.ErrCorrupted) {
		t.Fatalf("CreateLink: %v", err)
	}
	if err := f.v.RedeemLink(&alice, "0123-4567-89AB", PurposePassword, func() error { return nil }); !errors.Is(err, store.ErrCorrupted) {
		t.Fatalf("RedeemLink: %v", err)
	}
	if n := f.v.SweepLinks(f.clk.now()); n != 0 {
		t.Fatalf("sweep removed %d unreadable links", n)
	}

	st, _, _, _ := newStore(t)
	v := f.open(t, st)
	if _, err := v.CreateLink(alice, PurposePassword, "admin"); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("CreateLink, locked: %v", err)
	}
	if err := v.RedeemLink(&alice, "0123-4567-89AB", PurposePassword, func() error { return nil }); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("RedeemLink, locked: %v", err)
	}
	if err := v.RedeemLink(nil, "0123-4567-89AB", PurposePassword, func() error { return nil }); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("RedeemLink of an unknown name, locked: %v", err)
	}
	if err := v.RevokeLink(alice, PurposePassword, "admin"); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("RevokeLink, locked: %v", err)
	}
	if _, _, err := v.LinkOf(alice.Key, PurposePassword); !errors.Is(err, store.ErrLocked) {
		t.Fatalf("LinkOf, locked: %v", err)
	}
	if n := v.SweepLinks(f.clk.now()); n != 0 {
		t.Fatalf("sweep on a locked store: %d", n)
	}
}

// TestLink_Moved: a link record moved to another account key with
// MovedLink keeps its code (SPEC §16.1, scenario 157); TestLink_BoundToStore
// shows that a record copied without it does not.
func TestLink_Moved(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	l, err := f.v.CreateLink(alice, PurposePassword, "admin")
	if err != nil {
		t.Fatal(err)
	}
	moved := Account{Key: "moved-" + alice.Key, Name: alice.Name, Names: alice.Names}
	done, left, err := f.st.MoveKeys([]store.Move{{Bucket: store.BucketLinks, From: alice.Key, To: moved.Key, Edit: MovedLink(alice.Key)}}, nil)
	if err != nil || len(done) != 1 || len(left) != 0 {
		t.Fatalf("move: %v %v %v", done, left, err)
	}
	if err := f.v.SetPasswordByLink(ctx, &alice, l.Code, []byte(goodPW)); !errors.Is(err, ErrLink) && !errors.Is(err, ErrNotFound) {
		t.Fatalf("the former key still has the link: %v", err)
	}
	if err := f.v.SetPasswordByLink(ctx, &moved, l.Code, []byte(goodPW)); err != nil {
		t.Fatalf("moved link: %v", err)
	}
	if has, err := f.v.Has(moved.Key); err != nil || !has {
		t.Fatalf("password under the new key: %v %v", has, err)
	}
}
