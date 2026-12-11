package vault

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// TestAudit25e_WebShareOfHashing: password checks of the web pages take at
// most half of the parallel hash computations, so a flood of sign-ins on
// the user page leaves room for the binds of applications (finding E-3;
// SPEC §20.2: failed sign-ins on the page do not lock the sign-in to
// applications). Before the fix web calls took every slot and binds were
// answered busy.
func TestAudit25e_WebShareOfHashing(t *testing.T) {
	const slots = 4
	h := testHasher(t, slots)
	h.wait = 30 * time.Millisecond
	web := WebCall(context.Background())
	var held []func()
	defer func() {
		for _, release := range held {
			release()
		}
	}()
	for i := 0; i < slots; i++ {
		release, err := h.acquire(web)
		if err != nil {
			if !errors.Is(err, ErrBusy) {
				t.Fatal(err)
			}
			break
		}
		held = append(held, release)
	}
	if len(held) != slots/2 {
		t.Errorf("web calls hold %d of %d slots, want %d", len(held), slots, slots/2)
	}
	for i := 0; i < slots-len(held); i++ {
		release, err := h.acquire(context.Background())
		if err != nil {
			t.Fatalf("a bind waited for a slot while the web held %d: %v", len(held), err)
		}
		held = append(held, release)
	}
}

// TestAudit25e_WebShareOfOneSlot: with one slot the web may use it, but
// never waits in the queue of the slot ahead of a bind.
func TestAudit25e_WebShareOfOneSlot(t *testing.T) {
	h := testHasher(t, 1)
	h.wait = 30 * time.Millisecond
	release, err := h.acquire(WebCall(context.Background()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.acquire(WebCall(context.Background())); !errors.Is(err, ErrBusy) {
		t.Fatalf("a second web call: %v", err)
	}
	got := make(chan error, 1)
	go func() {
		r, err := h.acquire(context.Background())
		if err == nil {
			r()
		}
		got <- err
	}()
	time.Sleep(5 * time.Millisecond)
	release()
	if err := <-got; err != nil {
		t.Fatalf("a bind did not get the slot the web freed: %v", err)
	}
	if !FromWeb(WebCall(context.Background())) || FromWeb(context.Background()) {
		t.Error("FromWeb does not tell a web call")
	}
}

// audit25eMedian returns the median of ds.
func audit25eMedian(ds []time.Duration) time.Duration {
	s := append([]time.Duration(nil), ds...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	return s[len(s)/2]
}

// TestAudit25e_LinkRefusal_SameWork: a wrong code for an account with a
// live link, an account without a link and a name that denotes no account
// cost the same work, a write to the store included, so the answer time
// does not tell which names have a live link (finding E-25; SPEC §22.2,
// DECISIONS «Link codes (Stage 22)»). Medians of many rounds and a
// generous ratio keep the test stable on a loaded machine.
func TestAudit25e_LinkRefusal_SameWork(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.LinkMaxAttempts = 20 })
	l, err := f.v.CreateLink(alice, PurposePassword, "admin")
	if err != nil {
		t.Fatal(err)
	}
	wrong := wrongCode(l.Code)
	used := 0
	noop := func() error { return nil }
	const rounds = 41
	var unknown, noLink, withLink []time.Duration
	for i := 0; i < rounds; i++ {
		t0 := time.Now()
		_ = f.v.RedeemLink(nil, wrong, PurposePassword, noop)
		unknown = append(unknown, time.Since(t0))

		t0 = time.Now()
		_ = f.v.RedeemLink(&bob, wrong, PurposePassword, noop)
		noLink = append(noLink, time.Since(t0))

		if used == 15 { // stay below max_attempts: a revoked link has no record
			if l, err = f.v.CreateLink(alice, PurposePassword, "admin"); err != nil {
				t.Fatal(err)
			}
			wrong, used = wrongCode(l.Code), 0
		}
		t0 = time.Now()
		_ = f.v.RedeemLink(&alice, wrong, PurposePassword, noop)
		withLink = append(withLink, time.Since(t0))
		used++
	}
	mu, mn, ml := audit25eMedian(unknown), audit25eMedian(noLink), audit25eMedian(withLink)
	base := max(mu, mn)
	if ml > 3*base+50*time.Microsecond || base > 3*ml+50*time.Microsecond {
		t.Fatalf("median refusal: account with a live link %v, unknown name %v, account without a link %v", ml, mu, mn)
	}
}

// TestAudit25e_BreachedList_FailsClosed: in vault mode the list of
// breached passwords is required, so a file that cannot serve the check
// is refused, not read as passwords nobody types: an empty file, blank
// lines, digests with a count in another form (NTLM "<32 hex>:<count>",
// SHA-1 with the count after a space), mostly digests of another kind
// and text with zero bytes (UTF-16) (finding E-23; SPEC §18.4, DECIDED
// «Breached-password list»: an explicit refusal instead of a silent
// skip). The refusal names the line, never its content; a list of
// passwords with a few hex lines among them is still read.
func TestAudit25e_BreachedList_FailsClosed(t *testing.T) {
	dir := t.TempDir()
	// Digests of the word "password" (public test vectors, not credentials).
	const ntlm = "8846F7EAEE8FB117AD06BDD830B7586C"
	const sha1Hex = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"
	const sha256Hex = "5E884898DA28047151D0E56F8DC6292773603D0D6AABBDD62A11EF721D1542D8"
	utf16 := string([]byte{'p', 0, 'a', 0, 's', 0, 's', 0, 'w', 0, 'o', 0, 'r', 0, 'd', 0, '\n', 0})
	for _, tc := range []struct{ name, content string }{
		{"empty", ""},
		{"blank lines", "\n\r\n\n"},
		{"ntlm with counts", ntlm + ":10437277\r\n" + "32ED87BDB5FDC5E9CBA88547376818D4:3645804\r\n"},
		{"sha1 with a space before the count", sha1Hex + " 10437277\n"},
		{"sha256 digests", sha256Hex + "\n" + strings.Repeat("A", 64) + "\n"},
		{"ntlm digests under a header", "NTLM digests\n" + ntlm + "\n" + strings.Repeat("B", 32) + "\n"},
		{"utf-16 text", utf16},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "-")+".txt")
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			b, err := LoadBreached(path)
			if err == nil {
				t.Fatalf("list accepted with %d entries; \"password\" found: %v", b.Len(), b.Contains([]byte("password")))
			}
			if strings.Contains(err.Error(), ntlm) || strings.Contains(err.Error(), sha1Hex) || strings.Contains(err.Error(), "10437277") {
				t.Fatalf("the refusal shows the line: %v", err)
			}
		})
	}
	path := filepath.Join(dir, "passwords.txt")
	if err := os.WriteFile(path, []byte("Password-from-a-leak-1\n"+ntlm+"\nPassword-from-a-leak-2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := LoadBreached(path)
	if err != nil {
		t.Fatalf("a list of passwords with a hex line: %v", err)
	}
	if b.Len() != 3 || !b.Contains([]byte(ntlm)) || !b.Contains([]byte("Password-from-a-leak-2")) {
		t.Fatalf("%d entries", b.Len())
	}
}

// TestAudit25e_Reload_KeepsPolicyValid: CheckConfig refuses a configuration
// whose policy is valid on its own but invalid together with the values
// kept in the store (min_length above a stored max_length), and accepts
// one that fits them; the reload checks it before anything is switched
// (finding E-24; SPEC §18.4).
func TestAudit25e_Reload_KeepsPolicyValid(t *testing.T) {
	f := newFixture(t)
	c := testConfig()
	c.Policy.MinLength = 30
	if err := f.v.CheckConfig(c); err != nil {
		t.Fatalf("nothing kept in the store: %v", err)
	}
	maxLen := 20
	if err := f.v.SetPolicyOverride(PolicyOverride{MaxLength: &maxLen}); err != nil {
		t.Fatal(err)
	}
	if err := f.v.CheckConfig(c); err == nil {
		t.Fatal("min_length 30 accepted with max_length 20 kept in the store")
	}
	c.Policy.MinLength = 16
	if err := f.v.CheckConfig(c); err != nil {
		t.Fatalf("a fitting configuration: %v", err)
	}
	c.Policy.MinLength = 0
	if err := f.v.CheckConfig(c); err == nil {
		t.Fatal("an invalid configuration accepted")
	}
}

// TestAudit25e_ReuseWindow_Shortened: the same string of password and code
// is accepted again only within totp_reuse_window (SPEC §19.3), judged by
// the window in force at the call: after the window is shortened (a
// reload, 24h to 1m), a string accepted ten minutes earlier needs a fresh
// code, while a string within the new window is still accepted
// (finding E-26).
func TestAudit25e_ReuseWindow_Shortened(t *testing.T) {
	f := newFixture(t)
	secret := f.enroll(t, alice)
	f.clk.add(5 * time.Minute)
	code := f.code(secret)
	bound := []byte(goodPW + code)
	scope := "apps\x00192.0.2.10"
	if ok, err := f.v.CheckTOTPReuse(alice.Key, scope, bound, code, 24*time.Hour); !ok || err != nil {
		t.Fatalf("first bind: %v %v", ok, err)
	}
	f.clk.add(30 * time.Second)
	if ok, err := f.v.CheckTOTPReuse(alice.Key, scope, bound, code, time.Minute); !ok || err != nil {
		t.Fatalf("the same string within the shortened window: %v %v", ok, err)
	}
	f.clk.add(10 * time.Minute)
	ok, err := f.v.CheckTOTPReuse(alice.Key, scope, bound, code, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("a string accepted 10m ago is accepted again with totp_reuse_window = 1m")
	}
}

// TestAudit25e_LoweredCosts_PlaceholderNotFaster: a stored hash keeps the
// costs it was computed with until its owner signs in. After [vault.hash]
// is lowered (64 MiB and 3 passes to the floor), the placeholder of an
// unknown name is computed with the highest costs of the stored hashes,
// so a wrong password of an account with an own password does not take
// longer than an unknown name (finding E-7; SPEC §18.1: the same costs,
// §22.2). After every hash was recomputed, a reload brings the
// placeholder back to the costs in force. Fastest of several runs and a
// generous ratio keep the test stable on a loaded machine.
func TestAudit25e_LoweredCosts_PlaceholderNotFaster(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	c := testConfig()
	c.Hash = Params{Memory: 64 * 1024, Time: 3, Threads: 1}
	if err := f.v.Configure(c); err != nil {
		t.Fatal(err)
	}
	const own = "S3CR3T-own-Passw0rd-a17"
	if err := f.v.SetPassword(ctx, alice, []byte(own), ViaLink); err != nil {
		t.Fatal(err)
	}
	c.Hash = Params{Memory: MinMemoryKiB, Time: MinTime, Threads: 1}
	if err := f.v.Configure(c); err != nil { // the administrator lowers the costs
		t.Fatal(err)
	}
	fastest := func(run func()) time.Duration {
		best := time.Duration(1 << 62)
		for range 3 {
			t0 := time.Now()
			run()
			best = min(best, time.Since(t0))
		}
		return best
	}
	wrong := []byte("Wrong-Passw0rd-of-someone-1")
	checkWrong := func() {
		if out, err := f.v.Check(ctx, alice.Key, wrong); err != nil || out != Wrong {
			t.Fatalf("check: %v %v", out, err)
		}
	}
	dummy := func() {
		if err := f.v.Dummy(ctx, wrong); err != nil {
			t.Fatal(err)
		}
	}
	known, unknown := fastest(checkWrong), fastest(dummy)
	if known > unknown*3/2 {
		t.Fatalf("a wrong password of an account takes %v, the placeholder of an unknown name %v", known, unknown)
	}
	// The owner signs in: the hash is recomputed with the costs in force.
	if out, err := f.v.Check(ctx, alice.Key, []byte(own)); err != nil || out != OK {
		t.Fatalf("sign-in: %v %v", out, err)
	}
	if err := f.v.Configure(c); err != nil { // a reload
		t.Fatal(err)
	}
	known, unknown = fastest(checkWrong), fastest(dummy)
	if unknown > known*3/2 {
		t.Fatalf("after the reload: a wrong password of an account takes %v, the placeholder %v", known, unknown)
	}
}

// TestAudit25e_SelfEnroll_DoesNotReplacePassword: a first own password
// (ViaSelfEnroll) is kept only while the account has none, and that is
// checked under the lock that keeps passwords. The page checks earlier
// too, but outside the lock: a self-enrolment that passed that check
// while a link set a password must not replace the password of the link
// (finding E-42).
func TestAudit25e_SelfEnroll_DoesNotReplacePassword(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if err := f.v.SetPassword(ctx, alice, []byte(goodPW), ViaLink); err != nil {
		t.Fatal(err)
	}
	f.ev.take()
	err := f.v.SetPassword(ctx, alice, []byte(goodPW2), ViaSelfEnroll)
	if !errors.Is(err, ErrHasPassword) {
		t.Fatalf("a first own password over a kept one: %v", err)
	}
	if out, err := f.v.Check(ctx, alice.Key, []byte(goodPW)); out != OK || err != nil {
		t.Fatalf("the password set by the link: %v %v", out, err)
	}
	if evs := f.ev.take(); len(evs) != 0 {
		t.Fatalf("events of a refused self-enrolment: %+v", evs)
	}
	if err := f.v.SetPassword(ctx, bob, []byte(goodPW), ViaSelfEnroll); err != nil {
		t.Fatalf("a first own password of an account without one: %v", err)
	}
}
