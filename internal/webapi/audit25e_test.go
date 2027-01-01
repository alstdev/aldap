package webapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/secret"
	"aldap/internal/totp"
)

// Stage 25e audit: regression tests of the findings in the web API of the
// core (docs/AUDIT.md, «Stage 25e»).

// auditLimits are the default web sign-in limits ([ratelimit.ip] and
// [ratelimit.account]).
var auditLimits = limits{
	ip:      limit{max: 20, window: 5 * time.Minute, lock: 15 * time.Minute},
	account: limit{max: 3, window: 10 * time.Minute, lock: 15 * time.Minute},
}

// floodCounters fills the counter table with one failure for each of many
// invented names, as cheap failed checks from the internet do.
func floodCounters(c *counters, app string, n int, now time.Time) {
	for i := 0; i < n; i++ {
		c.fail(app, "203.0.113.1", fmt.Sprintf("flood%d", i), auditLimits, now)
	}
}

// TestAudit25e_CountersFull_NewTargetIsCounted: a table filled by a flood
// of invented names must not stop counting new targets (finding E-1, the
// class of Stage 14 A5-4). Before the fix a full table answered «not
// counted»: the victim was never locked and could be guessed without end.
func TestAudit25e_CountersFull_NewTargetIsCounted(t *testing.T) {
	c := newCounters("b", nil, New(Options{}).log)
	now := time.Unix(1_800_000_000, 0)
	floodCounters(c, AppPortal, maxCounters, now)
	later := now.Add(time.Minute)
	for i := 0; i < auditLimits.account.max; i++ {
		c.fail(AppPortal, "198.51.100.7", "victim", auditLimits, later)
	}
	if !c.blocked(AppPortal, "192.0.2.9", "victim", auditLimits, later) {
		t.Error("the account is not locked after the limit: a full table switched the account limit off")
	}
	if len(c.m) > maxCounters {
		t.Errorf("the table grew past its bound: %d", len(c.m))
	}
	// The admin panel shares the table: its limits hold as well.
	for i := 0; i < auditLimits.account.max; i++ {
		c.fail(AppAdmin, "198.51.100.8", "admin1", auditLimits, later)
	}
	if !c.blocked(AppAdmin, "192.0.2.9", "admin1", auditLimits, later) {
		t.Error("the admin panel account is not locked: the page's flood switched the admin panel limit off")
	}
}

// TestAudit25e_CountersFull_PartialCountSurvives: the flood that makes room
// must not wipe a count in progress; otherwise a flood resets the victim's
// failures and buys new guesses.
func TestAudit25e_CountersFull_PartialCountSurvives(t *testing.T) {
	c := newCounters("b", nil, New(Options{}).log)
	now := time.Unix(1_800_000_000, 0)
	for i := 0; i < auditLimits.account.max-1; i++ {
		c.fail(AppPortal, "198.51.100.7", "victim", auditLimits, now)
	}
	// One and a half tables of new names pass through.
	floodCounters(c, AppPortal, maxCounters*3/2, now.Add(time.Second))
	later := now.Add(time.Minute)
	c.fail(AppPortal, "198.51.100.7", "victim", auditLimits, later)
	if !c.blocked(AppPortal, "192.0.2.9", "victim", auditLimits, later) {
		t.Error("the flood dropped the victim's failures: the last one did not lock the account")
	}
}

// TestAudit25e_CountersFull_OfLocksStillCounts: a table full of locks must
// make room too; a lock that expires first goes, a new target is counted.
func TestAudit25e_CountersFull_OfLocksStillCounts(t *testing.T) {
	c := newCounters("b", nil, New(Options{}).log)
	now := time.Unix(1_800_000_000, 0)
	for i := 0; i < maxCounters; i++ {
		id := counterID(AppPortal, TargetAccount, fmt.Sprintf("locked%d", i))
		c.m[id] = &counter{Key: fmt.Sprintf("locked%d", i), Target: TargetAccount, App: AppPortal, Failures: 3, First: now,
			Until: now.Add(time.Duration(i+1) * time.Second)}
	}
	later := now.Add(time.Millisecond)
	for i := 0; i < auditLimits.account.max; i++ {
		c.fail(AppPortal, "198.51.100.7", "victim", auditLimits, later)
	}
	if !c.blocked(AppPortal, "192.0.2.9", "victim", auditLimits, later) {
		t.Error("a table of locks stopped counting a new account")
	}
	if len(c.m) > maxCounters {
		t.Errorf("the table grew past its bound: %d", len(c.m))
	}
	// The locks that expire last are kept.
	if r := c.m[counterID(AppPortal, TargetAccount, fmt.Sprintf("locked%d", maxCounters-1))]; r == nil {
		t.Error("the lock that lasts longest was dropped")
	}
}

// TestAudit25e_IPv6Rotation_SameNetworkCounts: the addresses of one IPv6
// /64 are one target of the address limit (finding E-2). Before the fix
// every address of the network had its own budget, so one client with a
// /64 never reached the limit.
func TestAudit25e_IPv6Rotation_SameNetworkCounts(t *testing.T) {
	c := newCounters("b", nil, New(Options{}).log)
	now := time.Unix(1_800_000_000, 0)
	for i := 0; i < auditLimits.ip.max; i++ {
		c.fail(AppPortal, fmt.Sprintf("2001:db8:1:2::%x", i+1), fmt.Sprintf("name%d", i), auditLimits, now)
	}
	if !c.blocked(AppPortal, "2001:db8:1:2:ffff:ffff:ffff:fffe", "fresh", auditLimits, now) {
		t.Error("another address of the same /64 is not locked")
	}
	if !c.blocked(AppPortal, "2001:db8:1:2::1%eth0", "fresh", auditLimits, now) {
		t.Error("a zone changed the counted address")
	}
	if c.blocked(AppPortal, "2001:db8:1:3::1", "fresh", auditLimits, now) {
		t.Error("the next /64 is locked too")
	}
	// IPv4 addresses stay separate.
	for i := 0; i < auditLimits.ip.max; i++ {
		c.fail(AppPortal, "198.51.100.1", fmt.Sprintf("v4name%d", i), auditLimits, now)
	}
	if !c.blocked(AppPortal, "198.51.100.1", "fresh", auditLimits, now) || c.blocked(AppPortal, "198.51.100.2", "fresh", auditLimits, now) {
		t.Error("IPv4 addresses are not counted one by one")
	}
}

// TestAudit25e_PageChecksAreWebCalls: the password checks of the API for
// web containers run as web calls, so the hashing of the pages keeps to
// its share and the binds of applications keep the rest (finding E-3).
func TestAudit25e_PageChecksAreWebCalls(t *testing.T) {
	e, page := pageEnv(t)
	e.pageLogin("uma", "Not-the-Password-0")
	e.pageLogin("nobody", umaPass)
	if page.checks == 0 || page.notWeb != 0 {
		t.Fatalf("%d of %d password checks of the page were not web calls", page.notWeb, page.checks)
	}
}

// gatedPortal wraps the fake portal of the page: the checks of a password
// or a 2FA code wait at a gate until gate of them run at once (or a second
// passed), the way the requests of a burst sent in parallel reach the
// check together; name lookups are counted.
type gatedPortal struct {
	*fakePortal
	gate    int32
	entered atomic.Int32
	all     chan struct{}
	once    sync.Once
	lookups atomic.Int32
}

func (a *gatedPortal) wait() {
	if a.entered.Add(1) >= a.gate {
		a.once.Do(func() { close(a.all) })
	}
	select {
	case <-a.all:
	case <-time.After(time.Second):
	}
}

func (a *gatedPortal) PortalName(name string) (string, string) {
	a.lookups.Add(1)
	return a.fakePortal.PortalName(name)
}

func (a *gatedPortal) PortalSignIn(ctx context.Context, in UserCredentials) (UserSignIn, error) {
	a.wait()
	return a.fakePortal.PortalSignIn(ctx, in)
}

func (a *gatedPortal) PortalCode(key, code string) error {
	a.wait()
	return a.fakePortal.PortalCode(key, code)
}

// gatedEnv is pageEnv with the gated portal, the given limits and no
// padding of refusals (the padding sleeps on the test clock otherwise).
func gatedEnv(t *testing.T, gate, account, ip int) (*env, *gatedPortal) {
	t.Helper()
	a := &gatedPortal{gate: int32(gate), all: make(chan struct{})}
	e, _ := pageEnv(t, withLimits(account, ip), func(_ *config.Web, _ *config.Ratelimit, o *Options) {
		a.fakePortal = o.Portal.(*fakePortal)
		o.Portal = a
		o.Sleep = func(context.Context, time.Duration) {}
	})
	return e, a
}

// burst sends n copies of one call of the page at once and returns the
// statuses.
func burst(e *env, n int, l PortalLogin, path string, body any) []int {
	var wg sync.WaitGroup
	out := make([]int, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out[i] = e.page(l, http.MethodPost, path, body).status
		}()
	}
	wg.Wait()
	return out
}

// TestAudit25e_SignInBurst_KeepsAccountLimit: a burst of sign-ins of one
// account sent at once runs at most the account limit of password checks
// (finding E-4). Before the fix the limit was checked before the password
// and counted after it, so every request of a burst passed the check; in
// the transition period each check of an account without an own password
// is a bind to the directory, past ratelimit.account.max_failures, which
// the configuration keeps below the lockout threshold of the directory.
func TestAudit25e_SignInBurst_KeepsAccountLimit(t *testing.T) {
	const n, limit = 20, 3
	e, a := gatedEnv(t, n, limit, 1000)
	for i, status := range burst(e, n, PortalLogin{}, "login", PortalLoginRequest{Username: "wendy", Password: "Wrong-Directory-Password-1"}) {
		if status != http.StatusUnauthorized {
			t.Fatalf("request %d: status %d, want 401", i, status)
		}
	}
	if got := a.entered.Load(); got > limit {
		t.Fatalf("one burst ran %d password checks of one account; ratelimit.account.max_failures is %d", got, limit)
	}
}

// TestAudit25e_CodeBurst_KeepsAccountLimit: the same on the 2FA step
// (finding E-4). Someone who knows the password holds a session at step
// totp and sends a burst of codes: at most the account limit of them is
// checked, and the lock of the account ends the session.
func TestAudit25e_CodeBurst_KeepsAccountLimit(t *testing.T) {
	const n, limit = 20, 3
	e, a := gatedEnv(t, n, limit, 1000)
	victor := a.users["k-victor"]
	now := totp.Step(e.clk.now())
	wrong := ""
	for c := 0; wrong == ""; c++ {
		code := string(rune('0'+c%10)) + "00000"
		if code != totp.Code(victorSecret, now-1) && code != totp.Code(victorSecret, now) && code != totp.Code(victorSecret, now+1) {
			wrong = code
		}
	}
	l := e.userSession(victor, StepTOTP)
	for i, status := range burst(e, n, l, "login/code", CodeRequest{Code: wrong}) {
		if status != http.StatusForbidden && status != http.StatusUnauthorized {
			t.Fatalf("request %d: status %d", i, status)
		}
	}
	if got := a.entered.Load(); got > limit {
		t.Fatalf("one burst ran %d checks of a 2FA code of one account; ratelimit.account.max_failures is %d", got, limit)
	}
}

// TestAudit25e_LockedAddress_NoLookup: a sign-in and a link check from a
// locked address are refused before the typed name is looked up in the
// directory copies (finding E-5), so the requests of a locked address
// stay cheap.
func TestAudit25e_LockedAddress_NoLookup(t *testing.T) {
	e, a := gatedEnv(t, 1, 1000, 2)
	for _, name := range []string{"nobody-1", "nobody-2"} {
		if r := e.pageLogin(name, "Wrong-Password-of-Nobody-1"); r.status != http.StatusUnauthorized {
			t.Fatalf("sign-in of %s: %d", name, r.status)
		}
	}
	a.lookups.Store(0)
	if r := e.pageLogin("uma", "Wrong-Password-of-Uma-1"); r.status != http.StatusUnauthorized {
		t.Fatalf("sign-in from the locked address: %d", r.status)
	}
	if r := e.page(PortalLogin{}, http.MethodPost, "link/check", LinkCheckRequest{Username: "uma", Link: "AAAA-BBBB-CCCC"}); r.status != http.StatusForbidden {
		t.Fatalf("link check from the locked address: %d", r.status)
	}
	if got := a.lookups.Load(); got != 0 {
		t.Fatalf("%d lookups of a typed name ran for requests the lock of the address refuses", got)
	}
}

// TestCounters_BeginHoldsAttempts checks the reservation of attempts:
// failures and attempts in progress together reach the limit; an ended
// attempt frees its place; a success keeps the attempts in progress; an
// attempt in progress is never dropped to make room.
func TestCounters_BeginHoldsAttempts(t *testing.T) {
	c := newCounters("b", nil, New(Options{}).log)
	now := time.Unix(1_800_000_000, 0)
	lim := auditLimits
	var ends []func()
	for i := 0; i < lim.account.max; i++ {
		end, ok := c.begin(AppPortal, "192.0.2.1", "ann", lim, now)
		if !ok {
			t.Fatalf("attempt %d refused below the limit", i)
		}
		ends = append(ends, end)
	}
	if _, ok := c.begin(AppPortal, "192.0.2.2", "ann", lim, now); ok {
		t.Fatal("an attempt past the limit of attempts in progress was allowed")
	}
	// One attempt fails: counted, then ended. Its place stays taken by the
	// failure.
	c.fail(AppPortal, "192.0.2.1", "ann", lim, now)
	ends[0]()
	ends[0]() // a second call changes nothing
	if _, ok := c.begin(AppPortal, "192.0.2.2", "ann", lim, now); ok {
		t.Fatal("1 failure and 2 attempts in progress let a fourth attempt in")
	}
	// One attempt ends without a failure: its place is free again.
	ends[1]()
	end, ok := c.begin(AppPortal, "192.0.2.2", "ann", lim, now)
	if !ok {
		t.Fatal("an ended attempt did not free its place")
	}
	// A success forgets the failure, not the attempts in progress.
	c.succeed(AppPortal, "ann")
	if r := c.m[counterID(AppPortal, TargetAccount, "ann")]; r == nil || r.Failures != 0 || r.pending != 2 {
		t.Fatalf("after a success: %+v, want no failures and 2 attempts in progress", r)
	}
	// A full table makes room without dropping attempts in progress.
	floodCounters(c, AppPortal, maxCounters, now)
	if r := c.m[counterID(AppPortal, TargetAccount, "ann")]; r == nil || r.pending != 2 {
		t.Fatalf("a full table dropped an attempt in progress: %+v", r)
	}
	end()
	ends[2]()
	if r := c.m[counterID(AppPortal, TargetAccount, "ann")]; r != nil && r.pending != 0 {
		t.Fatalf("attempts in progress after all ended: %d", r.pending)
	}
	// A locked target refuses at once.
	for i := 0; i < lim.account.max; i++ {
		c.fail(AppPortal, "192.0.2.3", "bob", lim, now)
	}
	if _, ok := c.begin(AppPortal, "192.0.2.4", "bob", lim, now); ok {
		t.Fatal("a locked account allowed an attempt")
	}
}

// TestAudit25e_EmergencyRotation_DuringSignIn: the secrets of the
// emergency administrator are replaced by a reload (a leaked password or
// 2FA secret). A sign-in with the old secrets still waiting for its
// password check when the reload happens opens no session that outlives
// the rotation (finding E-33).
func TestAudit25e_EmergencyRotation_DuringSignIn(t *testing.T) {
	e := newEnv(t)
	e.login() // the start-up probe and one check are done
	// The password checks are busy (other sign-ins in progress).
	for i := 0; i < cap(e.s.slots); i++ {
		e.s.slots <- struct{}{}
	}
	e.clk.add(totp.Period)
	old := LoginRequest{Kind: KindEmergency, Username: rescueUser, Password: rescuePass, Code: e.code()}
	done := make(chan resp, 1)
	go func() {
		done <- e.do(req{method: "POST", path: adminPrefix + "login", token: adminToken, body: old})
	}()
	time.Sleep(300 * time.Millisecond) // the sign-in waits for a password check
	w := testWeb()
	w.Admin.EmergencyTOTPSecret = secret.Inline(totp.EncodeSecret([]byte("another-secret-of-20")))
	if err := e.s.Configure(w, e.rl, config.TOTP{}, secret.Resolver{}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < cap(e.s.slots); i++ {
		<-e.s.slots
	}
	r := <-done
	if r.status != http.StatusOK {
		return // refused: the rotation holds
	}
	var l Login
	if err := json.Unmarshal(r.body, &l); err != nil {
		t.Fatal(err)
	}
	alive := e.do(req{method: "GET", path: adminPrefix + "session", token: adminToken, session: l.Session})
	if alive.status == http.StatusOK {
		t.Fatalf("a sign-in with the replaced 2FA secret opened a session after the reload (role %s): %s", config.RoleAdmin, alive.body)
	}
}

// twinPortal is the user page of two directories that both have an
// account uma: each is found by its UPN, both have the account name
// (sAMAccountName) uma, and their keys differ.
type twinPortal struct{ *fakePortal }

const (
	twinA, twinB         = "uma@a.example.org", "uma@b.example.org"
	twinPassA, twinPassB = "Own-Password-of-Uma-A-1", "Own-Password-of-Uma-B-2"
)

func (p twinPortal) PortalName(name string) (string, string) {
	switch name {
	case twinA:
		return "uma", "guid-a"
	case twinB:
		return "uma", "guid-b"
	}
	return "", ""
}

func (p twinPortal) PortalSignIn(_ context.Context, in UserCredentials) (UserSignIn, error) {
	name, password := in.Name, in.Password
	switch {
	case name == twinA && password == twinPassA:
		return UserSignIn{User: PortalUser{Key: "guid-a", Name: "uma"}, Checked: true}, nil
	case name == twinB && password == twinPassB:
		return UserSignIn{User: PortalUser{Key: "guid-b", Name: "uma"}, Checked: true}, nil
	}
	return UserSignIn{Reason: ReasonInvalid, Checked: true}, nil
}

func (p twinPortal) PortalAccess(key string, _ bool) bool { return key == "guid-a" || key == "guid-b" }

// TestAudit25e_TwinAccounts_CountedApart: failed sign-ins are counted per
// account, not per account name (finding E-27). Before the fix two
// accounts of two directories with the same sAMAccountName shared one
// counter and a sign-in of either cleared it: the owner of one guessed
// the password of the other without the account limit by signing in to
// the own account after every two guesses.
func TestAudit25e_TwinAccounts_CountedApart(t *testing.T) {
	e := newEnv(t, func(_ *config.Web, _ *config.Ratelimit, o *Options) {
		o.Portal, o.Mode = twinPortal{newFakePortal(o.Now)}, "vault"
	})
	guesses := 0
	for round := 0; round < 6; round++ {
		for i := 0; i < e.rl.Account.MaxFailures-1; i++ {
			if r := e.pageLogin(twinB, fmt.Sprintf("Guess-%d-%d", round, i)); r.status != http.StatusUnauthorized {
				t.Fatalf("guess answered %d", r.status)
			}
			guesses++
		}
		e.signIn(twinA, twinPassA) // the attacker's own account
	}
	if r := e.pageLogin(twinB, twinPassB); r.status != http.StatusUnauthorized {
		t.Errorf("after %d wrong passwords for %s (limit %d per account) its right password still opened a session (%d): "+
			"the sign-ins of %s, another account with the same account name, cleared its failures", guesses, twinB,
			e.rl.Account.MaxFailures, r.status, twinA)
	}
}

// TestAccountCounter_Bounded: the counted name of an account keeps its key
// whole however long the name is.
func TestAccountCounter_Bounded(t *testing.T) {
	key := strings.Repeat("ab", 32)
	got := accountCounter(strings.Repeat("N", 400), key)
	if len(got) > maxNameLen || !strings.HasSuffix(got, "/"+key) {
		t.Fatalf("accountCounter: %d bytes, %q", len(got), got[len(got)-70:])
	}
	if accountCounter("Uma", "k1") == accountCounter("uma", "k2") {
		t.Fatal("two keys share one counter")
	}
}

// TestAudit25e_StoredCounters_NoPlainNames: the store keeps a sign-in
// counter under a MAC of its id. The typed name and the address are only
// in the sealed value, so a copy of the file shows neither, while the
// count still survives a restart. A record that an older version kept
// under its plain id moves to its MAC when the counters are read
// (finding E-41).
func TestAudit25e_StoredCounters_NoPlainNames(t *testing.T) {
	const typed = "Correct-Horse-Typed-As-Name"
	const addr = "203.0.113.77"
	st := &memStore{m: map[string][]byte{}}
	e := newEnv(t, withCounters(st))
	e.tryLogin(LoginRequest{KindEmergency, typed, "wrong", "000000", ""}, addr)
	if len(st.m) != 2 {
		t.Fatalf("stored counters: %d, want the address and the name", len(st.m))
	}
	for k := range st.m {
		if strings.Contains(strings.ToLower(k), strings.ToLower(typed)) || strings.Contains(k, addr) || strings.Contains(k, "/") {
			t.Errorf("record key %q shows the typed name, the address or the id", k)
		}
	}
	// An older version kept the counter under its plain id.
	old := counter{Key: "legacy", Target: TargetAccount, App: AppAdmin, Failures: e.rl.Account.MaxFailures - 1, First: e.clk.now()}
	b, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	st.m[counterID(AppAdmin, TargetAccount, "legacy")] = b
	e2 := newEnv(t, withCounters(st))
	e2.clk.t = e.clk.now().Add(time.Second)
	e2.tryLogin(LoginRequest{KindEmergency, "legacy", "wrong", "000000", ""}, "203.0.113.78")
	if e2.ev.count(events.WebBlocked, "") != 1 {
		t.Fatal("the count kept under the plain id was lost")
	}
	for k := range st.m {
		if strings.Contains(k, "legacy") {
			t.Errorf("the record under the plain id %q stays in the store", k)
		}
	}
}
