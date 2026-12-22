package vdir

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/approve"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/listener"
	"aldap/internal/ratelimit"
	"aldap/internal/store"
	"aldap/internal/upstream"
)

const approveIP = "192.0.2.20"

// approver is a fixture whose profile asks alice, who has 2FA, to confirm
// her sign-ins.
type approver struct {
	*fixture
	q     *approve.Queue
	alice string
	// pw is what alice types for her password.
	pw string
	fl *fakeLocal
	fc *fakeCodes
	// known are the account keys the trusted system can name; noPage takes
	// answers from it alone.
	known  []string
	noPage bool
}

// approveFixture is a profile with second_factor = second whose passwords
// auth checks: "local" or "upstream".
func approveFixture(t *testing.T, auth, second string, muts ...func(p *config.Profile)) *approver {
	t.Helper()
	muts = append([]func(p *config.Profile){func(p *config.Profile) { p.SecondFactor = second }}, muts...)
	a := &approver{}
	if auth == "local" {
		a.fixture, a.fl = localFixture(t, muts...)
		a.alice, a.pw = a.key(t, "alice.adams"), ownPW
		a.fl.pw[a.alice], a.fl.code[a.alice] = ownPW, "111111"
		a.fl.pw[a.key(t, "bob.brown")] = ownPW
	} else {
		a.fixture, a.fc = codeFixture(t, muts...)
		a.alice, a.pw = a.key(t, "alice.adams"), alicePW
	}
	a.q = approve.New(approve.Options{Events: a.ev})
	a.q.Configure(approve.Settings{UnansweredLimit: 5, DeniedLimit: 3, Pause: time.Hour})
	a.d.o.Approvals = &ApprovalOptions{Queue: a.q, Channels: a.channels, Timeout: 5 * time.Second}
	return a
}

// channels are where the person of an account may answer: the user page
// with 2FA connected, and the system the fixture knows them by.
func (a *approver) channels(key string) ([]string, error) {
	var has bool
	var err error
	if a.d.o.Local != nil {
		has, err = a.d.o.Local.Passwords.TOTPEnrolled(key)
	} else {
		has, err = a.d.o.Codes.TOTPEnrolled(key)
	}
	if err != nil {
		return nil, err
	}
	var out []string
	if has && !a.noPage {
		out = append(out, approve.ByPortal)
	}
	if slices.Contains(a.known, key) {
		out = append(out, systemChannel)
	}
	return out, nil
}

const systemChannel = approve.ByAPI + "messenger"

// outcome is what a bind came to.
type outcome struct {
	res             listener.Result
	failed, blocked string
}

func (o outcome) String() string {
	return fmt.Sprintf("%d %q %q", o.res.Code, o.failed, o.blocked)
}

// signIn binds alice.adams in the background.
func (a *approver) signIn(ip, pw string) <-chan outcome {
	c := make(chan outcome, 1)
	go func() {
		res, failed, blocked := a.bindFrom(ip, "alice.adams", pw)
		c <- outcome{res, failed, blocked}
	}()
	return c
}

// request waits for the request of the only sign-in that waits.
func (a *approver) request(t *testing.T) approve.Request {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		if l := a.q.All(); len(l) == 1 {
			return l[0]
		}
	}
	t.Fatal("nobody was asked")
	return approve.Request{}
}

func (a *approver) decide(t *testing.T, d approve.Decision) {
	t.Helper()
	if _, err := a.q.Decide(a.request(t).ID, a.alice, d, approve.ByPortal); err != nil {
		t.Fatal(err)
	}
}

var bothAuths = []string{"local", "upstream"}

// TestApprove_Decisions covers TESTING 310: the right password asks the
// person and the answer waits for theirs; every other end is a refusal
// the client cannot tell from a wrong password. A sign-in is at most one
// bind in the directory.
func TestApprove_Decisions(t *testing.T) {
	t.Parallel()
	answers := func(d approve.Decision) func(*testing.T, *approver) {
		return func(t *testing.T, a *approver) {
			t.Helper()
			a.decide(t, d)
		}
	}
	for _, auth := range bothAuths {
		for _, tc := range []struct {
			name   string
			reason upstream.Reason
			end    func(t *testing.T, a *approver)
		}{
			{"approved", "", answers(approve.Approved)},
			{"denied", upstream.ReasonApproveDenied, answers(approve.Denied)},
			{"not me", upstream.ReasonApproveDenied, answers(approve.NotMe)},
			{"no answer", upstream.ReasonApproveTimeout, func(*testing.T, *approver) {}},
			{"canceled", upstream.ReasonApproveCanceled, func(t *testing.T, a *approver) {
				t.Helper()
				if _, err := a.q.Cancel(a.request(t).ID); err != nil {
					t.Fatal(err)
				}
			}},
			{"stop", upstream.ReasonApproveCanceled, func(_ *testing.T, a *approver) { a.q.Close() }},
		} {
			t.Run(auth+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				a := approveFixture(t, auth, config.SecondFactorApprove)
				if tc.reason == upstream.ReasonApproveTimeout {
					a.d.o.Approvals.Timeout = 50 * time.Millisecond
				}
				before := a.userBinds()
				c := a.signIn(approveIP, a.pw)
				if r := a.request(t); r.Account != "alice.adams" || r.Key != a.alice || r.Profile != "app" || r.IP != approveIP {
					t.Fatalf("request %+v", r)
				}
				select {
				case o := <-c:
					t.Fatalf("the client had its answer before the person: %s", o)
				case <-time.After(20 * time.Millisecond):
				}
				tc.end(t, a)
				o := <-c
				if tc.reason == "" {
					if o.res.Code != ldap.LDAPResultSuccess {
						t.Fatalf("approved: %s", o)
					}
					if ev := a.ev.last(events.BindOK); ev == nil || ev.Data["approval"] != "given" {
						t.Errorf("bind_ok = %+v", ev)
					}
				} else if o.res.Code != invalidCredentials.Code || o.res.Diagnostic != invalidCredentials.Diagnostic || o.failed != string(tc.reason) {
					t.Errorf("%s: %s, want invalidCredentials %q", tc.name, o, tc.reason)
				}
				want := int64(1)
				if auth == "local" {
					want = 0
				}
				if n := a.userBinds() - before; n != want {
					t.Errorf("the directory saw %d binds, want %d", n, want)
				}
			})
		}
	}
}

// TestApprove_WrongPassword covers TESTING 310: a wrong password asks
// nobody and is answered at once.
func TestApprove_WrongPassword(t *testing.T) {
	for _, auth := range bothAuths {
		for _, second := range []string{config.SecondFactorApprove, config.SecondFactorEither} {
			t.Run(auth+"/"+second, func(t *testing.T) {
				a := approveFixture(t, auth, second)
				for _, pw := range []string{"not-her-password", "x", a.pw + "x"} {
					if _, failed, _ := a.bindFrom(approveIP, "alice.adams", pw); failed != string(upstream.ReasonInvalidPassword) {
						t.Errorf("%q: %q", pw, failed)
					}
				}
				if n := a.countEvents(events.ApprovalRequested, ""); n != 0 {
					t.Errorf("a wrong password raised %d requests", n)
				}
			})
		}
	}
}

// TestApprove_Either covers TESTING 311: a password with a good code is
// taken at once, one without asks the person. With a password of the
// directory only the separator tells a code, and a sign-in is at most one
// bind there.
func TestApprove_Either(t *testing.T) {
	t.Parallel()
	const asked, taken = "asked", "taken"
	for _, tc := range []struct {
		name, auth, tail, want string
		binds                  int64
	}{
		{"local, code", "local", "111111", taken, 0},
		{"local, separator and code", "local", "@111111", taken, 0},
		{"local, wrong code", "local", "@999999", string(upstream.ReasonTOTPInvalid), 0},
		{"local, no code", "local", "", asked, 0},
		{"directory, separator and code", "upstream", "@111111", taken, 1},
		{"directory, wrong code", "upstream", "@999999", string(upstream.ReasonTOTPInvalid), 0},
		{"directory, digits are the password", "upstream", "111111", string(upstream.ReasonInvalidPassword), 1},
		{"directory, no code", "upstream", "", asked, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := approveFixture(t, tc.auth, config.SecondFactorEither)
			before := a.userBinds()
			c := a.signIn(approveIP, a.pw+tc.tail)
			if tc.want == asked {
				a.decide(t, approve.Approved)
			}
			o := <-c
			ok := tc.want == asked || tc.want == taken
			if (o.res.Code == ldap.LDAPResultSuccess) != ok || !ok && o.failed != tc.want {
				t.Fatalf("%s, want %q", o, tc.want)
			}
			if n := a.countEvents(events.ApprovalRequested, ""); (n == 1) != (tc.want == asked) {
				t.Errorf("%d requests", n)
			}
			if n := a.userBinds() - before; n != tc.binds {
				t.Errorf("the directory saw %d binds, want %d", n, tc.binds)
			}
			if tc.want == taken {
				if ev := a.ev.last(events.BindOK); ev.Data["approval"] != nil {
					t.Errorf("bind_ok = %+v", ev)
				}
			}
		})
	}
}

// TestApprove_DigitsInPassword: an own password that itself ends in six
// digits asks the person where a code is not required, and a code after it
// is still told; both readings cost the same hashes as a wrong one.
func TestApprove_DigitsInPassword(t *testing.T) {
	a := approveFixture(t, "local", config.SecondFactorEither)
	const digits = "correct horse 246810"
	a.fl.pw[a.alice] = digits
	c := a.signIn(approveIP, digits)
	a.decide(t, approve.Approved)
	if o := <-c; o.res.Code != ldap.LDAPResultSuccess {
		t.Fatalf("password with digits: %s", o)
	}
	if _, failed, _ := a.bindFrom("192.0.2.21", "alice.adams", digits+"111111"); failed != "" {
		t.Errorf("password with digits and a code: %q", failed)
	}
	a.fl.hashes()
	if _, failed, _ := a.bindFrom("192.0.2.22", "alice.adams", "wrong password 246810"); failed != string(upstream.ReasonInvalidPassword) {
		t.Errorf("wrong password: %q", failed)
	}
	wrong, _ := a.fl.hashes()
	if _, failed, _ := a.bindFrom("192.0.2.22", "alice.adams", digits+"999999"); failed != string(upstream.ReasonTOTPInvalid) {
		t.Errorf("wrong code: %q", failed)
	}
	if checks, dummies := a.fl.hashes(); checks+dummies != wrong {
		t.Errorf("a wrong code cost %d hashes, a wrong password %d", checks+dummies, wrong)
	}
}

// TestApprove_NotEnrolled covers TESTING 312: an account without 2FA has
// no page to confirm on; its password goes nowhere.
func TestApprove_NotEnrolled(t *testing.T) {
	for _, auth := range bothAuths {
		for _, second := range []string{config.SecondFactorApprove, config.SecondFactorEither} {
			t.Run(auth+"/"+second, func(t *testing.T) {
				a := approveFixture(t, auth, second)
				before := a.userBinds()
				for _, pw := range []string{"bob.brown-pass", "bob.brown-pass@111111", ownPW} {
					if res, failed, blocked := a.bindFrom(approveIP, "bob.brown", pw); res.Code != ldap.LDAPResultInvalidCredentials || failed != string(upstream.ReasonApproveNotEnrolled) && blocked == "" {
						t.Errorf("%q: %v %q %q", pw, res, failed, blocked)
					}
				}
				if a.userBinds() != before || a.countEvents(events.ApprovalRequested, "") != 0 {
					t.Errorf("binds %d, requests %d", a.userBinds()-before, a.countEvents(events.ApprovalRequested, ""))
				}
			})
		}
	}
}

// TestApprove_Repeat covers TESTING 316: a client that checks a sign-in
// twice asks once; another address asks again.
func TestApprove_Repeat(t *testing.T) {
	for _, auth := range bothAuths {
		t.Run(auth, func(t *testing.T) {
			a := approveFixture(t, auth, config.SecondFactorApprove)
			c := a.signIn(approveIP, a.pw)
			a.decide(t, approve.Approved)
			<-c
			if _, failed, _ := a.bindFrom(approveIP, "alice.adams", a.pw); failed != "" {
				t.Fatalf("the second check: %q", failed)
			}
			if ev := a.ev.last(events.BindOK); ev.Data["approval"] != "repeated" {
				t.Errorf("bind_ok = %+v", ev)
			}
			if _, failed, _ := a.bindFrom(approveIP, "alice.adams", "not-her-password"); failed != string(upstream.ReasonInvalidPassword) {
				t.Errorf("a wrong password within the 30 seconds: %q", failed)
			}
			c = a.signIn("192.0.2.21", a.pw)
			a.decide(t, approve.Denied)
			if o := <-c; o.failed != string(upstream.ReasonApproveDenied) {
				t.Errorf("another address: %s", o)
			}
		})
	}
}

// TestApprove_StateAfter: an account blocked while its sign-in waited does
// not get in with the approval.
func TestApprove_StateAfter(t *testing.T) {
	for _, auth := range bothAuths {
		t.Run(auth, func(t *testing.T) {
			a := approveFixture(t, auth, config.SecondFactorApprove)
			c := a.signIn(approveIP, a.pw)
			a.request(t)
			a.d.o.Blocks = newFakeBlocks(aliceUp)
			a.decide(t, approve.Approved)
			if o := <-c; o.res.Code != ldap.LDAPResultInvalidCredentials {
				t.Errorf("blocked meanwhile: %s", o)
			}
			if ev := a.ev.last(events.BindOK); ev != nil {
				t.Errorf("bind_ok = %+v", ev)
			}
		})
	}
}

// outcomeGuard records what the guard is told.
type outcomeGuard struct {
	Guard
	mu       sync.Mutex
	outcomes []ratelimit.Outcome
	released int
}

func (g *outcomeGuard) Record(o ratelimit.Outcome) time.Duration {
	g.mu.Lock()
	g.outcomes = append(g.outcomes, o)
	g.mu.Unlock()
	return g.Guard.Record(o)
}

func (g *outcomeGuard) Release(ip, account, hash string) {
	g.mu.Lock()
	g.released++
	g.mu.Unlock()
	g.Guard.Release(ip, account, hash)
}

// TestApprove_Guard covers TESTING 318: a sign-in the person did not
// confirm counts as a failure neither of the address nor of the account
// and raises no detector, «This is not me» counts for the address; while
// the person decides the guard has its reservation back, the time of the
// person is not the time of the core, and nothing derived from a password
// of the directory is kept.
func TestApprove_Guard(t *testing.T) {
	for _, auth := range bothAuths {
		t.Run(auth, func(t *testing.T) {
			a := approveFixture(t, auth, config.SecondFactorApprove)
			a.q.Configure(approve.Settings{UnansweredLimit: 50, DeniedLimit: 50, Pause: time.Hour})
			g := &outcomeGuard{Guard: testGuard(t, a.ev, func(c *config.Ratelimit) {
				c.NegativeCacheTTL = config.Duration(time.Hour)
				c.IP.MaxFailures, c.Account.MaxFailures = 1, 1
			})}
			obs := &hashObserver{}
			a.d.o.Guard, a.d.o.Observer = g, obs
			hash := a.d.guardHash("alice.adams", []byte(a.pw))
			if (hash == "") != (auth == "upstream") {
				t.Errorf("the guard knows the password as %q", hash)
			}
			for i := range 6 {
				c := a.signIn(approveIP, a.pw)
				a.request(t)
				time.Sleep(50 * time.Millisecond)
				// Another sign-in of the same pair is not held back for the
				// outcome of the one that waits.
				if v := g.PreBind(approveIP, "alice.adams", hash); !v.Allowed || v.Wait > 0 {
					t.Fatalf("sign-in %d: held back while the person decides: %+v", i, v)
				}
				g.Guard.Release(approveIP, "alice.adams", hash)
				a.decide(t, approve.Denied)
				if o := <-c; o.failed != string(upstream.ReasonApproveDenied) || o.blocked != "" {
					t.Fatalf("sign-in %d: %s", i, o)
				}
				if out := g.outcomes[i]; !out.Released || out.OK || out.PwHash != hash || out.Elapsed >= 50*time.Millisecond || g.released != i+1 {
					t.Errorf("sign-in %d: outcome %+v, %d released", i, out, g.released)
				}
			}
			if n := a.countEvents(events.Lock, ""); n != 0 || len(obs.seen) != 0 {
				t.Errorf("%d locks, %d observations of refused requests", n, len(obs.seen))
			}
			c := a.signIn(approveIP, a.pw)
			a.decide(t, approve.NotMe)
			if o := <-c; o.failed != string(upstream.ReasonApproveDenied) {
				t.Fatalf("not me: %s", o)
			}
			lock := a.ev.last(events.Lock)
			if lock == nil || lock.Data["target"] != ratelimit.TargetIP || lock.Data["key"] != approveIP || len(a.lockKeys()) != 0 || len(obs.seen) != 1 {
				t.Errorf("lock %+v, accounts %v, %d observations after «This is not me»", lock, a.lockKeys(), len(obs.seen))
			}
		})
	}
}

// TestApprove_PasswordNotKept: the password is zeroed before the person is
// asked; what the core checks about an own password comes first.
func TestApprove_PasswordNotKept(t *testing.T) {
	for _, auth := range bothAuths {
		t.Run(auth, func(t *testing.T) {
			a := approveFixture(t, auth, config.SecondFactorApprove)
			seen := 0
			if auth == "local" {
				a.d.o.Local.SignedIn = func(key, _, _ string, pw []byte) {
					if key == a.alice && string(pw) == a.pw {
						seen++
					}
				}
			}
			typed := []byte(a.pw)
			done := make(chan listener.Result, 1)
			go func() { done <- a.d.Bind(context.Background(), testConn(approveIP), "alice.adams", typed) }()
			a.request(t)
			if !bytes.Equal(typed, make([]byte, len(a.pw))) {
				t.Errorf("while the person decides the core holds %q", typed)
			}
			a.decide(t, approve.Approved)
			if res := <-done; res.Code != ldap.LDAPResultSuccess {
				t.Fatal(res)
			}
			if auth == "local" && seen != 1 {
				t.Errorf("the password was checked %d times", seen)
			}
		})
	}
}

// TestApprove_Limits covers TESTING 317 and 324: over the limits a sign-in
// is refused at once, without a request.
func TestApprove_Limits(t *testing.T) {
	for _, auth := range bothAuths {
		t.Run(auth, func(t *testing.T) {
			a := approveFixture(t, auth, config.SecondFactorApprove)
			a.q.Configure(approve.Settings{UnansweredLimit: 5, DeniedLimit: 1, Pause: time.Hour})
			waits := make([]<-chan outcome, 0, approve.MaxPerAccount)
			for i := range approve.MaxPerAccount {
				waits = append(waits, a.signIn(fmt.Sprintf("192.0.2.%d", 40+i), a.pw))
			}
			for end := time.Now().Add(5 * time.Second); len(a.q.All()) < approve.MaxPerAccount && time.Now().Before(end); time.Sleep(time.Millisecond) {
			}
			if _, failed, _ := a.bindFrom("192.0.2.50", "alice.adams", a.pw); failed != string(upstream.ReasonApproveBusy) {
				t.Errorf("a fourth sign-in: %q", failed)
			}
			for _, r := range a.q.All() {
				if _, err := a.q.Decide(r.ID, a.alice, approve.Denied, approve.ByPortal); err != nil {
					t.Fatal(err)
				}
			}
			for _, c := range waits {
				if o := <-c; o.failed != string(upstream.ReasonApproveDenied) {
					t.Errorf("denied: %s", o)
				}
			}
			if _, failed, _ := a.bindFrom("192.0.2.50", "alice.adams", a.pw); failed != string(upstream.ReasonApprovePaused) {
				t.Errorf("after the limit of denials: %q", failed)
			}
			if n := a.countEvents(events.ApprovalRequested, ""); n != approve.MaxPerAccount {
				t.Errorf("%d requests", n)
			}
		})
	}
}

// TestApprove_NoQueue: without the store of the approvals nobody gets in.
func TestApprove_NoQueue(t *testing.T) {
	for _, auth := range bothAuths {
		a := approveFixture(t, auth, config.SecondFactorApprove)
		a.d.o.Approvals = nil
		if res, failed, _ := a.bindFrom(approveIP, "alice.adams", a.pw); res.Code != ldap.LDAPResultUnavailable || failed != string(upstream.ReasonStoreLocked) {
			t.Errorf("%s: %v %q", auth, res, failed)
		}
	}
}

// TestApprove_StalePassword: nobody is asked about a sign-in with a
// password that is past its age.
func TestApprove_StalePassword(t *testing.T) {
	a := approveFixture(t, "local", config.SecondFactorApprove)
	calls := 0
	a.d.o.Local.Expired = func(string, string) bool { calls++; return calls > 1 }
	res, failed, _ := a.bindFrom(approveIP, "alice.adams", a.pw)
	if res.Code != ldap.LDAPResultInvalidCredentials || failed != string(upstream.ReasonPasswordExpired) || a.countEvents(events.ApprovalRequested, "") != 0 {
		t.Errorf("%v %q", res, failed)
	}
}

// TestApprove_Transition: in the transition period an account without an
// own password confirms a sign-in with the password of the directory: one
// bind there, the code told only by its separator.
func TestApprove_Transition(t *testing.T) {
	f, _, _ := pageFixture(t, func(p *config.Profile) { p.SecondFactor = config.SecondFactorEither })
	a := &approver{fixture: f, q: approve.New(approve.Options{Events: f.ev}), alice: f.key(t, "alice.adams"), pw: alicePW}
	a.q.Configure(approve.Settings{UnansweredLimit: 5, DeniedLimit: 3, Pause: time.Hour})
	f.d.o.Approvals = &ApprovalOptions{Queue: a.q, Channels: a.channels, Timeout: 5 * time.Second}
	before := a.userBinds()
	c := a.signIn(approveIP, alicePW)
	a.decide(t, approve.Approved)
	if o := <-c; o.res.Code != ldap.LDAPResultSuccess || a.userBinds()-before != 1 {
		t.Fatalf("%s, %d binds", o, a.userBinds()-before)
	}
	if ev := a.ev.last(events.BindOK); ev.Data["via"] != "directory" || ev.Data["approval"] != "given" {
		t.Errorf("bind_ok = %+v", ev.Data)
	}
	if h := a.d.guardHash("alice.adams", []byte(alicePW)); h != "" {
		t.Errorf("the guard knows the password of the directory as %q", h)
	}
	if _, failed, _ := a.bindFrom("192.0.2.21", "alice.adams", alicePW+"@111111"); failed != "" {
		t.Errorf("with a code: %q", failed)
	}
	if _, failed, _ := a.bindFrom("192.0.2.22", "alice.adams", alicePW+"@999999"); failed != string(upstream.ReasonTOTPInvalid) {
		t.Errorf("with a wrong code: %q", failed)
	}
	if n := a.userBinds() - before; n != 2 {
		t.Errorf("the directory saw %d binds, want 2", n)
	}
}

// TestApprove_Ahead covers TESTING 350: with approve_mode = "ahead" nothing
// waits. A right password gets in while the person has sign-in open and is
// refused at once without; a wrong one is no attempt of the person; a code
// needs no window.
func TestApprove_Ahead(t *testing.T) {
	t.Parallel()
	for _, auth := range bothAuths {
		for _, second := range []string{config.SecondFactorApprove, config.SecondFactorEither} {
			t.Run(auth+"/"+second, func(t *testing.T) {
				t.Parallel()
				a := approveFixture(t, auth, second)
				connected := time.Now()
				a.d.o.Approvals.Ahead = true
				a.d.o.Approvals.Connected = func(key string) (time.Time, error) {
					if key != a.alice {
						t.Errorf("asked about %q", key)
					}
					return connected, nil
				}
				bind := func(pw, want string) {
					t.Helper()
					res, failed, blocked := a.bindFrom(approveIP, "alice.adams", pw)
					if ok := res.Code == ldap.LDAPResultSuccess; ok != (want == "") || failed != want || blocked != "" {
						t.Errorf("%d %q %q, want %q", res.Code, failed, blocked, want)
					}
					if want != "" && (res.Code != invalidCredentials.Code || res.Diagnostic != invalidCredentials.Diagnostic) {
						t.Errorf("the client is told %d %q", res.Code, res.Diagnostic)
					}
				}
				bind(a.pw+"x", string(upstream.ReasonInvalidPassword))
				if l := a.q.Entries(a.alice); len(l) != 0 {
					t.Errorf("a wrong password is listed: %+v", l)
				}
				bind(a.pw, string(upstream.ReasonApproveWindowClosed))
				if l := a.q.Entries(a.alice); len(l) != 1 || !l[0].Refused || l[0].IP != approveIP || l[0].Account != "alice.adams" {
					t.Errorf("the attempt: %+v", l)
				}
				if _, err := a.q.OpenWindow(a.alice, "alice.adams", "app", approve.ByPortal, time.Minute); err != nil {
					t.Fatal(err)
				}
				bind(a.pw, "")
				if ev := a.ev.last(events.BindOK); ev == nil || ev.Data["approval"] != "window" {
					t.Errorf("bind_ok = %+v", ev)
				}
				bind(a.pw+"x", string(upstream.ReasonInvalidPassword))
				// 2FA was connected anew: what the window was opened with
				// is gone.
				connected = time.Now().Add(time.Second)
				bind(a.pw, string(upstream.ReasonApproveWindowClosed))
				if n := a.countEvents(events.ApprovalRequested, ""); n != 0 {
					t.Errorf("%d requests", n)
				}
			})
		}
	}
	t.Run("store", func(t *testing.T) {
		t.Parallel()
		a := approveFixture(t, "local", config.SecondFactorApprove)
		a.d.o.Approvals.Ahead = true
		a.d.o.Approvals.Connected = func(string) (time.Time, error) { return time.Time{}, store.ErrLocked }
		if res, failed, _ := a.bindFrom(approveIP, "alice.adams", a.pw); res.Code != ldap.LDAPResultUnavailable || failed != string(upstream.ReasonStoreLocked) {
			t.Errorf("a locked store: %d %q", res.Code, failed)
		}
	})
}

// TestApprove_System covers TESTING 364: a person without 2FA confirms in
// the trusted system that knows them; whatever they type is the password,
// as no code can be meant. The page has no request to answer for them.
func TestApprove_System(t *testing.T) {
	t.Parallel()
	for _, auth := range bothAuths {
		for _, second := range []string{config.SecondFactorApprove, config.SecondFactorEither} {
			t.Run(auth+"/"+second, func(t *testing.T) {
				t.Parallel()
				a := approveFixture(t, auth, second)
				bob := a.key(t, "bob.brown")
				a.known = []string{bob}
				pw := "bob.brown-pass"
				if auth == "local" {
					pw = ownPW
				}
				before := a.userBinds()
				c := make(chan outcome, 1)
				go func() {
					res, failed, blocked := a.bindFrom(approveIP, "bob.brown", pw)
					c <- outcome{res, failed, blocked}
				}()
				r := a.request(t)
				if r.Key != bob || !slices.Equal(r.By, []string{systemChannel}) {
					t.Fatalf("request %+v", r)
				}
				if _, err := a.q.Decide(r.ID, bob, approve.Approved, approve.ByPortal); !errors.Is(err, approve.ErrChannel) {
					t.Errorf("an answer from the page: %v", err)
				}
				if _, err := a.q.Decide(r.ID, bob, approve.Approved, systemChannel); err != nil {
					t.Fatal(err)
				}
				if o := <-c; o.res.Code != ldap.LDAPResultSuccess {
					t.Fatalf("approved: %s", o)
				}
				asked := a.countEvents(events.ApprovalRequested, "")
				if _, failed, _ := a.bindFrom(approveIP, "bob.brown", pw+"@111111"); failed != string(upstream.ReasonInvalidPassword) && failed != string(upstream.ReasonApproveNotEnrolled) {
					t.Errorf("a code without 2FA: %q", failed)
				}
				want := int64(2)
				if auth == "local" {
					want = 0
				}
				if n := a.userBinds() - before; n != want || a.countEvents(events.ApprovalRequested, "") != asked {
					t.Errorf("%d binds, want %d; %d requests", n, want, a.countEvents(events.ApprovalRequested, "")-asked)
				}
			})
		}
	}
}

// TestApprove_SystemAlone covers TESTING 364: an application that takes
// answers from the system alone refuses at once the person it does not
// know, 2FA or not; a password with a good code still opens an application
// that takes both.
func TestApprove_SystemAlone(t *testing.T) {
	t.Parallel()
	for _, auth := range bothAuths {
		for _, second := range []string{config.SecondFactorApprove, config.SecondFactorEither} {
			t.Run(auth+"/"+second, func(t *testing.T) {
				t.Parallel()
				a := approveFixture(t, auth, second)
				a.noPage = true
				before := a.userBinds()
				if _, failed, _ := a.bindFrom(approveIP, "alice.adams", a.pw); failed != string(upstream.ReasonApproveNotEnrolled) {
					t.Errorf("a person the system does not know: %q", failed)
				}
				if a.userBinds() != before || a.countEvents(events.ApprovalRequested, "") != 0 {
					t.Error("the refused sign-in went on")
				}
				if second == config.SecondFactorEither {
					if res, failed, _ := a.bindFrom(approveIP, "alice.adams", a.pw+"@111111"); res.Code != ldap.LDAPResultSuccess {
						t.Errorf("a password with a code: %q", failed)
					}
				}
			})
		}
	}
}
