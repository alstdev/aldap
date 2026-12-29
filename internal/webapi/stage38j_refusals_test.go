package webapi

import (
	"crypto/rand"
	"net/http"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/signin"
	"aldap/internal/store"
)

// historySink keeps the events in a sign-in history, as the core does: a
// sign-in of a name an account has gets the key of that account.
type historySink struct {
	next events.Sink
	bus  *events.Bus
	h    *signin.History
}

func (s *historySink) Emit(e events.Event) {
	s.next.Emit(e)
	if e.Key == "" && (e.Account == "uma" || e.Account == "victor") {
		e.Key = "k-" + e.Account
	}
	s.h.Note(s.bus.Wrap(e))
}

// withHistory keeps the events of the environment in a sign-in history.
func withHistory(t *testing.T, s *historySink) envOpt {
	t.Helper()
	return func(_ *config.Web, _ *config.Ratelimit, o *Options) {
		dir := filepath.Join(t.TempDir(), "store")
		h1, h2 := make([]byte, store.HalfBytes), make([]byte, store.HalfBytes)
		for _, h := range [][]byte{h1, h2} {
			if _, err := rand.Read(h); err != nil {
				t.Fatal(err)
			}
		}
		if err := store.Init(dir, h1, h2); err != nil {
			t.Fatal(err)
		}
		st, err := store.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		if err := st.Unlock(h1, h2); err != nil {
			t.Fatal(err)
		}
		now := o.Now
		s.next, s.bus = o.Events, events.NewBus(events.Options{Now: now})
		s.h = signin.New(st, signin.Options{Now: now, Days: func() int { return 365 }})
		o.Events = s
	}
}

// from are the records of the refused web sign-ins from an address.
func (s *historySink) from(t *testing.T, ip string) []events.Record {
	t.Helper()
	all, err := s.h.Find(signin.Query{Types: []string{events.WebLoginFail}, Limit: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	var out []events.Record
	for _, r := range all {
		if r.ClientIP == ip {
			out = append(out, r)
		}
	}
	return out
}

// TestStage38j_RefusalsLeaveRoom: requests refused before the password was
// looked at, however many, leave the wrong passwords of the account they name
// their own records, on the user page and in the console.
func TestStage38j_RefusalsLeaveRoom(t *testing.T) {
	const flood, other = "198.51.100.1", "203.0.113.77"
	page := func(e *env, ip, name, password, key string) resp {
		return e.do(req{method: "POST", path: portalPrefix + "login", token: portalToken, addr: ip,
			body: PortalLoginRequest{Username: name, Password: password, Key: key}})
	}
	console := func(e *env, ip, name, password, key string) resp {
		return e.do(req{method: "POST", path: adminPrefix + "login", token: adminToken, addr: ip,
			body: LoginRequest{Kind: KindEmergency, Username: name, Password: password, Code: "000000", Key: key}})
	}
	for _, c := range []struct {
		name string
		do   func(e *env, ip, name, password, key string) resp
		who  string
		key  string
	}{
		{"user page, a locked address", page, "uma", ""},
		{"user page, a key that is none", page, "uma", "x"},
		{"console, a locked address", console, rescueUser, ""},
		{"console, a key that is none", console, rescueUser, "x"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := &historySink{}
			e, _ := pageEnv(t, withLimits(5, 5), withHistory(t, s))
			for range 260 {
				if r := c.do(e, flood, c.who, "wrong", c.key); r.status == http.StatusOK {
					t.Fatal("signed in")
				}
			}
			e.clk.add(21 * time.Minute) // the lock of the account has ended, the hour has not
			for range 3 {
				if r := c.do(e, other, c.who, "guess", ""); r.status == http.StatusOK {
					t.Fatal("signed in")
				}
			}
			got := s.from(t, other)
			if len(got) != 3 {
				t.Fatalf("%d records of the three wrong passwords", len(got))
			}
			for _, r := range got {
				if r.Account != c.who || r.Reason != ReasonInvalid || r.Key == "" || r.Data[signin.DataCount] != nil {
					t.Errorf("a wrong password: %+v", r)
				}
			}
			refused := 0
			for _, r := range s.from(t, flood) {
				if r.Account != c.who {
					t.Errorf("a refusal without its name: %+v", r)
				}
				refused += signin.CountOf(&r)
			}
			if refused != 260 {
				t.Errorf("%d refusals are counted, want 260", refused)
			}
		})
	}
}

// TestStage38j_LockedCodeStep: a code of a session that was not looked at,
// because the address is locked, is reported as a refusal of the lock and not
// as a wrong code, on the user page and in the console.
func TestStage38j_LockedCodeStep(t *testing.T) {
	// reasons are those of the refusals of an account since the last call.
	seen := 0
	reasons := func(e *env, account string) (out []string) {
		all := e.ev.all()
		for _, ev := range all[seen:] {
			if ev.Event == events.WebLoginFail && ev.Account == account {
				out = append(out, ev.Reason)
			}
		}
		seen = len(all)
		return out
	}
	check := func(t *testing.T, e *env, account, wrong string, try func() resp, lock func(name string)) {
		t.Helper()
		seen = 0
		if r := try(); r.status != http.StatusForbidden {
			t.Fatalf("a wrong code: %d %s", r.status, r.body)
		}
		if got := reasons(e, account); !slices.Equal(got, []string{wrong}) {
			t.Fatalf("a wrong code: %v", got)
		}
		for _, name := range []string{"n1", "n2", "n3"} {
			lock(name)
		}
		if r := try(); r.status != http.StatusForbidden {
			t.Fatalf("a code from a locked address: %d %s", r.status, r.body)
		}
		if got := reasons(e, account); !slices.Equal(got, []string{ReasonBlocked}) {
			t.Errorf("a code from a locked address: %v", got)
		}
	}
	t.Run("user page", func(t *testing.T) {
		e, _ := pageEnv(t, withLimits(100, 3))
		l := e.signIn("victor", victorPass)
		check(t, e, "victor", ReasonTOTPInvalid, func() resp { return e.page(l, "POST", "login/code", CodeRequest{Code: "000000"}) },
			func(name string) { e.pageLogin(name, "wrong") })
	})
	t.Run("console", func(t *testing.T) {
		e := newEnv(t, withLimits(100, 3))
		l := e.login()
		check(t, e, rescueUser, ReasonStepUpInvalid, func() resp { return e.as(l, "POST", "step-up", StepUpRequest{Code: "000000"}) },
			func(name string) { e.tryLogin(LoginRequest{KindEmergency, name, "wrong", "000000", ""}, browserIP) })
	})
}
