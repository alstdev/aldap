package webapi

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/secret"
	"aldap/internal/tlsutil"
	"aldap/internal/totp"
)

func (e *env) tryLogin(l LoginRequest, addr string) resp {
	e.t.Helper()
	return e.do(req{method: "POST", path: adminPrefix + "login", token: adminToken, addr: addr, body: l})
}

// TestEmergencyLogin is the emergency part of scenario 86: name, password
// and code together, the code always required, every refusal alike.
func TestEmergencyLogin(t *testing.T) {
	e := newEnv(t)
	// The limits are out of the way here: TestLoginLimits covers them.
	e.rl.IP.WebMaxFailures, e.rl.Account.MaxFailures = 1000, 1000
	if err := e.s.Configure(e.web, e.rl, config.TOTP{}, secret.Resolver{}); err != nil {
		t.Fatal(err)
	}
	if r := e.do(req{method: "GET", path: adminPrefix + "info", token: adminToken}); r.status != http.StatusOK || string(bytes.TrimSpace(r.body)) != `{"kinds":["emergency"],"password":"directory"}` {
		t.Fatalf("info: %d %s", r.status, r.body)
	}
	e.clk.add(totp.Period)
	code := e.code()
	var refusal []byte
	for _, tc := range []struct {
		name   string
		l      LoginRequest
		reason string
	}{
		{"wrong password", LoginRequest{KindEmergency, rescueUser, "wrong", code, ""}, ReasonInvalid},
		{"wrong name", LoginRequest{KindEmergency, "someone", rescuePass, code, ""}, ReasonInvalid},
		{"empty name", LoginRequest{KindEmergency, "", rescuePass, code, ""}, ReasonInvalid},
		{"empty password", LoginRequest{KindEmergency, rescueUser, "", code, ""}, ReasonInvalid},
		{"huge password", LoginRequest{KindEmergency, rescueUser, strings.Repeat("p", maxPasswordBytes+1), code, ""}, ReasonInvalid},
		{"no code", LoginRequest{KindEmergency, rescueUser, rescuePass, "", ""}, ReasonTOTPInvalid},
		{"wrong code", LoginRequest{KindEmergency, rescueUser, rescuePass, "000000", ""}, ReasonTOTPInvalid},
		{"code of a far step", LoginRequest{KindEmergency, rescueUser, rescuePass, totp.Code(rescueSecret, totp.Step(e.clk.now())+5), ""}, ReasonTOTPInvalid},
		{"code with the password in it", LoginRequest{KindEmergency, rescueUser, rescuePass + code, "", ""}, ReasonInvalid},
		{"directory account", LoginRequest{KindDirectory, rescueUser, rescuePass, code, ""}, ReasonUnavailable},
	} {
		before := e.ev.count(events.WebLoginFail, tc.reason)
		r := e.tryLogin(tc.l, "")
		if r.status != http.StatusUnauthorized || r.code() != ReasonInvalid {
			t.Errorf("%s: %d %s", tc.name, r.status, r.body)
		}
		if refusal == nil {
			refusal = r.body
		} else if !bytes.Equal(refusal, r.body) {
			t.Errorf("%s: the refusal differs: %s vs %s", tc.name, r.body, refusal)
		}
		if e.ev.count(events.WebLoginFail, tc.reason) != before+1 {
			t.Errorf("%s: no web_login_fail with reason %s", tc.name, tc.reason)
		}
		// Of no person of the directory, unless the name is not theirs.
		of := ""
		if tc.l.Kind == KindEmergency && tc.l.Username == rescueUser {
			of = events.KeyEmergency
		}
		if last := e.ev.all()[len(e.ev.all())-1]; last.Key != of {
			t.Errorf("%s: a sign-in of %q, want %q", tc.name, last.Key, of)
		}
	}
	if n := e.s.sessions.len(); n != 0 {
		t.Fatalf("%d sessions after refusals", n)
	}
	// The name is matched without regard to case and outer spaces.
	r := e.tryLogin(LoginRequest{KindEmergency, "  Rescue ", rescuePass, code, ""}, "")
	if r.status != http.StatusOK {
		t.Fatalf("sign-in: %d %s", r.status, r.body)
	}
	ok := e.ev.all()[len(e.ev.all())-1]
	if ok.Event != events.WebLoginOK || ok.Key != events.KeyEmergency || ok.Account != rescueUser || ok.ClientIP != browserIP || ok.Data["kind"] != KindEmergency || ok.Data["app"] != AppAdmin {
		t.Errorf("web_login_ok = %+v", ok)
	}
	// A code works once, for a second sign-in too.
	if r := e.tryLogin(LoginRequest{KindEmergency, rescueUser, rescuePass, code, ""}, ""); r.status != http.StatusUnauthorized {
		t.Errorf("a used code was accepted: %d", r.status)
	}
	e.clk.add(totp.Period)
	if r := e.tryLogin(LoginRequest{KindEmergency, rescueUser, rescuePass, e.code(), ""}, ""); r.status != http.StatusOK {
		t.Errorf("the next code: %d %s", r.status, r.body)
	}
	// An IPv4-mapped address of the browser is the same address.
	e.clk.add(totp.Period)
	e.tryLogin(LoginRequest{KindEmergency, rescueUser, "wrong", e.code(), ""}, "::ffff:"+browserIP)
	if last := e.ev.all()[len(e.ev.all())-1]; last.ClientIP != browserIP {
		t.Errorf("client_ip = %q", last.ClientIP)
	}
}

// Without the emergency administrator nobody signs in, and the answer
// does not tell that from a wrong password.
func TestEmergencyLogin_NotConfigured(t *testing.T) {
	e := newEnv(t, withoutEmergency)
	if r := e.do(req{method: "GET", path: adminPrefix + "info", token: adminToken}); string(bytes.TrimSpace(r.body)) != `{"kinds":[],"password":"directory"}` {
		t.Fatalf("info: %s", r.body)
	}
	r := e.tryLogin(LoginRequest{KindEmergency, rescueUser, rescuePass, "123456", ""}, "")
	if r.status != http.StatusUnauthorized || r.code() != ReasonInvalid || e.ev.count(events.WebLoginFail, ReasonUnavailable) != 1 {
		t.Errorf("%d %s", r.status, r.body)
	}
	if _, _, ok := e.s.EmergencyTOTPSecret(); ok {
		t.Error("a secret without an emergency administrator")
	}
}

// TestLoginLimits covers the sign-in limits of SPEC §20.2: per account
// and per address, the same answer whichever applies, no lock of binds.
func TestLoginLimits(t *testing.T) {
	e := newEnv(t)
	acct, ipl := e.rl.Account, e.rl.IP
	wrong := func(user, addr string) resp {
		e.clk.add(totp.Period)
		return e.tryLogin(LoginRequest{KindEmergency, user, "wrong", e.code(), ""}, addr)
	}
	right := func(addr string) resp {
		e.clk.add(totp.Period)
		return e.tryLogin(LoginRequest{KindEmergency, rescueUser, rescuePass, e.code(), ""}, addr)
	}
	var refusal []byte
	for i := 0; i < acct.MaxFailures; i++ {
		refusal = wrong(rescueUser, "").body
	}
	if n := e.ev.count(events.WebBlocked, ""); n != 1 {
		t.Fatalf("%d web_blocked after %d failures", n, acct.MaxFailures)
	}
	b := e.ev.all()[len(e.ev.all())-2]
	if b.Event != events.WebBlocked || b.Data["target"] != TargetAccount || b.Data["key"] != rescueUser || b.Data["app"] != AppAdmin || b.Key != events.KeyEmergency {
		t.Fatalf("web_blocked = %+v", b)
	}
	// Locked: the right password from another address is refused the same way.
	r := right("203.0.113.99")
	if r.status != http.StatusUnauthorized || !bytes.Equal(r.body, refusal) {
		t.Fatalf("locked account: %d %s", r.status, r.body)
	}
	if e.ev.count(events.WebLoginFail, ReasonBlocked) != 1 {
		t.Error("no web_login_fail with reason blocked")
	}
	if len(e.slept) == 0 {
		t.Error("a refusal of a locked account must take as long as a password check")
	}
	// Other names are not locked by it.
	if e.s.counters.blocked(AppAdmin, "203.0.113.99", "other", e.s.state.Load().lim, e.clk.now()) {
		t.Error("the lock of one account locked another")
	}
	// The lock ends by itself.
	e.clk.add(acct.LockDuration.D())
	if r := right(""); r.status != http.StatusOK {
		t.Fatalf("after the lock: %d %s", r.status, r.body)
	}
	// A sign-in clears the failures of the account, not of the address.
	for i := 0; i < acct.MaxFailures-1; i++ {
		wrong(rescueUser, "")
	}
	if r := right(""); r.status != http.StatusOK {
		t.Fatalf("below the limit: %d", r.status)
	}
	for i := 0; i < acct.MaxFailures-1; i++ {
		wrong(rescueUser, "")
	}
	if r := right(""); r.status != http.StatusOK {
		t.Fatalf("the failures before a sign-in were not forgotten: %d", r.status)
	}
	// Per address: many names from one address lock the address.
	e2 := newEnv(t)
	for i := 0; i < ipl.WebMaxFailures; i++ {
		e2.clk.add(time.Second)
		if r := e2.tryLogin(LoginRequest{KindEmergency, "user" + strings.Repeat("x", i), "wrong", "000000", ""}, "198.51.100.50"); !bytes.Equal(r.body, refusal) {
			t.Fatalf("refusal differs: %s", r.body)
		}
	}
	last := e2.ev.all()[len(e2.ev.all())-2]
	if last.Event != events.WebBlocked || last.Data["target"] != TargetIP || last.Data["key"] != "198.51.100.50" {
		t.Fatalf("web_blocked = %+v", last)
	}
	e2.clk.add(totp.Period)
	if r := e2.tryLogin(LoginRequest{KindEmergency, rescueUser, rescuePass, e2.code(), ""}, "198.51.100.50"); r.status != http.StatusUnauthorized || !bytes.Equal(r.body, refusal) {
		t.Fatalf("locked address: %d %s", r.status, r.body)
	}
	if r := e2.tryLogin(LoginRequest{KindEmergency, rescueUser, rescuePass, e2.code(), ""}, ""); r.status != http.StatusOK {
		t.Fatalf("another address: %d %s", r.status, r.body)
	}
	// The window: failures further apart than the window never add up.
	e3 := newEnv(t)
	for i := 0; i < acct.MaxFailures*3; i++ {
		e3.clk.add(acct.Window.D())
		e3.tryLogin(LoginRequest{KindEmergency, rescueUser, "wrong", "000000", ""}, "")
	}
	if n := e3.ev.count(events.WebBlocked, ""); n != 0 {
		t.Errorf("%d locks from failures spread over windows", n)
	}
	// Case and spaces do not give a fresh counter.
	e4 := newEnv(t)
	for i, name := range []string{"Rescue", " rescue", "RESCUE ", "rescue"} {
		e4.clk.add(time.Second)
		e4.tryLogin(LoginRequest{KindEmergency, name, "wrong", "000000", ""}, "")
		if want := i >= acct.MaxFailures-1; (e4.ev.count(events.WebBlocked, "") == 1) != want {
			t.Fatalf("after %d spellings: locked = %v", i+1, !want)
		}
	}
}

// memStore is a CounterStore over a map that can be switched off like a
// locked store.
type memStore struct {
	m      map[string][]byte
	locked bool
	puts   int
	// writes counts every write call: Put, Delete and DeleteMany.
	writes int
}

var errLocked = errors.New("locked")

func (m *memStore) Put(_, key string, value []byte) error {
	if m.locked {
		return errLocked
	}
	m.puts++
	m.writes++
	m.m[key] = append([]byte(nil), value...)
	return nil
}

func (m *memStore) Delete(_, key string) error {
	if m.locked {
		return errLocked
	}
	m.writes++
	delete(m.m, key)
	return nil
}

func (m *memStore) DeleteMany(_ string, keys []string) error {
	if m.locked {
		return errLocked
	}
	m.writes++
	for _, k := range keys {
		delete(m.m, k)
	}
	return nil
}

// MAC is an HMAC under a fixed test key; like the store it needs the
// store open.
func (m *memStore) MAC(label string, parts ...[]byte) ([]byte, error) {
	if m.locked {
		return nil, errLocked
	}
	h := hmac.New(sha256.New, []byte("memStore test key"))
	h.Write([]byte(label))
	for _, p := range parts {
		h.Write([]byte{0})
		h.Write(p)
	}
	return h.Sum(nil), nil
}

func (m *memStore) ForEach(_ string, fn func(string, []byte) error) error {
	if m.locked {
		return errLocked
	}
	for k, v := range m.m {
		if err := fn(k, v); err != nil {
			return err
		}
	}
	return nil
}

// TestCounters_Persist is the store part of scenario 88: the counters
// and the locks survive a restart, and a locked store does not switch
// the limits off.
func TestCounters_Persist(t *testing.T) {
	st := &memStore{m: map[string][]byte{}}
	e := newEnv(t, withCounters(st))
	maxFail := e.rl.Account.MaxFailures
	for i := 0; i < maxFail-1; i++ {
		e.clk.add(time.Second)
		e.tryLogin(LoginRequest{KindEmergency, rescueUser, "wrong", "000000", ""}, "")
	}
	if len(st.m) != 2 {
		t.Fatalf("stored counters: %d, want the address and the account", len(st.m))
	}
	for k, v := range st.m {
		// The record is named by a MAC of its id (64 hex digits); the name
		// and the address are only in the value.
		r, ok := parseCounter(v)
		if bytes.Contains(v, []byte("wrong")) || !ok || r.App != AppAdmin || len(k) != 64 || strings.ContainsAny(k, "/.:") || strings.Contains(k, rescueUser) {
			t.Errorf("record %s = %s", k, v)
		}
	}
	// A new process continues the count: one more failure locks.
	e2 := newEnv(t, withCounters(st))
	e2.clk.t = e.clk.now().Add(time.Second)
	e2.tryLogin(LoginRequest{KindEmergency, rescueUser, "wrong", "000000", ""}, "")
	if e2.ev.count(events.WebBlocked, "") != 1 {
		t.Fatal("the count did not survive the restart")
	}
	// And the lock itself survives the next one.
	e3 := newEnv(t, withCounters(st))
	e3.clk.t = e2.clk.now().Add(totp.Period)
	if r := e3.tryLogin(LoginRequest{KindEmergency, rescueUser, rescuePass, e3.code(), ""}, "203.0.113.200"); r.status != http.StatusUnauthorized || e3.ev.count(events.WebLoginFail, ReasonBlocked) != 1 {
		t.Fatalf("the lock did not survive the restart: %d", r.status)
	}
	// Expired records leave the store.
	e3.clk.add(e.rl.Account.LockDuration.D() + e.rl.IP.Window.D())
	e3.s.Sweep()
	if len(st.m) != 0 {
		t.Errorf("%d expired records stay in the store", len(st.m))
	}
	// A locked store: counted in memory, written once it opens.
	lst := &memStore{m: map[string][]byte{}, locked: true}
	e4 := newEnv(t, withCounters(lst))
	for i := 0; i < maxFail; i++ {
		e4.clk.add(time.Second)
		e4.tryLogin(LoginRequest{KindEmergency, rescueUser, "wrong", "000000", ""}, "")
	}
	if e4.ev.count(events.WebBlocked, "") != 1 || len(lst.m) != 0 {
		t.Fatalf("locked store: %d locks, %d records", e4.ev.count(events.WebBlocked, ""), len(lst.m))
	}
	lst.locked = false
	e4.clk.add(time.Second)
	e4.tryLogin(LoginRequest{KindEmergency, "other", "wrong", "000000", ""}, "")
	if len(lst.m) != 3 {
		t.Errorf("after the store opened: %d records, want the address and two accounts", len(lst.m))
	}
	// A record of another shape in the bucket is ignored, not trusted.
	bad := &memStore{m: map[string][]byte{"admin/account/rescue": []byte("{"), "x": []byte(`{"failures":99}`)}}
	e5 := newEnv(t, withCounters(bad))
	e5.clk.add(totp.Period)
	if r := e5.tryLogin(LoginRequest{KindEmergency, rescueUser, rescuePass, e5.code(), ""}, ""); r.status != http.StatusOK {
		t.Errorf("a damaged record refused the sign-in: %d", r.status)
	}
}

func TestCounters_Full(t *testing.T) {
	c := newCounters("b", nil, New(Options{}).log)
	lim := limits{ip: limit{max: 2, window: time.Minute, lock: time.Minute}, account: limit{max: 2, window: time.Minute, lock: time.Minute}}
	now := time.Unix(1_800_000_000, 0)
	for i := 0; i < maxCounters; i++ {
		c.m[counterID(AppAdmin, TargetAccount, "n"+string(rune('a'+i%26))+strings.Repeat("x", i%7)+time.Duration(i).String())] = &counter{First: now}
	}
	// A full table neither grows nor stops counting: room is made and the
	// new targets are counted (Stage 25e E-1).
	if b := c.fail(AppAdmin, "192.0.2.1", "new", lim, now); len(b) != 0 || len(c.m) > maxCounters {
		t.Fatalf("a full table grew: %d", len(c.m))
	}
	if c.m[counterID(AppAdmin, TargetAccount, "new")] == nil || c.m[counterID(AppAdmin, TargetIP, "192.0.2.1")] == nil {
		t.Fatal("a full table did not count the new targets")
	}
	if c.fullLogged.IsZero() {
		t.Error("the full table is not reported")
	}
	// Expired locks make room first.
	for _, r := range c.m {
		r.Until = now.Add(-time.Second)
	}
	for i := len(c.m); i < maxCounters; i++ {
		c.m[counterID(AppAdmin, TargetAccount, "old"+time.Duration(i).String())] = &counter{First: now, Until: now.Add(-time.Second)}
	}
	c.fail(AppAdmin, "192.0.2.2", "other", lim, now)
	if len(c.m) != 2 {
		t.Errorf("after the prune: %d records", len(c.m))
	}
}

// TestCounters_SweepIsOneWrite: the counters a flood left behind leave the
// store in one write; one write per counter held the table for minutes
// while every web sign-in waited (Stage 25e E-1).
func TestCounters_SweepIsOneWrite(t *testing.T) {
	st := &memStore{m: map[string][]byte{}}
	c := newCounters("b", st, New(Options{}).log)
	lim := limits{ip: limit{max: 20, window: time.Minute, lock: time.Minute}, account: limit{max: 3, window: time.Minute, lock: time.Minute}}
	now := time.Unix(1_800_000_000, 0)
	for i := 0; i < 1000; i++ {
		c.fail(AppPortal, "192.0.2.1", "n"+time.Duration(i).String(), lim, now)
	}
	if len(st.m) != 1001 {
		t.Fatalf("stored counters: %d", len(st.m))
	}
	writes := st.writes
	c.sweep(lim, now.Add(time.Hour))
	if len(c.m) != 0 || len(st.m) != 0 {
		t.Fatalf("after the sweep: %d in memory, %d stored", len(c.m), len(st.m))
	}
	if n := st.writes - writes; n != 1 {
		t.Errorf("the sweep wrote the store %d times, want 1", n)
	}
}

// TestRolesAndStepUp covers the mechanism behind scenario 87: the lowest
// role of a route and the fresh 2FA code of a sensitive action.
func TestRolesAndStepUp(t *testing.T) {
	dir := newFakeDir()
	e := newEnv(t, withDirectory(dir))
	hit := 0
	h := func(_ *Server, w http.ResponseWriter, _ *http.Request, _ *call) {
		hit++
		w.WriteHeader(http.StatusNoContent)
	}
	e.s.routes = append(append([]route(nil), routeTable...),
		testRoute(Route{Method: "GET", Path: adminPrefix + "t/view", App: AppAdmin, Session: true, MinRole: config.RoleViewer}, h),
		testRoute(Route{Method: "POST", Path: adminPrefix + "t/unlock", App: AppAdmin, Session: true, MinRole: config.RoleOperator}, h),
		testRoute(Route{Method: "POST", Path: adminPrefix + "t/block", App: AppAdmin, Session: true, MinRole: config.RoleOperator, Sensitive: true}, h),
		testRoute(Route{Method: "POST", Path: adminPrefix + "t/settings", App: AppAdmin, Session: true, MinRole: config.RoleAdmin, Sensitive: true}, h),
	)
	call := func(method, path string, l Login) resp {
		return e.do(req{method: method, path: adminPrefix + path, token: adminToken, session: l.Session, csrf: l.CSRF, body: map[string]string{}})
	}
	// Sessions of each role.
	byRole := map[string]Login{}
	for _, role := range []string{config.RoleViewer, config.RoleOperator, config.RoleAdmin} {
		dir.add(&fakeAdmin{key: "k-" + role, name: role, role: role, enrolled: true})
		id, csrf, err := e.s.sessions.create(withTestKey(&session{app: AppAdmin, kind: KindDirectory, account: role, key: "k-" + role, role: role}), e.clk.now())
		if err != nil {
			t.Fatal(err)
		}
		byRole[role] = Login{Session: id, CSRF: csrf}
	}
	allowed := map[string]map[string]bool{
		"t/view":     {config.RoleViewer: true, config.RoleOperator: true, config.RoleAdmin: true},
		"t/unlock":   {config.RoleOperator: true, config.RoleAdmin: true},
		"t/block":    {config.RoleOperator: true, config.RoleAdmin: true},
		"t/settings": {config.RoleAdmin: true},
	}
	for path, roles := range allowed {
		method := "POST"
		if path == "t/view" {
			method = "GET"
		}
		for role, l := range byRole {
			before := hit
			r := call(method, path, l)
			switch {
			case roles[role] && (r.status != http.StatusNoContent || hit != before+1):
				t.Errorf("%s as %s: %d %s", path, role, r.status, r.body)
			case !roles[role] && (r.status != http.StatusForbidden || r.code() != "forbidden" || hit != before):
				t.Errorf("%s as %s: %d %s, want forbidden", path, role, r.status, r.code())
			}
		}
	}
	// An account with an unknown role, or with none any more, has no session.
	for _, role := range []string{"root", ""} {
		dir.add(&fakeAdmin{key: "k-x", name: "x", role: role, enrolled: true})
		id, csrf, _ := e.s.sessions.create(withTestKey(&session{app: AppAdmin, kind: KindDirectory, account: "x", key: "k-x", role: config.RoleAdmin}), e.clk.now())
		if r := call("GET", "t/view", Login{Session: id, CSRF: csrf}); r.status != http.StatusUnauthorized || r.code() != "session_required" {
			t.Errorf("role %q: %d %s", role, r.status, r.code())
		}
		if r := call("GET", "session", Login{Session: id, CSRF: csrf}); r.status != http.StatusUnauthorized {
			t.Errorf("role %q: the session lives on: %d", role, r.status)
		}
	}

	// Fresh code: right after the sign-in a sensitive action passes, after
	// step_up_after it asks for a code, other actions go on.
	l := e.login()
	stepUp := e.web.Admin.StepUpAfter.D()
	if r := call("POST", "t/block", l); r.status != http.StatusNoContent {
		t.Fatalf("sensitive action right after the sign-in: %d %s", r.status, r.body)
	}
	e.clk.add(stepUp)
	if r := call("POST", "t/block", l); r.status != http.StatusNoContent {
		t.Fatalf("at step_up_after exactly: %d", r.status)
	}
	e.clk.add(time.Second)
	before := hit
	for _, p := range []string{"t/block", "t/settings"} {
		if r := call("POST", p, l); r.status != http.StatusForbidden || r.code() != "step_up_required" {
			t.Fatalf("%s after step_up_after: %d %s", p, r.status, r.code())
		}
	}
	if hit != before {
		t.Fatal("a sensitive action ran without a fresh code")
	}
	if r := call("POST", "t/unlock", l); r.status != http.StatusNoContent {
		t.Errorf("an action that is not sensitive asked for a code: %d", r.status)
	}
	var info SessionInfo
	r := call("GET", "session", l)
	if err := json.Unmarshal(r.body, &info); err != nil || !info.StepUpRequired {
		t.Errorf("session does not announce the code: %s", r.body)
	}
	stepup := func(code string) resp {
		return e.do(req{method: "POST", path: adminPrefix + "step-up", token: adminToken, session: l.Session, csrf: l.CSRF, body: StepUpRequest{Code: code}})
	}
	if r := stepup("000000"); r.status != http.StatusForbidden || r.code() != "invalid_code" || e.ev.count(events.WebLoginFail, ReasonStepUpInvalid) != 1 {
		t.Fatalf("wrong code: %d %s", r.status, r.body)
	}
	if r := call("POST", "t/block", l); r.status != http.StatusForbidden {
		t.Fatalf("a wrong code opened the action: %d", r.status)
	}
	e.clk.add(totp.Period)
	if r := stepup(e.code()); r.status != http.StatusOK || bytes.Contains(r.body, []byte(`"step_up_required":true`)) {
		t.Fatalf("right code: %d %s", r.status, r.body)
	}
	if r := stepup(e.code()); r.status != http.StatusForbidden {
		t.Errorf("the same code was accepted twice: %d", r.status)
	}
	if r := call("POST", "t/settings", l); r.status != http.StatusNoContent {
		t.Fatalf("after a fresh code: %d %s", r.status, r.body)
	}
	// Guessing codes with a stolen session: the account locks and its sessions end.
	other := e.login()
	for i := 0; i < e.rl.Account.MaxFailures; i++ {
		stepup("000000")
	}
	if e.ev.count(events.WebBlocked, "") != 1 {
		t.Fatalf("%d locks after wrong codes", e.ev.count(events.WebBlocked, ""))
	}
	for _, s := range []Login{l, other} {
		if r := call("GET", "session", s); r.status != http.StatusUnauthorized {
			t.Errorf("a session of the locked account lives on: %d", r.status)
		}
	}
	// The lock of the emergency administrator does not touch other accounts.
	if r := call("GET", "t/view", byRole[config.RoleAdmin]); r.status != http.StatusNoContent {
		t.Errorf("a session of another account ended: %d", r.status)
	}
}

// TestConfigure covers the checks at load time and what a reload does to
// the sessions.
func TestConfigure(t *testing.T) {
	e := newEnv(t)
	l := e.login()
	alive := func() bool {
		return e.do(req{method: "GET", path: adminPrefix + "session", token: adminToken, session: l.Session}).status == http.StatusOK
	}
	mut := func(f func(*config.Web)) config.Web {
		w := testWeb()
		w.Clients = append([]config.WebClient(nil), w.Clients...)
		f(&w)
		return w
	}
	for name, w := range map[string]config.Web{
		"short token":     mut(func(w *config.Web) { w.Clients[0].Token = "short" }),
		"same token":      mut(func(w *config.Web) { w.Clients[1].Token = w.Clients[0].Token }),
		"bad cidr":        mut(func(w *config.Web) { w.Clients[0].AllowCIDRs = []string{"nope"} }),
		"missing file":    mut(func(w *config.Web) { w.Clients[0].Token, w.Clients[0].TokenFile = "", "/nonexistent/token" }),
		"hash not a hash": mut(func(w *config.Web) { w.Admin.EmergencyPasswordHash = "plain" }),
		"weak hash": mut(func(w *config.Web) {
			w.Admin.EmergencyPasswordHash = "$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2g"
		}),
		"short secret":   mut(func(w *config.Web) { w.Admin.EmergencyTOTPSecret = "JBSWY3DP" }),
		"missing secret": mut(func(w *config.Web) { w.Admin.EmergencyTOTPSecret = "" }),
		"missing hash":   mut(func(w *config.Web) { w.Admin.EmergencyPasswordHash = "" }),
	} {
		err := e.s.Configure(w, e.rl, config.TOTP{}, secret.Resolver{})
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		for _, s := range []string{adminToken, rescueHash(), totp.EncodeSecret(rescueSecret), "JBSWY3DP"} {
			if strings.Contains(err.Error(), s) {
				t.Errorf("%s: the error repeats a secret", name)
			}
		}
		if !alive() {
			t.Fatalf("%s: a refused configuration changed the state", name)
		}
	}
	// A reload that leaves the emergency administrator as it is keeps the sessions.
	if err := e.s.Configure(mut(func(w *config.Web) { w.Admin.SessionIdle = config.Duration(20 * time.Minute) }), e.rl, config.TOTP{}, secret.Resolver{}); err != nil || !alive() {
		t.Fatalf("reload: %v, alive %v", err, alive())
	}
	// A token taken out stops working at once.
	if err := e.s.Configure(mut(func(w *config.Web) { w.Clients = w.Clients[1:] }), e.rl, config.TOTP{}, secret.Resolver{}); err != nil {
		t.Fatal(err)
	}
	if r := e.do(req{method: "GET", path: adminPrefix + "info", token: adminToken}); r.status != http.StatusUnauthorized {
		t.Errorf("a removed client still calls: %d", r.status)
	}
	if err := e.s.Configure(testWeb(), e.rl, config.TOTP{}, secret.Resolver{}); err != nil || !alive() {
		t.Fatalf("back: %v", err)
	}
	// A new secret ends the sessions of the emergency administrator.
	if err := e.s.Configure(mut(func(w *config.Web) {
		w.Admin.EmergencyTOTPSecret = secret.Inline(totp.EncodeSecret([]byte("another-secret-of-20")))
	}), e.rl, config.TOTP{}, secret.Resolver{}); err != nil {
		t.Fatal(err)
	}
	if alive() {
		t.Error("the session outlived a change of the emergency administrator")
	}
	if user, text, ok := e.s.EmergencyTOTPSecret(); !ok || user != rescueUser || text != totp.EncodeSecret([]byte("another-secret-of-20")) {
		t.Errorf("EmergencyTOTPSecret = %q, %v", user, ok)
	}
	// Removing it ends them too.
	if err := e.s.Configure(testWeb(), e.rl, config.TOTP{}, secret.Resolver{}); err != nil {
		t.Fatal(err)
	}
	l = e.login()
	if err := e.s.Configure(mut(func(w *config.Web) { withoutEmergency(w, nil, nil) }), e.rl, config.TOTP{}, secret.Resolver{}); err != nil {
		t.Fatal(err)
	}
	if alive() {
		t.Error("the session outlived the removal of the emergency administrator")
	}
}

// TestServe_TLSOnly: the listener is refused without TLS, on loopback
// too, and serves over TLS.
func TestServe_TLSOnly(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.s.Serve(ln, nil); !errors.Is(err, ErrTLSRequired) {
		t.Fatalf("Serve without TLS: %v", err)
	}
	if _, err := ln.Accept(); err == nil {
		t.Error("the refused listener stays open")
	}
	ca, err := tlsutil.NewCA(tlsutil.KeyType("ecdsa-p256"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ca.Issue(tlsutil.ParseSANs("127.0.0.1"), tlsutil.KeyType("ecdsa-p256"), time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ln, err = lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.s.Serve(ln, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}); err != nil {
		t.Fatal(err)
	}
	// Plain HTTP gets no API answer.
	plain, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+ln.Addr().String()+adminPrefix+"info", nil)
	if resp, err := http.DefaultClient.Do(plain); err == nil {
		if resp.StatusCode == http.StatusOK {
			t.Error("the web API answered over plain HTTP")
		}
		_ = resp.Body.Close()
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}, Timeout: 5 * time.Second}
	rq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+ln.Addr().String()+adminPrefix+"info", nil)
	rq.Header.Set("Authorization", "Bearer "+adminToken)
	rq.Header.Set(HeaderClientAddr, browserIP)
	resp, err := hc.Do(rq)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	// The source of the test connection is loopback, outside allow_cidrs.
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("status %d, want 403 for a source outside allow_cidrs", resp.StatusCode)
	}
}

// TestNoSecretsInOutput_Web: no log line and no event holds a password,
// a code, a token, a session identifier, a CSRF token, the hash or the
// 2FA secret; no answer but the sign-in holds the session secrets.
func TestNoSecretsInOutput_Web(t *testing.T) {
	st := &memStore{m: map[string][]byte{}}
	e := newEnv(t, withCounters(st))
	const typed = "Typed-Password-9"
	l := e.login()
	code := e.code()
	var answers [][]byte
	add := func(r resp) { answers = append(answers, r.body) }
	add(e.do(req{method: "GET", path: adminPrefix + "info", token: adminToken}))
	add(e.do(req{method: "GET", path: adminPrefix + "session", token: adminToken, session: l.Session}))
	add(e.do(req{method: "POST", path: adminPrefix + "step-up", token: adminToken, session: l.Session, csrf: l.CSRF, body: StepUpRequest{Code: "135790"}}))
	add(e.tryLogin(LoginRequest{KindEmergency, rescueUser, typed, "246802", ""}, ""))
	add(e.tryLogin(LoginRequest{KindDirectory, "someone", typed, "246802", ""}, ""))
	add(e.do(req{method: "GET", path: adminPrefix + "info", token: typed + strings.Repeat("t", 32)}))
	add(e.do(req{method: "GET", path: portalPrefix + "x", token: adminToken}))
	add(e.do(req{method: "POST", path: adminPrefix + "login", token: adminToken, raw: `{"kind":"emergency","password":"` + typed + `"`}))
	add(e.do(req{method: "POST", path: adminPrefix + "logout", token: adminToken, session: l.Session, csrf: "wrong-" + typed}))
	for i := 0; i < e.rl.Account.MaxFailures; i++ {
		add(e.tryLogin(LoginRequest{KindEmergency, rescueUser, typed, "246802", ""}, ""))
	}
	add(e.do(req{method: "POST", path: adminPrefix + "logout", token: adminToken, session: l.Session, csrf: l.CSRF}))
	e.s.routes = append(append([]route(nil), routeTable...), testRoute(Route{Method: "GET", Path: adminPrefix + "t/panic", App: AppAdmin},
		func(*Server, http.ResponseWriter, *http.Request, *call) { panic("panic with " + typed) }))
	if r := e.do(req{method: "GET", path: adminPrefix + "t/panic", token: adminToken}); r.status != http.StatusInternalServerError {
		t.Errorf("panic: %d", r.status)
	} else {
		add(r)
	}
	if err := e.s.Configure(testWeb(), e.rl, config.TOTP{}, secret.Resolver{}); err != nil {
		t.Fatal(err)
	}
	evs, err := json.Marshal(e.ev.all())
	if err != nil {
		t.Fatal(err)
	}
	var stored []byte
	for k, v := range st.m {
		stored = append(append(stored, k...), v...)
	}
	secrets := map[string]string{
		"password": rescuePass, "typed password": typed, "code": code, "typed code": "246802", "step-up code": "135790",
		"admin token": adminToken, "portal token": portalToken, "session": l.Session, "csrf": l.CSRF,
		"hash": rescueHash(), "2FA secret": totp.EncodeSecret(rescueSecret), "raw 2FA secret": string(rescueSecret),
	}
	for name, s := range secrets {
		for where, out := range map[string][]byte{"log": e.logs.Bytes(), "events": evs, "store": stored} {
			if bytes.Contains(out, []byte(s)) {
				t.Errorf("%s in the %s", name, where)
			}
		}
		for i, a := range answers {
			if bytes.Contains(a, []byte(s)) {
				t.Errorf("%s in answer %d: %s", name, i, a)
			}
		}
	}
	if e.logs.Len() == 0 || len(e.ev.all()) == 0 || len(stored) == 0 {
		t.Fatal("nothing was logged, emitted or stored: the test checks nothing")
	}
}
