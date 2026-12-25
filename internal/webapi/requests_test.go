package webapi

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/secret"
)

// permitEnv is an environment with a panel and n administrators of the
// role admin of the directory, each with a console session.
func permitEnv(t *testing.T, n int, opts ...envOpt) (*permitTest, *fakePanel, []Login) {
	t.Helper()
	p := &fakePanel{}
	e, dir := dirEnv(t, append([]envOpt{withPanel(p)}, opts...)...)
	pt := &permitTest{env: e, dir: dir}
	ls := make([]Login, n)
	for i := range ls {
		ls[i] = pt.sessionAs(fmt.Sprintf("admin%d", i), config.RoleAdmin)
	}
	return pt, p, ls
}

// permitTest is an environment of the tests of the permission: the
// accounts of the directory have their sessions made directly.
type permitTest struct {
	*env
	dir *fakeDir
}

// sessionAs gives the account of the directory name with role a new
// console session; the account is added on its first session.
func (e *permitTest) sessionAs(name, role string) Login {
	e.t.Helper()
	e.dir.mu.Lock()
	a := e.dir.byName(name)
	e.dir.mu.Unlock()
	if a == nil {
		a = &fakeAdmin{key: "k-" + name, name: name, role: role, password: "S3CR3T-dir-" + name, secret: aliceSecret, enrolled: true}
		e.dir.add(a)
	}
	return e.sessionOf(a)
}

// ask creates a request for the permission of the server for the session
// with the signature of the browser of the tests.
func (e *env) ask(l Login) resp {
	e.t.Helper()
	ch, r := e.challenge(l, actionRequest, api.RequestSession)
	if r.status != http.StatusOK {
		e.t.Fatalf("challenge: %d %s", r.status, r.body)
	}
	return e.as(l, http.MethodPost, "requests", RequestCreate{Kind: api.RequestSession,
		ActionProof: ActionProof{Challenge: ch.Challenge, Signature: testKey.sign(e.t, ActionMessage(ch.Challenge, actionRequest, api.RequestSession))}})
}

// permitOfSession returns the permission the session sees.
func (e *env) permitOfSession(l Login) *Permit {
	e.t.Helper()
	r := e.as(l, http.MethodGet, "session", nil)
	if r.status != http.StatusOK {
		e.t.Fatalf("session: %d %s", r.status, r.body)
	}
	var info SessionInfo
	if err := json.Unmarshal(r.body, &info); err != nil {
		e.t.Fatal(err)
	}
	return info.Permit
}

// askCode creates a request and returns its code.
func (e *env) askCode(l Login) string {
	e.t.Helper()
	r := e.ask(l)
	if r.status != http.StatusOK {
		e.t.Fatalf("request: %d %s", r.status, r.body)
	}
	var p Permit
	if err := json.Unmarshal(r.body, &p); err != nil {
		e.t.Fatal(err)
	}
	if (p.State != PermitPending && p.State != PermitActive) || p.Code == "" {
		e.t.Fatalf("request: %s", r.body)
	}
	return p.Code
}

// permit gives the session of l the permission of the server.
func (e *env) permit(l Login) {
	e.t.Helper()
	if _, err := e.s.ApproveRequest(context.Background(), e.askCode(l), 20*time.Minute, "ipc"); err != nil {
		e.t.Fatal(err)
	}
}

// pass moves the clock by d while the console page of l stays open: the
// page calls the core every five minutes, so the session stays alive.
func (e *env) pass(l Login, d time.Duration) {
	e.t.Helper()
	for d > 0 {
		step := min(d, 5*time.Minute)
		e.clk.add(step)
		d -= step
		if r := e.as(l, http.MethodGet, "session", nil); r.status != http.StatusOK {
			e.t.Fatalf("session: %d %s", r.status, r.body)
		}
	}
}

// requestEvents returns the server_request events with the action.
func (e *env) requestEvents(action string) []events.Event {
	var out []events.Event
	for _, ev := range e.ev.all() {
		if ev.Event == events.ServerRequest && ev.Data["action"] == action {
			out = append(out, ev)
		}
	}
	return out
}

// TestRequests_Create is TESTING.md 267: a request has a code of eight
// characters without look-alikes; a second click gives the same request;
// the event names the account, the address and the kind.
func TestRequests_Create(t *testing.T) {
	e, _, ls := permitEnv(t, 1)
	code := e.askCode(ls[0])
	if len(code) != requestCodeLen || strings.Trim(code, requestAlphabet) != "" {
		t.Fatalf("code %q", code)
	}
	if again := e.askCode(ls[0]); again != code {
		t.Errorf("a second click made another request: %s, %s", again, code)
	}
	got := e.requestEvents(RequestCreated)
	if len(got) != 1 || got[0].Account != "admin0" || got[0].ClientIP != browserIP || got[0].Data["kind"] != api.RequestSession || got[0].Data["by"] != "admin0" || got[0].Level != events.LevelMedium {
		t.Fatalf("events: %+v", got)
	}
	p := e.permitOfSession(ls[0])
	if p == nil || p.State != PermitPending || p.Code != code || p.Expires == nil || !p.Expires.Equal(e.clk.now().Add(requestTTL)) {
		t.Fatalf("permit: %+v", p)
	}
	for _, s := range []string{"I", "L", "O", "0", "1"} {
		if strings.Contains(requestAlphabet, s) {
			t.Errorf("the alphabet has %s", s)
		}
	}
}

// TestRequests_Codes: the codes spread over the alphabet and do not
// repeat.
func TestRequests_Codes(t *testing.T) {
	seen := map[string]bool{}
	chars := map[rune]bool{}
	for range 2000 {
		c, err := newCode(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if seen[c] {
			t.Fatalf("code %s twice", c)
		}
		seen[c] = true
		for _, r := range c {
			chars[r] = true
		}
	}
	if len(chars) != len(requestAlphabet) {
		t.Errorf("%d characters of %d used", len(chars), len(requestAlphabet))
	}
}

// TestRequests_Unsigned is TESTING.md 282: a request without the
// signature of the action, with a challenge of another action or of
// another digest is refused; a signature of another key ends the
// session.
func TestRequests_Unsigned(t *testing.T) {
	e, _, ls := permitEnv(t, 1)
	l := ls[0]
	signed := func(action, digest string) ActionProof {
		ch, r := e.challenge(l, action, digest)
		if r.status != http.StatusOK {
			t.Fatalf("challenge: %d %s", r.status, r.body)
		}
		return ActionProof{Challenge: ch.Challenge, Signature: testKey.sign(t, ActionMessage(ch.Challenge, action, digest))}
	}
	for name, proof := range map[string]ActionProof{
		"none":          {},
		"proof only":    signed("", ""),
		"other action":  signed("apply", api.RequestSession),
		"other digest":  signed(actionRequest, "change"),
		"unknown chall": {Challenge: "AAAA", Signature: "BBBB"},
	} {
		r := e.as(l, http.MethodPost, "requests", RequestCreate{Kind: api.RequestSession, ActionProof: proof})
		if r.status != http.StatusForbidden || r.code() != "action_unsigned" {
			t.Errorf("%s: %d %s", name, r.status, r.body)
		}
	}
	if r := e.as(l, http.MethodPost, "requests", RequestCreate{Kind: "change", Digest: "d1", ActionProof: signed(actionRequest, "change")}); r.status != http.StatusConflict || r.code() != "no_store" {
		t.Errorf("kind change without the store: %d %s", r.status, r.body)
	}
	if r := e.as(l, http.MethodPost, "requests", RequestCreate{Kind: "other", ActionProof: signed(actionRequest, "other")}); r.status != http.StatusBadRequest {
		t.Errorf("kind other: %d %s", r.status, r.body)
	}
	if n := len(e.requestEvents(RequestCreated)); n != 0 {
		t.Fatalf("%d requests created", n)
	}
	other := newBrowserKey(t)
	ch, _ := e.challenge(l, actionRequest, api.RequestSession)
	r := e.as(l, http.MethodPost, "requests", RequestCreate{Kind: api.RequestSession,
		ActionProof: ActionProof{Challenge: ch.Challenge, Signature: other.sign(t, ActionMessage(ch.Challenge, actionRequest, api.RequestSession))}})
	if r.status != http.StatusUnauthorized || len(e.ended(EndProofFailed)) != 1 {
		t.Fatalf("another key: %d %s", r.status, r.body)
	}
}

// TestRequests_Limits is TESTING.md 267: the fourth request of an
// account and the twenty-first of all are refused.
func TestRequests_Limits(t *testing.T) {
	e, _, _ := permitEnv(t, 0)
	sessionsOf := func(i, n int) []Login {
		out := make([]Login, n)
		for j := range out {
			out[j] = e.sessionAs(fmt.Sprintf("many%d", i), config.RoleAdmin)
		}
		return out
	}
	one := sessionsOf(0, 4)
	for _, l := range one[:3] {
		e.askCode(l)
	}
	if r := e.ask(one[3]); r.status != http.StatusTooManyRequests || r.code() != "too_many_requests" {
		t.Fatalf("fourth of an account: %d %s", r.status, r.body)
	}
	for i := 1; i < 7; i++ {
		ls := sessionsOf(i, 3)
		for j, l := range ls {
			r := e.ask(l)
			last := i == 6 && j == 2
			switch {
			case last && r.status != http.StatusTooManyRequests:
				t.Fatalf("twenty-first: %d %s", r.status, r.body)
			case !last && r.status != http.StatusOK:
				t.Fatalf("request %d/%d: %d %s", i, j, r.status, r.body)
			}
		}
	}
	if n := len(e.s.ServerRequests()); n != maxRequests {
		t.Fatalf("%d requests wait", n)
	}
}

// TestRequests_Expire is TESTING.md 267: a request without an answer is
// gone after ten minutes, with an event, also without a call: the sweep
// of the server reports it.
func TestRequests_Expire(t *testing.T) {
	e, _, ls := permitEnv(t, 1)
	code := e.askCode(ls[0])
	e.clk.add(requestTTL - time.Second)
	e.s.Sweep()
	if n := len(e.s.ServerRequests()); n != 1 {
		t.Fatalf("%d requests before the time", n)
	}
	e.clk.add(time.Second)
	e.s.Sweep()
	got := e.requestEvents(RequestExpired)
	if len(got) != 1 || got[0].Level != events.LevelLow || got[0].Data["by"] != nil {
		t.Fatalf("expired: %+v", got)
	}
	if n := len(e.s.ServerRequests()); n != 0 {
		t.Fatalf("%d requests after the time", n)
	}
	if _, err := e.s.ApproveRequest(context.Background(), code, 0, "ipc"); !errors.Is(err, api.ErrNotFound) {
		t.Fatalf("approve an expired request: %v", err)
	}
	if p := e.permitOfSession(ls[0]); p.State != PermitNone || p.Code != "" {
		t.Errorf("permit: %+v", p)
	}
}

// TestRequests_Approve is TESTING.md 267 and 269: only the full code
// approves; the permission belongs to the session that asked, opens level
// 3 for it alone and lasts --for, never beyond permit_max.
func TestRequests_Approve(t *testing.T) {
	e, p, ls := permitEnv(t, 1)
	same := e.sessionAs("admin0", config.RoleAdmin)
	code := e.askCode(ls[0])
	if r := e.as(ls[0], http.MethodGet, "config", nil); r.status != http.StatusForbidden || r.code() != "permit_required" {
		t.Fatalf("config before approve: %d %s", r.status, r.body)
	}
	for name, c := range map[string]string{"prefix": code[:requestCodeShown], "seven": code[:7], "unknown": strings.Repeat("A", 8),
		"longer": code + "A", "empty": ""} {
		if _, err := e.s.ApproveRequest(context.Background(), c, 0, "ipc"); !errors.Is(err, api.ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := e.s.ApproveRequest(context.Background(), code, time.Hour+time.Second, "ipc"); !errors.Is(err, api.ErrBadRequest) {
		t.Fatalf("--for beyond permit_max: %v", err)
	}
	typed := strings.ToLower(code[:4] + "-" + code[4:])
	v, err := e.s.ApproveRequest(context.Background(), typed, 20*time.Minute, "ipc")
	if err != nil || v.State != api.RequestApproved || v.Until == nil || !v.Until.Equal(e.clk.now().Add(20*time.Minute)) {
		t.Fatalf("approve: %+v %v", v, err)
	}
	if _, err := e.s.ApproveRequest(context.Background(), code, 0, "ipc"); !errors.Is(err, api.ErrAnswered) {
		t.Fatalf("approve twice: %v", err)
	}
	if err := e.s.RejectRequest(code, "ipc"); !errors.Is(err, api.ErrAnswered) {
		t.Fatalf("reject an approved request: %v", err)
	}
	got := e.requestEvents(RequestApproved)
	if len(got) != 1 || got[0].Level != events.LevelHigh || got[0].Data["by"] != "ipc" || got[0].Account != "admin0" {
		t.Fatalf("approved: %+v", got)
	}
	pm := e.permitOfSession(ls[0])
	if pm.State != PermitActive || pm.Until == nil || pm.Code != "" {
		t.Fatalf("permit: %+v", pm)
	}
	if r := e.as(ls[0], http.MethodGet, "config", nil); r.status != http.StatusOK {
		t.Fatalf("config with the permission: %d %s", r.status, r.body)
	}
	// Another session of the same account has no permission.
	if r := e.as(same, http.MethodGet, "config", nil); r.status != http.StatusForbidden || r.code() != "permit_required" {
		t.Fatalf("another session: %d %s", r.status, r.body)
	}
	if pm := e.permitOfSession(same); pm.State != PermitNone {
		t.Fatalf("another session sees %+v", pm)
	}
	// The permission ends with its time.
	e.pass(ls[0], 20*time.Minute)
	if r := e.as(ls[0], http.MethodGet, "config", nil); r.status != http.StatusForbidden {
		t.Fatalf("config after the time: %d", r.status)
	}
	e.s.Sweep()
	if n := len(e.requestEvents(RequestExpired)); n != 1 {
		t.Errorf("%d expired events", n)
	}
	if n := strings.Count(strings.Join(p.noted(), "\n"), "config"); n != 1 {
		t.Errorf("%d views of the configuration", n)
	}
}

// TestRequests_ExtendWhileActive: a request for more time keeps the
// permission in force until it is approved and then replaces it.
func TestRequests_ExtendWhileActive(t *testing.T) {
	e, _, ls := permitEnv(t, 1)
	first := e.askCode(ls[0])
	if _, err := e.s.ApproveRequest(context.Background(), first, 30*time.Minute, "ipc"); err != nil {
		t.Fatal(err)
	}
	e.pass(ls[0], 25*time.Minute)
	second := e.askCode(ls[0])
	pm := e.permitOfSession(ls[0])
	if pm.State != PermitActive || pm.Code != second {
		t.Fatalf("permit while a request waits: %+v", pm)
	}
	if _, err := e.s.ApproveRequest(context.Background(), second, 0, "ipc"); err != nil {
		t.Fatal(err)
	}
	pm = e.permitOfSession(ls[0])
	if pm.State != PermitActive || pm.Code != "" || !pm.Until.Equal(e.clk.now().Add(time.Hour)) {
		t.Fatalf("permit after more time: %+v", pm)
	}
	if n := len(e.s.ServerRequests()); n != 1 {
		t.Errorf("%d requests kept", n)
	}
}

// TestRequests_PermitEnds is TESTING.md 269: the permission ends with
// the sign-out, a revoke, revoke --all and a change of address.
func TestRequests_PermitEnds(t *testing.T) {
	approved := func(t *testing.T) (*permitTest, Login, string) {
		t.Helper()
		e, _, ls := permitEnv(t, 1)
		code := e.askCode(ls[0])
		if _, err := e.s.ApproveRequest(context.Background(), code, 0, "ipc"); err != nil {
			t.Fatal(err)
		}
		return e, ls[0], code
	}
	t.Run("sign-out", func(t *testing.T) {
		e, l, _ := approved(t)
		if r := e.as(l, http.MethodPost, "logout", nil); r.status != http.StatusNoContent {
			t.Fatalf("logout: %d", r.status)
		}
		if n := len(e.s.ServerRequests()); n != 0 {
			t.Fatalf("%d requests after the sign-out", n)
		}
		if n := len(e.requestEvents(RequestExpired)); n != 1 {
			t.Errorf("%d expired events", n)
		}
	})
	t.Run("revoke", func(t *testing.T) {
		e, l, code := approved(t)
		if err := e.s.RevokePermit(code[:4], "ipc"); !errors.Is(err, api.ErrNotFound) {
			t.Fatalf("revoke by a prefix: %v", err)
		}
		if err := e.s.RevokePermit(code, "ipc"); err != nil {
			t.Fatal(err)
		}
		if r := e.as(l, http.MethodGet, "config", nil); r.status != http.StatusForbidden {
			t.Fatalf("config after revoke: %d", r.status)
		}
		if got := e.requestEvents(RequestRevoked); len(got) != 1 || got[0].Data["by"] != "ipc" {
			t.Errorf("revoked: %+v", got)
		}
	})
	t.Run("revoke all", func(t *testing.T) {
		e, l, _ := approved(t)
		other := e.sessionAs("other", config.RoleAdmin)
		e.askCode(other)
		if n := e.s.RevokeAll("ipc"); n != 2 {
			t.Fatalf("revoke all: %d", n)
		}
		if r := e.as(l, http.MethodGet, "config", nil); r.status != http.StatusForbidden {
			t.Fatalf("config after revoke all: %d", r.status)
		}
		if n := len(e.s.ServerRequests()); n != 0 {
			t.Fatalf("%d requests after revoke all", n)
		}
	})
	t.Run("address", func(t *testing.T) {
		e, l, _ := approved(t)
		if r := e.do(req{method: "GET", path: adminPrefix + "config", token: adminToken, session: l.Session, csrf: l.CSRF, addr: "198.51.100.77"}); r.status != http.StatusUnauthorized {
			t.Fatalf("other address: %d %s", r.status, r.body)
		}
		if n := len(e.s.ServerRequests()); n != 0 {
			t.Fatalf("%d requests after the session ended", n)
		}
	})
	t.Run("restart", func(t *testing.T) {
		e, l, _ := approved(t)
		old := e.s
		old.Shutdown(context.Background())
		e.s = New(old.o)
		if err := e.s.Configure(e.web, e.rl, config.TOTP{}, secret.Resolver{}); err != nil {
			t.Fatal(err)
		}
		// A new process knows no session and no permission.
		if r := e.as(l, http.MethodGet, "config", nil); r.status != http.StatusUnauthorized {
			t.Fatalf("after a restart: %d", r.status)
		}
		if n := len(e.s.ServerRequests()); n != 0 {
			t.Fatalf("%d requests after a restart", n)
		}
	})
}

// TestRequests_Reject: a rejected request is shown to its session, takes
// no permission and makes way for a new request.
func TestRequests_Reject(t *testing.T) {
	e, _, ls := permitEnv(t, 1)
	code := e.askCode(ls[0])
	if err := e.s.RejectRequest(code, "ipc"); err != nil {
		t.Fatal(err)
	}
	if err := e.s.RejectRequest(code, "ipc"); !errors.Is(err, api.ErrAnswered) {
		t.Fatalf("reject twice: %v", err)
	}
	if _, err := e.s.ApproveRequest(context.Background(), code, 0, "ipc"); !errors.Is(err, api.ErrAnswered) {
		t.Fatalf("approve a rejected request: %v", err)
	}
	if pm := e.permitOfSession(ls[0]); pm.State != PermitRejected || pm.Code != code {
		t.Fatalf("permit: %+v", pm)
	}
	if got := e.requestEvents(RequestRejected); len(got) != 1 || got[0].Data["by"] != "ipc" {
		t.Fatalf("rejected: %+v", got)
	}
	again := e.askCode(ls[0])
	if again == code {
		t.Fatal("the rejected code came back")
	}
}

// TestRequests_ListAndShow is TESTING.md 267: the list shows two
// characters of a code; show needs the full code and gives the account,
// the address and the time of the sign-in.
func TestRequests_ListAndShow(t *testing.T) {
	e, _, ls := permitEnv(t, 2)
	a := e.askCode(ls[0])
	e.clk.add(time.Second)
	e.askCode(ls[1])
	list := e.s.ServerRequests()
	if len(list) != 2 || list[0].Account != "admin0" || list[1].Account != "admin1" {
		t.Fatalf("list: %+v", list)
	}
	for _, r := range list {
		if r.Code != "" || len(r.Prefix) != requestCodeShown || r.ClientIP != browserIP || r.Kind != api.RequestSession || r.State != api.RequestPending {
			t.Errorf("row: %+v", r)
		}
	}
	if _, err := e.s.ServerRequest(a[:requestCodeShown]); !errors.Is(err, api.ErrNotFound) {
		t.Fatalf("show by a prefix: %v", err)
	}
	v, err := e.s.ServerRequest(a)
	if err != nil || v.Code != a || v.Account != "admin0" || v.Role != config.RoleAdmin || v.SignedIn.IsZero() {
		t.Fatalf("show: %+v %v", v, err)
	}
}

// TestRequests_Roles is TESTING.md 269: the roles viewer and operator
// cannot ask, and level 3 is refused to them.
func TestRequests_Roles(t *testing.T) {
	e, _, _ := permitEnv(t, 0)
	for _, role := range []string{config.RoleViewer, config.RoleOperator} {
		l := e.sessionAs(role+"1", role)
		if r := e.ask(l); r.status != http.StatusForbidden {
			t.Errorf("%s asks: %d %s", role, r.status, r.body)
		}
		if r := e.as(l, http.MethodGet, "config", nil); r.status != http.StatusForbidden {
			t.Errorf("%s config: %d", role, r.status)
		}
		if pm := e.permitOfSession(l); pm != nil {
			t.Errorf("%s has a permission: %+v", role, pm)
		}
	}
	if n := len(e.s.ServerRequests()); n != 0 {
		t.Fatalf("%d requests", n)
	}
}

// TestRequests_Levels is TESTING.md 265: a route of level 3 needs the
// permission; the level of every route of the console follows its flags.
func TestRequests_Levels(t *testing.T) {
	for _, r := range Routes() {
		lvl := r.Level()
		switch {
		case r.Permit && (lvl != Level3 || r.MinRole != config.RoleAdmin):
			t.Errorf("%s %s: permit, level %d, role %q", r.Method, r.Path, lvl, r.MinRole)
		case !r.Session && lvl != 0:
			t.Errorf("%s %s: no session, level %d", r.Method, r.Path, lvl)
		}
	}
	found := false
	for _, r := range Routes() {
		if r.Method == http.MethodGet && r.Path == adminPrefix+"config" {
			found = r.Level() == Level3
		}
	}
	if !found {
		t.Error("the configuration is not of level 3")
	}
}

// TestConfigView is TESTING.md 266 and 270: with the permission the
// configuration shows every key and its origin, never the value of a
// secret; the view is an administrator action.
func TestConfigView(t *testing.T) {
	e, p, ls := permitEnv(t, 1)
	p.config = ConfigView{Keys: []config.KeyView{
		{Key: "server.mode", Value: `"proxy"`, Origin: config.OriginFile},
		{Key: "web.admin.emergency_password_hash", Value: "fixture-hash-value", Secret: true, Origin: config.OriginFile},
	}}
	if _, err := e.s.ApproveRequest(context.Background(), e.askCode(ls[0]), 0, "ipc"); err != nil {
		t.Fatal(err)
	}
	r := e.as(ls[0], http.MethodGet, "config", nil)
	if r.status != http.StatusOK || strings.Contains(string(r.body), "fixture-hash-value") {
		t.Fatalf("config: %d %s", r.status, r.body)
	}
	var out ConfigView
	if err := json.Unmarshal(r.body, &out); err != nil || len(out.Keys) != 2 || !out.Keys[1].Secret || out.Keys[1].Value != "" || out.Errors == nil || out.Warnings == nil {
		t.Fatalf("view: %s", r.body)
	}
	if n := e.ev.count(events.AdminAction, ""); n == 0 {
		t.Error("the view is not recorded")
	}
	found := false
	for _, ev := range e.ev.all() {
		if ev.Event == events.AdminAction && ev.Data["action"] == ActionConfigView {
			found = true
		}
	}
	if !found {
		t.Error("no admin_action config_view")
	}
}

// TestConfigChanges is TESTING.md 448 on the calls of the console: the
// log of values needs the permission of the server and the role admin, a
// view is an administrator action, and a selection that is none is
// refused.
func TestConfigChanges(t *testing.T) {
	e, p, ls := permitEnv(t, 1)
	p.values = api.ValueChanges{Days: 90, Entries: []api.ValueChange{{ID: "c1", Key: "server.log_level", From: `"info"`, To: `"debug"`, By: "alice"}}}
	if r := e.as(ls[0], http.MethodGet, "config/changes", nil); r.status != http.StatusForbidden || strings.Contains(string(r.body), "debug") {
		t.Fatalf("without the permission: %d %s", r.status, r.body)
	}
	if _, err := e.s.ApproveRequest(context.Background(), e.askCode(ls[0]), 0, "ipc"); err != nil {
		t.Fatal(err)
	}
	r := e.as(ls[0], http.MethodGet, "config/changes?key=server&limit=10", nil)
	var out api.ValueChanges
	if err := json.Unmarshal(r.body, &out); err != nil || r.status != http.StatusOK || out.Days != 90 || len(out.Entries) != 1 || out.Entries[0].To != `"debug"` {
		t.Fatalf("log: %d %s", r.status, r.body)
	}
	seen := 0
	for _, ev := range e.ev.all() {
		if ev.Event == events.AdminAction && ev.Data["action"] == ActionConfigView && ev.Data["target"] == targetChanges {
			seen++
		}
	}
	if seen != 1 {
		t.Errorf("%d views recorded, want 1", seen)
	}
	if r := e.as(ls[0], http.MethodGet, "config/changes?limit=0", nil); r.status != http.StatusBadRequest {
		t.Errorf("limit 0: %d", r.status)
	}
	p.valuesErr = api.ErrNoStore
	if r := e.as(ls[0], http.MethodGet, "config/changes", nil); r.status != http.StatusNotFound || !strings.Contains(string(r.body), "no_store") {
		t.Errorf("without the store: %d %s", r.status, r.body)
	}
}

// TestAppPage_Level3 is TESTING.md 266 and 342: without the permission
// a key of level 3 is on the page of an application by its name and
// pattern only, the same whether it is set or not: no value, no origin,
// no trace of the secrets, their sources, paths of files and decoys.
// With the permission the values are there and a secret has no value.
func TestAppPage_Level3(t *testing.T) {
	e, p, ls := permitEnv(t, 1)
	set := []api.Setting{
		{Key: "listen", Pattern: "profile.<name>.listen", Value: `[":6636"]`, Origin: api.OriginFile},
		{Key: "client_bind.password", Pattern: "profile.<name>.client_bind.password", Value: `"***"`, Origin: api.OriginFile, Secret: true, Level3: true},
		{Key: "client_bind.password_file", Pattern: "profile.<name>.client_bind.password_file", Value: `"/run/secrets/x"`, Origin: api.OriginFile, Level3: true},
		{Key: "honeytokens", Pattern: "profile.<name>.honeytokens", Value: `["cn=trap,dc=example,dc=org"]`, Origin: api.OriginFile, Level3: true},
	}
	unset := []api.Setting{
		set[0],
		{Key: "client_bind.password", Pattern: "profile.<name>.client_bind.password", Origin: api.OriginDefault, Secret: true, Level3: true, Empty: true},
		{Key: "client_bind.password_file", Pattern: "profile.<name>.client_bind.password_file", Origin: api.OriginDefault, Level3: true, Empty: true},
		{Key: "honeytokens", Pattern: "profile.<name>.honeytokens", Origin: api.OriginDefault, Level3: true, Empty: true},
	}
	page := func() (string, []api.Setting) {
		r := e.as(ls[0], http.MethodGet, "apps/chat", nil)
		if r.status != http.StatusOK {
			t.Fatalf("app: %d %s", r.status, r.body)
		}
		var out struct {
			Settings []api.Setting `json:"settings"`
		}
		if err := json.Unmarshal(r.body, &out); err != nil {
			t.Fatal(err)
		}
		return string(r.body), out.Settings
	}
	p.settings = set
	body, withValues := page()
	for _, leak := range []string{"/run/secrets", "cn=trap", "***", api.OriginFile + `","secret`} {
		if strings.Contains(body, leak) {
			t.Errorf("without the permission the page has %s", leak)
		}
	}
	want := []api.Setting{set[0],
		{Key: "client_bind.password", Pattern: "profile.<name>.client_bind.password", Level3: true, Hidden: true},
		{Key: "client_bind.password_file", Pattern: "profile.<name>.client_bind.password_file", Level3: true, Hidden: true},
		{Key: "honeytokens", Pattern: "profile.<name>.honeytokens", Level3: true, Hidden: true},
	}
	if !reflect.DeepEqual(withValues, want) {
		t.Errorf("without the permission:\n got %+v\nwant %+v", withValues, want)
	}
	p.settings = unset
	if _, without := page(); !reflect.DeepEqual(without, withValues) {
		t.Errorf("the page tells a set key from a key that is not set:\n set %+v\nunset %+v", withValues, without)
	}
	p.settings = set
	if _, err := e.s.ApproveRequest(context.Background(), e.askCode(ls[0]), 0, "ipc"); err != nil {
		t.Fatal(err)
	}
	body, _ = page()
	for _, want := range []string{"client_bind.password_file", "/run/secrets/x", "cn=trap"} {
		if !strings.Contains(body, want) {
			t.Errorf("with the permission the page lacks %s", want)
		}
	}
	if strings.Contains(body, "***") || strings.Contains(body, `"hidden"`) {
		t.Error("with the permission a secret has a value or a key is hidden")
	}
}

// TestAppTest_Decoy is TESTING.md 266: without the permission a test
// that touches a decoy does not mark it and raises the alarm with the
// name of the administrator; with it the decoy is marked and the alarm
// stays quiet.
func TestAppTest_Decoy(t *testing.T) {
	e, p, ls := permitEnv(t, 1)
	p.trap = "cn=trap,dc=example,dc=org"
	test := func() api.TestResponse {
		t.Helper()
		r := e.as(ls[0], http.MethodPost, "apps/chat/test", api.TestRequest{Filter: "(uid=*)"})
		if r.status != http.StatusOK {
			t.Fatalf("test: %d %s", r.status, r.body)
		}
		var out api.TestResponse
		if err := json.Unmarshal(r.body, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if out := test(); out.Honeytoken != "" || p.lastTest.By != "admin0" || p.lastTest.Quiet {
		t.Fatalf("without the permission: %+v by %q quiet %v", out, p.lastTest.By, p.lastTest.Quiet)
	}
	if _, err := e.s.ApproveRequest(context.Background(), e.askCode(ls[0]), 0, "ipc"); err != nil {
		t.Fatal(err)
	}
	if out := test(); out.Honeytoken != p.trap || !p.lastTest.Quiet {
		t.Fatalf("with the permission: %+v quiet %v", out, p.lastTest.Quiet)
	}
}
