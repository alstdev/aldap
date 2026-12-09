package webapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/totp"
	"aldap/internal/vault"
)

func withDirectory(d Directory) envOpt {
	return func(_ *config.Web, _ *config.Ratelimit, o *Options) { o.Directory = d }
}

func withPanel(p Panel) envOpt {
	return func(_ *config.Web, _ *config.Ratelimit, o *Options) { o.Panel = p }
}

// withLimits sets how many failed sign-ins lock an account and an address.
func withLimits(account, ip int) envOpt {
	return func(_ *config.Web, rl *config.Ratelimit, _ *Options) {
		rl.Account.MaxFailures, rl.IP.MaxFailures = account, ip
	}
}

// testRoute builds a route the way the table is built at start.
func testRoute(r Route, h handlerFunc) route {
	return route{Route: r, h: h, segs: strings.Split(r.Path, "/")}
}

// fakeAdmin is one administrator of the fake directory.
type fakeAdmin struct {
	key, name, role, password string
	secret                    []byte
	enrolled                  bool
	noAccess                  bool
	last                      uint64
	link                      string
	pending                   []byte
}

// fakeDir is a Directory that follows the order of SPEC §19.2 over a map
// of accounts. The clock of its 2FA codes is the one of the test.
type fakeDir struct {
	mu       sync.Mutex
	now      func() time.Time
	disabled bool
	// down makes every check fail like an unreachable directory.
	down   bool
	admins map[string]*fakeAdmin
	// passwordChecks counts the password checks that ran.
	passwordChecks int
}

func newFakeDir() *fakeDir {
	return &fakeDir{now: time.Now, admins: map[string]*fakeAdmin{}}
}

func (d *fakeDir) add(a *fakeAdmin) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.admins[a.key] = a
}

func (d *fakeDir) byName(name string) *fakeAdmin {
	for _, a := range d.admins {
		if strings.EqualFold(a.name, name) {
			return a
		}
	}
	return nil
}

func (d *fakeDir) AdminsEnabled() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return !d.disabled
}

func (d *fakeDir) AdminSignIn(_ context.Context, name, password, code string) (SignIn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.down {
		return SignIn{}, errors.New("directory unreachable")
	}
	a := d.byName(name)
	switch {
	case a == nil:
		return SignIn{Reason: ReasonInvalid}, nil
	case a.noAccess:
		return SignIn{Reason: ReasonNoAccess}, nil
	case !a.enrolled:
		return SignIn{Reason: ReasonNotEnrolled}, nil
	}
	d.passwordChecks++
	if password == "" || password != a.password {
		return SignIn{Reason: ReasonInvalid, Checked: true}, nil
	}
	step, ok := totp.Verify(a.secret, code, d.now(), a.last)
	if !ok {
		return SignIn{Reason: ReasonTOTPInvalid, Checked: true}, nil
	}
	a.last = step
	return SignIn{Admin: DirAdmin{Key: a.key, Name: a.name, Role: a.role}, Checked: true}, nil
}

func (d *fakeDir) AdminCode(key, code string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	a := d.admins[key]
	if a == nil || !a.enrolled {
		return false
	}
	step, ok := totp.Verify(a.secret, code, d.now(), a.last)
	if ok {
		a.last = step
	}
	return ok
}

func (d *fakeDir) AdminRole(key string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if a := d.admins[key]; a != nil && !a.noAccess {
		return a.role
	}
	return ""
}

func (d *fakeDir) EnrollStart(_ context.Context, name, link string) (Enrolment, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.down {
		return Enrolment{}, errors.New("store unreadable")
	}
	a := d.byName(name)
	if a == nil || a.link == "" || a.link != link {
		return Enrolment{}, ErrRefused
	}
	a.pending = []byte("ABCDEFGHIJ0123456789")
	text := totp.EncodeSecret(a.pending)
	return Enrolment{Account: a.name, Secret: text, URI: totp.KeyURI("ALDAP", a.name, text)}, nil
}

func (d *fakeDir) EnrollConfirm(_ context.Context, name, link, code string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	a := d.byName(name)
	if a == nil || a.link == "" || a.link != link || a.pending == nil {
		return ErrRefused
	}
	step, ok := totp.Verify(a.pending, code, d.now(), 0)
	if !ok {
		return ErrCode
	}
	a.secret, a.pending, a.link, a.enrolled, a.last = a.pending, nil, "", true, step
	return nil
}

// fakePanel is a Panel that records the actions and answers with fixed
// data; err, when set, is returned by every call that can fail.
type fakePanel struct {
	mu    sync.Mutex
	err   error
	calls []string
	// keys are the keys SetSettings reports as changed.
	keys []string
	// lastQuery and lastEvents keep the parsed queries.
	lastQuery  UserQuery
	lastEvents EventQuery
	lastBlock  BlockRequest
	lastSet    SettingsRequest
}

func (p *fakePanel) note(format string, args ...any) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = append(p.calls, fmt.Sprintf(format, args...))
	return p.err
}

func (p *fakePanel) noted() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.calls...)
}

func (p *fakePanel) reset() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = nil
}

func (p *fakePanel) Overview(context.Context) (Overview, error) {
	return Overview{Mode: "vault", Upstreams: []OverviewUpstream{}, Replicas: []api.ReplicaStatus{}, Apps: []App{}, Events: []events.Record{}, Warnings: []Warning{}}, p.note("overview")
}

func (p *fakePanel) UserList(_ context.Context, q UserQuery) (UserPage, error) {
	p.mu.Lock()
	p.lastQuery = q
	p.mu.Unlock()
	return UserPage{Users: []UserRow{{User: api.User{Account: "alice"}}}, Total: 1, Page: q.Page, PerPage: q.PerPage}, p.note("users")
}

func (p *fakePanel) UserCard(_ context.Context, account string) (UserCard, error) {
	return UserCard{UserRow: UserRow{User: api.User{Account: account}}}, p.note("user %s", account)
}

func (p *fakePanel) UserBlock(_ context.Context, account string, req BlockRequest, by string) (api.Block, error) {
	p.mu.Lock()
	p.lastBlock = req
	p.mu.Unlock()
	return api.Block{Account: account, Reason: req.Reason, By: by, Until: req.Until}, p.note("block %s by %s", account, by)
}

func (p *fakePanel) UserUnblock(_ context.Context, account, by string) error {
	return p.note("unblock %s by %s", account, by)
}

func (p *fakePanel) UserLink(_ context.Context, account, by string) (api.UserLink, error) {
	return api.UserLink{Account: account, Code: "AAAA-BBBB-CCCC", Purpose: vault.PurposePassword}, p.note("link %s by %s", account, by)
}

func (p *fakePanel) UserLinkRevoke(_ context.Context, account, by string) error {
	return p.note("link-revoke %s by %s", account, by)
}

func (p *fakePanel) UserTOTPReset(_ context.Context, account, by string) error {
	return p.note("totp-reset %s by %s", account, by)
}

func (p *fakePanel) Locks() []Lock {
	_ = p.note("locks")
	return nil
}

func (p *fakePanel) Unlock(target, key string) error { return p.note("unlock %s %s", target, key) }

func (p *fakePanel) Blocks() ([]api.Block, error) { return nil, p.note("blocks") }

func (p *fakePanel) Events(q EventQuery) []events.Record {
	p.mu.Lock()
	p.lastEvents = q
	p.mu.Unlock()
	_ = p.note("events")
	return nil
}

func (p *fakePanel) Apps() []App {
	_ = p.note("apps")
	return nil
}

func (p *fakePanel) SetTransition(profile string, until *time.Time) (App, error) {
	what := "reset"
	if until != nil {
		what = until.UTC().Format(time.RFC3339)
	}
	return App{ProfileInfo: api.ProfileInfo{Name: profile}}, p.note("transition %s %s", profile, what)
}

func (p *fakePanel) Admins() ([]Admin, error) { return nil, p.note("admins") }

func (p *fakePanel) AdminLink(_ context.Context, account, by string) (api.UserLink, error) {
	return api.UserLink{Account: account, Code: "DDDD-EEEE-FFFF", Purpose: vault.PurposeAdmin2FA}, p.note("admin-link %s by %s", account, by)
}

func (p *fakePanel) Settings() (Settings, error) { return Settings{Mode: "vault"}, p.note("settings") }

func (p *fakePanel) SetSettings(req SettingsRequest) (Settings, []string, error) {
	p.mu.Lock()
	p.lastSet = req
	keys := p.keys
	p.mu.Unlock()
	return Settings{Mode: "vault"}, keys, p.note("set-settings")
}

func (p *fakePanel) Held(profile string) (api.HeldSnapshot, error) {
	return api.HeldSnapshot{Profile: profile}, p.note("held %s", profile)
}

func (p *fakePanel) DecideHeld(profile string, approve bool, id, by string) (api.HeldSnapshot, error) {
	return api.HeldSnapshot{Profile: profile, ID: id}, p.note("decide %s %v by %s", profile, approve, by)
}

// sessionOf creates a session of a directory account without a sign-in.
func (e *env) sessionOf(a *fakeAdmin) Login {
	e.t.Helper()
	id, csrf, err := e.s.sessions.create(&session{app: AppAdmin, kind: KindDirectory, account: a.name, key: a.key, role: a.role, ip: browserIP}, e.clk.now())
	if err != nil {
		e.t.Fatal(err)
	}
	return Login{Session: id, CSRF: csrf}
}

// as calls a route of the panel with a session.
func (e *env) as(l Login, method, path string, body any) resp {
	e.t.Helper()
	q := req{method: method, path: adminPrefix + path, token: adminToken, session: l.Session, csrf: l.CSRF, body: body}
	if method != http.MethodGet && body == nil {
		q.body = map[string]string{}
	}
	return e.do(q)
}
