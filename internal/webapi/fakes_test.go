package webapi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"aldap/internal/api"
	"aldap/internal/approve"
	"aldap/internal/changes"
	"aldap/internal/config"
	"aldap/internal/diag"
	"aldap/internal/directory"
	"aldap/internal/events"
	"aldap/internal/listener"
	"aldap/internal/signin"
	"aldap/internal/totp"
	"aldap/internal/vault"
	"aldap/internal/vdir"
)

func withDirectory(d Directory) envOpt {
	return func(_ *config.Web, _ *config.Ratelimit, o *Options) { o.Directory = d }
}

func withPanel(p Panel) envOpt {
	return func(_ *config.Web, _ *config.Ratelimit, o *Options) { o.Panel = p }
}

// withMode sets server.mode.
func withMode(mode string) envOpt {
	return func(_ *config.Web, _ *config.Ratelimit, o *Options) { o.Mode = mode }
}

// withLimits sets how many failed sign-ins lock an account and an address.
func withLimits(account, ip int) envOpt {
	return func(_ *config.Web, rl *config.Ratelimit, _ *Options) {
		rl.Account.MaxFailures, rl.IP.WebMaxFailures = account, ip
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
	// pendingPassword is the console password of the first step of a
	// link.
	pendingPassword string
	// expired: the console password is past its age; cause: it must be
	// changed for another reason (CauseAdmin, CauseBreached).
	expired bool
	cause   string
}

// fakeDir is a Directory that follows the order of SPEC §19.2 over a map
// of accounts. The clock of its 2FA codes is the one of the test.
type fakeDir struct {
	mu       sync.Mutex
	now      func() time.Time
	disabled bool
	// console: the console asks for a console password, set with a link
	// (server.mode = vault or standalone).
	console bool
	// down makes every check fail like an unreachable directory.
	down   bool
	admins map[string]*fakeAdmin
	// passwordChecks counts the password checks that ran.
	passwordChecks int
	// directoryTime is AdminDirectoryTime.
	directoryTime time.Duration
}

func newFakeDir() *fakeDir {
	return &fakeDir{now: time.Now, admins: map[string]*fakeAdmin{}}
}

func (d *fakeDir) add(a *fakeAdmin) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.admins[a.key] = a
}

// fakeNamed reports whether typed denotes the account name the way the
// directory lookups do: the name itself, anything before a backslash
// dropped, or the name with the realm of the fixture.
func fakeNamed(typed, name string) bool {
	typed = strings.TrimSpace(typed)
	bare := typed
	if i := strings.LastIndex(bare, `\`); i >= 0 {
		bare = bare[i+1:]
	}
	return strings.EqualFold(bare, name) || strings.EqualFold(typed, name+"@example.org")
}

func (d *fakeDir) byName(name string) *fakeAdmin {
	for _, a := range d.admins {
		if fakeNamed(name, a.name) {
			return a
		}
	}
	return nil
}

func (d *fakeDir) AdminName(name string) (string, string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if a := d.byName(name); a != nil {
		return a.name, a.key
	}
	return "", ""
}

func (d *fakeDir) AdminsEnabled() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return !d.disabled
}

func (d *fakeDir) AdminDirectoryTime() time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.directoryTime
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
	step, refused := fakeCode(a.secret, code, d.now(), a.last)
	if refused != nil {
		return SignIn{Reason: codeReason(refused), Checked: true}, nil
	}
	a.last = step
	return SignIn{Admin: DirAdmin{Key: a.key, Name: a.name, Role: a.role}, Checked: true, Expired: a.expired, Cause: a.cause}, nil
}

// fakeCode checks a code as the vault does with a tolerance of 0.
func fakeCode(secret []byte, code string, now time.Time, last uint64) (uint64, error) {
	switch step, m := totp.Verify(secret, code, now, last, 0); m {
	case totp.Accepted:
		return step, nil
	case totp.Neighbor:
		return 0, ErrCodeNeighbor
	default:
		return 0, ErrCode
	}
}

func (d *fakeDir) AdminCode(key, code string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	a := d.admins[key]
	if a == nil || !a.enrolled {
		return ErrCode
	}
	step, refused := fakeCode(a.secret, code, d.now(), a.last)
	if refused == nil {
		a.last = step
	}
	return refused
}

func (d *fakeDir) AdminRole(key string) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	if a := d.admins[key]; a != nil && !a.noAccess {
		return a.role
	}
	return ""
}

// linkOf returns the administrator of a pair of name and link code; nil
// for every wrong pair. d.mu is held.
func (d *fakeDir) linkOf(name, link string) *fakeAdmin {
	a := d.byName(name)
	if a == nil || a.link == "" || a.link != link {
		return nil
	}
	return a
}

// consolePolicy is the rule of the fake for a new console password.
func consolePolicy(password string) error {
	if len(password) < 16 {
		return &vault.PolicyError{Rules: []vault.Rule{vault.RuleMinLength}}
	}
	return nil
}

func (d *fakeDir) LinkCheck(_ context.Context, name, link string) (LinkSteps, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.down {
		return LinkSteps{}, errors.New("store unreadable")
	}
	a := d.linkOf(name, link)
	if a == nil {
		return LinkSteps{}, ErrRefused
	}
	return LinkSteps{Account: a.name, Password: d.console, Code: d.console && a.enrolled}, nil
}

func (d *fakeDir) LinkPassword(_ context.Context, name, link, password, code string) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	a := d.linkOf(name, link)
	switch {
	case a == nil:
		return "", ErrRefused
	case !d.console:
		return "", ErrStep
	}
	if err := consolePolicy(password); err != nil {
		return "", err
	}
	if !a.enrolled {
		a.pendingPassword = password
		return "", nil
	}
	step, refused := fakeCode(a.secret, code, d.now(), a.last)
	if refused != nil {
		return "", refused
	}
	a.password, a.link, a.last = password, "", step
	return a.key, nil
}

func (d *fakeDir) LinkAppStart(_ context.Context, name, link string) (Enrolment, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.down {
		return Enrolment{}, errors.New("store unreadable")
	}
	a := d.linkOf(name, link)
	switch {
	case a == nil:
		return Enrolment{}, ErrRefused
	case d.console && a.pendingPassword == "":
		return Enrolment{}, ErrStep
	}
	a.pending = []byte("ABCDEFGHIJ0123456789")
	text := totp.EncodeSecret(a.pending)
	return Enrolment{Account: a.name, Secret: text, URI: totp.KeyURI(totp.Issuer, a.name, text)}, nil
}

func (d *fakeDir) LinkAppConfirm(_ context.Context, name, link, code string) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	a := d.linkOf(name, link)
	switch {
	case a == nil:
		return "", ErrRefused
	case a.pending == nil, d.console && a.pendingPassword == "":
		return "", ErrStep
	}
	step, refused := fakeCode(a.pending, code, d.now(), 0)
	if refused != nil {
		return "", refused
	}
	if d.console {
		a.password, a.pendingPassword = a.pendingPassword, ""
	}
	a.secret, a.pending, a.link, a.enrolled, a.last = a.pending, nil, "", true, step
	return a.key, nil
}

func (d *fakeDir) ConsoleAccount(key string) (ConsoleAccount, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	a := d.admins[key]
	if a == nil {
		return ConsoleAccount{}, api.ErrNotFound
	}
	out := ConsoleAccount{PasswordApplies: d.console}
	if a.enrolled {
		out.TOTPOrigin = vault.OriginLink
	}
	return out, nil
}

func (d *fakeDir) ConsolePasswordChange(_ context.Context, key, current, code, password string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	a := d.admins[key]
	switch {
	case a == nil:
		return api.ErrNotFound
	case current == "" || current != a.password:
		return ErrPassword
	}
	if err := consolePolicy(password); err != nil {
		return err
	}
	step, refused := fakeCode(a.secret, code, d.now(), a.last)
	if refused != nil {
		return refused
	}
	a.password, a.last, a.expired, a.cause = password, step, false, ""
	return nil
}

// fakePanel is a Panel that records the actions and answers with fixed
// data; err, when set, is returned by every call that can fail.
type fakePanel struct {
	containers []api.WebContainer
	twice      []string
	// technical is the DN of the technical login of an application.
	technical string
	// password is the name of the password of the directory.
	password string
	mu       sync.Mutex
	err      error
	calls    []string
	// partly is after how many accounts a decision about names fails, 0 for
	// never.
	partly int
	// approvals are the requests to confirm a sign-in that wait.
	approvals []api.Approval
	// keys are the keys SetSettings reports as changed.
	keys []string
	// lastQuery and lastEvents keep the parsed queries.
	lastQuery  UserQuery
	lastEvents EventQuery
	// lastSignins is the last selection of sign-ins and signIns its
	// answer.
	lastSignins signin.Query
	lastExport  bool
	signIns     SigninList
	lastBlock   BlockRequest
	lastSet     SettingsRequest
	// linkRole is the role of the last UserLinkAs call.
	linkRole string
	// readOnly is [web.admin] console_read_only; breached is the state of
	// the lists of breached passwords.
	readOnly bool
	breached api.BreachedStatus
	// ages is the answer of PasswordExpiry; inactive is the answer of
	// Inactivity.
	ages     api.PasswordExpiryList
	inactive api.InactivityList
	// lastTest is the last test of an application and trap the decoy it
	// reports; settings are the keys of every application; config is the
	// configuration in force.
	lastTest vdir.TestRequest
	trap     string
	settings []api.Setting
	config   ConfigView
	values   api.ValueChanges
	// cards is the log of values of a user.
	cards api.CardChanges
	// valuesErr is the answer of ValueChanges and CardChanges, when set.
	valuesErr error
	// reloadErr, copyErr and unlockErr are the refusals of Reload,
	// BackupNow and StoreUnlock; locked makes StoreUnlock answer a store
	// that stays locked.
	reloadErr, copyErr, unlockErr error
	locked                        bool
	// recFiles are the files of the recording by their index (nil: no
	// record.file); recOn is its state; people are the calls of
	// RecordingPeople; found are the DNs a test finds.
	recFiles map[int]string
	recOn    bool
	people   []string
	found    []string
	// logErr: the log of actions with personal data is not written.
	logErr error
	// alerts are the alerts that hold.
	alerts []api.Alert
}

func (p *fakePanel) Alerts() []api.Alert { return p.alerts }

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
	return Overview{Mode: "vault", Upstreams: []OverviewUpstream{}, Replicas: []api.ReplicaStatus{}, Apps: []App{}, Events: []events.Record{}, Warnings: []Warning{}, WebContainers: p.containers, Twice: p.twice}, p.note("overview")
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

func (p *fakePanel) UserBlock(_ context.Context, account string, req BlockRequest, by, _ string) (api.Block, error) {
	p.mu.Lock()
	p.lastBlock = req
	p.mu.Unlock()
	return api.Block{Account: account, Reason: req.Reason, By: by, Until: req.Until}, p.note("block %s by %s", account, by)
}

func (p *fakePanel) UserUnblock(_ context.Context, account, by, _ string) error {
	return p.note("unblock %s by %s", account, by)
}

func (p *fakePanel) UserLinkAs(_ context.Context, account, by, role string) (api.UserLink, error) {
	p.mu.Lock()
	p.linkRole = role
	p.mu.Unlock()
	return api.UserLink{Account: account, Code: "AAAA-BBBB-CCCC", Purpose: vault.PurposePassword}, p.note("link %s by %s", account, by)
}

func (p *fakePanel) UserLinkRevoke(_ context.Context, account, by string) error {
	return p.note("link-revoke %s by %s", account, by)
}

func (p *fakePanel) UserTOTPLink(_ context.Context, account, by string) (api.UserLink, error) {
	return api.UserLink{Account: account, Code: "AAAA-BBBB-CCCC", Purpose: vault.PurposeTOTP}, p.note("totp-link %s by %s", account, by)
}

func (p *fakePanel) UserTOTPLinkRevoke(_ context.Context, account, by string) error {
	return p.note("totp-link-revoke %s by %s", account, by)
}

func (p *fakePanel) UserTOTPResetAs(_ context.Context, account, by, role string) error {
	return p.note("totp-reset %s by %s as %s", account, by, role)
}

func (p *fakePanel) UserPasswordRemove(_ context.Context, account, by string) error {
	return p.note("password-remove %s by %s", account, by)
}

func (p *fakePanel) UserAppPasswordRevoke(_ context.Context, account, profile, by string) (int, error) {
	if profile == "" {
		return 2, p.note("app-revoke %s all by %s", account, by)
	}
	return 1, p.note("app-revoke %s %s by %s", account, profile, by)
}

func (p *fakePanel) UserRequireChangeAs(_ context.Context, account, kind, profile, by, role string) error {
	return p.note("require-change %s %s %s by %s as %s", account, kind, profile, by, role)
}

func (p *fakePanel) TechnicalLogin(name string) bool { return name == p.technical && name != "" }

func (p *fakePanel) Locks() []Lock {
	_ = p.note("locks")
	return nil
}

func (p *fakePanel) Unlock(target, key, scope, profile, _ string) error {
	return p.note("%s", strings.Join(slices.DeleteFunc([]string{"unlock", target, key, scope, profile}, func(s string) bool { return s == "" }), " "))
}

func (p *fakePanel) Approvals() []api.Approval {
	_ = p.note("approvals")
	return p.approvals
}

func (p *fakePanel) ApprovalCancel(id string) (api.Approval, error) {
	return api.Approval{ID: id, Account: "alice.adams"}, p.note("approval-cancel %s", id)
}

func (p *fakePanel) Blocks() ([]api.Block, error) { return nil, p.note("blocks") }

func (p *fakePanel) Events(q EventQuery) ([]events.Record, string) {
	p.mu.Lock()
	p.lastEvents = q
	p.mu.Unlock()
	_ = p.note("events")
	return nil, api.EventsFromHistory
}

func (p *fakePanel) SignIns(_ context.Context, q signin.Query, export bool) (SigninList, error) {
	p.mu.Lock()
	p.lastSignins, p.lastExport = q, export
	out := p.signIns
	p.mu.Unlock()
	return out, p.note("sign-ins %v", export)
}

func (p *fakePanel) AppNames() []AppName {
	_ = p.note("app names")
	return []AppName{{Name: "app", Title: "Example", Copy: true}}
}

func (p *fakePanel) Apps() []App {
	_ = p.note("apps")
	return nil
}

func (p *fakePanel) AppPage(name string) (AppPage, error) {
	if err := p.note("app %s", name); err != nil {
		return AppPage{}, err
	}
	if name == "nope" {
		return AppPage{}, api.ErrNotFound
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return AppPage{App: App{ProfileInfo: api.ProfileInfo{Name: name}}, Settings: append([]api.Setting{}, p.settings...)}, nil
}

func (p *fakePanel) TechLogins() []api.TechLogin {
	_ = p.note("logins")
	return nil
}

func (p *fakePanel) TestProfile(_ context.Context, profile string, req vdir.TestRequest) (vdir.TestResult, error) {
	p.mu.Lock()
	p.lastTest = req
	trap := p.trap
	p.mu.Unlock()
	res := vdir.TestResult{Honeytoken: trap}
	p.mu.Lock()
	for _, dn := range p.found {
		res.Entries = append(res.Entries, listener.Entry{DN: dn})
	}
	p.mu.Unlock()
	return res, p.note("test %s %s %d", profile, req.Filter, req.Scope)
}

func (p *fakePanel) Recording(_ context.Context, profile string) (Recording, error) {
	if err := p.note("recording %s", profile); err != nil {
		return Recording{}, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	out := Recording{Profile: profile, File: p.recFiles != nil, On: p.recOn}
	for i := range 10 {
		if body, ok := p.recFiles[i]; ok {
			out.Files = append(out.Files, RecordingFile{Index: i, Bytes: int64(len(body)), Modified: time.Date(2026, 12, 20, 9, i, 0, 0, time.UTC)})
		}
	}
	return out, nil
}

func (p *fakePanel) Record(_ context.Context, profile string, on bool) error {
	if err := p.note("record %s %v", profile, on); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.recFiles == nil {
		return fmt.Errorf("profile %q: %w", profile, api.ErrNoRecordFile)
	}
	p.recOn = on
	return nil
}

// seekNopCloser is a file of the recording of the fake.
type seekNopCloser struct{ *strings.Reader }

func (seekNopCloser) Close() error { return nil }

func (p *fakePanel) RecordingOpen(_ context.Context, profile string, index int) (io.ReadSeekCloser, error) {
	if err := p.note("recording-open %s %d", profile, index); err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	body, ok := p.recFiles[index]
	if !ok {
		return nil, fmt.Errorf("file %d: %w", index, api.ErrNotFound)
	}
	return seekNopCloser{strings.NewReader(body)}, nil
}

func (p *fakePanel) Diagnostics(_ context.Context, n int) (api.Bundle, error) {
	if err := p.note("diagnostics %d", n); err != nil {
		return api.Bundle{}, err
	}
	return api.Bundle{Files: []diag.File{{Name: "status.json", Data: []byte("{}\n")}, {Name: "events.jsonl", Data: []byte(`{"account":"dan"}` + "\n")}},
		Errors: map[string]string{"metrics.txt": "metrics are disabled"}, Records: []events.Record{{Account: "dan"}, {AccountHash: "f00d"}}}, nil
}

func (p *fakePanel) DiagnosticsPeople(_ context.Context, recs []events.Record) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	names := make([]string, len(recs))
	for i := range recs {
		names[i] = recs[i].Account + recs[i].AccountHash
	}
	p.people = append(p.people, "export diagnostics "+strings.Join(names, "|"))
	return p.logErr
}

func (p *fakePanel) RecordingPeople(_ context.Context, profile string, dns []string, act string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.people = append(p.people, act+" "+profile+" "+strings.Join(dns, "|"))
	return p.logErr
}

func (p *fakePanel) ConfigView() (ConfigView, error) {
	p.mu.Lock()
	out := p.config
	out.Keys = slices.Clone(out.Keys)
	p.mu.Unlock()
	return out, p.note("config")
}

func (p *fakePanel) ValueChanges(q changes.Query) (api.ValueChanges, error) {
	if p.valuesErr != nil {
		return api.ValueChanges{}, p.valuesErr
	}
	return p.values, p.note("changes %q %d %q", q.Field, q.Limit, q.Before)
}

func (p *fakePanel) CardChanges(_ context.Context, id string, q changes.Query) (api.CardChanges, error) {
	if p.valuesErr != nil {
		return api.CardChanges{}, p.valuesErr
	}
	return p.cards, p.note("card changes %s %d %q", id, q.Limit, q.Before)
}

func (p *fakePanel) SetTransition(profile string, until *time.Time, _, _ string) (App, error) {
	what := "reset"
	if until != nil {
		what = until.UTC().Format(time.RFC3339)
	}
	return App{ProfileInfo: api.ProfileInfo{Name: profile}}, p.note("transition %s %s", profile, what)
}

func (p *fakePanel) Admins() ([]Admin, error)         { return nil, p.note("admins") }
func (p *fakePanel) LostAdmins() ([]LostAdmin, error) { return nil, p.note("lost_admins") }

func (p *fakePanel) ConfirmLost(_ context.Context, keys []string, by string) ([]string, error) {
	if err := p.note("confirm_lost %v by %s", keys, by); err != nil {
		return nil, err
	}
	if slices.Contains(keys, "k-nobody") {
		return nil, api.ErrLossKnown
	}
	return []string{"name of " + keys[0]}, nil
}
func (p *fakePanel) HeldNames() ([]HeldName, error) { return nil, p.note("held_names") }

func (p *fakePanel) DecideNames(_ context.Context, d NameDecision, by, source string) (NamesDecided, error) {
	out := NamesDecided{As: d.As, Waiting: []string{}, Links: []string{"k2"}}
	for i, n := range d.Names {
		if p.partly > 0 && i == p.partly {
			return out, errors.New("the record of the next one is not written")
		}
		if p.err == nil {
			out.Decided = append(out.Decided, api.NameDecided{Account: "name of " + n.Key, Key: n.Key, Former: n.Former})
		}
	}
	return out, p.note("names %s %v by %s from %s", d.As, d.Names, by, source)
}

func (p *fakePanel) CheckUpstreams() error { return p.note("check_upstreams") }

func (p *fakePanel) Lock(target, key string, d time.Duration, reason, _ string) (Lock, error) {
	return Lock{Target: target, Key: key, Until: time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC).Add(d), Source: "panel", Reason: reason},
		p.note("lock %s %s %s %q", target, key, d, reason)
}

func (p *fakePanel) Guard() Guard {
	_ = p.note("guard")
	return Guard{Anomaly: true}
}

func (p *fakePanel) SetLockdown(on bool) error { return p.note("set-lockdown %t", on) }

func (p *fakePanel) Indicators() []Indicator {
	_ = p.note("indicators")
	return nil
}

func (p *fakePanel) SyncProfile(_ context.Context, profile string) error {
	return p.note("sync %s", profile)
}

func (p *fakePanel) Learn(d time.Duration) (time.Time, error) {
	return time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC).Add(d), p.note("learn %s", d)
}

func (p *fakePanel) AdminLink(_ context.Context, account, by string) (api.UserLink, error) {
	return api.UserLink{Account: account, Code: "DDDD-EEEE-FFFF", Purpose: vault.PurposeConsole}, p.note("admin-link %s by %s", account, by)
}

func (p *fakePanel) AdminLinkRevoke(_ context.Context, account, by string) error {
	return p.note("admin-link-revoke %s by %s", account, by)
}

func (p *fakePanel) Reload(context.Context) error {
	if err := p.note("reload"); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.reloadErr
}

func (p *fakePanel) BackupNow(context.Context) (api.BackupCopy, error) {
	if err := p.note("backup-now"); err != nil {
		return api.BackupCopy{}, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.copyErr != nil {
		return api.BackupCopy{}, p.copyErr
	}
	return api.BackupCopy{File: "aldap-store-20261220T090000Z.tar", Taken: time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC), Bytes: 4096}, nil
}

func (p *fakePanel) StoreUnlock(context.Context) (api.StoreStatus, error) {
	if err := p.note("store-unlock"); err != nil {
		return api.StoreStatus{}, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.locked {
		return api.StoreStatus{Mode: "vault", State: api.StoreLocked, Configured: true, Reason: "keyholder_unreachable"}, p.unlockErr
	}
	if p.unlockErr != nil {
		return api.StoreStatus{}, p.unlockErr
	}
	return api.StoreStatus{Mode: "vault", State: api.StoreUnlocked, Configured: true}, nil
}

func (p *fakePanel) Settings() (Settings, error) { return Settings{Mode: "vault"}, p.note("settings") }

func (p *fakePanel) SetSettings(req SettingsRequest, _, _ string) (Settings, []string, error) {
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

func (p *fakePanel) DirInfo() DirInfo {
	return DirInfo{BaseDN: "dc=example,dc=org", GraceDays: 30, MassGuard: 20,
		Posix: DirPosix{PrimaryGroup: "users", Home: "/home/{uid}", Shell: "/bin/bash"}}
}

// sessionOf creates a session of a directory account without a sign-in;
// it keeps the key of the browser of the tests, as a sign-in does.
func (e *env) sessionOf(a *fakeAdmin) Login {
	e.t.Helper()
	id, csrf, err := e.s.sessions.create(withTestKey(&session{app: AppAdmin, kind: KindDirectory, account: a.name, key: a.key, role: a.role, ip: browserIP}), e.clk.now())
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

// fakeUser is one account of the fake user page.
type fakeUser struct {
	key, name string
	// password is the own password ("" = none); dirPassword is accepted
	// while the account has none and transition is set.
	password    string
	dirPassword string
	transition  bool
	// required marks a password that must be changed; expired, one past
	// its age; cause, why else (CauseAdmin, CauseBreached).
	required bool
	expired  bool
	cause    string
	noAccess bool
	secret   []byte
	enrolled bool
	last     uint64
	link     string
	pending  []byte
	// appLink is a link for connecting 2FA; the password is dirPassword.
	appLink string
	// codes: the applications of the account check a 2FA code before the
	// password of the directory.
	codes bool
	// sshKeys are the fingerprints of the own SSH keys and fields the
	// values of the custom fields of the own entry at version.
	sshKeys []string
	fields  map[string][]string
	version int64
	// console marks an account with a role in the console: its 2FA, here
	// always connected with a link, is needed for everything (SPEC §32.1);
	// merged asks for the notice of one 2FA.
	console bool
	merged  bool
	// apps are the passwords of the applications of the person by
	// profile; fakeAppProfiles name the applications that take one.
	apps map[string]string
	// inactive are the applications locked for inactivity; adminRestore
	// gives them back only through an administrator.
	inactive     map[string]bool
	adminRestore bool
}

// fakeMinLength is the one rule of the fake policy.
const fakeMinLength = 12

// fakePortal is a Portal over a map of accounts. The clock of its 2FA
// codes is the one of the test.
type fakePortal struct {
	mu  sync.Mutex
	now func() time.Time
	// words are the words of every person (PortalWords).
	words []string
	// down makes every check fail like a locked store.
	down  bool
	users map[string]*fakeUser
	// checks counts the password checks that ran.
	checks int
	// notWeb counts the checks whose context was not marked as a web call.
	notWeb int
	// onSignIn and onCode run when a password or a code was accepted,
	// before the answer: something that happens during the check.
	onSignIn, onCode func(key string)
	// keys is [directory.posix] self_service_keys.
	keys bool
	// binds counts the checks of a password of the directory with a link
	// for connecting 2FA; bindErr answers them.
	binds   int
	bindErr error
	// window: people connect 2FA themselves now; addr is the address of
	// the browser of the last call that is asked for it.
	window bool
	addr   netip.Addr
	// directoryPage is [web.portal] password = "directory".
	directoryPage bool
	// directoryTime is PortalDirectoryTime.
	directoryTime time.Duration
	// queue holds the requests to confirm a sign-in (nil: no application
	// asks for approval); connected is when the 2FA of every account was
	// connected.
	queue     *approve.Queue
	connected time.Time
	// ahead is the application whose sign-in people open ahead; empty
	// without one.
	ahead string
	// system is a system people connect with a code, paired who did; codes
	// counts the codes that were made.
	system string
	paired map[string]bool
	codes  int
}

// mayAnswer is the rule of the daemon: the code of the session was that of
// the 2FA in force.
func (p *fakePortal) mayAnswer(key string, since time.Time) bool {
	u := p.users[key]
	return u != nil && u.enrolled && !since.IsZero() && !since.Before(p.connected)
}

func (p *fakePortal) PortalApprovals(key string, since time.Time) (PortalApprovals, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.down:
		return PortalApprovals{}, api.ErrStoreLocked
	case p.queue == nil:
		return PortalApprovals{}, api.ErrNotFound
	case !p.mayAnswer(key, since):
		return PortalApprovals{}, nil
	}
	out := PortalApprovals{Coded: true, Asks: true}
	for _, r := range p.queue.List(key) {
		out.Requests = append(out.Requests, PortalApproval{ID: r.ID, Title: r.Profile, ClientIP: r.IP, Requested: r.At, Expires: r.Until})
	}
	if p.ahead != "" {
		w := PortalWindow{App: p.ahead, Title: "Title of " + p.ahead, OpenForS: 120}
		for _, o := range p.queue.Windows(key) {
			w.OpenUntil = &o.Until
		}
		out.Windows = []PortalWindow{w}
	}
	for _, e := range p.queue.Entries(key) {
		out.SignIns = append(out.SignIns, PortalSignIn{ID: e.ID, Title: e.Profile, ClientIP: e.IP, At: e.At, Count: e.Count, Refused: e.Refused})
	}
	return out, nil
}

func (p *fakePortal) PortalWindow(key, app string, open bool, since time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case !p.mayAnswer(key, since):
		return ErrCode
	case !open:
		if p.queue.CloseWindow(key, app) != nil {
			return ErrApprovalGone
		}
		return nil
	case app != p.ahead:
		return api.ErrNotFound
	}
	if _, err := p.queue.OpenWindow(key, strings.TrimPrefix(key, "k-"), app, approve.ByPortal, 2*time.Minute); err != nil {
		return ErrApprovalsPaused
	}
	return nil
}

func (p *fakePortal) PortalDisown(key, id string, since time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.mayAnswer(key, since) {
		return ErrCode
	}
	if _, err := p.queue.Disown(id, key, approve.ByPortal); err != nil {
		return ErrApprovalGone
	}
	return nil
}

func (p *fakePortal) PortalSystemCode(key, system, code string) (PairingCode, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	u := p.users[key]
	switch {
	case p.down:
		return PairingCode{}, api.ErrStoreLocked
	case p.system == "" || system != p.system || u == nil:
		return PairingCode{}, api.ErrNotFound
	case !u.enrolled:
		return PairingCode{}, ErrNoTOTP
	}
	if refused := p.code(u, code); refused != nil {
		return PairingCode{}, refused
	}
	p.codes++
	return PairingCode{Code: fmt.Sprintf("FAKE-%04d", p.codes), Expires: p.now().Add(10 * time.Minute)}, nil
}

func (p *fakePortal) PortalSystemDisconnect(key, system string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case p.down:
		return api.ErrStoreLocked
	case system != p.system || !p.paired[key]:
		return api.ErrNotFound
	}
	delete(p.paired, key)
	return nil
}

func (p *fakePortal) PortalAnswer(key, id string, d approve.Decision, since time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.mayAnswer(key, since) {
		return ErrCode
	}
	if _, err := p.queue.Decide(id, key, d, approve.ByPortal); err != nil {
		return ErrApprovalGone
	}
	return nil
}

func newFakePortal(now func() time.Time) *fakePortal {
	return &fakePortal{now: now, users: map[string]*fakeUser{}}
}

func (p *fakePortal) add(u *fakeUser) *fakeUser {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.users[u.key] = u
	return u
}

func (p *fakePortal) byName(name string) *fakeUser {
	for _, u := range p.users {
		if fakeNamed(name, u.name) {
			return u
		}
	}
	return nil
}

// PortalWords is the domain of the mail of the person, as the core takes
// it (SPEC §42.13).
func (p *fakePortal) PortalWords(key string) []string {
	if key == "" {
		return nil
	}
	return p.words
}

func (p *fakePortal) PortalName(name string) (string, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if u := p.byName(name); u != nil {
		return u.name, u.key
	}
	return "", ""
}

func (p *fakePortal) PortalInfo() (PortalInfo, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.down {
		return PortalInfo{}, api.ErrStoreLocked
	}
	return PortalInfo{OrgName: "Example Org", SupportContacts: "Help desk", Policy: vault.DefaultPolicy(), Symbols: vault.Symbols,
		Generator: vault.Generator{Kind: vault.GeneratorWords, Words: 4, Length: 20}, Transition: true}, nil
}

// directorySignIn is the sign-in of an account that only connects 2FA for
// the password of the directory.
func (p *fakePortal) directorySignIn(u *fakeUser, in UserCredentials) UserSignIn {
	p.addr = in.Addr
	res := UserSignIn{User: PortalUser{Key: u.key, Name: u.name}, Checked: true}
	step, refused := fakeCode(u.secret, in.Code, p.now(), u.last)
	switch {
	case !u.enrolled && (!p.window || in.Code != ""):
		return UserSignIn{Reason: ReasonNotEnrolled, Checked: true}
	case u.enrolled && refused != nil:
		return UserSignIn{Reason: codeReason(refused), Checked: true}
	}
	p.binds++
	switch {
	case in.Password != u.dirPassword:
		return UserSignIn{Reason: ReasonInvalid, Checked: true}
	case u.enrolled:
		u.last, res.DirectoryPassword, res.Coded = step, true, true
	default:
		res.Step = StepConnectApp
	}
	return res
}

func (p *fakePortal) PortalSignIn(ctx context.Context, in UserCredentials) (UserSignIn, error) {
	res, err := p.signIn(ctx, in)
	res.Console = p.PortalConsoleRole(res.User.Key)
	return res, err
}

func (p *fakePortal) PortalConsoleRole(key string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	u := p.users[key]
	return u != nil && u.console
}

func (p *fakePortal) signIn(ctx context.Context, in UserCredentials) (UserSignIn, error) {
	name, password := in.Name, in.Password
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.down {
		return UserSignIn{}, api.ErrStoreLocked
	}
	p.checks++
	if !vault.FromWeb(ctx) {
		p.notWeb++
	}
	u := p.byName(name)
	switch {
	case u == nil, password == "":
		return UserSignIn{Reason: ReasonInvalid, Checked: true}, nil
	case u.noAccess:
		return UserSignIn{Reason: ReasonNoAccess, Checked: true}, nil
	}
	user := PortalUser{Key: u.key, Name: u.name}
	switch {
	case u.password == "" && u.codes:
		return p.directorySignIn(u, in), nil
	case u.password == "" && !u.transition:
		return UserSignIn{Reason: ReasonNoPassword, Checked: true}, nil
	case u.password == "" && password == u.dirPassword && u.console && !u.enrolled:
		return UserSignIn{Reason: ReasonTOTPRequired, Checked: true}, nil
	case u.password == "" && password == u.dirPassword && u.enrolled:
		return UserSignIn{User: user, Checked: true, Step: StepTOTP, Then: StepSetPassword}, nil
	case u.password == "" && password == u.dirPassword:
		return UserSignIn{User: user, Checked: true, Step: StepSetPassword}, nil
	case u.password == "" || password != u.password:
		return UserSignIn{Reason: ReasonInvalid, Checked: true}, nil
	case u.console && !u.enrolled:
		return UserSignIn{Reason: ReasonTOTPRequired, Checked: true}, nil
	case u.enrolled:
		return UserSignIn{User: user, Checked: true, Step: StepTOTP, Required: u.required, Expired: u.required && u.expired, Cause: u.cause}, nil
	case u.required:
		return UserSignIn{User: user, Checked: true, Step: StepSetPassword, Required: true, Expired: u.expired, Cause: u.cause}, nil
	}
	if p.onSignIn != nil {
		p.onSignIn(u.key)
	}
	return UserSignIn{User: user, Checked: true}, nil
}

func (p *fakePortal) code(u *fakeUser, code string) error {
	step, refused := fakeCode(u.secret, code, p.now(), u.last)
	if refused == nil {
		u.last = step
	}
	return refused
}

func (p *fakePortal) PortalDirectoryPage() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.directoryPage
}

func (p *fakePortal) PortalDirectoryTime() time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.directoryTime
}

func (p *fakePortal) PortalCode(key, code string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.down {
		return api.ErrStoreLocked
	}
	u := p.users[key]
	if u == nil || !u.enrolled {
		return ErrCode
	}
	refused := p.code(u, code)
	if refused == nil && p.onCode != nil {
		p.onCode(key)
	}
	return refused
}

func (p *fakePortal) PortalAccess(key string, directoryPassword bool) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	u := p.users[key]
	return u != nil && !u.noAccess && !p.down && (!directoryPassword || u.enrolled && u.password == "")
}

func (p *fakePortal) PortalEnrolStart(key string, addr netip.Addr) (Enrolment, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	u := p.users[key]
	p.addr = addr
	if u == nil || !p.window || u.enrolled {
		return Enrolment{}, ErrRefused
	}
	u.pending = []byte("KLMNOPQRST0123456789")
	text := totp.EncodeSecret(u.pending)
	return Enrolment{Account: u.name, Secret: text, URI: totp.KeyURI(totp.Issuer, u.name, text)}, nil
}

func (p *fakePortal) PortalEnrolConfirm(key, code string, addr netip.Addr) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	u := p.users[key]
	p.addr = addr
	switch {
	case u == nil || !p.window || u.enrolled:
		return ErrRefused
	case u.pending == nil:
		return api.ErrNotFound
	}
	step, refused := fakeCode(u.pending, code, p.now(), 0)
	if refused != nil {
		return refused
	}
	u.secret, u.pending, u.enrolled, u.last = u.pending, nil, true, step
	return nil
}

func (p *fakePortal) PortalAccount(key string) (PortalAccount, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	u := p.users[key]
	if u == nil {
		return PortalAccount{}, api.ErrNotFound
	}
	out := PortalAccount{Account: u.name, Access: api.AccessOK, TOTP: u.enrolled, Console: u.console, Merged: u.merged}
	if u.enrolled {
		out.TOTPOrigin = vault.OriginSelf
		if u.console {
			out.TOTPOrigin = vault.OriginLink
		}
	}
	return out, nil
}

func (p *fakePortal) PortalCloseMerged(key string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	u := p.users[key]
	if u == nil {
		return api.ErrNotFound
	}
	u.merged = false
	return nil
}

func (p *fakePortal) linked(name, link string) (*fakeUser, error) {
	if p.down {
		return nil, api.ErrStoreLocked
	}
	u := p.byName(name)
	if u == nil || u.noAccess || u.link == "" || u.link != link {
		return nil, ErrRefused
	}
	return u, nil
}

func (p *fakePortal) PortalLinkCheck(_ context.Context, name, link string) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	u, err := p.linked(name, link)
	if err != nil {
		return false, err
	}
	return u.console && u.enrolled, nil
}

// appLinked is linked for a link for connecting 2FA (appLink).
func (p *fakePortal) appLinked(name, link string) (*fakeUser, error) {
	if p.down {
		return nil, api.ErrStoreLocked
	}
	u := p.byName(name)
	if u == nil || u.noAccess || u.enrolled || u.appLink == "" || u.appLink != link {
		return nil, ErrRefused
	}
	return u, nil
}

func (p *fakePortal) PortalTOTPLinkCheck(_ context.Context, name, link string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, err := p.appLinked(name, link)
	return err
}

func (p *fakePortal) PortalTOTPLinkStart(_ context.Context, name, link, password string) (Enrolment, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	u, err := p.appLinked(name, link)
	if err != nil {
		return Enrolment{}, err
	}
	p.binds++
	if p.bindErr != nil {
		return Enrolment{}, p.bindErr
	}
	if password == "" || password != u.dirPassword {
		return Enrolment{}, ErrPassword
	}
	u.pending = []byte("KLMNOPQRST0123456789")
	text := totp.EncodeSecret(u.pending)
	return Enrolment{Account: u.name, Secret: text, URI: totp.KeyURI(totp.Issuer, u.name, text)}, nil
}

func (p *fakePortal) PortalTOTPLinkConfirm(_ context.Context, name, link, code string) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	u, err := p.appLinked(name, link)
	switch {
	case err != nil:
		return "", err
	case u.pending == nil:
		return "", ErrStep
	}
	step, refused := fakeCode(u.pending, code, p.now(), 0)
	if refused != nil {
		return "", refused
	}
	u.secret, u.pending, u.last, u.enrolled, u.appLink = u.pending, nil, step, true, ""
	return u.key, nil
}

// fakeOrgWord is a word a new password must not contain.
const fakeOrgWord = "harbor"

func fakePolicy(password string) error {
	if strings.Contains(strings.ToLower(password), fakeOrgWord) {
		return &vault.PolicyError{Rules: []vault.Rule{vault.RuleOrgWords}, Words: []string{fakeOrgWord}}
	}
	if len(password) < fakeMinLength {
		return &vault.PolicyError{Rules: []vault.Rule{vault.RuleMinLength}}
	}
	return nil
}

func (p *fakePortal) PortalLinkPassword(_ context.Context, name, link, password, code string) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	u, err := p.linked(name, link)
	if err != nil {
		return "", err
	}
	if err := fakePolicy(password); err != nil {
		return "", err
	}
	if u.console && u.enrolled {
		if refused := p.code(u, code); refused != nil {
			return "", refused
		}
	}
	u.password, u.link = password, ""
	return u.key, nil
}

func (p *fakePortal) PortalSetPassword(_ context.Context, key, current, password string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	u := p.users[key]
	switch {
	case u == nil || u.password != "" || !u.transition:
		return ErrRefused
	case current == "" || current != u.dirPassword:
		return ErrPassword
	case current == password:
		return &vault.PolicyError{Rules: []vault.Rule{vault.RuleDirectoryPassword}}
	}
	if err := fakePolicy(password); err != nil {
		return err
	}
	u.password = password
	return nil
}

func (p *fakePortal) PortalChangePassword(_ context.Context, key, current, code, password string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	u := p.users[key]
	switch {
	case p.down:
		return api.ErrStoreLocked
	case u == nil:
		return api.ErrNotFound
	case current == "" || current != u.password:
		return ErrPassword
	}
	// The code is checked before the new password and used up after it.
	if _, refused := fakeCode(u.secret, code, p.now(), u.last); u.enrolled && refused != nil {
		return refused
	}
	if err := fakePolicy(password); err != nil {
		return err
	}
	if u.enrolled {
		if refused := p.code(u, code); refused != nil {
			return refused
		}
	}
	u.password = password
	return nil
}

// PortalConfirm checks the password that opened the session and uses up a
// code.
func (p *fakePortal) PortalConfirm(_ context.Context, key string, directoryPassword bool, current, code string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.checks++
	if u := p.users[key]; u != nil && directoryPassword {
		own := u.password
		u.password = u.dirPassword
		defer func() { u.password = own }()
	}
	_, confirm, err := p.selfStep(key, current, code)
	if err != nil {
		return err
	}
	return confirm()
}

func (p *fakePortal) PortalTOTPStart(key string) (Enrolment, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	u := p.users[key]
	switch {
	case u == nil:
		return Enrolment{}, api.ErrNotFound
	case u.console:
		return Enrolment{}, api.ErrForbidden
	case u.enrolled:
		return Enrolment{}, api.ErrExists
	}
	u.pending = []byte("KLMNOPQRST0123456789")
	text := totp.EncodeSecret(u.pending)
	return Enrolment{Account: u.name, Secret: text, URI: totp.KeyURI(totp.Issuer, u.name, text)}, nil
}

func (p *fakePortal) PortalTOTPConfirm(_ context.Context, key, password, code string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	u := p.users[key]
	switch {
	case u == nil:
		return api.ErrNotFound
	case password == "" || password != u.password:
		return ErrPassword
	case u.enrolled:
		return api.ErrExists
	case u.pending == nil:
		return api.ErrNotFound
	}
	step, refused := fakeCode(u.pending, code, p.now(), 0)
	if refused != nil {
		return refused
	}
	u.secret, u.pending, u.enrolled, u.last = u.pending, nil, true, step
	return nil
}

// userSession creates a session of a user of the page without a sign-in.
func (e *env) userSession(u *fakeUser, step string) PortalLogin {
	e.t.Helper()
	id, csrf, err := e.s.sessions.create(&session{app: AppPortal, kind: KindUser, account: u.name, key: u.key, ip: browserIP, bound: boundOf(netip.MustParseAddr(browserIP)), step: step}, e.clk.now())
	if err != nil {
		e.t.Fatal(err)
	}
	return PortalLogin{Session: id, CSRF: csrf}
}

// page calls a route of the user page, with a session when l has one.
func (e *env) page(l PortalLogin, method, path string, body any) resp {
	e.t.Helper()
	q := req{method: method, path: portalPrefix + path, token: portalToken, session: l.Session, csrf: l.CSRF, body: body}
	if method != http.MethodGet && body == nil {
		q.body = map[string]string{}
	}
	return e.do(q)
}

// fakeFieldRoom is the one custom field the users of the fake change.
const fakeFieldRoom = "room"

// selfStep checks the password and the code of a change of the own entry
// as the daemon does; the code is used up by the returned confirmation.
func (p *fakePortal) selfStep(key, password, code string) (*fakeUser, func() error, error) {
	u := p.users[key]
	switch {
	case p.down:
		return nil, nil, api.ErrStoreLocked
	case u == nil:
		return nil, nil, api.ErrNotFound
	case password == "" || password != u.password:
		return nil, nil, ErrPassword
	}
	if _, refused := fakeCode(u.secret, code, p.now(), u.last); u.enrolled && refused != nil {
		return nil, nil, refused
	}
	return u, func() error {
		if u.enrolled {
			if refused := p.code(u, code); refused != nil {
				return refused
			}
		}
		return nil
	}, nil
}

// PortalKeys of the fake: a key is its own fingerprint; "bad" is refused.
func (p *fakePortal) PortalKeys(_ context.Context, key, password, code string, ch directory.KeyChange) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.keys {
		return api.ErrNotFound
	}
	u, confirm, err := p.selfStep(key, password, code)
	if err != nil {
		return err
	}
	at := slices.Index(u.sshKeys, ch.Remove)
	switch {
	case ch.Add == "bad":
		return &directory.FieldError{Field: "sshPublicKey", Msg: "refused", Err: directory.ErrInvalid}
	case ch.Add != "" && slices.Contains(u.sshKeys, ch.Add):
		return &directory.FieldError{Field: "sshPublicKey", Msg: "the user has this key already", Err: directory.ErrExists}
	case ch.Add == "" && at < 0:
		return directory.ErrNotFound
	}
	if err := confirm(); err != nil {
		return err
	}
	if ch.Add != "" {
		u.sshKeys = append(u.sshKeys, ch.Add)
	} else {
		u.sshKeys = slices.Delete(u.sshKeys, at, at+1)
	}
	u.version++
	return nil
}

// fakeAppProfiles are the applications of the fake with a password of
// their own and how it is set.
var fakeAppProfiles = map[string]string{"chat": "generated", "mail": "own"}

// fakeGenerated is the password the fake generates.
const fakeGenerated = "Fake-generated-words-9"

// appStep checks the own password and the code, then the profile, as the
// daemon does: a profile that is not one of the person's applications
// or takes the other mode is refused only after the check.
func (p *fakePortal) appStep(key, profile, mode, current, code string) (*fakeUser, func() error, error) {
	u, confirm, err := p.selfStep(key, current, code)
	if err != nil {
		return nil, nil, err
	}
	m, ok := fakeAppProfiles[profile]
	switch {
	case !ok:
		return nil, nil, api.ErrNotFound
	case mode != "" && m != mode:
		return nil, nil, api.ErrBadRequest
	}
	if u.apps == nil {
		u.apps = map[string]string{}
	}
	return u, confirm, nil
}

func (p *fakePortal) PortalAppPasswordGenerate(_ context.Context, key, profile, current, code string) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	u, confirm, err := p.appStep(key, profile, "generated", current, code)
	if err != nil {
		return "", err
	}
	if err := confirm(); err != nil {
		return "", err
	}
	u.apps[profile] = fakeGenerated
	return fakeGenerated, nil
}

func (p *fakePortal) PortalAppPasswordSet(_ context.Context, key, profile, current, code, password string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	u, confirm, err := p.appStep(key, profile, "own", current, code)
	if err != nil {
		return err
	}
	if len(password) < fakeMinLength {
		return &vault.PolicyError{Rules: []vault.Rule{vault.RuleMinLength}}
	}
	if err := confirm(); err != nil {
		return err
	}
	u.apps[profile] = password
	return nil
}

func (p *fakePortal) PortalAppPasswordRevoke(_ context.Context, key, profile, current, code string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	u, confirm, err := p.appStep(key, profile, "", current, code)
	if err != nil {
		return err
	}
	if _, ok := u.apps[profile]; !ok {
		return api.ErrNotFound
	}
	if err := confirm(); err != nil {
		return err
	}
	delete(u.apps, profile)
	return nil
}

// PortalRestoreAccess of the fake: the code alone gives back an
// application of inactive.
func (p *fakePortal) PortalRestoreAccess(_ context.Context, key, profile, code string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	u := p.users[key]
	switch {
	case p.down:
		return api.ErrStoreLocked
	case u == nil || !u.inactive[profile]:
		return api.ErrNotFound
	case u.adminRestore:
		return ErrRestoreByAdmin
	case !u.enrolled:
		return ErrNoTOTP
	}
	if refused := p.code(u, code); refused != nil {
		return refused
	}
	delete(u.inactive, profile)
	return nil
}

// PortalDetails of the fake: only fakeFieldRoom is changed by the user.
func (p *fakePortal) PortalDetails(_ context.Context, key, password, code string, fields map[string][]string, version *int64) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	u, confirm, err := p.selfStep(key, password, code)
	if err != nil {
		return err
	}
	for name := range fields {
		if name != fakeFieldRoom {
			return &directory.FieldError{Field: name, Msg: "the user does not change this field", Err: directory.ErrInvalid}
		}
	}
	if version != nil && *version != u.version {
		return directory.ErrChanged
	}
	if err := confirm(); err != nil {
		return err
	}
	if u.fields == nil {
		u.fields = map[string][]string{}
	}
	maps.Copy(u.fields, fields)
	u.version++
	return nil
}

func (p *fakePanel) DirectoryPassword() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.password
}

func (p *fakePanel) Console() ConsoleInfo {
	p.mu.Lock()
	defer p.mu.Unlock()
	return ConsoleInfo{Groups: []string{}, ReadOnly: p.readOnly}
}

func (p *fakePanel) BreachedStatus() api.BreachedStatus {
	_ = p.note("breached")
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.breached
}

func (p *fakePanel) BreachedUpdate() error { return p.note("breached_update") }

func (p *fakePanel) PasswordExpiry(_ context.Context, q api.ExpiryQuery) (api.PasswordExpiryList, error) {
	err := p.note("password_expiry %s %s %v console=%v breached=%v", q.Account, q.Kind, q.Within, q.Console, q.Breached)
	p.mu.Lock()
	defer p.mu.Unlock()
	out := p.ages
	if out.Passwords == nil {
		out.Passwords = []api.PasswordExpiry{}
	}
	return out, err
}

func (p *fakePanel) Inactivity(_ context.Context, q api.InactivityQuery) (api.InactivityList, error) {
	err := p.note("inactivity %s %v %s %s %s", q.Account, q.Within, q.Kind, q.State, q.Profile)
	p.mu.Lock()
	defer p.mu.Unlock()
	out := p.inactive
	if out.Entries == nil {
		out.Entries = []api.InactiveEntry{}
	}
	return out, err
}

func (p *fakePanel) InactivityRestoreAs(_ context.Context, account, profile, by, source, role string) error {
	return p.note("restore %s %s by %s from %s as %s", account, profile, by, source, role)
}

func (p *fakePanel) CloseNotice(fp, by string) error { return p.note("notice_close %s %s", fp, by) }

func (p *fakePanel) ResetNotice(fp, by, ip string) error {
	return p.note("notice_reset %s %s %s", fp, by, ip)
}

func (p *fakePanel) AppForm() (AppForm, error) {
	return AppForm{Listen: []string{"127.0.0.1:6640"}}, p.note("app_form")
}

func (p *fakePanel) CreateApp(_ context.Context, req AppRequest, by, _ string) (AppPassword, error) {
	return AppPassword{Name: req.Name, BindDN: req.BindDN, Password: "generated"}, p.note("app_create %s %s", req.Name, by)
}

func (p *fakePanel) UpdateApp(_ context.Context, name string, req AppRequest, by, _ string) (App, error) {
	return App{ProfileInfo: api.ProfileInfo{Name: name}}, p.note("app_update %s %s %s", name, req.Title, by)
}

func (p *fakePanel) EditApp(_ context.Context, name string, req EditRequest, by, _ string) (App, error) {
	title := "<nil>"
	if req.Title != nil {
		title = *req.Title
	}
	return App{ProfileInfo: api.ProfileInfo{Name: name}}, p.note("app_edit %s %s %s", name, title, by)
}

func (p *fakePanel) DeleteApp(_ context.Context, name, by, _ string) error {
	return p.note("app_delete %s %s", name, by)
}

func (p *fakePanel) ReissueApp(_ context.Context, name, by, _ string) (AppPassword, error) {
	return AppPassword{Name: name, Password: "generated"}, p.note("app_password %s %s", name, by)
}

func (p *fakePanel) ExportApp(name string) (AppExport, error) {
	return AppExport{Name: name, TOML: "[profile." + name + "]\n"}, p.note("app_export %s", name)
}
