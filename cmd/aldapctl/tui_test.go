package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"aldap/internal/events"
	"aldap/internal/upstream"
)

// fakeTUI implements tuiAPI with fixtures and records every action.
type fakeTUI struct {
	mu       sync.Mutex
	calls    []string
	lockdown bool
	putErr   error
	stream   []events.Record
	// usersErr makes the list of accounts fail (no store).
	usersErr error
	// dirErr makes the next change of the own directory fail.
	dirErr error
	// apps replaces the passwords of applications of tuiAppPasswords;
	// appsErr makes reading them fail.
	apps    map[string][]appPasswordView
	appsErr error
}

// The accounts of the fake: kate has an own password and 2FA, leo is
// blocked and has neither.
func tuiUsers() []userView {
	exp := fixedNow.Add(30 * 24 * time.Hour)
	return []userView{
		{Account: "kate.king", Key: "000000000000000000000000000000aa", DN: "CN=Kate King,OU=Office,OU=Departments and Branches,DC=corp,DC=example", UPN: "kate.king@corp.example",
			Profiles: []string{"app", "mail"}, Access: "ok", OwnPassword: true, TOTP: true, Expires: &exp,
			Link: &userLinkInfo{Purpose: "password", By: "ipc", Created: fixedNow, Expires: fixedNow.Add(30 * time.Minute)}},
		{Account: "leo.lane", Key: "000000000000000000000000000000bb", DN: "CN=Leo Lane,OU=Office,DC=corp,DC=example", Profiles: []string{"app"}, Access: "disabled", Blocked: true},
	}
}

func (f *fakeTUI) Users(context.Context) ([]userView, error) {
	if f.usersErr != nil {
		return nil, f.usersErr
	}
	return tuiUsers(), nil
}

func (f *fakeTUI) User(_ context.Context, account string) (userView, error) {
	f.record("user " + account)
	for _, u := range tuiUsers() {
		if u.Key == account {
			return u, nil
		}
	}
	return userView{}, errors.New("not found")
}

func (f *fakeTUI) Block(_ context.Context, account, reason string, until *time.Time) (blockView, error) {
	at := "-"
	if until != nil {
		at = until.Format(time.RFC3339)
	}
	f.record(fmt.Sprintf("block %s %q %s", account, reason, at))
	return blockView{Account: "kate.king", Key: account, Reason: reason, Until: until}, nil
}

func (f *fakeTUI) Unblock(_ context.Context, account string) error {
	f.record("unblock " + account)
	return nil
}

// tuiLinkCode is the code of the link the fake creates.
const tuiLinkCode = "S3CR3T-LINK-0000-1111"

func (f *fakeTUI) UserLink(_ context.Context, account string) (userLink, error) {
	f.record("link " + account)
	return userLink{Account: "kate.king", Code: tuiLinkCode, Purpose: "password", Expires: fixedNow.Add(30 * time.Minute),
		URL: "https://password.example.org/set-password#" + tuiLinkCode}, nil
}

func (f *fakeTUI) UserLinkRevoke(_ context.Context, account string) error {
	f.record("link-revoke " + account)
	return nil
}

func (f *fakeTUI) UserTOTPReset(_ context.Context, account string) error {
	f.record("totp-reset " + account)
	return nil
}

// tuiKate is the key of kate.king.
const tuiKate = "000000000000000000000000000000aa"

// tuiAppPasswords are the passwords of applications of the fake: kate
// has a generated one for mail, used an hour ago, and her own for vpn,
// never used, which the profile no longer takes; leo has none.
func tuiAppPasswords(account string) []appPasswordView {
	if account != tuiKate {
		return nil
	}
	last := fixedNow.Add(-time.Hour)
	return []appPasswordView{
		{Profile: "mail", Title: "Mail", Kind: "generated", Set: fixedNow.Add(-48 * time.Hour), Last: &last},
		{Profile: "vpn", Title: "vpn", Kind: "own", Set: fixedNow.Add(-24 * time.Hour), Unused: true},
	}
}

func (f *fakeTUI) appList(account string) ([]appPasswordView, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.appsErr != nil:
		return nil, f.appsErr
	case f.apps != nil:
		return f.apps[account], nil
	}
	return tuiAppPasswords(account), nil
}

func (f *fakeTUI) UserAppPasswords(_ context.Context, account string) ([]appPasswordView, error) {
	f.record("app-passwords " + account)
	return f.appList(account)
}

func (f *fakeTUI) UserAppPasswordRevoke(_ context.Context, account, profile string) error {
	f.record("app-password-revoke " + account + " " + profile)
	return nil
}

func (f *fakeTUI) UserAppPasswordsRevoke(_ context.Context, account string) (int, error) {
	f.record("app-passwords-revoke " + account)
	list, err := f.appList(account)
	return len(list), err
}

func (f *fakeTUI) record(s string) {
	f.mu.Lock()
	f.calls = append(f.calls, s)
	f.mu.Unlock()
}

func (f *fakeTUI) callList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *fakeTUI) Status(context.Context) (statusView, error) {
	return statusView{Version: "1.4.0", GoVersion: "go1.26.10", UptimeS: 3600, Lockdown: f.lockdown, Profiles: []string{"app", "lab"}, EventsSeq: 900,
		LocksActive: 2, Upstreams: map[string][]upstreamBrief{"ad": {{URL: "ldaps://dc1.corp.example:636", State: "up", LatencyP50MS: 2}}}}, nil
}

func (f *fakeTUI) Store(context.Context) (storeView, error) {
	last := fixedNow.Add(-50 * time.Hour)
	return storeView{Mode: "vault", Configured: true, State: "unlocked", Half2: "file", Schema: 9,
		Backup: &storeBackupView{Every: "24h0m0s", Keep: 14, Last: &last, Stale: true, Failed: "write"}}, nil
}

func (f *fakeTUI) Upstreams(context.Context) (map[string][]serverView, error) {
	return map[string][]serverView{"ad": {
		{URL: "ldaps://dc1.corp.example:636", State: "up", P50: int64(2 * time.Millisecond)},
		{URL: "ldaps://dc2.corp.example:636", State: "down", ConsecutiveFail: 3, LastError: "dial tcp 192.0.2.2:636: connect: connection refused after a very long wait",
			Cause: &upstream.Cause{Class: upstream.CauseConnectRefused}},
		{URL: "ldaps://dc3.corp.example:636", State: "refused", ConsecutiveFail: 1, Suspended: true,
			Cause: &upstream.Cause{Class: upstream.CauseServiceBind, ResultCode: 49, ADData: "52e"}},
	}}, nil
}

func (f *fakeTUI) Profiles(context.Context) ([]profileView, error) {
	return []profileView{{Name: "app", Mode: "proxy", Transport: "ldaps", Listen: []string{":636"}, Upstream: "ad", VirtualBase: "dc=aldap", Cache: "replica",
		Bases: []string{"OU=Staff,DC=corp,DC=example"}, Sources: []sourceView{{Base: "CN=Users,DC=corp,DC=example", Filtered: true}}},
		{Name: "lab", Mode: "mock", Transport: "ldap", Listen: []string{"127.0.0.1:1389"}, VirtualBase: "dc=lab", Cache: "none"}}, nil
}

func (f *fakeTUI) Locks(context.Context) ([]lockView, error) {
	return []lockView{
		{Target: "ip", Key: "192.0.2.10", Until: fixedNow.Add(15 * time.Minute), Failures: 5, Source: "ratelimit", Profile: "app"},
		{Target: "account", Key: "jdoe", Until: fixedNow.Add(time.Hour), Source: "api", Reason: "ticket 42 with a reason long enough to need cutting at eighty columns"},
	}, nil
}

func (f *fakeTUI) Indicators(context.Context) ([]indicatorView, error) {
	return []indicatorView{{Target: "ip", Key: "203.0.113.5", Score: 8.5, Reasons: []string{"spray"}, LastSeen: fixedNow}}, nil
}

func (f *fakeTUI) ConfigGet(context.Context) (string, error) {
	var b strings.Builder
	b.WriteString("[server]\nlog_level = \"info\"\n")
	for i := range 40 {
		fmt.Fprintf(&b, "# line %d of a long configuration %s\n", i, strings.Repeat("x", 90))
	}
	return b.String(), nil
}

func (f *fakeTUI) ConfigPut(_ context.Context, body string, dry bool) (applyResult, error) {
	f.record(fmt.Sprintf("put dry=%v %q", dry, body))
	if f.putErr != nil {
		return applyResult{}, f.putErr
	}
	return applyResult{OK: true, DryRun: dry, Backup: map[bool]string{false: "/etc/aldap/aldap.toml.bak.1"}[dry]}, nil
}

func (f *fakeTUI) Lock(_ context.Context, target, key string, d time.Duration, reason string) (lockView, error) {
	f.record(fmt.Sprintf("lock %s %s %s %q", target, key, d, reason))
	return lockView{Target: target, Key: key, Until: fixedNow.Add(d)}, nil
}

func (f *fakeTUI) Unlock(_ context.Context, target, key string) error {
	f.record("unlock " + target + " " + key)
	return nil
}

func (f *fakeTUI) Lockdown(_ context.Context, on bool) (bool, error) {
	f.record(fmt.Sprintf("lockdown %v", on))
	f.lockdown = on
	return on, nil
}

func (f *fakeTUI) Reload(context.Context) error {
	f.record("reload")
	return nil
}

func (f *fakeTUI) Sync(_ context.Context, p string) error {
	f.record("sync " + p)
	return nil
}

func (f *fakeTUI) Learn(_ context.Context, p string, d time.Duration) (learnResult, error) {
	f.record(fmt.Sprintf("learn %s %s", p, d))
	return learnResult{Learning: true, Until: fixedNow.Add(d), Scope: "process"}, nil
}

func (f *fakeTUI) Stream(ctx context.Context, since uint64, _ []string, fn func(events.Record) error, _ func(error)) error {
	f.record(fmt.Sprintf("stream since=%d", since))
	for _, r := range f.stream {
		if err := fn(r); err != nil {
			return err
		}
	}
	<-ctx.Done()
	return nil
}

// tuiEnv drives a model synchronously: commands that the test wants run
// are executed and their messages fed back.
type tuiEnv struct {
	t   *testing.T
	m   *model
	api *fakeTUI
}

func newTUI(t *testing.T, w, h int) *tuiEnv {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	api := &fakeTUI{}
	m := newModel(ctx, api, tuiOptions{color: true, now: func() time.Time { return fixedNow }})
	e := &tuiEnv{t: t, m: m, api: api}
	e.send(tea.WindowSizeMsg{Width: w, Height: h})
	e.run(m.fetch(tabStatus))
	return e
}

func (e *tuiEnv) send(msg tea.Msg) tea.Cmd {
	_, cmd := e.m.Update(msg)
	return cmd
}

// run executes cmd (batches included) and feeds the messages back.
func (e *tuiEnv) run(cmd tea.Cmd) {
	if cmd == nil {
		return
	}
	msg := cmd()
	switch msg := msg.(type) {
	case nil:
	case tea.BatchMsg:
		for _, c := range msg {
			e.run(c)
		}
	default:
		e.run(e.send(msg))
	}
}

func (e *tuiEnv) key(keys ...string) tea.Cmd {
	var last tea.Cmd
	for _, k := range keys {
		var msg tea.KeyMsg
		switch k {
		case "tab":
			msg = tea.KeyMsg{Type: tea.KeyTab}
		case "shift+tab":
			msg = tea.KeyMsg{Type: tea.KeyShiftTab}
		case "left":
			msg = tea.KeyMsg{Type: tea.KeyLeft}
		case "right":
			msg = tea.KeyMsg{Type: tea.KeyRight}
		case "up":
			msg = tea.KeyMsg{Type: tea.KeyUp}
		case "down":
			msg = tea.KeyMsg{Type: tea.KeyDown}
		case "enter":
			msg = tea.KeyMsg{Type: tea.KeyEnter}
		case "esc":
			msg = tea.KeyMsg{Type: tea.KeyEsc}
		case "space":
			msg = tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}}
		case "ctrl+c":
			msg = tea.KeyMsg{Type: tea.KeyCtrlC}
		default:
			msg = tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)}
		}
		last = e.send(msg)
	}
	return last
}

// press sends keys and runs the resulting command.
func (e *tuiEnv) press(keys ...string) {
	for _, k := range keys {
		e.run(e.key(k))
	}
}

// typeText types into the input line.
func (e *tuiEnv) typeText(s string) {
	for _, r := range s {
		e.send(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
}

func (e *tuiEnv) view() string { return e.m.View() }

// checkFits asserts the screen is at most w×h cells.
func (e *tuiEnv) checkFits(w, h int, what string) {
	e.t.Helper()
	lines := strings.Split(e.view(), "\n")
	if len(lines) > h {
		e.t.Errorf("%s: %d lines > %d", what, len(lines), h)
	}
	for i, l := range lines {
		if lw := lipgloss.Width(l); lw > w {
			e.t.Errorf("%s: line %d is %d cells > %d: %q", what, i, lw, w, l)
		}
	}
}

// TestTUI_Fits80x24 renders every tab, the help and the prompts at 80×24.
func TestTUI_Fits80x24(t *testing.T) {
	e := newTUI(t, 80, 24)
	e.api.stream = nil
	for i := range 50 {
		e.send(streamEventMsg{events.Record{Seq: uint64(i + 1), TS: "2026-10-23T11:00:00Z", Event: "bind_fail", Level: "medium", Profile: "app",
			ClientIP: "192.0.2.10", Account: strings.Repeat("a", 60), Data: map[string]any{"note": strings.Repeat("y", 100)}}})
	}
	for t2 := range numTabs {
		e.press(fmt.Sprint(int(t2) + 1))
		if e.m.tab != t2 {
			t.Fatalf("key %d: tab %v", t2+1, e.m.tab)
		}
		e.checkFits(80, 24, t2.String())
		if lines := strings.Split(e.view(), "\n"); len(lines) != 24 {
			t.Errorf("%s: %d lines, want the full 24", t2, len(lines))
		}
	}
	e.press("?")
	e.checkFits(80, 24, "help")
	e.press("esc", "8", "enter")
	e.checkFits(80, 24, "account")
	if lines := strings.Split(e.view(), "\n"); len(lines) != 24 || e.m.over == nil {
		t.Errorf("account screen: %d lines", len(lines))
	}
	e.press("esc", "4", "u")
	e.checkFits(80, 24, "confirm")
	e.press("n", "l")
	e.checkFits(80, 24, "input")
	// Smaller than 80×24 still renders without overflowing the width.
	e.send(tea.WindowSizeMsg{Width: 40, Height: 10})
	e.press("esc")
	for t2 := range numTabs {
		e.press(fmt.Sprint(int(t2) + 1))
		e.checkFits(40, 10, "small "+t2.String())
	}
}

// TestTUI_HelpListsEveryKey: ? shows all hot keys at 80×24.
func TestTUI_HelpListsEveryKey(t *testing.T) {
	e := newTUI(t, 80, 24)
	e.press("?")
	v := e.view()
	for _, k := range helpKeys() {
		h := k.Help()
		if !strings.Contains(v, h.Desc) || !strings.Contains(v, h.Key) {
			t.Errorf("help lacks %q %q", h.Key, h.Desc)
		}
	}
	for _, ks := range tabKeys {
		for _, k := range ks {
			if !strings.Contains(v, k.Help().Desc) {
				t.Errorf("help lacks tab key %q", k.Help().Desc)
			}
		}
	}
	for _, t2 := range tabNames {
		if !strings.Contains(v, t2) {
			t.Errorf("help lacks the %s section or tab", t2)
		}
	}
	// Keys do nothing while the help is shown; ? closes it.
	e.press("2", "?")
	if e.m.help || e.m.tab != tabStatus {
		t.Errorf("help %v tab %v", e.m.help, e.m.tab)
	}
}

func TestTUI_Navigation(t *testing.T) {
	e := newTUI(t, 80, 24)
	steps := []struct {
		key  string
		want tab
	}{
		{"tab", tabUpstreams}, {"right", tabProfiles}, {"shift+tab", tabUpstreams}, {"left", tabStatus},
		{"left", tabUsers}, {"left", tabConfig}, {"tab", tabUsers}, {"tab", tabStatus}, {"5", tabEvents}, {"7", tabConfig}, {"8", tabUsers}, {"9", tabUsers}, {"1", tabStatus},
	}
	for _, s := range steps {
		e.press(s.key)
		if e.m.tab != s.want {
			t.Fatalf("after %s: tab %v, want %v", s.key, e.m.tab, s.want)
		}
	}
	if !strings.Contains(e.view(), "[Status]") {
		t.Error("active tab not bracketed")
	}
	// Lists: the cursor stays inside the rows.
	e.press("4", "down", "down", "down")
	if e.m.cursor[tabLocks] != 1 || !strings.Contains(e.view(), "> account") {
		t.Errorf("locks cursor %d\n%s", e.m.cursor[tabLocks], e.view())
	}
	if v := e.view(); !strings.Contains(v, "reason: ticket 42") || !strings.Contains(v, "eighty columns") {
		t.Errorf("no detail of the selected lock:\n%s", e.view())
	}
	e.press("g")
	if e.m.cursor[tabLocks] != 0 {
		t.Error("g: top")
	}
	e.press("2", "down")
	if v := e.view(); !strings.Contains(v, "last error:") || !strings.Contains(v, "very long wait") {
		t.Errorf("no detail of the selected upstream:\n%s", e.view())
	}
	// The selected profile shows its subtrees, a filtered source marked.
	e.press("3")
	if v := e.view(); !strings.Contains(v, "sources: OU=Staff,DC=corp,DC=example; CN=Users,DC=corp,DC=example (filtered)") {
		t.Errorf("no sources of the selected profile:\n%s", v)
	}
	// Config scrolls.
	e.press("7", "down", "down")
	if e.m.offset[tabConfig] != 2 || strings.Contains(e.view(), "[server]") {
		t.Errorf("config offset %d", e.m.offset[tabConfig])
	}
	e.press("q")
	if !e.m.quitting || e.view() != "" {
		t.Error("q does not quit")
	}
}

// TestTUI_UnlockConfirm: u asks y/n; n sends nothing, y unlocks the
// selected lock.
func TestTUI_UnlockConfirm(t *testing.T) {
	e := newTUI(t, 80, 24)
	e.press("4", "down", "u")
	if e.m.confirm == nil || !strings.Contains(e.view(), "Unlock account jdoe? [y/n]") {
		t.Fatalf("no prompt:\n%s", e.view())
	}
	e.press("x") // other keys keep the prompt
	if e.m.confirm == nil {
		t.Fatal("prompt dismissed by an unrelated key")
	}
	e.press("n")
	if e.m.confirm != nil || len(e.api.callList()) != 0 && strings.Contains(strings.Join(e.api.callList(), ","), "unlock") {
		t.Fatalf("n: %v", e.api.callList())
	}
	e.press("u")
	e.press("esc")
	e.press("u", "y")
	calls := strings.Join(e.api.callList(), ",")
	if strings.Count(calls, "unlock") != 1 || !strings.Contains(calls, "unlock account jdoe") {
		t.Fatalf("calls %v", calls)
	}
	if !strings.Contains(e.view(), "unlocked account jdoe") {
		t.Errorf("no result line:\n%s", e.view())
	}
}

func TestTUI_LockInputAndActions(t *testing.T) {
	e := newTUI(t, 80, 24)
	// l on Locks: input, then confirmation.
	e.press("4", "l")
	if e.m.inKind != inputLock {
		t.Fatal("no input")
	}
	e.typeText("198.51.100.7 2h port scan")
	e.press("enter")
	if e.m.confirm == nil || !strings.Contains(e.m.confirm.prompt, "Lock ip 198.51.100.7 for 2h0m0s?") {
		t.Fatalf("prompt %+v", e.m.confirm)
	}
	e.press("y")
	// Esc cancels an input; a bad duration is an error, nothing sent.
	e.press("l")
	e.typeText("x")
	e.press("esc")
	e.press("l")
	e.typeText("jdoe soon")
	e.press("enter")
	if e.m.confirm != nil || !strings.Contains(e.view(), "! duration") {
		t.Errorf("bad duration:\n%s", e.view())
	}
	// Indicators: l locks the selected key.
	e.press("6", "l")
	e.press("enter", "y")
	// Status: d switches lockdown; R reloads (global).
	e.press("1", "d", "y", "R", "y")
	// Profiles: s sync and b learn the selected profile.
	e.press("3", "down", "s", "y", "b")
	e.press("enter", "y")
	want := []string{`lock ip 198.51.100.7 2h0m0s "port scan"`, `lock ip 203.0.113.5 1h0m0s "aldapctl: indicator"`, "lockdown true", "reload", "sync lab", "learn lab 24h0m0s"}
	calls := e.api.callList()
	got := []string{}
	for _, c := range calls {
		if !strings.HasPrefix(c, "stream") {
			got = append(got, c)
		}
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("calls\n%v\nwant\n%v", got, want)
	}
	if !e.m.status.Lockdown || !strings.Contains(e.m.tabBar(80), "LOCKDOWN") {
		t.Error("lockdown not shown after refresh")
	}
}

func TestParseLockInput(t *testing.T) {
	for _, tc := range []struct {
		in, target, key string
		d               time.Duration
		reason          string
		err             bool
	}{
		{in: "192.0.2.1", target: "ip", key: "192.0.2.1", d: time.Hour},
		{in: "jdoe 30m too many failures", target: "account", key: "jdoe", d: 30 * time.Minute, reason: "too many failures"},
		{in: "account 10.0.0.1 1h", target: "account", key: "10.0.0.1", d: time.Hour},
		{in: "ip jdoe", err: true},
		{in: "", err: true},
		{in: "jdoe -1h", err: true},
	} {
		target, key, d, reason, err := parseLockInput(tc.in)
		if (err != nil) != tc.err || (!tc.err && (target != tc.target || key != tc.key || d != tc.d || reason != tc.reason)) {
			t.Errorf("%q: %s %s %s %q %v", tc.in, target, key, d, reason, err)
		}
	}
}

func TestTUI_EventsFilterPauseSearch(t *testing.T) {
	e := newTUI(t, 80, 24)
	add := func(seq uint64, kind, profile, ip string) {
		e.send(streamEventMsg{events.Record{Seq: seq, TS: "2026-10-23T11:00:00Z", Event: kind, Level: "low", Profile: profile, ClientIP: ip}})
	}
	add(1, "bind_ok", "app", "192.0.2.1")
	add(2, "bind_fail", "app", "192.0.2.2")
	add(3, "search", "app", "192.0.2.3")
	add(2, "bind_fail", "app", "192.0.2.2") // repeated after a reconnect
	e.press("5")
	if !strings.Contains(e.view(), "Events 3/3  live") {
		t.Fatalf("view:\n%s", e.view())
	}
	e.press("f")
	e.typeText("type=bind_fail,bind_ok profile=app")
	e.press("enter")
	if v := e.view(); !strings.Contains(v, "Events 2/3") || strings.Contains(v, " search ") {
		t.Errorf("filter:\n%s", v)
	}
	e.press("/")
	e.typeText("192.0.2.2")
	e.press("enter")
	if v := e.view(); !strings.Contains(v, "Events 1/3") || !strings.Contains(v, "bind_fail") {
		t.Errorf("search:\n%s", v)
	}
	e.press("c")
	e.press("space")
	add(4, "lock", "app", "192.0.2.2")
	if v := e.view(); !strings.Contains(v, "PAUSED (+1 new)") || strings.Contains(v, " lock ") {
		t.Errorf("pause:\n%s", v)
	}
	e.press("p")
	if v := e.view(); !strings.Contains(v, "Events 4/4  live") {
		t.Errorf("resume:\n%s", v)
	}
	e.press("f")
	e.typeText("shade=red")
	e.press("enter")
	if !strings.Contains(e.view(), "! filter key") {
		t.Errorf("bad filter:\n%s", e.view())
	}
	// A broken stream is shown and cleared by the next event.
	e.send(streamStateMsg{err: errors.New("connection reset")})
	if !strings.Contains(e.view(), "disconnected: connection reset") {
		t.Error("stream state not shown")
	}
	add(5, "bind_ok", "app", "192.0.2.1")
	if strings.Contains(e.view(), "disconnected") {
		t.Error("stream state not cleared")
	}
	// The ring keeps the newest maxEvents.
	for i := range maxEvents + 10 {
		add(uint64(10+i), "search", "app", "192.0.2.9")
	}
	if len(e.m.evts) != maxEvents || e.m.evts[len(e.m.evts)-1].Seq != uint64(maxEvents+19) {
		t.Errorf("ring %d", len(e.m.evts))
	}
}

func TestTUI_StreamStartsFromBacklog(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	api := &fakeTUI{stream: []events.Record{{Seq: 401, Event: "bind_ok"}}}
	m := newModel(ctx, api, tuiOptions{})
	go m.runStream()
	msg := m.waitStream()()
	cancel()
	if ev, ok := msg.(streamEventMsg); !ok || ev.rec.Seq != 401 {
		t.Fatalf("msg %#v", msg)
	}
	if c := api.callList(); len(c) == 0 || c[0] != fmt.Sprintf("stream since=%d", 900-eventBacklog) {
		t.Errorf("calls %v", c)
	}
}

// TestTUI_ConfigEditValidateApply drives e (editor), v and a with confirmation.
func TestTUI_ConfigEditValidateApply(t *testing.T) {
	e := newTUI(t, 80, 24)
	var edited string
	e.m.edit = func(path string) tea.Cmd {
		edited = path
		return func() tea.Msg {
			if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
				return editorDoneMsg{fmt.Errorf("draft file %v: %w", fi, err)}
			}
			return editorDoneMsg{os.WriteFile(path, []byte("[server]\nlog_level = \"warn\"\n"), 0o600)}
		}
	}
	e.press("7", "v")
	if !strings.Contains(e.view(), "no draft") {
		t.Errorf("v without draft:\n%s", e.view())
	}
	e.press("e")
	if !e.m.draftDirty || !strings.Contains(e.view(), "DRAFT") || !strings.Contains(e.view(), `log_level = "warn"`) {
		t.Fatalf("draft:\n%s", e.view())
	}
	if _, err := os.Stat(edited); !os.IsNotExist(err) {
		t.Errorf("temporary file left: %v", err)
	}
	e.press("v")
	e.press("a")
	if e.m.confirm == nil {
		t.Fatal("apply without confirmation")
	}
	e.press("n")
	e.press("a", "y")
	calls := e.api.callList()
	want := []string{`put dry=true "[server]\nlog_level = \"warn\"\n"`, `put dry=false "[server]\nlog_level = \"warn\"\n"`}
	var got []string
	for _, c := range calls {
		if strings.HasPrefix(c, "put") {
			got = append(got, c)
		}
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("calls %v", got)
	}
	if e.m.draftDirty || !strings.Contains(e.view(), "backup /etc/aldap/aldap.toml.bak.1") {
		t.Errorf("after apply:\n%s", e.view())
	}
	// A failed validation shows the daemon's message; x discards the draft.
	e.press("e")
	e.api.putErr = errors.New("API: configuration invalid:\nupstream.ad.bind_password: is the masked placeholder")
	e.press("v")
	if v := e.view(); !strings.Contains(v, "! API: configuration invalid") {
		t.Errorf("validation error:\n%s", v)
	}
	e.press("x")
	if e.m.draftDirty {
		t.Error("x kept the draft")
	}
	// An editor failure keeps no draft and reports the error.
	e.m.edit = func(string) tea.Cmd { return func() tea.Msg { return editorDoneMsg{errors.New("exit status 1")} } }
	e.press("e")
	if e.m.draftDirty || !strings.Contains(e.view(), "! editor: exit status 1") {
		t.Errorf("editor failure:\n%s", e.view())
	}
}

func TestTUI_NoColor(t *testing.T) {
	s := newStyles(false)
	for name, st := range map[string]lipgloss.Style{"err": s.err, "ok": s.ok, "warn": s.warn, "header": s.header} {
		if _, ok := st.GetForeground().(lipgloss.NoColor); !ok {
			t.Errorf("%s has a color without color support", name)
		}
	}
	c := newStyles(true)
	for name, st := range map[string]lipgloss.Style{"err": c.err, "ok": c.ok, "warn": c.warn, "header": c.header} {
		ac, ok := st.GetForeground().(lipgloss.AdaptiveColor)
		if !ok {
			t.Errorf("%s: not adaptive", name)
			continue
		}
		// Only the 16 ANSI colors: no 256-color or true-color values.
		for _, v := range []string{ac.Light, ac.Dark} {
			var n int
			if _, err := fmt.Sscanf(v, "%d", &n); err != nil || n < 0 || n > 15 {
				t.Errorf("%s: color %q is not one of the 16 ANSI colors", name, v)
			}
		}
	}
	// Selection and the active tab read without any styling.
	e := newTUI(t, 80, 24)
	e.m.st = newStyles(false)
	e.press("4")
	if v := e.view(); !strings.Contains(v, "[Locks]") || !strings.Contains(v, "> ip") {
		t.Errorf("markers:\n%s", v)
	}
}

func TestTUI_CtrlCAlwaysQuits(t *testing.T) {
	e := newTUI(t, 80, 24)
	e.press("4", "u")
	if cmd := e.key("ctrl+c"); cmd == nil || !e.m.quitting {
		t.Error("ctrl+c during a prompt")
	}
}

func TestRunTUI_Interactive(t *testing.T) {
	f := newFakeAPI(t)
	var got tuiAPI
	var out strings.Builder
	a := &app{stdin: strings.NewReader(""), stdout: &out, stderr: &out, interactive: true, now: func() time.Time { return fixedNow },
		runTUI: func(_ context.Context, api tuiAPI, _ io.Writer) error { got = api; return nil }}
	if code := a.run(context.Background(), []string{"--url", f.srv.URL, "--token-file", tokenFile(t)}); code != 0 || got == nil {
		t.Errorf("tui: %d %s", code, out.String())
	}
}

// userCalls returns the recorded calls of the Users tab.
func (e *tuiEnv) userCalls() []string {
	var out []string
	for _, c := range e.api.callList() {
		for _, p := range []string{"user ", "block ", "unblock ", "link ", "totp-reset "} {
			if strings.HasPrefix(c, p) {
				out = append(out, c)
			}
		}
	}
	return out
}

// TestTUI_Users: the tab lists the accounts like `user list` and runs the
// actions of `aldapctl user` on the selected one, each after a y/n.
func TestTUI_Users(t *testing.T) {
	e := newTUI(t, 100, 30)
	e.press("8")
	v := e.view()
	for _, want := range []string{"[Users]", "ACCOUNT", "OWN PASSWORD", "LINK UNTIL", "> kate.king", "leo.lane", "disabled", "app,mail", "kate.king@corp.example"} {
		if !strings.Contains(v, want) {
			t.Errorf("list lacks %q:\n%s", want, v)
		}
	}
	const kate, leo = "000000000000000000000000000000aa", "000000000000000000000000000000bb"

	// enter: the account as `user show` prints it, in full.
	e.press("enter")
	v = e.view()
	for _, want := range []string{"Account kate.king", "CN=Kate King,OU=Office,OU=Departments and Branches,DC=corp,DC=example", kate, "own password  yes", "2FA           yes", "blocked here  no", "valid until", "created by ipc", "esc closes"} {
		if !strings.Contains(v, want) {
			t.Errorf("account screen lacks %q:\n%s", want, v)
		}
	}
	e.press("2", "down") // other keys do nothing while the screen is shown
	if e.m.over == nil || e.m.tab != tabUsers || e.m.cursor[tabUsers] != 0 {
		t.Fatal("the account screen was left by an unrelated key")
	}
	e.press("esc")
	if e.m.over != nil {
		t.Fatal("esc does not close the account screen")
	}

	// b: reason with an optional duration, then y/n.
	e.press("b")
	if e.m.inKind != inputBlock {
		t.Fatal("no input for the block")
	}
	e.press("enter")
	if e.m.confirm != nil || !strings.Contains(e.view(), "! a reason is required") {
		t.Fatalf("a block without a reason:\n%s", e.view())
	}
	e.press("b")
	e.typeText("24h left the company")
	e.press("enter")
	if e.m.confirm == nil || e.m.confirm.prompt != "Block kate.king in every profile until "+fmtTime(fixedNow.Add(24*time.Hour))+"?" {
		t.Fatalf("prompt %+v", e.m.confirm)
	}
	e.press("n")
	if len(e.userCalls()) != 1 { // only the user show above
		t.Fatalf("n sent a call: %v", e.userCalls())
	}
	e.press("b")
	e.typeText("left the company")
	e.press("enter", "y")
	if !strings.Contains(e.view(), "blocked kate.king") {
		t.Errorf("no result line:\n%s", e.view())
	}
	// u, t on an account that is not blocked / has no 2FA: nothing to do.
	e.press("u")
	if e.m.confirm != nil || !strings.Contains(e.view(), "! kate.king is not blocked here") {
		t.Errorf("unblock of an account that is not blocked:\n%s", e.view())
	}
	e.press("t", "y")
	if !strings.Contains(e.view(), "2FA of kate.king disconnected") {
		t.Errorf("no result line:\n%s", e.view())
	}

	// l: the code is on the screen once and nowhere after it is closed.
	e.press("l")
	if e.m.confirm == nil || !strings.Contains(e.m.confirm.prompt, "A link the account already has stops working.") {
		t.Fatalf("prompt %+v", e.m.confirm)
	}
	e.press("y")
	v = e.view()
	for _, want := range []string{"Link for setting the password of kate.king", tuiLinkCode, "for one use", "the code is not shown again",
		"https://password.example.org/set-password#" + tuiLinkCode} {
		if !strings.Contains(v, want) {
			t.Errorf("link screen lacks %q:\n%s", want, v)
		}
	}
	e.checkFits(100, 30, "link")
	e.press("esc")
	if strings.Contains(e.view(), tuiLinkCode) || strings.Contains(e.m.msg, tuiLinkCode) || e.m.over != nil {
		t.Fatalf("the code of the link stays after the screen is closed:\n%s", e.view())
	}

	// The second account: blocked, without 2FA.
	e.press("down", "b")
	if e.m.inKind != inputNone || !strings.Contains(e.view(), "! leo.lane is blocked here already") {
		t.Errorf("block of a blocked account:\n%s", e.view())
	}
	e.press("t")
	if e.m.confirm != nil || !strings.Contains(e.view(), "! leo.lane has no 2FA connected") {
		t.Errorf("2FA of an account without it:\n%s", e.view())
	}
	e.press("u")
	if e.m.confirm == nil || e.m.confirm.prompt != "Unblock leo.lane?" {
		t.Fatalf("prompt %+v", e.m.confirm)
	}
	e.press("y")

	want := []string{"user " + kate, `block ` + kate + ` "left the company" -`, "totp-reset " + kate, "link " + kate, "unblock " + leo}
	if got := e.userCalls(); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("calls\n%v\nwant\n%v", got, want)
	}
}

// TestTUI_UsersNotAvailable: without a store the tab says so.
func TestTUI_UsersNotAvailable(t *testing.T) {
	e := newTUI(t, 80, 24)
	e.api.usersErr = errors.New("aldapctl: not_vault: the daemon runs without own passwords")
	e.press("8")
	if v := e.view(); !strings.Contains(v, "accounts are not available: aldapctl: not_vault") || strings.Contains(v, "loading") {
		t.Fatalf("view:\n%s", v)
	}
	for _, k := range []string{"enter", "b", "u", "l", "t", "a"} {
		e.press(k)
		if e.m.confirm != nil || e.m.inKind != inputNone || e.m.over != nil || !strings.Contains(e.view(), "! no account selected") {
			t.Fatalf("%s without accounts:\n%s", k, e.view())
		}
	}
	e.checkFits(80, 24, "no accounts")
	// The list comes back with the store.
	e.api.usersErr = nil
	e.press("r")
	if !strings.Contains(e.view(), "> kate.king") {
		t.Fatalf("view after the list is back:\n%s", e.view())
	}
}

// appCalls returns the recorded calls of the passwords of applications.
func (e *tuiEnv) appCalls() []string {
	var out []string
	for _, c := range e.api.callList() {
		if strings.HasPrefix(c, "app-password") {
			out = append(out, c)
		}
	}
	return out
}

// TestTUI_AppPasswords: enter shows the passwords of applications of the
// account with the account; a asks for the profile of the one to revoke,
// or --all, and then y/n. An empty line, an unknown profile, esc and n
// revoke nothing.
func TestTUI_AppPasswords(t *testing.T) {
	e := newTUI(t, 80, 24)
	e.press("8", "enter")
	v := e.view()
	for _, want := range []string{"Account kate.king", "own password  yes", "app password  mail (Mail): generated, set " + fmtTime(fixedNow.Add(-48*time.Hour)),
		"last sign-in", fmtTime(fixedNow.Add(-time.Hour)), "app password  vpn: own, set " + fmtTime(fixedNow.Add(-24*time.Hour)) + ", not used yet", "no longer takes it"} {
		if !strings.Contains(v, want) {
			t.Errorf("account screen lacks %q:\n%s", want, v)
		}
	}
	e.checkFits(80, 24, "account with app passwords")
	e.press("esc")

	// a: the prompt names the account and its profiles; esc cancels.
	e.press("a")
	if e.m.inKind != inputAppPassword || !strings.Contains(e.m.input.Prompt, "kate.king") || !strings.Contains(e.m.input.Prompt, "(mail, vpn) or --all") || e.m.input.Value() != "" {
		t.Fatalf("input %v %q %q", e.m.inKind, e.m.input.Prompt, e.m.input.Value())
	}
	e.checkFits(80, 24, "app password input")
	e.press("esc")
	if e.m.inKind != inputNone || e.m.confirm != nil || e.m.msg != "canceled" {
		t.Fatalf("esc: %v %+v %q", e.m.inKind, e.m.confirm, e.m.msg)
	}
	for _, c := range []struct{ typed, err string }{
		{"", "! give a profile or --all"},
		{"wiki", `! kate.king has no password of the application "wiki"`},
		{"all", `! kate.king has no password of the application "all"`},
	} {
		e.press("a")
		e.typeText(c.typed)
		e.press("enter")
		if e.m.confirm != nil || e.m.inKind != inputNone || !strings.Contains(e.view(), c.err) {
			t.Fatalf("%q:\n%s", c.typed, e.view())
		}
	}

	// One profile: n cancels, y revokes.
	e.press("a")
	e.typeText("mail")
	e.press("enter")
	if e.m.confirm == nil || e.m.confirm.prompt != "Revoke the password of the application mail of kate.king?" {
		t.Fatalf("prompt %+v", e.m.confirm)
	}
	before := len(e.appCalls())
	e.press("n")
	if e.m.msg != "canceled" || len(e.appCalls()) != before {
		t.Fatalf("n: %q %v", e.m.msg, e.appCalls())
	}
	e.press("a")
	e.typeText("mail")
	e.press("enter", "y")
	if !strings.Contains(e.view(), "password of the application mail of kate.king revoked") {
		t.Errorf("no result line:\n%s", e.view())
	}

	// --all: the count of the answer.
	e.press("a")
	e.typeText("--all")
	e.press("enter")
	if e.m.confirm == nil || e.m.confirm.prompt != "Revoke the passwords of all applications of kate.king?" {
		t.Fatalf("prompt %+v", e.m.confirm)
	}
	e.press("y")
	if !strings.Contains(e.view(), "passwords of the applications of kate.king revoked: 2") {
		t.Errorf("no result line:\n%s", e.view())
	}

	// leo has none: a says so and asks nothing.
	e.press("down", "a")
	if e.m.inKind != inputNone || e.m.confirm != nil || !strings.Contains(e.view(), "! leo.lane has no passwords of applications") {
		t.Fatalf("an account without app passwords:\n%s", e.view())
	}
	e.press("enter")
	if !strings.Contains(e.view(), "app password  -") {
		t.Errorf("account screen without app passwords:\n%s", e.view())
	}
	e.press("esc", "up")

	const kate = tuiKate
	want := []string{"app-passwords " + kate, "app-passwords " + kate, "app-passwords " + kate, "app-passwords " + kate, "app-passwords " + kate, "app-passwords " + kate,
		"app-passwords " + kate, "app-password-revoke " + kate + " mail", "app-passwords " + kate, "app-passwords-revoke " + kate,
		"app-passwords 000000000000000000000000000000bb", "app-passwords 000000000000000000000000000000bb"}
	if got := e.appCalls(); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("calls\n%v\nwant\n%v", got, want)
	}

	// A single password is offered in the input line.
	e.api.mu.Lock()
	e.api.apps = map[string][]appPasswordView{kate: tuiAppPasswords(kate)[:1]}
	e.api.mu.Unlock()
	e.press("a")
	if e.m.inKind != inputAppPassword || e.m.input.Value() != "mail" {
		t.Fatalf("one password: %v %q", e.m.inKind, e.m.input.Value())
	}
	e.press("esc")

	// Passwords that cannot be read: the account is shown without them,
	// and a says why.
	e.api.mu.Lock()
	e.api.appsErr = errors.New("API: store is locked (store_locked, HTTP 503)")
	e.api.mu.Unlock()
	e.press("enter")
	if v := e.view(); e.m.over == nil || !strings.Contains(v, "Account kate.king") || !strings.Contains(v, "app password  not available: API: store is locked") {
		t.Fatalf("account screen without app passwords:\n%s", v)
	}
	e.press("esc", "a")
	if e.m.inKind != inputNone || !strings.Contains(e.view(), "! API: store is locked") {
		t.Fatalf("a without app passwords:\n%s", e.view())
	}
}

// TestTUI_UsersMatchCLI: the Users tab has every action of `aldapctl
// user` and the creation and change of users of the own directory
// (SPEC §29.3), and nothing else.
func TestTUI_UsersMatchCLI(t *testing.T) {
	// The list is the tab itself; the help names n and e, b and u, on one
	// line each.
	keys := map[string]string{"user show": "enter", "user block": "b u", "user unblock": "b u", "user link": "l L", "user link-revoke": "l L", "user totp-reset": "t",
		"user app-passwords": "enter", "user app-password-revoke": "a", "dir user add": "n e", "dir user set": "n e"}
	// The TUI catches up with these commands in Stage 36; docs/parity.md
	// lists them as gaps.
	later := map[string]bool{"user require-change": true}
	seen := map[string]bool{}
	for _, c := range commands {
		if (!strings.HasPrefix(c.name, "user ") || c.name == "user list") && c.name != "dir user add" && c.name != "dir user set" || later[c.name] {
			continue
		}
		k, ok := keys[c.name]
		if !ok {
			t.Errorf("the Users tab has no action for `aldapctl %s`", c.name)
		}
		seen[k] = true
	}
	for _, b := range tabKeys[tabUsers] {
		if !seen[b.Help().Key] {
			t.Errorf("the Users tab has the key %q without a command of `aldapctl user`", b.Help().Key)
		}
	}
	if len(tabKeys[tabUsers]) != len(seen) {
		t.Errorf("%d help lines for %d keys", len(tabKeys[tabUsers]), len(seen))
	}
}

func TestParseBlockInput(t *testing.T) {
	day := fixedNow.Add(24 * time.Hour)
	cases := []struct {
		in, reason string
		until      *time.Time
		bad        bool
	}{
		{in: "left the company", reason: "left the company"},
		{in: "24h left the company", reason: "left the company", until: &day},
		{in: "  ticket 42  ", reason: "ticket 42"},
		{in: "", bad: true},
		{in: "24h", bad: true},
		{in: "-1h reason", bad: true},
		{in: "0s reason", bad: true},
	}
	for _, c := range cases {
		reason, until, err := parseBlockInput(c.in, fixedNow)
		switch {
		case c.bad != (err != nil):
			t.Errorf("%q: err %v", c.in, err)
		case c.bad:
		case reason != c.reason || (until == nil) != (c.until == nil) || until != nil && !until.Equal(*c.until):
			t.Errorf("%q: %q %v", c.in, reason, until)
		}
	}
}
