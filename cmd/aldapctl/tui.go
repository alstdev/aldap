package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/cursor"
	"github.com/charmbracelet/bubbles/key"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

	"aldap/internal/directory"
	"aldap/internal/events"
)

// tuiAPI is what the TUI needs from the API (implemented by *client).
type tuiAPI interface {
	Status(ctx context.Context) (statusView, error)
	Store(ctx context.Context) (storeView, error)
	Upstreams(ctx context.Context) (map[string][]serverView, error)
	Profiles(ctx context.Context) ([]profileView, error)
	Locks(ctx context.Context) ([]lockView, error)
	Indicators(ctx context.Context) ([]indicatorView, error)
	ConfigGet(ctx context.Context) (string, error)
	ConfigPut(ctx context.Context, body string, dry bool) (applyResult, error)
	Lock(ctx context.Context, target, key string, d time.Duration, reason string) (lockView, error)
	Unlock(ctx context.Context, target, key string) error
	Lockdown(ctx context.Context, on bool) (bool, error)
	Reload(ctx context.Context) error
	Sync(ctx context.Context, profile string) error
	Learn(ctx context.Context, profile string, d time.Duration) (learnResult, error)
	Stream(ctx context.Context, since uint64, types []string, fn func(events.Record) error, onState func(error)) error
	Users(ctx context.Context) ([]userView, error)
	User(ctx context.Context, account string) (userView, error)
	Block(ctx context.Context, account, reason string, until *time.Time) (blockView, error)
	Unblock(ctx context.Context, account string) error
	UserLink(ctx context.Context, account string) (userLink, error)
	UserLinkRevoke(ctx context.Context, account string) error
	UserTOTPReset(ctx context.Context, account string) error
	// The passwords of applications of an account: enter shows them, a
	// revokes one or all of them.
	UserAppPasswords(ctx context.Context, account string) ([]appPasswordView, error)
	UserAppPasswordRevoke(ctx context.Context, account, profile string) error
	UserAppPasswordsRevoke(ctx context.Context, account string) (int, error)
	// The own directory (server.mode = standalone): n and e on the Users
	// tab.
	DirUserFind(ctx context.Context, account, dn string) (directory.User, error)
	DirUserFields(ctx context.Context) ([]string, error)
	DirUserAdd(ctx context.Context, body map[string]any) (directory.User, error)
	DirUserPatch(ctx context.Context, id string, body map[string]any) (directory.User, error)
	DirOUFind(ctx context.Context, ref string) (string, error)
}

const (
	// refreshEvery is the polling interval of the visible tab.
	refreshEvery = 3 * time.Second
	// callTimeout bounds one TUI action.
	callTimeout = 30 * time.Second
	// eventBacklog is how many buffered events the Events tab starts with.
	eventBacklog = 500
	// maxEvents bounds the events kept in memory (and held while paused).
	maxEvents = 2000
)

// Messages.
type (
	tickMsg    struct{}
	fetchedMsg struct {
		tab tab
		v   any
		err error
	}
	statusMsg struct {
		v   statusView
		err error
		// store is the state of the store; nil when it was not read.
		store *storeView
	}
	actionMsg struct {
		text  string
		err   error
		after func(m *model)
		// failed runs when err is set.
		failed  func(m *model)
		refresh bool
	}
	streamEventMsg struct{ rec events.Record }
	streamStateMsg struct {
		err   error
		final bool
	}
	editorDoneMsg struct{ err error }
)

// inputKind is what the input line collects.
type inputKind int

const (
	inputNone inputKind = iota
	inputLock
	inputLockIndicator
	inputLearn
	inputFilter
	inputSearch
	inputBlock
	inputAppPassword
)

// overlay is a screen shown over the visible tab until it is closed: the
// details of an account, or the code of a link, which is shown once.
type overlay struct {
	title string
	// rows are names and their values.
	rows [][2]string
	hint string
}

// pending is an action waiting for y/n.
type pending struct {
	prompt string
	run    tea.Cmd
}

// evFilter selects events by type, profile, IP and account.
type evFilter struct {
	types   map[string]bool
	profile string
	ip      string
	account string
}

func (f evFilter) String() string {
	var parts []string
	if len(f.types) > 0 {
		parts = append(parts, "type="+strings.Join(sortedKeys(f.types), ","))
	}
	for _, kv := range [][2]string{{"profile", f.profile}, {"ip", f.ip}, {"account", f.account}} {
		if kv[1] != "" {
			parts = append(parts, kv[0]+"="+kv[1])
		}
	}
	return strings.Join(parts, " ")
}

func (f evFilter) match(r events.Record) bool {
	if len(f.types) > 0 && !f.types[r.Event] {
		return false
	}
	if f.profile != "" && !strings.EqualFold(f.profile, r.Profile) {
		return false
	}
	if f.ip != "" && f.ip != r.ClientIP {
		return false
	}
	return f.account == "" || strings.EqualFold(f.account, r.Account)
}

// parseFilter reads "type=a,b profile=x ip=y account=z".
func parseFilter(s string) (evFilter, error) {
	var f evFilter
	for _, tok := range strings.Fields(s) {
		k, v, ok := strings.Cut(tok, "=")
		if !ok || v == "" {
			return evFilter{}, fmt.Errorf("filter %q: use type=a,b profile=x ip=y account=z", tok)
		}
		switch strings.ToLower(k) {
		case "type", "types":
			f.types = map[string]bool{}
			for _, t := range splitList(v) {
				f.types[t] = true
			}
		case "profile":
			f.profile = v
		case "ip":
			f.ip = v
		case "account":
			f.account = v
		default:
			return evFilter{}, fmt.Errorf("filter key %q: use type, profile, ip or account", k)
		}
	}
	return f, nil
}

// model is the Bubble Tea model of the TUI.
type model struct {
	ctx context.Context
	api tuiAPI
	st  styles
	now func() time.Time
	// edit opens a file in the editor and reports editorDoneMsg.
	edit func(path string) tea.Cmd

	width, height int
	tab           tab
	help          bool
	quitting      bool

	status     *statusView
	store      *storeView
	upstreams  map[string][]serverView
	profiles   []profileView
	locks      []lockView
	indicators []indicatorView
	users      []userView
	usersErr   string
	over       *overlay
	configText string
	configErr  string
	loaded     map[tab]bool

	cursor map[tab]int
	offset map[tab]int

	msg    string
	errMsg string

	confirm *pending
	input   textinput.Model
	inKind  inputKind

	stream     chan tea.Msg
	streamErr  string
	evts       []events.Record
	held       []events.Record
	paused     bool
	filter     evFilter
	search     string
	lastSeq    uint64
	draft      string
	draftDirty bool
	editPath   string
	// userEditing is the user open in the editor; userDraft the text of a
	// user the API refused, kept for the next n or e.
	userEditing *userEdit
	userDraft   *userEdit
	// appRevoke is the account whose password of an application the
	// input line of a asks for.
	appRevoke *appRevoke
}

// tuiOptions configures a model.
type tuiOptions struct {
	color bool
	now   func() time.Time
	edit  func(path string) tea.Cmd
}

func newModel(ctx context.Context, api tuiAPI, o tuiOptions) *model {
	if o.now == nil {
		o.now = time.Now
	}
	if o.edit == nil {
		o.edit = editorCmd
	}
	ti := textinput.New()
	ti.CharLimit = 512
	// A steady cursor: no blink timer running behind the prompts.
	ti.Cursor.SetMode(cursor.CursorStatic)
	return &model{ctx: ctx, api: api, st: newStyles(o.color), now: o.now, edit: o.edit, input: ti,
		width: 80, height: 24, loaded: map[tab]bool{}, cursor: map[tab]int{}, offset: map[tab]int{},
		stream: make(chan tea.Msg, 256)}
}

// runTUI runs the TUI until q or Ctrl+C.
func runTUI(ctx context.Context, api tuiAPI, out io.Writer) error {
	_, noColor := os.LookupEnv("NO_COLOR")
	m := newModel(ctx, api, tuiOptions{color: !noColor && os.Getenv("TERM") != "dumb"})
	p := tea.NewProgram(m, tea.WithAltScreen(), tea.WithContext(ctx), tea.WithOutput(out))
	_, err := p.Run()
	if errors.Is(err, tea.ErrProgramKilled) && ctx.Err() != nil {
		return nil //nolint:nilerr // Ctrl+C outside the TUI ends it normally
	}
	return err
}

// editorCmd opens path in $VISUAL / $EDITOR (vi, notepad on Windows).
func editorCmd(path string) tea.Cmd {
	ed := strings.TrimSpace(os.Getenv("VISUAL"))
	if ed == "" {
		ed = strings.TrimSpace(os.Getenv("EDITOR"))
	}
	if ed == "" {
		ed = "vi"
		if runtime.GOOS == "windows" {
			ed = "notepad"
		}
	}
	parts := strings.Fields(ed)
	c := exec.Command(parts[0], append(parts[1:], path)...) //nolint:gosec,noctx // the user's own editor, waited for by Bubble Tea
	return tea.ExecProcess(c, func(err error) tea.Msg { return editorDoneMsg{err} })
}

// Init starts the event stream and the first fetch.
func (m *model) Init() tea.Cmd {
	go m.runStream()
	return tea.Batch(m.fetch(tabStatus), m.waitStream(), tick())
}

func tick() tea.Cmd { return tea.Tick(refreshEvery, func(time.Time) tea.Msg { return tickMsg{} }) }

// runStream feeds the Events tab from /v1/events/stream.
func (m *model) runStream() {
	send := func(msg tea.Msg) bool {
		select {
		case m.stream <- msg:
			return true
		case <-m.ctx.Done():
			return false
		}
	}
	var since uint64
	ctx, cancel := context.WithTimeout(m.ctx, callTimeout)
	st, err := m.api.Status(ctx)
	cancel()
	if err == nil && st.EventsSeq > eventBacklog {
		since = st.EventsSeq - eventBacklog
	}
	err = m.api.Stream(m.ctx, since, nil, func(r events.Record) error {
		if !send(streamEventMsg{r}) {
			return m.ctx.Err()
		}
		return nil
	}, func(err error) {
		select {
		case m.stream <- streamStateMsg{err: err}:
		default:
		}
	})
	if err != nil && m.ctx.Err() == nil {
		send(streamStateMsg{err: err, final: true})
	}
}

func (m *model) waitStream() tea.Cmd {
	ch, ctx := m.stream, m.ctx
	return func() tea.Msg {
		select {
		case msg := <-ch:
			return msg
		case <-ctx.Done():
			return nil
		}
	}
}

// call runs f with a timeout for a command.
func (m *model) call(f func(ctx context.Context) error) error {
	ctx, cancel := context.WithTimeout(m.ctx, callTimeout)
	defer cancel()
	return f(ctx)
}

// fetch loads the data of a tab.
func (m *model) fetch(t tab) tea.Cmd {
	api := m.api
	if t == tabStatus {
		return func() tea.Msg {
			var st statusView
			err := m.call(func(ctx context.Context) error {
				var err error
				st, err = api.Status(ctx)
				return err
			})
			msg := statusMsg{v: st, err: err}
			if err == nil {
				// The store line is extra: the Status tab shows the rest
				// without it.
				_ = m.call(func(ctx context.Context) error { //nolint:errcheck // see above
					sv, err := api.Store(ctx)
					if err == nil {
						msg.store = &sv
					}
					return err
				})
			}
			return msg
		}
	}
	return func() tea.Msg {
		var v any
		err := m.call(func(ctx context.Context) error {
			var err error
			switch t {
			case tabUpstreams:
				v, err = api.Upstreams(ctx)
			case tabProfiles:
				v, err = api.Profiles(ctx)
			case tabLocks:
				v, err = api.Locks(ctx)
			case tabIndicators:
				v, err = api.Indicators(ctx)
			case tabConfig:
				v, err = api.ConfigGet(ctx)
			case tabUsers:
				v, err = api.Users(ctx)
			case tabStatus, tabEvents, numTabs:
			}
			return err
		})
		return fetchedMsg{t, v, err}
	}
}

// refreshCmd reloads the status line and the visible tab.
func (m *model) refreshCmd(withConfig bool) tea.Cmd {
	cmds := []tea.Cmd{m.fetch(tabStatus)}
	switch m.tab {
	case tabStatus, tabEvents, numTabs:
	case tabConfig:
		if withConfig {
			cmds = append(cmds, m.fetch(tabConfig))
		}
	default:
		cmds = append(cmds, m.fetch(m.tab))
	}
	return tea.Batch(cmds...)
}

// action runs f and reports its result line.
func (m *model) action(f func(ctx context.Context) (string, error)) tea.Cmd {
	return func() tea.Msg {
		var text string
		err := m.call(func(ctx context.Context) error {
			var err error
			text, err = f(ctx)
			return err
		})
		return actionMsg{text: text, err: err, refresh: true}
	}
}

// ask shows a y/n prompt for run.
func (m *model) ask(prompt string, run tea.Cmd) {
	m.confirm = &pending{prompt: prompt, run: run}
	m.msg, m.errMsg = "", ""
}

func (m *model) startInput(kind inputKind, prompt, value string) tea.Cmd {
	m.inKind = kind
	m.input.Prompt = prompt
	m.input.SetValue(value)
	m.input.CursorEnd()
	m.msg, m.errMsg = "", ""
	return m.input.Focus()
}

func (m *model) setErr(err error) {
	m.msg = ""
	m.errMsg = firstLine(err.Error())
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i] + " …"
	}
	return s
}

// Update handles one message.
func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil
	case tickMsg:
		return m, tea.Batch(m.refreshCmd(false), tick())
	case statusMsg:
		if msg.err != nil {
			m.setErr(msg.err)
		} else {
			v := msg.v
			m.status, m.store = &v, msg.store
		}
		return m, nil
	case fetchedMsg:
		m.applyFetched(msg)
		return m, nil
	case actionMsg:
		if msg.err != nil {
			m.setErr(msg.err)
			if msg.failed != nil {
				msg.failed(m)
			}
		} else {
			m.msg, m.errMsg = msg.text, ""
			if msg.after != nil {
				msg.after(m)
			}
		}
		if msg.refresh {
			return m, m.refreshCmd(true)
		}
		return m, nil
	case streamEventMsg:
		m.addEvent(msg.rec)
		return m, m.waitStream()
	case streamStateMsg:
		if msg.err != nil {
			m.streamErr = firstLine(msg.err.Error())
		}
		if msg.final {
			return m, nil
		}
		return m, m.waitStream()
	case editorDoneMsg:
		return m, m.editorDone(msg.err)
	case userLoadedMsg:
		return m, m.userLoaded(msg)
	case appPasswordsMsg:
		return m, m.appPasswordsLoaded(msg)
	case tea.KeyMsg:
		return m, m.key(msg)
	}
	if m.inKind != inputNone {
		var cmd tea.Cmd
		m.input, cmd = m.input.Update(msg)
		return m, cmd
	}
	return m, nil
}

func (m *model) applyFetched(msg fetchedMsg) {
	if msg.err != nil {
		switch msg.tab {
		case tabConfig:
			m.configErr = msg.err.Error()
		case tabUsers:
			// The list is not available (no store, or it is locked): the
			// tab says so instead of waiting.
			m.users, m.usersErr, m.loaded[tabUsers] = nil, firstLine(msg.err.Error()), true
			m.clampCursor(tabUsers)
		default:
		}
		m.setErr(msg.err)
		return
	}
	m.loaded[msg.tab] = true
	switch v := msg.v.(type) {
	case map[string][]serverView:
		m.upstreams = v
	case []profileView:
		m.profiles = v
	case []lockView:
		m.locks = v
	case []indicatorView:
		m.indicators = v
	case []userView:
		m.users, m.usersErr = v, ""
	case string:
		m.configText = v
	}
	if msg.tab != tabConfig {
		m.clampCursor(msg.tab)
	}
}

// addEvent keeps a streamed event; a reconnect never repeats one.
func (m *model) addEvent(r events.Record) {
	if r.Seq <= m.lastSeq {
		return
	}
	m.lastSeq = r.Seq
	m.streamErr = ""
	if m.paused {
		m.held = appendBounded(m.held, r)
		return
	}
	m.evts = appendBounded(m.evts, r)
}

func appendBounded(list []events.Record, r events.Record) []events.Record {
	list = append(list, r)
	if len(list) > maxEvents {
		list = append(list[:0:0], list[len(list)-maxEvents:]...)
	}
	return list
}

// key handles a key press: confirmation first, then input, help, globals
// and the keys of the visible tab.
func (m *model) key(k tea.KeyMsg) tea.Cmd {
	if k.Type == tea.KeyCtrlC {
		m.quitting = true
		return tea.Quit
	}
	switch {
	case m.confirm != nil:
		return m.confirmKey(k)
	case m.inKind != inputNone:
		return m.inputKey(k)
	case m.help:
		if key.Matches(k, keyHelp, keyQuit, keyCancel) {
			m.help = false
		}
		return nil
	case m.over != nil:
		// Closing forgets the text: the code of a link is not kept.
		if key.Matches(k, keyCancel, keySubmit, keyQuit) {
			m.over = nil
			m.msg = ""
		}
		return nil
	}
	if cmd, ok := m.globalKey(k); ok {
		return cmd
	}
	if m.moveKey(k) {
		return nil
	}
	return m.tabKey(k)
}

// confirmKey answers a y/n prompt; other keys keep it.
func (m *model) confirmKey(k tea.KeyMsg) tea.Cmd {
	switch {
	case key.Matches(k, keyYes):
		run := m.confirm.run
		m.confirm = nil
		m.msg = "working…"
		return run
	case key.Matches(k, keyNo):
		m.confirm = nil
		m.msg = "canceled"
	}
	return nil
}

// inputKey feeds the input line; enter submits, esc cancels.
func (m *model) inputKey(k tea.KeyMsg) tea.Cmd {
	switch {
	case key.Matches(k, keySubmit):
		kind, val := m.inKind, strings.TrimSpace(m.input.Value())
		m.inKind = inputNone
		m.input.Blur()
		return m.submit(kind, val)
	case key.Matches(k, keyCancel):
		m.inKind = inputNone
		m.input.Blur()
		m.msg = "canceled"
		return nil
	}
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(k)
	return cmd
}

// globalKey handles quit, help, tabs, refresh and reload.
func (m *model) globalKey(k tea.KeyMsg) (tea.Cmd, bool) {
	switch {
	case key.Matches(k, keyQuit):
		m.quitting = true
		return tea.Quit, true
	case key.Matches(k, keyHelp):
		m.help = true
		return nil, true
	case key.Matches(k, keyNext):
		return m.switchTab((m.tab + 1) % numTabs), true
	case key.Matches(k, keyPrev):
		return m.switchTab((m.tab + numTabs - 1) % numTabs), true
	case key.Matches(k, keyJump):
		return m.switchTab(tab(k.Runes[0] - '1')), true
	case key.Matches(k, keyRefresh):
		m.msg = "refreshing…"
		return m.refreshCmd(true), true
	case key.Matches(k, keyReload):
		m.ask("Reload the configuration?", m.action(func(ctx context.Context) (string, error) {
			return "configuration reloaded", m.api.Reload(ctx)
		}))
		return nil, true
	}
	return nil, false
}

// moveKey handles the selection and scroll keys.
func (m *model) moveKey(k tea.KeyMsg) bool {
	switch {
	case key.Matches(k, keyUp):
		m.move(-1)
	case key.Matches(k, keyDown):
		m.move(1)
	case key.Matches(k, keyPgUp):
		m.move(-m.pageSize())
	case key.Matches(k, keyPgDown):
		m.move(m.pageSize())
	case key.Matches(k, keyTop):
		m.move(-1 << 30)
	case key.Matches(k, keyBottom):
		m.move(1 << 30)
	default:
		return false
	}
	return true
}

func (m *model) switchTab(t tab) tea.Cmd {
	if t < 0 || t >= numTabs {
		return nil
	}
	m.tab = t
	switch t {
	case tabStatus, tabEvents, numTabs:
		return nil
	case tabConfig:
		if m.loaded[tabConfig] {
			return nil
		}
	default:
	}
	return m.fetch(t)
}

// tabKey handles the keys of the visible tab.
func (m *model) tabKey(k tea.KeyMsg) tea.Cmd {
	switch m.tab {
	case tabStatus:
		if key.Matches(k, keyLockdown) {
			on := m.status == nil || !m.status.Lockdown
			m.ask("Switch lockdown "+yesNo(on, "on", "off")+"?", m.action(func(ctx context.Context) (string, error) {
				got, err := m.api.Lockdown(ctx, on)
				return "lockdown " + yesNo(got, "on", "off"), err
			}))
		}
	case tabProfiles:
		return m.profilesKey(k)
	case tabLocks:
		return m.locksKey(k)
	case tabEvents:
		return m.eventsKey(k)
	case tabIndicators:
		if key.Matches(k, keyLockInd) {
			if len(m.indicators) == 0 {
				m.errMsg = "no indicator selected"
				return nil
			}
			return m.startInput(inputLockIndicator, "lock "+m.indicators[m.cursor[tabIndicators]].Key+" for: ", "1h")
		}
	case tabConfig:
		return m.configKey(k)
	case tabUsers:
		return m.usersKey(k)
	case tabUpstreams, numTabs:
	}
	return nil
}

// usersKey handles the Users tab: the actions of `aldapctl user` on the
// selected account. The account is named to the API by its key, so two
// accounts with one name are never confused.
func (m *model) usersKey(k tea.KeyMsg) tea.Cmd {
	if key.Matches(k, keyUserNew) {
		return m.loadUser(true)
	}
	if !key.Matches(k, keyUserShow, keyUserEdit, keyUserBlock, keyUserUnblock, keyUserLink, keyUserRevoke, keyUserTOTP, keyUserAppPassword) {
		return nil
	}
	if len(m.users) == 0 {
		m.msg, m.errMsg = "", "no account selected"
		return nil
	}
	if key.Matches(k, keyUserEdit) {
		return m.loadUser(false)
	}
	u := m.users[m.cursor[tabUsers]]
	api := m.api
	switch {
	case key.Matches(k, keyUserShow):
		return func() tea.Msg {
			var v userView
			var apps []appPasswordView
			var appsErr error
			err := m.call(func(ctx context.Context) error {
				var err error
				if v, err = api.User(ctx, u.Key); err != nil {
					return err
				}
				// The account is shown without its passwords of
				// applications when they cannot be read.
				apps, appsErr = api.UserAppPasswords(ctx, u.Key)
				return nil
			})
			return actionMsg{err: err, after: func(m *model) { m.over = userOverlay(v, apps, appsErr) }}
		}
	case key.Matches(k, keyUserAppPassword):
		return m.loadAppPasswords(u)
	case key.Matches(k, keyUserBlock):
		if u.Blocked {
			m.msg, m.errMsg = "", u.Account+" is blocked here already"
			return nil
		}
		return m.startInput(inputBlock, "block "+u.Account+" - [duration] reason: ", "")
	case key.Matches(k, keyUserUnblock):
		if !u.Blocked {
			m.msg, m.errMsg = "", u.Account+" is not blocked here"
			return nil
		}
		m.ask("Unblock "+u.Account+"?", m.action(func(ctx context.Context) (string, error) {
			return "unblocked " + u.Account, api.Unblock(ctx, u.Key)
		}))
	case key.Matches(k, keyUserLink):
		m.ask("Create a link for setting the password of "+u.Account+"? A link the account already has stops working.", func() tea.Msg {
			var l userLink
			err := m.call(func(ctx context.Context) error {
				var err error
				l, err = api.UserLink(ctx, u.Key)
				return err
			})
			return actionMsg{text: "link created; the code is not shown again", err: err, refresh: true, after: func(m *model) { m.over = linkOverlay(l) }}
		})
	case key.Matches(k, keyUserRevoke):
		if u.Link == nil {
			m.msg, m.errMsg = "", u.Account+" has no valid link"
			return nil
		}
		m.ask("Revoke the link code of "+u.Account+"?", m.action(func(ctx context.Context) (string, error) {
			return "link code of " + u.Account + " revoked", api.UserLinkRevoke(ctx, u.Key)
		}))
	default:
		if !u.TOTP {
			m.msg, m.errMsg = "", u.Account+" has no 2FA connected"
			return nil
		}
		m.ask("Disconnect the 2FA of "+u.Account+"?", m.action(func(ctx context.Context) (string, error) {
			return "2FA of " + u.Account + " disconnected", api.UserTOTPReset(ctx, u.Key)
		}))
	}
	return nil
}

// userOverlay shows an account as `aldapctl user show` prints it, with
// its passwords of applications (`aldapctl user app-passwords`).
func userOverlay(u userView, apps []appPasswordView, appsErr error) *overlay {
	return &overlay{title: "Account " + u.Account, rows: append(userRows(u), appPasswordRows(apps, appsErr)...), hint: "esc closes"}
}

// linkOverlay shows the code of a new link. It is kept nowhere else: not
// in the status line, not in a file; closing the screen forgets it.
func linkOverlay(l userLink) *overlay {
	o := &overlay{title: "Link for setting the password of " + l.Account, hint: "esc closes; the code is not shown again",
		rows: [][2]string{{"code", l.Code}, {"valid until", fmtTime(l.Expires) + ", for one use"}}}
	if l.URL != "" {
		o.rows = append(o.rows, [2]string{"link", l.URL})
	}
	return o
}

// appPasswordRows are the lines of the passwords of applications on the
// account screen, one each.
func appPasswordRows(list []appPasswordView, err error) [][2]string {
	const name = "app password"
	switch {
	case err != nil:
		return [][2]string{{name, "not available: " + firstLine(err.Error())}}
	case len(list) == 0:
		return [][2]string{{name, "-"}}
	}
	rows := make([][2]string, 0, len(list))
	for _, p := range list {
		rows = append(rows, [2]string{name, appPasswordLine(p)})
	}
	return rows
}

// appPasswordLine tells of one password of an application: which one, how
// and when it was set and last used; never the password.
func appPasswordLine(p appPasswordView) string {
	s := p.Profile
	if p.Title != "" && p.Title != p.Profile {
		s += " (" + p.Title + ")"
	}
	s += ": " + p.Kind + ", set " + fmtTime(p.Set)
	if p.Last == nil {
		s += ", not used yet"
	} else {
		s += ", last sign-in " + fmtTime(*p.Last)
	}
	if p.Unused {
		s += "; the application no longer takes it"
	}
	return s
}

// appRevoke is the account whose password of an application the input
// line of a names, with the profiles it has passwords for.
type appRevoke struct {
	u        userView
	profiles []string
}

// appPasswordsMsg carries the passwords of applications of an account,
// read before a asks which one to revoke.
type appPasswordsMsg struct {
	u    userView
	list []appPasswordView
	err  error
}

// loadAppPasswords reads the passwords of applications of u for a.
func (m *model) loadAppPasswords(u userView) tea.Cmd {
	api := m.api
	return func() tea.Msg {
		msg := appPasswordsMsg{u: u}
		msg.err = m.call(func(ctx context.Context) error {
			var err error
			msg.list, err = api.UserAppPasswords(ctx, u.Key)
			return err
		})
		return msg
	}
}

// appPasswordsLoaded asks for the profile of the password to revoke, or
// --all, as `aldapctl user app-password-revoke` takes them; an account
// without such passwords says so and sends nothing.
func (m *model) appPasswordsLoaded(msg appPasswordsMsg) tea.Cmd {
	if msg.err != nil {
		m.setErr(msg.err)
		return nil
	}
	if len(msg.list) == 0 {
		m.msg, m.errMsg = "", msg.u.Account+" has no passwords of applications"
		return nil
	}
	r := &appRevoke{u: msg.u}
	for _, p := range msg.list {
		r.profiles = append(r.profiles, p.Profile)
	}
	m.appRevoke = r
	value := ""
	if len(r.profiles) == 1 {
		value = r.profiles[0]
	}
	return m.startInput(inputAppPassword, "revoke app password of "+msg.u.Account+" - profile ("+fit(strings.Join(r.profiles, ", "), 30)+") or --all: ", value)
}

// submitAppPassword asks y/n for the revocation the input line names: a
// profile the account has a password for, or --all. An empty line is
// refused, so it never revokes every password.
func (m *model) submitAppPassword(val string) {
	r := m.appRevoke
	m.appRevoke = nil
	if r == nil {
		return
	}
	u, api := r.u, m.api
	switch {
	case val == "":
		m.setErr(errors.New("give a profile or --all"))
	case val == "--all":
		m.ask("Revoke the passwords of all applications of "+u.Account+"?", m.action(func(ctx context.Context) (string, error) {
			n, err := api.UserAppPasswordsRevoke(ctx, u.Key)
			return fmt.Sprintf("passwords of the applications of %s revoked: %d", u.Account, n), err
		}))
	case !slices.Contains(r.profiles, val):
		m.setErr(fmt.Errorf("%s has no password of the application %q", u.Account, val))
	default:
		m.ask("Revoke the password of the application "+val+" of "+u.Account+"?", m.action(func(ctx context.Context) (string, error) {
			return "password of the application " + val + " of " + u.Account + " revoked", api.UserAppPasswordRevoke(ctx, u.Key, val)
		}))
	}
}

// parseBlockInput reads "[duration] reason…": a first word that is a
// duration ends the block after it; the reason is required, as with
// `aldapctl user block --reason`.
func parseBlockInput(v string, now time.Time) (reason string, until *time.Time, err error) {
	words := strings.Fields(v)
	if len(words) > 0 {
		if d, perr := time.ParseDuration(words[0]); perr == nil {
			if d <= 0 {
				return "", nil, fmt.Errorf("duration %q: want a positive duration such as 24h", words[0])
			}
			u := now.Add(d).UTC()
			until, words = &u, words[1:]
		}
	}
	if len(words) == 0 {
		return "", nil, errors.New("a reason is required")
	}
	return strings.Join(words, " "), until, nil
}

func (m *model) profilesKey(k tea.KeyMsg) tea.Cmd {
	if !key.Matches(k, keySync, keyLearn) {
		return nil
	}
	p, ok := m.selectedProfile()
	switch {
	case !ok:
		m.errMsg = "no profile selected"
	case key.Matches(k, keySync):
		m.ask("Force a replica sync of profile "+p+"?", m.action(func(ctx context.Context) (string, error) {
			return "sync of " + p + " started", m.api.Sync(ctx, p)
		}))
	default:
		return m.startInput(inputLearn, "learn "+p+" for: ", "24h")
	}
	return nil
}

func (m *model) locksKey(k tea.KeyMsg) tea.Cmd {
	switch {
	case key.Matches(k, keyUnlock):
		if len(m.locks) == 0 {
			m.errMsg = "no lock selected"
			return nil
		}
		l := m.locks[m.cursor[tabLocks]]
		m.ask(fmt.Sprintf("Unlock %s %s?", l.Target, l.Key), m.action(func(ctx context.Context) (string, error) {
			return fmt.Sprintf("unlocked %s %s", l.Target, l.Key), m.api.Unlock(ctx, l.Target, l.Key)
		}))
	case key.Matches(k, keyLock):
		return m.startInput(inputLock, "lock <ip|account> [duration] [reason]: ", "")
	}
	return nil
}

func (m *model) eventsKey(k tea.KeyMsg) tea.Cmd {
	switch {
	case key.Matches(k, keyPause):
		m.paused = !m.paused
		if !m.paused {
			for _, r := range m.held {
				m.evts = appendBounded(m.evts, r)
			}
			m.held = nil
		}
	case key.Matches(k, keyFilter):
		return m.startInput(inputFilter, "filter: ", m.filter.String())
	case key.Matches(k, keySearch):
		return m.startInput(inputSearch, "search: ", m.search)
	case key.Matches(k, keyClear):
		m.filter, m.search = evFilter{}, ""
		m.offset[tabEvents] = 0
		m.msg = "filter and search cleared"
	}
	return nil
}

func (m *model) selectedProfile() (string, bool) {
	if len(m.profiles) == 0 {
		return "", false
	}
	return m.profiles[m.cursor[tabProfiles]].Name, true
}

// submit acts on a finished input line.
func (m *model) submit(kind inputKind, val string) tea.Cmd {
	switch kind {
	case inputLock:
		target, k, d, reason, err := parseLockInput(val)
		if err != nil {
			m.setErr(err)
			return nil
		}
		m.askLock(target, k, d, reason)
	case inputLockIndicator:
		d, err := parsePositive(val)
		if err != nil {
			m.setErr(err)
			return nil
		}
		in := m.indicators[m.cursor[tabIndicators]]
		m.askLock(in.Target, in.Key, d, "aldapctl: indicator")
	case inputLearn:
		d, err := parsePositive(val)
		if err != nil {
			m.setErr(err)
			return nil
		}
		p, ok := m.selectedProfile()
		if !ok {
			return nil
		}
		m.ask(fmt.Sprintf("Restart baseline learning for %s (process-wide)?", d), m.action(func(ctx context.Context) (string, error) {
			res, err := m.api.Learn(ctx, p, d)
			return "learning until " + fmtTime(res.Until), err
		}))
	case inputFilter:
		f, err := parseFilter(val)
		if err != nil {
			m.setErr(err)
			return nil
		}
		m.filter = f
		m.offset[tabEvents] = 0
	case inputSearch:
		m.search = val
		m.offset[tabEvents] = 0
	case inputBlock:
		reason, until, err := parseBlockInput(val, m.now())
		if err != nil {
			m.setErr(err)
			return nil
		}
		if len(m.users) == 0 {
			return nil
		}
		u := m.users[m.cursor[tabUsers]]
		what := "Block " + u.Account + " in every profile"
		if until != nil {
			what += " until " + fmtTime(*until)
		}
		m.ask(what+"?", m.action(func(ctx context.Context) (string, error) {
			b, err := m.api.Block(ctx, u.Key, reason, until)
			if err != nil || b.Until == nil {
				return "blocked " + u.Account, err
			}
			return "blocked " + u.Account + " until " + fmtTime(*b.Until), nil
		}))
	case inputAppPassword:
		m.submitAppPassword(val)
	case inputNone:
	}
	return nil
}

func (m *model) askLock(target, k string, d time.Duration, reason string) {
	m.ask(fmt.Sprintf("Lock %s %s for %s?", target, k, d), m.action(func(ctx context.Context) (string, error) {
		l, err := m.api.Lock(ctx, target, k, d, reason)
		return fmt.Sprintf("locked %s %s until %s", l.Target, l.Key, fmtTime(l.Until)), err
	}))
}

func parsePositive(v string) (time.Duration, error) {
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("duration %q: want a positive duration such as 30m or 2h", v)
	}
	return d, nil
}

// parseLockInput reads "<ip|account> [duration] [reason…]" (default 1h);
// a leading "ip" or "account" word forces the target.
func parseLockInput(v string) (target, k string, d time.Duration, reason string, err error) {
	f := strings.Fields(v)
	forced := ""
	if len(f) > 1 && (f[0] == "ip" || f[0] == "account") {
		forced, f = f[0], f[1:]
	}
	if len(f) == 0 {
		return "", "", 0, "", errors.New("lock: give an IP address or an account")
	}
	k, d = f[0], time.Hour
	if len(f) > 1 {
		if d, err = parsePositive(f[1]); err != nil {
			return "", "", 0, "", err
		}
		reason = strings.Join(f[2:], " ")
	}
	target = targetOf(k, forced == "account")
	if forced == "ip" {
		if _, perr := netip.ParseAddr(k); perr != nil {
			return "", "", 0, "", fmt.Errorf("lock: %q is not an IP address", k)
		}
		target = "ip"
	}
	return target, k, d, reason, nil
}

// configKey handles e, v, a and x on the Config tab.
func (m *model) configKey(k tea.KeyMsg) tea.Cmd {
	switch {
	case key.Matches(k, keyEdit):
		text := m.configText
		if m.draftDirty {
			text = m.draft
		}
		if text == "" {
			m.errMsg = "the configuration is not loaded yet (r refreshes)"
			return nil
		}
		f, err := os.CreateTemp("", "aldap-config-*.toml")
		if err != nil {
			m.setErr(err)
			return nil
		}
		_, werr := f.WriteString(text)
		if err := errors.Join(werr, f.Close()); err != nil {
			_ = os.Remove(f.Name()) //nolint:errcheck // cleanup
			m.setErr(err)
			return nil
		}
		m.editPath = f.Name()
		return m.edit(f.Name())
	case key.Matches(k, keyValidate):
		if !m.draftDirty {
			m.errMsg = "no draft: e opens the configuration in $EDITOR"
			return nil
		}
		body := m.draft
		return func() tea.Msg {
			err := m.call(func(ctx context.Context) error {
				_, err := m.api.ConfigPut(ctx, body, true)
				return err
			})
			return actionMsg{text: "the draft is valid", err: err, after: func(m *model) { m.configErr = "" }}
		}
	case key.Matches(k, keyApply):
		if !m.draftDirty {
			m.errMsg = "no draft: e opens the configuration in $EDITOR"
			return nil
		}
		body := m.draft
		m.ask("Apply the draft and reload?", func() tea.Msg {
			var res applyResult
			err := m.call(func(ctx context.Context) error {
				var err error
				res, err = m.api.ConfigPut(ctx, body, false)
				return err
			})
			text := "applied and reloaded"
			if res.Backup != "" {
				text += "; backup " + res.Backup
			}
			return actionMsg{text: text, err: err, refresh: err == nil, after: func(m *model) {
				m.draft, m.draftDirty, m.configErr = "", false, ""
			}}
		})
	case key.Matches(k, keyDiscard):
		if m.draftDirty {
			m.draft, m.draftDirty, m.configErr = "", false, ""
			m.msg = "draft discarded"
		}
	}
	return nil
}

// editorDone reads the edited file back and removes it.
func (m *model) editorDone(err error) tea.Cmd {
	if ue := m.userEditing; ue != nil {
		m.userEditing = nil
		return m.userEdited(ue, err)
	}
	m.configEdited(err)
	return nil
}

// configEdited keeps the edited configuration as the draft.
func (m *model) configEdited(err error) {
	path := m.editPath
	m.editPath = ""
	if path == "" {
		return
	}
	b, rerr := os.ReadFile(path)
	_ = os.Remove(path) //nolint:errcheck // temporary file
	if err == nil {
		err = rerr
	}
	if err != nil {
		m.setErr(fmt.Errorf("editor: %w", err))
		return
	}
	text := string(b)
	if text == m.configText {
		m.draft, m.draftDirty = "", false
		m.msg = "no changes"
		return
	}
	m.draft, m.draftDirty, m.configErr = text, true, ""
	m.msg = "draft saved: v validates, a applies, x discards"
}

// rowsOf counts the selectable rows of a tab.
func (m *model) rowsOf(t tab) int {
	switch t {
	case tabUpstreams:
		n := 0
		for _, l := range m.upstreams {
			n += len(l)
		}
		return n
	case tabProfiles:
		return len(m.profiles)
	case tabLocks:
		return len(m.locks)
	case tabIndicators:
		return len(m.indicators)
	case tabUsers:
		return len(m.users)
	case tabStatus, tabEvents, tabConfig, numTabs:
	}
	return 0
}

func (m *model) clampCursor(t tab) {
	n := m.rowsOf(t)
	c := m.cursor[t]
	if c >= n {
		c = n - 1
	}
	m.cursor[t] = max(c, 0)
}

func (m *model) pageSize() int { return max(m.bodyHeight()-2, 1) }

// move moves the selection or scrolls the visible tab.
func (m *model) move(delta int) {
	switch m.tab {
	case tabEvents:
		// The offset counts lines from the newest event (0 = follow).
		n := len(m.filteredEvents())
		m.offset[tabEvents] = clamp(m.offset[tabEvents]-delta, max(n-1, 0))
	case tabConfig, tabStatus:
		n := len(m.scrollLines())
		m.offset[m.tab] = clamp(m.offset[m.tab]+delta, max(n-1, 0))
	default:
		m.cursor[m.tab] = clamp(m.cursor[m.tab]+delta, max(m.rowsOf(m.tab)-1, 0))
	}
}

// clamp limits v to 0..hi.
func clamp(v, hi int) int { return min(max(v, 0), hi) }

func (m *model) filteredEvents() []events.Record {
	if len(m.filter.types) == 0 && m.filter.profile == "" && m.filter.ip == "" && m.filter.account == "" && m.search == "" {
		return m.evts
	}
	needle := strings.ToLower(m.search)
	var out []events.Record
	for _, r := range m.evts {
		if !m.filter.match(r) {
			continue
		}
		if needle != "" && !strings.Contains(strings.ToLower(string(r.JSON())), needle) {
			continue
		}
		out = append(out, r)
	}
	return out
}
