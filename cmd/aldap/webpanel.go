package main

// This file: the data and the actions of the administrator panel for the
// web API (SPEC §21). The accounts come from the directory copies, so the
// pages work without the upstream; what needs own passwords answers
// api.ErrNotVault in proxy mode.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"aldap/internal/api"
	"aldap/internal/changes"
	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/privacy"
	"aldap/internal/ratelimit"
	"aldap/internal/signin"
	"aldap/internal/vault"
	"aldap/internal/vdir"
	"aldap/internal/webapi"
)

// Sizes of the lists the panel shows from the event buffer.
const (
	overviewEvents = 20
	historyEvents  = 50
)

// Overview implements webapi.Panel.
func (c *controller) Overview(context.Context) (webapi.Overview, error) {
	d := c.daemon()
	out := webapi.Overview{Mode: d.cfg.Server.Mode, Version: version, Store: c.StoreStatus(), Replicas: c.Replicas(), Apps: c.Apps(),
		Upstreams: []webapi.OverviewUpstream{}, Warnings: []webapi.Warning{}, Experimental: platformWarning(hostOS) != ""}
	for _, name := range sortedKeys(d.upstreams) {
		up := d.upstreams[name]
		u := webapi.OverviewUpstream{Name: name, Servers: []webapi.UpstreamServer{}, Refused: up.Refused()}
		for _, s := range up.Status() {
			srv := webapi.UpstreamServer{URL: s.URL, State: s.State.String(), Cause: s.Cause, Suspended: s.Suspended, KeyExchange: s.KeyExchange}
			if s.P50 > 0 {
				ms := float64(s.P50) / float64(time.Millisecond)
				srv.LatencyMS = &ms
			}
			if !s.LastChange.IsZero() {
				since := s.LastChange.UTC()
				srv.Since = &since
			}
			u.Servers = append(u.Servers, srv)
		}
		out.Upstreams = append(out.Upstreams, u)
	}
	out.Blocks, out.GuardPercent = out.Store.Blocks, d.cfg.Directory.GuardPercent
	for _, l := range d.state.limiter.Locks() {
		out.Locks++
		if l.Target == ratelimit.TargetAccount {
			out.LockAccounts++
		} else {
			out.LockAddresses++
		}
	}
	accts := d.copyAccounts()
	out.Users = len(accts)
	if v := d.state.vault; v != nil && v.pw != nil && !v.Locked() {
		if passwords, err := v.pw.PasswordKeys(); err == nil {
			roles, err := d.panelRoles()
			if err != nil {
				return out, err
			}
			n := 0
			for i := range accts {
				if key := accts[i].acct.Key(); passwords[key] {
					n++
					if roles[key] == "" {
						out.WithPasswordLower++
					}
				}
			}
			out.WithPassword = &n
		}
	}
	out.Events = d.state.bus.Last(overviewEvents)
	for _, w := range append(slices.DeleteFunc(slices.Clone(d.warnings), config.Issue.OfLogs), d.logIssues()...) {
		if !d.warningHolds(w) {
			continue
		}
		out.Warnings = append(out.Warnings, webapi.Warning{Key: w.Path, Message: w.Msg})
	}
	if d.fileHintNamesAccount() {
		out.Warnings = append(out.Warnings, webapi.Warning{Key: config.KeyUsernameHintText,
			Message: "a word of the text is the name of an account of the directory: everybody sees the text before the sign-in"})
	}
	out.Twice = c.overFile()
	out.KeyExchange.PostQuantum, out.KeyExchange.Classic = d.state.metrics.KeyExchangeDay()
	out.CopyOnRefusal, out.WebContainers = d.copyOnRefusal(), d.webContainers()
	return out, nil
}

// logIssues are the weaker settings of the logs with the term in force, which
// the page of personal data may set (SPEC §47.6).
func (d *daemon) logIssues() []config.Issue {
	days := d.cfg.Privacy.SigninHistoryDays
	if v := d.state.vault; v != nil {
		if n := v.signinDays(); n >= 0 {
			days = n
		}
	}
	return d.cfg.LogIssues(days)
}

// copyOnRefusal reports whether every application with a copy whose
// directory refuses the service account keeps signing in from the copy
// (SPEC §32.4); true when no such directory refuses.
func (d *daemon) copyOnRefusal() bool {
	for _, sp := range d.profiles {
		if sp.cache == nil || sp.cache.replica == nil {
			continue
		}
		if up := d.upstreams[sp.cfg.Upstream]; up != nil && up.Refused() && !d.cfg.UseCopyOnRefusal(sp.cfg) {
			return false
		}
	}
	return true
}

// accountNames lists the keys the limiter and the events may know an
// account under: its account name, its UPN and its DN.
func accountNames(a *dirstate.Account) []string {
	var out []string
	for _, n := range []string{a.SAM, a.UPN, a.DN} {
		if k := ratelimit.AccountKey(n); k != "" {
			out = append(out, k)
		}
	}
	return out
}

// panelState is what the store, the limiter and the event buffer know
// about the accounts at one moment.
type panelState struct {
	userRecords
	locks    map[string]time.Time
	logins   map[string]time.Time
	failures map[string]time.Time
	// inactive holds the locks for inactivity by account key: "" for the
	// account, else the profiles (SPEC §34).
	inactive map[string][]string
	// ownPasswords reports a configuration with own passwords.
	ownPasswords bool
	// inactivity reports the lock for inactivity (vault and standalone).
	inactivity bool
	// codes reports that people sign in with a 2FA code, to an
	// application or to the user page, with totps read.
	codes bool
	// directoryPage: the user page takes the password of the directory
	// from everyone without an own password (SPEC §35.7).
	directoryPage bool
}

// panelState reads the state for the list of users. Without own
// passwords (proxy mode, no store) those columns stay empty.
func (c *controller) panelState(d *daemon) (*panelState, error) {
	st := &panelState{locks: map[string]time.Time{}, logins: map[string]time.Time{}, failures: map[string]time.Time{}}
	if v := d.state.vault; v != nil {
		if err := d.storeColumns(v, st); err != nil {
			return nil, err
		}
	}
	for _, l := range d.state.limiter.Locks() {
		if l.Target == ratelimit.TargetAccount {
			st.locks[l.Key] = l.Until.UTC()
		}
	}
	d.state.bus.Each(0, func(r events.Record) bool {
		if (r.Event != events.BindOK && r.Event != events.BindFail) || r.Account == "" {
			return true
		}
		if t, err := time.Parse(time.RFC3339Nano, r.TS); err == nil {
			if r.Event == events.BindOK {
				st.logins[ratelimit.AccountKey(r.Account)] = t
			} else {
				st.failures[ratelimit.AccountKey(r.Account)] = t
			}
		}
		return true
	})
	return st, nil
}

// storeColumns reads the columns of the store: own passwords, 2FA and the
// locks for inactivity.
func (d *daemon) storeColumns(v *vaultState, st *panelState) error {
	st.ownPasswords = v.pw != nil
	if st.ownPasswords && v.Locked() {
		return api.ErrStoreLocked
	}
	if v.twofa != nil && !v.Locked() && (d.asksCode() || v.directoryPage()) {
		st.codes, st.directoryPage = true, v.directoryPage()
	}
	if st.ownPasswords || st.codes {
		var err error
		if st.userRecords, err = userState(v); err != nil {
			return err
		}
	}
	if v.inactive != nil {
		st.inactivity = true
		st.inactive = v.inactive.LockIndex()
	}
	return nil
}

// userRow renders an account for the panel.
func (d *daemon) userRow(ca *copyAccount, st *panelState) webapi.UserRow {
	a := &ca.acct
	now := time.Now()
	u := api.User{Account: a.Name(), Key: a.Key(), DN: a.DN, UPN: a.UPN, Profiles: ca.profiles, Access: api.AccessOK,
		OwnPassword: st.passwords[a.Key()], TOTP: st.totps[a.Key()],
		Link: linkInfo(st.links, a.Key()), TOTPLink: linkInfo(st.totpLinks, a.Key())}
	if v := d.state.vault; v != nil {
		now = v.now()
		u.Blocked, u.Held = v.blocks.BlockedAccount(a), v.names.held(a.Key())
	}
	if r := a.Refusal(now, d.cfg.Directory.RespectLockout); r != "" {
		u.Access = r
	}
	if ca.lost != nil {
		u.Access = lostAccess(ca.lost.State)
		left := ca.lost.Since.UTC()
		u.Left = &left
	}
	if t, ok := a.ExpiresAt(); ok {
		u.Expires = &t
	}
	row := webapi.UserRow{User: u, NoTOTP: st.codes && !u.TOTP && ca.lost == nil &&
		(d.needsCode(ca.profiles) || st.directoryPage && ca.local && !u.OwnPassword)}
	if d.cfg.Server.Mode == "standalone" {
		row.ID = a.ID
	}
	for _, p := range st.inactive[a.Key()] {
		if p == "" {
			row.InactiveAccount = true
		} else {
			row.InactiveApps = append(row.InactiveApps, p)
		}
	}
	for _, n := range accountNames(a) {
		st.nameActivity(&row, n)
	}
	return row
}

// nameActivity adds to a row the lock and the latest sign-ins of one name
// of its account.
func (st *panelState) nameActivity(row *webapi.UserRow, name string) {
	if t, ok := st.locks[name]; ok {
		row.Locked = true
		if row.LockedUntil == nil || t.After(*row.LockedUntil) {
			row.LockedUntil = &t
		}
	}
	if t, ok := st.logins[name]; ok && (row.LastLogin == nil || t.After(*row.LastLogin)) {
		row.LastLogin = &t
	}
	if t, ok := st.failures[name]; ok && (row.LastFailure == nil || t.After(*row.LastFailure)) {
		row.LastFailure = &t
	}
}

// passwordSet fills when the own password of a row was set. It reads the
// record of the account, so the list asks it for one page only.
func (d *daemon) passwordSet(row *webapi.UserRow) error {
	v := d.state.vault
	if v == nil || v.pw == nil || !row.OwnPassword {
		return nil
	}
	t, ok, err := v.pw.PasswordSetAt(row.Key)
	if err != nil {
		return vaultAPIError(err)
	}
	if ok {
		t = t.UTC()
		row.PasswordSet = &t
	}
	return nil
}

// passwordInfo fills how the own password was set and, for a user moved
// from another directory without one, until when the next sign-in keeps
// the password of the server (SPEC §26.3).
func (d *daemon) passwordInfo(card *webapi.UserCard, ca *copyAccount) error {
	v := d.state.vault
	if v == nil || v.pw == nil {
		return nil
	}
	if card.OwnPassword {
		ps, ok, err := v.pw.PasswordStateOf(card.Key)
		if err != nil {
			return vaultAPIError(err)
		}
		if ok {
			card.Password = &webapi.PasswordInfo{Via: ps.Via, Imported: ps.Imported, MustChange: ps.MustChange, PasswordMarks: marksOf(ps.Flags)}
		}
	}
	switch f, err := v.pw.FlagsOf(card.Key, vault.AgeConsole); {
	case err == nil:
		m := marksOf(f)
		card.ConsolePassword = &m
	case !errors.Is(err, vault.ErrNotFound):
		return vaultAPIError(err)
	}
	card.Moved = ca.moved
	if c := d.captureOf(); ca.moved && !card.OwnPassword && c.Applies(ca.acct.ID) {
		until := c.Until().UTC()
		card.CaptureUntil = &until
	}
	apps, err := d.appPasswordList(v, card.Key)
	if err != nil {
		return err
	}
	card.AppPasswords = apps
	return nil
}

// matchesText applies the search text of the list.
func matchesText(row *webapi.UserRow, text string) bool {
	if text == "" {
		return true
	}
	needle := strings.ToLower(text)
	if strings.Contains(strings.ToLower(row.Account), needle) || strings.Contains(strings.ToLower(row.UPN), needle) ||
		strings.Contains(strings.ToLower(row.DN), needle) {
		return true
	}
	// A name of the person among the fields of user_fields (SPEC §32.10).
	for _, f := range row.Fields {
		for _, v := range f.Values {
			if strings.Contains(strings.ToLower(v), needle) {
				return true
			}
		}
	}
	return false
}

// inFilter applies a filter of the list; app is the application the list
// keeps, if any.
func inFilter(row *webapi.UserRow, ca *copyAccount, filter, app string) bool {
	switch filter {
	case webapi.FilterBlocked:
		return row.Blocked
	case webapi.FilterDisabled:
		return row.Access != api.AccessOK
	case webapi.FilterNoPassword:
		return ca.local && !row.OwnPassword
	case webapi.FilterLocked:
		return row.Locked
	case webapi.FilterMovedNoPassword:
		return ca.moved && !row.OwnPassword
	case webapi.FilterInactive:
		if app != "" {
			return row.InactiveAccount || slices.Contains(row.InactiveApps, app)
		}
		return row.InactiveAccount || len(row.InactiveApps) > 0
	case webapi.FilterNoTOTP:
		return row.NoTOTP
	}
	return true
}

// userListState checks the filter and the application of q against what
// the core serves; standalone reports the own directory.
func (c *controller) userListState(d *daemon, q webapi.UserQuery) (st *panelState, standalone bool, err error) {
	if q.Filter == webapi.FilterNoPassword && (d.state.vault == nil || d.state.vault.pw == nil) {
		return nil, false, api.ErrNotVault
	}
	standalone = d.state.vault.ownIndex() != nil
	if q.Filter == webapi.FilterMovedNoPassword && !standalone {
		return nil, false, api.ErrNotStandalone
	}
	if st, err = c.panelState(d); err != nil {
		return nil, false, err
	}
	if q.Filter == webapi.FilterInactive && !st.inactivity {
		return nil, false, api.ErrNotVault
	}
	if q.Filter == webapi.FilterNoTOTP && !st.codes {
		return nil, false, fmt.Errorf("no application asks for a 2FA code: %w", api.ErrNotFound)
	}
	if q.App != "" {
		if _, ok := d.cfg.Profiles[q.App]; !ok {
			return nil, false, fmt.Errorf("application %q: %w", q.App, api.ErrNotFound)
		}
	}
	return st, standalone, nil
}

// UserList implements webapi.Panel.
func (c *controller) UserList(_ context.Context, q webapi.UserQuery) (webapi.UserPage, error) {
	d := c.daemon()
	st, standalone, err := c.userListState(d, q)
	if err != nil {
		return webapi.UserPage{}, err
	}
	filters, counts := listFilters(st, standalone)
	roles, err := d.panelRoles()
	if err != nil {
		return webapi.UserPage{}, err
	}
	rc := d.newRowContext()
	accts := d.listedAccounts()
	rows := make([]webapi.UserRow, 0, len(accts))
	listed := make([]*copyAccount, 0, len(accts))
	for i := range accts {
		if q.App != "" && !slices.Contains(accts[i].profiles, q.App) {
			continue
		}
		row := d.userRow(&accts[i], st)
		row.PanelRole = roles[row.Key]
		// The state of the 2FA and the passwords of an account with a role in
		// the console is not for a role below admin.
		sealed := q.Lower && row.PanelRole != ""
		if q.Q != "" {
			row.Fields = rc.userFields(&accts[i])
		}
		if !matchesText(&row, q.Q) {
			continue
		}
		for _, f := range filters {
			if inFilter(&row, &accts[i], f, q.App) && (!sealed || !credentialFilters[f]) {
				counts[f]++
			}
		}
		if inFilter(&row, &accts[i], q.Filter, q.App) && (!sealed || !credentialFilters[q.Filter]) {
			rows = append(rows, row)
			listed = append(listed, &accts[i])
		}
	}
	out := webapi.UserPage{Total: len(rows), Counts: counts, Page: q.Page, PerPage: q.PerPage, Users: []webapi.UserRow{}}
	from := (q.Page - 1) * q.PerPage
	if from >= 0 && from < len(rows) {
		out.Users = rows[from:min(from+q.PerPage, len(rows))]
	}
	return out, d.fillPage(rc, out.Users, listed[min(max(from, 0), len(listed)):])
}

// credentialFilters are the filters of the list of users about their 2FA
// and their passwords.
var credentialFilters = map[string]bool{webapi.FilterNoPassword: true, webapi.FilterMovedNoPassword: true, webapi.FilterNoTOTP: true}

// listFilters returns the filters of the list of users and their counts
// at zero: no password where passwords are kept here, moved users in
// standalone, the lock for inactivity in vault and standalone, no 2FA
// where an application asks for a code.
func listFilters(st *panelState, standalone bool) ([]string, map[string]int) {
	filters := []string{webapi.FilterAll, webapi.FilterBlocked, webapi.FilterDisabled, webapi.FilterLocked}
	if st.ownPasswords {
		filters = append(filters, webapi.FilterNoPassword)
	}
	if st.codes {
		filters = append(filters, webapi.FilterNoTOTP)
	}
	if st.inactivity {
		filters = append(filters, webapi.FilterInactive)
	}
	if standalone {
		filters = append(filters, webapi.FilterMovedNoPassword)
	}
	counts := make(map[string]int, len(filters))
	for _, f := range filters {
		counts[f] = 0
	}
	return filters, counts
}

// fillPage adds to the rows of a page what only the page shows: when the
// password was set, the applications and the fields of user_fields.
func (d *daemon) fillPage(rc *rowContext, rows []webapi.UserRow, accts []*copyAccount) error {
	for i := range rows {
		if err := d.passwordSet(&rows[i]); err != nil {
			return err
		}
		rows[i].Apps = rc.apps(accts[i])
		if rows[i].Fields == nil {
			rows[i].Fields = rc.userFields(accts[i])
		}
	}
	return nil
}

// lockView renders a temporary lock.
func lockView(l ratelimit.LockInfo) webapi.Lock {
	return webapi.Lock{Target: l.Target, Key: l.Key, Until: l.Until.UTC(), Failures: l.Failures, Source: l.Source, Reason: l.Reason, Profile: l.Profile, Scope: l.Scope, AdminOnly: l.Admin}
}

// copyChecked returns when the newest directory copy of the given
// profiles was synced; nil when none of them keeps a copy.
func (d *daemon) copyChecked(profiles []string) *time.Time {
	var newest *time.Time
	for _, sp := range d.profiles {
		if sp.cache == nil || sp.cache.replica == nil || !slices.Contains(profiles, sp.name) {
			continue
		}
		if _, at, ok := sp.cache.replica.Current(); ok && (newest == nil || at.After(*newest)) {
			at = at.UTC()
			newest = &at
		}
	}
	return newest
}

// UserCard implements webapi.Panel.
func (c *controller) UserCard(ctx context.Context, account string) (webapi.UserCard, error) {
	d := c.daemon()
	ca, err := d.findListedAccount(account)
	if err != nil {
		return webapi.UserCard{}, err
	}
	st, err := c.panelState(d)
	if err != nil {
		return webapi.UserCard{}, err
	}
	out := webapi.UserCard{UserRow: d.userRow(&ca, st), Locks: []webapi.Lock{}, History: []events.Record{}}
	rc := d.newRowContext()
	out.Apps, out.Fields = rc.apps(&ca), rc.userFields(&ca)
	out.SignIns, out.SignInsFrom = c.cardSignins(&ca)
	// The view names the fields of the directory it showed (SPEC §32.10)
	// and the sign-ins (SPEC §38.5).
	if err := d.recordRead(ctx, privacy.LogEntry{Action: privacy.ActView, What: append(fieldNames(out.Fields), whatSigninHistory)}, ca.acct.Key()); err != nil {
		return webapi.UserCard{}, err
	}
	if err := d.passwordSet(&out.UserRow); err != nil {
		return webapi.UserCard{}, err
	}
	if err := d.passwordInfo(&out, &ca); err != nil {
		return webapi.UserCard{}, err
	}
	if out.TOTPByLink, err = d.totpByLink(&ca); err != nil {
		return webapi.UserCard{}, err
	}
	out.Checked = d.copyChecked(ca.profiles)
	if role, err := d.panelRole(&ca.acct); err == nil {
		out.PanelRole = role
	}
	if v := d.state.vault; v != nil {
		d.cardStore(v, &out, &ca.acct)
	}
	names := map[string]bool{}
	for _, n := range accountNames(&ca.acct) {
		names[n] = true
	}
	for _, l := range d.state.limiter.Locks() {
		if l.Target == ratelimit.TargetAccount && names[l.Key] {
			out.Locks = append(out.Locks, lockView(l))
		}
	}
	key := ca.acct.Key()
	d.state.bus.Each(0, func(r events.Record) bool {
		if r.Key != "" {
			if r.Key == key {
				out.History = append(out.History, r)
			}
			return true
		}
		target, _ := r.Data["target"].(string) //nolint:errcheck // absent in most events
		if (r.Account != "" && names[ratelimit.AccountKey(r.Account)]) || (r.Event == events.AdminAction && names[ratelimit.AccountKey(target)]) {
			out.History = append(out.History, r)
		}
		return true
	})
	if n := len(out.History); n > historyEvents {
		out.History = out.History[n-historyEvents:]
	}
	return out, nil
}

// cardStore fills what the store knows about the account of a card.
func (d *daemon) cardStore(v *vaultState, out *webapi.UserCard, a *dirstate.Account) {
	out.PasswordRemovable = out.OwnPassword && out.Left == nil && out.PanelRole == "" && v.directoryPage()
	if b, ok := v.blocks.Of(a); ok {
		view := blockView(b)
		out.Block = &view
	}
	out.Inactivity = d.accountInactivity(v, a.Key())
}

// UserBlock implements webapi.Panel. An account of the copies is blocked
// without the upstream; another name is looked up in the directory, like
// POST /v1/blocks does. An account with a role in the console is blocked
// by the role admin only (SPEC §43.11).
func (c *controller) UserBlock(ctx context.Context, account string, req webapi.BlockRequest, by, role string) (api.Block, error) {
	v, err := c.vault()
	if err != nil {
		return api.Block{}, err
	}
	if v.Locked() {
		return api.Block{}, api.ErrStoreLocked
	}
	ca, err := c.daemon().findCopyAccount(account)
	if errors.Is(err, api.ErrNotFound) {
		return c.BlockSet(ctx, api.BlockRequest{Account: account, Reason: req.Reason, Until: req.Until}, by, dirstate.SourcePanel, role)
	}
	if err != nil {
		return api.Block{}, err
	}
	if err := c.daemon().adminOnly(&ca.acct, role, "blocks it"); err != nil {
		return api.Block{}, err
	}
	if _, ok := v.blocks.Of(&ca.acct); ok {
		return api.Block{}, blockError(dirstate.ErrBlocked)
	}
	b := dirstate.Block{Key: ca.acct.Key(), Account: ca.acct.Name(), DN: ca.acct.DN, Upstream: ca.upstream, ID: ca.acct.ID, Reason: req.Reason, By: by, Source: dirstate.SourcePanel, Role: role}
	if req.Until != nil {
		b.Until = *req.Until
	}
	if err := v.blocks.Set(b); err != nil {
		return api.Block{}, blockError(err)
	}
	c.daemon().recordData(ctx, b.Key, privacy.LogEntry{Action: privacy.ActRestrict, What: []string{whatBlock}})
	stored, _ := v.blocks.Find(b.Key)
	return blockView(stored), nil
}

// UserUnblock implements webapi.Panel.
func (c *controller) UserUnblock(ctx context.Context, account, by, role string) error {
	if ca, err := c.daemon().findCopyAccount(account); err == nil {
		if err := c.daemon().adminOnly(&ca.acct, role, "lifts its block"); err != nil {
			return err
		}
		account = ca.acct.Key()
		if v := c.daemon().state.vault; v != nil {
			if b, ok := v.blocks.Of(&ca.acct); ok {
				account = b.Key
			}
		}
	}
	return c.BlockRemove(ctx, account, by, dirstate.SourcePanel, role)
}

// UserLinkRevoke implements webapi.Panel.
func (c *controller) UserLinkRevoke(_ context.Context, account, by string) error {
	v, err := c.ownPasswords()
	if err != nil {
		return err
	}
	ca, err := c.daemon().findCopyAccount(account)
	if err != nil {
		return err
	}
	if err := v.pw.RevokeLink(vaultAccount(ca.acct), vault.PurposePassword, by); err != nil {
		if errors.Is(err, vault.ErrNotFound) {
			return fmt.Errorf("link of %q: %w", ca.acct.Name(), api.ErrNotFound)
		}
		return vaultAPIError(err)
	}
	return nil
}

// Locks implements webapi.Panel.
func (c *controller) Locks() []webapi.Lock {
	locks := c.daemon().state.limiter.Locks()
	out := make([]webapi.Lock, 0, len(locks))
	for _, l := range locks {
		out = append(out, lockView(l))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Target != out[j].Target {
			return out[i].Target < out[j].Target
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// Unlock implements webapi.Panel: the key is taken in any form of the
// name, like DELETE /v1/locks/{target}/{key}. What an administrator locked
// by hand the role operator does not lift.
func (c *controller) Unlock(target, key, scope, profile, role string) error {
	key = strings.TrimSpace(key)
	switch target {
	case ratelimit.TargetIP:
		a, err := netip.ParseAddr(key)
		if err != nil {
			return fmt.Errorf("%w: key is not an IP address", api.ErrBadRequest)
		}
		key = a.Unmap().String()
	case ratelimit.TargetAccount:
		if key = ratelimit.AccountKey(key); key == "" {
			return fmt.Errorf("%w: key does not name an account", api.ErrBadRequest)
		}
	default:
		return fmt.Errorf("%w: target must be ip or account", api.ErrBadRequest)
	}
	ok, err := c.daemon().state.limiter.UnlockScope(target, key, scope, profile, ratelimit.SourcePanel, role == config.RoleAdmin)
	if errors.Is(err, ratelimit.ErrAdminLock) {
		return fmt.Errorf("%w: %w", api.ErrAdminOnly, err)
	}
	if err != nil {
		return fmt.Errorf("%w: %w", api.ErrBadRequest, err)
	}
	if !ok {
		return fmt.Errorf("lock of %s %s: %w", target, key, api.ErrNotFound)
	}
	return nil
}

// Events implements webapi.Panel: the newest events come from the store
// when it keeps them, the others from the memory.
func (c *controller) Events(q webapi.EventQuery) ([]events.Record, string) {
	if q.Tail && q.After == 0 {
		if sel, ok := signin.EventsOf(q.Types); ok {
			sel.Limit, sel.Keep = q.Limit, q.Keep
			recs, kept, err := c.FindSignins(sel)
			if err != nil {
				c.daemon().log.Warn("the events in the store cannot be read; the recent ones in memory are shown", "err", err)
			}
			if kept && err == nil {
				return recs, api.EventsFromHistory
			}
		}
	}
	var types map[string]bool
	if len(q.Types) > 0 {
		types = map[string]bool{}
		for _, t := range q.Types {
			types[t] = true
		}
	}
	out := []events.Record{}
	c.daemon().state.bus.Each(q.After, func(r events.Record) bool {
		if (types == nil || types[r.Event]) && (q.Keep == nil || q.Keep(&r)) {
			out = append(out, r)
		}
		return q.Tail || len(out) < q.Limit
	})
	if n := len(out); q.Tail && n > q.Limit {
		out = out[n-q.Limit:]
	}
	return out, api.EventsFromBuffer
}

// AppNames implements webapi.Panel.
func (c *controller) AppNames() []webapi.AppName {
	d := c.daemon()
	out := make([]webapi.AppName, 0, len(d.profiles))
	for _, sp := range d.profiles {
		out = append(out, webapi.AppName{Name: sp.name, Title: sp.cfg.Title, Copy: sp.cache != nil && sp.cache.replica != nil})
	}
	return out
}

// Apps implements webapi.Panel.
func (c *controller) Apps() []webapi.App {
	d := c.daemon()
	var passwords *passwordKeys
	v := d.state.vault
	if v != nil && v.pw != nil && !v.Locked() {
		passwords, _ = v.passwordKeys() //nolint:errcheck // without them the count is left out
	}
	infos := c.Profiles()
	logins := loginsToday(d.state.bus, time.Now())
	out := make([]webapi.App, 0, len(infos))
	for _, info := range infos {
		app := d.appView(v, info, passwords)
		app.LoginsToday = logins[info.Name]
		app.People = d.peopleOf(info.Name)
		out = append(out, app)
	}
	return append(out, d.unappliedApps()...)
}

// unappliedApps lists the applications of the console that do not apply
// (SPEC §32.11): they are shown, not served.
func (d *daemon) unappliedApps() []webapi.App {
	v := d.state.vault
	if v == nil || v.apps == nil || v.Locked() {
		return nil
	}
	apps, err := v.apps.Apps()
	if err != nil {
		d.log.Warn("the applications of the admin panel cannot be read", "err", err)
		return nil
	}
	var out []webapi.App
	for _, a := range apps {
		if p := d.cfg.Profiles[a.Name]; p != nil && p.FromConsole() {
			continue
		}
		out = append(out, webapi.App{ProfileInfo: api.ProfileInfo{Name: a.Name, Title: a.Title, Listen: []string{a.Listen}, Bases: []string{a.Base}},
			Origin: webapi.OriginConsole, NotApplied: true})
	}
	return out
}

// loginsToday counts the successful sign-ins per profile since the start
// of the day of now, as far back as the event buffer reaches.
func loginsToday(bus *events.Bus, now time.Time) map[string]int {
	y, m, day := now.Date()
	start := time.Date(y, m, day, 0, 0, 0, 0, now.Location())
	out := map[string]int{}
	bus.Each(0, func(r events.Record) bool {
		if r.Event == events.BindOK && r.Profile != "" {
			if t, err := time.Parse(time.RFC3339Nano, r.TS); err == nil && !t.Before(start) {
				out[r.Profile]++
			}
		}
		return true
	})
	return out
}

// appView renders a profile for the panel.
func (d *daemon) appView(v *vaultState, info api.ProfileInfo, passwords *passwordKeys) webapi.App {
	p := d.cfg.Profiles[info.Name]
	app := webapi.App{ProfileInfo: info, Auth: p.Auth, SecondFactor: p.SecondFactor, Origin: webapi.OriginFile,
		Editable: v != nil && d.fileConfig().ConsoleMayEdit(info.Name), Closed: d.cfg.Closed(config.RecipientApp, info.Name)}
	if p.FromConsole() {
		app.Origin = webapi.OriginConsole
	}
	if p.Auth != "local" || v == nil || v.pw == nil {
		return app
	}
	if v.own != nil || !v.transitionApplies(p) {
		// No transition period: the own directory has no directory
		// passwords, or the application takes none. Every account of the
		// copy is counted.
		d.noPassword(&app, info.Name, passwords)
		return app
	}
	tr := &webapi.Transition{}
	ptr := func(t time.Time) *time.Time {
		if t.IsZero() {
			return nil
		}
		t = t.UTC()
		return &t
	}
	configured := p.Transition()
	tr.Configured = ptr(configured)
	if stored, ok, err := v.pw.TransitionOverride(info.Name); err == nil && ok {
		tr.Overridden, tr.Stored = true, ptr(stored)
	}
	until := v.transitionUntil(info.Name, p)
	tr.Until, tr.Active = ptr(until), v.now().Before(until)
	tr.Editable, tr.Later = d.cfg.ConsoleDecides(vault.TransitionKey(info.Name)), d.cfg.ConsoleMayEdit(info.Name)
	key := vault.TransitionKey(info.Name)
	tr.Editable, tr.Later = d.cfg.ConsoleDecides(key), d.cfg.ConsoleDecides(key) && d.cfg.ConsoleMayEdit(info.Name)
	app.Transition = tr
	d.noPassword(&app, info.Name, passwords)
	return app
}

// passwordKeys are the keys of the accounts that have a password: the own
// one, and those of applications by profile.
type passwordKeys struct {
	own  map[string]bool
	apps map[string]map[string]bool
}

// passwordKeys reads which accounts have which passwords.
func (v *vaultState) passwordKeys() (*passwordKeys, error) {
	own, err := v.pw.PasswordKeys()
	if err != nil {
		return nil, vaultAPIError(err)
	}
	apps, err := v.pw.AppPasswordKeys()
	return &passwordKeys{own: own, apps: apps}, vaultAPIError(err)
}

// has reports whether the account has a password the profile name takes.
func (k *passwordKeys) has(name string, p *config.Profile, key string) bool {
	return p.Password != config.PasswordPerProfile && k.own[key] || takesAppPasswords(p) && k.apps[name][key]
}

// noPassword counts the accounts of the copy of a profile that have none
// of the passwords the profile takes.
func (d *daemon) noPassword(app *webapi.App, name string, passwords *passwordKeys) {
	if passwords == nil {
		return
	}
	for _, sp := range d.profiles {
		if sp.name != name || sp.cache == nil || sp.cache.replica == nil {
			continue
		}
		if data, _, ok := sp.cache.replica.Current(); ok {
			n := 0
			for _, a := range vdir.ReplicaAccounts(data) {
				if !passwords.has(name, sp.cfg, a.Key()) {
					n++
				}
			}
			app.NoPassword = &n
		}
	}
}

// transitionText is the end of the transition period of a profile as JSON
// text: the one kept in the store when it applies, else the one of the
// configuration.
func transitionText(cfg *config.Config, v *vaultState, profile string) (string, error) {
	key := vault.TransitionKey(profile)
	if cfg.ConsoleDecides(key) {
		if t, ok, err := v.pw.TransitionOverride(profile); err != nil {
			return "", err
		} else if ok {
			return `"` + t.UTC().Format(time.RFC3339) + `"`, nil
		}
	}
	return cfg.KeyValue(key)
}

// maySetTransition checks that the console may keep the end until for a
// profile (nil: take the stored one out). The key decides as every key does
// (SPEC §32.11). A later end lets people sign in with the password of the
// directory longer: without console = "edit" it goes through a change
// confirmed on the server (SPEC §33.5).
func (v *vaultState) maySetTransition(cfg *config.Config, name string, p *config.Profile, until *time.Time) error {
	key, permission := vault.TransitionKey(name), editKey(name, p)
	switch {
	case cfg.Web.Admin.ConsoleReadOnly || until != nil && !cfg.ConsoleDecides(key):
		return closedKey(cfg, key, permission)
	case cfg.ConsoleMayEdit(name):
		return nil
	case until != nil && until.After(v.transitionUntil(name, p)):
		return fmt.Errorf("%w: a later end of the transition period needs %s, or a change of %s confirmed on the server", api.ErrNotAllowed, permission, key)
	}
	return nil
}

// SetTransition implements webapi.Panel.
func (c *controller) SetTransition(profile string, until *time.Time, by, ip string) (webapi.App, error) {
	c.cfgMu.Lock()
	defer c.cfgMu.Unlock()
	v, err := c.ownPasswords()
	if err != nil {
		return webapi.App{}, err
	}
	d := c.daemon()
	p, ok := d.cfg.Profiles[profile]
	if !ok {
		return webapi.App{}, fmt.Errorf("profile %q: %w", profile, api.ErrNotFound)
	}
	if p.Auth != "local" {
		return webapi.App{}, fmt.Errorf("%w: profile %q does not use Insigno passwords (auth = \"local\")", api.ErrBadRequest, profile)
	}
	if v.own != nil && until != nil {
		return webapi.App{}, fmt.Errorf("%w: server.mode = standalone has no directory passwords, so no transition period applies", api.ErrBadRequest)
	}
	if until != nil && !v.transitionApplies(p) {
		return webapi.App{}, fmt.Errorf("%w: profile %q takes passwords of the application alone (password = \"per_profile\"): a transition period applies there only while [web.portal] password is \"directory\"", api.ErrBadRequest, profile)
	}
	if err := v.maySetTransition(d.cfg, profile, p, until); err != nil {
		return webapi.App{}, err
	}
	from, err := transitionText(d.cfg, v, profile)
	if err != nil {
		return webapi.App{}, vaultAPIError(err)
	}
	origin := changes.OriginConsole
	if until == nil {
		err, origin = v.pw.ResetTransition(profile), changes.OriginFile
	} else {
		err = v.pw.SetTransition(profile, *until)
	}
	if err != nil {
		return webapi.App{}, vaultAPIError(err)
	}
	if to, err := transitionText(d.cfg, v, profile); err == nil && to != from {
		v.logValues(by, ip, []changes.Change{valueChange(vault.TransitionKey(profile), from, to, origin)})
	}
	for _, info := range c.Profiles() {
		if info.Name == profile {
			passwords, _ := v.passwordKeys() //nolint:errcheck // without them the count is left out
			return d.appView(v, info, passwords), nil
		}
	}
	return webapi.App{}, fmt.Errorf("profile %q: %w", profile, api.ErrNotFound)
}

// Admins implements webapi.Panel.
func (c *controller) Admins() ([]webapi.Admin, error) {
	if !c.AdminsEnabled() {
		return []webapi.Admin{}, nil
	}
	d, v, err := c.adminStore()
	if err != nil {
		return nil, err
	}
	admins, err := v.selection()
	if err != nil {
		return nil, vaultAPIError(err)
	}
	origins, err := v.twofa.TOTPOrigins()
	if err != nil {
		return nil, vaultAPIError(err)
	}
	links, err := v.twofa.Links(vault.PurposeConsole)
	if err != nil {
		return nil, vaultAPIError(err)
	}
	var consoles map[string]time.Time
	if v.pw != nil {
		if consoles, err = v.pw.ConsolePasswords(); err != nil {
			return nil, vaultAPIError(err)
		}
	}
	out := make([]webapi.Admin, 0, len(admins))
	for i := range admins {
		a := &admins[i].Account
		key := a.Key()
		origin, totp := origins[key]
		adm := webapi.Admin{Account: a.Name(), Key: key, Role: admins[i].Role, Access: api.AccessOK, Blocked: v.blocks.BlockedAccount(a), Held: v.names.held(key),
			TOTP: totp, TOTPOrigin: origin, ConsolePasswordApplies: v.pw != nil}
		if r := a.Refusal(v.now(), d.cfg.Directory.RespectLockout); r != "" {
			adm.Access = r
		}
		if t, ok := consoles[key]; ok {
			adm.ConsolePassword = &t
		}
		if l, ok := links[key]; ok {
			adm.Link = &api.UserLinkInfo{Purpose: l.Purpose, By: l.By, Created: l.Created, Expires: l.Expires}
		}
		if m, ok := v.activityOf(key); ok && !m.Console.IsZero() {
			t := m.Console.UTC()
			adm.LastConsole = &t
		}
		out = append(out, adm)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := strings.ToLower(out[i].Account), strings.ToLower(out[j].Account)
		if a != b {
			return a < b
		}
		return out[i].Key < out[j].Key
	})
	return out, nil
}

// AdminLink implements webapi.Panel: the link an administrator from the
// directory sets the console password with (server.mode = vault or
// standalone) and connects the authenticator app with (SPEC §32.1,
// §32.2). With the app connected with a link, the link in vault and
// standalone mode asks for a code from it and keeps it; in proxy mode,
// where the link has no password to set, it connects a new app in place
// of the old one.
func (c *controller) AdminLink(ctx context.Context, account, by string) (api.UserLink, error) {
	d, v, err := c.adminStore()
	if err != nil {
		return api.UserLink{}, err
	}
	adm, ok, err := v.findAdmin(account)
	if err != nil {
		return api.UserLink{}, vaultAPIError(err)
	}
	if !ok {
		return api.UserLink{}, fmt.Errorf("administrator %q: %w", account, api.ErrNotFound)
	}
	if !d.adminAllowed(v, &adm.Account) {
		return api.UserLink{}, fmt.Errorf("%w: account %q has no access", api.ErrBadRequest, adm.Account.Name())
	}
	l, err := v.twofa.CreateLink(vaultAccount(adm.Account), vault.PurposeConsole, by)
	if err != nil {
		return api.UserLink{}, vaultAPIError(err)
	}
	d.recordData(ctx, adm.Account.Key(), privacy.LogEntry{Action: privacy.ActLink, What: []string{privacy.LinkConsole}})
	return api.UserLink{Account: adm.Account.Name(), Code: l.Code, Purpose: l.Purpose, Expires: l.Expires}, nil
}

// AdminLinkRevoke implements api.AdminLinks: the valid link of an
// administrator for signing in to the console stops (SPEC §32.1, §33.2).
func (c *controller) AdminLinkRevoke(_ context.Context, account, by string) error {
	_, v, err := c.adminStore()
	if err != nil {
		return err
	}
	adm, ok, err := v.findAdmin(account)
	if err != nil {
		return vaultAPIError(err)
	}
	if !ok {
		return fmt.Errorf("administrator %q: %w", account, api.ErrNotFound)
	}
	if err := v.twofa.RevokeLink(vaultAccount(adm.Account), vault.PurposeConsole, by); err != nil {
		if errors.Is(err, vault.ErrNotFound) {
			return fmt.Errorf("link of %q: %w", adm.Account.Name(), api.ErrNotFound)
		}
		return vaultAPIError(err)
	}
	return nil
}

// Keys of settings_changed.
const (
	keyPolicyPrefix    = "vault.policy."
	keyLinkTTL         = vault.KeyLinkTTL
	keyGeneratorPrefix = "vault.generator."
	keyPagePassword    = config.KeyPortalPassword
	keyOrgName         = "web.portal.org_name"
	keySupportContacts = "web.portal.support_contacts"
	keyTermsURL        = "web.portal.terms_url"
	keySubtitleUK      = "web.portal.subtitle.uk"
	keySubtitleEN      = "web.portal.subtitle.en"
	keyPageStyle       = "web.portal.style"
	keyPageColor       = "web.portal.color"
	keyPageBackground  = "web.portal.background"
	keyPasswordName    = "web.portal.directory_password_name" //nolint:gosec // G101: a key of the configuration, no credential
	keyUsernameHint    = "web.portal.username_hint"
	keyUsernameHintUK  = config.KeyUsernameHintText + ".uk"
	keyUsernameHintEN  = config.KeyUsernameHintText + ".en"
	keyPageInstall     = "web.portal.install"
	keyPrivacyPrefix   = "privacy."
)

// DirInfo implements webapi.Panel.
func (c *controller) DirInfo() webapi.DirInfo {
	d := c.daemon()
	p := d.cfg.Directory.Posix
	terms := d.state.vault.privacyTerms(d.cfg)
	return webapi.DirInfo{BaseDN: d.cfg.Directory.Local.BaseDN, GraceDays: terms.GraceDays, MassGuard: terms.MassGuard,
		Posix: webapi.DirPosix{Enabled: p.Enabled, PrimaryGroup: p.PrimaryGroup, Home: p.Home, Shell: p.Shell}}
}

// Settings implements webapi.Panel.
func (c *controller) Settings() (webapi.Settings, error) {
	out, err := c.settings()
	if err == nil {
		cfg := c.daemon().cfg
		out.Origins, out.Closed = settingOrigins(cfg, out), closedKeys(cfg)
	}
	return out, err
}

// settingOrigins says where the value in force of each key of the groups
// of console_edit comes from (SPEC §33.10): the console for a value it
// saved that applies, else the file or the environment; a key that is not
// named has its default.
func settingOrigins(cfg *config.Config, s webapi.Settings) map[string]string {
	out := map[string]string{}
	for _, k := range cfg.ViewAll() {
		if k.Origin == "" {
			continue
		}
		if ck, err := cfg.LookupKey(k.Key); err == nil && ck.Class == config.KeyGroup {
			out[k.Key] = k.Origin
		}
	}
	var link *time.Duration
	if s.Link.StoredS != nil {
		ttl := time.Duration(*s.Link.StoredS) * time.Second
		link = &ttl
	}
	var policy vault.PolicyOverride
	if s.Policy != nil {
		policy = s.Policy.Stored
	}
	var page vault.PageOverride
	if s.Page != nil {
		page = s.Page.Stored
	}
	var terms privacy.TermsOverride
	if s.Privacy != nil {
		terms = s.Privacy.Stored
	}
	for k := range storedOf(link, policy, page, terms) {
		if cfg.ConsoleDecides(k) {
			out[k] = config.OriginConsole
		}
	}
	return out
}

func (c *controller) settings() (webapi.Settings, error) {
	d := c.daemon()
	v := d.state.vault
	configured := vaultSettings(d.cfg.Vault)
	out := webapi.Settings{Mode: d.cfg.Server.Mode, Editable: editableGroups(d.cfg), Link: webapi.LinkSettings{ConfiguredS: seconds(configured.LinkTTL),
		EffectiveS: seconds(configured.LinkTTL), MinS: seconds(vault.MinLinkTTL), MaxS: seconds(vault.MaxLinkTTL)}}
	if v == nil {
		return out, nil
	}
	if v.Locked() {
		return webapi.Settings{}, api.ErrStoreLocked
	}
	stored, ok, err := v.twofa.LinkTTLOverride()
	if err != nil {
		return webapi.Settings{}, vaultAPIError(err)
	}
	if ok {
		s := seconds(stored)
		out.Link.StoredS = &s
	}
	out.Link.EffectiveS = seconds(v.twofa.LinkTTL())
	if out.Privacy, err = v.privacyView(d.cfg); err != nil {
		return webapi.Settings{}, err
	}
	if d.cfg.GroupExists(config.GroupPortal) {
		if out.Page, err = pageView(d.cfg, v); err != nil {
			return webapi.Settings{}, err
		}
	}
	if v.pw == nil {
		return out, nil
	}
	ps := &webapi.PolicySettings{Configured: configured.Policy, Warnings: []string{}}
	if ps.Stored, err = v.pw.PolicyOverride(); err != nil {
		return webapi.Settings{}, vaultAPIError(err)
	}
	ps.Breached = v.breachedView(d.cfg, ps.Stored)
	ps.Age = ageView(d.cfg, ps.Stored)
	ps.Inactivity = inactivityView(d.cfg, ps.Stored)
	if ps.Words, err = wordsView(v); err != nil {
		return webapi.Settings{}, err
	}
	ps.Stored = shownOverride(ps.Stored)
	if ps.Effective, err = v.pw.Policy(); err != nil {
		return webapi.Settings{}, vaultAPIError(err)
	}
	if ps.Effective.MinLength < vault.RecommendedMinLength {
		ps.Warnings = append(ps.Warnings, "min_length")
	}
	if !ps.Effective.DenyOrgWords {
		ps.Warnings = append(ps.Warnings, "deny_org_words")
	}
	if d.cfg.Vault.Policy.BreachedCheck == "off" {
		ps.Warnings = append(ps.Warnings, "breached_check")
	}
	if ps.Age.MaxS > 0 {
		ps.Warnings = append(ps.Warnings, "max_age")
	}
	if ps.Age.ConsoleMaxS > 0 {
		ps.Warnings = append(ps.Warnings, "console_max_age")
	}
	out.Policy = ps
	nt := &webapi.NTHashSettings{Enabled: d.cfg.Vault.NTHash.Enabled}
	if nt.Enabled {
		nt.Group = d.cfg.Vault.NTHash.Group
	}
	if nt.Accounts, err = v.pw.NTCount(); err != nil {
		return webapi.Settings{}, vaultAPIError(err)
	}
	out.NTHash = nt
	return out, nil
}

// pageView are the settings of the user page.
func pageView(cfg *config.Config, v *vaultState) (*webapi.PageSettings, error) {
	page := &webapi.PageSettings{Configured: pageSettings(cfg)}
	var err error
	if page.Stored, err = v.twofa.PageOverride(); err != nil {
		return nil, vaultAPIError(err)
	}
	if page.Effective, err = v.twofa.Page(); err != nil {
		return nil, vaultAPIError(err)
	}
	return page, nil
}

// privacyView are the settings of the personal data section; nil without
// it.
func (v *vaultState) privacyView(cfg *config.Config) (*api.PrivacySettings, error) {
	p := v.section()
	if p == nil {
		return nil, nil
	}
	stored, err := p.TermsOverride()
	if err != nil {
		return nil, privacyAPIError(err)
	}
	out := api.NewPrivacySettings(cfg.Privacy, stored, cfg.ConsoleDecides)
	return &out, nil
}

func seconds(d time.Duration) int64 { return int64(d / time.Second) }

// editableGroups names the groups of settings of the mode of cfg in which
// the console may change at least one key (SPEC §32.11).
func editableGroups(cfg *config.Config) []string {
	out := []string{}
	for _, g := range config.ConsoleGroups {
		if cfg.GroupExists(g) && slices.ContainsFunc(config.GroupKeys(g), cfg.ConsoleDecides) {
			out = append(out, g)
		}
	}
	return out
}

// closedKeys names the keys of the groups the console does not change and
// what gives each its value (SPEC §32.11): the file, the environment, or ""
// for a key console_read_only alone closes.
func closedKeys(cfg *config.Config) map[string]string {
	out := map[string]string{}
	for _, g := range config.ConsoleGroups {
		if !cfg.GroupExists(g) {
			continue
		}
		for _, k := range config.GroupKeys(g) {
			if !cfg.ConsoleDecides(k) {
				out[k] = cfg.GivenBy(k)
			}
		}
	}
	return out
}

// notAllowedKeys refuses a change of a key of the groups that the file or
// the environment decides; want are the values the change asks for. Taking
// a value out of the store that does not apply is no change: it is allowed,
// but not with console_read_only.
func notAllowedKeys(cfg *config.Config, keys []string, want storedSettings) error {
	for _, k := range keys {
		if _, set := want[k]; cfg.ConsoleDecides(k) || !set && !cfg.Web.Admin.ConsoleReadOnly {
			continue
		}
		return closedKey(cfg, k, fmt.Sprintf("[web.admin] console_edit with %q", config.GroupOf(k)))
	}
	return nil
}

// closedKey is ErrNotAllowed for a key the console does not decide: it
// names what does and, for the file, the permission that would change it.
func closedKey(cfg *config.Config, key, permission string) error {
	switch {
	case cfg.Web.Admin.ConsoleReadOnly:
		return notAllowed(cfg, "")
	case cfg.GivenBy(key) == config.OriginEnvironment:
		return fmt.Errorf("%w: %s is set by an environment variable: change it there", api.ErrNotAllowed, key)
	case cfg.GivenBy(key) == config.OriginFile:
		return fmt.Errorf("%w: %s is set in the configuration file: change it there, or set %s", api.ErrNotAllowed, key, permission)
	}
	return notAllowed(cfg, permission)
}

// notAllowed is ErrNotAllowed naming the permission of the file that
// would allow the change; console_read_only forbids everything.
func notAllowed(cfg *config.Config, key string) error {
	if cfg.Web.Admin.ConsoleReadOnly {
		return fmt.Errorf("%w: [web.admin] console_read_only = true", api.ErrNotAllowed)
	}
	return fmt.Errorf("%w: set %s", api.ErrNotAllowed, key)
}

// editKey names the permission of the file that lets the console change
// the profile name.
func editKey(name string, p *config.Profile) string {
	if p.FromConsole() {
		return "[web.admin] console_apps = true"
	}
	return fmt.Sprintf("profile.%s.console = %q", name, config.ConsoleEdit)
}

// policyDiff names the keys whose stored value differs between a and b.
func policyDiff(a, b vault.PolicyOverride) []string {
	var out []string
	num := func(key string, x, y *int) {
		if (x == nil) != (y == nil) || (x != nil && *x != *y) {
			out = append(out, keyPolicyPrefix+key)
		}
	}
	flag := func(key string, x, y *bool) {
		if (x == nil) != (y == nil) || (x != nil && *x != *y) {
			out = append(out, keyPolicyPrefix+key)
		}
	}
	num("min_length", a.MinLength, b.MinLength)
	num("max_length", a.MaxLength, b.MaxLength)
	flag("require_upper", a.RequireUpper, b.RequireUpper)
	flag("require_lower", a.RequireLower, b.RequireLower)
	flag("require_digit", a.RequireDigit, b.RequireDigit)
	flag("require_symbol", a.RequireSymbol, b.RequireSymbol)
	flag("ascii_only", a.ASCIIOnly, b.ASCIIOnly)
	flag("deny_username", a.DenyUsername, b.DenyUsername)
	flag("deny_org_words", a.DenyOrgWords, b.DenyOrgWords)
	list := func(key string, x, y *[]string) {
		if (x == nil) != (y == nil) || (x != nil && !slices.Equal(*x, *y)) {
			out = append(out, keyPolicyPrefix+key)
		}
	}
	list("deny_words", a.DenyWords, b.DenyWords)
	num("history", a.History, b.History)
	list("breached_urls", a.BreachedURLs, b.BreachedURLs)
	if (a.BreachedRefresh == nil) != (b.BreachedRefresh == nil) || (a.BreachedRefresh != nil && *a.BreachedRefresh != *b.BreachedRefresh) {
		out = append(out, keyPolicyPrefix+"breached_refresh")
	}
	num("breached_max_entries", a.BreachedMaxEntries, b.BreachedMaxEntries)
	secs := func(key string, x, y *int64) {
		if (x == nil) != (y == nil) || (x != nil && *x != *y) {
			out = append(out, keyPolicyPrefix+key)
		}
	}
	secs("max_age", a.MaxAge, b.MaxAge)
	secs("console_max_age", a.ConsoleMaxAge, b.ConsoleMaxAge)
	secs("expire_warning", a.ExpireWarning, b.ExpireWarning)
	secs("inactive_lock_after", a.InactiveLockAfter, b.InactiveLockAfter)
	secs("app_inactive_after", a.AppInactiveAfter, b.AppInactiveAfter)
	secs("inactive_warning", a.InactiveWarning, b.InactiveWarning)
	if (a.BreachedOnSignIn == nil) != (b.BreachedOnSignIn == nil) || (a.BreachedOnSignIn != nil && *a.BreachedOnSignIn != *b.BreachedOnSignIn) {
		out = append(out, keyPolicyPrefix+"breached_on_sign_in")
	}
	return out
}

// pageDiff names the keys whose stored value differs between a and b.
func pageDiff(a, b vault.PageOverride) []string {
	var out []string
	differ := func(key string, changed bool) {
		if changed {
			out = append(out, key)
		}
	}
	text := func(x, y *string) bool { return (x == nil) != (y == nil) || (x != nil && *x != *y) }
	num := func(x, y *int) bool { return (x == nil) != (y == nil) || (x != nil && *x != *y) }
	differ(keyGeneratorPrefix+"kind", text(a.Generator.Kind, b.Generator.Kind))
	differ(keyGeneratorPrefix+"words", num(a.Generator.Words, b.Generator.Words))
	differ(keyGeneratorPrefix+"length", num(a.Generator.Length, b.Generator.Length))
	differ(keyPagePassword, text(a.Password, b.Password))
	differ(keyOrgName, text(a.OrgName, b.OrgName))
	differ(keySupportContacts, text(a.SupportContacts, b.SupportContacts))
	differ(keyTermsURL, text(a.TermsURL, b.TermsURL))
	differ(keySubtitleUK, text(a.SubtitleUK, b.SubtitleUK))
	differ(keySubtitleEN, text(a.SubtitleEN, b.SubtitleEN))
	differ(keyPageStyle, text(a.Style, b.Style))
	differ(keyPageColor, text(a.Color, b.Color))
	differ(keyPageBackground, text(a.Background, b.Background))
	differ(keyPasswordName, text(a.DirectoryPasswordName, b.DirectoryPasswordName))
	differ(keyUsernameHint, text(a.UsernameHint, b.UsernameHint))
	differ(keyUsernameHintUK, text(a.UsernameHintUK, b.UsernameHintUK))
	differ(keyUsernameHintEN, text(a.UsernameHintEN, b.UsernameHintEN))
	differ(keyPageInstall, (a.Install == nil) != (b.Install == nil) || (a.Install != nil && *a.Install != *b.Install))
	return out
}

// privacyDiff names the keys whose stored value differs between a and b.
func privacyDiff(a, b privacy.TermsOverride) []string {
	var out []string
	text := func(key string, x, y *string) {
		if (x == nil) != (y == nil) || (x != nil && *x != *y) {
			out = append(out, keyPrivacyPrefix+key)
		}
	}
	text("controller_name", a.ControllerName, b.ControllerName)
	text("controller_address", a.ControllerAddress, b.ControllerAddress)
	text("contact", a.Contact, b.Contact)
	for _, r := range config.PrivacyRanges {
		x, okX := a.Days[r.Key]
		y, okY := b.Days[r.Key]
		if okX != okY || x != y {
			out = append(out, keyPrivacyPrefix+r.Key)
		}
	}
	return out
}

// checkPrivacySettings checks the stored values of [privacy] and names
// the ones that change.
func checkPrivacySettings(cfg *config.Config, v *vaultState, want privacy.TermsOverride) ([]string, error) {
	p := v.section()
	if p == nil {
		if !want.Empty() {
			return nil, api.ErrNotVault
		}
		return nil, nil
	}
	if err := want.Validate(); err != nil {
		return nil, fmt.Errorf("%w: privacy: %v", api.ErrBadRequest, err) //nolint:errorlint // one sentinel, the cause as text
	}
	if terms := want.Only(cfg.ConsoleDecides).Apply(cfg.Privacy); terms.CheckChangeValues() != nil {
		return nil, fmt.Errorf("%w: privacy: change_values_days %v", api.ErrBadRequest, terms.CheckChangeValues()) //nolint:errorlint // one sentinel, the cause as text
	}
	cur, err := p.TermsOverride()
	if err != nil {
		return nil, privacyAPIError(err)
	}
	return privacyDiff(cur, want), nil
}

// checkPageSettings checks the wanted values of the user page and names
// the ones that differ from the stored ones. Without own passwords the
// page has neither a generator nor a choice of the password; values of
// them kept in the store stay as they are.
func (c *controller) checkPageSettings(v *vaultState, want vault.PageOverride, confirmed []string) ([]string, error) {
	d := c.daemon()
	if !d.cfg.GroupExists(config.GroupPortal) {
		if !want.Empty() {
			return nil, api.ErrNotVault
		}
		return nil, nil
	}
	cur, err := v.twofa.PageOverride()
	if err != nil {
		return nil, vaultAPIError(err)
	}
	if (want.Password != nil || want.DirectoryPasswordName != nil) && v.own != nil {
		return nil, fmt.Errorf("%w: page: password: server.mode = standalone has no passwords of a directory", api.ErrBadRequest)
	}
	if err := want.Validate(); err != nil {
		return nil, fmt.Errorf("%w: page: %v", api.ErrBadRequest, err) //nolint:errorlint // one sentinel, the cause as text
	}
	base, inForce := pageSettings(d.cfg), want.Only(d.cfg.ConsoleDecides)
	keys := pageDiff(cur, want)
	if v.pw == nil && slices.ContainsFunc(keys, func(k string) bool { return k == keyPagePassword || strings.HasPrefix(k, keyGeneratorPrefix) }) {
		return nil, api.ErrNotVault
	}
	if slices.ContainsFunc(keys, func(k string) bool { return strings.HasPrefix(k, keyUsernameHint) }) {
		if err := inForce.CheckHint(base); err != nil {
			return nil, fmt.Errorf("%w: page: %v", api.ErrBadRequest, err) //nolint:errorlint // one sentinel, the cause as text
		}
		if err := d.checkHintNames(inForce.Apply(base), confirmed); err != nil {
			return nil, err
		}
	}
	return keys, nil
}

// checkVaultSettings checks the password policy, which only the modes
// with own passwords have, and names the values that differ from the
// stored ones.
func (c *controller) checkVaultSettings(v *vaultState, want vault.PolicyOverride) ([]string, error) {
	if v.pw == nil {
		if !want.Empty() {
			return nil, api.ErrNotVault
		}
		return nil, nil
	}
	cur, err := v.pw.PolicyOverride()
	if err != nil {
		return nil, vaultAPIError(err)
	}
	cfg := c.daemon().cfg
	if want.BreachedURLs != nil {
		links := restoreLinks(*want.BreachedURLs, linkBases(cfg, cur)...)
		want.BreachedURLs = &links
	}
	inForce := want.Only(cfg.ConsoleDecides)
	if err := inForce.Apply(vaultSettings(cfg.Vault).Policy).Validate(); err != nil {
		return nil, fmt.Errorf("%w: policy: %v", api.ErrBadRequest, err) //nolint:errorlint // one sentinel, the cause as text
	}
	if err := checkBreachedSettings(cfg, want, cur); err != nil {
		return nil, err
	}
	if err := checkAgeSettings(want); err != nil {
		return nil, err
	}
	if err := checkInactivitySettings(cfg, want, inForce); err != nil {
		return nil, err
	}
	if err := checkOnSignIn(cfg, want, cur); err != nil {
		return nil, err
	}
	return policyDiff(cur, want), nil
}

// linkTTLChange checks the wanted lifetime of links (nil = the value of
// the configuration) and tells whether it differs from the stored one.
func linkTTLChange(v *vaultState, ttl *int64) (time.Duration, bool, error) {
	cur, has, err := v.twofa.LinkTTLOverride()
	if err != nil {
		return 0, false, vaultAPIError(err)
	}
	var want time.Duration
	if ttl != nil {
		if *ttl < seconds(vault.MinLinkTTL) || *ttl > seconds(vault.MaxLinkTTL) {
			return 0, false, fmt.Errorf("%w: link_ttl_s must be %d-%d", api.ErrBadRequest, seconds(vault.MinLinkTTL), seconds(vault.MaxLinkTTL))
		}
		want = time.Duration(*ttl) * time.Second
	}
	return want, has != (ttl != nil) || (has && cur != want), nil
}

// SetSettings implements webapi.Panel: the request is the full set of
// stored values. Everything is checked before anything is written.
func (c *controller) SetSettings(req webapi.SettingsRequest, by, ip string) (webapi.Settings, []string, error) {
	c.cfgMu.Lock()
	defer c.cfgMu.Unlock()
	v, err := c.vault()
	if err != nil {
		return webapi.Settings{}, nil, err
	}
	if v.Locked() {
		return webapi.Settings{}, nil, api.ErrStoreLocked
	}
	want, wantPage, wantPrivacy := orZero(req.Policy), orZero(req.Page), orZero(req.Privacy)
	keys, err := c.checkVaultSettings(v, want)
	if err != nil {
		return webapi.Settings{}, nil, err
	}
	pageKeys, err := c.checkPageSettings(v, wantPage, req.ConfirmNames)
	if err != nil {
		return webapi.Settings{}, nil, err
	}
	privacyKeys, err := checkPrivacySettings(c.daemon().cfg, v, wantPrivacy)
	if err != nil {
		return webapi.Settings{}, nil, err
	}
	wantTTL, linkChanged, err := linkTTLChange(v, req.LinkTTLS)
	if err != nil {
		return webapi.Settings{}, nil, err
	}
	changed := slices.Concat(keys, pageKeys, privacyKeys)
	if linkChanged {
		changed = append(changed, keyLinkTTL)
	}
	var wantLink *time.Duration
	if req.LinkTTLS != nil {
		wantLink = &wantTTL
	}
	if err := notAllowedKeys(c.daemon().cfg, changed, storedOf(wantLink, want, wantPage, wantPrivacy)); err != nil {
		return webapi.Settings{}, nil, err
	}
	before, err := v.readStored()
	if err != nil {
		return webapi.Settings{}, nil, err
	}
	// What was written before a failure is in force: it goes into the log.
	var done []string
	defer func() { v.logStored(c.daemon().cfg, before, done, by, ip) }()
	if len(keys) > 0 {
		if err := v.pw.SetPolicyOverride(want); err != nil {
			return webapi.Settings{}, nil, vaultAPIError(err)
		}
		done = append(done, keys...)
		v.rereadBreached()
		v.noteAges()
		v.noteInactive()
	}
	if linkChanged {
		if err := v.storeLinkTTL(req.LinkTTLS != nil, wantTTL); err != nil {
			return webapi.Settings{}, nil, vaultAPIError(err)
		}
		done = append(done, keyLinkTTL)
	}
	if len(pageKeys) > 0 {
		if err := v.twofa.SetPageOverride(wantPage); err != nil {
			return webapi.Settings{}, nil, vaultAPIError(err)
		}
		done = append(done, pageKeys...)
	}
	if len(privacyKeys) > 0 {
		if err := v.storeTerms(wantPrivacy); err != nil {
			return webapi.Settings{}, nil, err
		}
		done = append(done, privacyKeys...)
	}
	out, err := c.Settings()
	return out, done, err
}

// orZero is the value p points to; the zero value for none.
func orZero[T any](p *T) T {
	var v T
	if p != nil {
		v = *p
	}
	return v
}

// storeLinkTTL keeps the lifetime of the links, or goes back to the one
// of the configuration.
func (v *vaultState) storeLinkTTL(set bool, ttl time.Duration) error {
	if !set {
		return v.twofa.ResetLinkTTL()
	}
	return v.twofa.SetLinkTTL(ttl)
}

// storeTerms keeps the settings of the personal data section and applies
// them; ErrNotVault when a reload closed the section meanwhile.
func (v *vaultState) storeTerms(o privacy.TermsOverride) error {
	p := v.section()
	if p == nil {
		return api.ErrNotVault
	}
	if err := p.SetTermsOverride(o); err != nil {
		return privacyAPIError(err)
	}
	v.applyDirTerms()
	v.noteLogDays()
	return nil
}
