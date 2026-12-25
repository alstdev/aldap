package main

// This file: the lists of breached passwords by link (SPEC §31.8): the
// downloads, the list in force built from breached_file and the stored
// copies, the events and what /v1/breached shows. A link may carry a
// token: only its host leaves this file.

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"time"

	"aldap/internal/api"
	"aldap/internal/breached"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/vault"
)

// breachedDir is the folder of the copies in the store directory.
const breachedDir = "breached"

// breachedAfter is the timer of the downloads; tests replace it before
// the daemon starts.
var breachedAfter = time.After

// breachedProxy chooses the proxy of the downloads (HTTPS_PROXY); tests
// replace it.
var breachedProxy = http.ProxyFromEnvironment

// breachedList is the list in force with what it was built from, so that
// a reload or a refresh that changed nothing builds nothing.
type breachedList struct {
	// file identifies breached_file and holds its list while no copy by
	// link is merged with it.
	file     string
	fileList *vault.Breached
	fileSize int64
	// key identifies the merged list: the file, max_entries and the
	// versions of the copies.
	key    string
	merged *vault.Breached
	// entries are the entries of the file in force.
	fileEntries int
}

// breachedState runs the downloads (nil without links: proxy mode, or
// breached_check = "off").
type breachedState struct {
	upd     *breached.Updater
	started time.Time
	// client identifies the settings of the client in force.
	client string

	mu       sync.Mutex
	cfg      *config.Config // the configuration last followed
	settings breached.Settings
	// known: the settings are read (the store is readable when the
	// console may change them).
	known bool
	// missing is since when there is no list although the check is on;
	// zero with a list.
	missing time.Time
}

// startBreached prepares the downloads in vault and standalone mode. The
// list in force is the stored copies: the start needs no network.
func (v *vaultState) startBreached(cfg *config.Config) error {
	if cfg.Server.Mode != "vault" && cfg.Server.Mode != "standalone" {
		return nil
	}
	client, err := breachedClient(cfg.Vault.Policy)
	if err != nil {
		return fmt.Errorf("vault.policy.%w", err)
	}
	upd, err := breached.New(breached.Options{
		Dir: filepath.Join(cfg.Store.Dir, breachedDir), Client: client, Now: vaultClock, After: breachedAfter, Log: v.log,
		Changed: func() { v.applyBreached() }, Done: v.breachedDone,
	})
	if err != nil {
		return err
	}
	v.bl = &breachedState{upd: upd, started: vaultClock(), client: clientKey(cfg.Vault.Policy)}
	v.configureBreached(cfg)
	v.wg.Add(1)
	go func() {
		defer v.wg.Done()
		upd.Run(v.ctx)
	}()
	return nil
}

func breachedClient(p config.VaultPolicy) (*breached.Client, error) {
	return breached.NewClient(breached.ClientOptions{CAFile: p.BreachedCAFile, AllowPrivate: p.BreachedAllowPrivate, Proxy: breachedProxy})
}

func clientKey(p config.VaultPolicy) string {
	return fmt.Sprintf("%s|%t", p.BreachedCAFile, p.BreachedAllowPrivate)
}

// breachedSettings are the settings in force: the file, with the values
// the console keeps in the store when it may change them. false while
// the store is locked and the console may change them.
func (v *vaultState) breachedSettings(cfg *config.Config) (breached.Settings, bool) {
	p := cfg.Vault.Policy
	s := breached.Settings{URLs: p.BreachedURLs, Refresh: p.BreachedRefresh.D(), MaxEntries: p.BreachedMaxEntries}
	if p.BreachedCheck == "off" {
		return breached.Settings{Refresh: s.Refresh}, true
	}
	if !cfg.ConsoleMayEditGroup(config.GroupPolicy) || v.pw == nil {
		return s, true
	}
	o, err := v.pw.PolicyOverride()
	if err != nil {
		return s, false
	}
	return withBreachedOverride(s, o), true
}

// withBreachedOverride is s with the values of o.
func withBreachedOverride(s breached.Settings, o vault.PolicyOverride) breached.Settings {
	if o.BreachedURLs != nil {
		s.URLs = *o.BreachedURLs
	}
	if o.BreachedRefresh != nil {
		s.Refresh = time.Duration(*o.BreachedRefresh) * time.Second
	}
	if o.BreachedMaxEntries != nil {
		s.MaxEntries = *o.BreachedMaxEntries
	}
	return s
}

// configureBreached follows cfg and the values of the store: the
// downloads and the list in force.
func (v *vaultState) configureBreached(cfg *config.Config) {
	b := v.bl
	if b == nil {
		return
	}
	if key := clientKey(cfg.Vault.Policy); key != b.client {
		if client, err := breachedClient(cfg.Vault.Policy); err == nil {
			b.upd.SetClient(client)
			b.client = key
		} else {
			v.logger().Error("[vault.policy] breached_ca_file not applied: the previous one stays", "err", err)
		}
	}
	s, known := v.breachedSettings(cfg)
	b.mu.Lock()
	b.cfg, b.known = cfg, known
	if known {
		b.settings = s
	}
	b.mu.Unlock()
	if !known {
		return
	}
	b.upd.Configure(s)
	v.applyBreached()
}

// rereadBreached follows the values of the store again: after an unlock
// and after the console changed them.
func (v *vaultState) rereadBreached() {
	if v.bl == nil {
		return
	}
	v.bl.mu.Lock()
	cfg := v.bl.cfg
	v.bl.mu.Unlock()
	if cfg != nil {
		v.configureBreached(cfg)
	}
}

// breachedDone emits the event of a download; a confirmed copy (304)
// changes nothing and emits nothing.
func (v *vaultState) breachedDone(r breached.Result) {
	switch {
	case r.Reason != "":
		v.ev.Emit(events.Event{Event: events.BreachedListFailed, Level: events.LevelHigh,
			Data: map[string]any{"source_host": r.Host, "reason": r.Reason}})
	case !r.NotModified:
		v.ev.Emit(events.Event{Event: events.BreachedListUpdated, Level: events.LevelLow,
			Data: map[string]any{"source_host": r.Host, "entries": r.Entries}})
	}
}

// loadBreached returns the list of breached_file, read whole (an
// administrator chooses this file; breached_max_entries is for the
// lists by link). It is read again only when the file changed.
func (v *vaultState) loadBreached(path string) (*vault.Breached, error) {
	if path == "" {
		v.pwMu.Lock()
		v.breached.file, v.breached.fileList, v.breached.fileSize, v.breached.fileEntries = "", nil, 0, 0
		v.pwMu.Unlock()
		return nil, nil
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	id := fmt.Sprintf("%s|%d|%d", path, st.Size(), st.ModTime().UnixNano())
	v.pwMu.Lock()
	defer v.pwMu.Unlock()
	if b := v.breached; b.fileList != nil && b.file == id {
		return b.fileList, nil
	}
	list, err := vault.LoadBreached(path)
	if err != nil {
		return nil, err
	}
	v.breached.file, v.breached.fileList, v.breached.fileSize, v.breached.fileEntries = id, list, st.Size(), list.Len()
	v.logger().Info("list of breached passwords read", "entries", list.Len())
	return list, nil
}

// applyBreached builds the list in force from breached_file and the
// copies by link and hands it to the vault.
func (v *vaultState) applyBreached() {
	if v.pw == nil || v.bl == nil {
		return
	}
	defer v.noteBreached()
	v.pwMu.Lock()
	defer v.pwMu.Unlock()
	list := v.composeBreachedLocked(v.breached.fileList)
	v.pw.SetBreached(list)
}

// composeBreachedLocked merges file with the copies by link within the
// limit of all lists together; without copies it is file itself. pwMu
// is held.
func (v *vaultState) composeBreachedLocked(file *vault.Breached) *vault.Breached {
	b := v.bl
	if b == nil {
		return file
	}
	b.mu.Lock()
	maxEntries := b.settings.MaxEntries
	known := b.known
	b.mu.Unlock()
	if !known {
		return file
	}
	copies := b.upd.Copies()
	if len(copies) == 0 {
		b.upd.SetUsed(nil)
		return file
	}
	parts := []string{v.breached.file, fmt.Sprint(maxEntries)}
	for _, c := range copies {
		parts = append(parts, c.ID+"="+c.Version)
	}
	key := strings.Join(parts, ";")
	if v.breached.merged != nil && v.breached.key == key {
		return v.breached.merged
	}
	lists := []*vault.Breached{file}
	used := map[string]int{}
	total := v.breached.fileSize
	for _, c := range copies {
		if total+c.Size > vault.MaxBreachedFile {
			continue
		}
		l, err := c.Read(maxEntries)
		if err != nil {
			v.logger().Error("stored list of breached passwords damaged: it is downloaded again", "err", err)
			b.upd.Damaged(c.ID)
		}
		if l == nil {
			continue
		}
		total += c.Size
		used[c.ID] = l.Len()
		lists = append(lists, l)
	}
	b.upd.SetUsed(used)
	merged := vault.MergeBreached(lists...)
	v.breached.key, v.breached.merged = key, merged
	entries := 0
	if merged != nil { // nil when no copy could be read and there is no file
		entries = merged.Len()
	}
	v.logger().Info("lists of breached passwords merged", "sources", len(lists), "entries", entries)
	return merged
}

// noteBreached tells once that new passwords have to be compared with a list
// and there is none yet: until a list arrives they are accepted without it.
func (v *vaultState) noteBreached() {
	b := v.bl
	if b == nil || v.pw == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.known || b.cfg == nil {
		return
	}
	if b.cfg.Vault.Policy.BreachedCheck == "off" || v.pw.BreachedLen() > 0 {
		b.missing = time.Time{}
		return
	}
	if !b.missing.IsZero() {
		return
	}
	b.missing = vaultClock()
	v.logger().Warn("no list of breached passwords yet: new passwords are accepted without this check", "sources", len(b.settings.URLs))
	v.ev.Emit(events.Event{Event: events.BreachedListMissing, Level: events.LevelMedium, Data: map[string]any{"sources": len(b.settings.URLs)}})
}

// breachedAlerts tells that new passwords are accepted without a list.
func (d *daemon) breachedAlerts() []api.Alert {
	v := d.state.vault
	if v == nil || v.bl == nil {
		return nil
	}
	v.bl.mu.Lock()
	defer v.bl.mu.Unlock()
	if v.bl.missing.IsZero() {
		return nil
	}
	return []api.Alert{{Since: v.bl.missing}}
}

// BreachedStatus is GET /v1/breached.
func (v *vaultState) BreachedStatus(cfg *config.Config) api.BreachedStatus {
	out := api.BreachedStatus{Off: cfg.Vault.Policy.BreachedCheck == "off", Sources: []api.BreachedSource{}}
	v.pwMu.Lock()
	if v.breached.fileList != nil || v.breached.file != "" {
		out.File = &api.BreachedFile{Entries: v.breached.fileEntries, Size: v.breached.fileSize}
	}
	v.pwMu.Unlock()
	if v.pw != nil {
		out.Entries = v.pw.BreachedLen()
	}
	b := v.bl
	if b == nil {
		out.Refresh = cfg.Vault.Policy.BreachedRefresh.String()
		out.MaxEntries = cfg.Vault.Policy.BreachedMaxEntries
		return out
	}
	st := b.upd.Status()
	out.Refresh, out.MaxEntries, out.Updating = st.Refresh.String(), st.MaxEntries, st.Updating
	for _, s := range st.Sources {
		out.Sources = append(out.Sources, api.BreachedSource{Index: s.Index, Host: s.Host, LastSuccess: s.LastSuccess,
			LastAttempt: s.LastAttempt, Entries: s.Entries, Size: s.Size, Error: s.Error})
	}
	out.Stale = b.stale(st, vaultClock())
	return out
}

// stale: a list by link is older than twice the refresh interval; one
// that never arrived counts from the start of the core.
func (b *breachedState) stale(st breached.Status, now time.Time) bool {
	if len(st.Sources) == 0 {
		return false
	}
	ref := st.Oldest
	if ref.IsZero() {
		ref = b.started
	}
	return now.Sub(ref) > breached.StaleFactor*st.Refresh
}

// BreachedUpdate starts the downloads now.
func (v *vaultState) BreachedUpdate() error {
	if v.bl == nil || !v.bl.upd.UpdateNow() {
		return fmt.Errorf("%w: no link in breached_urls", api.ErrNotFound)
	}
	return nil
}

// checkBreachedSettings checks the values the console keeps for the
// lists by link, with the file in force; cur are the values stored now.
// Values sent back unchanged pass even when the file turned the check
// off, so the other settings can still be saved.
func checkBreachedSettings(cfg *config.Config, o, cur vault.PolicyOverride) error {
	if o.BreachedURLs == nil && o.BreachedRefresh == nil && o.BreachedMaxEntries == nil {
		return nil
	}
	p := cfg.Vault.Policy
	if p.BreachedCheck == "off" {
		if sameBreached(o, cur) {
			return nil
		}
		return fmt.Errorf("%w: vault.policy.breached_check = \"off\" in the file: no list is compared", api.ErrBadRequest)
	}
	if o.BreachedURLs != nil {
		for i, l := range *o.BreachedURLs {
			if isShownForm(l) {
				return fmt.Errorf("%w: vault.policy.breached_urls[%d]: a shortened link: type the whole link", api.ErrBadRequest, i)
			}
		}
	}
	s := withBreachedOverride(breached.Settings{URLs: p.BreachedURLs, Refresh: p.BreachedRefresh.D(), MaxEntries: p.BreachedMaxEntries}, o)
	cp := p
	cp.BreachedURLs, cp.BreachedRefresh, cp.BreachedMaxEntries = s.URLs, config.Duration(s.Refresh), s.MaxEntries
	if p.BreachedFile == "" && len(s.URLs) == 0 {
		return fmt.Errorf("%w: vault.policy.breached_urls: at least one link: the file sets no breached_file", api.ErrBadRequest)
	}
	var rep config.Report
	config.ValidateBreachedURLs("vault.policy", &cp, &rep)
	if len(rep.Errors) > 0 {
		e := rep.Errors[0]
		return fmt.Errorf("%w: %s: %s", api.ErrBadRequest, e.Path, e.Msg)
	}
	return nil
}

// shownLink is a link as the settings show it: the scheme and the host;
// the rest may carry a token.
func shownLink(link string) string {
	if s, ok := config.ShownLink(link); ok {
		return s
	}
	return "https://…"
}

func shownLinks(links []string) []string {
	out := make([]string, len(links))
	for i, l := range links {
		out[i] = shownLink(l)
	}
	return out
}

// sameBreached reports whether a and b keep the same values of the lists
// by link.
func sameBreached(a, b vault.PolicyOverride) bool {
	return reflect.DeepEqual(a.BreachedURLs, b.BreachedURLs) && reflect.DeepEqual(a.BreachedRefresh, b.BreachedRefresh) &&
		reflect.DeepEqual(a.BreachedMaxEntries, b.BreachedMaxEntries)
}

// isShownForm reports a link in the form the settings show it, never a
// whole link: a line left so that no link in force matched it.
func isShownForm(link string) bool {
	return strings.HasSuffix(link, "/…") || link == "https://…"
}

// restoreLinks replaces each line that is the shown form of a link at the
// same position of one of bases, the first that matches, by that link.
// The other lines are kept as they are.
func restoreLinks(want []string, bases ...[]string) []string {
	out := make([]string, len(want))
	for i, l := range want {
		out[i] = l
		for _, base := range bases {
			if i < len(base) && l == shownLink(base[i]) {
				out[i] = base[i]
				break
			}
		}
	}
	return out
}

// breachedView is what the settings show of the lists by link.
func (v *vaultState) breachedView(cfg *config.Config, stored vault.PolicyOverride) api.BreachedSettings {
	p := cfg.Vault.Policy
	file := breached.Settings{URLs: p.BreachedURLs, Refresh: p.BreachedRefresh.D(), MaxEntries: p.BreachedMaxEntries}
	eff := file
	if p.BreachedCheck != "off" && cfg.ConsoleMayEditGroup(config.GroupPolicy) {
		eff = withBreachedOverride(file, stored)
	}
	onSignIn := p.BreachedOnSignIn
	if cfg.ConsoleMayEditGroup(config.GroupPolicy) && stored.BreachedOnSignIn != nil && consoleOnSignIn(onSignIn, *stored.BreachedOnSignIn) {
		onSignIn = *stored.BreachedOnSignIn
	}
	return api.BreachedSettings{File: p.BreachedFile != "", Off: p.BreachedCheck == "off",
		ConfiguredOnSignIn: p.BreachedOnSignIn, OnSignIn: onSignIn,
		ConfiguredURLs: shownLinks(file.URLs), ConfiguredRefreshS: seconds(file.Refresh), ConfiguredMaxEntries: file.MaxEntries,
		URLs: shownLinks(eff.URLs), RefreshS: seconds(eff.Refresh), MaxEntries: eff.MaxEntries,
		MaxURLs: config.VaultMaxBreachedURLs, MinRefreshS: seconds(config.VaultMinBreachedEvery), MaxRefreshS: seconds(config.VaultMaxBreachedEvery)}
}

// shownOverride is o with its links in their shown form.
func shownOverride(o vault.PolicyOverride) vault.PolicyOverride {
	if o.BreachedURLs != nil {
		l := shownLinks(*o.BreachedURLs)
		o.BreachedURLs = &l
	}
	return o
}

// linkBases are the links a shown line may stand for, the links in force
// first: the stored ones (in force when the console may change the group
// policy) and those of the file.
func linkBases(cfg *config.Config, stored vault.PolicyOverride) [][]string {
	file := cfg.Vault.Policy.BreachedURLs
	if stored.BreachedURLs == nil {
		return [][]string{file}
	}
	if cfg.ConsoleMayEditGroup(config.GroupPolicy) {
		return [][]string{*stored.BreachedURLs, file}
	}
	return [][]string{file, *stored.BreachedURLs}
}

// BreachedStatus implements api.Breached.
func (c *controller) BreachedStatus() api.BreachedStatus {
	d := c.daemon()
	if d.state.vault == nil {
		return api.BreachedStatus{Off: true, Sources: []api.BreachedSource{}}
	}
	return d.state.vault.BreachedStatus(d.cfg)
}

// BreachedUpdate implements api.Breached.
func (c *controller) BreachedUpdate() error {
	v := c.daemon().state.vault
	if v == nil {
		return api.ErrNotVault
	}
	return v.BreachedUpdate()
}
