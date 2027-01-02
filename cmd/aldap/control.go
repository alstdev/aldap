package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/BurntSushi/toml"

	"aldap/internal/api"
	"aldap/internal/cache"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/migrate"
	"aldap/internal/privacy"
	"aldap/internal/tlsutil"
	"aldap/internal/upstream"
	"aldap/internal/vdir"
)

// backupLayout names aldap.toml.bak.<ts> (UTC).
const backupLayout = "20060102T150405Z"

// reloadRequest asks the serve loop for a reload and waits for the outcome.
type reloadRequest struct {
	done chan error
	// by and ip are who made the change that is to apply and from where; ""
	// for a change of the file.
	by, ip string
}

// controller is the api.Backend of the process: it follows the current
// daemon across reloads, routes reloads through the serve loop (which owns
// the daemon) and serializes configuration changes.
type controller struct {
	path     string
	required bool
	o        daemonOptions
	now      func() time.Time

	cur  atomic.Pointer[daemon]
	reqs chan reloadRequest
	// cfgMu serializes PUT /v1/config (validate, write, reload, rollback).
	cfgMu sync.Mutex
	// draftMu serializes the changes of the drafts of the console; taken
	// after cfgMu when both are needed.
	draftMu sync.Mutex
	// pending holds the console links administrators are taking.
	pending enrolments
	// ownTOTP holds the 2FA secrets people confirm on the user page.
	ownTOTP enrolments
	// linkTOTP holds the 2FA secrets people confirm with a link for
	// connecting 2FA.
	linkTOTP enrolments
	// selfTOTP holds the 2FA secrets people confirm in the window of
	// [web.portal] self_enroll_until.
	selfTOTP enrolments
	// apiSrv is the API server, which collects the diagnostic bundle of
	// the console.
	apiSrv atomic.Pointer[api.Server]
	// apiOpen is what the API of this process listens with.
	apiOpen atomic.Pointer[config.Config]
}

func newController(path string, required bool, o daemonOptions, d *daemon) *controller {
	c := &controller{path: path, required: required, o: o, now: time.Now, reqs: make(chan reloadRequest)}
	c.cur.Store(d)
	if d.state == nil {
		return c
	}
	if v := d.state.vault; v != nil {
		f := basisFunc(c.privacyBasis)
		v.basis.Store(&f)
		keyOf := func(profile, name string) string { return c.daemon().signinKey(profile, name) }
		d.state.keyOf.Store(&keyOf)
		v.planned.Store(&plannedHooks{lost: c.lostAccounts, account: func(key string) copyAccount { a, _ := c.daemon().copyOfKey(key); return a }, web: d.state.web.Load,
			named: func(name string) []string { return c.daemon().namedNow("", name) },
			there: func(ctx context.Context, key string) (bool, error) { return c.daemon().entryThere(ctx, key) }})
		c.watchUnlock(v)
	}
	return c
}

func (c *controller) daemon() *daemon { return c.cur.Load() }

// Profiles implements api.Backend.
func (c *controller) Profiles() []api.ProfileInfo {
	d := c.daemon()
	out := make([]api.ProfileInfo, 0, len(d.cfg.Profiles))
	for _, name := range sortedKeys(d.cfg.Profiles) {
		p := d.cfg.Profiles[name]
		info := api.ProfileInfo{Name: name, Mode: p.Mode, Transport: p.Transport, Listen: p.Listen, Upstream: p.Upstream,
			VirtualBase: p.VirtualBase, Bases: p.Bases, Cache: p.Cache.Mode, Title: p.Title}
		for _, src := range p.Sources {
			info.Sources = append(info.Sources, api.SourceInfo{Base: src.Base, Filtered: src.Filter != ""})
		}
		out = append(out, info)
	}
	return out
}

// Upstreams implements api.Backend.
func (c *controller) Upstreams() map[string][]upstream.ServerStatus {
	d := c.daemon()
	out := make(map[string][]upstream.ServerStatus, len(d.upstreams))
	for name, u := range d.upstreams {
		out[name] = u.Status()
	}
	return out
}

// Ready implements api.Backend: every proxy profile needs an upstream
// server up, and in server.mode = standalone, whose profiles answer from
// the own directory, the store is unlocked (SPEC §7 /readyz).
func (c *controller) Ready() bool {
	d := c.daemon()
	if v := d.state.vault; d.cfg.Server.Mode == "standalone" {
		return v != nil && v.dir != nil && !v.st.Locked()
	}
	for _, sp := range d.profiles {
		if sp.cfg.Mode != "proxy" {
			continue
		}
		u, ok := d.upstreams[sp.cfg.Upstream]
		if !ok || !u.Healthy() {
			return false
		}
	}
	return true
}

// Test implements api.Backend.
func (c *controller) Test(ctx context.Context, profile string, req vdir.TestRequest) (vdir.TestResult, error) {
	for _, sp := range c.daemon().profiles {
		if sp.name == profile {
			return sp.dir.Test(ctx, req), nil
		}
	}
	return vdir.TestResult{}, fmt.Errorf("profile %q: %w", profile, api.ErrNotFound)
}

// Sync implements api.Backend: it asks the replica loop of the profile
// for a sync now (202; the outcome is replica_synced/replica_sync_failed).
func (c *controller) Sync(_ context.Context, profile string) error {
	r, err := c.replicaOf(profile)
	if err != nil {
		return err
	}
	r.Trigger()
	return nil
}

// ConfigTOML implements api.Backend: the effective configuration (file,
// includes, environment, defaults) with every secret.Inline rendered "***".
func (c *controller) ConfigTOML() ([]byte, error) {
	// The values of the console are not of the file: they stay out.
	cfg := c.daemon().fileConfig()
	var b bytes.Buffer
	enc := toml.NewEncoder(&b)
	if err := enc.Encode(cfg); err != nil {
		return nil, fmt.Errorf("encode configuration: %w", err)
	}
	// The named tables are decoded on their own (toml:"-" in config.Config).
	named := map[string]any{"upstream": cfg.Upstreams, "profile": cfg.Profiles}
	if err := enc.Encode(named); err != nil {
		return nil, fmt.Errorf("encode configuration: %w", err)
	}
	return b.Bytes(), nil
}

// Reload implements api.Backend through the serve loop. A caller that goes
// away before the loop takes the request changes nothing. After that the
// outcome is waited for whatever happens to the caller: what follows, an
// undo or the record of the change, has to match what is in force.
func (c *controller) Reload(ctx context.Context) error { return c.reloadAs(ctx, "", "") }

// reloadAs is Reload for a change by made from ip: the events of the change
// name them.
func (c *controller) reloadAs(ctx context.Context, by, ip string) error {
	if err := ctx.Err(); err != nil {
		return err // the loop may be ready to take the request as well
	}
	req := reloadRequest{done: make(chan error, 1), by: by, ip: ip}
	select {
	case c.reqs <- req:
	case <-ctx.Done():
		return ctx.Err()
	}
	return <-req.done
}

// validate loads body as if it were the configuration file (includes and
// environment apply) and runs the strict validator without touching disk.
func (c *controller) validate(body []byte) error {
	l := config.Loader{ReadFile: func(p string) ([]byte, error) {
		if p == c.path {
			return body, nil
		}
		return config.ReadInclude(p)
	}}
	cfg, err := l.Load(c.path, true)
	if err != nil {
		return fmt.Errorf("%w: %v", api.ErrInvalidConfig, err) //nolint:errorlint // one sentinel, the cause as text
	}
	if rep := (config.Validator{StrictFiles: true, Secrets: c.o.Secrets}).Validate(cfg); !rep.OK() {
		return fmt.Errorf("%w:\n%s", api.ErrInvalidConfig, rep.Error())
	}
	merged := cfg
	if state := c.daemon().state; state != nil {
		merged, _ = applyConsole(cfg, state.vault, c.o.Secrets, slog.New(slog.DiscardHandler), nil)
	}
	if in := newlyUnplaced(c.daemon().cfg, merged); len(in) > 0 {
		return fmt.Errorf("%w: %s: %s", api.ErrInvalidConfig, in[0].Path, in[0].Msg)
	}
	if _, _, err := prepareAuth(merged, c.o, nil); err != nil {
		return fmt.Errorf("%w: %v", api.ErrInvalidConfig, err) //nolint:errorlint // one sentinel, the cause as text
	}
	return nil
}

// ValidateConfig implements api.Backend (PUT /v1/config?dry_run=true):
// the checks of ApplyConfig without touching the file or the daemon.
func (c *controller) ValidateConfig(_ context.Context, body []byte) error {
	if c.path == "" {
		return api.ErrNoConfigFile
	}
	return c.validate(body)
}

// Record implements api.Backend for POST /v1/profiles/{name}/record:
// starts or stops the recorder of the profile ([profile.<name>.record]).
// The state lasts until the process exits or the record section changes;
// it is not written to the configuration.
func (c *controller) Record(_ context.Context, profile string, on bool) error {
	d := c.daemon()
	if _, ok := d.cfg.Profiles[profile]; !ok {
		return fmt.Errorf("profile %q: %w", profile, api.ErrNotFound)
	}
	for _, sp := range d.profiles {
		if sp.name != profile || sp.rec == nil {
			continue
		}
		if !on {
			sp.rec.rec.Stop()
			return nil
		}
		if err := sp.rec.rec.Start(); err != nil {
			return fmt.Errorf("profile %q: %w", profile, err)
		}
		return nil
	}
	return fmt.Errorf("profile %q: %w", profile, api.ErrNoRecordFile)
}

// ApplyConfig implements api.Backend (SPEC §7 PUT /v1/config): validate in
// memory, back the current file up as aldap.toml.bak.<ts>, write the new
// one atomically, reload; a failed reload restores the previous file.
func (c *controller) ApplyConfig(ctx context.Context, body []byte) (api.ApplyResult, error) {
	if c.path == "" {
		return api.ApplyResult{}, api.ErrNoConfigFile
	}
	c.cfgMu.Lock()
	defer c.cfgMu.Unlock()
	if err := c.validate(body); err != nil {
		return api.ApplyResult{}, err
	}
	mode := fs.FileMode(0o600)
	prev, err := os.ReadFile(c.path)
	switch {
	case err == nil:
		if fi, serr := os.Stat(c.path); serr == nil {
			// Keep the operator's mode but never wider than 0640: the file
			// may now carry inline secrets (SPEC §3.5 warns above 0640).
			mode = fi.Mode().Perm() & 0o640
		}
	case errors.Is(err, fs.ErrNotExist):
		prev = nil
	default:
		return api.ApplyResult{}, fmt.Errorf("read %s: %w", c.path, err)
	}
	res := api.ApplyResult{}
	if prev != nil {
		if res.Backup, err = c.backup(prev, 0o600); err != nil {
			return api.ApplyResult{}, readOnly(err)
		}
	}
	if err := writeFileAtomic(c.path, body, mode); err != nil {
		return api.ApplyResult{}, readOnly(err)
	}
	actor, was := privacy.ActorOf(ctx), c.daemon().fileConfig()
	if err := c.reloadAs(ctx, actor.By, actor.IP); err != nil {
		if rerr := c.rollback(prev, mode); rerr != nil {
			return api.ApplyResult{}, fmt.Errorf("reload failed: %w; restoring the previous file failed too: %v", err, rerr) //nolint:errorlint // the reload error decides the status
		}
		return api.ApplyResult{}, fmt.Errorf("reload failed, previous file restored: %w", err)
	}
	now := c.daemon().fileConfig()
	for _, key := range c.overFile() {
		if k, err := now.LookupKey(key); err != nil || k.Secret || fileText(was, key) != fileText(now, key) {
			res.Overridden = append(res.Overridden, key)
		}
	}
	return res, nil
}

// fileText is the value the file gives key; "" when it gives none.
func fileText(cfg *config.Config, key string) string {
	if cfg.GivenBy(key) != config.OriginFile {
		return ""
	}
	text, err := cfg.KeyValue(key)
	if err != nil {
		return ""
	}
	return text
}

// overFile names the keys set in two places with two values, in the
// configuration file and in the console, that the console decides.
func (c *controller) overFile() []string {
	list, err := c.ConsoleValues()
	if err != nil {
		return nil // no store, or locked: the console decides nothing
	}
	file := c.daemon().fileConfig()
	var out []string
	for _, v := range list {
		if v.Applies && v.Given == config.OriginFile && (v.Secret || config.ShownLinks(v.Key, fileText(file, v.Key)) != v.Value) {
			out = append(out, v.Key)
		}
	}
	return slices.Compact(out)
}

// readOnly marks a write refused by a read-only file system or missing
// write permission (a configuration directory mounted :ro): the API then
// answers 409 config_read_only instead of an internal error.
func readOnly(err error) error {
	if errors.Is(err, syscall.EROFS) || errors.Is(err, fs.ErrPermission) {
		return fmt.Errorf("%w (edit the file on the host and reload): %v", api.ErrConfigReadOnly, err) //nolint:errorlint // one sentinel, the cause as text
	}
	return err
}

// backup writes prev to <path>.bak.<ts> without overwriting an older backup.
func (c *controller) backup(prev []byte, mode fs.FileMode) (string, error) {
	base := c.path + ".bak." + c.now().UTC().Format(backupLayout)
	name := base
	for i := 1; ; i++ {
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode) //nolint:gosec // G304: a new file next to the configuration, named by the core
		if errors.Is(err, fs.ErrExist) && i < 100 {
			name = fmt.Sprintf("%s.%d", base, i)
			continue
		}
		if err != nil {
			return "", fmt.Errorf("backup: %w", err)
		}
		_, werr := f.Write(prev)
		serr := f.Sync()
		cerr := f.Close()
		if err := errors.Join(werr, serr, cerr); err != nil {
			return "", fmt.Errorf("backup %s: %w", name, err)
		}
		return name, nil
	}
}

// rollback puts the previous file back after a failed reload; a file that
// did not exist before is removed again.
func (c *controller) rollback(prev []byte, mode fs.FileMode) error {
	if prev == nil {
		return os.Remove(c.path)
	}
	return writeFileAtomic(c.path, prev, mode)
}

// writeFileAtomic writes data to a temporary file in the same directory,
// syncs it and renames it over path, so readers see the old or the new
// content, never a mix.
func writeFileAtomic(path string, data []byte, mode fs.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, filepath.Base(path)+".tmp*")
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	tmp := f.Name()
	_, werr := f.Write(data)
	serr := f.Sync()
	merr := f.Chmod(mode)
	cerr := f.Close()
	if err := errors.Join(werr, serr, merr, cerr); err != nil {
		_ = os.Remove(tmp) //nolint:errcheck // our own temporary file
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp) //nolint:errcheck // our own temporary file
		return fmt.Errorf("write %s: %w", path, err)
	}
	if d, err := os.Open(dir); err == nil { //nolint:gosec // G304: the directory of the configuration, opened to sync it
		_ = d.Sync()  //nolint:errcheck // not supported everywhere
		_ = d.Close() //nolint:errcheck // read-only handle
	}
	return nil
}

// apiRuntime is the process-level API: it outlives reloads so a PUT
// /v1/config can wait for the reload it triggered.
type apiRuntime struct {
	srv    *api.Server
	tls    *liveTLS
	cancel context.CancelFunc
	wg     sync.WaitGroup
	// listen is the [api] transport the listeners were opened with.
	listen apiListen
	// opened keeps the configuration the addresses were opened with.
	opened func(*config.Config)
}

// apiListen are the [api] keys that need a restart to change.
type apiListen struct {
	Enabled       bool
	Listen        string
	MetricsListen string
	TLS           config.APITLS
	ClientAuth    string
	ClientCA      string
	IPC           string
}

func apiListenOf(cfg *config.Config) apiListen {
	a := cfg.API
	return apiListen{Enabled: a.Enabled, Listen: a.Listen, MetricsListen: a.Metrics.Listen, TLS: a.TLS, ClientAuth: a.ClientAuth, ClientCA: a.ClientCA, IPC: cfg.Server.IPCSocket}
}

// apiOptions wire the API to the controller and the state of d.
func apiOptions(d *daemon, ctl *controller, emergency api.EmergencyAdmin) api.Options {
	st := d.state
	o := api.Options{Backend: ctl, Vault: ctl, Logs: ctl, Settings: ctl, Admins: ctl, AdminLinks: ctl, Names: ctl, Requests: ctl, Drafts: ctl, Apps: ctl, Emergency: emergency, Bus: st.bus, Limiter: st.limiter, LockGuard: ctl, IDs: st.ids, Metrics: st.metrics, Events: st, Logger: d.log, Version: version}
	if st.vault != nil {
		o.Privacy, o.PrivacyOn = ctl, st.vault.sectionOn
		o.Approvals = ctl
	}
	if st.vault != nil && st.vault.inactive != nil {
		o.Inactivity = ctl
	}
	o.SigninHistory, o.Values = ctl, ctl
	if st.vault != nil && st.vault.pw != nil {
		o.Breached = ctl
		o.Ages = ctl
		o.Transition = func(profile string, until *time.Time, by, ip string) error {
			_, err := ctl.SetTransition(profile, until, by, ip)
			return err
		}
	}
	if st.vault != nil && st.vault.dir != nil {
		// Only server.mode = standalone has the own directory: elsewhere
		// /v1/dir answers 404 not_standalone.
		o.Directory = st.vault.dir
		o.Importer = st.vault.importer(func() *migrate.Source { return ctl.daemon().migrationSource() })
		o.Capture = ctl.setCapture
	}
	return o
}

// startAPI opens the IPC socket, the API listener ([api].enabled) and the
// separate metrics listener ([api.metrics].listen).
func startAPI(ctx context.Context, d *daemon, ctl *controller, web *webRuntime) (*apiRuntime, error) {
	rt := &apiRuntime{listen: apiListenOf(d.cfg)}
	rt.srv = api.New(apiOptions(d, ctl, web.srv))
	rt.srv.Apply(d.apiAuth)
	ctl.apiSrv.Store(rt.srv)
	rt.opened = ctl.apiOpen.Store
	rt.opened(d.cfg)
	d.state.apiWaits.Store(d.console.waitsAPI)
	ctx, rt.cancel = context.WithCancel(ctx)
	if err := rt.open(ctx, d); err != nil {
		rt.stop()
		return nil, err
	}
	return rt, nil
}

// open opens the IPC socket and, unless they wait for the values of the
// console, the addresses of the API on TCP.
func (rt *apiRuntime) open(ctx context.Context, d *daemon) error {
	ipc, err := api.ListenIPC(d.cfg.Server.IPCSocket)
	switch {
	case errors.Is(err, api.ErrIPCUnsupported):
		d.log.Warn("IPC socket unavailable on this platform, aldapctl needs --url and a token", "err", err)
	case err != nil:
		return fmt.Errorf("server.ipc_socket: %w", err)
	default:
		if err := rt.srv.ServeIPC(ipc); err != nil {
			return fmt.Errorf("server.ipc_socket: %w", err)
		}
	}
	if d.state.apiWaits.Load() {
		return nil
	}
	return rt.openTCP(ctx, d)
}

// openTCP opens every address the configuration gives the API on TCP, or
// none of them.
func (rt *apiRuntime) openTCP(ctx context.Context, d *daemon) error {
	addrs := apiAddresses(d.cfg)
	if len(addrs) == 0 {
		return nil
	}
	tlsCfg, err := rt.buildTLS(d)
	if err != nil {
		return err
	}
	lc := net.ListenConfig{}
	lns := make([]net.Listener, 0, len(addrs))
	for _, a := range addrs {
		ln, err := lc.Listen(ctx, "tcp", a.addr)
		if err == nil {
			lns = append(lns, ln)
			err = api.CheckTransport(ln.Addr(), tlsCfg != nil)
		}
		if err != nil {
			for _, ln := range lns {
				_ = ln.Close() //nolint:errcheck // nothing served on it
			}
			rt.tls = nil
			return fmt.Errorf("%s: %w", a.key, err)
		}
	}
	for i, a := range addrs {
		serve := rt.srv.ServeAPI
		if a.key == keyMetricsListen {
			serve = rt.srv.ServeMetrics
		}
		if err := serve(lns[i], tlsCfg); err != nil {
			return fmt.Errorf("%s: %w", a.key, err)
		}
	}
	if rt.tls != nil {
		rt.wg.Add(1)
		go func(l *liveTLS) {
			defer rt.wg.Done()
			d.certLoop(ctx, l)
		}(rt.tls)
	}
	return nil
}

// openWaiting opens the addresses of the API once a configuration has the
// values of the console for them. When it cannot, the API stays off the
// network and the next reload tries again.
func (rt *apiRuntime) openWaiting(ctx context.Context, d *daemon) {
	rt.listen = apiListenOf(d.cfg)
	rt.cancel() // nothing runs on it: only an open address does
	ctx, rt.cancel = context.WithCancel(ctx)
	if err := rt.openTCP(ctx, d); err != nil {
		d.log.Error("the API is not open on TCP; the next reload tries again", "err", err)
		d.events.Emit(events.Event{Event: events.ConfigReload, Level: events.LevelHigh, Data: map[string]any{"ok": false, "errors": []string{"the API is not open on TCP: " + err.Error()}}})
		return
	}
	d.state.apiWaits.Store(false)
	rt.opened(d.cfg)
}

// buildTLS returns the API TLS configuration: the built-in CA (tls.builtin),
// an external pair (tls.cert/key) or none (loopback only, enforced by
// api.CheckTransport on the bound address).
func (rt *apiRuntime) buildTLS(d *daemon) (*tls.Config, error) {
	o, on := rt.tlsOptions(d)
	if !on {
		if rt.listen.ClientAuth == "require" {
			return nil, errors.New("api.client_auth = require needs api.tls")
		}
		return nil, nil
	}
	l := &liveTLS{name: "api", log: d.log}
	if err := l.load(o); err != nil {
		return nil, fmt.Errorf("api.tls: %w", err)
	}
	rt.tls = l
	return l.config(), nil
}

// tlsOptions are the options of the certificate of the API with the paths
// the listener was opened with; false without TLS.
func (rt *apiRuntime) tlsOptions(d *daemon) (tlsutil.Options, bool) {
	a := rt.listen
	o := tlsutil.Options{Profile: "api", KeyType: tlsutil.KeyType(d.cfg.TLS.KeyType), MinVersion: d.cfg.TLS.MinVersion, LegacyCiphers: d.cfg.TLS.LegacyCiphers, ClientAuth: a.ClientAuth, ClientCA: a.ClientCA,
		AutoRenewBefore: d.cfg.TLS.AutoRenewBefore.D(), ExpiryAlertBefore: d.cfg.TLS.ExpiryAlertBefore.D(), NoPersist: true, Metrics: d.state.metrics, Logger: d.log, Events: d.events}
	switch {
	case a.TLS.Builtin:
		o.Mode, o.CADir, o.AutoInit = "builtin-ca", d.cfg.TLS.CADir, d.cfg.TLS.AutoInit
		o.SANs = certSANs([]string{a.Listen, a.MetricsListen}, d.cfg.TLS.SAN, d.hostname())
	case a.TLS.Cert != "":
		o.Mode, o.Cert, o.Key = "external", a.TLS.Cert, a.TLS.Key
	default:
		return o, false
	}
	return o, true
}

// reconfigure applies the reloaded [api] tokens, scopes, limits and
// metrics settings and reads the files of the certificate and of
// client_ca again; other listener changes need a restart (Stage 12).
//
// ctx is the one the core runs with: the addresses that waited for the
// values of the console open on it.
func (rt *apiRuntime) reconfigure(ctx context.Context, d *daemon) {
	rt.srv.Apply(d.apiAuth)
	if d.state.apiWaits.Load() {
		if !d.console.waitsAPI {
			rt.openWaiting(ctx, d)
		}
		return
	}
	if rt.tls != nil {
		o, _ := rt.tlsOptions(d)
		if err := rt.tls.load(o); err != nil {
			d.log.Error("api certificate not loaded again, the previous one stays in force", "err", err)
		}
	}
	if apiListenOf(d.cfg) != rt.listen {
		d.log.Warn("api listen, tls, client_auth or ipc_socket changed: takes effect after a restart")
	}
}

func (rt *apiRuntime) stop() {
	if rt.cancel != nil {
		rt.cancel()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rt.srv.Shutdown(ctx)
	rt.wg.Wait()
}

// hostname is the host name used for certificate SANs.
func (d *daemon) hostname() string {
	if d.opts.Hostname != "" {
		return d.opts.Hostname
	}
	h, err := os.Hostname()
	if err != nil {
		return ""
	}
	return h
}

// replicaOf returns the replica of a profile: ErrNotFound for an unknown
// profile, ErrNotReplica for one without cache.mode = replica.
func (c *controller) replicaOf(profile string) (*cache.Replica, error) {
	d := c.daemon()
	if _, ok := d.cfg.Profiles[profile]; !ok {
		return nil, fmt.Errorf("profile %q: %w", profile, api.ErrNotFound)
	}
	for _, sp := range d.profiles {
		if sp.name == profile && sp.cache != nil && sp.cache.replica != nil {
			return sp.cache.replica, nil
		}
	}
	return nil, fmt.Errorf("profile %q: %w", profile, api.ErrNotReplica)
}

// Replicas implements api.Backend.
func (c *controller) Replicas() []api.ReplicaStatus {
	out := []api.ReplicaStatus{}
	for _, sp := range c.daemon().profiles {
		if sp.cache == nil || sp.cache.replica == nil {
			continue
		}
		r := sp.cache.replica
		st := api.ReplicaStatus{Profile: sp.name}
		if age, n, ok := r.Stats(); ok {
			st.Synced, st.AgeS, st.Entries = true, int64(max(age, 0)/time.Second), n
			if s := r.Snapshot(); s != nil {
				st.Source = s.Source
			}
		}
		_, st.Held = r.HeldSnapshot()
		out = append(out, st)
	}
	return out
}

// heldView renders a held snapshot.
func heldView(profile string, h *cache.Held) api.HeldSnapshot {
	out := api.HeldSnapshot{Profile: profile, ID: h.ID, SyncedAt: h.Snap.At.UTC(), Before: h.Diff.Before, After: h.Diff.After,
		Lost: h.Diff.Lost, Percent: h.Diff.Percent, Changes: make([]api.HeldChange, 0, len(h.Diff.Changes))}
	for _, ch := range h.Diff.Changes {
		out.Changes = append(out.Changes, api.HeldChange{Account: ch.Account, DN: ch.DN, Change: ch.Change})
	}
	return out
}

// Held implements api.Backend.
func (c *controller) Held(profile string) (api.HeldSnapshot, error) {
	r, err := c.replicaOf(profile)
	if err != nil {
		return api.HeldSnapshot{}, err
	}
	h, ok := r.HeldSnapshot()
	if !ok {
		return api.HeldSnapshot{}, fmt.Errorf("profile %q: %w", profile, api.ErrNotHeld)
	}
	return heldView(profile, h), nil
}

// DecideHeld implements api.Backend.
func (c *controller) DecideHeld(profile string, approve bool, id, by string) (api.HeldSnapshot, error) {
	r, err := c.replicaOf(profile)
	if err != nil {
		return api.HeldSnapshot{}, err
	}
	h, err := r.Decide(id, approve, by)
	switch {
	case errors.Is(err, cache.ErrNoHeld):
		return api.HeldSnapshot{}, fmt.Errorf("profile %q: %w", profile, api.ErrNotHeld)
	case errors.Is(err, cache.ErrHeldChanged):
		return api.HeldSnapshot{}, fmt.Errorf("profile %q: %w", profile, api.ErrHeldChanged)
	case err != nil:
		return api.HeldSnapshot{}, err
	}
	return heldView(profile, h), nil
}
