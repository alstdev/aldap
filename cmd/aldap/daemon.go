package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"aldap/internal/api"
	"aldap/internal/applog"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/ids"
	"aldap/internal/listener"
	"aldap/internal/metrics"
	"aldap/internal/notify"
	"aldap/internal/profile"
	"aldap/internal/ratelimit"
	"aldap/internal/record"
	"aldap/internal/secret"
	"aldap/internal/signin"
	"aldap/internal/tlsutil"
	"aldap/internal/upstream"
	"aldap/internal/vdir"
	"aldap/internal/webapi"
)

// certCheckInterval is how often server certificates are checked for
// renewal and expiry.
const certCheckInterval = time.Hour

// sweepInterval is how often expired locks and attack timers are checked.
const sweepInterval = time.Second

// runtimeState is what survives a reload: the event bus (seq, ring buffer),
// the rate-limit tables and the detector state. serve creates one per
// process; tests may pass their own through daemonOptions.
type runtimeState struct {
	// log is the log of the process; its settings follow a reload.
	log          *applog.Log
	bus          *events.Bus
	limiter      *ratelimit.Limiter
	ids          *ids.Engine
	metrics      *metrics.Metrics
	notify       *notify.Notifier
	caches       cacheSet
	recorders    recorderSet
	lockdownAuto atomic.Bool
	// consoleInvalid is why values of the console do not apply, as last
	// reported.
	consoleInvalid atomic.Pointer[string]
	// apiStart is what the start left out of the values of the console
	// for the API; nil when nothing.
	apiStart atomic.Pointer[apiStart]
	// apiWaits: the API is not open on TCP yet, because the store was
	// locked and the console holds values for its start (SPEC §33.6).
	apiWaits atomic.Bool
	// vault is the store of a configuration with [store] (nil without).
	vault *vaultState
	// web is the web API once it started (after the first generation):
	// a password changed over LDAP ends the web sessions of its account.
	web atomic.Pointer[webapi.Server]
	// keyOf finds the record key of the account a sign-in names; set with
	// the first generation of a configuration with [store].
	keyOf atomic.Pointer[func(profile, name string) string]

	// Connection limiters keep counting the open connections across
	// reloads; a reload only changes their limits.
	global *listener.Limiter
	limMu  sync.Mutex
	perIP  map[string]*listener.IPLimiter

	// checked holds when each upstream was last checked on request
	// («Check now», SPEC §32.4), by name.
	checked sync.Map
	// clientBinds records the binds of the technical logins (SPEC §32.9).
	clientBinds *clientBindLog
	// times are how long the directories take to answer a bind.
	times upstream.Times
	// tech knows the addresses the technical logins signed in from.
	tech *techAddrs
	// disks watches the free space of the volumes (SPEC §42.2).
	disks *diskWatch
	// seals writes the seals of the logs and checks them (SPEC §43.6).
	seals *sealState
	// closed are the recipients of data that get none (SPEC §47.5).
	closed closedRecipients
}

// ipLimiter returns the per-IP connection limiter of a profile.
func (r *runtimeState) ipLimiter(profile string) *listener.IPLimiter {
	r.limMu.Lock()
	defer r.limMu.Unlock()
	l := r.perIP[profile]
	if l == nil {
		l = listener.NewIPLimiter(0)
		r.perIP[profile] = l
	}
	return l
}

// notifyQueue is the bus subscription size of the notifier.
const notifyQueue = 4096

// newRuntimeState builds the process-wide state from the first configuration.
func newRuntimeState(cfg *config.Config, root *applog.Log, host string, secrets secret.Resolver) (*runtimeState, error) {
	log := root.Logger()
	m := metrics.New(version, commit, date)
	bus, err := events.BusFromConfig(cfg.Events, events.Options{Host: host, Logger: log, Metrics: m})
	if err != nil {
		return nil, err
	}
	rs := &runtimeState{log: root, bus: bus, metrics: m, global: listener.NewLimiter(0), perIP: map[string]*listener.IPLimiter{}, clientBinds: newClientBindLog(time.Now())}
	rs.tech = newTechAddrs(rs, log)
	rs.clientBinds.tech = rs.tech
	rs.limiter = ratelimit.New(ratelimit.Options{Events: rs, Logger: log, Metrics: m})
	rs.ids = ids.New(cfg.Intrusion, ids.Options{Events: rs, Logger: log, OnAttack: rs.onAttack, OnAttackEnd: rs.onAttackEnd, Metrics: m})
	rs.notify = notify.New(notify.Options{Hostname: host, Version: version, Secrets: secrets, Logger: log, Metrics: m, UserAgent: "aldap/" + version})
	rs.notify.Start(bus.Subscribe(notifyQueue))
	rs.disks = newDiskWatch(rs, log)
	// Without [store] the store is neither created nor opened (SPEC §15.1).
	if cfg.Store.Enabled() {
		if rs.vault, err = openVault(cfg, log, rs, secrets); err != nil {
			rs.close()
			return nil, err
		}
		rs.vault.bus, rs.vault.tech = bus, rs.tech
		end := rs.endWebSessions
		rs.vault.endWeb.Store(&end)
		rs.tech.open(rs.vault.st)
		rs.vault.openSignins(bus, func(profile, name string) string {
			if keyOf := rs.keyOf.Load(); keyOf != nil {
				return (*keyOf)(profile, name)
			}
			return ""
		})
		rs.vault.openValues()
	}
	rs.seals = newSealState(rs.vault, bus, rs, log, cfg.Privacy.SealDir)
	if rs.vault != nil {
		rs.vault.seals = rs.seals
	}
	return rs, nil
}

// close writes the last records of the logs and their seal, closes the
// store, flushes the event sinks and delivers the queued notifications.
func (r *runtimeState) close() {
	if r.seals != nil {
		r.seals.stop()
	}
	if r.vault != nil {
		r.vault.stop()
	}
	if r.seals != nil {
		// The seal waits for the file only: a receiver that is down must
		// not take the time the last seal needs.
		r.bus.FlushLocal()
		r.seals.finish()
	}
	if r.vault != nil {
		r.vault.close()
	}
	r.recorders.closeAll()
	var wg sync.WaitGroup
	wg.Go(r.bus.Close)
	wg.Go(r.notify.Close)
	wg.Wait()
}

// Emit implements events.Sink: every event reaches the bus and the
// indicator scoring of the detectors.
func (r *runtimeState) Emit(e events.Event) {
	if keyOf := r.keyOf.Load(); keyOf != nil && e.Key == "" && e.Account != "" && signin.ResultOf(e.Event) != "" {
		e.Key = (*keyOf)(e.Profile, e.Account)
	}
	r.bus.Emit(e)
	r.ids.Note(e)
}

// onAttack marks the sources for the tarpit and enters lockdown when
// [ratelimit.lockdown].auto is set and the attack is high level.
func (r *runtimeState) onAttack(a ids.Attack) {
	for _, ip := range a.IPs {
		r.limiter.SetAttack(ip, true)
	}
	if a.Level == events.LevelHigh && r.lockdownAuto.Load() {
		r.limiter.SetLockdown(true, ratelimit.SourceIDs)
	}
}

func (r *runtimeState) onAttackEnd(a ids.Attack) {
	for _, ip := range a.IPs {
		r.limiter.SetAttack(ip, false)
	}
}

// daemonOptions tune a daemon build (tests inject writers and clocks).
type daemonOptions struct {
	// LogOut receives slog output and events (default stderr).
	LogOut io.Writer
	// Secrets resolves passwords (default secret.Default).
	Secrets secret.Resolver
	// Argon2 overrides the client_bind hash cost (tests).
	Argon2 profile.Argon2Params
	// NoPersistCerts keeps issued certificates in memory (tests).
	NoPersistCerts bool
	// Hostname overrides os.Hostname for certificate SANs.
	Hostname string
	// EventsOut receives the stdout event sink (default os.Stdout).
	EventsOut io.Writer
	// State is the process-wide runtime state (nil = created by buildDaemon).
	State *runtimeState
	// SystemLog also receives warnings and errors (Windows Event Log when
	// running as a service; nil = none).
	SystemLog systemLogger
	// Ready is called once the listeners and the API serve (service start).
	Ready func()
	// WebReady is called with the bound address of the web listener ("" =
	// no [web] listen); tests use it with listen port 0.
	WebReady func(addr string)
	// WebNow is the clock of the web API: sessions, sign-in counters and
	// 2FA codes (tests; default the system clock).
	WebNow func() time.Time
	// Inherited are the sockets passed by systemd (socket activation);
	// serve takes them over from the environment once per process.
	Inherited *inheritedSockets
}

// daemon is one built configuration: upstreams, profiles and listeners.
type daemon struct {
	cfg    *config.Config
	log    *slog.Logger
	events events.Sink
	opts   daemonOptions

	upstreams map[string]*upstream.Upstream
	// migration is the server of [migration] (server.mode = standalone);
	// nil without one.
	migration *migration
	profiles  []*servedProfile
	state     *runtimeState
	// warnings are the settings the validator finds weaker than recommended.
	warnings []config.Issue
	// console is what the values of the console did at the build: cfg is
	// the file with those that apply (SPEC §32.11).
	console consoleState
	// apiAuth and webAuth are the checked tokens and administrators of [api]
	// and [web]: the build refuses what cannot be used, so taking over
	// cannot fail with the former ones still in force.
	apiAuth *api.AuthSettings
	webAuth *webapi.AuthSettings
	// sinks and channels are the receivers of events and of notifications
	// of this configuration; adopt puts them in force.
	sinks    *events.Settings
	channels *notify.Settings

	mu      sync.Mutex
	cancel  context.CancelFunc
	wg      sync.WaitGroup // background loops of this generation
	started bool
	// pool is the socket pool while this generation is the serving one;
	// a reload hands it to the next generation.
	pool        *socketPool
	specs       []socketSpec
	stopOnce    sync.Once
	releaseOnce sync.Once
}

// servedProfile is one [profile.<name>] with its listeners.
type servedProfile struct {
	name   string
	cfg    *config.Profile
	tls    *tlsutil.Manager
	dir    *vdir.Directory
	cache  *profileCache
	shadow *record.Shadow
	rec    *profileRecorder
	addrs  []string
	// tech is the technical login of the application (nil: none).
	tech *techLogin
	// lcfg is the listener configuration of every address of the profile.
	lcfg listener.Config
}

// newLog is the log of the process with the settings of cfg; sys, when set,
// also receives warnings and errors.
func newLog(cfg *config.Config, out io.Writer, sys systemLogger) *applog.Log {
	return applog.New(out, logSettings(cfg), func(h slog.Handler) slog.Handler { return withSystemLog(h, sys) })
}

// logSettings are the settings of the log in force with cfg. With a store
// the events are kept there, and the log names nobody (SPEC §47.6).
func logSettings(cfg *config.Config) applog.Settings {
	lvl := slog.LevelInfo
	switch cfg.Server.LogLevel {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	}
	return applog.Settings{Level: lvl, JSON: cfg.Server.LogFormat == "json", People: !cfg.Store.Enabled()}
}

// rootLog is the one log of the process: a reload changes its settings
// (adopt).
func rootLog(cfg *config.Config, o daemonOptions) *applog.Log {
	if o.State != nil {
		return o.State.log
	}
	return newLog(cfg, o.LogOut, o.SystemLog)
}

// buildDaemon validates cfg (strict files) and constructs every component
// without opening sockets or touching the upstreams. The first build opens
// the store of [store]; a reload checks its new key sources against it.
func buildDaemon(cfg *config.Config, o daemonOptions) (d *daemon, err error) {
	if o.LogOut == nil {
		o.LogOut = os.Stderr
	}
	rep := config.Validator{StrictFiles: true, Secrets: o.Secrets}.Validate(cfg)
	if !rep.OK() {
		return nil, fmt.Errorf("configuration invalid:\n%s", rep.Error())
	}
	root := rootLog(cfg, o)
	log := root.Logger()
	if msg := platformWarning(hostOS); msg != "" && o.State == nil {
		log.Warn(msg)
	}
	for _, w := range rep.Warnings {
		log.Warn("configuration warning", "key", w.Path, "msg", w.Msg)
	}
	host := o.Hostname
	if host == "" {
		if h, err := os.Hostname(); err == nil {
			host = h
		}
	}
	state := o.State
	if state == nil {
		if state, err = newRuntimeState(cfg, root, host, o.Secrets); err != nil {
			return nil, err
		}
		defer func() {
			if err != nil {
				state.close()
			}
		}()
	} else {
		if err := reloadVault(state, cfg); err != nil {
			return nil, err
		}
	}
	var console consoleState
	if o.State == nil {
		cfg, console = startConsole(cfg, state, o, log)
	} else {
		cfg, console = reloadConsole(cfg, state, o, log)
	}
	d = &daemon{cfg: cfg, log: log, events: state, opts: o, upstreams: map[string]*upstream.Upstream{}, state: state, console: console}
	if err := d.prepare(); err != nil {
		return nil, err
	}
	defer func(built *daemon) { // d is nil by then
		if err != nil {
			built.discard()
		}
	}(d)
	consoleFailed(state, console)
	warnings := withPlain(rep.Warnings, cfg)
	for _, w := range warnings {
		if !slices.Contains(rep.Warnings, w) {
			log.Warn("configuration warning", "key", w.Path, "msg", w.Msg)
		}
	}
	d.warnings = warnings
	if err := d.buildUpstreams(); err != nil {
		return nil, err
	}
	if err := d.buildMigration(); err != nil {
		return nil, err
	}
	if err := d.buildProfiles(); err != nil {
		return nil, err
	}
	return d, nil
}

// prepare reads and checks the tokens, the receivers of events and the
// channels of notifications of this configuration. A start puts them in
// force at once: it has nothing else to go on with, and its events must
// reach the logs. A reload does it later (adopt).
func (d *daemon) prepare() (err error) {
	refused := d.refuser()
	if d.apiAuth, d.webAuth, err = prepareAuth(d.cfg, d.opts, refused); err != nil {
		return err
	}
	o := events.ConfigureOptions{Stdout: d.opts.EventsOut, Secrets: d.opts.Secrets, UserAgent: "aldap/" + version, Logger: d.log, Refused: refused}
	if v := d.state.vault; v != nil {
		o.FileDays = v.signinDays
	}
	if d.sinks, err = d.state.bus.Prepare(d.cfg.Events, o); err != nil {
		return err
	}
	if d.channels, err = d.state.notify.Prepare(d.cfg.Notify); err != nil {
		d.sinks.Discard()
		return err
	}
	if d.opts.State == nil {
		return d.adopt()
	}
	return nil
}

// discard closes the receivers and channels that adopt did not put in
// force; those in force stay.
func (d *daemon) discard() {
	d.sinks.Discard()
	d.channels.Discard()
}

// adopt gives what the generations share the settings of this one, with
// the values of the console: the level and the form of the log, the
// thresholds of the attack detectors, the receivers of events and the
// channels of notifications. A reload does it once the new generation has
// the listeners, so a refused configuration changes none of them.
func (d *daemon) adopt() error {
	d.state.log.Set(logSettings(d.cfg))
	d.state.ids.Reconfigure(d.cfg.Intrusion)
	d.state.lockdownAuto.Store(d.cfg.Ratelimit.Lockdown.Auto)
	d.state.bus.Apply(d.sinks)
	return d.state.notify.Apply(d.channels)
}

// prepareAuth reads and checks the tokens of the API and of the web
// containers and the values of the emergency administrator. refused gives
// what counts the refusals of a token that opens nothing (daemon.refuser).
func prepareAuth(cfg *config.Config, o daemonOptions, refused func(path string) func()) (*api.AuthSettings, *webapi.AuthSettings, error) {
	a, err := api.Prepare(cfg.API, o.Secrets, refused)
	if err != nil {
		return nil, nil, err
	}
	w, err := webapi.Prepare(cfg.Web, cfg.Ratelimit, cfg.TOTP, o.Secrets)
	if err != nil {
		return nil, nil, err
	}
	return a, w, nil
}

func (d *daemon) buildUpstreams() error {
	for _, name := range sortedKeys(d.cfg.Upstreams) {
		ucfg := d.cfg.Upstreams[name]
		pw, warns, err := d.opts.Secrets.Resolve(ucfg.BindPasswordSource())
		if err != nil {
			return fmt.Errorf("upstream.%s.bind_password: %w", name, err)
		}
		for _, w := range warns {
			d.log.Warn("secret warning", "key", "upstream."+name+".bind_password", "msg", w.Msg)
		}
		u, err := upstream.New(name, ucfg, pw.Reveal(), upstream.Options{Logger: d.log, Events: upstream.EventFunc(d.upstreamEvent), Metrics: d.state.metrics, Times: &d.state.times})
		if err != nil {
			return err
		}
		d.upstreams[name] = u
	}
	return nil
}

// upstreamEvent adapts package-local upstream events to the event stream.
func (d *daemon) upstreamEvent(e upstream.Event) {
	d.events.Emit(events.Event{Event: e.Kind, Level: e.Level, Upstream: e.Upstream, UpstreamServer: e.Server, Data: e.Data})
}

func (d *daemon) buildProfiles() error {
	for _, name := range sortedKeys(d.cfg.Profiles) {
		sp, err := d.buildProfile(name, d.cfg.Profiles[name])
		if err != nil {
			return err
		}
		d.profiles = append(d.profiles, sp)
	}
	// The own directory of server.mode = standalone is managed through the
	// API even before a profile serves it.
	if len(d.profiles) == 0 && d.cfg.Server.Mode != "standalone" {
		return errors.New("no profile to serve")
	}
	return nil
}

// profileSearcher picks the data source of a profile: the upstream for
// proxy, the own directory for proxy in server.mode = standalone, a Mock
// for mock, nothing for honeypot (SPEC §3.4 mode, §25.7).
func (d *daemon) profileSearcher(name string, pcfg *config.Profile) (vdir.Searcher, error) {
	if v := d.state.vault; pcfg.Mode == "proxy" && v != nil && v.own != nil {
		return v.own.src, nil
	}
	switch pcfg.Mode {
	case "mock":
		base := ""
		if len(pcfg.Bases) > 0 {
			base = pcfg.Bases[0]
		}
		m, err := vdir.LoadMock(pcfg.Mock.File, base)
		if err != nil {
			return nil, fmt.Errorf("profile.%s.mock.file: %w", name, err)
		}
		if len(pcfg.Bases) == 0 {
			pcfg.Bases = []string{m.BaseDN()}
		}
		d.log.Info("mock profile loaded", "profile", name, "file", pcfg.Mock.File, "entries", m.Len())
		return m, nil
	case "honeypot":
		d.log.Warn("honeypot profile: every bind and search is reported as a honeytoken hit", "profile", name)
		return nil, nil
	}
	up, ok := d.upstreams[pcfg.Upstream]
	if !ok {
		return nil, fmt.Errorf("profile.%s.upstream: unknown upstream %q", name, pcfg.Upstream)
	}
	return up, nil
}

// profileUpstream is the directory configuration a profile is compiled
// against: the own directory for a proxy profile of server.mode =
// standalone, its upstream otherwise.
func (d *daemon) profileUpstream(pcfg *config.Profile) *config.Upstream {
	if v := d.state.vault; pcfg.Mode == "proxy" && v != nil && v.own != nil {
		return ownUpstream
	}
	return d.cfg.Upstreams[pcfg.Upstream]
}

// checksDirectory reports whether the directory checks the user
// passwords of the profile: the account_directory lock closes it
// (SPEC §38.1).
func checksDirectory(p *config.Profile) bool {
	return p.Mode == "proxy" && p.Auth == "upstream"
}

func (d *daemon) buildProfile(name string, pcfg *config.Profile) (*servedProfile, error) {
	up, err := d.profileSearcher(name, pcfg)
	if err != nil {
		return nil, err
	}
	clientPW, err := d.clientPassword(name, pcfg)
	if err != nil {
		return nil, err
	}
	popts := profile.Options{ClientPassword: clientPW, Argon2: d.opts.Argon2}
	ucfg := d.profileUpstream(pcfg)
	rules, err := profile.Compile(name, pcfg, ucfg, popts)
	if err != nil {
		return nil, err
	}
	sp := &servedProfile{name: name, cfg: pcfg, addrs: pcfg.Listen}
	offersStartTLS := pcfg.Transport == listener.TransportStartTLS || pcfg.Transport == listener.TransportLDAPStartTLS
	guard, err := d.state.limiter.Policy(name, d.cfg.Ratelimit.With(pcfg.Ratelimit))
	if err != nil {
		return nil, fmt.Errorf("profile.%s: %w", name, err)
	}
	guard.SetDirectory(pcfg.Mode == "proxy", checksDirectory(pcfg))
	guard.SetTechnical(rules.TechnicalLogin(), func(ip string) bool { return d.state.tech.known(name, ip) })
	sp.tech = newTechLogin(pcfg, clientPW, d.cfg.Ratelimit.With(pcfg.Ratelimit))
	honeyLock := d.cfg.Intrusion.Honeytoken.LockDuration.D()
	if !d.cfg.Intrusion.Honeytoken.Enabled {
		honeyLock = 0
	}
	dopts := d.withStore(name, pcfg, vdir.Options{Logger: d.log, Events: d.events, Version: version, StartTLS: offersStartTLS,
		Guard: guard, Observer: d.state.ids, HoneytokenLock: honeyLock, Metrics: d.state.metrics, ClientBinds: d.state.clientBinds})
	if u, ok := up.(*upstream.Upstream); ok {
		// A refusal of the service account by the directory (SPEC §32.4).
		dopts.Service, dopts.UseCopy = u, d.cfg.UseCopyOnRefusal(pcfg)
		dopts.RequestTime = u.RequestTime
	}
	d.closeApp(name, &dopts)
	if sp.cache = d.state.caches.get(name, pcfg, ucfg, d.state.vault, d.events, d.log); sp.cache != nil {
		switch {
		case sp.cache.ttl != nil:
			dopts.Cache = sp.cache.ttl.Wrap(up)
		case sp.cache.replica != nil:
			dopts.Replica = sp.cache.replica
		}
	}
	if sp.shadow, err = d.buildShadow(name, pcfg, up, dopts.Cache, popts); err != nil {
		return nil, err
	}
	if sp.shadow != nil {
		dopts.Taps = append(dopts.Taps, sp.shadow)
	}
	if sp.rec = d.state.recorders.get(name, pcfg, d.log); sp.rec != nil {
		dopts.Taps = append(dopts.Taps, sp.rec.rec)
	}
	sp.dir = vdir.New(rules, up, dopts)
	if sp.cache != nil && sp.cache.disk != nil {
		sp.cache.disk.dir.Store(sp.dir)
	}
	lcfg, err := d.listenerConfig(name, pcfg, sp.dir)
	if err != nil {
		return nil, err
	}
	lcfg.ClientLogin = sp.tech.login()
	if pcfg.Transport != listener.TransportLDAP {
		sp.tls, err = d.buildTLS(name, pcfg)
		if err != nil {
			return nil, err
		}
		lcfg.TLS = sp.tls.Config()
	}
	if err := listener.Check(lcfg); err != nil {
		return nil, fmt.Errorf("profile.%s: %w", name, err)
	}
	sp.lcfg = lcfg
	return sp, nil
}

// clientPassword resolves the client_bind password of a profile ("" when
// the profile has no client_bind or keeps only a hash).
func (d *daemon) clientPassword(name string, pcfg *config.Profile) (string, error) {
	if pcfg.ClientBind.DN == "" || pcfg.ClientBind.PasswordHash.IsSet() {
		return "", nil
	}
	pw, warns, err := d.opts.Secrets.Resolve(pcfg.ClientBind.PasswordSource())
	if err != nil {
		return "", fmt.Errorf("profile.%s.client_bind.password: %w", name, err)
	}
	for _, w := range warns {
		d.log.Warn("secret warning", "key", "profile."+name+".client_bind.password", "msg", w.Msg)
	}
	if msg := shortClientPassword(pw.Reveal()); msg != "" {
		d.log.Warn("secret warning", "key", "profile."+name+".client_bind.password", "msg", msg)
	}
	return pw.Reveal(), nil
}

// listenerConfig is the listener configuration of a profile, without TLS.
func (d *daemon) listenerConfig(name string, pcfg *config.Profile, h listener.Handler) (listener.Config, error) {
	lcfg := listener.Config{
		Profile: name, Transport: pcfg.Transport, StartTLSRequired: pcfg.StartTLSRequired, Handler: h, Fingerprints: d.state.ids, Metrics: d.state.metrics,
		MaxRequestBytes: int64(pcfg.Limits.MaxRequestBytes), IdleTimeout: pcfg.Limits.IdleTimeout.D(),
		PerIP: d.state.ipLimiter(name), Global: d.state.global, Logger: d.log, Events: d.events,
	}
	if pp := pcfg.ProxyProtocol; pp.Enabled {
		var err error
		if lcfg.ProxyProtocol, err = listener.ParseProxyTrusted(pp.TrustedCIDRs); err != nil {
			return lcfg, fmt.Errorf("profile.%s.%w", name, err)
		}
	}
	return lcfg, nil
}

// effectiveTLS merges [profile.<name>.tls] over [tls].
func effectiveTLS(global config.TLS, o config.TLSOverride) config.TLS {
	t := global
	if o.Mode != nil {
		t.Mode = *o.Mode
	}
	if o.CADir != nil {
		t.CADir = *o.CADir
	}
	if o.AutoInit != nil {
		t.AutoInit = *o.AutoInit
	}
	if o.Cert != nil {
		t.Cert = *o.Cert
	}
	if o.Key != nil {
		t.Key = *o.Key
	}
	if o.AutoRenewBefore != nil {
		t.AutoRenewBefore = *o.AutoRenewBefore
	}
	if o.ExpiryAlertBefore != nil {
		t.ExpiryAlertBefore = *o.ExpiryAlertBefore
	}
	if o.SAN != nil {
		t.SAN = *o.SAN
	}
	if o.KeyType != nil {
		t.KeyType = *o.KeyType
	}
	if o.MinVersion != nil {
		t.MinVersion = *o.MinVersion
	}
	if o.LegacyCiphers != nil {
		t.LegacyCiphers = *o.LegacyCiphers
	}
	if o.ClientAuth != nil {
		t.ClientAuth = *o.ClientAuth
	}
	if o.ClientCA != nil {
		t.ClientCA = *o.ClientCA
	}
	return t
}

// certSANs lists the names a profile's certificate must cover: the listen
// hosts (or the host name and loopback for wildcard addresses) plus tls.san.
func certSANs(listen, extra []string, hostname string) tlsutil.SANs {
	names := make([]string, 0, len(listen)+len(extra))
	for _, addr := range listen {
		// A socket passed by systemd may listen anywhere: treat it like a
		// wildcard address.
		host, _, err := net.SplitHostPort(addr)
		if strings.HasPrefix(addr, config.ListenSystemdPrefix) {
			host, err = "", nil
		}
		if err != nil {
			continue
		}
		if host == "" || host == "0.0.0.0" || host == "::" {
			names = append(names, hostname, "localhost", "127.0.0.1", "::1")
			continue
		}
		names = append(names, host)
	}
	names = append(names, extra...)
	return tlsutil.ParseSANs(names...)
}

func (d *daemon) buildTLS(name string, pcfg *config.Profile) (*tlsutil.Manager, error) {
	t := effectiveTLS(d.cfg.TLS, pcfg.TLS)
	hostname := d.opts.Hostname
	if hostname == "" {
		h, err := os.Hostname()
		if err != nil {
			d.log.Warn("hostname unavailable, certificate gets no host name SAN", "err", err)
			h = ""
		}
		hostname = h
	}
	m, err := tlsutil.New(tlsutil.Options{
		Profile: name, Mode: t.Mode, CADir: t.CADir, AutoInit: t.AutoInit, Cert: t.Cert, Key: t.Key, KeyType: tlsutil.KeyType(t.KeyType),
		SANs: certSANs(pcfg.Listen, t.SAN, hostname), AutoRenewBefore: t.AutoRenewBefore.D(), ExpiryAlertBefore: t.ExpiryAlertBefore.D(),
		MinVersion: t.MinVersion, LegacyCiphers: t.LegacyCiphers, ClientAuth: t.ClientAuth, ClientCA: t.ClientCA, NoPersist: d.opts.NoPersistCerts, Metrics: d.state.metrics,
		Logger: d.log, Events: d.events,
	})
	if err != nil {
		return nil, fmt.Errorf("profile.%s.tls: %w", name, err)
	}
	return m, nil
}

// start opens every listener (failing fast when one address cannot be
// bound), starts the upstream health loops and the certificate checks.
func (d *daemon) start(ctx context.Context) error {
	return d.takeOver(ctx, newSocketPool(d.opts.Inherited), nil)
}

// startUpstreams starts the upstreams of the generation and the server of
// [migration].
func (d *daemon) startUpstreams(ctx context.Context) {
	for _, u := range d.upstreams {
		u.Start(ctx)
	}
	if d.migration != nil {
		d.migration.up.Start(ctx)
	}
}

// startStoreLoops starts the loops of the store: the selection of
// administrators, the NT hashes and the lookups of the lost accounts.
func (d *daemon) startStoreLoops(ctx context.Context) {
	v := d.state.vault
	if v == nil {
		return
	}
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		d.adminLoop(ctx)
	}()
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		d.ntLoop(ctx)
	}()
	if v.inactive != nil {
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			d.inactiveLoop(ctx)
		}()
	}
	if v.own == nil && d.cfg.PrivacySection() || len(d.cfg.Web.Admin.Groups()) > 0 {
		fn := lookupFunc(d.lookupState)
		v.lookup.Store(&fn)
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			d.lostLoop(ctx)
		}()
	}
}

// takeOver makes d the serving generation on pool. With old (a reload)
// the addresses that stay keep their sockets and connections, the
// profile rules are swapped atomically per listener, new addresses are
// opened and removed ones drained (SPEC §3.6); old is retired in the
// background once the requests it still serves have finished. When an
// address cannot be bound nothing changes and old keeps serving.
func (d *daemon) takeOver(ctx context.Context, pool *socketPool, old *daemon) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.started {
		return errors.New("daemon already started")
	}
	specs := d.sockets()
	if err := pool.open(ctx, specs); err != nil {
		return err
	}
	if old != nil {
		// The background loops (health checks, certificates, replica
		// sync, sweeps) move to the new generation; requests in flight
		// keep using old's upstreams until it is retired.
		old.handOver()
	}
	ctx, d.cancel = context.WithCancel(ctx)
	d.started = true
	d.pool, d.specs = pool, specs
	d.state.global.SetLimit(d.cfg.Server.MaxConnections)
	for _, sp := range d.profiles {
		d.state.ipLimiter(sp.name).SetLimit(sp.cfg.Limits.MaxConnsPerIP)
	}
	d.state.recorders.commit(d.profiles, d.log)
	logins := map[string]techLogin{}
	for _, sp := range d.profiles {
		if sp.tech != nil {
			logins[sp.name] = *sp.tech
		}
	}
	d.state.tech.commit(logins)
	if v := d.state.vault; v != nil {
		v.commit(d.cfg, d.log)
		v.setDirectory(d.cfg.Directory)
		v.places.configure(keyPlacesOf(d.cfg, d.profiles))
		v.registerReplicas(d.followedCopies())
		var own []ownReplica
		for _, sp := range d.profiles {
			if sp.cache != nil && sp.cache.replica != nil {
				own = append(own, ownReplica{rep: sp.cache.replica, fn: sp.dir.SyncReplica, profile: sp.name})
			}
		}
		v.registerOwnReplicas(own)
		if old == nil {
			v.start()
		}
	}
	d.state.seals.configure(d.cfg, d.log)
	d.state.seals.start()
	d.startUpstreams(ctx)
	if v := d.state.vault; v != nil {
		ask := askFunc(d.askDirectory)
		v.names.ask.Store(&ask)
	}
	names := make([]string, 0, len(d.profiles))
	for _, sp := range d.profiles {
		names = append(names, sp.name)
		if sp.tls != nil {
			d.wg.Add(1)
			go func() {
				defer d.wg.Done()
				d.certLoop(ctx, sp.tls)
			}()
		}
		if sp.cache != nil && sp.cache.replica != nil {
			d.wg.Add(1)
			go func() {
				defer d.wg.Done()
				sp.cache.replica.Run(ctx, sp.dir.SyncReplica)
			}()
		}
	}
	d.state.caches.commit(d.profiles)
	d.startStoreLoops(ctx)
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		d.sweepLoop(ctx)
	}()
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		d.state.disks.run(ctx, d.cfg)
	}()
	waits := pool.apply(d, specs)
	d.reportPlain()
	if old == nil {
		d.events.Emit(events.Event{Event: events.Startup, Level: events.LevelLow, Data: map[string]any{"version": version, "profiles": names}})
		d.log.Info("aldap started", "version", version, "profiles", names)
		d.tellRecipients(time.Now())
		return nil
	}
	timeout := d.cfg.Server.ShutdownTimeout.D()
	pool.background(func() { old.retire(waits, timeout) })
	return nil
}

// handOver stops the background loops of a replaced generation; its
// listeners now belong to the next one.
func (d *daemon) handOver() {
	d.mu.Lock()
	d.pool = nil
	cancel := d.cancel
	d.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	d.wg.Wait()
}

// retire waits (within timeout) for the requests that still run under a
// replaced generation, then releases its upstreams and shadow directories.
func (d *daemon) retire(waits []func(context.Context) error, timeout time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	for _, wait := range waits {
		if err := wait(ctx); err != nil {
			d.log.Warn("previous configuration still busy at shutdown_timeout, releasing it", "err", err)
			break
		}
	}
	d.release()
}

// release closes what a generation owns besides its listeners.
func (d *daemon) release() {
	d.releaseOnce.Do(func() {
		d.discard()
		for _, sp := range d.profiles {
			if sp.shadow != nil {
				sp.shadow.Close()
			}
		}
		for _, u := range d.upstreams {
			u.Close()
		}
		if d.migration != nil {
			d.migration.up.Close()
		}
	})
}

func (d *daemon) certLoop(ctx context.Context, m interface{ Check() }) {
	m.Check()
	t := time.NewTicker(certCheckInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.Check()
		}
	}
}

// sweepLoop expires locks and drives the attack timers of the detectors.
func (d *daemon) sweepLoop(ctx context.Context) {
	t := time.NewTicker(sweepInterval)
	defer t.Stop()
	window := d.cfg.Ratelimit.MaxWindow()
	for _, p := range d.cfg.Profiles {
		if w := d.cfg.Ratelimit.With(p.Ratelimit).MaxWindow(); w > window {
			window = w
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			d.state.limiter.Sweep(now, window)
			d.state.ids.Tick()
			d.state.tech.sweep(now)
			d.repeatRecipients(now)
			if v := d.state.vault; v != nil {
				v.sweep(now)
			}
			for _, sp := range d.profiles {
				if sp.cache != nil {
					sp.cache.sweep(sp.name, d.state.metrics)
				}
			}
		}
	}
}

// addrs returns the bound addresses of a profile (after start).
func (d *daemon) addrs(profileName string) []string {
	d.mu.Lock()
	pool := d.pool
	var specs []socketSpec
	for _, s := range d.specs {
		if s.profile.name == profileName {
			specs = append(specs, s)
		}
	}
	d.mu.Unlock()
	if pool == nil || len(specs) == 0 {
		return nil
	}
	return pool.addrs(specs)
}

// stop drains the listeners within shutdown_timeout (SPEC §5.3), stops
// the background loops, closes the upstreams and emits shutdown. A
// generation replaced by a reload no longer owns the listeners: stop only
// releases what it still holds.
func (d *daemon) stop() {
	d.stopOnce.Do(func() {
		d.mu.Lock()
		started, pool := d.started, d.pool
		d.pool = nil
		d.mu.Unlock()
		if pool != nil {
			ctx, cancel := context.WithTimeout(context.Background(), d.cfg.Server.ShutdownTimeout.D())
			pool.shutdown(ctx, d.log)
			cancel()
		}
		if started {
			d.cancel()
			d.wg.Wait()
		}
		d.release()
		if pool != nil {
			d.events.Emit(events.Event{Event: events.Shutdown, Level: events.LevelLow, Data: map[string]any{"version": version}})
			d.log.Info("aldap stopped")
		}
		d.state.bus.FlushLocal()
	})
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// loadDaemon reads and builds the configuration at path.
func loadDaemon(path string, required bool, o daemonOptions) (*daemon, error) {
	cfg, err := config.LoadFile(path, required)
	if err != nil {
		return nil, err
	}
	return buildDaemon(cfg, o)
}

// describeListen formats the listen addresses for log lines.
func describeListen(d *daemon) string {
	parts := make([]string, 0, len(d.profiles))
	for _, sp := range d.profiles {
		parts = append(parts, sp.name+"="+strings.Join(sp.addrs, ","))
	}
	return strings.Join(parts, " ")
}
