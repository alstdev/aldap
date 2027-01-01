package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"reflect"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"aldap/internal/api"
	"aldap/internal/approve"
	"aldap/internal/appstore"
	"aldap/internal/browsers"
	"aldap/internal/cfgstore"
	"aldap/internal/config"
	"aldap/internal/directory"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/inactivity"
	"aldap/internal/keyholder"
	"aldap/internal/pairing"
	"aldap/internal/privacy"
	"aldap/internal/secret"
	"aldap/internal/store"
	"aldap/internal/vault"
	"aldap/internal/vdir"
)

// openStore opens the store directory; TestProxyModeNoStore replaces it
// to prove that a configuration without [store] never calls it.
var openStore = store.Open

// newKeyholder builds the client of a Keyholder slot;
// TestAudit25e_SlotKey_WipedAfterUse replaces it to see the slot key the
// core hands over.
var newKeyholder = keyholder.New

// blockSweepInterval is how often expired ALDAP blocks are lifted.
const blockSweepInterval = 30 * time.Second

// Reasons of store_locked / store_unlocked (docs/events.schema.json).
const (
	reasonUnlocked      = "unlocked"
	reasonWrongKey      = "wrong_key"
	reasonInvalidHalf   = "invalid_half"
	reasonHalf1         = "half1_unreadable"
	reasonPending       = "pending"
	reasonKeyholderPref = "keyholder_"
)

// errUnlocked stops the Keyholder loop once the store is open.
var errUnlocked = errors.New("store already unlocked")

// vaultState is the store of a configuration with [store] (SPEC §16): it
// is opened once per process and survives reloads; the key sources may
// change on a reload only to ones that open this very store.
type vaultState struct {
	// ageCfg is the configuration the age of passwords follows and
	// ageNow the limits in force (age.go).
	ageCfg atomic.Pointer[config.Config]
	ageNow atomic.Pointer[ageLimits]
	// found counts the breached passwords found at sign-ins for the
	// channels (signin.go).
	found   breachedFound
	ev      events.Sink
	secrets secret.Resolver
	now     func() time.Time
	st      *store.Store
	blocks  *dirstate.Blocks
	// pw holds the own passwords (server.mode = vault or standalone; nil
	// otherwise).
	pw *vault.Vault
	// twofa keeps the links and the 2FA of the administrators from the
	// directory (SPEC §19.2). In vault mode it is pw; in proxy mode it is
	// a vault of its own that never holds a password.
	twofa *vault.Vault
	// dir is the own directory (server.mode = standalone; nil otherwise),
	// read from directory.db once the store is unlocked; own is what the
	// profiles, the panel and the user page read of it.
	dir *directory.Directory
	own *ownState
	// priv is the personal data section and privOn whether it works with
	// the configuration in force (section); basis builds the automatic
	// sections of its notice and is set by the controller.
	priv   *privacy.Service
	privOn atomic.Bool
	basis  atomic.Pointer[basisFunc]
	// plog is the log of actions with personal data (SPEC §27.6); without
	// the section it records the views of the user card only.
	plog *privacy.Log
	// dirBase are the settings of the own directory from the
	// configuration in force, before the stored mass_guard.
	dirBase atomic.Pointer[directory.Settings]
	// planned are what the planned deletion reads of the running
	// generation (planned.go); passMu serializes its passes, passAt is
	// when the last one ran and lastNames are the names of the accounts
	// of the copies the last time they were read, with the names kept of
	// known accounts that left them (vault mode).
	planned atomic.Pointer[plannedHooks]
	passMu  sync.Mutex
	// filesMu lets either a check of the logs read the files of the store or
	// compact write them anew.
	filesMu   sync.Mutex
	passAt    time.Time
	namesMu   sync.Mutex
	lastNames map[string]string

	mu     sync.Mutex
	log    *slog.Logger
	cfg    config.Store
	mode   string
	reason string // why the store is locked; "" once unlocked
	// lockedAt is since when the store is locked.
	lockedAt time.Time

	// fetchMu serializes the requests for the second half.
	fetchMu   sync.Mutex
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	lastSweep time.Time
	stopOnce  sync.Once

	// guardCfg is the [directory] guard in force (vault mode).
	guardCfg atomic.Pointer[dirstate.Guard]
	// replicas keep the directory copies of the running generation.
	repMu    sync.Mutex
	replicas []*replicaDisk
	// adminKick wakes the administrator selection loop after an unlock,
	// ntKick the NT hash loop (kickNT).
	adminKick chan struct{}
	ntKick    chan struct{}
	// admins caches the administrator selection of the store.
	adminMu      sync.Mutex
	admins       []dirstate.Admin
	adminsLoaded bool
	// adminKeys is the key scheme the selection of this process was read
	// with (adminKeysRead: one was read).
	adminKeys     dirstate.KeyScheme
	adminKeysRead bool
	// keys keeps the key schemes of the generic upstreams (vault mode).
	keys *keyMover
	// shared marks the accounts whose record key a person of another directory
	// has too.
	shared *sharedKeys

	// pwMu guards the [vault] settings of a reload between prepare and
	// commit, and the breached list in memory.
	pwMu      sync.Mutex
	pendingPW *vault.Config
	breached  breachedList
	// bl downloads the lists of breached passwords by link (nil in proxy
	// mode).
	bl *breachedState

	// bk runs the scheduled copies of the store (nil while
	// [store.backup] is off).
	bk *backupState
	// seals are those of the process; an unlock and a change of a term
	// wake them (SPEC §43.6, logseal.go).
	seals *sealState
	// ended keeps the list of deleted and blocked people outside the
	// store (SPEC §42.12, endedaccess.go).
	ended *endedAccess

	// browsers are the trusted browsers of people (SPEC §39.2).
	browsers *browsers.Service
	// systems are the trusted systems people connected with a code (SPEC
	// §36.7), pairedNames the ones that connect people so now.
	systems     *pairing.Service
	pairedNames atomic.Pointer[[]string]

	// approvals are the sign-ins that wait for the person (SPEC §36).
	approvals *approve.Queue

	// activity keeps the marks of activity of the accounts (SPEC §32.3).
	activity *dirstate.Activity
	// logins keeps the names the accounts had (SPEC §38.5).
	logins *dirstate.Logins
	// inactive keeps the lock for inactivity (SPEC §34; nil outside vault
	// and standalone); inactiveCfg is the configuration it follows and
	// inactiveKick asks for a pass over the accounts (inactive.go).
	inactive     *inactivity.Tracker
	inactiveCfg  atomic.Pointer[config.Config]
	inactiveKick chan struct{}
	// history is the sign-in history (SPEC §38.5, signinhistory.go); bus
	// the event bus it reads, nil until the runtime state starts it.
	history *signinState
	// values is the log of values (SPEC §42.3, changevalues.go).
	values *valuesState
	bus    *events.Bus
	// lostMu serializes the passes over the accounts that left the copies
	// or the selection (lost.go); seen holds the accounts of the copies
	// the last pass saw, and of the copies on disk read since; lost is
	// the index the profiles read; lostKick wakes the point lookups.
	lostMu   sync.Mutex
	seen     map[string]seenAccount
	lost     atomic.Pointer[lostIndex]
	lostKick chan struct{}
	// lookup looks up the state of an account in the directory: the one
	// of the running generation.
	lookup atomic.Pointer[lookupFunc]
	// adminUp names the upstream of the selection of administrators and
	// adminGroups its role groups (role → DN); guarded by adminMu.
	adminUp     string
	adminGroups map[string]string
	// apps keeps the applications of the console and the values the
	// console sets over applications of the file (SPEC §32.11);
	// onUnlock, set by the controller, applies them once the store opens.
	apps     *appstore.Service
	onUnlock atomic.Pointer[func()]
	// endWeb, set by the runtime state, ends the web sessions of an account.
	endWeb atomic.Pointer[func(key string)]
	// tech knows the addresses the technical logins signed in from (SPEC
	// §43.7); nil until the daemon is built.
	tech *techAddrs
	// cfgs keeps the drafts of the console and its values over keys of
	// the configuration file (SPEC §33.6).
	cfgs *cfgstore.Configs
}

// vaultClock is the clock of what the store checks by time: links and
// 2FA codes. Tests replace it before the daemon starts.
var vaultClock = time.Now

// openVault opens the store of cfg and, with a second half in a file,
// unlocks it; a Keyholder half is requested by start in the background.
// The store is never created here (aldapctl store init).
func openVault(cfg *config.Config, log *slog.Logger, ev events.Sink, secrets secret.Resolver) (*vaultState, error) {
	st, err := openStore(cfg.Store.Dir)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	v := &vaultState{ev: ev, secrets: secrets, now: vaultClock, st: st, log: log, cfg: cfg.Store, mode: cfg.Server.Mode, adminKick: make(chan struct{}, 1), ntKick: make(chan struct{}, 1),
		lostKick: make(chan struct{}, 1), lockedAt: vaultClock()}
	v.keys, v.shared = newKeyMover(v), &sharedKeys{v: v}
	v.ended = newEndedAccess(v, cfg.Privacy.SealDir)
	v.ctx, v.cancel = context.WithCancel(context.Background())
	v.blocks = dirstate.New(st, dirstate.Options{Events: ev, Logger: log, Changed: v.blocksChanged, Noted: v.keys.noted})
	v.plog = privacy.NewLog(st, vaultClock)
	v.activity = dirstate.NewActivity(st, vaultClock)
	v.logins = dirstate.NewLogins(st, vaultClock)
	v.browsers = browsers.New(st, ev, vaultClock)
	v.systems = pairing.New(st, pairing.Options{Events: ev, Now: vaultClock})
	v.approvals = approve.New(approve.Options{Events: ev, Now: vaultClock})
	v.inactive, v.inactiveKick = newInactive(cfg, st)
	v.apps = appstore.New(st, appstore.Options{Now: vaultClock})
	v.cfgs = cfgstore.New(st)
	fail := func(err error) (*vaultState, error) {
		v.cancel()
		_ = st.Close() //nolint:errcheck // the open error is the one to report
		return nil, fmt.Errorf("store: %w", err)
	}
	if err := v.openDirectory(cfg); err != nil {
		return fail(err)
	}
	half1, err := v.readHalf("store.key.half1_file", cfg.Store.Key.Half1File)
	if err != nil {
		return fail(err)
	}
	switch cfg.Store.Key.Half2() {
	case "file":
		half2, err := v.readHalf("store.key.half2_file", cfg.Store.Key.Half2File)
		if err != nil {
			wipe(half1)
			return fail(err)
		}
		err = st.Unlock(half1, half2)
		wipe(half1, half2)
		if err != nil {
			return fail(fmt.Errorf("%w (check store.key.half1_file and store.key.half2_file)", err))
		}
	default:
		wipe(half1)
		// The client is built now so that a bad slot key fails the start.
		_, key, err := v.keyholderClient(cfg.Store.Key.Keyholder)
		if err != nil {
			return fail(err)
		}
		wipe(key)
		v.reason = reasonPending
	}
	vc, err := v.vaultConfig(cfg)
	if err != nil {
		return fail(err)
	}
	if v.twofa, err = vault.New(vault.Options{Store: st, Events: ev, Logger: log, Now: vaultClock, Changed: v.noteSecret}, vc); err != nil {
		return fail(err)
	}
	if cfg.Server.Mode == "vault" || cfg.Server.Mode == "standalone" {
		v.pw = v.twofa
	}
	if err := v.openPrivacy(cfg); err != nil {
		return fail(err)
	}
	v.loadInactive()
	v.loadLogins()
	v.startLog()
	if err := v.ended.open(); errors.Is(err, directory.ErrAdopt) {
		return fail(err)
	}
	if !st.Locked() {
		v.mergeTOTP()
		v.rebuildLost()
	}
	if v.own != nil {
		v.wg.Add(1)
		go func() {
			defer v.wg.Done()
			v.ownExpiryLoop(v.ctx)
		}()
	}
	v.wg.Add(3)
	go func() {
		defer v.wg.Done()
		v.ended.run(v.ctx)
	}()
	go func() {
		defer v.wg.Done()
		v.remindLoop(v.ctx)
	}()
	go func() {
		defer v.wg.Done()
		v.plannedLoop(v.ctx)
	}()
	v.bk = v.startBackups(cfg)
	if err := v.startBreached(cfg); err != nil {
		return fail(err)
	}
	v.configureAges(cfg)
	v.startFound()
	log.Info("store opened", "dir", cfg.Store.Dir, "schema", st.Schema(), "locked", st.Locked())
	return v, nil
}

// openDirectory opens directory.db in server.mode = standalone (SPEC
// §16.1, §25.1). In the other modes none is created or opened, and a store
// that has one is refused: it holds the own directory of a standalone
// installation.
func (v *vaultState) openDirectory(cfg *config.Config) error {
	if cfg.Server.Mode != "standalone" {
		exists, err := store.DirectoryExists(cfg.Store.Dir)
		if err != nil {
			return err
		}
		if exists {
			return fmt.Errorf("%s exists: this store holds the own directory of server.mode = standalone", store.DirectoryFile)
		}
		return nil
	}
	if err := v.st.OpenDirectory(); err != nil {
		return err
	}
	v.own = newOwnState()
	base := dirSettings(cfg)
	v.dirBase.Store(&base)
	v.dir = directory.New(v.st, directory.Options{Settings: base,
		OnChange: v.refreshOwn, Events: v.ev, Logger: v.log, Now: vaultClock})
	return nil
}

// dirSettings are the values of cfg the own directory follows.
func dirSettings(cfg *config.Config) directory.Settings {
	l, p := cfg.Directory.Local, cfg.Directory.Posix
	groups := cfg.Web.Admin.Groups()
	roles := make([]string, len(groups))
	for i, g := range groups {
		roles[i] = g.DN
	}
	return directory.Settings{BaseDN: l.BaseDN, UniqueMail: l.UniqueMail, NestedMemberOf: l.MemberOf == "nested",
		Posix: directory.Posix{Enabled: p.Enabled, UIDMin: int64(p.UIDMin), GIDMin: int64(p.GIDMin),
			PrimaryGroup: p.PrimaryGroup, Home: p.Home, Shell: p.Shell},
		MassGuard: cfg.Privacy.MassGuard, ValueDays: cfg.Privacy.ChangeValuesDays, Bases: searchBases(cfg), RoleGroups: roles}
}

// searchBases lists the search bases of the profiles, sorted, for the
// guard of the organizational units of the own directory.
func searchBases(cfg *config.Config) []directory.ProfileBase {
	names := make([]string, 0, len(cfg.Profiles))
	for name := range cfg.Profiles {
		names = append(names, name)
	}
	sort.Strings(names)
	var out []directory.ProfileBase
	for _, name := range names {
		p := cfg.Profiles[name]
		for _, b := range p.Bases {
			out = append(out, directory.ProfileBase{Profile: name, DN: b})
		}
		for _, s := range p.Sources {
			out = append(out, directory.ProfileBase{Profile: name, DN: s.Base})
		}
	}
	return out
}

// loadDirectory reads the own directory once the store is unlocked. A
// directory that cannot be read stays unavailable: its calls answer 503.
// A custom field with the name of a built-in field (directory.ErrAdopt)
// stops the start when the store opens with it; unlocked later, the
// directory stays unavailable with the same message. Before the profiles
// read it, what ended says of its users is repeated in it (SPEC §42.12);
// it returns how many users that marked for deletion and disabled.
func (v *vaultState) loadDirectory(ended endedSince) (again directory.Repeated, err error) {
	if v.dir == nil || v.dir.Loaded() {
		return again, nil
	}
	log := v.logger()
	if err := v.dir.Load(); err != nil {
		log.Error("own directory unreadable: it stays unavailable", "err", err)
		return again, err
	}
	if again, err = v.endAccess(ended); err != nil {
		log.Error("own directory: what the list says of its users not repeated", "err", err)
	}
	v.applyDirTerms()
	if n := v.dir.SharedMails(); n > 0 && v.dir.UniqueMail() {
		log.Warn("directory.local.unique_mail is on, but some mail addresses are shared by several users: sign-in by mail is refused for them", "addresses", n)
	}
	if p := v.dir.Posix(); p.Enabled && !v.dir.HasGroup(p.PrimaryGroup) {
		log.Warn("directory.posix.primary_group names no group of the own directory: users get no posixAccount until it exists")
	}
	v.refreshOwn()
	return again, err
}

// readHalf reads and decodes a key half file.
func (v *vaultState) readHalf(key, path string) ([]byte, error) {
	h, warns, err := store.ReadHalf(v.secrets, path)
	for _, w := range warns {
		v.logger().Warn("secret warning", "key", key, "msg", w.Msg)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", key, err)
	}
	return h, nil
}

// keyholderClient builds the client of a slot. The client uses the
// returned slot key, which the caller wipes once the client is done.
func (v *vaultState) keyholderClient(k config.Keyholder) (*keyholder.Client, []byte, error) {
	val, warns, err := v.secrets.Resolve(k.KeySource())
	if err != nil {
		return nil, nil, fmt.Errorf("store.key.keyholder.key: %w", err)
	}
	for _, w := range warns {
		v.logger().Warn("secret warning", "key", "store.key.keyholder.key", "msg", w.Msg)
	}
	raw := val.Bytes()
	val.Wipe()
	key, err := keyholder.ParseKey(raw)
	wipe(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("store.key.keyholder.key: %w", err)
	}
	fp, err := config.ParseFingerprint(k.Fingerprint)
	if err != nil {
		wipe(key)
		return nil, nil, fmt.Errorf("store.key.keyholder.fingerprint: %w", err)
	}
	c, err := newKeyholder(keyholder.Config{URL: k.URL, ID: k.ID, Key: key, Fingerprint: fp, Timeout: k.Timeout.D()})
	if err != nil {
		wipe(key)
		return nil, nil, fmt.Errorf("store.key.keyholder: %w", err)
	}
	return c, key, nil
}

func (v *vaultState) logger() *slog.Logger {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.log
}

// start requests the Keyholder half in the background while the store is
// locked: transport errors are retried with a growing pause, any answer
// but a release ends the attempt (store_locked).
func (v *vaultState) start() {
	if !v.st.Locked() {
		return
	}
	v.wg.Add(1)
	go func() {
		defer v.wg.Done()
		v.obtain(v.ctx)
	}()
}

func (v *vaultState) obtain(ctx context.Context) {
	p := keyholder.DefaultPolicy()
	p.OnRetry = func(e *keyholder.Error, pause time.Duration) {
		v.setLocked(reasonKeyholderPref + e.Code)
		v.logger().Warn("second key half not obtained, retrying", "reason", e.Error(), "pause", pause)
	}
	_, err := keyholder.Obtain(ctx, v.fetchAndUnlock, p)
	switch {
	case err == nil, errors.Is(err, errUnlocked), ctx.Err() != nil:
	default:
		v.setLocked(lockReason(err))
		v.logger().Error("store stays locked: run aldapctl store unlock once the cause is fixed", "reason", lockReason(err), "err", err)
	}
}

// fetchAndUnlock asks the Keyholder of the configuration in force once
// and opens the store with the half it releases.
func (v *vaultState) fetchAndUnlock(ctx context.Context) ([]byte, error) {
	v.fetchMu.Lock()
	defer v.fetchMu.Unlock()
	if !v.st.Locked() {
		return nil, errUnlocked
	}
	v.mu.Lock()
	k := v.cfg.Key
	v.mu.Unlock()
	half1, err := v.readHalf("store.key.half1_file", k.Half1File)
	if err != nil {
		return nil, &halfError{reason: reasonHalf1, err: err}
	}
	defer wipe(half1)
	var half2 []byte
	if k.Half2() == "file" {
		half2, err = v.readHalf("store.key.half2_file", k.Half2File)
	} else {
		half2, err = v.fetchHalf(ctx, k.Keyholder)
	}
	if err != nil {
		return nil, err
	}
	defer wipe(half2)
	if err := v.st.Unlock(half1, half2); err != nil {
		return nil, err
	}
	v.unlocked()
	return []byte{}, nil
}

// fetchHalf makes one Keyholder request and decodes the released half.
func (v *vaultState) fetchHalf(ctx context.Context, k config.Keyholder) ([]byte, error) {
	c, key, err := v.keyholderClient(k)
	if err != nil {
		return nil, err
	}
	defer wipe(key)
	raw, err := c.Fetch(ctx)
	if err != nil {
		return nil, err
	}
	defer wipe(raw)
	half, err := store.ParseHalf(raw)
	if err != nil {
		return nil, &halfError{reason: reasonInvalidHalf, err: errors.New("the released secret is not a key half")}
	}
	return half, nil
}

// halfError carries a store_locked reason of a local failure.
type halfError struct {
	reason string
	err    error
}

func (e *halfError) Error() string { return e.err.Error() }
func (e *halfError) Unwrap() error { return e.err }

// lockReason is the store_locked reason of an unlock failure.
func lockReason(err error) string {
	var ke *keyholder.Error
	var he *halfError
	switch {
	case errors.As(err, &ke):
		return reasonKeyholderPref + ke.Code
	case errors.As(err, &he):
		return he.reason
	case errors.Is(err, store.ErrWrongKey):
		return reasonWrongKey
	}
	return reasonKeyholderPref + keyholder.CodeResponse
}

// setLocked records why the store is locked; store_locked is emitted once
// per reason.
func (v *vaultState) setLocked(reason string) {
	v.mu.Lock()
	same := v.reason == reason
	v.reason = reason
	v.mu.Unlock()
	if same {
		return
	}
	v.ev.Emit(events.Event{Event: events.StoreLocked, Level: events.LevelHigh, Data: map[string]any{"reason": reason}})
}

// blocksChanged is dirstate.Options.Changed.
func (v *vaultState) blocksChanged() {
	v.ended.wake()
	v.keys.kick() // what names the entry of the account is noted
}

// unlocked reads the full block records and reports the change.
func (v *vaultState) unlocked() {
	v.mu.Lock()
	v.reason = ""
	log := v.log
	v.mu.Unlock()
	v.loadLogins()
	v.startLog()
	v.ev.Emit(events.Event{Event: events.StoreUnlocked, Level: events.LevelLow, Data: map[string]any{"reason": reasonUnlocked}})
	log.Info("store unlocked")
	_ = v.ended.open() //nolint:errcheck // logged; the directory stays unavailable
	v.mergeTOTP()
	v.keys.load()
	v.rebuildLost()
	v.loadReplicas()
	// Until the copies on disk told the former keys of the accounts, a lock
	// for inactivity known by its key alone holds for those it may be of.
	v.loadInactive()
	v.rereadBreached()
	v.noteAges()
	v.noteInactive()
	v.noteLogDays()
	v.keepSystems()
	if v.tech != nil {
		v.tech.unlocked()
	}
	v.seals.wake()
	v.ended.wake()
	if v.apps != nil {
		v.apps.Forget()
	}
	if f := v.onUnlock.Load(); f != nil {
		(*f)()
	}
	select {
	case v.adminKick <- struct{}{}:
	default:
	}
	select {
	case v.lostKick <- struct{}{}:
	default:
	}
	v.kickNT()
}

// startLog begins the chains of the log of actions with personal data and
// of the log of values over the entries of a former version (SPEC §42.4,
// §43.6).
func (v *vaultState) startLog() {
	if v.st.Locked() {
		return
	}
	if err := v.plog.Start(); err != nil {
		v.logger().Error("log of actions with personal data unreadable: nothing is added to it, and data of people is not shown", "err", err)
	}
	if v.values == nil {
		return
	}
	if err := v.values.log.Start(); err != nil {
		v.logger().Error("log of the values of settings: its records are not tied yet, the next one ties them", "err", err)
	}
}

// mergeTOTP brings the 2FA records written before one 2FA per account to
// one secret per account (SPEC §32.1). It runs at every unlock and
// changes nothing in a store already moved.
func (v *vaultState) mergeTOTP() {
	if v.twofa == nil {
		return
	}
	names := map[string]string{}
	if admins, err := v.fullSelection(); err == nil {
		for i := range admins {
			names[admins[i].Account.OwnKey()] = admins[i].Account.Name()
		}
	}
	rep, err := v.twofa.MergeTOTP(func(key string) string { return names[key] })
	log := v.logger()
	if err != nil {
		log.Error("2FA records not moved to one per account: the admin panel refuses the 2FA not moved", "err", err)
		return
	}
	if rep.Changed() {
		log.Info("2FA records moved to one per account", "merged", rep.Merged, "moved", rep.Moved, "self", rep.Self, "links_revoked", rep.Links)
	}
}

// unlockNow is aldapctl store unlock: one more request for the second
// half, without retries.
func (v *vaultState) unlockNow(ctx context.Context) error {
	if !v.st.Locked() {
		return nil
	}
	_, err := v.fetchAndUnlock(ctx)
	switch {
	case err == nil, errors.Is(err, errUnlocked):
		return nil
	case ctx.Err() != nil:
		// The request ended first (aldapctl stopped or timed out, the
		// core shuts down): nothing was learned, the reason stays.
		return fmt.Errorf("%w: %w", api.ErrUnavailable, ctx.Err())
	}
	v.setLocked(lockReason(err))
	return fmt.Errorf("%w: %s", api.ErrUnavailable, lockReason(err))
}

// prepare checks the [store] of a reloaded configuration: the directory
// and server.mode change only with a restart; changed key sources must
// open this very store (a Keyholder source is asked once). Nothing is
// switched until commit.
func (v *vaultState) prepare(ctx context.Context, cfg *config.Config) error {
	v.mu.Lock()
	cur, mode := v.cfg, v.mode
	v.mu.Unlock()
	switch {
	case !cfg.Store.Enabled():
		return errors.New("removing [store] needs a restart")
	case cfg.Store.Dir != cur.Dir:
		return errors.New("store.dir: a change needs a restart")
	case cfg.Server.Mode != mode:
		return errors.New("server.mode: a change needs a restart")
	}
	if err := checkBackupReload(cur.Backup, cfg.Store.Backup); err != nil {
		return err
	}
	if err := v.checkDirectory(cfg); err != nil {
		return err
	}
	vc, err := v.vaultConfig(cfg)
	if err != nil {
		return err
	}
	if v.pw != nil {
		if err := v.pw.CheckConfig(vc); err != nil {
			return fmt.Errorf("vault: %w", err)
		}
	}
	v.pwMu.Lock()
	v.pendingPW = &vc
	v.pwMu.Unlock()
	if reflect.DeepEqual(cfg.Store.Key, cur.Key) {
		return nil
	}
	v.fetchMu.Lock()
	defer v.fetchMu.Unlock()
	half1, err := v.readHalf("store.key.half1_file", cfg.Store.Key.Half1File)
	if err != nil {
		return err
	}
	defer wipe(half1)
	var half2 []byte
	if cfg.Store.Key.Half2() == "file" {
		half2, err = v.readHalf("store.key.half2_file", cfg.Store.Key.Half2File)
	} else {
		half2, err = v.fetchHalf(ctx, cfg.Store.Key.Keyholder)
	}
	if err != nil {
		return fmt.Errorf("store.key: the new second half could not be read: %w", err)
	}
	defer wipe(half2)
	wasLocked := v.st.Locked()
	if err := v.st.Unlock(half1, half2); err != nil {
		return fmt.Errorf("store.key: the new key sources do not open this store: %w", err)
	}
	if wasLocked {
		v.unlocked()
	}
	return nil
}

// checkDirectory refuses settings of the own directory that its entries
// break: unique_mail over shared addresses, a missing primary group.
func (v *vaultState) checkDirectory(cfg *config.Config) error {
	if v.dir == nil {
		return nil
	}
	if cfg.Directory.Local.UniqueMail && !v.dir.UniqueMail() {
		if n := v.dir.SharedMails(); n > 0 {
			return fmt.Errorf("directory.local.unique_mail: %d mail addresses are shared by several users; give them distinct addresses first", n)
		}
	}
	if p := cfg.Directory.Posix; v.dir.Loaded() && p.Enabled && !v.dir.HasGroup(p.PrimaryGroup) {
		return errors.New("directory.posix.primary_group: the own directory has no group with this name; create it first")
	}
	return nil
}

// commit makes the key sources of cfg the ones in force.
func (v *vaultState) commit(cfg *config.Config, log *slog.Logger) {
	v.pwMu.Lock()
	pending := v.pendingPW
	v.pendingPW = nil
	v.pwMu.Unlock()
	if pending != nil {
		if err := v.twofa.Configure(*pending); err != nil {
			log.Error("[vault] settings not applied", "err", err) // validated by prepare
		}
	}
	v.configureSection(cfg, log)
	v.configureDir(cfg)
	v.configureBreached(cfg)
	v.configureAges(cfg)
	v.configureInactive(cfg)
	v.configureSignins(cfg)
	v.configureBrowsers(cfg)
	v.configureApprovals(cfg)
	v.configureSystems(cfg)
	v.ended.configure(cfg.Privacy.SealDir)
	v.mu.Lock()
	defer v.mu.Unlock()
	if !reflect.DeepEqual(v.cfg.Key, cfg.Store.Key) {
		log.Info("store key sources changed", "half2", cfg.Store.Key.Half2())
	}
	v.cfg, v.log = cfg.Store, log
}

// sweep lifts the expired ALDAP blocks.
func (v *vaultState) sweep(now time.Time) {
	v.mu.Lock()
	due := now.Sub(v.lastSweep) >= blockSweepInterval
	if due {
		v.lastSweep = now
	}
	v.mu.Unlock()
	if due {
		v.blocks.Sweep()
		if !v.st.Locked() {
			v.twofa.SweepLinks(now)
		}
	}
}

// Locked implements vdir.StoreState.
func (v *vaultState) Locked() bool { return v.st.Locked() }

// status is GET /v1/store.
func (v *vaultState) status() api.StoreStatus {
	v.mu.Lock()
	st := api.StoreStatus{Mode: v.mode, Configured: true, Half2: v.cfg.Key.Half2(), Schema: v.st.Schema(), State: api.StoreUnlocked}
	reason := v.reason
	v.mu.Unlock()
	if v.st.Locked() {
		st.State, st.Reason = api.StoreLocked, reason
	}
	if keys, err := v.st.Keys(store.BucketBlocks); err == nil {
		st.Blocks = len(keys)
	}
	if keys, err := v.st.Keys(store.BucketAdmins); err == nil {
		st.Admins = len(keys)
	}
	st.Backup = v.bk.view()
	return st
}

// backup writes a consistent copy of the store.
func (v *vaultState) backup(ctx context.Context, w io.Writer) error {
	return v.st.Backup(ctx, w)
}

// stop ends the loops of the store: the logs get their last records.
func (v *vaultState) stop() {
	v.stopOnce.Do(func() {
		v.approvals.Close()
		v.cancel()
		v.wg.Wait()
	})
}

// close ends the loops and closes the store.
func (v *vaultState) close() {
	v.stop()
	if err := v.st.Close(); err != nil {
		v.logger().Warn("store close failed", "err", err)
	}
}

// wipe zeroes key material.
func wipe(bs ...[]byte) {
	for _, b := range bs {
		clear(b)
	}
}

// withStore gives a profile the ALDAP blocks and the store state (none
// without [store]) and, in vault mode, the access state of the directory
// copy (SPEC §17.2) and, for an auth = "local" profile, the own passwords
// (SPEC §18). A profile that checks a 2FA code before the directory
// password gets the codes, in proxy mode with the access state it needs
// (SPEC §35). In server.mode = standalone every profile reads the own
// directory with its access state and checks own passwords (SPEC §25.7).
func (d *daemon) withStore(name string, p *config.Profile, o vdir.Options) vdir.Options {
	if v := d.state.vault; v != nil {
		o.Blocks, o.Store = v.blocks, v
		up, keys := p.Upstream, v.keys
		o.Keys = func() dirstate.KeyScheme { return keys.scheme(up) }
		o.Waits = func() bool { return keys.moving(up) }
		o.Settle, o.Noted = func(a *dirstate.Account) { keys.settle(up, a); v.shared.mark(up, a) }, keys.noted
		v.inactiveOptions(p, &o)
		switch {
		case v.own != nil:
			// The own directory has no directory passwords: no transition
			// period applies (SPEC §25.7).
			// A user moved from the server of [migration] is checked there
			// until migration.capture_until (SPEC §26.3).
			o.Access, o.Keys, o.Settle, o.Noted = &vdir.AccessOptions{Own: true}, ownKeys, nil, nil
			o.Approvals = d.approvalsOf(p)
			o.Local = &vdir.LocalOptions{Passwords: v.pw, Transition: func() time.Time { return time.Time{} }, Capture: d.capturer(), Change: d.passwordChanger(),
				Activity: func(key string) { v.touch(key, false) }, Expired: v.passwordExpired, MustChange: v.passwordRequired,
				SignedIn: v.signedIn, EndsWithSeparator: v.endsWithSeparator, Shadow: v.shadowAge(name, p.Password)}
			return o
		case v.vaultMode():
			o.Access = &vdir.AccessOptions{RespectLockout: d.cfg.Directory.RespectLockout, IncludeDisabled: p.IncludeDisabled, Lost: v.lostReason}
		case p.DirectoryCode():
			// The copy names the account the 2FA is kept under and knows its
			// access state (SPEC §35.1). Searches answer as without them: the
			// disabled accounts stay in the copy.
			o.Access = &vdir.AccessOptions{RespectLockout: d.cfg.Directory.RespectLockout, IncludeDisabled: true, Lost: v.lostReason}
		}
		if p.AsksSecondFactor() {
			o.Codes = v.twofa
		}
		o.Approvals = d.approvalsOf(p)
		if v.pw != nil && p.Auth == "local" {
			o.Local = &vdir.LocalOptions{Passwords: v.pw, Transition: func() time.Time { return v.transitionUntil(name, p) }, DirectoryPage: v.directoryPage,
				Activity: func(key string) { v.touch(key, false) }, Expired: v.passwordExpired, MustChange: v.passwordRequired,
				SignedIn: v.signedIn, EndsWithSeparator: v.endsWithSeparator, Shadow: v.shadowAge(name, p.Password)}
		}
	}
	return o
}

// vaultConfig maps [vault] to the settings of internal/vault and, in vault
// and standalone mode, reads the list of breached passwords (in proxy
// mode no password is ever set, so the list is not read).
func (v *vaultState) vaultConfig(cfg *config.Config) (vault.Config, error) {
	vc := vaultSettings(cfg.Vault)
	vc.CodeTolerance = cfg.TOTP.Tolerance
	vc.Page = pageSettings(cfg)
	vc.Applies = vaultApplies(cfg)
	vc.OrgWords = func() []vault.OrgWord { return v.orgWords(cfg) }
	if cfg.Server.Mode == "vault" || cfg.Server.Mode == "standalone" {
		list, err := v.loadBreached(cfg.Vault.Policy.BreachedFile)
		if err != nil {
			return vc, fmt.Errorf("vault.policy.breached_file: %w", err)
		}
		vc.Breached = list
		if v.pw != nil { // a reload: the copies by link stay merged
			v.pwMu.Lock()
			vc.Breached = v.composeBreachedLocked(list)
			v.pwMu.Unlock()
		}
	}
	if err := vc.Validate(); err != nil {
		return vc, fmt.Errorf("vault: %w", err)
	}
	return vc, nil
}

// vaultApplies names the values kept in the store that apply: the ones
// the console may change now (SPEC §32.11).
func vaultApplies(cfg *config.Config) vault.Applies {
	return vault.Applies{Portal: cfg.ConsoleMayEditGroup(config.GroupPortal), Policy: cfg.ConsoleMayEditGroup(config.GroupPolicy),
		Generator: cfg.ConsoleMayEditGroup(config.GroupGenerator), Link: cfg.ConsoleMayEditGroup(config.GroupLink), Transition: cfg.ConsoleMayEdit}
}

// vaultSettings maps [vault] without the breached list. Values outside
// the range of their type become zero, which Validate refuses.
func vaultSettings(c config.Vault) vault.Config {
	u32 := func(n int64) uint32 {
		if n < 0 || n > math.MaxUint32 {
			return 0
		}
		return uint32(n)
	}
	threads := uint8(0)
	if c.Hash.Threads > 0 && c.Hash.Threads <= math.MaxUint8 {
		threads = uint8(c.Hash.Threads)
	}
	p := c.Policy
	return vault.Config{
		Hash:        vault.Params{Memory: u32(int64(c.Hash.Memory) / 1024), Time: u32(int64(c.Hash.Time)), Threads: threads},
		MaxParallel: c.Hash.MaxParallel,
		Policy: vault.Policy{MinLength: p.MinLength, MaxLength: p.MaxLength, RequireUpper: p.RequireUpper, RequireLower: p.RequireLower,
			RequireDigit: p.RequireDigit, RequireSymbol: p.RequireSymbol, ASCIIOnly: p.ASCIIOnly, DenyUsername: p.DenyUsername, History: p.History,
			DenyOrgWords: p.DenyOrgWords, DenyWords: p.DenyWords},
		LinkTTL:         c.Link.TTL.D(),
		LinkMaxAttempts: c.Link.MaxAttempts,
	}
}

// reloadTimeout bounds the check of new key sources on a reload.
const reloadTimeout = 30 * time.Second

// reloadVault checks the [store] of a reloaded configuration against the
// store opened at start.
func reloadVault(state *runtimeState, cfg *config.Config) error {
	if state.vault == nil {
		if cfg.Store.Enabled() {
			return errors.New("adding [store] needs a restart")
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), reloadTimeout)
	defer cancel()
	return state.vault.prepare(ctx, cfg)
}
