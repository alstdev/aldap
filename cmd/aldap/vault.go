package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/keyholder"
	"aldap/internal/secret"
	"aldap/internal/store"
	"aldap/internal/vdir"
)

// openStore opens the store directory; TestProxyModeNoStore replaces it
// to prove that a configuration without [store] never calls it.
var openStore = store.Open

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
	ev      events.Sink
	secrets secret.Resolver
	now     func() time.Time
	st      *store.Store
	blocks  *dirstate.Blocks

	mu     sync.Mutex
	log    *slog.Logger
	cfg    config.Store
	mode   string
	reason string // why the store is locked; "" once unlocked

	// fetchMu serializes the requests for the second half.
	fetchMu   sync.Mutex
	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	lastSweep time.Time

	// guardCfg is the [directory] guard in force (vault mode).
	guardCfg atomic.Pointer[dirstate.Guard]
	// replicas keep the directory copies of the running generation.
	repMu    sync.Mutex
	replicas []*replicaDisk
	// adminKick wakes the administrator selection loop after an unlock.
	adminKick chan struct{}
}

// openVault opens the store of cfg and, with a second half in a file,
// unlocks it; a Keyholder half is requested by start in the background.
// The store is never created here (aldapctl store init).
func openVault(cfg *config.Config, log *slog.Logger, ev events.Sink, secrets secret.Resolver) (*vaultState, error) {
	st, err := openStore(cfg.Store.Dir)
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	v := &vaultState{ev: ev, secrets: secrets, now: time.Now, st: st, log: log, cfg: cfg.Store, mode: cfg.Server.Mode, adminKick: make(chan struct{}, 1)}
	v.ctx, v.cancel = context.WithCancel(context.Background())
	v.blocks = dirstate.New(st, dirstate.Options{Events: ev, Logger: log})
	fail := func(err error) (*vaultState, error) {
		v.cancel()
		_ = st.Close() //nolint:errcheck // the open error is the one to report
		return nil, fmt.Errorf("store: %w", err)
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
		if _, err := v.keyholderClient(cfg.Store.Key.Keyholder); err != nil {
			return fail(err)
		}
		v.reason = reasonPending
	}
	if err := v.blocks.Load(); err != nil {
		log.Error("ALDAP blocks unreadable: their accounts stay blocked", "err", err)
	}
	log.Info("store opened", "dir", cfg.Store.Dir, "schema", st.Schema(), "locked", st.Locked())
	return v, nil
}

// readHalf reads and decodes a key half file.
func (v *vaultState) readHalf(key, path string) ([]byte, error) {
	val, warns, err := v.secrets.Resolve(secret.Source{File: path})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", key, err)
	}
	for _, w := range warns {
		v.logger().Warn("secret warning", "key", key, "msg", w.Msg)
	}
	b := val.Bytes()
	val.Wipe()
	h, err := store.ParseHalf(b)
	wipe(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", key, err)
	}
	return h, nil
}

// keyholderClient builds the client of a slot.
func (v *vaultState) keyholderClient(k config.Keyholder) (*keyholder.Client, error) {
	val, warns, err := v.secrets.Resolve(k.KeySource())
	if err != nil {
		return nil, fmt.Errorf("store.key.keyholder.key: %w", err)
	}
	for _, w := range warns {
		v.logger().Warn("secret warning", "key", "store.key.keyholder.key", "msg", w.Msg)
	}
	raw := val.Bytes()
	val.Wipe()
	key, err := keyholder.ParseKey(raw)
	wipe(raw)
	if err != nil {
		return nil, fmt.Errorf("store.key.keyholder.key: %w", err)
	}
	fp, err := config.ParseFingerprint(k.Fingerprint)
	if err != nil {
		wipe(key)
		return nil, fmt.Errorf("store.key.keyholder.fingerprint: %w", err)
	}
	c, err := keyholder.New(keyholder.Config{URL: k.URL, ID: k.ID, Key: key, Fingerprint: fp, Timeout: k.Timeout.D()})
	if err != nil {
		wipe(key)
		return nil, fmt.Errorf("store.key.keyholder: %w", err)
	}
	return c, nil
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
	c, err := v.keyholderClient(k)
	if err != nil {
		return nil, err
	}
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

// unlocked reads the full block records and reports the change.
func (v *vaultState) unlocked() {
	v.mu.Lock()
	v.reason = ""
	log := v.log
	v.mu.Unlock()
	if err := v.blocks.Load(); err != nil {
		log.Error("ALDAP blocks unreadable: their accounts stay blocked", "err", err)
	}
	v.ev.Emit(events.Event{Event: events.StoreUnlocked, Level: events.LevelLow, Data: map[string]any{"reason": reasonUnlocked}})
	log.Info("store unlocked")
	v.loadReplicas()
	select {
	case v.adminKick <- struct{}{}:
	default:
	}
}

// unlockNow is aldapctl store unlock: one more request for the second
// half, without retries.
func (v *vaultState) unlockNow(ctx context.Context) error {
	if !v.st.Locked() {
		return nil
	}
	_, err := v.fetchAndUnlock(ctx)
	if err == nil || errors.Is(err, errUnlocked) {
		return nil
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
	case reflect.DeepEqual(cfg.Store.Key, cur.Key):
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

// commit makes the key sources of cfg the ones in force.
func (v *vaultState) commit(cfg *config.Config, log *slog.Logger) {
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
	return st
}

// backup writes a consistent copy of the store.
func (v *vaultState) backup(ctx context.Context, w io.Writer) error {
	return v.st.Backup(ctx, w)
}

// close stops the Keyholder loop and closes the store.
func (v *vaultState) close() {
	v.cancel()
	v.wg.Wait()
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
// copy (SPEC §17.2).
func (d *daemon) withStore(o vdir.Options) vdir.Options {
	if v := d.state.vault; v != nil {
		o.Blocks, o.Store = v.blocks, v
		if v.vaultMode() {
			o.Access = &vdir.AccessOptions{RespectLockout: d.cfg.Directory.RespectLockout}
		}
	}
	return o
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
