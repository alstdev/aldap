package main

// This file: the API the console sets up. Its listeners open at the start
// of the core only, so a value that cannot be used would stop the next
// start: the core tries it before the value applies. At the start it leaves
// out the addresses of the console it cannot open, and nothing else; when
// the certificate, the key or the CA of the clients cannot be used, the API
// does not open on TCP at all: without the values of the console it would
// serve with less protection than was set. The IPC socket and LDAP go on
// (SPEC §33.6). A store that opens after the start, with the second key half
// from a Keyholder, puts the start of the API off: its addresses open with
// the first configuration that has the values of the console.

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"slices"
	"strings"
	"time"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/tlsutil"
	"aldap/internal/webapi"
)

// apiStartKey reports a key of the API the core reads at its start only.
func apiStartKey(key string) bool {
	switch key {
	case "api.enabled", "api.listen", "api.metrics.enabled", "api.metrics.listen", "api.client_auth", "api.client_ca":
		return true
	}
	return strings.HasPrefix(key, "api.tls.")
}

// keyMetricsListen is the key of the separate address of the metrics.
const keyMetricsListen = "api.metrics.listen"

// apiAddress is an address cfg opens for the API.
type apiAddress struct {
	// key names the address, on the key that switches it on.
	key, on string
	addr    string
}

// has reports a key of the address.
func (a apiAddress) has(key string) bool { return key == a.key || key == a.on }

// apiAddresses are the addresses cfg opens for the API.
func apiAddresses(cfg *config.Config) []apiAddress {
	a := cfg.API
	var out []apiAddress
	if a.Enabled {
		out = append(out, apiAddress{"api.listen", "api.enabled", a.Listen})
	}
	if a.Metrics.Enabled && a.Metrics.Listen != "" && (!a.Enabled || a.Metrics.Listen != a.Listen) {
		out = append(out, apiAddress{keyMetricsListen, "api.metrics.enabled", a.Metrics.Listen})
	}
	return out
}

// sameListener reports two addresses one of which cannot be opened while
// the other is: the same port and the same host, or every address of the
// server in one of them.
func sameListener(a, b string) bool {
	hostA, portA, errA := net.SplitHostPort(a)
	hostB, portB, errB := net.SplitHostPort(b)
	if errA != nil || errB != nil || portA != portB {
		return a == b
	}
	every := func(h string) bool {
		ip := net.ParseIP(h)
		return h == "" || ip != nil && ip.IsUnspecified()
	}
	loopback := func(h string) bool {
		ip := net.ParseIP(h)
		return ip != nil && ip.IsLoopback()
	}
	switch {
	case every(hostA) || every(hostB):
		return true
	case hostA == "localhost" && loopback(hostB), hostB == "localhost" && loopback(hostA):
		return true
	}
	ipA, ipB := net.ParseIP(hostA), net.ParseIP(hostB)
	return hostA == hostB || ipA != nil && ipA.Equal(ipB)
}

// probeAddresses tries the addresses of the API of cfg, but for the ones
// this process has open, and returns why each of the others cannot be
// opened.
func probeAddresses(cfg *config.Config, open []apiAddress) map[apiAddress]error {
	out := map[apiAddress]error{}
	lc := net.ListenConfig{}
	for _, a := range apiAddresses(cfg) {
		if slices.ContainsFunc(open, func(o apiAddress) bool { return sameListener(o.addr, a.addr) }) {
			continue
		}
		ln, err := lc.Listen(context.Background(), "tcp", a.addr)
		if err != nil {
			out[a] = fmt.Errorf("%s: %w", a.key, err)
			continue
		}
		_ = ln.Close() //nolint:errcheck // only tried
	}
	return out
}

// probeTLS checks the files of the certificate of the API and of the CA of
// its clients as the start reads them. It writes nothing: a CA the start
// would create is not created.
func probeTLS(d *daemon, cfg *config.Config) error {
	if len(apiAddresses(cfg)) == 0 {
		return nil
	}
	rt := &apiRuntime{listen: apiListenOf(cfg)}
	o, on := rt.tlsOptions(&daemon{cfg: cfg, log: slog.New(slog.DiscardHandler), events: events.Discard, opts: d.opts, state: d.state})
	if !on {
		return nil // config.Validate refuses certificates of clients without TLS
	}
	if err := tlsutil.Check(o); err != nil {
		return fmt.Errorf("api.tls: %w", err)
	}
	return nil
}

// probeAPI tries what the next start of the API does with cfg: its
// certificate and its addresses, but for the ones this process has open.
func probeAPI(d *daemon, cfg *config.Config, open []apiAddress) error {
	if err := probeTLS(d, cfg); err != nil {
		return err
	}
	failed := probeAddresses(cfg, open)
	for _, a := range apiAddresses(cfg) {
		if err := failed[a]; err != nil {
			return err
		}
	}
	return nil
}

// apiStart is what the start of the process did with the values the console
// has for the API. A reload does the same while these values stay: the
// listeners do not change until the next start.
type apiStart struct {
	// values are the values of the console for apiStartKey, as stored.
	values map[string]string
	// left are the values left out; closed, when not empty, is why the API
	// is not open on TCP.
	left   []leftOut
	closed string
}

// startConsole is applyConsole at the start of the API: at the start of the
// process, or at the first reload with the store open when the values of the
// console for the API waited for it.
func startConsole(file *config.Config, state *runtimeState, o daemonOptions, log *slog.Logger) (cfg *config.Config, st consoleState) {
	state.apiStart.Store(nil)
	cfg, st = applyConsole(file, state.vault, o.Secrets, log, nil)
	if st.waitsAPI {
		log.Warn("the API is not open on TCP until the store opens: the admin panel holds values for its addresses or its protection")
		return withoutAPI(cfg), st
	}
	if st.invalid != "" || !slices.ContainsFunc(config.ConsoleKeys(), func(k config.ConsoleKey) bool {
		return apiStartKey(k.Pattern) && cfg.Origin(k.Pattern) == config.OriginConsole
	}) {
		return cfg, st
	}
	start := &apiStart{values: apiStartValues(state.vault)}
	err := probeTLS(&daemon{opts: o, state: state}, cfg)
	if err == nil {
		err = createAPICA(cfg, o, state, log)
	}
	if err != nil {
		start.closed = err.Error()
	} else {
		failed := probeAddresses(cfg, nil)
		for _, a := range apiAddresses(cfg) {
			why := failed[a]
			if why == nil || cfg.Origin(a.key) != config.OriginConsole && cfg.Origin(a.on) != config.OriginConsole {
				continue // it opens, or it is of the file: the file alone cannot start either
			}
			log.Error("an address the admin panel set for the API is left out: the core cannot open it", "key", a.key, "err", why)
			start.left = append(start.left, leftOut{kind: webapi.UnappliedAPIAddress, keys: a.has, why: why.Error()})
		}
	}
	if start.closed == "" && len(start.left) == 0 {
		return cfg, st
	}
	next, nst := start.apply(file, state, o, log)
	if nst.invalid != "" && start.closed == "" {
		// The address of the file does not go with the protection the
		// console set: the API stays closed rather than less protected.
		start.closed = nst.invalid
		next, nst = start.apply(file, state, o, log)
	}
	state.apiStart.Store(start)
	return next, nst
}

// apply puts the values of the console on file as the start left them.
func (s *apiStart) apply(file *config.Config, state *runtimeState, o daemonOptions, log *slog.Logger) (cfg *config.Config, st consoleState) {
	if s.closed == "" {
		return applyConsole(file, state.vault, o.Secrets, log, s.left)
	}
	cfg, st = applyConsole(file, state.vault, o.Secrets, log, nil)
	if st.invalid != "" {
		return cfg, st
	}
	log.Error("the API is not open on TCP: its certificate, its key, the CA of its clients or its address cannot be used", "err", s.closed)
	st.left = append(st.left, leftOut{kind: webapi.UnappliedAPIClosed, keys: apiStartKey, why: "the API is not open on TCP, because without the values of the admin panel it would be less protected: " + s.closed})
	return withoutAPI(cfg), st
}

// withoutAPI is cfg with no address of the API on TCP.
func withoutAPI(cfg *config.Config) *config.Config {
	off := *cfg
	off.API.Enabled, off.API.Metrics.Listen = false, ""
	return &off
}

// reloadConsole is applyConsole at a reload.
func reloadConsole(file *config.Config, state *runtimeState, o daemonOptions, log *slog.Logger) (cfg *config.Config, st consoleState) {
	if state.apiWaits.Load() {
		return startConsole(file, state, o, log)
	}
	if s := state.apiStart.Load(); s != nil && maps.Equal(s.values, apiStartValues(state.vault)) {
		return s.apply(file, state, o, log)
	}
	return applyConsole(file, state.vault, o.Secrets, log, nil)
}

// apiStartValues are the values the console keeps for the keys of the API
// the core reads at its start only.
func apiStartValues(v *vaultState) map[string]string {
	if v == nil || v.cfgs == nil {
		return nil
	}
	values, err := storedValues(v)
	if err != nil {
		return nil
	}
	maps.DeleteFunc(values, func(key, _ string) bool { return !apiStartKey(key) })
	return values
}

// createAPICA creates the built-in CA the API of cfg needs, as the start
// does: when it cannot be created, the API stays closed and the core goes
// on.
func createAPICA(cfg *config.Config, o daemonOptions, state *runtimeState, log *slog.Logger) error {
	rt := &apiRuntime{listen: apiListenOf(cfg)}
	t, on := rt.tlsOptions(&daemon{cfg: cfg, log: log, events: events.Discard, opts: o, state: state})
	if !on || t.Mode != tlsutil.ModeBuiltinCA || len(apiAddresses(cfg)) == 0 {
		return nil
	}
	ca, created, err := tlsutil.EnsureCA(t.CADir, t.AutoInit, t.KeyType, time.Now())
	if err != nil {
		return fmt.Errorf("api.tls: %w", err)
	}
	if created {
		log.Info("built-in CA created", "dir", t.CADir, "not_after", ca.Cert.NotAfter.Format(time.RFC3339))
	}
	return nil
}

// consoleFailed reports values of the console that do not apply, once for
// each set of reasons.
func consoleFailed(state *runtimeState, st consoleState) {
	reasons := st.reasons()
	all := strings.Join(reasons, "\n")
	if old := state.consoleInvalid.Swap(&all); all == "" || old != nil && *old == all {
		return
	}
	for i, r := range reasons {
		reasons[i] = "values of the admin panel do not apply: " + r
	}
	level := events.LevelHigh
	if st.waits {
		// Every start with a Keyholder passes through this; a store that
		// stays locked has the event store_locked of its own.
		level = events.LevelMedium
	}
	state.Emit(events.Event{Event: events.ConfigReload, Level: level, Data: map[string]any{"ok": false, "errors": reasons}})
}
