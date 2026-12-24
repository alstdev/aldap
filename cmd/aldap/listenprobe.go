package main

// This file: the addresses of the API the console gives. They open at the
// start of the core only, so a value that cannot be opened would stop the
// next start: the core tries it before the value applies, and at the start
// it leaves out the values of the console it cannot open (SPEC §33.6).

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strings"

	"aldap/internal/config"
	"aldap/internal/events"
)

// apiStartKey reports a key of the API the core reads at its start only.
func apiStartKey(key string) bool {
	switch key {
	case "api.enabled", "api.listen", "api.metrics.enabled", "api.metrics.listen", "api.client_auth", "api.client_ca":
		return true
	}
	return strings.HasPrefix(key, "api.tls.")
}

// apiAddresses are the addresses cfg opens for the API, by their key.
func apiAddresses(cfg *config.Config) [][2]string {
	a := cfg.API
	var out [][2]string
	if a.Enabled {
		out = append(out, [2]string{"api.listen", a.Listen})
	}
	if a.Metrics.Enabled && a.Metrics.Listen != "" && (!a.Enabled || a.Metrics.Listen != a.Listen) {
		out = append(out, [2]string{"api.metrics.listen", a.Metrics.Listen})
	}
	return out
}

// probeAPI tries what the start of the API does with cfg: its certificate
// and its addresses, but for the ones this process has open already.
func probeAPI(d *daemon, cfg *config.Config, open []string) error {
	addrs := apiAddresses(cfg)
	if len(addrs) == 0 {
		return nil
	}
	probe := &daemon{cfg: cfg, log: slog.New(slog.DiscardHandler), events: events.Discard, opts: d.opts, state: d.state}
	if _, err := (&apiRuntime{}).buildTLS(probe); err != nil {
		return err
	}
	lc := net.ListenConfig{}
	for _, a := range addrs {
		if slices.Contains(open, a[1]) {
			continue
		}
		ln, err := lc.Listen(context.Background(), "tcp", a[1])
		if err != nil {
			return fmt.Errorf("%s: %w", a[0], err)
		}
		_ = ln.Close() //nolint:errcheck // only tried
	}
	return nil
}

// startConsole is applyConsole at the start of the process: the values of
// the console for the addresses of the API that cannot be opened are left
// out until the next start, and the state tells why.
func startConsole(file *config.Config, state *runtimeState, o daemonOptions, log *slog.Logger) (cfg *config.Config, st consoleState) {
	cfg, st = applyConsole(file, state.vault, o.Secrets, log, nil)
	if st.invalid != "" && !st.plain || !slices.ContainsFunc(config.ConsoleKeys(), func(k config.ConsoleKey) bool {
		return apiStartKey(k.Pattern) && cfg.Origin(k.Pattern) == config.OriginConsole
	}) {
		return cfg, st
	}
	err := probeAPI(&daemon{opts: o, state: state}, cfg, nil)
	if err == nil {
		return cfg, st
	}
	log.Error("the values of the console for the addresses of the API are left out: the core cannot open them", "err", err)
	cfg, st = applyConsole(file, state.vault, o.Secrets, log, apiStartKey)
	if st.invalid == "" || st.plain {
		st.invalid, st.plain = err.Error(), false
	}
	return cfg, st
}

// consoleFailed reports values of the console that do not apply, once for
// each reason.
func consoleFailed(state *runtimeState, invalid string) {
	if old := state.consoleInvalid.Swap(&invalid); invalid == "" || old != nil && *old == invalid {
		return
	}
	state.Emit(events.Event{Event: events.ConfigReload, Level: events.LevelHigh,
		Data: map[string]any{"ok": false, "errors": []string{"values of the console do not apply: " + invalid}}})
}
