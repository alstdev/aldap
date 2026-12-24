package main

import (
	"slices"
	"strings"

	"aldap/internal/config"
	"aldap/internal/events"
)

// whatPlaintextSink is insecure_config.what of a sink or a channel that
// sends without encryption to another host (SPEC §42.9).
const whatPlaintextSink = "plaintext_sink"

// plainKeys are the keys of the sinks and of the channels.
var plainKeys = []string{"events.syslog", "events.webhook", "notify.channel"}

func isPlainKey(key string) bool {
	return slices.ContainsFunc(plainKeys, func(p string) bool {
		rest, ok := strings.CutPrefix(key, p)
		return ok && (rest == "" || rest[0] == '.' || rest[0] == '[')
	})
}

// withPlain replaces in warnings, those of the configuration file, the
// ones about connections without encryption by those of cfg, which has the
// values of the console too.
func withPlain(warnings []config.Issue, cfg *config.Config) []config.Issue {
	out := slices.DeleteFunc(slices.Clone(warnings), func(w config.Issue) bool {
		return isPlainKey(w.Path) && strings.HasSuffix(w.Path, "."+config.KeyAllowPlaintext)
	})
	for _, s := range cfg.PlainSinks() {
		out = append(out, s.Warning())
	}
	return out
}

// reportPlain emits insecure_config for every sink and channel that sends
// without encryption to another host.
func (d *daemon) reportPlain() {
	for _, s := range d.cfg.PlainSinks() {
		d.events.Emit(events.Event{Event: events.InsecureConfig, Level: events.LevelMedium,
			Data: map[string]any{"what": whatPlaintextSink, "key": s.Path + "." + config.KeyAllowPlaintext}})
	}
}

// refusesPlain reports a sink or a channel of cfg that sends without
// encryption to another host and is not allowed to.
func refusesPlain(cfg *config.Config) bool {
	return slices.ContainsFunc(cfg.PlainSinks(), func(s config.PlainSink) bool { return !s.Allowed })
}
