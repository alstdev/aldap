package applog

// technical are the attributes of the log that name nobody: what of them is
// a text goes through Text. A new attribute is put here, or into Personal
// when it names a person or the address of a client.
var technical = []string{
	"accounts", "action", "ad_data", "addr", "address", "addresses", "age_s", "anonymised", "app", "attack_id", "attempts", "attr", "attribute", "base",
	"base_url", "before", "bind_dn", "bind_kind", "blocked", "bytes", "cache", "call", "changed", "channel", "class", "client_port", "conn_id", "conns", "consecutive",
	"control", "copies", "core_url", "count", "days_left", "decision", "deleted", "detail", "dir", "direct_source", "directory_dn", "disabled", "dn", "dns", "dropped",
	"dropped_total", "duration_ms", "earliest", "entries", "err", "event", "expired", "failures", "file", "files", "free_percent", "group", "groups",
	"half2", "host", "hour", "ips", "key", "key_exchange", "keys", "kind", "lang", "left", "level", "limit", "limited",
	"links_revoked", "listen", "listener", "locked", "locks", "log", "logs", "lost", "max", "merged", "method", "min_bytes", "moved", "msg", "name", "network",
	"not_after", "number", "observed", "off", "oid", "op", "other", "page", "panic", "path", "pause", "percent", "port", "profile", "profiles", "proxy",
	"proxy_ip", "rdn_attr", "reason", "reason_code", "record_file", "records", "refused", "removed", "requests", "result", "role", "schema", "scope", "seal",
	"secret", "secrets", "self", "server", "sessions", "shadow", "share_percent", "shared", "signal", "signature", "sink", "skipped", "socket", "source",
	"sources", "stack", "state", "step", "subject", "target", "time", "tls", "token_name", "transport", "type", "until", "upstream", "upstreams",
	"version", "volume", "warn_percent", "warning", "window", "why", "without",
}

// methods are the calls that take attributes, with the place of the first.
var methods = map[string]int{"Debug": 1, "Info": 1, "Warn": 1, "Error": 1, "With": 0,
	"DebugContext": 2, "InfoContext": 2, "WarnContext": 2, "ErrorContext": 2, "Log": 3}
