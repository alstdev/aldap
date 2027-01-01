package config

import (
	"errors"
	"strings"
	"testing"
)

// consoleFile is a configuration of the file for the tests of the values
// of the console: a profile with a name holding a dot and one group.
const consoleFile = "[server]\nmode = \"vault\"\n[store]\ndir = \"/var/lib/aldap\"\n[store.key]\nhalf1_file = \"/run/secrets/h1\"\nhalf2_file = \"/run/secrets/h2\"\n" +
	"[ratelimit.ip]\nwindow = \"10m\"\n" +
	"[upstream.ad]\nservers = [\"ldaps://dc.example.org\"]\nbind_dn = \"cn=svc,dc=example,dc=org\"\nbind_password_file = \"/run/secrets/svc\"\n" +
	"[profile.\"hr.app\"]\nlisten = [\":636\"]\nupstream = \"ad\"\n[profile.\"hr.app\".cache]\nttl = \"5m\"\n" +
	"[profile.\"hr.app\".groups.staff]\nmembers = { ad_groups = [\"cn=staff,dc=example,dc=org\"] }\n"

func loadConsoleFile(t *testing.T) *Config {
	t.Helper()
	cfg, err := Loader{ReadFile: func(string) ([]byte, error) { return []byte(consoleFile), nil },
		Environ: func() []string { return nil }}.Load("aldap.toml", true)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// TestConsoleKeys_Classes is TESTING.md 265 and 277: every key of the
// configuration has a class and the mark critical or not; a secret is
// always critical; the keys of the start are not values of the console.
func TestConsoleKeys_Classes(t *testing.T) {
	t.Parallel()
	keys := ConsoleKeys()
	if len(keys) < 300 {
		t.Fatalf("%d keys", len(keys))
	}
	byPattern := map[string]ConsoleKey{}
	for _, k := range keys {
		switch k.Class {
		case KeyStart, KeyGroup, KeyLevel3:
		default:
			t.Errorf("%s: class %q", k.Pattern, k.Class)
		}
		if k.Secret && !k.Critical {
			t.Errorf("%s: a secret that is not critical", k.Pattern)
		}
		byPattern[k.Pattern] = k
	}
	for _, rule := range [][]string{startKeys, fileKeys, groupKeys, harmlessKeys, restartKeys} {
		for _, r := range rule {
			if _, ok := byPattern[r]; ok || strings.HasSuffix(r, "*") || r == "store" || r == "web.tls" {
				continue
			}
			t.Errorf("rule %q names no key", r)
		}
	}
	for _, tc := range []struct {
		pattern, class   string
		critical, secret bool
	}{
		{"store.dir", KeyStart, false, false},
		{"server.ipc_socket", KeyStart, false, false},
		{"web.client[]", KeyStart, false, false},
		{"web.admin.permit_max", KeyStart, false, false},
		{"web.admin.console_read_only", KeyStart, false, false},
		{"vault.policy.breached_ca_file", KeyStart, false, false},
		{"vault.policy.breached_allow_private", KeyStart, false, false},
		{"vault.policy.min_length", KeyGroup, false, false},
		{"privacy.grace_days", KeyGroup, false, false},
		{"ratelimit.ip.window", KeyLevel3, true, false},
		{"profile.<name>.honeytokens", KeyLevel3, true, false},
		{"upstream.<name>.bind_password", KeyLevel3, true, true},
		{"upstream.<name>.servers", KeyLevel3, true, false},
		{"profile.<name>.client_bind.password_file", KeyLevel3, true, false},
		{"events.webhook[]", KeyLevel3, true, false},
		{"notify.channel[].bot_token", KeyLevel3, true, true},
		{"api.token[]", KeyLevel3, true, false},
		{"web.admin.admin_group", KeyLevel3, true, false},
		{"web.portal.base_url", KeyLevel3, true, false},
		{"profile.<name>.proxy_protocol.trusted_cidrs", KeyLevel3, true, false},
		{"tls.cert", KeyLevel3, true, false},
		{"ratelimit.allow_cidrs", KeyLevel3, true, false},
		{"ratelimit.lockdown.allow_accounts", KeyLevel3, true, false},
		{"profile.<name>.ratelimit.allow_accounts", KeyLevel3, true, false},
		{"ids.client_ip_masked.ignore_cidrs", KeyLevel3, true, false},
		{"profile.<name>.attrs.allow", KeyLevel3, true, false},
		{"profile.<name>.attrs.map", KeyLevel3, true, false},
		{"profile.<name>.attrs.mask", KeyLevel3, true, false},
		{"profile.<name>.sources[].filter", KeyLevel3, true, false},
		{"profile.<name>.groups.<name>.members.include", KeyLevel3, true, false},
		{"profile.<name>.second_factor", KeyLevel3, true, false},
		{"profile.<name>.user_bind.allow", KeyLevel3, true, false},
		{"profile.<name>.upstream", KeyLevel3, true, false},
		{"ratelimit.ip.max_failures", KeyLevel3, true, false},
		{"profile.<name>.cache.ttl", KeyLevel3, true, false},
		{"profile.<name>.groups.<name>.description", KeyLevel3, false, false},
		{"ids.spray.enabled", KeyLevel3, true, false},
	} {
		k, ok := byPattern[tc.pattern]
		if !ok {
			t.Errorf("%s: no key", tc.pattern)
			continue
		}
		if k.Class != tc.class || k.Critical != tc.critical || k.Secret != tc.secret {
			t.Errorf("%s: %+v, want class %s critical %v secret %v", tc.pattern, k, tc.class, tc.critical, tc.secret)
		}
	}
}

// TestConsoleKey_Lookup: the console names keys of the tables the file
// has, a name with a dot included; it cannot set a key of the start, of a
// group, a table or a table the file does not have.
func TestConsoleKey_Lookup(t *testing.T) {
	t.Parallel()
	cfg := loadConsoleFile(t)
	for _, tc := range []struct {
		key, pattern string
		err          error
	}{
		{"ratelimit.ip.window", "ratelimit.ip.window", nil},
		{"profile.hr.app.cache.ttl", "profile.<name>.cache.ttl", nil},
		{"profile.hr.app.groups.staff.description", "profile.<name>.groups.<name>.description", nil},
		{"upstream.ad.servers", "upstream.<name>.servers", nil},
		{"events.webhook", "events.webhook[]", nil},
		{"store.dir", "store.dir", ErrNotConsoleKey},
		{"web.admin.permit_max", "web.admin.permit_max", ErrNotConsoleKey},
		{"vault.policy.min_length", "vault.policy.min_length", ErrNotConsoleKey},
		{"ratelimit.ip", "", ErrNotValue},
		{"profile.hr.app", "", ErrNotValue},
		{"profile.other.cache.ttl", "", ErrNoTable},
		{"events.webhook.url", "", ErrNotValue},
		{"ratelimit.ip.nope", "", ErrUnknownKey},
		{"nope", "", ErrUnknownKey},
		{"", "", ErrUnknownKey},
		{"ratelimit..window", "", ErrUnknownKey},
	} {
		t.Run(tc.key, func(t *testing.T) {
			t.Parallel()
			k, err := cfg.ConsoleKey(tc.key)
			if !errors.Is(err, tc.err) && (tc.err != nil || err != nil) {
				t.Fatalf("err = %v, want %v", err, tc.err)
			}
			if tc.pattern != "" && k.Pattern != tc.pattern {
				t.Errorf("pattern = %q, want %q", k.Pattern, tc.pattern)
			}
		})
	}
}

// TestWithConsoleValues: the values of the console apply over a copy of
// the file with the origin console; the file itself does not change.
func TestWithConsoleValues(t *testing.T) {
	t.Parallel()
	cfg := loadConsoleFile(t)
	merged, err := cfg.WithConsoleValues(map[string]string{
		"ratelimit.ip.window":                     `"20m"`,
		"profile.hr.app.cache.ttl":                `"1m"`,
		"profile.hr.app.honeytokens":              `["trap.one","trap.two"]`,
		"profile.hr.app.groups.staff.description": `"Staff"`,
		"profile.hr.app.attrs.map":                `{"mail":"email"}`,
		"server.max_connections":                  `250`,
		"ids.spray.enabled":                       `false`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := merged.Ratelimit.IP.Window.String(); got != "20m0s" {
		t.Errorf("window = %s", got)
	}
	if got := cfg.Ratelimit.IP.Window.String(); got != "10m0s" {
		t.Errorf("the file changed: window = %s", got)
	}
	p, f := merged.Profiles["hr.app"], cfg.Profiles["hr.app"]
	if p.Cache.TTL.String() != "1m0s" || f.Cache.TTL.String() != "5m0s" {
		t.Errorf("ttl merged %s, file %s", p.Cache.TTL, f.Cache.TTL)
	}
	if len(p.Honeytokens) != 2 || len(f.Honeytokens) != 0 {
		t.Errorf("honeytokens merged %v, file %v", p.Honeytokens, f.Honeytokens)
	}
	if p.Groups["staff"].Description != "Staff" || f.Groups["staff"].Description != "" {
		t.Errorf("group merged %+v, file %+v", p.Groups["staff"], f.Groups["staff"])
	}
	if p.Attrs.Map["mail"] != "email" || len(f.Attrs.Map) != 0 {
		t.Errorf("attrs.map merged %v, file %v", p.Attrs.Map, f.Attrs.Map)
	}
	if merged.Server.MaxConnections != 250 || merged.Intrusion.Spray.Enabled || !cfg.Intrusion.Spray.Enabled {
		t.Errorf("server %d, spray %v / file %v", merged.Server.MaxConnections, merged.Intrusion.Spray.Enabled, cfg.Intrusion.Spray.Enabled)
	}
	for _, key := range []string{"ratelimit.ip.window", "profile.hr.app.cache.ttl", "profile.hr.app.groups.staff.description", "server.max_connections"} {
		if o := merged.originOf(key); o != OriginConsole {
			t.Errorf("%s: origin %q in the merged configuration", key, o)
		}
		if o := cfg.originOf(key); o == OriginConsole {
			t.Errorf("%s: origin console in the file", key)
		}
	}
	if merged.Upstreams["ad"] != cfg.Upstreams["ad"] {
		t.Error("a table the admin panel did not change is copied")
	}
	if same, err := cfg.WithConsoleValues(nil); err != nil || same != cfg {
		t.Errorf("no values: %p %v", same, err)
	}
	for key, text := range map[string]string{
		"ratelimit.ip.window":      `5`,
		"server.max_connections":   `"many"`,
		"profile.hr.app.cache.ttl": `null`,
		"store.dir":                `"/tmp"`,
		"profile.other.cache.ttl":  `"1m"`,
		"ids.spray.enabled":        `true true`,
		"profile.hr.app.attrs.map": `{"mail":1}`,
	} {
		if _, err := cfg.WithConsoleValues(map[string]string{key: text}); err == nil {
			t.Errorf("%s = %s: no error", key, text)
		}
	}
}

// TestConsoleValue_Same: a value equal to the value of the file is the
// same value, whatever its spelling.
func TestConsoleValue_Same(t *testing.T) {
	t.Parallel()
	cfg := loadConsoleFile(t)
	for _, tc := range []struct {
		key, text string
		same      bool
	}{
		{"ratelimit.ip.window", `"10m"`, true},
		{"ratelimit.ip.window", `"600s"`, true},
		{"ratelimit.ip.window", `"11m"`, false},
		{"profile.hr.app.honeytokens", `[]`, true},
		{"profile.hr.app.honeytokens", `["x"]`, false},
		{"ratelimit.ip.window", `bad`, false},
	} {
		if got := cfg.SameConsoleValue(tc.key, tc.text); got != tc.same {
			t.Errorf("%s = %s: same %v", tc.key, tc.text, got)
		}
	}
	if v, err := cfg.KeyValue("ratelimit.ip.window"); err != nil || v != `"10m0s"` {
		t.Errorf("KeyValue = %s, %v", v, err)
	}
	if v, err := cfg.KeyValue("upstream.ad.bind_password"); err != nil || v != "" {
		t.Errorf("a secret has text %q, %v", v, err)
	}
}

// TestWriteTOML: the JSON text becomes a TOML value that reads back the
// same, control characters and quotes included.
func TestWriteTOML(t *testing.T) {
	t.Parallel()
	cfg := loadConsoleFile(t)
	for _, s := range []string{`a"b`, `back\slash`, "tab\tnew\nline", "ключ", "\x7f\x01"} {
		text := `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\t", `\t`, "\n", `\n`, "\x7f", `\u007f`, "\x01", `\u0001`).Replace(s) + `"`
		merged, err := cfg.WithConsoleValues(map[string]string{"profile.hr.app.title": text})
		if err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		if got := merged.Profiles["hr.app"].Title; got != s {
			t.Errorf("%q read back as %q", s, got)
		}
	}
	if err := cfg.DecodeConsoleValue("ratelimit.ip.window", strings.Repeat(" ", MaxConsoleValue+1)); !errors.Is(err, ErrValue) {
		t.Errorf("a long value: %v", err)
	}
}

// TestShownValue is TESTING.md 270 and 275 for a value with secrets
// inside: an array of tables shows its secrets as ***, a secret shows
// only ***, a value of a key the file does not have shows nothing; the
// text that stands for a hidden secret is never taken as a secret.
func TestShownValue(t *testing.T) {
	t.Parallel()
	cfg := loadConsoleFile(t)
	const token = "tg-token-never-shown-9f2c"
	channels := `[{"name":"ops","type":"telegram","bot_token":"` + token + `","chat_id":"1"}]`
	for _, tc := range []struct {
		key, text, want string
		holds           bool
	}{
		{"ratelimit.ip.window", `"20m"`, `"20m"`, false},
		{"notify.channel", channels, `"bot_token":"***"`, true},
		{"upstream.ad.bind_password", `"` + token + `"`, `"***"`, true},
		{"notify.channel", `[{"name":`, "", true},
		{"profile.other.cache.ttl", `"1m"`, "", false},
	} {
		got, holds := cfg.ShownValue(tc.key, tc.text)
		if holds != tc.holds || strings.Contains(got, token) || (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s %s: %q, %v", tc.key, tc.text, got, holds)
		}
	}
	for key, text := range map[string]string{
		"notify.channel":            `[{"name":"ops","type":"telegram","bot_token":"***","chat_id":"1"}]`,
		"upstream.ad.bind_password": `"***"`,
	} {
		if err := cfg.DecodeConsoleValue(key, text); !errors.Is(err, ErrValue) || !strings.Contains(err.Error(), "hidden secret") {
			t.Errorf("%s with ***: %v", key, err)
		}
	}
	if err := cfg.DecodeConsoleValue("notify.channel", channels); err != nil {
		t.Errorf("a channel with its token: %v", err)
	}
	if got, err := cfg.KeyValue("events.webhook"); err != nil || strings.Contains(got, `"URL"`) {
		t.Errorf("an array of tables with the names of Go: %s, %v", got, err)
	}
}

// TestSecretSet: a secret is set inline or by its file or variable.
func TestSecretSet(t *testing.T) {
	t.Parallel()
	cfg := loadConsoleFile(t)
	merged, err := cfg.WithConsoleValues(map[string]string{"upstream.ad.bind_password_file": `""`, "upstream.ad.bind_password": `"s3cr3t-value-x"`})
	if err != nil {
		t.Fatal(err)
	}
	if !merged.SecretSet("upstream.ad.bind_password") {
		t.Error("an inline secret is not set")
	}
	empty, err := cfg.WithConsoleValues(map[string]string{"upstream.ad.bind_password_file": `""`, "upstream.ad.bind_password_env": `""`})
	if err != nil {
		t.Fatal(err)
	}
	if empty.SecretSet("upstream.ad.bind_password") || empty.SecretSet("no.such.key") {
		t.Error("a secret without a value is set")
	}
}
