package config

import (
	"strings"
	"testing"
)

// TestStage38b_PlaintextSinks: a sink or a channel that sends without
// encryption to another host is refused, named by its key and by the line
// to add, until allow_plaintext allows it; this host needs no permission
// (SPEC §42.9).
func TestStage38b_PlaintextSinks(t *testing.T) {
	t.Parallel()
	syslog := func(network, address string) string {
		return "[events.syslog]\nenabled = true\nnetwork = \"" + network + "\"\naddress = \"" + address + "\"\n"
	}
	hook := func(url string) string { return "[[events.webhook]]\nname = \"siem\"\nurl = \"" + url + "\"\n" }
	channel := func(typ, rest string) string {
		return "[[notify.channel]]\nname = \"c\"\ntype = \"" + typ + "\"\n" + rest
	}
	cases := []struct {
		name, toml string
		// key is the key an error names; empty for a connection that needs
		// no permission. table is the table the line goes to.
		key, table string
	}{
		{"syslog_udp", syslog("udp", "siem.example.org:514"), "events.syslog.network", "[events.syslog]"},
		{"syslog_tcp", syslog("tcp", "192.0.2.10:514"), "events.syslog.network", "[events.syslog]"},
		{"syslog_default_network", "[events.syslog]\nenabled = true\naddress = \"siem.example.org:514\"\n", "events.syslog.network", "[events.syslog]"},
		{"syslog_tls", syslog("tls", "siem.example.org:6514"), "", ""},
		{"syslog_loopback", syslog("udp", "127.0.0.1:514"), "", ""},
		{"syslog_loopback6", syslog("tcp", "[::1]:514"), "", ""},
		{"syslog_unix", syslog("unix", "/dev/log"), "", ""},
		{"syslog_off", "[events.syslog]\nenabled = false\nnetwork = \"udp\"\naddress = \"siem.example.org:514\"\n", "", ""},
		{"webhook_http", hook("http://siem.example.org/in"), "events.webhook[0].url", `[[events.webhook]] "siem"`},
		{"webhook_upper", hook("HTTP://siem.example.org/in"), "events.webhook[0].url", `[[events.webhook]] "siem"`},
		{"webhook_https", hook("https://siem.example.org/in"), "", ""},
		{"webhook_loopback", hook("http://localhost:8080/in"), "", ""},
		{"telegram", channel("telegram", "bot_token_env = \"T\"\nchat_id = \"1\"\napi_base = \"http://tg.example.org\"\n"), "notify.channel[0].api_base", `[[notify.channel]] "c"`},
		{"virola", channel("virola", "base_url = \"http://chat.example.org\"\ntoken_env = \"T\"\nroom_id = 1\n"), "notify.channel[0].base_url", `[[notify.channel]] "c"`},
		{"ntfy", channel("ntfy", "server = \"http://ntfy.example.org\"\ntopic = \"t\"\n"), "notify.channel[0].server", `[[notify.channel]] "c"`},
		{"channel_webhook", channel("webhook", "url = \"http://hook.example.org\"\n"), "notify.channel[0].url", `[[notify.channel]] "c"`},
		{"email_none", channel("email", "smtp_host = \"mail.example.org\"\nfrom = \"a@example.org\"\nto = [\"b@example.org\"]\ntls = \"none\"\n"), "notify.channel[0].tls", `[[notify.channel]] "c"`},
		{"email_starttls", channel("email", "smtp_host = \"mail.example.org\"\nfrom = \"a@example.org\"\nto = [\"b@example.org\"]\n"), "", ""},
		{"email_loopback", channel("email", "smtp_host = \"127.0.0.1\"\nfrom = \"a@example.org\"\nto = [\"b@example.org\"]\ntls = \"none\"\n"), "", ""},
	}
	found := func(list []Issue, path string) (string, bool) {
		for _, i := range list {
			if i.Path == path {
				return i.Msg, true
			}
		}
		return "", false
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := mustLoad(t, tc.toml)
			rep := validate(cfg)
			if tc.key == "" {
				if !rep.OK() || len(cfg.PlainSinks()) != 0 {
					t.Errorf("errors %v, sinks %v, want none", rep.Errors, cfg.PlainSinks())
				}
				return
			}
			msg, ok := found(rep.Errors, tc.key)
			if !ok || !strings.Contains(msg, "add the line allow_plaintext = true to "+tc.table) {
				t.Errorf("without the permission: errors %v, want %s with the line for %s", rep.Errors, tc.key, tc.table)
			}

			allow := tc.key[:strings.LastIndex(tc.key, ".")+1] + KeyAllowPlaintext
			cfg = mustLoad(t, tc.toml+"allow_plaintext = true\n")
			rep = validate(cfg)
			if !rep.OK() {
				t.Errorf("with the permission: errors %v", rep.Errors)
			}
			if _, ok := found(rep.Warnings, allow); !ok {
				t.Errorf("with the permission: warnings %v, want one of %s", rep.Warnings, allow)
			}
			if s := cfg.PlainSinks(); len(s) != 1 || !s[0].Allowed {
				t.Errorf("with the permission: sinks %+v", s)
			}
		})
	}
}

// TestStage38b_SyslogKeys: the keys of syslog that do not fit together are
// refused.
func TestStage38b_SyslogKeys(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ toml, path, msg string }{
		"no_port":   {"network = \"tls\"\naddress = \"siem.example.org\"\n", "events.syslog.address", "host:port"},
		"no_host":   {"network = \"tls\"\naddress = \":6514\"\n", "events.syslog.address", "host:port"},
		"no_value":  {"network = \"tls\"\n", "events.syslog.address", "required"},
		"ca_no_tls": {"network = \"tcp\"\naddress = \"127.0.0.1:514\"\ntls_ca_file = \"/x/ca.pem\"\n", "events.syslog.tls_ca_file", "only for"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rep := validate(mustLoad(t, "[events.syslog]\nenabled = true\n"+tc.toml))
			for _, e := range rep.Errors {
				if e.Path == tc.path && strings.Contains(e.Msg, tc.msg) {
					return
				}
			}
			t.Errorf("errors %v, want %s: %s", rep.Errors, tc.path, tc.msg)
		})
	}
}
