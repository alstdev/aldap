package applog

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

func TestText_Cases(t *testing.T) {
	for _, c := range []struct{ name, in, want string }{
		{"plain", "listener stopped", "listener stopped"},
		{"dn", `search "CN=Ivan Petrenko,OU=Users,DC=example,DC=org": no such object`, `search "CN=?,OU=Users,DC=example,DC=org": no such object`},
		{"dn_in_text", "entry uid=ivan,ou=people,dc=example,dc=org not found", "entry uid=?,ou=people,dc=example,dc=org not found"},
		{"dn_multivalued", "uid=ivan+mail=i@example.org,dc=example,dc=org", "uid=?+mail=?,dc=example,dc=org"},
		{"dn_escaped", `cn=Petrenko\, Ivan,ou=people,dc=example,dc=org`, `cn=?,ou=people,dc=example,dc=org`},
		{"one_name", "uid=ivan not found", "uid=? not found"},
		{"setting", "cache.mode=replica, size=10", "cache.mode=replica, size=10"},
		{"filter", "filter (&(objectClass=person)(sAMAccountName=ivan)) refused", "filter (&(objectClass=person)(sAMAccountName=?)) refused"},
		{"upn", "bind as ivan.petrenko@corp.example.org failed", "bind as ?@corp.example.org failed"},
		{"quoted", `account "ivan \"x\"" not found in profile "mail"`, `account "?" not found in profile "mail"`},
		{"net", "read tcp 192.0.2.1:389->198.51.100.7:51234: i/o timeout", "read tcp 192.0.2.1:389->?: i/o timeout"},
		{"net6", "read tcp [2001:db8::1]:389->[2001:db8::7]:51234: i/o timeout", "read tcp [2001:db8::1]:389->?: i/o timeout"},
		{"http", "http: TLS handshake error from 198.51.100.7:51234: EOF", "http: TLS handshake error from ?: EOF"},
		{"from_word", "moved 5 records from 3 accounts", "moved 5 records from 3 accounts"},
		{"call", `Get "https://aldap.example.org:8637/v1/web/admin/users/ivan/totp?x=ivan": EOF`, `Get "https://aldap.example.org:8637/v1/web/admin/users/…": EOF`},
		{"call_of_the_client", "core: not available: GET /v1/web/admin/dir/users/ivan/changes?limit=5: EOF", "core: not available: GET /v1/web/admin/dir/…: EOF"},
		{"call_with_search", "core: not available: GET /v1/web/admin/users?q=petrenko: status 502", "core: not available: GET /v1/web/admin/users: status 502"},
		{"block", `block "ivan": not found`, `block "?": not found`},
		{"not_a_dn", `dn: at 13: expected '=' after "Ivan Petrenko": syntax error`, `dn: at 13: expected '=' after "?": syntax error`},
		{"page", "https://aldap.example.org/login", "https://aldap.example.org/login"},
		{"server", "dial tcp 192.0.2.1:636: connect: connection refused", "dial tcp 192.0.2.1:636: connect: connection refused"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := Text(c.in); got != c.want {
				t.Errorf("Text(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

func TestLog_LeavesPeopleOut(t *testing.T) {
	var out bytes.Buffer
	line := func(l *slog.Logger) string {
		out.Reset()
		l.With("account", "ivan", "profile", "mail").WithGroup("g").Info("bind of uid=ivan,dc=example,dc=org", "client_ip", "198.51.100.7", "key", Person("ivan"),
			"conn_id", "c-1", "err", errors.New(`account "ivan" locked`), "n", 3, "path", "/v1/vault/ivan", "bind_dn", "CN=svc,DC=example,DC=org", "list", []string{"uid=ivan,dc=example,dc=org"}, slog.Group("who", "by", "ivan"))
		return out.String()
	}
	l := New(&out, Settings{JSON: true}, nil)
	log := l.Logger()
	got := line(log)
	if strings.Contains(got, "ivan") || strings.Contains(got, "198.51") {
		t.Errorf("the line names a person: %s", got)
	}
	for _, want := range []string{`"profile":"mail"`, `"conn_id":"c-1"`, `"n":3`, `"path":"/v1/vault/…"`, `"bind_dn":"CN=svc,DC=example,DC=org"`, `account \"?\" locked`, `uid=?,dc=example,dc=org`} {
		if !strings.Contains(got, want) {
			t.Errorf("no %s in %s", want, got)
		}
	}
	l.Set(Settings{JSON: true, People: true})
	if got = line(log); !strings.Contains(got, `"account":"ivan"`) || !strings.Contains(got, `"client_ip":"198.51.100.7"`) || !strings.Contains(got, `"key":"ivan"`) {
		t.Errorf("where the log is the only record, the line is whole: %s", got)
	}
}

// TestLog_FollowsSettings: a logger made before a change of the settings
// has the new level and form.
func TestLog_FollowsSettings(t *testing.T) {
	var out bytes.Buffer
	l := New(&out, Settings{Level: slog.LevelInfo}, func(h slog.Handler) slog.Handler { return h })
	log := l.Logger().With("profile", "mail")
	log.Debug("one")
	if out.Len() > 0 || log.Enabled(t.Context(), slog.LevelDebug) {
		t.Errorf("a debug line at the level info: %s", out.String())
	}
	l.Set(Settings{Level: slog.LevelDebug, JSON: true})
	log.Debug("two")
	if got := out.String(); !strings.HasPrefix(got, "{") || !strings.Contains(got, `"profile":"mail"`) {
		t.Errorf("after the change: %q", got)
	}
	out.Reset()
	l.Set(Settings{Level: slog.LevelError})
	log.Warn("three")
	log.Error("four")
	if got := out.String(); !strings.HasPrefix(got, "time=") || strings.Contains(got, "three") || !strings.Contains(got, "four") {
		t.Errorf("after the second change: %q", got)
	}
}
