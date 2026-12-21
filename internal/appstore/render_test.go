package appstore

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aldap/internal/config"
	"aldap/internal/secret"
)

func TestGroupOf(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		filter, group string
		ok            bool
	}{
		{"", "", true},
		{"(objectClass=user)", "", true},
		{"(memberOf=CN=staff,DC=example,DC=org)", "CN=staff,DC=example,DC=org", true},
		{"(&(objectClass=user)(&(memberOf:1.2.840.113556.1.4.1941:=CN=staff,DC=example,DC=org)))", "CN=staff,DC=example,DC=org", true},
		{"(&(memberOf=CN=a,DC=example,DC=org)(memberOf=CN=b,DC=example,DC=org))", "", false},
		{"(|(memberOf=CN=a,DC=example,DC=org)(memberOf=CN=b,DC=example,DC=org))", "", false},
		{"(&(objectClass=user)(!(memberOf=CN=a,DC=example,DC=org)))", "", false},
		{"(uid=*", "", false},
	} {
		g, ok := GroupOf(tc.filter)
		if g != tc.group || ok != tc.ok {
			t.Errorf("GroupOf(%q) = %q, %v; want %q, %v", tc.filter, g, ok, tc.group, tc.ok)
		}
	}
}

func TestWithGroup(t *testing.T) {
	t.Parallel()
	const g = "CN=wiki-users,OU=Groups,DC=example,DC=org"
	for _, tc := range []struct{ filter, want string }{
		{"", "(memberOf=" + g + ")"},
		{"(objectClass=user)", "(&(objectClass=user)(memberOf=" + g + "))"},
		{"(&(objectClass=user)(memberOf=CN=staff,DC=example,DC=org))", "(&(objectClass=user)(memberOf=" + g + "))"},
		{"(&(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:=CN=staff,DC=example,DC=org))", "(&(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:=" + g + "))"},
		{"(&(a=1)(b=2))", "(&(a=1)(b=2)(memberOf=" + g + "))"},
	} {
		got, err := WithGroup(tc.filter, g)
		if err != nil || got != tc.want {
			t.Errorf("WithGroup(%q) = %q, %v; want %q", tc.filter, got, err, tc.want)
		}
	}
	if _, err := WithGroup("(|(memberOf=CN=a,DC=x)(memberOf=CN=b,DC=x))", g); !errors.Is(err, ErrInvalid) {
		t.Errorf("a group inside OR: %v", err)
	}
	// A value with the characters of a filter stays one value.
	got, err := WithGroup("", "CN=a)(uid=*,DC=x")
	if err != nil || got != `(memberOf=CN=a\29\28uid=\2a,DC=x)` {
		t.Errorf("escaping: %q %v", got, err)
	}
}

// TestTable_Merged: the table of an application in each mode decodes into
// the configuration and the merged configuration passes the validator
// without errors; the password is never in the table.
func TestTable_Merged(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		mode string
		env  Env
		base string
	}{
		{"proxy", Env{Mode: "proxy", Upstream: "ad", Kind: "ad", PersonFilter: config.DefaultADFilter}, "OU=Staff,DC=example,DC=org"},
		{"vault", Env{Mode: "vault", Upstream: "ad", Kind: "ad", PersonFilter: config.DefaultADFilter}, "OU=Staff,DC=example,DC=org"},
		{"standalone", Env{Mode: "standalone", PersonFilter: config.DefaultOwnFilter}, "ou=people,dc=example,dc=org"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			t.Parallel()
			a := helpdesk()
			a.Base, a.Filter, a.SecondFactor = tc.base, "(department=IT \"desk\")", tc.mode != "proxy"
			if tc.mode == "standalone" {
				a.Group = "cn=helpdesk,ou=groups,dc=example,dc=org"
			}
			text, err := Table(a, tc.env)
			if err != nil {
				t.Fatal(err)
			}
			cfg := baseConfig(t, tc.mode)
			if err := cfg.AddConsoleProfile(a.Name, text); err != nil {
				t.Fatalf("%v\n%s", err, text)
			}
			p := cfg.Profiles[a.Name]
			p.ClientBind.PasswordHash = secret.Inline("$argon2id$v=19$m=8192,t=1,p=1$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g")
			rep := config.Validator{}.Validate(cfg)
			if !rep.OK() {
				t.Fatalf("merged configuration:\n%s\n%s", rep.Error(), text)
			}
			for _, w := range rep.Warnings {
				if strings.HasPrefix(w.Path, "profile.helpdesk") {
					t.Errorf("warning %s: %s", w.Path, w.Msg)
				}
			}
			if !p.FromConsole() || p.Origin("title") != config.OriginConsole || p.Title != "Help desk" {
				t.Fatalf("origin of the profile: %+v", p)
			}
			if g, ok := GroupOf(p.Filter); !ok || g != a.Group {
				t.Fatalf("group of the filter %q: %q", p.Filter, g)
			}
			if (p.SecondFactor == "totp") != a.SecondFactor || p.ClientBind.DN != a.BindDN || len(p.Listen) != 1 || p.Listen[0] != a.Listen {
				t.Fatalf("profile %+v", p)
			}
			if strings.Contains(text, "password") {
				t.Fatalf("the table names a password:\n%s", text)
			}
			exp, err := Export(a, tc.env)
			if err != nil || !strings.HasSuffix(exp, text) || !strings.Contains(exp, "client_bind.password_file") {
				t.Fatalf("export: %v\n%s", err, exp)
			}
		})
	}
}

// TestTable_Code: the 2FA code brings the copy of the directory it needs
// (SPEC §35.1); in proxy mode an application without it asks the directory
// as before.
func TestTable_Code(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		mode       string
		code, copy bool
	}{{"proxy", false, false}, {"proxy", true, true}, {"vault", false, true}, {"vault", true, true}} {
		a := helpdesk()
		a.SecondFactor = tc.code
		text, err := Table(a, Env{Mode: tc.mode, Upstream: "ad", Kind: "ad", PersonFilter: config.DefaultADFilter})
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(text, `mode = "replica"`); got != tc.copy {
			t.Errorf("%s, code %v: copy %v, want %v\n%s", tc.mode, tc.code, got, tc.copy, text)
		}
	}
}

// baseConfig is a valid configuration of mode without profiles.
func baseConfig(t *testing.T, mode string) *config.Config {
	t.Helper()
	text := `[server]
mode = "` + mode + `"
[tls]
ca_dir = "/var/lib/aldap/ca"
auto_init = true
`
	if mode != "proxy" {
		text += "[vault.policy]\nbreached_check = \"off\"\n"
	}
	switch mode {
	case "standalone":
		text += "[store]\ndir = \"/var/lib/aldap\"\n[store.key]\nhalf1_file = \"/run/secrets/h1\"\nhalf2_file = \"/run/secrets/h2\"\n[directory.local]\nbase_dn = \"dc=example,dc=org\"\n"
	default:
		text += `[upstream.ad]
kind = "ad"
servers = ["ldaps://dc1.example.org:636"]
bind_dn = "CN=svc,DC=example,DC=org"
bind_password_file = "/run/secrets/bind"
`
		if mode == "vault" {
			text += "[store]\ndir = \"/var/lib/aldap\"\n[store.key]\nhalf1_file = \"/run/secrets/h1\"\nhalf2_file = \"/run/secrets/h2\"\n"
		}
	}
	path := filepath.Join(t.TempDir(), "aldap.toml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadFile(path, true)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}
