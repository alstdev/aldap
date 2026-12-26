package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"aldap/internal/secret"
	"aldap/internal/testdir"
)

// oldSuite connects as an application that knows AES-CBC only, newSuite as
// one of today that has no TLS 1.3.
var (
	oldSuite = &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA}}
	newSuite = &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12}
)

func handshakes(ctx context.Context, port int, c *tls.Config) error {
	conn, err := (&tls.Dialer{Config: c}).DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return err
	}
	return conn.Close()
}

// TestStage38d_CipherSuites covers TESTING.md 473 for the core: a client
// that knows AES-CBC only reaches neither LDAP nor the API nor the web API;
// tls.legacy_ciphers lets it to LDAP and the API, the key of a profile to
// the LDAP listeners of that profile, and nothing lets it to the web API.
func TestStage38d_CipherSuites(t *testing.T) {
	dc := testdir.StartFixture(t)
	t.Setenv("ALDAP_TEST_API_TOKEN", "S3CR3T-api-token-0123456789abcdef0123456")
	for _, c := range []struct {
		name, global, profile string
		ldap, api             bool
		warns                 string
	}{
		{name: "default"},
		{name: "global", global: "legacy_ciphers = true\n", ldap: true, api: true, warns: "tls.legacy_ciphers"},
		{name: "profile", profile: "tls.legacy_ciphers = true\n", ldap: true, warns: "profile.app.tls.legacy_ciphers"},
		{name: "profile off", global: "legacy_ciphers = true\n", profile: "tls.legacy_ciphers = false\n", api: true, warns: "tls.legacy_ciphers"},
	} {
		t.Run(c.name, func(t *testing.T) {
			apiPort, webPort := freePort(t), freePort(t)
			path, ldapsPort, _ := daemonConfigApp(t, dc, filepath.Join(t.TempDir(), "ca"), fmt.Sprintf(`[api]
enabled = true
listen = "127.0.0.1:%d"
[api.tls]
builtin = true
[[api.token]]
name = "ops"
token_env = "ALDAP_TEST_API_TOKEN"
scopes = ["status:read"]
[web]
listen = "127.0.0.1:%d"
[web.tls]
builtin = true
`, apiPort, webPort), c.profile)
			body, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(strings.Replace(string(body), "[tls]\n", "[tls]\n"+c.global, 1)), 0o600); err != nil {
				t.Fatal(err)
			}
			logs, stdout := &safeBuffer{}, &safeBuffer{}
			done := make(chan int, 1)
			ctx, cancel := context.WithCancel(context.Background())
			defer func() { cancel(); <-done }()
			go func() {
				done <- serve(ctx, path, true, daemonOptions{LogOut: logs, EventsOut: logs, Secrets: secret.Default, Argon2: fastArgon, NoPersistCerts: true, Hostname: "aldap-test"},
					make(chan os.Signal), stdout)
			}()
			waitFor(t, func() bool { return strings.Contains(stdout.String(), "listening") })
			for _, l := range []struct {
				name string
				port int
				old  bool
			}{{"LDAP", ldapsPort, c.ldap}, {"the API", apiPort, c.api}, {"the web API", webPort, false}} {
				if err := handshakes(ctx, l.port, newSuite); err != nil {
					t.Errorf("%s refuses a client of today: %v", l.name, err)
				}
				if err := handshakes(ctx, l.port, oldSuite); (err == nil) != l.old {
					t.Errorf("%s with AES-CBC only: %v, want accepted = %v", l.name, err, l.old)
				}
			}
			// The log names the old client that is refused, so that somebody
			// can find the application after an update.
			refused := func() bool {
				return strings.Contains(logs.String(), "TLS refused") && strings.Contains(logs.String(), "127.0.0.1")
			}
			if c.ldap && refused() {
				t.Error("the log says that an accepted client was refused")
			} else if !c.ldap {
				waitFor(t, refused)
			}
			var out bytes.Buffer
			if code := run([]string{"check", "--config", path}, &out, &out); code != 0 {
				t.Errorf("check: exit %d\n%s", code, out.String())
			}
			var warned []string
			for line := range strings.Lines(out.String()) {
				if strings.Contains(line, "legacy_ciphers") {
					warned = append(warned, line)
				}
			}
			if c.warns == "" && len(warned) != 0 || c.warns != "" && (len(warned) != 1 || !strings.HasPrefix(warned[0], "WARN  "+c.warns+":")) {
				t.Errorf("warnings %q, want one of %q", warned, c.warns)
			}
		})
	}
}

// TestStage38d_CipherSuitesReload: tls.legacy_ciphers switched on and off in a
// running core changes the LDAP listeners and the API without a restart.
func TestStage38d_CipherSuitesReload(t *testing.T) {
	dc := testdir.StartFixture(t)
	t.Setenv("ALDAP_TEST_API_TOKEN", "S3CR3T-api-token-0123456789abcdef0123456")
	apiPort := freePort(t)
	path, ldapsPort, _ := daemonConfig(t, dc, filepath.Join(t.TempDir(), "ca"), fmt.Sprintf(`[api]
enabled = true
listen = "127.0.0.1:%d"
[api.tls]
builtin = true
[[api.token]]
name = "ops"
token_env = "ALDAP_TEST_API_TOKEN"
scopes = ["status:read"]
`, apiPort))
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	logs, stdout := &safeBuffer{}, &safeBuffer{}
	sigs, done := make(chan os.Signal, 1), make(chan int, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer func() { cancel(); <-done }()
	go func() {
		done <- serve(ctx, path, true, daemonOptions{LogOut: logs, EventsOut: logs, Secrets: secret.Default, Argon2: fastArgon, Hostname: "aldap-test"}, sigs, stdout)
	}()
	waitFor(t, func() bool { return strings.Contains(stdout.String(), "listening") })
	for _, on := range []bool{false, true, false} {
		if err := os.WriteFile(path, []byte(strings.Replace(string(body), "[tls]\n", fmt.Sprintf("[tls]\nlegacy_ciphers = %v\n", on), 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		n := strings.Count(logs.String(), `"event":"config_reload"`)
		sigs <- syscall.SIGHUP
		waitFor(t, func() bool { return strings.Count(logs.String(), `"event":"config_reload"`) > n })
		for name, port := range map[string]int{"LDAP": ldapsPort, "the API": apiPort} {
			eventually(t, fmt.Sprintf("%s with legacy_ciphers = %v", name, on), func() bool { return (handshakes(ctx, port, oldSuite) == nil) == on })
			if err := handshakes(ctx, port, newSuite); err != nil {
				t.Errorf("%s refuses a client of today: %v", name, err)
			}
		}
	}
}

// TestStage38d_OldDirectory covers TESTING.md 473 for the directory: a
// server that knows AES-CBC only works without any setting, and aldap check
// --online names the suite agreed with every server.
func TestStage38d_OldDirectory(t *testing.T) {
	t.Setenv("ALDAP_TEST_PW", tSvcPW)
	t.Setenv("ALDAP_CONFIG", "")
	const old = "TLS 1.2, TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA (an old suite, AES-CBC, chosen by the server)"
	for _, c := range []struct {
		name string
		opts []testdir.Option
		tls  string
		want string
	}{
		{"ldaps", []testdir.Option{testdir.WithTLS(), testdir.WithCipherSuites(tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA)}, "", old},
		{"starttls", []testdir.Option{testdir.WithCipherSuites(tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA)}, "starttls = true\n", old},
		{"new", []testdir.Option{testdir.WithTLS()}, "", "TLS 1.3, TLS_"},
		{"plain", nil, "", " without TLS"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dc := testdir.StartFixture(t, c.opts...)
			ca := filepath.Join(t.TempDir(), "ca.crt")
			if err := os.WriteFile(ca, dc.CAPEM(), 0o600); err != nil {
				t.Fatal(err)
			}
			path := writeTemp(t, fmt.Sprintf(`[upstream.ad]
servers = [%q]
bind_dn = %q
bind_password_env = "ALDAP_TEST_PW"
base_dn = "DC=test,DC=aldap"
tls_ca_file = %q
%s[profile.app]
listen = ["127.0.0.1:%d"]
upstream = "ad"
virtual_base = "ou=app,dc=aldap"
bases = ["OU=Office,DC=test,DC=aldap"]
[profile.app.attrs]
allow = ["cn"]
`, dc.URL(), tSvcDN, ca, c.tls, freePort(t)))
			var out bytes.Buffer
			if code := run([]string{"check", "--config", path, "--online"}, &out, &out); code != 0 {
				t.Errorf("exit %d", code)
			}
			line := ""
			for l := range strings.Lines(out.String()) {
				if strings.Contains(l, " connect: ") {
					line = l
				}
			}
			if !strings.HasPrefix(line, "OK    ad "+dc.URL()+" connect: connected") || !strings.Contains(line, c.want) {
				t.Errorf("the line of the server is %q, want %q\n%s", line, c.want, out.String())
			}
		})
	}
}
