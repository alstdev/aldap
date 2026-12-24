package web

import (
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the generated part of docs/web.md")

// Example token of the tests: long enough, never a real one.
const exampleToken = "example-token-0123456789abcdef-0123456789abcdef"

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "web.toml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const fullConfig = `
core_url = "https://core.example.org:8444"
core_ca_file = "/run/secrets/core-ca.pem"
token_file = "/run/secrets/web-token"
listen = "0.0.0.0:9443"
trusted_proxies = ["192.0.2.10", "198.51.100.0/24"]
allowed_hosts = ["admin.example.org", "admin.example.org:9443"]
base_url = "https://admin.example.org"
proxy_protocol = true

[tls]
cert = "/run/secrets/tls.crt"
key = "/run/secrets/tls.key"
`

func TestLoad_File(t *testing.T) {
	t.Parallel()
	cfg, err := Load(writeConfig(t, fullConfig), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := Config{
		CoreURL: "https://core.example.org:8444", CoreCAFile: "/run/secrets/core-ca.pem", TokenFile: "/run/secrets/web-token",
		Listen: "0.0.0.0:9443", TLS: TLS{Cert: "/run/secrets/tls.crt", Key: "/run/secrets/tls.key"},
		TrustedProxies: []string{"192.0.2.10", "198.51.100.0/24"},
		AllowedHosts:   []string{"admin.example.org", "admin.example.org:9443"},
		BaseURL:        "https://admin.example.org", ProxyProtocol: true, HSTSSubdomains: true,
	}
	if !reflect.DeepEqual(cfg, want) {
		t.Fatalf("got %+v\nwant %+v", cfg, want)
	}
	if !cfg.OwnTLS() || cfg.Origin() != "https://admin.example.org" {
		t.Fatalf("OwnTLS=%v Origin=%q", cfg.OwnTLS(), cfg.Origin())
	}
}

func TestLoad_EnvironmentOnly(t *testing.T) {
	t.Parallel()
	cfg, err := Load("", []string{
		"PATH=/usr/bin",
		"ALDAP_WEB_CONFIG=/ignored/here",
		"ALDAP_WEB_CORE_URL=https://core.example.org:8444",
		"ALDAP_WEB_CORE_CA_FILE=/run/secrets/core-ca.pem",
		"ALDAP_WEB_TOKEN_FILE=/run/secrets/web-token",
		"ALDAP_WEB_TRUSTED_PROXIES=192.0.2.10, 198.51.100.0/24 ,",
		"ALDAP_WEB_ALLOWED_HOSTS=admin.example.org",
		"ALDAP_WEB_BASE_URL=https://admin.example.org",
		"ALDAP_WEB_PROXY_PROTOCOL=true",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != DefaultListen || cfg.OwnTLS() || !cfg.ProxyProtocol || !cfg.HSTSSubdomains {
		t.Fatalf("got %+v", cfg)
	}
	if !reflect.DeepEqual(cfg.TrustedProxies, []string{"192.0.2.10", "198.51.100.0/24"}) {
		t.Fatalf("trusted_proxies = %q", cfg.TrustedProxies)
	}
}

func TestLoad_EnvironmentWins(t *testing.T) {
	t.Parallel()
	cfg, err := Load(writeConfig(t, fullConfig), []string{"ALDAP_WEB_LISTEN=:7443", "ALDAP_WEB_PROXY_PROTOCOL=false", "ALDAP_WEB_TLS_CERT=/other.crt"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != ":7443" || cfg.ProxyProtocol || cfg.TLS.Cert != "/other.crt" {
		t.Fatalf("got %+v", cfg)
	}
}

// TestLoad_Subdomains: the strict rule is the default; the file and the
// variable turn it off, and the variable wins.
func TestLoad_Subdomains(t *testing.T) {
	t.Parallel()
	off := "hsts_include_subdomains = false\n" + fullConfig
	for name, tc := range map[string]struct {
		file    string
		environ []string
		want    bool
	}{
		"default":           {fullConfig, nil, true},
		"file":              {off, nil, false},
		"variable":          {fullConfig, []string{"ALDAP_WEB_HSTS_INCLUDE_SUBDOMAINS=false"}, false},
		"variable and file": {off, []string{"ALDAP_WEB_HSTS_INCLUDE_SUBDOMAINS=true"}, true},
	} {
		cfg, err := Load(writeConfig(t, tc.file), tc.environ)
		if err != nil || cfg.HSTSSubdomains != tc.want {
			t.Errorf("%s: %v, %v", name, cfg.HSTSSubdomains, err)
		}
	}
}

func TestLoad_Refused(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		file    string
		environ []string
		want    string
	}{
		{"unknown key", fullConfig + "\n[extra]\nname = 1\n", nil, "unknown key extra"},
		{"unknown key in a table", strings.Replace(fullConfig, `key = "/run`, "ciphers = \"x\"\nkey = \"/run", 1), nil, "unknown key tls.ciphers"},
		{"unknown variable", fullConfig, []string{"ALDAP_WEB_DEBUG=1"}, "ALDAP_WEB_DEBUG: unknown variable"},
		{"token in a variable", fullConfig, []string{"ALDAP_WEB_TOKEN=" + exampleToken}, "use ALDAP_WEB_TOKEN_FILE"},
		{"boolean", fullConfig, []string{"ALDAP_WEB_PROXY_PROTOCOL=maybe"}, "must be true or false"},
		{"not TOML", "core_url = ", nil, "web.toml"},
		{"valid file", fullConfig, []string{}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := Load(writeConfig(t, tc.file), tc.environ)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error with %q", err, tc.want)
			}
			if strings.Contains(err.Error(), exampleToken) {
				t.Fatalf("the error repeats the token: %v", err)
			}
		})
	}
	if _, err := Load(filepath.Join(t.TempDir(), "absent.toml"), nil); err == nil {
		t.Fatal("a missing file was accepted")
	}
}

func validConfig() Config {
	return Config{
		CoreURL: "https://core.example.org:8444", CoreCAFile: "/run/secrets/core-ca.pem", TokenFile: "/run/secrets/web-token",
		Listen: DefaultListen, TLS: TLS{Cert: "/run/secrets/tls.crt", Key: "/run/secrets/tls.key"},
		AllowedHosts: []string{"admin.example.org"}, BaseURL: "https://admin.example.org", HSTSSubdomains: true,
	}
}

func TestValidate_Cases(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		edit func(c *Config)
		want string // empty: valid
	}{
		{"valid", func(*Config) {}, ""},
		{"inline token", func(c *Config) { c.TokenFile, c.Token = "", exampleToken }, ""},
		{"behind a proxy", func(c *Config) { c.TLS = TLS{}; c.TrustedProxies = []string{"192.0.2.10"} }, ""},
		{"base_url with the default port", func(c *Config) { c.BaseURL = "https://admin.example.org:443/" }, ""},
		{"host with a port", func(c *Config) {
			c.AllowedHosts, c.BaseURL = []string{"admin.example.org:8443", "[2001:db8::1]:8443", "192.0.2.4"}, "https://admin.example.org:8443"
		}, ""},
		{"no core_url", func(c *Config) { c.CoreURL = "" }, "core_url: is required"},
		{"core over http", func(c *Config) { c.CoreURL = "http://core.example.org:8444" }, "core_url: must be https"},
		{"core with a path", func(c *Config) { c.CoreURL = "https://core.example.org:8444/v1" }, "core_url: must be https"},
		{"core with a password", func(c *Config) { c.CoreURL = "https://u:p@core.example.org" }, "core_url: must be https"},
		{"no CA", func(c *Config) { c.CoreCAFile = "" }, "core_ca_file: is required"},
		{"no token", func(c *Config) { c.TokenFile = "" }, "token_file: is required"},
		{"two tokens", func(c *Config) { c.Token = exampleToken }, "either token or token_file"},
		{"short token", func(c *Config) { c.TokenFile, c.Token = "", "short" }, "at least 32 bytes"},
		{"listen", func(c *Config) { c.Listen = "8443" }, "listen: must be host:port"},
		{"half of tls", func(c *Config) { c.TLS.Key = "" }, "set both tls.cert and tls.key"},
		{"no tls and no proxy", func(c *Config) { c.TLS = TLS{} }, "trusted_proxies: is required without tls.cert"},
		{"bad proxy", func(c *Config) { c.TrustedProxies = []string{"proxy.example.org"} }, "is not an address or a network"},
		{"every IPv4 address a proxy", func(c *Config) { c.TrustedProxies = []string{"0.0.0.0/0"} }, "trusted_proxies: 0.0.0.0/0 is too wide"},
		{"every IPv6 address a proxy", func(c *Config) { c.TrustedProxies = []string{"192.0.2.10", "::/0"} }, "trusted_proxies: ::/0 is too wide"},
		{"every address in two halves", func(c *Config) { c.TrustedProxies = []string{"0.0.0.0/1", "128.0.0.0/1"} }, "trusted_proxies: 128.0.0.0/1 is too wide"},
		{"the widest private networks", func(c *Config) { c.TrustedProxies = []string{"10.0.0.0/8", "fc00::/7"} }, ""},
		{"proxy protocol alone", func(c *Config) { c.ProxyProtocol = true }, "proxy_protocol: needs trusted_proxies"},
		{"no hosts", func(c *Config) { c.AllowedHosts = nil }, "allowed_hosts: is required"},
		{"wildcard host", func(c *Config) { c.AllowedHosts = append(c.AllowedHosts, "*.example.org") }, "is not a host"},
		{"host in upper case", func(c *Config) { c.AllowedHosts = append(c.AllowedHosts, "Admin.example.org") }, "is not a host"},
		{"host with a scheme", func(c *Config) { c.AllowedHosts = append(c.AllowedHosts, "https://admin.example.org") }, "is not a host"},
		{"host with a bad port", func(c *Config) { c.AllowedHosts = append(c.AllowedHosts, "admin.example.org:0") }, "is not a host"},
		{"no base_url", func(c *Config) { c.BaseURL = "" }, "base_url: is required"},
		{"base_url over http", func(c *Config) { c.BaseURL = "http://admin.example.org" }, "base_url: must be https"},
		{"base_url with a path", func(c *Config) { c.BaseURL = "https://admin.example.org/panel" }, "base_url: must be https"},
		{"base_url outside allowed_hosts", func(c *Config) { c.BaseURL = "https://other.example.org" }, "is not in allowed_hosts"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := validConfig()
			tc.edit(&cfg)
			err := cfg.Validate()
			switch {
			case tc.want == "" && err != nil:
				t.Fatal(err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("got %v, want an error with %q", err, tc.want)
			}
			if err != nil && strings.Contains(err.Error(), exampleToken) {
				t.Fatalf("the error repeats the token: %v", err)
			}
		})
	}
}

func TestParsePrefixes_Forms(t *testing.T) {
	t.Parallel()
	got, err := ParsePrefixes([]string{"192.0.2.10", "198.51.100.77/24", "::ffff:203.0.113.5", "2001:db8::/32"})
	if err != nil {
		t.Fatal(err)
	}
	s := make([]string, 0, len(got))
	for _, p := range got {
		s = append(s, p.String())
	}
	want := []string{"192.0.2.10/32", "198.51.100.0/24", "203.0.113.5/32", "2001:db8::/32"}
	if !reflect.DeepEqual(s, want) {
		t.Fatalf("got %q, want %q", s, want)
	}
}

// TestWebConfigDocsInSync compares the table of keys in docs/web.md with
// the configuration structure.
func TestWebConfigDocsInSync(t *testing.T) {
	t.Parallel()
	const path = "../../docs/web.md"
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(data)
	begin, end := strings.Index(doc, DocsBegin), strings.Index(doc, DocsEnd)
	if begin < 0 || end < begin {
		t.Fatalf("docs/web.md has no %q … %q block", DocsBegin, DocsEnd)
	}
	want := DocsBegin + "\n" + RenderKeys()
	if *update {
		doc = doc[:begin] + want + doc[end:]
		if err := os.WriteFile(path, []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	if got := doc[begin:end]; got != want {
		t.Fatalf("docs/web.md is stale: run `go test ./internal/web -run TestWebConfigDocsInSync -update`\ngot:\n%s\nwant:\n%s", got, want)
	}
	seen := map[string]bool{}
	for _, k := range Keys() {
		if k.Doc == "" {
			t.Errorf("%s has no doc tag", k.Path)
		}
		if seen[k.Path] {
			t.Errorf("%s listed twice", k.Path)
		}
		seen[k.Path] = true
		if k.Type == "secret" && (k.Env != "" || k.Default != "") {
			t.Errorf("%s: a secret has no variable and no default", k.Path)
		}
	}
	for _, must := range []string{"core_url", "core_ca_file", "token", "token_file", "listen", "tls.cert", "tls.key", "trusted_proxies", "allowed_hosts", "base_url", "proxy_protocol"} {
		if !seen[must] {
			t.Errorf("key %s is missing", must)
		}
	}
}
