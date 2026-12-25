package web

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"reflect"
	"sort"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"

	"aldap/internal/secret"
)

// EnvPrefix starts the environment variables of aldap-web. EnvConfig
// names the configuration file and is read by the command, not here.
const (
	EnvPrefix = "ALDAP_WEB_"
	EnvConfig = "ALDAP_WEB_CONFIG"
)

// DefaultListen is the listen address when none is set. The port is above
// 1023, so an unprivileged process can bind it.
const DefaultListen = ":8443"

// MinTokenBytes is the shortest token of a web client the core accepts.
const MinTokenBytes = 32

// Config is the configuration of aldap-web: a TOML file and ALDAP_WEB_*
// variables, which win over the file. Unknown keys and unknown variables
// are errors.
type Config struct {
	CoreURL        string        `toml:"core_url" env:"CORE_URL" doc:"Address of the web API of the core: https://host:port."`
	CoreCAFile     string        `toml:"core_ca_file" env:"CORE_CA_FILE" doc:"PEM file of the CA that signed the certificate of the core; no other CA is trusted."`
	Token          secret.Inline `toml:"token" doc:"Token of this web client, inline. Prefer token_file."`
	TokenFile      string        `toml:"token_file" env:"TOKEN_FILE" doc:"File with the token of this web client."`
	Listen         string        `toml:"listen" env:"LISTEN" doc:"Listen address, host:port."`
	TLS            TLS           `toml:"tls" doc:"Certificate of the listener. Without it the listener speaks HTTP and serves only requests of trusted_proxies that carry X-Forwarded-Proto: https."`
	TrustedProxies []string      `toml:"trusted_proxies" env:"TRUSTED_PROXIES" doc:"Addresses or networks of the reverse proxies. Only they may give the address of the browser (X-Forwarded-For, PROXY protocol)."`
	AllowedHosts   []string      `toml:"allowed_hosts" env:"ALLOWED_HOSTS" doc:"Accepted values of the Host header, host or host:port. A request with another Host is answered 400."`
	BaseURL        string        `toml:"base_url" env:"BASE_URL" doc:"Address people open in the browser: https://host or https://host:port. Requests to another allowed host are redirected here."`
	ProxyProtocol  bool          `toml:"proxy_protocol" env:"PROXY_PROTOCOL" doc:"Expect a PROXY protocol header on connections from trusted_proxies."`
	HSTSSubdomains bool          `toml:"hsts_include_subdomains" env:"HSTS_INCLUDE_SUBDOMAINS" doc:"Tell browsers to use only HTTPS for every name below that of the page too (includeSubDomains of Strict-Transport-Security). Turn it off only when systems without HTTPS stand below that name: for a page at intranet.example.org, a printer at http://printer.intranet.example.org. Names beside the page, such as mail.example.org, are not affected."`
}

// TLS is the certificate of the listener.
type TLS struct {
	Cert string `toml:"cert" env:"TLS_CERT" doc:"PEM file with the certificate chain."`
	Key  string `toml:"key" env:"TLS_KEY" doc:"PEM file with the private key."`
}

// Key describes one configuration key for the documentation.
type Key struct {
	Path    string
	Env     string
	Type    string
	Default string
	Doc     string
}

// Keys lists the configuration keys in the order of the structure.
func Keys() []Key {
	var out []Key
	def := reflect.ValueOf(Default())
	var walk func(t reflect.Type, v reflect.Value, prefix, envPrefix string)
	walk = func(t reflect.Type, v reflect.Value, prefix, envPrefix string) {
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			k := Key{Path: prefix + f.Tag.Get("toml"), Doc: f.Tag.Get("doc")}
			if e := f.Tag.Get("env"); e != "" {
				k.Env = envPrefix + e
			}
			fv := v.Field(i)
			switch {
			case f.Type == reflect.TypeOf(secret.Inline("")):
				k.Type = "secret"
			case f.Type.Kind() == reflect.Struct:
				k.Type = "table"
				out = append(out, k)
				walk(f.Type, fv, k.Path+".", envPrefix)
				continue
			case f.Type.Kind() == reflect.Slice:
				k.Type = "[]string"
			case f.Type.Kind() == reflect.Bool:
				k.Type, k.Default = "bool", strconv.FormatBool(fv.Bool())
			default:
				k.Type, k.Default = "string", fv.String()
			}
			out = append(out, k)
		}
	}
	walk(def.Type(), def, "", EnvPrefix)
	return out
}

// Default returns the configuration with the default values.
func Default() Config { return Config{Listen: DefaultListen, HSTSSubdomains: true} }

// maxConfigFile bounds the configuration file.
const maxConfigFile = 1 << 20

// Load reads the configuration: the file at path (none when path is
// empty), then the ALDAP_WEB_* variables of environ ("NAME=value").
func Load(path string, environ []string) (Config, error) {
	cfg := Default()
	if path != "" {
		data, err := secret.ReadRegular(path, maxConfigFile)
		if err != nil {
			return cfg, fmt.Errorf("read the configuration: %w", err)
		}
		md, err := toml.Decode(string(data), &cfg)
		if err != nil {
			return cfg, fmt.Errorf("%s: %w", path, err)
		}
		if und := md.Undecoded(); len(und) > 0 {
			names := make([]string, len(und))
			for i, k := range und {
				names[i] = k.String()
			}
			sort.Strings(names)
			return cfg, fmt.Errorf("%s: unknown key %s", path, strings.Join(names, ", "))
		}
	}
	if err := cfg.applyEnv(environ); err != nil {
		return cfg, err
	}
	return cfg, cfg.Validate()
}

// applyEnv overrides the values with the ALDAP_WEB_* variables.
func (c *Config) applyEnv(environ []string) error {
	fields := map[string]reflect.Value{}
	var collect func(v reflect.Value)
	collect = func(v reflect.Value) {
		for i := 0; i < v.NumField(); i++ {
			f := v.Type().Field(i)
			if e := f.Tag.Get("env"); e != "" {
				fields[EnvPrefix+e] = v.Field(i)
			} else if f.Type.Kind() == reflect.Struct {
				collect(v.Field(i))
			}
		}
	}
	collect(reflect.ValueOf(c).Elem())
	for _, kv := range environ {
		name, value, ok := strings.Cut(kv, "=")
		if !ok || !strings.HasPrefix(name, EnvPrefix) || name == EnvConfig {
			continue
		}
		f, known := fields[name]
		if !known {
			if name == EnvPrefix+"TOKEN" {
				return fmt.Errorf("%s: a token is not read from the environment, use %sTOKEN_FILE", name, EnvPrefix)
			}
			return fmt.Errorf("%s: unknown variable", name)
		}
		switch f.Kind() {
		case reflect.Bool:
			b, err := strconv.ParseBool(value)
			if err != nil {
				return fmt.Errorf("%s: must be true or false", name)
			}
			f.SetBool(b)
		case reflect.Slice:
			var list []string
			for _, item := range strings.Split(value, ",") {
				if item = strings.TrimSpace(item); item != "" {
					list = append(list, item)
				}
			}
			f.Set(reflect.ValueOf(list))
		default:
			f.SetString(value)
		}
	}
	return nil
}

// Validate checks the configuration without reading the files it names.
func (c *Config) Validate() error {
	var errs []error
	fail := func(key, format string, args ...any) {
		errs = append(errs, fmt.Errorf("%s: %s", key, fmt.Sprintf(format, args...)))
	}
	c.validateCore(fail)
	c.validateListener(fail)
	c.validateHosts(fail)
	return errors.Join(errs...)
}

// failFunc records one mistake of a key.
type failFunc func(key, format string, args ...any)

// validateCore checks the address, the CA and the token of the core.
func (c *Config) validateCore(fail failFunc) {
	if c.CoreURL == "" {
		fail("core_url", "is required")
	} else if !plainHTTPS(c.CoreURL) {
		fail("core_url", "must be https://host:port without a path")
	}
	if c.CoreCAFile == "" {
		fail("core_ca_file", "is required")
	}
	src := c.TokenSource()
	switch {
	case src.Check() != nil:
		fail("token", "set either token or token_file, not both")
	case !src.IsSet():
		fail("token_file", "is required")
	case src.Kind() == "inline" && len(c.Token.Reveal()) < MinTokenBytes:
		fail("token", "must be at least %d bytes", MinTokenBytes)
	}
}

// validateListener checks the address, the certificate and the proxies.
func (c *Config) validateListener(fail failFunc) {
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		fail("listen", "must be host:port")
	}
	if (c.TLS.Cert == "") != (c.TLS.Key == "") {
		fail("tls", "set both tls.cert and tls.key, or neither")
	}
	trusted, err := ParsePrefixes(c.TrustedProxies)
	if err != nil {
		fail("trusted_proxies", "%v", err)
	}
	for _, p := range trusted {
		// Whoever is in the list names the address the limits apply to.
		if tooWide(p) {
			fail("trusted_proxies", "%s is too wide: name the addresses of the reverse proxies", p)
		}
	}
	if !c.OwnTLS() && len(c.TrustedProxies) == 0 {
		fail("trusted_proxies", "is required without tls.cert and tls.key: the listener then serves only a reverse proxy that speaks HTTPS to the browser")
	}
	if c.ProxyProtocol && len(c.TrustedProxies) == 0 {
		fail("proxy_protocol", "needs trusted_proxies")
	}
}

// TrustedNetworks are the entries of trusted_proxies with more than one
// address. Whoever has an address there may name any address as that of a
// browser, so the start warns about each.
func (c *Config) TrustedNetworks() []string {
	trusted, err := ParsePrefixes(c.TrustedProxies)
	if err != nil {
		return nil // Validate tells
	}
	var out []string
	for _, p := range trusted {
		if !p.IsSingleIP() {
			out = append(out, p.String())
		}
	}
	return out
}

// validateHosts checks allowed_hosts and base_url.
func (c *Config) validateHosts(fail failFunc) {
	if len(c.AllowedHosts) == 0 {
		fail("allowed_hosts", "is required")
	}
	for _, h := range c.AllowedHosts {
		if !validHost(h) {
			fail("allowed_hosts", "%q is not a host or host:port in lower case", h)
		}
	}
	if c.BaseURL == "" {
		fail("base_url", "is required")
	} else if host, err := c.baseHost(); err != nil {
		fail("base_url", "%v", err)
	} else if !c.hostAllowed(host) {
		fail("base_url", "its host %q is not in allowed_hosts", host)
	}
}

// plainHTTPS reports whether raw is https://host[:port] and nothing more.
func plainHTTPS(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && strings.Trim(u.Path, "/") == ""
}

// OwnTLS reports whether the listener serves TLS itself.
func (c *Config) OwnTLS() bool { return c.TLS.Cert != "" && c.TLS.Key != "" }

// TokenSource is where the token of the web client comes from.
func (c *Config) TokenSource() secret.Source {
	return secret.Source{Inline: c.Token, File: c.TokenFile}
}

// Origin is the origin of base_url, the only accepted Origin of a form.
func (c *Config) Origin() string {
	host, err := c.baseHost()
	if err != nil {
		return ""
	}
	return "https://" + host
}

// baseHost returns the host of base_url in the form of a Host header.
func (c *Config) baseHost() (string, error) {
	if !plainHTTPS(c.BaseURL) {
		return "", errors.New("must be https://host or https://host:port without a path")
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return "", err
	}
	return normalizeHost(u.Host), nil
}

// hostAllowed reports whether a normalized Host value is accepted.
func (c *Config) hostAllowed(host string) bool {
	for _, h := range c.AllowedHosts {
		if normalizeHost(h) == host {
			return true
		}
	}
	return false
}

// normalizeHost lowers a Host value and drops the default HTTPS port.
func normalizeHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(h), ":443")
}

// validHost accepts host or host:port: a DNS name or an IP address (an
// IPv6 address in brackets), lower case, no wildcard.
func validHost(h string) bool {
	if h == "" || h != strings.ToLower(h) || strings.ContainsAny(h, "/*@ \t") {
		return false
	}
	host := h
	if hp, port, err := net.SplitHostPort(h); err == nil {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return false
		}
		host = hp
	} else if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		host = h[1 : len(h)-1]
	} else if strings.Contains(h, ":") {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	return validName(host)
}

// validName accepts a DNS name in lower case.
func validName(host string) bool {
	if len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}

// tooWide reports a network wider than any private one (10.0.0.0/8,
// fc00::/7): it holds addresses of strangers.
func tooWide(p netip.Prefix) bool {
	if p.Addr().Is4() {
		return p.Bits() < 8
	}
	return p.Bits() < 7
}

// ParsePrefixes parses addresses and networks in CIDR form.
func ParsePrefixes(list []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("%q is not an address or a network", s)
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}
