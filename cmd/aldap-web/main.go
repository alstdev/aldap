// Command aldap-web is the web container of ALDAP (SPEC §20): the
// administrator panel or the user page, one role per process. It holds no
// store and no keys; everything goes through the web API of the core.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	// The time zone database is built in: the image has no zoneinfo, and
	// the pages show times in the zone of the TZ variable.
	_ "time/tzdata"

	"aldap/internal/applog"
	"aldap/internal/ciphers"
	"aldap/internal/egress"
	"aldap/internal/secret"
	"aldap/internal/web"
	"aldap/internal/web/admin"
	"aldap/internal/web/core"
	"aldap/internal/web/portal"
)

// Build metadata, injected with -ldflags "-X main.version=... -X main.commit=... -X main.date=...".
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

const usageText = `Usage: aldap-web <command> [--config FILE]

Commands:
  admin        serve the administrator panel
  portal       serve the user page
  healthcheck  check that the server in this container answers
  version      print build information
  help         print this help

The configuration is a TOML file (--config or ALDAP_WEB_CONFIG) and
ALDAP_WEB_* variables, which win over the file.
`

// healthTimeout bounds the health check.
const healthTimeout = 3 * time.Second

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Environ(), os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// run dispatches the command line and returns the process exit code.
func run(ctx context.Context, args, environ []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	switch args[0] {
	case "admin":
		return serve(ctx, adminRole, args[1:], environ, stderr)
	case "portal":
		return serve(ctx, portalRole, args[1:], environ, stderr)
	case "healthcheck":
		return runHealthcheck(ctx, args[1:], environ, stderr)
	case "version":
		fmt.Fprintf(stdout, "aldap-web %s (commit %s, built %s, %s %s/%s)\n", version, commit, date, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usageText)
		return 0
	default:
		fmt.Fprintf(stderr, "aldap-web: unknown command %q\n\n", args[0])
		fmt.Fprint(stderr, usageText)
		return 2
	}
}

// loadConfig reads the flags of a command and the configuration.
func loadConfig(name string, args, environ []string, stderr io.Writer) (web.Config, bool) {
	fs := flag.NewFlagSet("aldap-web "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", "", "configuration file (default: the ALDAP_WEB_CONFIG variable)")
	if err := fs.Parse(args); err != nil {
		return web.Config{}, false
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "aldap-web %s: unexpected argument %q\n", name, fs.Arg(0))
		return web.Config{}, false
	}
	if *path == "" {
		for _, kv := range environ {
			if v, ok := strings.CutPrefix(kv, web.EnvConfig+"="); ok {
				*path = v
			}
		}
	}
	cfg, err := web.Load(*path, environ)
	if err != nil {
		fmt.Fprintf(stderr, "aldap-web %s: configuration:\n%v\n", name, err)
		return web.Config{}, false
	}
	return cfg, true
}

// role is one of the two applications of the web container.
type role struct {
	// command is the word of the command line; title names the role in
	// the log.
	command string
	title   string
	// build returns the pages of the role and the page of a refusal;
	// origin is that of base_url.
	build func(client *core.Client, log *slog.Logger, origin string) (http.Handler, func(http.ResponseWriter, *http.Request, int), error)
	// probe asks the core for what the first page of the role needs.
	probe func(ctx context.Context, client *core.Client, c core.Caller) error
	// bodyLimits are the larger bodies of single forms of the role.
	bodyLimits map[string]int64
	// csp is the Content-Security-Policy of the role; empty is that of
	// the user page.
	csp string
}

var adminRole = role{
	command: "admin",
	title:   "administrator panel",
	build: func(client *core.Client, log *slog.Logger, origin string) (http.Handler, func(http.ResponseWriter, *http.Request, int), error) {
		panel, err := admin.New(admin.Options{Core: client, Logger: log, Version: version, Origin: origin})
		if err != nil {
			return nil, nil, err
		}
		return panel, panel.Fail, nil
	},
	probe: func(ctx context.Context, client *core.Client, c core.Caller) error {
		_, err := client.AdminInfo(ctx, c)
		return err
	},
	bodyLimits: admin.BodyLimits,
	csp:        web.ConsoleContentSecurityPolicy,
}

var portalRole = role{
	command: "portal",
	title:   "user page",
	build: func(client *core.Client, log *slog.Logger, _ string) (http.Handler, func(http.ResponseWriter, *http.Request, int), error) {
		page, err := portal.New(portal.Options{Core: client, Logger: log})
		if err != nil {
			return nil, nil, err
		}
		return page, page.Fail, nil
	},
	probe: func(ctx context.Context, client *core.Client, c core.Caller) error {
		_, err := client.PortalInfo(ctx, c)
		return err
	},
}

// serve runs one role until the context ends.
func serve(ctx context.Context, role role, args, environ []string, stderr io.Writer) int {
	cfg, ok := loadConfig(role.command, args, environ, stderr)
	if !ok {
		return 2
	}
	log := applog.New(stderr, applog.Settings{JSON: true}, nil).Logger()
	token, warns, err := secret.Default.Resolve(cfg.TokenSource())
	for _, w := range warns {
		log.Warn("token of the web client", "warning", w.Msg)
	}
	if err != nil {
		log.Error("token of the web client not read", "err", err)
		return 1
	}
	if len(token.Reveal()) < web.MinTokenBytes {
		log.Error("token of the web client is too short", "min_bytes", web.MinTokenBytes)
		return 1
	}
	ca, err := secret.ReadRegular(cfg.CoreCAFile, secret.MaxPEMBytes)
	if err != nil {
		log.Error("core_ca_file not read", "err", err)
		return 1
	}
	client, err := core.New(core.Options{URL: cfg.CoreURL, CA: ca, Token: token.Reveal()})
	if err != nil {
		log.Error("client of the core not created", "err", err)
		return 1
	}
	app, fail, err := role.build(client, log, cfg.Origin())
	if err != nil {
		log.Error(role.title+" not built", "err", err)
		return 1
	}
	if !cfg.HSTSSubdomains {
		log.Warn("hsts_include_subdomains is off: browsers accept plain HTTP for the names below that of the page", "base_url", cfg.BaseURL)
	}
	for _, n := range cfg.TrustedNetworks() {
		log.Warn("trusted_proxies holds a network: every address in it is taken for a proxy and may name any address of a browser; name the addresses of the reverse proxies one by one", "network", n)
	}
	srv, err := web.NewServer(web.Options{Config: cfg, App: app, Fail: fail, Logger: log, BodyLimits: role.bodyLimits, CSP: role.csp})
	if err != nil {
		log.Error("server not built", "err", err)
		return 1
	}
	ln, err := srv.Listen(ctx)
	if err != nil {
		log.Error("listener not opened", "err", err)
		return 1
	}
	limitConnections(cfg.CoreURL, client, log)
	// The role starts without the core and says so on its pages; the log
	// tells the operator at once.
	probe, cancel := context.WithTimeout(ctx, 5*time.Second)
	if err := role.probe(probe, client, core.Caller{Addr: netip.AddrFrom4([4]byte{127, 0, 0, 1})}); err != nil {
		log.Warn("the core does not answer yet", "core_url", cfg.CoreURL, "err", err)
	}
	cancel()
	log.Info(role.title+" started", "version", version, "listen", ln.Addr().String(), "tls", cfg.OwnTLS(), "base_url", cfg.BaseURL)
	if err := srv.Serve(ctx, ln); err != nil {
		log.Error("server stopped", "err", err)
		return 1
	}
	log.Info(role.title + " stopped")
	return 0
}

// limitEgress limits the whole process and cannot be taken back: the tests,
// which run many roles in one process, replace it.
var limitEgress = egress.Limit

// limitConnections leaves the process no new connection but those to the
// port of the core, and tells the core what of that is in force (SPEC
// §43.5). A server that cannot limit them serves the pages all the same.
func limitConnections(coreURL string, client *core.Client, log *slog.Logger) {
	rule, err := egress.RuleFor(coreURL)
	state := egress.None
	if err == nil {
		state, err = limitEgress(rule)
	}
	told := state
	if err != nil {
		// A limit with a gap is no limit: what is left open is the way out.
		told = egress.None
	}
	client.SetEgress(string(told))
	switch {
	case state == egress.None:
		log.Warn("outgoing connections are not limited: this container can reach whatever its network can", "err", err)
	case err != nil:
		log.Warn("outgoing connections are limited in part", "limited", state, "port", rule.Port, "err", err)
	default:
		log.Info("outgoing connections are limited to the port of the core", "limited", state, "port", rule.Port)
	}
}

// runHealthcheck asks the server of this container for web.HealthPath
// over the loopback address. It needs no shell and no other tool, so it
// is the HEALTHCHECK of the image.
func runHealthcheck(ctx context.Context, args, environ []string, stderr io.Writer) int {
	cfg, ok := loadConfig("healthcheck", args, environ, stderr)
	if !ok {
		return 2
	}
	if err := healthcheck(ctx, cfg); err != nil {
		fmt.Fprintf(stderr, "aldap-web healthcheck: %v\n", err)
		return 1
	}
	return 0
}

// ownCertificate is the TLS configuration that accepts one server: the
// one that presents the first certificate of file, byte for byte. The
// name to check comes from that certificate (its first DNS name, else its
// first IP address), so base_url and the name a reverse proxy uses play no
// part (SPEC §24.1).
func ownCertificate(file string) (*tls.Config, error) {
	raw, err := secret.ReadRegular(file, secret.MaxPEMBytes)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	var own *x509.Certificate
	for rest := raw; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		if own == nil {
			own = c
		}
		pool.AddCert(c)
	}
	if own == nil {
		return nil, errors.New("the file holds no certificate")
	}
	var name string
	switch {
	case len(own.DNSNames) > 0:
		// A wildcard is no name of a server: any one label stands for it.
		name = strings.Replace(own.DNSNames[0], "*", "healthcheck", 1)
	case len(own.IPAddresses) > 0:
		name = own.IPAddresses[0].String()
	default:
		return nil, errors.New("the certificate names no DNS name and no IP address (subjectAltName)")
	}
	return &tls.Config{RootCAs: pool, ServerName: name, MinVersion: tls.VersionTLS12, CipherSuites: ciphers.Modern(), VerifyConnection: func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 || !cs.PeerCertificates[0].Equal(own) {
			return errors.New("the server presents another certificate than tls.cert")
		}
		return nil
	}}, nil
}

func healthcheck(ctx context.Context, cfg web.Config) error {
	host, port, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	// The server answers the health check only to the machine itself: over
	// the loopback address, or over the one address it is bound to.
	self := netip.AddrFrom4([4]byte{127, 0, 0, 1})
	if a, err := netip.ParseAddr(host); err == nil {
		switch {
		case !a.IsUnspecified():
			self = a.Unmap()
		case a.Is6() && !a.Is4In6():
			self = netip.IPv6Loopback()
		}
	}
	target := net.JoinHostPort(self.String(), port)
	trusted, err := web.ParsePrefixes(cfg.TrustedProxies)
	if err != nil {
		return fmt.Errorf("trusted_proxies: %w", err)
	}
	// A peer that is a trusted proxy must start with a PROXY protocol
	// header; UNKNOWN keeps the address of the connection.
	preface := ""
	if cfg.ProxyProtocol {
		for _, p := range trusted {
			if p.Contains(self) {
				preface = "PROXY UNKNOWN\r\n"
			}
		}
	}
	dialer := &net.Dialer{Timeout: healthTimeout}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			c, err := dialer.DialContext(ctx, network, target)
			if err != nil {
				return nil, err
			}
			if preface != "" {
				if _, err := io.WriteString(c, preface); err != nil {
					_ = c.Close() //nolint:errcheck // the dial failed already
					return nil, err
				}
			}
			return c, nil
		},
	}
	scheme := "http"
	if cfg.OwnTLS() {
		tc, err := ownCertificate(cfg.TLS.Cert)
		if err != nil {
			return fmt.Errorf("tls.cert: %w", err)
		}
		scheme, tr.TLSClientConfig = "https", tc
	}
	ctx, cancel := context.WithTimeout(ctx, healthTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+target+web.HealthPath, nil)
	if err != nil {
		return err
	}
	hc := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close() //nolint:errcheck // nothing is read
	if resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}
