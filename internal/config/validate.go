package config

import (
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"text/template"
	"text/template/parse"
	"time"
	"unicode"
	"unicode/utf8"

	"aldap/internal/secret"
	"aldap/internal/totp"

	"aldap/internal/ldapfilter"
	"aldap/internal/netguard"
)

// Issue is one validation finding, located by the dotted key path.
type Issue struct {
	Path string `json:"path"`
	Msg  string `json:"msg"`
}

// String renders "path: msg".
func (i Issue) String() string { return i.Path + ": " + i.Msg }

// Report collects validation errors and warnings. It is an error when it has errors.
type Report struct {
	Errors   []Issue `json:"errors"`
	Warnings []Issue `json:"warnings"`
}

// OK reports whether there are no errors.
func (r *Report) OK() bool { return len(r.Errors) == 0 }

// Error joins the errors, one per line.
func (r *Report) Error() string {
	lines := make([]string, 0, len(r.Errors))
	for _, e := range r.Errors {
		lines = append(lines, e.String())
	}
	return strings.Join(lines, "\n")
}

func (r *Report) errorf(path, format string, args ...any) {
	r.Errors = append(r.Errors, Issue{Path: path, Msg: fmt.Sprintf(format, args...)})
}

func (r *Report) warnf(path, format string, args ...any) {
	r.Warnings = append(r.Warnings, Issue{Path: path, Msg: fmt.Sprintf(format, args...)})
}

// Validator runs the offline checks of SPEC §3.5 with injectable accessors.
type Validator struct {
	// Secrets probes secret files; defaults to secret.Default.
	Secrets secret.Resolver
	// ReadFile reads certificate files; defaults to reading a regular file
	// of at most maxCertFile bytes.
	ReadFile func(string) ([]byte, error)
	// Stat describes a file that is checked without being read (the list
	// of breached passwords); defaults to os.Stat.
	Stat func(string) (os.FileInfo, error)
	// RealPath follows the links of a path; defaults to the file system.
	RealPath func(string) string
	// Now defaults to time.Now.
	Now func() time.Time
	// globalClientCA is [tls].client_ca while profiles are validated.
	globalClientCA string
	// StrictFiles turns unreadable secret and certificate files into errors.
	// Offline `aldap check` leaves it false because such files are often
	// mounted only at run time (/run/secrets); `aldap run` sets it.
	StrictFiles bool
	// ParseFilter checks LDAP filter syntax; defaults to the RFC 4515
	// parser of internal/ldapfilter.
	ParseFilter func(string) error
	// ParseDN checks DN syntax; defaults to the RFC 4514 parser of
	// internal/ldapfilter.
	ParseDN func(string) error
}

// Validate runs the default offline validator and returns the report as an
// error when it has errors.
func (c *Config) Validate() error {
	rep := Validator{}.Validate(c)
	if rep.OK() {
		return nil
	}
	return rep
}

// Validate runs every offline rule and returns the report.
func (v Validator) Validate(c *Config) *Report {
	v = v.withDefaults()
	v.globalClientCA = c.TLS.ClientCA
	rep := &Report{}
	c.Server.validate("server", rep)
	v.validateStore("store", c, rep)
	v.validateTLS("tls", &c.TLS, c.listenHosts(), rep)
	c.Ratelimit.validate("ratelimit", rep)
	c.Intrusion.validate("ids", rep)
	for _, name := range sortedKeys(c.Upstreams) {
		v.validateUpstream("upstream."+name, name, c.Upstreams[name], rep)
	}
	validateIDAttributes(c, rep)
	validateDisabledFilters(c, rep)
	for _, name := range sortedKeys(c.Profiles) {
		v.validateProfile("profile."+name, name, c.Profiles[name], c, rep)
	}
	v.validateProfilesCross(c, rep)
	validateStandalone(c, rep)
	v.validateDirectoryCodes(c, rep)
	v.validateEvents("events", &c.Events, rep)
	v.validateNotify("notify", &c.Notify, rep)
	v.validateAPI("api", &c.API, rep)
	c.Directory.validate("directory", rep)
	validateServiceRefusal(c, rep)
	validateIncludeDisabled(c, rep)
	warnUserFields(c, rep)
	explainLockScope(c, rep)
	validateConsole(c, rep)
	c.Privacy.validate("privacy", rep)
	validateProxyPrivacy(c, rep)
	validatePlaces(c, rep)
	validateSealDir(c, rep)
	c.Trusted.validate("trusted_browsers", rep)
	c.Approve.validate("approve", rep)
	c.TOTP.validate("totp", rep)
	validateApprovals(c, rep)
	validateApproveBy(c, rep)
	warnTrustedSystems(c, rep)
	rep.Warnings = append(rep.Warnings, c.LogIssues(c.Privacy.SigninHistoryDays)...)
	v.validateMigration("migration", &c.Migration, rep)
	v.validateVault("vault", c, rep)
	v.validateWeb("web", c, true, rep)
	v.validatePathCollisions(c, rep)
	return rep
}

func (v Validator) withDefaults() Validator {
	if v.ReadFile == nil {
		v.ReadFile = readCertFile
	}
	if v.RealPath == nil {
		v.RealPath = realPath
	}
	if v.Stat == nil {
		v.Stat = os.Stat
	}
	if v.Now == nil {
		v.Now = time.Now
	}
	if v.ParseFilter == nil {
		v.ParseFilter = filterSyntax
	}
	if v.ParseDN == nil {
		v.ParseDN = dnSyntax
	}
	return v
}

func sortedKeys[T any](m map[string]T) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// ---- helpers --------------------------------------------------------------

func oneOf(rep *Report, path, val string, allowed ...string) bool {
	if slices.Contains(allowed, val) {
		return true
	}
	rep.errorf(path, "%q is not one of %s", val, strings.Join(allowed, ", "))
	return false
}

func positive(rep *Report, path string, d Duration) {
	if d <= 0 {
		rep.errorf(path, "must be a positive duration, got %s", d)
	}
}

func atLeast(rep *Report, path string, n, minimum int) {
	if n < minimum {
		rep.errorf(path, "must be at least %d, got %d", minimum, n)
	}
}

// checkCIDRs validates an allow list. A /0 prefix is refused: it would exempt
// every address from the limits, locks or token restriction the list guards.
// A network wider than any private one (10.0.0.0/8, fc00::/7) and an address
// that is not the first of its network are most likely mistyped: a warning.
func checkCIDRs(rep *Report, path string, list []string) {
	for i, s := range list {
		p := fmt.Sprintf("%s[%d]", path, i)
		if pfx, err := netip.ParsePrefix(s); err == nil {
			switch {
			case pfx.Bits() == 0:
				rep.errorf(p, "%q matches every address; an allow list must name specific networks", s)
			case pfx.Addr().Is4() && pfx.Bits() < 8, pfx.Addr().Is6() && pfx.Bits() < 7:
				rep.warnf(p, "%q is wider than any private network; check the length of the prefix", s)
			case pfx.Masked() != pfx:
				rep.warnf(p, "%q means the whole network %s; write that, or the address without a prefix length", s, pfx.Masked())
			}
			continue
		}
		if _, err := netip.ParseAddr(s); err == nil {
			continue
		}
		rep.errorf(p, "%q is not an IP address or CIDR", s)
	}
}

func checkListen(rep *Report, path, addr string) (host string, port int, ok bool) {
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		rep.errorf(path, "%q is not host:port", addr)
		return "", 0, false
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		rep.errorf(path, "%q has an invalid port", addr)
		return "", 0, false
	}
	return h, n, true
}

// checkSystemdName validates the name of "systemd:<name>": a systemd
// FileDescriptorName= is at most 255 printable ASCII characters without ':'
// (systemd.socket(5)).
func checkSystemdName(rep *Report, path, name string) {
	ok := name != "" && len(name) <= 255
	for _, r := range name {
		if r <= ' ' || r > '~' || r == ':' {
			ok = false
		}
	}
	if !ok {
		rep.errorf(path, "%q: the socket name must be 1-255 printable ASCII characters without ':' or spaces (FileDescriptorName=)", ListenSystemdPrefix+name)
	}
}

// validateProxyProtocol requires trusted_cidrs when the header is accepted:
// a header from anywhere would let every client choose its address.
func validateProxyProtocol(path string, pp *ProxyProtocol, rep *Report) {
	checkCIDRs(rep, path+".trusted_cidrs", pp.TrustedCIDRs)
	if !pp.Enabled {
		return
	}
	if len(pp.TrustedCIDRs) == 0 {
		rep.errorf(path+".trusted_cidrs", "required when enabled = true: the PROXY header is accepted only from these proxy addresses")
	}
	for i, c := range pp.TrustedCIDRs {
		if p, err := netip.ParsePrefix(c); err == nil && p.Bits() == 0 {
			rep.errorf(fmt.Sprintf("%s.trusted_cidrs[%d]", path, i), "%q trusts every address: any client could choose its source address", c)
		}
	}
}

func isWildcardHost(h string) bool {
	return h == "" || h == "0.0.0.0" || h == "::" || h == "[::]"
}

func isLoopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(strings.Trim(h, "[]"))
	return err == nil && a.IsLoopback()
}

// checkSecret validates a secret source: at most one form, inline warned,
// file probed. required demands that some form is set.
func (v Validator) checkSecret(rep *Report, path string, src secret.Source, required bool) {
	if err := src.Check(); err != nil {
		rep.errorf(path, "%v: use exactly one of %s, %s_file, %s_env", err, path, path, path)
		return
	}
	switch src.Kind() {
	case "":
		if required {
			rep.errorf(path, "required: set %s_file, %s_env or %s", path, path, path)
		}
	case "inline":
		if src.Inline.Reveal() == secret.Redacted {
			rep.errorf(path, "is the masked placeholder %q of a rendered configuration: give the secret or use %s_file / %s_env", secret.Redacted, path, path)
			return
		}
		rep.warnf(path, "inline secret; prefer %s_file or %s_env", path, path)
	case "file":
		warns, err := v.Secrets.Probe(src)
		for _, w := range warns {
			rep.warnf(path+"_file", "%s", w.Msg)
		}
		if err != nil {
			if v.StrictFiles {
				rep.errorf(path+"_file", "%v", err)
			} else {
				rep.warnf(path+"_file", "%v (verified again at start)", err)
			}
		}
	}
}

// filterSyntax parses s with the RFC 4515 parser and default limits.
func filterSyntax(s string) error {
	_, err := ldapfilter.Parse(s)
	return err
}

// dnSyntax parses s with the RFC 4514 parser.
func dnSyntax(s string) error {
	_, err := ldapfilter.ParseDN(s)
	return err
}

// ---- sections -------------------------------------------------------------

// Validate checks the section on its own.
func (s *Server) Validate() error { return sectionError(s.validate, "server") }

func (s *Server) validate(path string, rep *Report) {
	oneOf(rep, path+".mode", s.Mode, "proxy", "vault", "standalone")
	oneOf(rep, path+".log_level", s.LogLevel, "debug", "info", "warn", "error")
	oneOf(rep, path+".log_format", s.LogFormat, "text", "json")
	positive(rep, path+".shutdown_timeout", s.ShutdownTimeout)
	atLeast(rep, path+".max_connections", s.MaxConnections, 1)
	if s.DiskFreeWarnPercent < 1 || s.DiskFreeWarnPercent > 50 {
		rep.errorf(path+".disk_free_warn_percent", "%d is out of range: 1 to 50", s.DiskFreeWarnPercent)
	}
	if s.IPCSocket == "" {
		rep.errorf(path+".ipc_socket", "required")
	}
}

// Validate checks the section on its own.
func (t *TLS) Validate() error {
	return sectionError(func(p string, r *Report) { Validator{}.withDefaults().validateTLS(p, t, nil, r) }, "tls")
}

func (v Validator) validateTLS(path string, t *TLS, listenHosts []string, rep *Report) {
	if oneOf(rep, path+".mode", t.Mode, "builtin-ca", "external") {
		switch t.Mode {
		case "builtin-ca":
			if t.CADir == "" {
				rep.errorf(path+".ca_dir", "required for mode = builtin-ca")
			}
		case "external":
			if t.Cert == "" || t.Key == "" {
				rep.errorf(path+".cert", "cert and key are required for mode = external")
			} else {
				v.checkCertFile(rep, path+".cert", t.Cert, t.ExpiryAlertBefore, listenHosts)
			}
		}
	}
	oneOf(rep, path+".key_type", t.KeyType, "ecdsa-p256", "rsa-2048")
	oneOf(rep, path+".min_version", t.MinVersion, "1.2", "1.3")
	if t.LegacyCiphers {
		rep.warnf(path+".legacy_ciphers", "true: old applications may use AES-CBC on the LDAP listeners and the API; set it for the one profile that needs it")
	}
	if oneOf(rep, path+".client_auth", t.ClientAuth, "none", "request", "require") && t.ClientAuth != "none" && t.ClientCA == "" {
		rep.errorf(path+".client_ca", "required for client_auth = %s", t.ClientAuth)
	}
	positive(rep, path+".auto_renew_before", t.AutoRenewBefore)
	positive(rep, path+".expiry_alert_before", t.ExpiryAlertBefore)
}

// maxCertFile bounds a certificate file.
const maxCertFile = 1 << 20

// readCertFile reads a certificate file: a path that names a device, a
// pipe or a huge file must not hang the core or exhaust its memory.
func readCertFile(file string) ([]byte, error) {
	fi, err := os.Stat(file) //nolint:gosec // G703: a path of the configuration, read by the administrator's choice
	switch {
	case err != nil:
		return nil, err
	case !fi.Mode().IsRegular():
		return nil, fmt.Errorf("%s: not a regular file", file)
	case fi.Size() > maxCertFile:
		return nil, fmt.Errorf("%s: larger than %d bytes", file, maxCertFile)
	}
	f, err := os.Open(file) //nolint:gosec // G703: as above; an ordinary file
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read only
	data, err := io.ReadAll(io.LimitReader(f, maxCertFile+1))
	if err == nil && len(data) > maxCertFile {
		err = fmt.Errorf("%s: larger than %d bytes", file, maxCertFile)
	}
	return data, err
}

func (v Validator) checkCertFile(rep *Report, path, file string, alertBefore Duration, listenHosts []string) {
	data, err := v.ReadFile(file)
	if err != nil {
		if v.StrictFiles {
			rep.errorf(path, "%v", err)
		} else {
			rep.warnf(path, "%v (verified again at start)", err)
		}
		return
	}
	block, _ := pem.Decode(data)
	if block == nil {
		rep.errorf(path, "%s is not PEM", file)
		return
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		rep.errorf(path, "%s: %v", file, err)
		return
	}
	now := v.Now()
	switch {
	case now.After(cert.NotAfter):
		rep.errorf(path, "certificate expired on %s", cert.NotAfter.UTC().Format(time.RFC3339))
	case now.Add(alertBefore.D()).After(cert.NotAfter):
		rep.warnf(path, "certificate expires on %s", cert.NotAfter.UTC().Format(time.RFC3339))
	}
	for _, h := range listenHosts {
		if isWildcardHost(h) {
			continue
		}
		if err := cert.VerifyHostname(h); err != nil {
			rep.warnf(path, "certificate does not cover listen host %q", h)
		}
	}
}

// listenHosts returns the distinct non-wildcard hosts of every profile listen address.
func (c *Config) listenHosts() []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range c.Profiles {
		for _, addr := range p.Listen {
			if h, _, err := net.SplitHostPort(addr); err == nil && !isWildcardHost(h) && !seen[h] {
				seen[h] = true
				out = append(out, h)
			}
		}
	}
	sort.Strings(out)
	return out
}

// Validate checks the section on its own.
func (r *Ratelimit) Validate() error { return sectionError(r.validate, "ratelimit") }

func (r *Ratelimit) validate(path string, rep *Report) {
	positive(rep, path+".negative_cache_ttl", r.NegativeCacheTTL)
	oneOf(rep, path+".lock_response", r.LockResponse, "invalidCredentials", "busy")
	checkCIDRs(rep, path+".allow_cidrs", r.AllowCIDRs)
	atLeast(rep, path+".ip.max_failures", r.IP.MaxFailures, 1)
	atLeast(rep, path+".ip.web_max_failures", r.IP.WebMaxFailures, 1)
	if r.IP.WebMaxFailures > max(r.IP.MaxFailures, 1) {
		rep.warnf(path+".ip.web_max_failures", "%d is higher than ip.max_failures (%d): the pages let one address try more accounts than an application does", r.IP.WebMaxFailures, r.IP.MaxFailures)
	}
	positive(rep, path+".ip.window", r.IP.Window)
	positive(rep, path+".ip.lock_duration", r.IP.LockDuration)
	atLeast(rep, path+".ip.bind_rps", r.IP.BindRPS, 1)
	atLeast(rep, path+".ip.bind_burst", r.IP.BindBurst, 1)
	atLeast(rep, path+".ip.search_rps", r.IP.SearchRPS, 1)
	atLeast(rep, path+".ip.search_burst", r.IP.SearchBurst, 1)
	atLeast(rep, path+".account.max_failures", r.Account.MaxFailures, 1)
	positive(rep, path+".account.window", r.Account.Window)
	positive(rep, path+".account.lock_duration", r.Account.LockDuration)
	atLeast(rep, path+".account_total.max_failures", r.AccountTotal.MaxFailures, 1)
	positive(rep, path+".account_total.window", r.AccountTotal.Window)
	positive(rep, path+".account_total.lock_duration", r.AccountTotal.LockDuration)
	atLeast(rep, path+".account_directory.max_failures", r.AccountDirectory.MaxFailures, 1)
	if r.AccountDirectory.MaxFailures >= DirectoryLockoutWarn {
		rep.warnf(path+".account_directory.max_failures", "%d may reach the directory lockout threshold; keep it below", r.AccountDirectory.MaxFailures)
	}
	outlastsReset(rep, path+".account_directory.window", r.AccountDirectory.Window)
	outlastsReset(rep, path+".account_directory.lock_duration", r.AccountDirectory.LockDuration)
	positive(rep, path+".delay.base", r.Delay.Base)
	positive(rep, path+".delay.max", r.Delay.Max)
	if r.Delay.Base > r.Delay.Max {
		rep.errorf(path+".delay.max", "must be at least delay.base (%s)", r.Delay.Base)
	}
	if r.Tarpit.Enabled {
		positive(rep, path+".tarpit.delay", r.Tarpit.Delay)
		atLeast(rep, path+".tarpit.max_conns", r.Tarpit.MaxConns, 1)
	}
	checkCIDRs(rep, path+".lockdown.allow_cidrs", r.Lockdown.AllowCIDRs)
	if r.Lockdown.Auto && len(r.Lockdown.AllowCIDRs) == 0 && len(r.Lockdown.AllowAccounts) == 0 && len(r.AllowCIDRs) == 0 {
		rep.warnf(path+".lockdown", "auto = true with no lockdown.allow_cidrs, lockdown.allow_accounts or allow_cidrs: a high-level attack_start cuts every client off until lockdown is switched off")
	}
	if !r.Enabled {
		rep.warnf(path+".enabled", "rate limiting is off: no locks, no negative cache, no lockdown; the directory takes every password guess")
	}
	if !r.ConstantTimeBindFail {
		rep.warnf(path+".constant_time_bind_fail", "off: failed-bind timing reveals whether an account exists")
	}
}

// Validate checks the section on its own.
func (i *Intrusion) Validate() error { return sectionError(i.validate, "ids") }

func (i *Intrusion) validate(path string, rep *Report) {
	positive(rep, path+".summary_interval", i.SummaryInterval)
	positive(rep, path+".quiet_period", i.QuietPeriod)
	for name, on := range map[string]bool{"spray": i.Spray.Enabled, "stuffing": i.Stuffing.Enabled, "slow_brute": i.SlowBrute.Enabled,
		"enumeration": i.Enumeration.Enabled, "recon": i.Recon.Enabled, "anomaly": i.Anomaly.Enabled, "honeytoken": i.Honeytoken.Enabled} {
		if !on {
			rep.warnf(path+"."+name+".enabled", "detector is off")
		}
	}
	if i.Spray.Enabled {
		positive(rep, path+".spray.window", i.Spray.Window)
		atLeast(rep, path+".spray.min_accounts", i.Spray.MinAccounts, 2)
	}
	if i.Stuffing.Enabled {
		positive(rep, path+".stuffing.window", i.Stuffing.Window)
		atLeast(rep, path+".stuffing.min_pairs", i.Stuffing.MinPairs, 2)
		atLeast(rep, path+".stuffing.min_failures", i.Stuffing.MinFailures, 1)
		if p := i.Stuffing.MinFailurePercent; p < 1 || p > 100 {
			rep.errorf(path+".stuffing.min_failure_percent", "must be 1..100, got %d", p)
		}
	}
	if i.SlowBrute.Enabled {
		positive(rep, path+".slow_brute.window", i.SlowBrute.Window)
		atLeast(rep, path+".slow_brute.min_failures", i.SlowBrute.MinFailures, 2)
		atLeast(rep, path+".slow_brute.max_rate_per_min", i.SlowBrute.MaxRatePerMin, 1)
	}
	if i.Enumeration.Enabled {
		atLeast(rep, path+".enumeration.min_accounts", i.Enumeration.MinAccounts, 2)
	}
	if i.Anomaly.Enabled {
		positive(rep, path+".anomaly.learn_for", i.Anomaly.LearnFor)
	}
	if i.Honeytoken.Enabled {
		positive(rep, path+".honeytoken.lock_duration", i.Honeytoken.LockDuration)
	}
	if m := i.ClientIPMasked; m.Enabled {
		p := path + ".client_ip_masked"
		if m.Window.D() < time.Minute {
			rep.errorf(p+".window", "must be at least 1m, got %s", m.Window)
		}
		atLeast(rep, p+".min_requests", m.MinRequests, 1)
		atLeast(rep, p+".min_accounts", m.MinAccounts, 2)
		if m.MinSharePercent < 1 || m.MinSharePercent > 100 {
			rep.errorf(p+".min_share_percent", "must be 1..100, got %d", m.MinSharePercent)
		}
	}
	checkCIDRs(rep, path+".client_ip_masked.ignore_cidrs", i.ClientIPMasked.IgnoreCIDRs)
}

// Validate checks the upstream on its own.
func (u *Upstream) Validate() error {
	return sectionError(func(p string, r *Report) { Validator{}.withDefaults().validateUpstream(p, "", u, r) }, "upstream")
}

func (v Validator) validateUpstream(path, name string, u *Upstream, rep *Report) {
	checkName(rep, path, name)
	v.validateUpstreamServers(path, u, rep)
	v.validateUpstreamBind(path, u, rep)
	oneOf(rep, path+".kind", u.Kind, "ad", "generic")
	validateIDAttribute(path+".id_attribute", u, rep)
	v.validateDisabledFilter(path+".disabled_filter", u, rep)
	if !u.AuditServiceAccount {
		rep.warnf(path+".audit_service_account", "off: an over-privileged service account is not reported")
	}
	positive(rep, path+".health_interval", u.HealthInterval)
	oneOf(rep, path+".health_check", u.HealthCheck, "rootdse", "bind", "search")
	if u.HealthCheck == "search" && u.BaseDN == "" {
		rep.errorf(path+".base_dn", "required for health_check = search")
	}
	atLeast(rep, path+".page_size", u.PageSize, 1)
	atLeast(rep, path+".failover.fail_threshold", u.Failover.FailThreshold, 1)
	atLeast(rep, path+".failover.recover_threshold", u.Failover.RecoverThreshold, 1)
	oneOf(rep, path+".failover.strategy", u.Failover.Strategy, "primary", "roundrobin")
	atLeast(rep, path+".pool.size", u.Pool.Size, 1)
	positive(rep, path+".pool.max_idle", u.Pool.MaxIdle)
	positive(rep, path+".timeouts.connect", u.Timeouts.Connect)
	positive(rep, path+".timeouts.bind", u.Timeouts.Bind)
	positive(rep, path+".timeouts.search", u.Timeouts.Search)
}

// attrName matches an LDAP attribute description without options (RFC
// 4512 §2.5): a name or a numeric OID.
var attrName = regexp.MustCompile(`^(?:[A-Za-z][A-Za-z0-9-]{0,63}|[0-9]+(?:\.[0-9]+){1,31})$`)

// validateIDAttribute checks id_attribute (SPEC §3, §16.1): only for kind
// = generic, an attribute name.
func validateIDAttribute(path string, u *Upstream, rep *Report) {
	if u.IDAttribute == "" {
		return
	}
	if u.Kind == "ad" {
		rep.errorf(path, "only for kind = generic: Active Directory accounts are keyed by objectGUID")
		return
	}
	if !attrName.MatchString(u.IDAttribute) {
		rep.errorf(path, "must be an attribute name, such as entryUUID")
	}
}

// validateDisabledFilter checks disabled_filter (SPEC §3, §17.2): only for
// kind = generic (Active Directory has userAccountControl), a valid filter.
func (v Validator) validateDisabledFilter(path string, u *Upstream, rep *Report) {
	if u.DisabledFilter == "" {
		return
	}
	if u.Kind == "ad" {
		rep.errorf(path, "only for kind = generic: Active Directory marks a disabled account in userAccountControl")
		return
	}
	v.checkFilter(rep, path, u.DisabledFilter)
}

// validateDisabledFilters warns about a generic upstream without
// disabled_filter while a store keeps own passwords (SPEC §3): an account
// disabled in such a directory keeps signing in with its own password.
func validateDisabledFilters(c *Config, rep *Report) {
	if !c.Store.Enabled() {
		return
	}
	for _, name := range sortedKeys(c.Upstreams) {
		if u := c.Upstreams[name]; u != nil && u.Kind == "generic" && u.DisabledFilter == "" {
			rep.warnf("upstream."+name+".disabled_filter", "empty: Insigno does not know which accounts the directory has disabled, so such an account keeps signing in with an Insigno password and to the user page; set the filter the directory marks them with, such as (nsAccountLock=TRUE)")
		}
	}
}

// keysByID reports that id_attribute has effect: a store keeps records of
// the accounts of the upstreams (SPEC §16.1). In server.mode = standalone
// the accounts are those of the own directory.
func (c *Config) keysByID() bool {
	return c.Server.Mode != "standalone" && (c.Server.Mode == "vault" || c.Store.Enabled())
}

// validateIDAttributes warns about the key of the records of generic
// accounts (SPEC §3, §16.1): without id_attribute an account created again
// with the DN of a former one takes its records, and one whose DN changes
// loses them, except a block where the directory names the entry for good
// (dirstate.Account.Entry); without [store] nothing is kept, so the
// attribute has no effect.
func validateIDAttributes(c *Config, rep *Report) {
	for _, name := range sortedKeys(c.Upstreams) {
		u := c.Upstreams[name]
		if u == nil || u.Kind != "generic" {
			continue
		}
		path := "upstream." + name + ".id_attribute"
		switch {
		case c.keysByID() && u.IDAttribute == "":
			rep.warnf(path, "empty: the records of an account (Insigno password, 2FA, block) are keyed by its DN, so an account created again with the DN of a former one takes them, and an account whose DN changes loses them, a block too unless the directory gives entryUUID, nsUniqueId or ipaUniqueID; set an attribute with a stable unique value, such as entryUUID")
		case !c.keysByID() && u.IDAttribute != "":
			rep.warnf(path, "has effect only with [store] in server.mode = proxy or vault")
		}
	}
	if c.keysByID() {
		validateDNKeys(c, rep)
	}
}

// validateDNKeys reports two generic directories that key the records by the
// DN and may have a person each with the same one: an error in vault mode,
// where such a person has no Insigno password, else a warning (SPEC §16.1).
func validateDNKeys(c *Config, rep *Report) {
	var names []string
	for _, name := range sortedKeys(c.Upstreams) {
		if u := c.Upstreams[name]; u != nil && u.Kind == "generic" && u.IDAttribute == "" {
			names = append(names, name)
		}
	}
	report := rep.warnf
	if c.Server.Mode == "vault" {
		report = rep.errorf
	}
	for i, name := range names {
		for _, first := range names[:i] {
			if !c.Upstreams[name].SharesServer(c.Upstreams[first]) && nested(c.peopleBases(name), c.peopleBases(first)) {
				report("upstream."+name+".id_attribute", "empty, as in upstream.%s, and the base_dn of one is the same as or inside the other: people of both with the same DN would have their records (Insigno password, 2FA, block) in common, so Insigno keeps none for them; set id_attribute of both to an attribute with values that never repeat in either directory, such as entryUUID", first)
				break
			}
		}
	}
}

// peopleBases are the subtrees an upstream may have people in: its base_dn
// and those of its profiles.
func (c *Config) peopleBases(upstream string) []*ldapfilter.DN {
	bases := []string{c.Upstreams[upstream].BaseDN}
	for _, name := range sortedKeys(c.Profiles) {
		if p := c.Profiles[name]; p != nil && p.Upstream == upstream {
			bases = append(bases, p.Bases...)
			for _, src := range p.Sources {
				bases = append(bases, src.Base)
			}
		}
	}
	var out []*ldapfilter.DN
	for _, b := range bases {
		if dn, err := ldapfilter.ParseDN(b); err == nil && dn.Depth() > 0 {
			out = append(out, dn)
		}
	}
	return out
}

// nested reports whether a DN of a is the same as one of b, inside it or
// around it.
func nested(a, b []*ldapfilter.DN) bool {
	for _, x := range a {
		for _, y := range b {
			if x.IsUnder(y) || y.IsUnder(x) {
				return true
			}
		}
	}
	return false
}

// ServerHosts are the servers of the upstream as host and port, sorted and
// without repeats; both ports of LDAP are one server.
func (u *Upstream) ServerHosts() []string {
	var out []string
	for _, s := range u.Servers {
		p, err := url.Parse(s)
		if err != nil || p.Hostname() == "" {
			continue
		}
		port := p.Port()
		if port == "" || port == "636" {
			port = "389" // one server listens on both
		}
		out = append(out, net.JoinHostPort(strings.ToLower(p.Hostname()), port))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// SharesServer reports whether two upstreams name a server in common: they
// are the same directory then, and one entry of both is one person.
func (u *Upstream) SharesServer(o *Upstream) bool {
	own := u.ServerHosts()
	return slices.ContainsFunc(o.ServerHosts(), func(h string) bool { return slices.Contains(own, h) })
}

func (v Validator) validateUpstreamServers(path string, u *Upstream, rep *Report) {
	if len(u.Servers) == 0 {
		rep.errorf(path+".servers", "at least one server URL is required")
	}
	hasPlain := false
	for i, s := range u.Servers {
		p := fmt.Sprintf("%s.servers[%d]", path, i)
		pu, err := url.Parse(s)
		if err != nil || pu.Host == "" || (pu.Scheme != "ldap" && pu.Scheme != "ldaps") || pu.Path != "" || pu.User != nil {
			rep.errorf(p, "%q must be ldap://host[:port] or ldaps://host[:port]", s)
			continue
		}
		if pu.Scheme == "ldap" {
			hasPlain = true
		}
	}
	if hasPlain && !u.StartTLS {
		rep.warnf(path+".starttls", "ldap:// without StartTLS sends credentials in clear text")
	}
	if u.StartTLSRequired && !u.StartTLS {
		rep.errorf(path+".starttls_required", "requires starttls = true")
	}
	if u.TLSInsecureSkipVerify {
		rep.warnf(path+".tls_insecure_skip_verify", "certificate verification is disabled")
	}
}

func (v Validator) validateUpstreamBind(path string, u *Upstream, rep *Report) {
	src := u.BindPasswordSource()
	if u.BindDN == "" && src.IsSet() {
		rep.errorf(path+".bind_dn", "required when bind_password is set")
	}
	v.checkDN(rep, path+".bind_dn", u.BindDN)
	v.checkSecret(rep, path+".bind_password", src, u.BindDN != "")
	v.checkDN(rep, path+".base_dn", u.BaseDN)
}

// checkName warns about table names that cannot be addressed from the environment.
func checkName(rep *Report, path, name string) {
	if name == "" {
		return
	}
	if strings.ContainsAny(name, "_. ") || name != strings.ToLower(name) {
		rep.warnf(path, "name %q cannot be overridden from the environment; use lower case letters, digits and '-'", name)
	}
}

// Validate checks the profile on its own, without cross references.
func (p *Profile) Validate() error {
	return sectionError(func(path string, r *Report) {
		Validator{}.withDefaults().validateProfile(path, "", p, nil, r)
	}, "profile")
}

func (v Validator) validateProfile(path, name string, p *Profile, c *Config, rep *Report) {
	checkName(rep, path, name)
	if msg := PageText(p.Title, MaxTitle, false); msg != "" {
		rep.errorf(path+".title", "%s", msg)
	}
	v.validateProfileListen(path, p, rep)
	v.validateTLSOverride(path+".tls", &p.TLS, rep)
	v.validateProfileMode(path, p, c, rep)
	validateProfileAuth(path, p, c, rep)
	validateProfileSecondFactor(path, p, c, rep)
	validateProfilePassword(path, p, c, rep)
	validateProfileInactive(path, p, c, rep)
	v.validateProfileDirectory(path, p, rep)
	v.validateProfileSources(path, p, c, rep)
	v.validateProfileBind(path, p, rep)
	for _, g := range sortedKeys(p.Groups) {
		v.validateGroup(path+".groups."+g, p.Groups[g], c, rep)
	}
	atLeast(rep, path+".nested_depth", p.NestedDepth, 1)
	if p.NestedDepth > MaxNestedDepthCeiling {
		rep.errorf(path+".nested_depth", "%d exceeds the ceiling of %d", p.NestedDepth, MaxNestedDepthCeiling)
	}
	v.validateProfileCache(path, &p.Cache, rep)
	if p.Cache.Mode != "none" && p.Mode != "" && p.Mode != "proxy" {
		rep.warnf(path+".cache.mode", "ignored for mode = %s (no upstream to cache)", p.Mode)
	}
	v.validateProfileLimits(path, &p.Limits, rep)
	p.Ratelimit.validate(path+".ratelimit", rep)
	v.validateProfileShadow(path, p, rep)
	if p.Record.Enabled && p.Record.File == "" {
		rep.errorf(path+".record.file", "required when record.enabled = true")
	}
	atLeast(rep, path+".record.max_size_mb", p.Record.MaxSizeMB, 1)
	atLeast(rep, path+".record.max_files", p.Record.MaxFiles, 1)
}

func (v Validator) validateProfileShadow(path string, p *Profile, rep *Report) {
	v.checkFilter(rep, path+".shadow.filter", p.Shadow.Filter)
	v.checkDNList(rep, path+".shadow.bases", p.Shadow.Bases)
	atLeast(rep, path+".shadow.max_parallel", p.Shadow.MaxParallel, 1)
	positive(rep, path+".shadow.timeout", p.Shadow.Timeout)
	if p.Shadow.Enabled() && p.Mode == "honeypot" {
		rep.warnf(path+".shadow", "ignored for mode = honeypot (no directory to search)")
	}
}

func (v Validator) validateProfileListen(path string, p *Profile, rep *Report) {
	if len(p.Listen) == 0 {
		rep.errorf(path+".listen", "at least one listen address is required")
	}
	for i, addr := range p.Listen {
		lp := fmt.Sprintf("%s.listen[%d]", path, i)
		if name, ok := strings.CutPrefix(addr, ListenSystemdPrefix); ok {
			checkSystemdName(rep, lp, name)
			continue
		}
		checkListen(rep, lp, addr)
	}
	validateProxyProtocol(path+".proxy_protocol", &p.ProxyProtocol, rep)
	if !oneOf(rep, path+".transport", p.Transport, "ldaps", "ldap", "starttls", "ldap+starttls") {
		return
	}
	switch p.Transport {
	case "ldap":
		rep.warnf(path+".transport", "plain ldap without StartTLS sends credentials in clear text")
		if p.StartTLSRequired {
			rep.errorf(path+".starttls_required", "requires transport = starttls or ldap+starttls")
		}
	case "ldaps":
		if p.StartTLSRequired {
			rep.errorf(path+".starttls_required", "requires transport = starttls or ldap+starttls")
		}
	case "ldap+starttls":
		if !p.StartTLSRequired {
			rep.warnf(path+".starttls_required", "plain binds are accepted; set true to require StartTLS")
		}
	}
}

func (v Validator) validateProfileMode(path string, p *Profile, c *Config, rep *Report) {
	if oneOf(rep, path+".mode", p.Mode, "proxy", "honeypot", "mock") {
		switch p.Mode {
		case "proxy":
			if p.Upstream == "" && (c == nil || c.Server.Mode != "standalone") {
				rep.errorf(path+".upstream", "required for mode = proxy")
			}
			if len(p.Bases) == 0 && len(p.Sources) == 0 {
				rep.errorf(path+".bases", "at least one base or source is required for mode = proxy")
			}
			if len(p.Attrs.Allow) == 0 {
				rep.errorf(path+".attrs.allow", "at least one attribute is required for mode = proxy")
			}
		case "mock":
			if p.Mock.File == "" {
				rep.errorf(path+".mock.file", "required for mode = mock")
			}
		}
	}
	if p.Upstream != "" && c != nil && c.Server.Mode != "standalone" {
		u, ok := c.Upstreams[p.Upstream]
		if !ok {
			rep.errorf(path+".upstream", "upstream %q is not defined", p.Upstream)
		} else if p.Mode == "proxy" && p.Filter == "" && u.Kind == "generic" {
			// AD gets the default person/user/enabled filter; a generic
			// directory has none, so without a filter every object under
			// the bases (service accounts, groups, devices) is a user.
			rep.errorf(path+".filter", "required for a generic upstream (SPEC §3.4: no default filter outside kind = ad)")
		}
	}
}

func (v Validator) validateProfileDirectory(path string, p *Profile, rep *Report) {
	if p.VirtualBase == "" {
		rep.errorf(path+".virtual_base", "required")
	} else {
		v.checkDN(rep, path+".virtual_base", p.VirtualBase)
		vb := dnKey(p.VirtualBase)
		for i, b := range p.Bases {
			if bk := dnKey(b); vb == bk || strings.HasSuffix(vb, ","+bk) {
				rep.errorf(path+".virtual_base", "%q is equal to or under bases[%d] %q: a virtual DN must not be a real one", p.VirtualBase, i, b)
			}
		}
		for i, src := range p.Sources {
			if bk := dnKey(src.Base); src.Base != "" && (vb == bk || strings.HasSuffix(vb, ","+bk)) {
				rep.errorf(path+".virtual_base", "%q is equal to or under sources[%d].base %q: a virtual DN must not be a real one", p.VirtualBase, i, src.Base)
			}
		}
	}
	v.checkDNList(rep, path+".bases", p.Bases)
	v.checkFilter(rep, path+".filter", p.Filter)
	v.checkFilter(rep, path+".exclude_filter", p.ExcludeFilter)
	for i, a := range p.Attrs.Allow {
		if t := strings.TrimSpace(a); t == "*" || t == "+" {
			rep.errorf(fmt.Sprintf("%s.attrs.allow[%d]", path, i), "'%s' is not allowed; list attributes explicitly", t)
		}
	}
	for _, k := range sortedKeys(p.Attrs.Computed) {
		checkProfileTemplate(rep, path+".attrs.computed."+k, p.Attrs.Computed[k])
	}
	for _, k := range sortedKeys(p.HoneytokenTemplate) {
		checkProfileTemplate(rep, path+".honeytoken_template."+k, p.HoneytokenTemplate[k])
	}
	if p.RDNAttr == "" {
		rep.errorf(path+".rdn_attr", "required")
	}
}

func (v Validator) validateProfileBind(path string, p *Profile, rep *Report) {
	cb := p.ClientBind
	if cb.DN != "" {
		v.checkDN(rep, path+".client_bind.dn", cb.DN)
	} else if cb.PasswordSource().IsSet() || cb.PasswordHash.IsSet() {
		rep.errorf(path+".client_bind.dn", "required when client_bind.password is set")
	}
	if cb.PasswordHash.IsSet() {
		if cb.PasswordSource().IsSet() {
			rep.errorf(path+".client_bind.password_hash", "mutually exclusive with password, password_file and password_env")
		}
		if cb.PasswordHash.Reveal() == secret.Redacted {
			rep.errorf(path+".client_bind.password_hash", "is the masked placeholder; a rendered configuration cannot be applied with it")
		} else if err := ValidateArgon2PHC(cb.PasswordHash.Reveal()); err != nil {
			rep.errorf(path+".client_bind.password_hash", "%v", err)
		}
	}
	v.checkSecret(rep, path+".client_bind.password", cb.PasswordSource(), cb.DN != "" && !cb.PasswordHash.IsSet())
	if p.AnonymousBind {
		rep.warnf(path+".anonymous_bind", "anonymous bind is enabled")
	}
	// A user bind by UPN, DOMAIN\user or sAMAccountName is forwarded to the
	// directory as is (SPEC §4.3): an account the profile hides through
	// filter or exclude_filter still authenticates unless membership is
	// required.
	if p.UserBind.Allow && !p.UserBind.RequireMembership && (p.ExcludeFilter != "" || (p.Filter != "" && p.Filter != DefaultADFilter && p.Filter != DefaultADPersonFilter) || hasSourceFilter(p)) {
		rep.warnf(path+".user_bind.require_membership", "accounts outside the profile (filter, exclude_filter, sources) can still authenticate through it; set require_membership = true to refuse them")
	}
	if p.UserBind.DefaultDomain != "" {
		rep.warnf(path+".user_bind.default_domain", "has no effect: DOMAIN\\user and bare names are looked up by sAMAccountName and bound with the DN of that account; remove it")
	}
}

func hasSourceFilter(p *Profile) bool {
	for _, src := range p.Sources {
		if src.Filter != "" {
			return true
		}
	}
	return false
}

// Validate checks one source on its own (base DN, filter syntax within
// the default filter limits).
func (s *ProfileSource) Validate() error {
	return sectionError(func(path string, r *Report) {
		p := DefaultProfile()
		p.Sources = []ProfileSource{*s}
		Validator{}.withDefaults().validateProfileSources(path, p, nil, r)
	}, "profile")
}

// profileSubtree is one entry of bases or sources for the overlap checks.
type profileSubtree struct {
	path   string
	dn     *ldapfilter.DN
	filter bool
}

// validateProfileSources checks profile.<name>.sources (and their relation
// to bases): a base is a DN, an optional filter parses within the profile
// filter limits, no subtree is named twice, no subtree lies inside another
// when either has a filter (the wider one would select the nested users in
// spite of that filter), every source lies under the upstream base_dn
// when one is set, and shadow.bases keep clear of filtered sources.
func (v Validator) validateProfileSources(path string, p *Profile, c *Config, rep *Report) {
	baseDN, baseDNText := upstreamBaseDN(p, c)
	trees := profileBaseTrees(path, p, baseDN, baseDNText, rep)
	srcs := profileSourceTrees(path, p, baseDN, baseDNText, rep)
	trees = append(trees, srcs...)
	checkSubtreeOverlap(trees, rep)
	var filtered []profileSubtree
	for _, t := range srcs {
		if t.filter {
			filtered = append(filtered, t)
		}
	}
	checkShadowBases(path, p, filtered, rep)
	if len(filtered) > 0 {
		checkHexSubtrees(path, p, rep)
	}
}

// checkHexSubtrees refuses "#hex" values in the subtrees of a profile with
// a filtered source (bases, sources, shadow.bases, members.bases): such a
// value is kept as its BER encoding, so ALDAP could not tell that the
// directory reads it as a subtree of the filtered source.
func checkHexSubtrees(path string, p *Profile, rep *Report) {
	check := func(key, b string) {
		if dn, err := ldapfilter.ParseDN(b); err == nil && dn.HasHex() {
			rep.errorf(key, "%q has a #hex value; write it as a string: a profile with a filtered source compares its subtrees by value", b)
		}
	}
	for i, b := range p.Bases {
		check(fmt.Sprintf("%s.bases[%d]", path, i), b)
	}
	for i, src := range p.Sources {
		check(fmt.Sprintf("%s.sources[%d].base", path, i), src.Base)
	}
	for i, b := range p.Shadow.Bases {
		check(fmt.Sprintf("%s.shadow.bases[%d]", path, i), b)
	}
	names := make([]string, 0, len(p.Groups))
	for g := range p.Groups {
		names = append(names, g)
	}
	sort.Strings(names)
	for _, g := range names {
		for i, b := range p.Groups[g].Members.Bases {
			check(fmt.Sprintf("%s.groups.%s.members.bases[%d]", path, g, i), b)
		}
	}
}

// upstreamBaseDN returns the parsed base_dn of the profile's upstream (nil
// when unset, unknown or invalid: reported elsewhere) and its text.
func upstreamBaseDN(p *Profile, c *Config) (*ldapfilter.DN, string) {
	if c == nil {
		return nil, ""
	}
	u, ok := c.Upstreams[p.Upstream]
	if !ok || u == nil || u.BaseDN == "" {
		return nil, ""
	}
	dn, err := ldapfilter.ParseDN(u.BaseDN)
	if err != nil {
		return nil, ""
	}
	return dn, u.BaseDN
}

// profileBaseTrees collects the bases entries; one outside base_dn is a
// warning, not an error: configurations valid before sources existed stay
// valid (sources outside base_dn are errors).
func profileBaseTrees(path string, p *Profile, baseDN *ldapfilter.DN, baseDNText string, rep *Report) []profileSubtree {
	var trees []profileSubtree
	for i, b := range p.Bases {
		dn, err := ldapfilter.ParseDN(b)
		if err != nil || len(dn.RDNs) == 0 {
			continue // reported by checkDNList
		}
		bp := fmt.Sprintf("%s.bases[%d]", path, i)
		trees = append(trees, profileSubtree{path: bp, dn: dn})
		if baseDN != nil && !dn.IsUnder(baseDN) {
			rep.warnf(bp, "%q is not under upstream.%s.base_dn %q", b, p.Upstream, baseDNText)
		}
	}
	return trees
}

// profileSourceTrees checks each source on its own and collects the valid
// ones.
func profileSourceTrees(path string, p *Profile, baseDN *ldapfilter.DN, baseDNText string, rep *Report) []profileSubtree {
	lim := ldapfilter.Limits{MaxDepth: p.Limits.MaxFilterDepth, MaxLen: p.Limits.MaxFilterLen}
	var trees []profileSubtree
	for i, src := range p.Sources {
		sp := fmt.Sprintf("%s.sources[%d]", path, i)
		if src.Filter != "" {
			if _, err := ldapfilter.ParseWithLimits(src.Filter, lim); err != nil {
				rep.errorf(sp+".filter", "%v", err)
			}
		}
		if strings.TrimSpace(src.Base) == "" {
			rep.errorf(sp+".base", "required")
			continue
		}
		dn, err := ldapfilter.ParseDN(src.Base)
		switch {
		case err != nil:
			rep.errorf(sp+".base", "%v", err)
		case len(dn.RDNs) == 0:
			rep.errorf(sp+".base", "must not be the root DSE")
		default:
			if baseDN != nil && !dn.IsUnder(baseDN) {
				rep.errorf(sp+".base", "%q is not under upstream.%s.base_dn %q", src.Base, p.Upstream, baseDNText)
			}
			trees = append(trees, profileSubtree{path: sp + ".base", dn: dn, filter: src.Filter != ""})
		}
	}
	return trees
}

// checkSubtreeOverlap refuses a subtree named twice, and nested subtrees
// when either has a filter.
func checkSubtreeOverlap(trees []profileSubtree, rep *Report) {
	for i := range trees {
		for j := i + 1; j < len(trees); j++ {
			a, b := trees[i], trees[j]
			switch {
			case a.dn.Canonical() == b.dn.Canonical():
				rep.errorf(b.path, "names the same subtree as %s", a.path)
			case (a.filter || b.filter) && (a.dn.IsUnder(b.dn) || b.dn.IsUnder(a.dn)):
				rep.errorf(b.path, "overlaps %s and one of them has a filter: users of the inner subtree would be selected through the outer one regardless of that filter", a.path)
			}
		}
	}
}

// checkShadowBases: shadow.bases replace bases in the shadow rules; the
// sources stay, so the overlap rule holds for them too.
func checkShadowBases(path string, p *Profile, filtered []profileSubtree, rep *Report) {
	for i, b := range p.Shadow.Bases {
		dn, err := ldapfilter.ParseDN(b)
		if err != nil || len(dn.RDNs) == 0 {
			continue // reported by checkDNList
		}
		for _, f := range filtered {
			if dn.IsUnder(f.dn) || f.dn.IsUnder(dn) {
				rep.errorf(fmt.Sprintf("%s.shadow.bases[%d]", path, i), "overlaps %s, which has a filter: the shadow rules would select users of that subtree regardless of its filter", f.path)
			}
		}
	}
}

func (v Validator) validateProfileCache(path string, c *Cache, rep *Report) {
	if !oneOf(rep, path+".cache.mode", c.Mode, "none", "ttl", "replica") {
		return
	}
	switch c.Mode {
	case "ttl":
		positive(rep, path+".cache.ttl", c.TTL)
		atLeast(rep, path+".cache.max_entries", c.MaxEntries, 1)
	case "replica":
		positive(rep, path+".cache.sync_interval", c.SyncInterval)
	}
	if c.StaleWhileDown && c.Mode != "none" {
		positive(rep, path+".cache.stale_max", c.StaleMax)
	}
}

func (v Validator) validateProfileLimits(path string, l *Limits, rep *Report) {
	atLeast(rep, path+".limits.max_result_size", l.MaxResultSize, 1)
	atLeast(rep, path+".limits.max_filter_depth", l.MaxFilterDepth, 1)
	atLeast(rep, path+".limits.max_filter_len", l.MaxFilterLen, 1)
	if l.MaxRequestBytes <= 0 {
		rep.errorf(path+".limits.max_request_bytes", "must be positive")
	} else if l.MaxRequestBytes > MaxRequestBytesCeiling {
		rep.errorf(path+".limits.max_request_bytes", "%d exceeds the ceiling of %d bytes (one request is buffered in memory)", l.MaxRequestBytes, MaxRequestBytesCeiling)
	}
	if l.MaxFilterDepth > MaxFilterDepthCap {
		rep.errorf(path+".limits.max_filter_depth", "%d exceeds the parser's hard cap %d", l.MaxFilterDepth, MaxFilterDepthCap)
	}
	atLeast(rep, path+".limits.max_conns_per_ip", l.MaxConnsPerIP, 1)
	if l.MaxConnsPerIP > MaxConnsPerIPCeiling {
		rep.errorf(path+".limits.max_conns_per_ip", "%d exceeds the ceiling of %d", l.MaxConnsPerIP, MaxConnsPerIPCeiling)
	}
	positive(rep, path+".limits.idle_timeout", l.IdleTimeout)
	atLeast(rep, path+".limits.upstream_parallel", l.UpstreamParallel, 1)
}

func (v Validator) checkDN(rep *Report, path, dn string) {
	if dn == "" {
		return
	}
	if err := v.ParseDN(dn); err != nil {
		rep.errorf(path, "%v", err)
	}
}

func (v Validator) checkDNList(rep *Report, path string, dns []string) {
	for i, dn := range dns {
		v.checkDN(rep, fmt.Sprintf("%s[%d]", path, i), dn)
	}
}

func (v Validator) checkFilter(rep *Report, path, f string) {
	if f == "" {
		return
	}
	if err := v.ParseFilter(f); err != nil {
		rep.errorf(path, "%v", err)
	}
}

func (v Validator) validateTLSOverride(path string, t *TLSOverride, rep *Report) {
	if t.Mode != nil {
		oneOf(rep, path+".mode", *t.Mode, "builtin-ca", "external")
	}
	if t.KeyType != nil {
		oneOf(rep, path+".key_type", *t.KeyType, "ecdsa-p256", "rsa-2048")
	}
	if t.MinVersion != nil {
		oneOf(rep, path+".min_version", *t.MinVersion, "1.2", "1.3")
	}
	if t.LegacyCiphers != nil && *t.LegacyCiphers {
		rep.warnf(path+".legacy_ciphers", "true: old applications may use AES-CBC on the listeners of the profile; remove it when no application needs it")
	}
	if t.ClientAuth != nil {
		oneOf(rep, path+".client_auth", *t.ClientAuth, "none", "request", "require")
	}
	if t.Mode != nil && *t.Mode == "external" {
		if t.Cert == nil || t.Key == nil {
			rep.errorf(path+".cert", "cert and key are required for mode = external")
		} else {
			v.checkCertFile(rep, path+".cert", *t.Cert, 0, nil)
		}
	}
	if t.ClientAuth != nil && *t.ClientAuth != "none" && (t.ClientCA == nil || *t.ClientCA == "") && (v.globalClientCA == "") {
		rep.errorf(path+".client_ca", "required for client_auth = %s (not set here nor in [tls])", *t.ClientAuth)
	}
}

func (v Validator) validateGroup(path string, g Group, c *Config, rep *Report) {
	oneOf(rep, path+".objectclass", g.ObjectClass, "groupOfNames", "group", "posixGroup")
	switch {
	case g.ObjectClass != "posixGroup":
	case OwnGroupGID(c, g):
		// The group takes the number of the one group of the own directory
		// (SPEC §25.6).
		if g.GIDNumber != 0 {
			rep.errorf(path+".gid_number", "not allowed: the group takes the gidNumber of %q in the own directory; remove the key", g.Members.ADGroups[0])
		}
		if !c.Directory.Posix.Enabled {
			rep.errorf(path+".objectclass", "posixGroup from a group of the own directory needs [directory.posix] enabled = true: without it the groups have no gidNumber")
		}
		if base, err := ldapfilter.ParseDN(c.Directory.Local.BaseDN); err == nil && len(base.RDNs) > 0 {
			if dn, err := ldapfilter.ParseDN(g.Members.ADGroups[0]); err == nil && !dn.IsUnder(base) {
				rep.errorf(path+".members.ad_groups", "%q must lie under directory.local.base_dn", g.Members.ADGroups[0])
			}
		}
	case g.GIDNumber <= 0:
		rep.errorf(path+".gid_number", "required for objectclass = posixGroup")
	}
	v.checkFilter(rep, path+".members.filter", g.Members.Filter)
	v.checkDNList(rep, path+".members.bases", g.Members.Bases)
	v.checkDNList(rep, path+".members.ad_groups", g.Members.ADGroups)
}

// OwnGroupGID reports whether the virtual group g of a profile takes its
// gidNumber from a group of the own directory: a posixGroup of
// server.mode = standalone whose members.ad_groups names exactly one group
// (SPEC §25.6). c may be nil (a profile checked on its own).
func OwnGroupGID(c *Config, g Group) bool {
	return c != nil && c.Server.Mode == "standalone" && g.ObjectClass == "posixGroup" && len(g.Members.ADGroups) == 1
}

// outlastsReset checks a duration of account_directory: a window or a lock
// shorter than the counter of the directory forgets wrong passwords the
// directory still counts (SPEC §38.1).
func outlastsReset(rep *Report, path string, d Duration) {
	positive(rep, path, d)
	if d > 0 && d.D() < DirectoryCounterReset {
		rep.warnf(path, "%s is shorter than the time a directory commonly keeps counting wrong passwords (%s); keep it longer than the counter reset of the lockout policy of the directory", d, Duration(DirectoryCounterReset))
	}
}

func (r *RatelimitPatch) validate(path string, rep *Report) {
	if r.Enabled != nil && !*r.Enabled {
		rep.warnf(path+".enabled", "rate limiting is off for this profile: no locks, no negative cache; the directory takes every password guess")
	}
	if r.ConstantTimeBindFail != nil && !*r.ConstantTimeBindFail {
		rep.warnf(path+".constant_time_bind_fail", "off: failed-bind timing reveals whether an account exists")
	}
	if r.NegativeCacheTTL != nil {
		positive(rep, path+".negative_cache_ttl", *r.NegativeCacheTTL)
	}
	if r.LockResponse != nil {
		oneOf(rep, path+".lock_response", *r.LockResponse, "invalidCredentials", "busy")
	}
	if r.AllowCIDRs != nil {
		checkCIDRs(rep, path+".allow_cidrs", *r.AllowCIDRs)
	}
	if r.Lockdown.AllowCIDRs != nil {
		checkCIDRs(rep, path+".lockdown.allow_cidrs", *r.Lockdown.AllowCIDRs)
	}
	for k, p := range map[string]*int{
		".ip.max_failures": r.IP.MaxFailures, ".ip.bind_rps": r.IP.BindRPS, ".ip.bind_burst": r.IP.BindBurst,
		".ip.search_rps": r.IP.SearchRPS, ".ip.search_burst": r.IP.SearchBurst,
		".account.max_failures": r.Account.MaxFailures, ".tarpit.max_conns": r.Tarpit.MaxConns,
	} {
		if p != nil {
			atLeast(rep, path+k, *p, 1)
		}
	}
	for k, p := range map[string]*Duration{
		".ip.window": r.IP.Window, ".ip.lock_duration": r.IP.LockDuration,
		".account.window": r.Account.Window, ".account.lock_duration": r.Account.LockDuration,
		".delay.base": r.Delay.Base, ".delay.max": r.Delay.Max, ".tarpit.delay": r.Tarpit.Delay,
	} {
		if p != nil {
			positive(rep, path+k, *p)
		}
	}
}

// validateProfilesCross checks uniqueness across profiles: virtual bases and listen ports.
func (v Validator) validateProfilesCross(c *Config, rep *Report) {
	type listener struct {
		path string
		host string
	}
	bases := map[string]string{}
	ports := map[int][]listener{}
	sockets := map[string]string{}
	files := map[string]string{}
	if c.Events.File.Enabled && c.Events.File.Path != "" {
		files[filepath.Clean(c.Events.File.Path)] = "events.file.path"
	}
	for _, name := range sortedKeys(c.Profiles) {
		p := c.Profiles[name]
		path := "profile." + name
		if f := p.Record.File; f != "" {
			if other, dup := files[filepath.Clean(f)]; dup {
				rep.errorf(path+".record.file", "%q is already written by %s", f, other)
			} else {
				files[filepath.Clean(f)] = path + ".record.file"
			}
		}
		vb := strings.ToLower(strings.ReplaceAll(p.VirtualBase, " ", ""))
		if vb != "" {
			if other, dup := bases[vb]; dup {
				rep.errorf(path+".virtual_base", "%q is already used by %s", p.VirtualBase, other)
			} else {
				bases[vb] = path
			}
		}
		for i, addr := range p.Listen {
			lp := fmt.Sprintf("%s.listen[%d]", path, i)
			if strings.HasPrefix(addr, ListenSystemdPrefix) {
				if other, dup := sockets[addr]; dup {
					rep.errorf(lp, "%q is already used by %s", addr, other)
				} else {
					sockets[addr] = lp
				}
				continue
			}
			h, port, ok := checkListen(&Report{}, lp, addr)
			if !ok {
				continue
			}
			for _, other := range ports[port] {
				if other.host == h || isWildcardHost(other.host) || isWildcardHost(h) {
					rep.errorf(lp, "%q conflicts with %s", addr, other.path)
					break
				}
			}
			ports[port] = append(ports[port], listener{path: lp, host: h})
		}
	}
}

// Validate checks the section on its own.
func (e *Events) Validate() error {
	return sectionError(func(p string, r *Report) { Validator{}.withDefaults().validateEvents(p, e, r) }, "events")
}

func (v Validator) validateEvents(path string, e *Events, rep *Report) {
	atLeast(rep, path+".buffer_size", e.BufferSize, 1)
	if e.HashAccounts && e.SaltFile == "" {
		rep.errorf(path+".salt_file", "required when hash_accounts = true")
	}
	if len(e.Include) > 0 && len(e.Exclude) > 0 {
		rep.errorf(path+".include", "include and exclude are mutually exclusive")
	}
	if e.Stdout.Enabled {
		oneOf(rep, path+".stdout.format", e.Stdout.Format, "json")
	}
	if e.File.Enabled {
		if e.File.Path == "" {
			rep.errorf(path+".file.path", "required when file.enabled = true")
		}
		atLeast(rep, path+".file.max_size_mb", e.File.MaxSizeMB, 1)
		atLeast(rep, path+".file.max_files", e.File.MaxFiles, 1)
	}
	if e.Syslog.Enabled {
		validateSyslog(rep, path+".syslog", &e.Syslog)
	}
	names := map[string]bool{}
	for i := range e.Webhooks {
		w := &e.Webhooks[i]
		p := fmt.Sprintf("%s.webhook[%d]", path, i)
		if w.Name == "" {
			rep.errorf(p+".name", "required")
		} else if names[w.Name] {
			rep.errorf(p+".name", "%q is already used", w.Name)
		}
		names[w.Name] = true
		checkHTTPURL(rep, p+".url", w.URL)
		checkPlain(rep, w.plain(p))
		atLeast(rep, p+".batch_size", w.BatchSize, 1)
		positive(rep, p+".batch_interval", w.BatchInterval)
		positive(rep, p+".timeout", w.Timeout)
		validateRetry(rep, p+".retry", w.Retry)
		v.checkSecret(rep, p+".hmac_secret", w.HMACSecretSource(), false)
		v.checkHeaders(rep, p, w.Headers, w.HeadersFile)
		atLeast(rep, p+".queue_size", w.QueueSize, 1)
		oneOf(rep, p+".on_overflow", w.OnOverflow, "drop_oldest", "block")
	}
}

func checkHTTPURL(rep *Report, path, raw string) {
	if raw == "" {
		rep.errorf(path, "required")
		return
	}
	if IsHiddenLink(raw) {
		rep.errorf(path, "is a shortened link: give the whole one")
		return
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		rep.errorf(path, "must be an http(s) URL") // the link may hold a token
	}
}

func validateRetry(rep *Report, path string, r Retry) {
	if r.Max < 0 {
		rep.errorf(path+".max", "must not be negative")
	}
	positive(rep, path+".backoff", r.Backoff)
	positive(rep, path+".max_backoff", r.MaxBackoff)
	if r.Backoff > r.MaxBackoff {
		rep.errorf(path+".max_backoff", "must be at least retry.backoff (%s)", r.Backoff)
	}
}

// Validate checks the section on its own.
func (n *Notify) Validate() error {
	return sectionError(func(p string, r *Report) { Validator{}.withDefaults().validateNotify(p, n, r) }, "notify")
}

func (v Validator) validateNotify(path string, n *Notify, rep *Report) {
	positive(rep, path+".cooldown", n.Cooldown)
	positive(rep, path+".digest_interval", n.DigestInterval)
	names := map[string]bool{}
	for i := range n.Channels {
		c := &n.Channels[i]
		p := fmt.Sprintf("%s.channel[%d]", path, i)
		if c.Name == "" {
			rep.errorf(p+".name", "required")
		} else if names[c.Name] {
			rep.errorf(p+".name", "%q is already used", c.Name)
		}
		names[c.Name] = true
		oneOf(rep, p+".min_level", c.MinLevel, "low", "medium", "high")
		for j, e := range c.Events {
			switch {
			case slices.Contains(PersonalEvents, e):
				rep.errorf(fmt.Sprintf("%s.events[%d]", p, j), "%q names a person and stays in the event log; a channel gets breached_passwords_found, without names", e)
			case !slices.Contains(EventKinds, e) && NotifyLockAliases[e] == "":
				rep.errorf(fmt.Sprintf("%s.events[%d]", p, j), "unknown event type %q", e)
			}
		}
		if len(c.Events) == 0 {
			rep.warnf(p+".events", "empty: the channel receives nothing")
		}
		positive(rep, p+".timeout", c.Timeout)
		validateRetry(rep, p+".retry", c.Retry)
		if !oneOf(rep, p+".type", c.Type, "telegram", "virola", "ntfy", "email", "webhook") {
			continue
		}
		checkForeignChannelKeys(rep, p, c)
		checkPlain(rep, c.plain(p))
		switch c.Type {
		case "telegram":
			v.checkSecret(rep, p+".bot_token", c.BotTokenSource(), true)
			if c.ChatID == "" {
				rep.errorf(p+".chat_id", "required for type = telegram")
			}
			checkHTTPURL(rep, p+".api_base", c.APIBase)
			oneOf(rep, p+".parse_mode", c.ParseMode, "MarkdownV2", "HTML", "none")
		case "virola":
			v.validateVirolaChannel(p, c, rep)
		case "ntfy":
			v.validateNtfyChannel(p, c, rep)
		case "email":
			v.validateEmailChannel(p, c, rep)
		case "webhook":
			v.validateWebhookChannel(p, c, rep)
		}
	}
}

func (v Validator) validateVirolaChannel(p string, c *Channel, rep *Report) {
	checkHTTPURL(rep, p+".base_url", c.BaseURL)
	v.checkSecret(rep, p+".token", c.TokenSource(), true)
	if (c.RoomID == 0) == (c.UserID == 0) {
		rep.errorf(p+".room_id", "exactly one of room_id or user_id is required for type = virola")
	} else {
		checkVirolaPath(rep, p+".path_template", c)
	}
	if c.TLSInsecureSkipVerify {
		rep.warnf(p+".tls_insecure_skip_verify", "certificate verification is disabled")
	}
}

// ntfyTopic is the topic name the ntfy server accepts (its topicRegex).
var ntfyTopic = regexp.MustCompile(`^[-_A-Za-z0-9]{1,64}$`)

// validateNtfyChannel checks a channel that publishes to an ntfy server
// (JSON to the server root, docs.ntfy.sh «Publish as JSON»).
func (v Validator) validateNtfyChannel(p string, c *Channel, rep *Report) {
	checkNtfyServer(rep, p+".server", c.Server)
	if !ntfyTopic.MatchString(c.Topic) {
		rep.errorf(p+".topic", "%q: 1 to 64 letters, digits, - or _ are required for type = ntfy", c.Topic)
	}
	if c.Priority < 0 || c.Priority > 5 {
		rep.errorf(p+".priority", "%d: must be 1 (min) to 5 (max), or 0 for the server default", c.Priority)
	}
	if c.TokenSource().IsSet() {
		v.checkSecret(rep, p+".token", c.TokenSource(), false)
	}
}

// checkNtfyServer accepts an http(s) URL without query, fragment or
// credentials: the message is posted to its root, and a token belongs in
// token_file, not in the URL.
func checkNtfyServer(rep *Report, path, raw string) {
	checkHTTPURL(rep, path, raw)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return
	}
	switch {
	case u.User != nil:
		rep.errorf(path, "credentials in the URL are not allowed: use token_file")
	case u.RawQuery != "" || u.Fragment != "" || strings.HasSuffix(raw, "?") || strings.HasSuffix(raw, "#"):
		rep.errorf(path, "query and fragment are not allowed")
	}
}

// checkVirolaPath accepts an absolute path that names the configured
// destination through exactly its own placeholder, so an override cannot
// silently post to another room or leave the target out.
func checkVirolaPath(rep *Report, path string, c *Channel) {
	tpl := c.PathTemplate
	if tpl == "" {
		return
	}
	want, other := "{room_id}", "{user_id}"
	if c.UserID != 0 {
		want, other = other, want
	}
	rest := strings.ReplaceAll(tpl, want, "")
	switch {
	case !strings.HasPrefix(tpl, "/") || strings.HasPrefix(tpl, "//"):
		rep.errorf(path, "%q must be an absolute path starting with a single /", tpl)
	case strings.Count(tpl, want) != 1:
		rep.errorf(path, "%q must contain %s exactly once", tpl, want)
	case strings.Contains(tpl, other):
		rep.errorf(path, "%q uses %s, but the channel sets the other id", tpl, other)
	case strings.ContainsAny(rest, "{}?#%\\ ") || slices.Contains(strings.Split(rest, "/"), ".."):
		rep.errorf(path, "%q: only path characters and %s are allowed", tpl, want)
	}
}

func (v Validator) validateEmailChannel(p string, c *Channel, rep *Report) {
	if c.SMTPHost == "" {
		rep.errorf(p+".smtp_host", "required for type = email")
	}
	if c.SMTPPort < 1 || c.SMTPPort > 65535 {
		rep.errorf(p+".smtp_port", "invalid port %d", c.SMTPPort)
	}
	oneOf(rep, p+".tls", c.TLSMode, "starttls", "tls", "none")
	v.checkSecret(rep, p+".password", c.PasswordSource(), c.Username != "")
	if c.From == "" {
		rep.errorf(p+".from", "required for type = email")
	}
	if len(c.To) == 0 {
		rep.errorf(p+".to", "at least one recipient is required for type = email")
	}
	checkNotifyTemplate(rep, p+".subject_template", c.SubjectTemplate)
}

// checkNotifyTemplate parses a notification template with stubs of the
// functions internal/notify provides.
func checkNotifyTemplate(rep *Report, path, text string) {
	if text == "" {
		return
	}
	funcs := template.FuncMap{}
	for _, name := range NotifyTemplateFuncs {
		funcs[name] = func(...any) any { return nil }
	}
	if _, err := template.New(path).Funcs(funcs).Parse(text); err != nil {
		rep.errorf(path, "%v", err)
	}
}

// checkProfileTemplate parses a profile attribute template with stubs of
// the functions internal/profile provides; a constant regexReplace pattern
// must compile.
func checkProfileTemplate(rep *Report, path, text string) {
	funcs := template.FuncMap{}
	for _, name := range ProfileTemplateFuncs {
		funcs[name] = func(...any) any { return nil }
	}
	tpl, err := template.New(path).Funcs(funcs).Parse(text)
	if err != nil {
		rep.errorf(path, "%v", err)
		return
	}
	walkTemplate(tpl.Root, func(n parse.Node) {
		args := regexReplaceArgs(n)
		if len(args) == 0 {
			return
		}
		if len(args) != 3 {
			rep.errorf(path, "regexReplace takes pattern, replacement and value, got %d arguments", len(args))
			return
		}
		if s, ok := args[0].(*parse.StringNode); ok {
			if _, err := regexp.Compile(s.Text); err != nil {
				rep.errorf(path, "regexReplace pattern: %v", err)
			}
		}
	})
}

// regexReplaceArgs returns the arguments of a regexReplace command node
// (including a piped value as the last one), or nil.
func regexReplaceArgs(n parse.Node) []parse.Node {
	pipe, ok := n.(*parse.PipeNode)
	if !ok {
		return nil
	}
	var out []parse.Node
	for i, cmd := range pipe.Cmds {
		if len(cmd.Args) == 0 {
			continue
		}
		if id, ok := cmd.Args[0].(*parse.IdentifierNode); ok && id.Ident == "regexReplace" {
			out = append(out, cmd.Args[1:]...)
			if i > 0 {
				out = append(out, pipe.Cmds[i-1])
			}
			return out
		}
	}
	return nil
}

// walkTemplate calls fn on every pipeline of a template tree.
func walkTemplate(n parse.Node, fn func(parse.Node)) {
	switch n := n.(type) {
	case *parse.ListNode:
		if n == nil {
			return
		}
		for _, c := range n.Nodes {
			walkTemplate(c, fn)
		}
	case *parse.ActionNode:
		walkTemplate(n.Pipe, fn)
	case *parse.PipeNode:
		if n == nil {
			return
		}
		fn(n)
		for _, c := range n.Cmds {
			for _, a := range c.Args {
				walkTemplate(a, fn)
			}
		}
	case *parse.IfNode:
		walkTemplate(n.Pipe, fn)
		walkTemplate(n.List, fn)
		walkTemplate(n.ElseList, fn)
	case *parse.RangeNode:
		walkTemplate(n.Pipe, fn)
		walkTemplate(n.List, fn)
		walkTemplate(n.ElseList, fn)
	case *parse.WithNode:
		walkTemplate(n.Pipe, fn)
		walkTemplate(n.List, fn)
		walkTemplate(n.ElseList, fn)
	}
}

func (v Validator) validateWebhookChannel(p string, c *Channel, rep *Report) {
	checkHTTPURL(rep, p+".url", c.URL)
	oneOf(rep, p+".method", c.Method, "POST", "PUT", "PATCH")
	checkNotifyTemplate(rep, p+".body_template", c.BodyTemplate)
	v.checkSecret(rep, p+".hmac_secret", c.HMACSecretSource(), false)
	v.checkHeaders(rep, p, c.Headers, c.HeadersFile)
}

// Validate checks the section on its own.
func (a *API) Validate() error {
	return sectionError(func(p string, r *Report) { Validator{}.withDefaults().validateAPI(p, a, r) }, "api")
}

func (v Validator) validateAPI(path string, a *API, rep *Report) {
	if a.CORS {
		rep.errorf(path+".cors", "CORS cannot be enabled")
	}
	if a.RateLimitRPS < 0 {
		rep.errorf(path+".rate_limit_rps", "must not be negative")
	}
	if a.MaxStreams < 1 {
		rep.errorf(path+".max_streams", "must be at least 1")
	}
	oneOf(rep, path+".client_auth", a.ClientAuth, "none", "require")
	if a.ClientAuth == "require" && a.ClientCA == "" {
		rep.errorf(path+".client_ca", "required for client_auth = require")
	}
	if a.TLS.Cert != "" || a.TLS.Key != "" {
		if a.TLS.Cert == "" || a.TLS.Key == "" {
			rep.errorf(path+".tls.cert", "cert and key must be set together")
		}
		if a.TLS.Builtin {
			rep.errorf(path+".tls.builtin", "cannot be combined with tls.cert and tls.key")
		}
	}
	if a.Enabled {
		v.validateAPIListen(path, a, rep)
	} else if a.Metrics.Enabled && a.Metrics.Listen != "" {
		// A separate metrics listener runs even with the API off.
		hasTLS := a.TLS.Builtin || a.TLS.Cert != ""
		if mh, _, mok := checkListen(rep, path+".metrics.listen", a.Metrics.Listen); mok && !isLoopbackHost(mh) && !hasTLS {
			rep.errorf(path+".metrics.listen", "TLS is mandatory when the metrics listener is not loopback: set tls.builtin = true or tls.cert and tls.key")
		}
	}
	v.validateAPITokens(path, a.Tokens, rep)
}

func (v Validator) validateAPITokens(path string, tokens []APIToken, rep *Report) {
	names := map[string]bool{}
	for i := range tokens {
		p := fmt.Sprintf("%s.token[%d]", path, i)
		t := &tokens[i]
		if t.Name == "" {
			rep.errorf(p+".name", "required")
		} else if names[t.Name] {
			rep.errorf(p+".name", "%q is already used", t.Name)
		}
		names[t.Name] = true
		v.validateAPIToken(p, t, rep)
	}
}

func (v Validator) validateAPIListen(path string, a *API, rep *Report) {
	host, _, ok := checkListen(rep, path+".listen", a.Listen)
	hasTLS := a.TLS.Builtin || a.TLS.Cert != ""
	if ok && !isLoopbackHost(host) && !hasTLS {
		rep.errorf(path+".tls", "TLS is mandatory when listen is not loopback: set tls.builtin = true or tls.cert and tls.key")
	}
	if a.ClientAuth == "require" && !hasTLS {
		rep.errorf(path+".tls", "client_auth = require needs TLS: set tls.builtin = true or tls.cert and tls.key")
	}
	if a.Metrics.Listen != "" {
		if mh, _, mok := checkListen(rep, path+".metrics.listen", a.Metrics.Listen); mok && !isLoopbackHost(mh) && !hasTLS {
			rep.errorf(path+".metrics.listen", "TLS is mandatory when the metrics listener is not loopback: set tls.builtin = true or tls.cert and tls.key")
		}
	}
	if a.Metrics.Enabled && a.Metrics.Public {
		rep.warnf(path+".metrics.public", "/metrics is served without a token")
	}
}

func (v Validator) validateAPIToken(p string, t *APIToken, rep *Report) {
	src := t.TokenSource()
	v.checkSecret(rep, p+".token", src, true)
	if src.Kind() == "inline" && len(t.Token.Reveal()) < 32 {
		rep.errorf(p+".token", "must be at least 32 bytes")
	}
	if len(t.Scopes) == 0 {
		rep.errorf(p+".scopes", "at least one scope is required")
	}
	for j, s := range t.Scopes {
		oneOf(rep, fmt.Sprintf("%s.scopes[%d]", p, j), s, "events:read", "locks:read", "locks:write", "status:read", "dir:read", "dir:write",
			ScopePasswordsRead, ScopeInactivityRead, ScopeApprovalsRead, ScopeApprovalsDecide, "admin")
	}
	checkCIDRs(rep, p+".allow_cidrs", t.AllowCIDRs)
	// The age of the passwords of people and the lock for inactivity leave
	// the core for one system only: the addresses it calls from are named
	// (SPEC §31.9, §34.3).
	for _, s := range []string{ScopePasswordsRead, ScopeInactivityRead} {
		if slices.Contains(t.Scopes, s) && len(t.AllowCIDRs) == 0 {
			rep.errorf(p+".allow_cidrs", "required with the scope %s: the addresses of the external notification system", s)
		}
	}
	validateTrustedToken(p, t, rep)
}

// validateTrustedToken checks the token of a system that sees the requests
// of people to confirm sign-ins or passes their answers on (SPEC §36.3,
// §36.7).
func validateTrustedToken(p string, t *APIToken, rep *Report) {
	admin := slices.Contains(t.Scopes, "admin")
	known := oneOf(rep, p+".identify_by", t.Identify(), IdentifyID, IdentifyPairing, IdentifyLogin, IdentifyMail)
	seen := map[string]bool{}
	for i, f := range t.Fields {
		at := fmt.Sprintf("%s.fields[%d]", p, i)
		if oneOf(rep, at, f, FieldLogin, FieldName, FieldMail) && seen[f] {
			rep.errorf(at, "%q is named twice", f)
		}
		seen[f] = true
	}
	if t.Decides() && admin {
		rep.errorf(p+".scopes", "approvals:decide passes the answer of a person on, and admin is for an administrator: give the trusted system a token of its own")
	}
	if !t.Trusted() {
		if t.Identify() != IdentifyID {
			rep.errorf(p+".identify_by", "needs the scope approvals:read or approvals:decide")
		}
		if len(t.Fields) > 0 {
			rep.errorf(p+".fields", "needs the scope approvals:read or approvals:decide")
		}
		return
	}
	if len(t.AllowCIDRs) == 0 {
		rep.errorf(p+".allow_cidrs", "required with the scopes approvals:read and approvals:decide: the addresses of the trusted system")
	}
	if t.Decides() && !slices.Contains(t.Scopes, ScopeApprovalsRead) {
		rep.warnf(p+".scopes", "without approvals:read the system does not see the requests it may answer")
	}
	if known && (t.Identify() == IdentifyLogin || t.Identify() == IdentifyMail) {
		rep.warnf(p+".identify_by", "%s changes and may be given to somebody else, who then answers for the person: use id, or pairing", t.Identify())
	}
}

// warnTrustedSystems warns about trusted systems that cannot name the
// people of an application, or are told less than their token says: the
// directory gives no constant identifier, or no directory copy keeps the
// attribute (SPEC §36.7).
func warnTrustedSystems(c *Config, rep *Report) {
	bare := noIdentifier(c)
	kept, copies := keptAttrs(c)
	for i := range c.API.Tokens {
		t := &c.API.Tokens[i]
		if !t.Trusted() {
			continue
		}
		path := fmt.Sprintf("api.token[%d].", i)
		if by := t.Identify(); by == IdentifyID || by == IdentifyPairing {
			for _, name := range bare {
				how := "set upstream." + name + ".id_attribute"
				if !c.keysByID() {
					how = "id_attribute has effect only with [store] in server.mode = proxy or vault, and login is what is left"
				}
				rep.warnf(path+"identify_by", "the accounts of upstream.%s have no constant identifier: this system sees no requests of them and answers for nobody: %s", name, how)
			}
		}
		if !copies {
			continue
		}
		if t.Identify() == IdentifyMail && !kept["mail"] {
			rep.warnf(path+"identify_by", "mail is not kept in any directory copy (attrs.allow of a profile with cache.mode = replica): this system sees no requests and answers for nobody")
		}
		for _, f := range t.Fields {
			if f == FieldMail && !kept["mail"] || f == FieldName && !kept["displayname"] && !kept["cn"] {
				rep.warnf(path+"fields", "%s is not kept in any directory copy (attrs.allow of a profile with cache.mode = replica): the system does not get it", f)
			}
		}
	}
}

// noIdentifier lists the upstreams of the applications that ask for
// approvals whose accounts have no constant identifier (keysByID).
func noIdentifier(c *Config) []string {
	var out []string
	for _, name := range sortedKeys(c.Profiles) {
		p := c.Profiles[name]
		u := c.Upstreams[p.Upstream]
		if !p.Approval() || u == nil || u.Kind != "generic" || c.keysByID() && u.IDAttribute != "" || slices.Contains(out, p.Upstream) {
			continue
		}
		out = append(out, p.Upstream)
	}
	return out
}

// validateApproveBy checks the channels of the answers of every profile
// against the tokens (SPEC §36.1, §36.3).
func validateApproveBy(c *Config, rep *Report) {
	used := map[string]bool{}
	told := false
	for _, t := range c.ApprovalTokens() {
		told = told || slices.Contains(t.Scopes, ScopeApprovalsRead)
	}
	for _, name := range sortedKeys(c.Profiles) {
		p := c.Profiles[name]
		path := "profile." + name + ".approve_by"
		pageOnly := slices.Equal(p.ApproveBy, []string{ChannelPortal})
		switch {
		case len(p.ApproveBy) == 0:
			rep.errorf(path, "must name at least one of portal and api:<name>")
		case !p.Approval() && !pageOnly:
			rep.errorf(path, "needs second_factor = approve or totp_or_approve")
		default:
			validateChannels(c, path, p.ApproveBy, used, rep)
		}
		if p.Approval() && !p.Ahead() && !told && pageOnly {
			rep.warnf(path, "people learn of a request only while the user page is open: a system with the scope approvals:read can tell them, or answer with approvals:decide (docs/trusted-system.md)")
		}
	}
	for i := range c.API.Tokens {
		if t := &c.API.Tokens[i]; t.Decides() && t.Trusted() && !used[t.Name] {
			rep.warnf(fmt.Sprintf("api.token[%d].scopes", i), "no profile takes answers from this system: name it in approve_by as \"api:%s\"", t.Name)
		}
	}
}

// validateChannels checks the values of one approve_by and marks the
// systems it names in used.
func validateChannels(c *Config, path string, channels []string, used map[string]bool, rep *Report) {
	seen := map[string]bool{}
	for i, ch := range channels {
		at := fmt.Sprintf("%s[%d]", path, i)
		system, isAPI := apiChannel(ch)
		switch {
		case seen[ch]:
			rep.errorf(at, "%q is named twice", ch)
		case ch == ChannelPortal:
		case !isAPI:
			rep.errorf(at, "must be portal or api:<name of a token>, got %q", ch)
		case !c.API.Enabled:
			rep.errorf(at, "needs api.enabled = true")
		case c.ApprovalToken(system) == nil || !c.ApprovalToken(system).Decides():
			rep.errorf(at, "no [[api.token]] called %q has the scope approvals:decide", system)
		default:
			used[system] = true
		}
		seen[ch] = true
	}
}

// sectionError adapts a path-based validate function to the Validate() error form.
func sectionError(fn func(string, *Report), path string) error {
	rep := &Report{}
	fn(path, rep)
	if rep.OK() {
		return nil
	}
	return rep
}

// Argon2id cost bounds for client_bind.password_hash (SPEC §9 defaults are
// t=3, m=64 MiB, p=4): a hash with absurd costs would let one bind exhaust
// the process, a weak one would make the service password crackable.
const (
	Argon2MinMemoryKiB = 8 * 1024
	Argon2MaxMemoryKiB = 1024 * 1024
	Argon2MinTime      = 1
	Argon2MaxTime      = 16
	Argon2MinThreads   = 1
	Argon2MaxThreads   = 16
)

var argon2PHCRe = regexp.MustCompile(`^\$argon2id\$v=19\$m=([0-9]{1,10}),t=([0-9]{1,10}),p=([0-9]{1,3})\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+$`)

// ValidateArgon2PHC checks the shape and the cost bounds of an argon2id PHC
// string ($argon2id$v=19$m=...,t=...,p=...$salt$hash). The profile package
// parses it for real; the same bounds apply there.
func ValidateArgon2PHC(s string) error {
	m := argon2PHCRe.FindStringSubmatch(s)
	if m == nil {
		return errors.New("must be an argon2id PHC string ($argon2id$v=19$m=...,t=...,p=...$salt$hash)")
	}
	mem, errM := strconv.ParseUint(m[1], 10, 64)
	t, errT := strconv.ParseUint(m[2], 10, 64)
	p, errP := strconv.ParseUint(m[3], 10, 64)
	if errors.Join(errM, errT, errP) != nil {
		return errors.New("argon2id cost parameters are out of range")
	}
	return CheckArgon2Costs(mem, t, p)
}

// CheckArgon2Costs applies the argon2id cost bounds.
func CheckArgon2Costs(memKiB, t, p uint64) error {
	switch {
	case memKiB < Argon2MinMemoryKiB || memKiB > Argon2MaxMemoryKiB:
		return fmt.Errorf("argon2id m=%d KiB is outside %d..%d", memKiB, Argon2MinMemoryKiB, Argon2MaxMemoryKiB)
	case t < Argon2MinTime || t > Argon2MaxTime:
		return fmt.Errorf("argon2id t=%d is outside %d..%d", t, Argon2MinTime, Argon2MaxTime)
	case p < Argon2MinThreads || p > Argon2MaxThreads:
		return fmt.Errorf("argon2id p=%d is outside %d..%d", p, Argon2MinThreads, Argon2MaxThreads)
	case memKiB < 8*p:
		return fmt.Errorf("argon2id m=%d KiB is below 8*p", memKiB)
	}
	return nil
}

// Ceilings for resource limits (SPEC §9: every limit bounds memory, so a
// value that cannot be meant disables the bound in practice).
const (
	MaxRequestBytesCeiling = 64 << 20 // one request is buffered whole
	MaxFilterDepthCap      = 64       // ldapfilter.HardMaxDepth; kept equal by a test there
	MaxConnsPerIPCeiling   = 65535
	MaxNestedDepthCeiling  = 100
)

// dnKey folds a DN for suffix comparison: lower case, no spaces around separators.
func dnKey(dn string) string {
	parts := strings.Split(strings.ToLower(dn), ",")
	for i, p := range parts {
		kv := strings.SplitN(p, "=", 2)
		for j := range kv {
			kv[j] = strings.TrimSpace(kv[j])
		}
		parts[i] = strings.Join(kv, "=")
	}
	return strings.Join(parts, ",")
}

// checkForeignChannelKeys refuses keys of another channel type: a misplaced
// secret would be read for nothing, and tls_insecure_skip_verify on a
// channel that does not honor it would look like it does.
func checkForeignChannelKeys(rep *Report, p string, c *Channel) {
	def := DefaultChannel()
	set := func(key string, present bool, types ...string) {
		if !present || slices.Contains(types, c.Type) {
			return
		}
		rep.errorf(p+"."+key, "not a key of a %s channel (used by %s)", c.Type, strings.Join(types, "/"))
	}
	set("bot_token", c.BotToken.IsSet() || c.BotTokenFile != "" || c.BotTokenEnv != "", "telegram")
	set("chat_id", c.ChatID != "", "telegram")
	set("parse_mode", c.ParseMode != def.ParseMode, "telegram")
	set("api_base", c.APIBase != def.APIBase, "telegram")
	set("base_url", c.BaseURL != "", "virola")
	set("token", c.Token.IsSet() || c.TokenFile != "" || c.TokenEnv != "", "virola", "ntfy")
	set("room_id", c.RoomID != 0, "virola")
	set("user_id", c.UserID != 0, "virola")
	set("path_template", c.PathTemplate != "", "virola")
	set("tls_ca_file", c.TLSCAFile != "", "virola")
	set("tls_insecure_skip_verify", c.TLSInsecureSkipVerify, "virola")
	set("server", c.Server != "", "ntfy")
	set("topic", c.Topic != "", "ntfy")
	set("priority", c.Priority != 0, "ntfy")
	set("smtp_host", c.SMTPHost != "", "email")
	set("smtp_port", c.SMTPPort != def.SMTPPort, "email")
	set("tls", c.TLSMode != def.TLSMode, "email")
	set("username", c.Username != "", "email")
	set("password", c.Password.IsSet() || c.PasswordFile != "" || c.PasswordEnv != "", "email")
	set("from", c.From != "", "email")
	set("to", len(c.To) > 0, "email")
	set("subject_template", c.SubjectTemplate != "", "email")
	set("url", c.URL != "", "webhook")
	set("method", c.Method != def.Method, "webhook")
	set("headers", len(c.Headers) > 0 || c.HeadersFile != "", "webhook")
	set("body_template", c.BodyTemplate != "", "webhook")
	set("hmac_secret", c.HMACSecret.IsSet() || c.HMACSecretFile != "" || c.HMACSecretEnv != "", "webhook")
}

// secretCollisions refuses a file of a secret that is one of keys.
func (v Validator) secretCollisions(secrets, keys []namedFile, rep *Report) {
	for _, s := range secrets {
		for _, k := range keys {
			if v.sameFile(s, k) {
				rep.errorf(s.key, "%q is %s: a private key, salt or token must not be read as this secret", s.path, k.key)
			}
		}
	}
}

// optional is the value of an optional key, "" when it is not set.
func optional(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// sinkFiles names the files of the webhooks and of the channels of the
// notifications: those with a secret and the certificate authorities.
func sinkFiles(c *Config, secret, input func(file, key string)) {
	input(c.Events.Syslog.TLSCAFile, "events.syslog.tls_ca_file")
	for i := range c.Events.Webhooks {
		w := &c.Events.Webhooks[i]
		secret(w.HMACSecretFile, fmt.Sprintf("events.webhook[%d].hmac_secret_file", i))
		secret(w.HeadersFile, fmt.Sprintf("events.webhook[%d].headers_file", i))
		input(w.TLSCAFile, fmt.Sprintf("events.webhook[%d].tls_ca_file", i))
	}
	for i := range c.Notify.Channels {
		ch := &c.Notify.Channels[i]
		cp := fmt.Sprintf("notify.channel[%d]", i)
		secret(ch.BotTokenFile, cp+".bot_token_file")
		secret(ch.TokenFile, cp+".token_file")
		secret(ch.PasswordFile, cp+".password_file")
		secret(ch.HMACSecretFile, cp+".hmac_secret_file")
		secret(ch.HeadersFile, cp+".headers_file")
		input(ch.TLSCAFile, cp+".tls_ca_file")
	}
}

// validatePathCollisions refuses configurations where one file plays two
// roles: a secret *_file that is a private key, salt, token or
// configuration file (its content would be sent to the upstream as a
// password), or an output file (events.file.path, record.file) that is any
// input, a file of the store, a copy of it or a file of the configuration
// (the daemon would append events to them, rename and delete them). Links
// are followed, and the names an output file is rotated to count too.
func (v Validator) validatePathCollisions(c *Config, rep *Report) {
	var keys, inputs, secrets, outputs []namedFile
	add := func(list *[]namedFile, file, key string) {
		if file != "" {
			*list = append(*list, v.namedFile(file, key))
		}
	}
	for _, f := range c.files {
		add(&keys, f, "a file of the configuration")
	}
	add(&keys, c.Store.Key.Half1File, "store.key.half1_file")
	add(&keys, c.Store.Key.Half2File, "store.key.half2_file")
	add(&keys, c.Store.Key.Keyholder.KeyFile, "store.key.keyholder.key_file")
	add(&inputs, c.Vault.Policy.BreachedFile, "vault.policy.breached_file")
	if c.TLS.CADir != "" {
		add(&keys, filepath.Join(c.TLS.CADir, "ca.key"), "tls.ca_dir/ca.key")
		add(&keys, filepath.Join(c.TLS.CADir, "server.key"), "tls.ca_dir/server.key")
		add(&inputs, filepath.Join(c.TLS.CADir, "ca.crt"), "tls.ca_dir/ca.crt")
		add(&inputs, filepath.Join(c.TLS.CADir, "server.crt"), "tls.ca_dir/server.crt")
	}
	add(&keys, c.TLS.Key, "tls.key")
	add(&inputs, c.TLS.Cert, "tls.cert")
	add(&inputs, c.TLS.ClientCA, "tls.client_ca")
	add(&keys, c.API.TLS.Key, "api.tls.key")
	add(&inputs, c.API.TLS.Cert, "api.tls.cert")
	add(&inputs, c.API.ClientCA, "api.client_ca")
	add(&keys, c.Web.TLS.Key, "web.tls.key")
	add(&inputs, c.Web.TLS.Cert, "web.tls.cert")
	add(&keys, c.Web.Admin.EmergencyPasswordHashFile, "web.admin.emergency_password_hash_file")
	add(&keys, c.Web.Admin.EmergencyTOTPSecretFile, "web.admin.emergency_totp_secret_file")
	for i := range c.Web.Clients {
		add(&keys, c.Web.Clients[i].TokenFile, fmt.Sprintf("web.client[%d].token_file", i))
	}
	add(&keys, c.Events.SaltFile, "events.salt_file")
	for i := range c.API.Tokens {
		add(&keys, c.API.Tokens[i].TokenFile, fmt.Sprintf("api.token[%d].token_file", i))
	}
	for _, name := range sortedKeys(c.Upstreams) {
		u := c.Upstreams[name]
		add(&secrets, u.BindPasswordFile, "upstream."+name+".bind_password_file")
		add(&inputs, u.TLSCAFile, "upstream."+name+".tls_ca_file")
	}
	add(&secrets, c.Migration.BindPasswordFile, "migration.bind_password_file")
	add(&inputs, c.Migration.TLSCAFile, "migration.tls_ca_file")
	add(&inputs, c.Vault.Policy.BreachedCAFile, "vault.policy.breached_ca_file")
	for _, name := range sortedKeys(c.Profiles) {
		p, pp := c.Profiles[name], "profile."+name
		add(&secrets, p.ClientBind.PasswordFile, pp+".client_bind.password_file")
		add(&inputs, p.Mock.File, pp+".mock.file")
		add(&keys, optional(p.TLS.Key), pp+".tls.key")
		add(&inputs, optional(p.TLS.Cert), pp+".tls.cert")
		add(&inputs, optional(p.TLS.ClientCA), pp+".tls.client_ca")
		add(&outputs, p.Record.File, pp+".record.file")
	}
	sinkFiles(c, func(file, key string) { add(&secrets, file, key) }, func(file, key string) { add(&inputs, file, key) })
	if c.Events.File.Enabled {
		add(&outputs, c.Events.File.Path, "events.file.path")
	}
	v.secretCollisions(secrets, keys, rep)
	all := append(append(append([]namedFile(nil), keys...), inputs...), secrets...)
	for i, o := range outputs {
		for _, in := range all {
			if v.sameFile(o, in) || o.rotatesTo(in) {
				rep.errorf(o.key, "%q is also %s: an output file must not be an input", o.path, in.key)
			}
		}
		if what := v.ownFile(c, o); what != "" {
			rep.errorf(o.key, "%q is %s: an output file must be a file of its own", o.path, what)
		}
		for _, other := range outputs[:i] {
			// Two equal paths are reported with the profiles.
			if o.path != other.path && v.sameFile(o, other) || o.rotatesTo(other) || other.rotatesTo(o) {
				rep.errorf(o.key, "%q is also written by %s", o.path, other.key)
			}
		}
	}
}

// namedFile is a file a key names.
type namedFile struct {
	// path is the path as the key gives it, real the path with every link
	// on it followed.
	path, real string
	key        string
}

func (v Validator) namedFile(file, key string) namedFile {
	return namedFile{path: filepath.Clean(file), real: v.RealPath(file), key: key}
}

// sameFile reports two paths of one file: the same path once the links
// are followed, or two names of a file that exists.
func (v Validator) sameFile(a, b namedFile) bool {
	if a.path == b.path || a.real == b.real {
		return true
	}
	fa, err := v.Stat(a.real)
	if err != nil {
		return false
	}
	fb, err := v.Stat(b.real)
	return err == nil && os.SameFile(fa, fb)
}

// rotatedName matches what the name of an output file gets when it is
// rotated: file.1, file.1.gz and the file being compressed.
var rotatedName = regexp.MustCompile(`^\.[0-9]+(\.gz)?(\.tmp)?$`)

// rotatesTo reports whether f is a name the output file o is rotated to.
func (o namedFile) rotatesTo(f namedFile) bool {
	for _, p := range [][2]string{{o.path, f.path}, {o.real, f.real}} {
		if rest, ok := strings.CutPrefix(p[1], p[0]); ok && rotatedName.MatchString(rest) {
			return true
		}
	}
	return false
}

// StoreFiles are the names of the files of the store in store.dir.
var StoreFiles = []string{"vault.db", "replica.db", "directory.db"}

// StoreCopyPrefix starts the names of the copies of the store.
const StoreCopyPrefix = "aldap-store-"

// SealsFile is the name of the file of the seals in privacy.seal_dir.
const SealsFile = "aldap-privacy-log.seals"

// EndedFile is the name of the list of deleted and blocked people in
// privacy.seal_dir.
const EndedFile = "aldap-ended-access.list"

// ownFile names what the output file o would overwrite of the files
// ALDAP makes itself: the store, its copies, the seals of the log of
// actions with personal data, the list of deleted and blocked people or
// the templates of the notifications; "" when nothing.
func (v Validator) ownFile(c *Config, o namedFile) string {
	in := func(dir string) bool {
		return dir != "" && (filepath.Dir(o.path) == filepath.Clean(dir) || filepath.Dir(o.real) == v.RealPath(dir))
	}
	for _, name := range []string{filepath.Base(o.path), filepath.Base(o.real)} {
		if in(c.Store.Dir) && slices.ContainsFunc(StoreFiles, func(f string) bool { return strings.HasPrefix(name, f) }) {
			return "a file of the store"
		}
		if in(c.Store.Backup.Dir) && strings.HasPrefix(name, StoreCopyPrefix) {
			return "a copy of the store"
		}
		if in(c.Privacy.SealDir) && strings.HasPrefix(name, SealsFile) {
			return "the file of the seals"
		}
		if in(c.Privacy.SealDir) && strings.HasPrefix(name, EndedFile) {
			return "the list of deleted and blocked people"
		}
		for i := range c.Notify.Channels {
			if in(c.Notify.Channels[i].TemplateDir) && strings.HasSuffix(name, ".tmpl") {
				return "a template of notifications"
			}
		}
	}
	return ""
}

// realPath follows the links on the way to file; the part that does not
// exist yet stays as it is.
func realPath(file string) string {
	abs, err := filepath.Abs(file)
	if err != nil {
		return filepath.Clean(file)
	}
	rest := ""
	for p := abs; ; {
		if got, err := filepath.EvalSymlinks(p); err == nil {
			return filepath.Join(got, rest)
		}
		dir := filepath.Dir(p)
		if dir == p {
			return abs
		}
		rest, p = filepath.Join(filepath.Base(p), rest), dir
	}
}

// Values of on_service_refusal (SPEC §32.4).
const (
	OnServiceRefusalStop    = "stop"
	OnServiceRefusalUseCopy = "use_copy"
)

// validateProxyPrivacy: without the personal data section [privacy] holds
// only the terms of the sign-in history and of the log of values, and those
// only with [store], which keeps what they are for, and the directory of
// the seals (SPEC §38.5, §42.3, §42.4).
func validateProxyPrivacy(c *Config, rep *Report) {
	if c.PrivacySection() {
		return
	}
	p := c.Privacy
	p.SigninHistoryDays, p.ChangeValuesDays, p.SealDir = DefaultSigninHistoryDays, DefaultChangeValuesDays, ""
	switch {
	case p != DefaultPrivacy():
		rep.errorf("privacy", "needs server.mode = vault or standalone, or a profile with auth = upstream and a second_factor")
	case c.Privacy.SigninHistoryDays != DefaultSigninHistoryDays && !c.Store.Enabled():
		rep.errorf("privacy.signin_history_days", "[store] is required: without it only the buffer of events in memory is kept")
	case c.Privacy.ChangeValuesDays != DefaultChangeValuesDays && !c.Store.Enabled():
		rep.errorf("privacy.change_values_days", "[store] is required: the log of values is kept in the store")
	}
}

// validateSealDir checks privacy.seal_dir (SPEC §42.4, §43.6): an absolute
// directory of its own, apart from the store, its copies and the file of
// events. A store without one is a warning: nothing outside the store shows
// how its logs were. Without a store it is for the seals of the file of
// events.
func validateSealDir(c *Config, rep *Report) {
	const path = "privacy.seal_dir"
	switch dir := c.Privacy.SealDir; {
	case dir == "" && c.Store.Enabled():
		rep.warnf(path, "empty: the logs get no seals, and a restore from a backup lets deleted and blocked people in again; set a directory of its own, mounted from another volume")
	case dir == "":
	case !c.Store.Enabled() && !c.Events.File.Enabled:
		rep.errorf(path, "[store] or [events.file] is required: there is no log to seal")
	case !filepath.IsAbs(dir):
		rep.errorf(path, "must be an absolute path")
	default:
		for _, other := range []string{c.Store.Dir, c.Store.Backup.Dir} {
			if other != "" && nestedDirs(dir, other) {
				rep.errorf(path, "must be its own directory, outside %s", other)
			}
		}
		if f := c.Events.File; f.Enabled && filepath.IsAbs(f.Path) && nestedDirs(dir, filepath.Dir(f.Path)) {
			rep.warnf(path, "shares the directory of events.file.path: whoever can change the events can change their seals; set a directory of its own, mounted from another volume")
		}
	}
}

// nestedDirs reports two directories of which one is the other or lies
// in it.
func nestedDirs(a, b string) bool {
	a, b = filepath.Clean(a), filepath.Clean(b)
	const sep = string(filepath.Separator)
	return a == b || strings.HasPrefix(a, strings.TrimSuffix(b, sep)+sep) || strings.HasPrefix(b, strings.TrimSuffix(a, sep)+sep)
}

// validateServiceRefusal checks [directory] on_service_refusal and
// profile.<name>.on_service_refusal (SPEC §32.4): use_copy needs
// server.mode = vault and, in a profile, auth = local; wherever it is
// set, it is reported as a warning.
func validateServiceRefusal(c *Config, rep *Report) {
	const warn = "use_copy: while the directory refuses the service account, people sign in from the copy, and the directory no longer decides who signs in"
	if d := c.Directory.OnServiceRefusal; oneOf(rep, "directory.on_service_refusal", d, OnServiceRefusalStop, OnServiceRefusalUseCopy) && d == OnServiceRefusalUseCopy {
		if c.Server.Mode != "vault" {
			rep.errorf("directory.on_service_refusal", "use_copy needs server.mode = vault")
		} else {
			rep.warnf("directory.on_service_refusal", "%s", warn)
		}
	}
	for _, name := range sortedKeys(c.Profiles) {
		p, path := c.Profiles[name], "profile."+name+".on_service_refusal"
		if p.OnServiceRefusal == "" || !oneOf(rep, path, p.OnServiceRefusal, OnServiceRefusalStop, OnServiceRefusalUseCopy) || p.OnServiceRefusal != OnServiceRefusalUseCopy {
			continue
		}
		switch {
		case c.Server.Mode != "vault":
			rep.errorf(path, "use_copy needs server.mode = vault")
		case p.Auth != "local":
			rep.errorf(path, "use_copy needs auth = local: the directory checks the passwords of auth = upstream")
		default:
			rep.warnf(path, "%s", warn)
		}
	}
}

// Bounds of the names of applications and of the fields of a person the
// console shows (SPEC §32.9, §32.10).
const (
	MaxTitle      = 64
	MaxUserFields = 16
)

// secretAttrs are attributes that hold passwords or their hashes: the
// console never shows them, whatever user_fields says.
var secretAttrs = []string{"userpassword", "unicodepwd", "authpassword", "sambantpassword", "sambalmpassword", "ntpassword", "dbcspwd", "supplementalcredentials"}

// validateUserFields checks [web.admin] user_fields (SPEC §32.10).
func validateUserFields(path string, fields []string, rep *Report) {
	if len(fields) > MaxUserFields {
		rep.errorf(path, "at most %d attributes", MaxUserFields)
	}
	seen := map[string]bool{}
	for _, f := range fields {
		k := strings.ToLower(f)
		switch {
		case !attrName.MatchString(f):
			rep.errorf(path, "%q is not an attribute name", f)
		case slices.Contains(secretAttrs, k):
			rep.errorf(path, "%s holds a password or its hash and is never shown", f)
		case seen[k]:
			rep.errorf(path, "%s is listed twice", f)
		}
		seen[k] = true
	}
}

// warnUserFields warns about an attribute of [web.admin] user_fields that
// no directory copy keeps (SPEC §32.10): the console reads the copies only
// and does not show it. Without copies there is no list of users.
func warnUserFields(c *Config, rep *Report) {
	kept, copies := keptAttrs(c)
	if !copies {
		return
	}
	for _, f := range c.Web.Admin.UserFields {
		if !kept[strings.ToLower(f)] {
			rep.warnf("web.admin.user_fields", "%s is not kept in any directory copy (attrs.allow of a profile with cache.mode = replica): the admin panel does not show it", f)
		}
	}
}

// keptAttrs are the attributes, in lower case, the directory copies keep;
// copies is false without a copy.
func keptAttrs(c *Config) (kept map[string]bool, copies bool) {
	kept = map[string]bool{}
	for _, p := range c.Profiles {
		if p.Cache.Mode != "replica" {
			continue
		}
		copies = true
		for _, a := range p.Attrs.Allow {
			kept[strings.ToLower(a)] = true
		}
	}
	return kept, copies
}

// validateIncludeDisabled checks profile.<name>.include_disabled and
// [web.admin] include_disabled (SPEC §32.3): the profile key needs the
// vault mode, where the copy keeps the access state; wherever either is
// true, it is reported as a warning.
func validateIncludeDisabled(c *Config, rep *Report) {
	if c.Web.Admin.IncludeDisabled {
		rep.warnf("web.admin.include_disabled", "true: the selection of administrators keeps the accounts that are disabled in the directory")
	}
	for _, name := range sortedKeys(c.Profiles) {
		path := "profile." + name + ".include_disabled"
		switch p := c.Profiles[name]; {
		case !p.IncludeDisabled:
		case c.Server.Mode != "vault":
			rep.errorf(path, "needs server.mode = vault: only its copy keeps the accounts of the directory")
		default:
			rep.warnf(path, "true: the application %s sees the accounts that are disabled in the directory", name)
		}
	}
}

// UseCopyOnRefusal reports whether a profile works from its copy while
// the directory refuses the service account of its upstream (SPEC §32.4):
// auth = local and use_copy in the profile, or in [directory] when the
// profile does not say.
func (c *Config) UseCopyOnRefusal(p *Profile) bool {
	if p == nil || p.Auth != "local" || c.Server.Mode != "vault" {
		return false
	}
	v := p.OnServiceRefusal
	if v == "" {
		v = c.Directory.OnServiceRefusal
	}
	return v == OnServiceRefusalUseCopy
}

// validateProfileAuth checks profile.<name>.auth (SPEC §15.1): local needs
// the vault mode, a replica cache and an upstream behind the profile.
func validateProfileAuth(path string, p *Profile, c *Config, rep *Report) {
	if !oneOf(rep, path+".auth", p.Auth, "upstream", "local") || p.Auth != "local" {
		return
	}
	if c != nil && c.Server.Mode != "vault" && c.Server.Mode != "standalone" {
		rep.errorf(path+".auth", "local needs server.mode = vault or standalone")
	}
	if p.Cache.Mode != "replica" {
		rep.errorf(path+".auth", "local needs cache.mode = replica")
	}
	if p.Mode != "proxy" {
		rep.errorf(path+".auth", "local needs mode = proxy")
	}
}

// ScopePasswordsRead is the scope of the age of passwords for an external
// notification system (SPEC §31.9).
const ScopePasswordsRead = "passwords:read"

// ScopeInactivityRead is the scope of the lock for inactivity for an
// external notification system (SPEC §34.3).
const ScopeInactivityRead = "inactivity:read"

// Values of [vault.policy] breached_on_sign_in (SPEC §31.9).
const (
	BreachedOnSignInWarn       = "warn"
	BreachedOnSignInMustChange = "must_change"
	BreachedOnSignInOff        = "off"
)

// Values of profile.<name>.password and app_password (SPEC §31.2).
const (
	PasswordMain          = "main"
	PasswordPerProfile    = "per_profile"
	PasswordMainOrProfile = "main_or_per_profile" //nolint:gosec // G101: a value of profile.<name>.password, no credential
	AppPasswordGenerated  = "generated"
	AppPasswordOwn        = "own"
)

// validateProfilePassword checks password and app_password (SPEC §31.2):
// a password of the application needs auth = local, and the transition
// period, which concerns the own password, makes no sense where the own
// password is refused.
func validateProfilePassword(path string, p *Profile, c *Config, rep *Report) {
	oneOf(rep, path+".app_password", p.AppPassword, AppPasswordGenerated, AppPasswordOwn)
	if p.AppPasswordMaxAge.D() != 0 {
		checkMaxAge(rep, path+".app_password_max_age", p.AppPasswordMaxAge)
		if p.Password != PasswordPerProfile && p.Password != PasswordMainOrProfile {
			rep.errorf(path+".app_password_max_age", "needs password = per_profile or main_or_per_profile")
		} else {
			rep.warnf(path+".app_password_max_age", nistAge)
		}
	}
	if !oneOf(rep, path+".password", p.Password, PasswordMain, PasswordPerProfile, PasswordMainOrProfile) || p.Password == PasswordMain {
		return
	}
	if p.Auth != "local" {
		rep.errorf(path+".password", "%s needs auth = local (server.mode = vault or standalone)", p.Password)
	}
	if p.Password == PasswordPerProfile && p.TransitionUntil != "" && (c == nil || !c.Web.Portal.DirectoryPassword()) {
		rep.errorf(path+".transition_until", "the transition period concerns the Insigno password, which password = per_profile refuses; it applies there only with web.portal.password = directory")
	}
}

// MaxTOTPReuseWindow bounds profile.<name>.totp_reuse_window.
const MaxTOTPReuseWindow = 24 * time.Hour

// DirectoryCode reports whether the profile asks for a second factor
// besides the password of the directory: a 2FA code before it (SPEC
// §35.1), or an approval of the person after it (SPEC §36.1), who confirms
// on the user page with 2FA connected.
func (p *Profile) DirectoryCode() bool {
	return p.AsksSecondFactor() && p.Auth != "local"
}

// DirectoryCodes reports whether people connect 2FA for the passwords of
// the directory: a store and at least one profile with DirectoryCode. In
// server.mode = proxy the user page exists for them alone (SPEC §35.5).
func (c *Config) DirectoryCodes() bool {
	if !c.Store.Enabled() {
		return false
	}
	for _, p := range c.Profiles {
		if p != nil && p.DirectoryCode() {
			return true
		}
	}
	return false
}

// validateDirectoryCode checks the second_factor of a profile whose
// passwords the directory checks (SPEC §35.1, §36.1).
func validateDirectoryCode(path string, p *Profile, c *Config, rep *Report) {
	v := p.SecondFactor
	if p.Mode != "" && p.Mode != "proxy" {
		rep.errorf(path+".second_factor", "%s needs mode = proxy", v)
		return
	}
	if p.Cache.Mode != "replica" {
		rep.errorf(path+".second_factor", "%s with auth = upstream needs a copy of the directory: add cache.mode = \"replica\" to this profile", v)
	}
	if p.TOTPReuseWindow.D() != 0 {
		rep.errorf(path+".totp_reuse_window", "must be 0s with auth = upstream: nothing derived from a password of the directory is kept, so a repeated sign-in needs a fresh code")
	}
	if c == nil {
		return
	}
	if !c.Store.Enabled() {
		rep.errorf(path+".second_factor", "%s needs [store]: the 2FA of people is kept there", v)
	}
	hint := "give such an application a profile without second_factor"
	if c.Server.Mode == "vault" {
		hint += " or a password of the application (auth = local with password = per_profile)"
	}
	if p.Ahead() {
		rep.warnf(path+".second_factor", "an application that signs in again with a saved password (a mail client, a synchronization) is refused while the person has not opened sign-in to it: %s", hint)
		return
	}
	if TakesApproval(v) {
		rep.warnf(path+".second_factor", "an application that signs in again with a saved password (a mail client, a synchronization) asks the person every time, except within 30 seconds of an approval: %s", hint)
		return
	}
	rep.warnf(path+".second_factor", "an application that signs in again with a saved password (a mail client, a synchronization) does not work with a 2FA code, which is good for one sign-in: %s", hint)
}

// validateDirectoryCodes checks what the profiles with DirectoryCode need
// together: a user page to connect 2FA on (SPEC §35.5), and people told
// about the data ALDAP keeps before they connect it (SPEC §27.2).
func (v Validator) validateDirectoryCodes(c *Config, rep *Report) {
	page := c.Web.Portal.DirectoryPassword()
	if page {
		validateDirectoryPage(c, rep)
	}
	if !page && !c.DirectoryCodes() {
		if c.Web.Portal.SelfEnrollUntil != "" {
			rep.errorf(KeySelfEnrollUntil, "needs a profile with auth = upstream and second_factor = totp, approve or totp_or_approve, or web.portal.password = directory")
		}
		return
	}
	if c.Web.Portal.SelfEnrollOpen(v.Now()) {
		rep.warnf(KeySelfEnrollUntil, "until %s whoever knows a password of the directory connects an app to an account without 2FA from self_enroll_cidrs: keep the window short and the networks narrow", c.Web.Portal.SelfEnrollUntil)
		if !channelGets(c.Notify.Channels, "totp_self_enrolled", "medium") {
			rep.warnf("notify.channel", "no channel delivers totp_self_enrolled: administrators learn about the apps people connect themselves only from the event log")
		}
	}
	if !c.DirectoryCodes() {
		return // people of vault mode connected 2FA before as well
	}
	if !c.portalServed() {
		rep.errorf("web.client", "a second_factor with auth = upstream needs a [[web.client]] with role = \"portal\": people connect 2FA on the user page")
	}
	rep.warnf("privacy", "Insigno keeps the 2FA of the people who connect it: before you ask them to, tell them how their data are processed and publish the notice in the admin panel")
}

// portalServed reports a web container of the user page.
func (c *Config) portalServed() bool {
	return slices.ContainsFunc(c.Web.Clients, func(cl WebClient) bool { return cl.Role == WebRolePortal })
}

// validateDirectoryPage checks web.portal.password = directory (SPEC
// §35.7) with the whole configuration.
func validateDirectoryPage(c *Config, rep *Report) {
	if c.Server.Mode != "vault" {
		rep.errorf(KeyPortalPassword, "directory needs server.mode = vault: only there people have both an Insigno password and the password of the directory")
		return
	}
	if !c.portalServed() {
		rep.warnf(KeyPortalPassword, "directory has no effect without a [[web.client]] with role = \"portal\"")
	}
	rep.warnf(KeyPortalPassword, "whoever knows the directory password of a person without an Insigno password and has the 2FA of that person creates a password for an application on the user page")
}

// KeyPortalPassword is the key of the password the user page takes.
const KeyPortalPassword = "web.portal.password"

// Values of web.portal.password (SPEC §35.7).
const (
	// PortalPasswordAldap: the own ALDAP password opens the user page.
	PortalPasswordAldap = "aldap"
	// PortalPasswordDirectory: a person without one signs in with the
	// password of the directory and a 2FA code.
	PortalPasswordDirectory = "directory"
)

// Defaults of the look of the user page (SPEC §40.3).
const (
	PortalStyleDefault      = "plain"
	PortalColorDefault      = "blue"
	PortalBackgroundDefault = "soft"
)

// PortalStyles, PortalColors and PortalBackgrounds are the values of
// web.portal.style, web.portal.color and web.portal.background (SPEC §40.3) in the order the console offers
// them; docs/portal-look.md describes each. The background has an effect
// with the style plain only; with glass it is kept and not reported.
var (
	PortalStyles      = []string{PortalStyleDefault, "glass"}
	PortalColors      = []string{PortalColorDefault, "pine", "grass", "graphite", "ocean", "violet", "plum", "copper", "amber", "olive", "night", "azure", "coffee"}
	PortalBackgrounds = []string{PortalBackgroundDefault, "dawn", "halo", "aurora", "sunset", "diagonal", "pearl", "deep", "flat"}
)

// PortalPasswordNames are the values of web.portal.directory_password_name
// (SPEC §40.4) in the order the console offers them; the texts of each are
// in the translation catalogs. The first is the default for every
// directory.
var PortalPasswordNames = []string{PortalPasswordNameDefault, "computer", "mail", "computer_mail", "remote_desktop", "vpn", "wifi"}

// PortalPasswordNameDefault is the default of
// web.portal.directory_password_name.
const PortalPasswordNameDefault = "work"

// Values of web.portal.username_hint (SPEC §40.5).
const (
	UsernameHintComputer = "computer"
	UsernameHintSupport  = "support"
	UsernameHintApps     = "apps"
	UsernameHintNone     = "none"
	UsernameHintCustom   = "custom"
)

// PortalUsernameHints are the values of web.portal.username_hint in the
// order the console offers them.
var PortalUsernameHints = []string{UsernameHintComputer, UsernameHintSupport, UsernameHintApps, UsernameHintNone, UsernameHintCustom}

// KeyUsernameHintText is the key of the own hint under the user name.
const KeyUsernameHintText = "web.portal.username_hint_text"

// PortalUsernameHint is the hint the file sets under the user name of the
// user page: without the key by the kind of the directory. People of a
// domain know the name of their computer; of any other directory only IT
// support can say which name it is.
func (c *Config) PortalUsernameHint() string {
	if h := c.Web.Portal.UsernameHint; h != "" {
		return h
	}
	for _, u := range c.Upstreams {
		if u.Kind != "ad" {
			return UsernameHintSupport
		}
	}
	if len(c.Upstreams) == 0 {
		return UsernameHintSupport
	}
	return UsernameHintComputer
}

// CheckUsernameHintText reports why s cannot be the own hint under the user
// name: empty, longer than a line of the page or with control characters.
func CheckUsernameHintText(s string) error {
	if strings.TrimSpace(s) == "" {
		return errors.New("must not be empty with username_hint = custom")
	}
	if msg := PageText(s, WebMaxUsernameHint, false); msg != "" {
		return errors.New(msg)
	}
	return nil
}

// validateUsernameHint checks the hint under the user name with its text:
// the text belongs to custom, and custom needs both languages.
func (p *WebPortal) validateUsernameHint(path string, rep *Report) {
	if p.UsernameHint != "" {
		oneOf(rep, path+".username_hint", p.UsernameHint, PortalUsernameHints...)
	}
	for _, t := range []struct{ lang, text string }{{"uk", p.UsernameHintText.UK}, {"en", p.UsernameHintText.EN}} {
		key := path + ".username_hint_text." + t.lang
		if p.UsernameHint != UsernameHintCustom {
			if t.text != "" {
				rep.errorf(key, "needs username_hint = custom")
			}
			continue
		}
		if err := CheckUsernameHintText(t.text); err != nil {
			rep.errorf(key, "%s", err)
		}
	}
}

// DirectoryPassword reports password = directory in the file; the value
// kept in the store may differ (vault.Page).
func (p *WebPortal) DirectoryPassword() bool { return p.Password == PortalPasswordDirectory }

// KeySelfEnrollUntil is the key of the warning about an open window in
// which people connect 2FA themselves: it holds while the window is open.
const KeySelfEnrollUntil = "web.portal.self_enroll_until"

// channelGets reports whether a notification channel delivers an event of
// a level.
func channelGets(channels []Channel, event, level string) bool {
	rank := map[string]int{"low": 0, "medium": 1, "high": 2}
	for i := range channels {
		if slices.Contains(channels[i].Events, event) && rank[channels[i].MinLevel] <= rank[level] {
			return true
		}
	}
	return false
}

// validateProfileSecondFactor checks second_factor, totp_reuse_window and
// transition_until (SPEC §18.2, §19.3, §35.1).
func validateProfileSecondFactor(path string, p *Profile, c *Config, rep *Report) {
	if oneOf(rep, path+".second_factor", p.SecondFactor, SecondFactors...) && p.DirectoryCode() {
		validateDirectoryCode(path, p, c, rep)
	}
	validateProfileApproval(path, p, rep)
	switch w := p.TOTPReuseWindow.D(); {
	case w < 0 || w > MaxTOTPReuseWindow:
		rep.errorf(path+".totp_reuse_window", "must be between 0s and %s", MaxTOTPReuseWindow)
	case w > 0 && !TakesCode(p.SecondFactor):
		rep.errorf(path+".totp_reuse_window", "needs second_factor = totp or totp_or_approve")
	}
	if p.TransitionUntil == "" {
		return
	}
	if _, err := time.Parse(time.RFC3339, p.TransitionUntil); err != nil {
		rep.errorf(path+".transition_until", "must be an RFC 3339 time, e.g. 2027-03-01T00:00:00Z")
	}
	if p.Auth != "local" {
		rep.errorf(path+".transition_until", "needs auth = local")
	}
	if p.AsksSecondFactor() && (c == nil || !c.Web.Portal.DirectoryPassword()) {
		rep.warnf(path+".transition_until", "with second_factor = %s an account without an Insigno password is refused in the transition period too: a bind without a second factor is never accepted", p.SecondFactor)
	}
}

// validateProfileApproval checks how the person confirms the sign-ins of a
// profile (SPEC §36.1, §36.5).
func validateProfileApproval(path string, p *Profile, rep *Report) {
	switch t := p.ApproveTimeout.D(); {
	case t == 0:
	case !p.Approval():
		rep.errorf(path+".approve_timeout", "needs second_factor = approve or totp_or_approve")
	case p.Ahead():
		rep.errorf(path+".approve_timeout", "nothing waits with approve_mode = ahead: remove approve_timeout, or set approve_ahead")
	case t < MinApproveTimeout || t > MaxApproveTimeout:
		rep.errorf(path+".approve_timeout", "must be between %s and %s, or 0s for approve.timeout", MinApproveTimeout, MaxApproveTimeout)
	}
	if oneOf(rep, path+".approve_mode", p.ApproveMode, ApproveAfter, ApproveAhead) && p.ApproveMode == ApproveAhead && !p.Approval() {
		rep.errorf(path+".approve_mode", "ahead needs second_factor = approve or totp_or_approve")
	}
	if t := p.ApproveAhead.D(); t < MinApproveAhead || t > MaxApproveAhead {
		rep.errorf(path+".approve_ahead", "must be between %s and %s", MinApproveAhead, MaxApproveAhead)
	}
}

// Transition returns the configured end of the transition period (the
// zero time: none). The value was checked by the validator.
func (p *Profile) Transition() time.Time {
	t, err := time.Parse(time.RFC3339, p.TransitionUntil)
	if err != nil {
		return time.Time{}
	}
	return t
}

// Bounds of [vault] (SPEC §18.3-§18.5); internal/vault enforces the same.
const (
	VaultMinMemory      = 19 << 20
	VaultMaxMemory      = 1 << 30
	VaultMaxBreached    = 256 << 20
	VaultMinLinkTTL     = 5 * time.Minute
	VaultMaxLinkTTL     = 72 * time.Hour
	vaultRecommendedMin = 15
)

// Validate checks the section on its own (the requirement of a breached
// list in vault mode is checked with the whole configuration).
func (v *Vault) Validate() error {
	return sectionError(func(p string, r *Report) {
		Validator{}.withDefaults().validateVault(p, &Config{Server: Server{Mode: "proxy"}, Vault: *v}, r)
	}, "vault")
}

// Validate checks the section on its own.
func (h *VaultHash) Validate() error { return sectionError(h.validate, "vault.hash") }

func (h *VaultHash) validate(path string, rep *Report) {
	if h.Memory < VaultMinMemory || h.Memory > VaultMaxMemory {
		rep.errorf(path+".memory", "must be between 19MiB and 1GiB")
	} else if h.Memory%1024 != 0 {
		rep.errorf(path+".memory", "must be a whole number of KiB")
	}
	if h.Time < 2 || h.Time > 16 {
		rep.errorf(path+".time", "must be between 2 and 16")
	}
	if h.Threads < 1 || h.Threads > 16 {
		rep.errorf(path+".threads", "must be between 1 and 16")
	}
	if h.MaxParallel < 1 || h.MaxParallel > 64 {
		rep.errorf(path+".max_parallel", "must be between 1 and 64")
	}
}

// Validate checks the section on its own.
func (l *VaultLink) Validate() error { return sectionError(l.validate, "vault.link") }

func (l *VaultLink) validate(path string, rep *Report) {
	if t := l.TTL.D(); t < VaultMinLinkTTL || t > VaultMaxLinkTTL {
		rep.errorf(path+".ttl", "must be between %s and %s", VaultMinLinkTTL, VaultMaxLinkTTL)
	}
	if l.MaxAttempts < 1 || l.MaxAttempts > 20 {
		rep.errorf(path+".max_attempts", "must be between 1 and 20")
	}
}

// Bounds of [vault.generator] (SPEC §18.6).
const (
	GeneratorWords    = "words"
	GeneratorChars    = "chars"
	GeneratorMinWords = 3
	GeneratorMaxWords = 8
	GeneratorMinChars = 8
	GeneratorMaxChars = 128
)

// Validate checks the section on its own.
func (g *VaultGenerator) Validate() error { return sectionError(g.validate, "vault.generator") }

func (g *VaultGenerator) validate(path string, rep *Report) {
	oneOf(rep, path+".kind", g.Kind, GeneratorWords, GeneratorChars)
	if g.Words < GeneratorMinWords || g.Words > GeneratorMaxWords {
		rep.errorf(path+".words", "must be between %d and %d", GeneratorMinWords, GeneratorMaxWords)
	}
	if g.Length < GeneratorMinChars || g.Length > GeneratorMaxChars {
		rep.errorf(path+".length", "must be between %d and %d", GeneratorMinChars, GeneratorMaxChars)
	}
}

// Validate checks the section on its own (see Vault.Validate).
func (p *VaultPolicy) Validate() error {
	return sectionError(func(path string, r *Report) {
		Validator{}.withDefaults().validateVaultPolicy(path, p, false, r)
	}, "vault.policy")
}

// validateVault checks [vault] (SPEC §18.3-§18.5).
func (v Validator) validateVault(path string, c *Config, rep *Report) {
	c.Vault.Hash.validate(path+".hash", rep)
	own := c.Server.Mode == "vault" || c.Server.Mode == "standalone"
	v.validateVaultPolicy(path+".policy", &c.Vault.Policy, own, rep)
	if !own {
		inactiveOutsideVault(path+".policy", &c.Vault.Policy, rep)
	}
	for _, a := range []struct {
		key string
		d   Duration
	}{{"max_age", c.Vault.Policy.MaxAge}, {"console_max_age", c.Vault.Policy.ConsoleMaxAge}} {
		switch {
		case a.d.D() == 0:
		case !own:
			rep.errorf(path+".policy."+a.key, "needs server.mode = vault or standalone")
		default:
			rep.warnf(path+".policy."+a.key, nistAge)
		}
	}
	c.Vault.Link.validate(path+".link", rep)
	c.Vault.Generator.validate(path+".generator", rep)
	v.validateNTHash(path+".nt_hash", c, rep)
}

// validateNTHash checks [vault.nt_hash] (SPEC §26.5): only in vault and
// standalone, a group with enabled; enabled is always warned about while
// nothing reads the hashes.
func (v Validator) validateNTHash(path string, c *Config, rep *Report) {
	n := c.Vault.NTHash
	if n == (VaultNTHash{}) {
		return
	}
	if c.Server.Mode != "vault" && c.Server.Mode != "standalone" {
		rep.errorf(path, "needs server.mode = vault or standalone")
		return
	}
	if n.Enabled && n.Group == "" {
		rep.errorf(path+".group", "required with enabled = true")
	}
	v.checkDN(rep, path+".group", n.Group)
	if g, err := ldapfilter.ParseDN(n.Group); n.Enabled && err == nil {
		switch c.Server.Mode {
		case "vault":
			if n.UpstreamName(c) == "" {
				rep.errorf(path+".group", "must lie under the base_dn of exactly one upstream")
			}
		case "standalone":
			if base, err := ldapfilter.ParseDN(c.Directory.Local.BaseDN); err == nil && !g.IsUnder(base) {
				rep.errorf(path+".group", "must lie under directory.local.base_dn")
			}
		}
	}
	if n.Enabled {
		rep.warnf(path+".enabled", "NT hashes are kept but nothing reads them yet; each is equivalent to the password of its account")
	}
}

// validateVaultPolicy checks [vault.policy]; in vault mode either a
// breached list or its explicit refusal is required.
func (v Validator) validateVaultPolicy(path string, p *VaultPolicy, vault bool, rep *Report) {
	switch {
	case p.MinLength < 8 || p.MinLength > 128:
		rep.errorf(path+".min_length", "must be between 8 and 128")
	case p.MinLength < vaultRecommendedMin && vault:
		rep.warnf(path+".min_length", "%d is below the recommended %d", p.MinLength, vaultRecommendedMin)
	}
	if p.MaxLength < p.MinLength || p.MaxLength > 1024 {
		rep.errorf(path+".max_length", "must be between min_length and 1024")
	}
	if p.History < 0 || p.History > 24 {
		rep.errorf(path+".history", "must be between 0 and 24")
	}
	if !p.DenyOrgWords && vault {
		rep.warnf(path+".deny_org_words", "false: a new password may contain the name of the organization, its domain or the name of an application")
	}
	ValidateDenyWords(path, p.DenyWords, rep)
	oneOf(rep, path+".breached_check", p.BreachedCheck, "", "off")
	oneOf(rep, path+".breached_on_sign_in", p.BreachedOnSignIn, BreachedOnSignInWarn, BreachedOnSignInMustChange, BreachedOnSignInOff)
	lists := p.BreachedFile != "" || len(p.BreachedURLs) > 0
	switch {
	case lists && p.BreachedCheck == "off":
		rep.errorf(path+".breached_check", "set either breached_file or breached_urls, or breached_check = \"off\", not both")
	case !lists && p.BreachedCheck != "off" && vault:
		rep.errorf(path+".breached_file", "required for server.mode = vault and standalone: set a list of breached passwords (breached_file or breached_urls) or breached_check = \"off\"")
	case p.BreachedCheck == "off" && vault:
		rep.warnf(path+".breached_check", "off: new passwords are not compared with a list of breached ones")
	}
	if p.BreachedFile != "" {
		v.validateBreachedFile(path+".breached_file", p.BreachedFile, rep)
	}
	ValidateBreachedURLs(path, p, rep)
	ValidatePasswordAge(path, p, rep)
	validateInactivePolicy(path, p, rep)
}

// Bounds of the age of passwords (SPEC §31.9).
const (
	VaultMinMaxAge        = 24 * time.Hour
	VaultMaxMaxAge        = 87600 * time.Hour
	VaultMinExpireWarning = 24 * time.Hour
	VaultMaxExpireWarning = 2160 * time.Hour
)

// ValidatePasswordAge checks max_age, console_max_age and expire_warning,
// also for the values the console keeps.
func ValidatePasswordAge(path string, p *VaultPolicy, rep *Report) {
	checkMaxAge(rep, path+".max_age", p.MaxAge)
	checkMaxAge(rep, path+".console_max_age", p.ConsoleMaxAge)
	if w := p.ExpireWarning.D(); w < VaultMinExpireWarning || w > VaultMaxExpireWarning {
		rep.errorf(path+".expire_warning", "must be between 24h and 2160h")
	}
}

// checkMaxAge checks one limit of the age: 0s (none) or 24h-87600h.
func checkMaxAge(rep *Report, path string, d Duration) {
	if a := d.D(); a != 0 && (a < VaultMinMaxAge || a > VaultMaxMaxAge) {
		rep.errorf(path, "must be 0s (no limit) or between 24h and 87600h")
	}
}

// nistAge is the warning about a limit of the age of passwords.
const nistAge = "a password age limit is on: NIST SP 800-63B-4 asks not to require periodic changes, only a change on evidence of compromise"

// Limits of the lists of breached passwords by link (SPEC §31.8).
const (
	VaultMaxBreachedURLs   = 16
	vaultMaxBreachedURLLen = 2048
	VaultMinBreachedEvery  = time.Hour
	VaultMaxBreachedEvery  = 8760 * time.Hour
)

// ValidateBreachedURLs checks breached_urls and the keys that go with
// them, also for the values the console keeps. A message names a link by
// its position only: a link may carry a token (SPEC §31.8).
func ValidateBreachedURLs(path string, p *VaultPolicy, rep *Report) {
	if len(p.BreachedURLs) > VaultMaxBreachedURLs {
		rep.errorf(path+".breached_urls", "at most %d links", VaultMaxBreachedURLs)
	}
	for i, raw := range p.BreachedURLs {
		if err := CheckBreachedURL(raw, p.BreachedAllowPrivate); err != nil {
			rep.errorf(fmt.Sprintf("%s.breached_urls[%d]", path, i), "%v", err)
		}
		for j := range i {
			if p.BreachedURLs[j] == raw {
				rep.errorf(fmt.Sprintf("%s.breached_urls[%d]", path, i), "repeats breached_urls[%d]", j)
				break
			}
		}
	}
	if r := p.BreachedRefresh.D(); r < VaultMinBreachedEvery || r > VaultMaxBreachedEvery {
		rep.errorf(path+".breached_refresh", "must be between 1h and 8760h")
	}
	if p.BreachedMaxEntries < 0 {
		rep.errorf(path+".breached_max_entries", "must be 0 (every entry) or more")
	}
	if p.BreachedCAFile != "" && !filepath.IsAbs(p.BreachedCAFile) {
		rep.errorf(path+".breached_ca_file", "must be an absolute path")
	}
	if p.BreachedAllowPrivate {
		rep.warnf(path+".breached_allow_private", "true: breached_urls may reach internal addresses of the network")
	}
}

// CheckBreachedURL checks one link of breached_urls: https only, with a
// host, no fragment; an address of the internal network written in the
// link is refused unless allowPrivate. The error never quotes the link.
func CheckBreachedURL(raw string, allowPrivate bool) error {
	if len(raw) > vaultMaxBreachedURLLen {
		return fmt.Errorf("a link is at most %d characters", vaultMaxBreachedURLLen)
	}
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return errors.New("is not a link")
	case u.Scheme != "https":
		return errors.New("must start with https://")
	case u.Hostname() == "":
		return errors.New("has no host")
	case u.Fragment != "" || strings.Contains(raw, "#"):
		return errors.New("must not have a part after #")
	}
	if a, err := netip.ParseAddr(u.Hostname()); err == nil && !allowPrivate && netguard.Internal(a) {
		return errors.New("names an address of the internal network (allowed only with breached_allow_private = true)")
	}
	return nil
}

// validateBreachedFile checks the list of breached passwords. The file
// may be mounted only at run time: the offline check warns, the start
// refuses (the list is read again there).
func (v Validator) validateBreachedFile(path, file string, rep *Report) {
	if !filepath.IsAbs(file) {
		rep.errorf(path, "must be an absolute path")
		return
	}
	problem := ""
	switch st, err := v.Stat(file); {
	case err != nil:
		problem = err.Error()
	case !st.Mode().IsRegular():
		problem = "is not a regular file"
	case st.Size() > VaultMaxBreached:
		rep.errorf(path, "is larger than 256MiB")
	}
	switch {
	case problem == "":
	case v.StrictFiles:
		rep.errorf(path, "%s", problem)
	default:
		rep.warnf(path, "%s (verified again at start)", problem)
	}
}

// Validate checks the section on its own.
func (s *Store) Validate() error {
	cp := *s
	if cp.Backup == (StoreBackup{}) {
		cp.Backup = Default().Store.Backup // the section without [store.backup]
	}
	return sectionError(func(p string, r *Report) {
		Validator{}.withDefaults().validateStore(p, &Config{Server: Server{Mode: "proxy"}, Store: cp}, r)
	}, "store")
}

// validateStore checks [store] (SPEC §15.1, §16): vault needs a store; a
// store needs half1_file and exactly one source of the second half.
func (v Validator) validateStore(path string, c *Config, rep *Report) {
	s := &c.Store
	k := &s.Key
	if !s.Enabled() {
		if c.Server.Mode == "vault" || c.Server.Mode == "standalone" {
			rep.errorf(path+".dir", "required for server.mode = %s", c.Server.Mode)
		} else if k.Half1File != "" || k.Half2File != "" || k.Keyholder.Enabled() {
			rep.errorf(path+".dir", "required when [store.key] is set")
		}
		if s.Backup.Enabled() {
			rep.errorf(path+".backup.dir", "needs a store: set [store] dir")
		}
		return
	}
	if !filepath.IsAbs(s.Dir) {
		rep.errorf(path+".dir", "must be an absolute path")
	}
	validateStoreBackup(path+".backup", c, rep)
	kp := path + ".key"
	if k.Half1File == "" {
		rep.errorf(kp+".half1_file", "required: the first key half is a secret file")
	} else {
		v.checkSecret(rep, kp+".half1", secret.Source{File: k.Half1File}, true)
	}
	switch {
	case k.Half2File != "" && k.Keyholder.Enabled():
		rep.errorf(kp+".half2_file", "set either half2_file or [store.key.keyholder], not both")
	case k.Half2File == "" && !k.Keyholder.Enabled():
		rep.errorf(kp+".half2_file", "required: set half2_file or [store.key.keyholder]")
	case k.Half2File != "":
		v.checkSecret(rep, kp+".half2", secret.Source{File: k.Half2File}, true)
		if k.Half2File == k.Half1File {
			rep.errorf(kp+".half2_file", "must differ from half1_file")
		}
	default:
		v.validateKeyholder(kp+".keyholder", &k.Keyholder, rep)
	}
}

// minBackupEvery is the shortest interval of scheduled copies.
const minBackupEvery = Duration(time.Hour)

// validateStoreBackup checks [store.backup] (SPEC §16.1): an absolute
// directory of its own, every of at least an hour, keep 1-365; standalone
// without copies warns, the store holding the whole directory.
func validateStoreBackup(path string, c *Config, rep *Report) {
	b := &c.Store.Backup
	if b.Every < minBackupEvery {
		rep.errorf(path+".every", "must be at least %s", minBackupEvery)
	}
	if b.Keep < 1 || b.Keep > 365 {
		rep.errorf(path+".keep", "must be between 1 and 365")
	}
	if !b.Enabled() {
		if c.Server.Mode == "standalone" {
			rep.warnf(path+".dir", "empty: no scheduled copies of the store, which holds the whole directory; set a directory of its own, mounted from another disk")
		}
		return
	}
	if !filepath.IsAbs(b.Dir) {
		rep.errorf(path+".dir", "must be an absolute path")
		return
	}
	dir, store := filepath.Clean(b.Dir), filepath.Clean(c.Store.Dir)
	if dir == store || strings.HasPrefix(dir, store+string(filepath.Separator)) || strings.HasPrefix(store, dir+string(filepath.Separator)) {
		rep.errorf(path+".dir", "must be its own directory, outside the store directory %s", c.Store.Dir)
	}
}

// keyholderIDPattern is the slot identifier accepted by Keyholder.
var keyholderIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{4,64}$`)

// keyholderPathPattern is the request path accepted by Keyholder.
var keyholderPathPattern = regexp.MustCompile(`^/[A-Za-z0-9_.~-]{0,127}(/[A-Za-z0-9_.~-]{1,127}){0,7}$`)

// keyholderMaxTimeout bounds one Keyholder request.
const keyholderMaxTimeout = Duration(time.Minute)

func (v Validator) validateKeyholder(path string, k *Keyholder, rep *Report) {
	if err := CheckKeyholderURL(k.URL); err != nil {
		rep.errorf(path+".url", "%v", err)
	}
	if !keyholderIDPattern.MatchString(k.ID) {
		rep.errorf(path+".id", "4-64 letters, digits, - or _ required")
	}
	v.checkSecret(rep, path+".key", k.KeySource(), true)
	if _, err := ParseFingerprint(k.Fingerprint); err != nil {
		rep.errorf(path+".fingerprint", "%v", err)
	}
	positive(rep, path+".timeout", k.Timeout)
	if k.Timeout > keyholderMaxTimeout {
		rep.errorf(path+".timeout", "must not exceed %s", keyholderMaxTimeout)
	}
}

// CheckKeyholderURL checks a Keyholder address: https, a host, a path of
// letters, digits and - _ . ~ /, no user, query or fragment.
func CheckKeyholderURL(raw string) error {
	if raw == "" {
		return errors.New("required")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.ForceQuery {
		return errors.New("must be https://host[:port]/path without user, query or fragment")
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return errors.New("port must be 1-65535")
		}
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if !keyholderPathPattern.MatchString(path) {
		return errors.New("path must start with / and use letters, digits and - _ . ~ /")
	}
	return nil
}

// ParseFingerprint reads a SHA-256 certificate fingerprint: 64 hex digits,
// colons and blanks ignored, any case.
func ParseFingerprint(s string) ([32]byte, error) {
	var out [32]byte
	clean := strings.Map(func(r rune) rune {
		if r == ':' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, s)
	if len(clean) != 64 {
		return out, errors.New("must be 64 hex digits (SHA-256), colons allowed")
	}
	if _, err := hex.Decode(out[:], []byte(clean)); err != nil {
		return out, errors.New("must be 64 hex digits (SHA-256), colons allowed")
	}
	return out, nil
}

// Validate checks the section on its own.
func (d *Directory) Validate() error { return sectionError(d.validate, "directory") }

// validate checks [directory] (SPEC §17.3).
func (d *Directory) validate(path string, rep *Report) {
	if d.GuardPercent < 0 || d.GuardPercent > 100 {
		rep.errorf(path+".guard_percent", "must be between 0 and 100")
	}
	if d.GuardMinUsers < 0 {
		rep.errorf(path+".guard_min_users", "must not be negative")
	}
	d.Local.validate(path+".local", rep)
	d.Posix.validate(path+".posix", rep)
}

// Validate checks the section on its own (the mode is checked with the
// whole configuration).
func (p *Privacy) Validate() error { return sectionError(p.validate, "privacy") }

// PrivacyRange is a key of [privacy] that holds a number and its bounds.
type PrivacyRange struct {
	Key      string
	Min, Max int
}

// PrivacyRanges are the bounds of the numbers of [privacy] (SPEC §27.5),
// shared with the values an administrator keeps in the store.
var PrivacyRanges = []PrivacyRange{
	{"grace_days", 7, 90}, {"anonymise_after_days", 90, 3650}, {"copy_available_days", 1, 30},
	{"breach_log_days", 365, 3650}, {"postpone_max_days", 1, 90}, {"mass_guard", 1, 1000},
	{"change_notice_days", 1, 90}, {"signin_history_days", 0, 365}, {"change_values_days", 0, 3650},
}

// Bounds of the texts of [privacy] in characters.
const (
	MaxControllerName = 128
	// MaxControllerAddress bounds privacy.controller_address.
	MaxControllerAddress = 256
	MaxPrivacyContact    = 256
)

// Number returns the value of a number key of PrivacyRanges.
func (p *Privacy) Number(key string) int {
	switch key {
	case "grace_days":
		return p.GraceDays
	case "anonymise_after_days":
		return p.AnonymiseAfterDays
	case "copy_available_days":
		return p.CopyAvailableDays
	case "breach_log_days":
		return p.BreachLogDays
	case "postpone_max_days":
		return p.PostponeMaxDays
	case "mass_guard":
		return p.MassGuard
	case "change_notice_days":
		return p.ChangeNoticeDays
	case "signin_history_days":
		return p.SigninHistoryDays
	case "change_values_days":
		return p.ChangeValuesDays
	}
	return 0
}

// CheckPrivacyText reports why a text of [privacy] cannot be shown in the
// notice: too long, not UTF-8 or a control character.
func CheckPrivacyText(v string, limit int) error {
	switch {
	case !utf8.ValidString(v):
		return errors.New("must be valid UTF-8")
	case utf8.RuneCountInString(v) > limit:
		return fmt.Errorf("must be at most %d characters", limit)
	case hasControl(v):
		return errors.New("must not contain control characters")
	}
	return nil
}

// validate checks [privacy] (SPEC §27.5). The zero section is valid on its
// own: a loaded configuration always has the defaults.
func (p *Privacy) validate(path string, rep *Report) {
	if *p == (Privacy{}) {
		return
	}
	if err := CheckPrivacyText(p.ControllerName, MaxControllerName); err != nil {
		rep.errorf(path+".controller_name", "%v", err)
	}
	if err := CheckPrivacyText(p.ControllerAddress, MaxControllerAddress); err != nil {
		rep.errorf(path+".controller_address", "%v", err)
	}
	if err := CheckPrivacyText(p.Contact, MaxPrivacyContact); err != nil {
		rep.errorf(path+".contact", "%v", err)
	}
	for _, r := range PrivacyRanges {
		if v := p.Number(r.Key); v < r.Min || v > r.Max {
			rep.errorf(path+"."+r.Key, "must be between %d and %d", r.Min, r.Max)
		}
	}
	if err := p.CheckChangeValues(); err != nil {
		rep.errorf(path+".change_values_days", "%v", err)
	}
}

// CheckChangeValues refuses a log of values that would outlive the data
// of an account (SPEC §42.3).
func (p *Privacy) CheckChangeValues() error {
	if p.ChangeValuesDays > p.AnonymiseAfterDays {
		return fmt.Errorf("must be at most anonymise_after_days (%d)", p.AnonymiseAfterDays)
	}
	return nil
}

// Validate checks the section on its own (the mode is checked with the
// whole configuration).
func (p *DirectoryPosix) Validate() error { return sectionError(p.validate, "directory.posix") }

// posixIDMax is the largest uidNumber and gidNumber: a signed 32-bit id.
const posixIDMax = 1<<31 - 1

// validate checks [directory.posix] (SPEC §25.6). The zero section is
// valid on its own: a loaded configuration always has the defaults.
func (p *DirectoryPosix) validate(path string, rep *Report) {
	if *p == (DirectoryPosix{}) {
		return
	}
	for _, n := range []struct {
		key string
		v   int
	}{{"uid_min", p.UIDMin}, {"gid_min", p.GIDMin}} {
		if n.v < 1000 || n.v > posixIDMax {
			rep.errorf(path+"."+n.key, "must be between 1000 and %d: lower numbers belong to the system accounts of a server", posixIDMax)
		}
	}
	if p.PrimaryGroup == "" || len(p.PrimaryGroup) > 64 || strings.ContainsAny(p.PrimaryGroup, ",+\"\\<>;=#") || hasControl(p.PrimaryGroup) {
		rep.errorf(path+".primary_group", "must be the name of a group of the own directory (1-64 characters)")
	}
	if err := posixPath(p.Home); err != "" {
		rep.errorf(path+".home", "%s", err)
	} else if !strings.Contains(p.Home, "{uid}") || strings.Count(p.Home, "{") != strings.Count(p.Home, "{uid}") || strings.Count(p.Home, "}") != strings.Count(p.Home, "{uid}") {
		rep.errorf(path+".home", "must contain {uid} and no other placeholder: users must not share a home directory")
	}
	if err := posixPath(p.Shell); err != "" {
		rep.errorf(path+".shell", "%s", err)
	}
}

// posixPath checks an absolute path of a Linux account: no spaces, no
// control characters, no "..", at most 255 bytes. It returns the problem.
func posixPath(v string) string {
	switch {
	case !strings.HasPrefix(v, "/"):
		return "must be an absolute path"
	case len(v) > 255:
		return "must be at most 255 bytes"
	case strings.ContainsAny(v, " \t:") || hasControl(v):
		return "must not contain spaces, colons or control characters"
	case slices.Contains(strings.Split(v, "/"), ".."):
		return `must not contain ".."`
	}
	return ""
}

func hasControl(v string) bool {
	return strings.IndexFunc(v, unicode.IsControl) >= 0
}

// Validate checks the section on its own (the mode is checked with the
// whole configuration).
func (l *DirectoryLocal) Validate() error { return sectionError(l.validate, "directory.local") }

func (l *DirectoryLocal) validate(path string, rep *Report) {
	// An empty member_of is refused where it is used (validateStandalone):
	// the zero section of [directory] stays valid on its own.
	if l.MemberOf != "" {
		oneOf(rep, path+".member_of", l.MemberOf, "nested", "direct")
	}
	if l.BaseDN == "" {
		return
	}
	if err := dnSyntax(l.BaseDN); err != nil {
		rep.errorf(path+".base_dn", "invalid DN: %v", err)
	}
}

// Bounds of [trusted_browsers] (SPEC §39.2).
const (
	MaxTrustedPerAccount = 20
	MinTrustedIdle       = 168 * time.Hour
	MaxTrustedIdle       = 8760 * time.Hour
)

// Validate checks the section on its own.
func (t *TrustedBrowsers) Validate() error { return sectionError(t.validate, "trusted_browsers") }

func (t *TrustedBrowsers) validate(path string, rep *Report) {
	for _, m := range []struct{ key, val string }{{"portal", t.Portal}, {"console", t.Console}} {
		if m.val == TrustedOn {
			rep.errorf(path+"."+m.key, "\"on\" is not supported by this version: use off or learn")
			continue
		}
		oneOf(rep, path+"."+m.key, m.val, TrustedOff, TrustedLearn)
	}
	if t.MaxPerAccount < 1 || t.MaxPerAccount > MaxTrustedPerAccount {
		rep.errorf(path+".max_per_account", "must be between 1 and %d", MaxTrustedPerAccount)
	}
	switch idle := time.Duration(t.Idle); {
	case idle < MinTrustedIdle || idle > MaxTrustedIdle:
		rep.errorf(path+".idle", "must be between %s and %s", MinTrustedIdle, MaxTrustedIdle)
	case idle%(24*time.Hour) != 0:
		rep.errorf(path+".idle", "must be whole days, a multiple of 24h")
	}
}

// MaxTOTPTolerance bounds totp.tolerance (SPEC §43.2).
const MaxTOTPTolerance = 1

// Validate checks the section on its own.
func (t *TOTP) Validate() error { return sectionError(t.validate, "totp") }

func (t *TOTP) validate(path string, rep *Report) {
	switch {
	case t.Tolerance < 0 || t.Tolerance > MaxTOTPTolerance:
		rep.errorf(path+".tolerance", "must be 0 or %d", MaxTOTPTolerance)
	case t.Tolerance > 0:
		rep.warnf(path+".tolerance", "%d: a 2FA code works for up to a minute and a half instead of 30 seconds; prefer 0 with exact clocks on the server and the phones", t.Tolerance)
	}
}

// Bounds of [approve] and of the approvals of a profile (SPEC §36.1,
// §36.2, §36.5).
const (
	MinApproveTimeout = 10 * time.Second
	MaxApproveTimeout = 5 * time.Minute
	MinApproveAhead   = 30 * time.Second
	MaxApproveAhead   = 15 * time.Minute
	MaxApproveLimit   = 100
	MinApprovePause   = time.Minute
	MaxApprovePause   = 24 * time.Hour
)

// Validate checks the section on its own.
func (a *Approve) Validate() error { return sectionError(a.validate, "approve") }

func (a *Approve) validate(path string, rep *Report) {
	if t := a.Timeout.D(); t < MinApproveTimeout || t > MaxApproveTimeout {
		rep.errorf(path+".timeout", "must be between %s and %s", MinApproveTimeout, MaxApproveTimeout)
	}
	if a.UnansweredLimit < 1 || a.UnansweredLimit > MaxApproveLimit {
		rep.errorf(path+".unanswered_limit", "must be between 1 and %d", MaxApproveLimit)
	}
	if a.DeniedLimit < 1 || a.DeniedLimit > MaxApproveLimit {
		rep.errorf(path+".denied_limit", "must be between 1 and %d", MaxApproveLimit)
	}
	if p := a.Pause.D(); p < MinApprovePause || p > MaxApprovePause {
		rep.errorf(path+".pause", "must be between %s and %s", MinApprovePause, MaxApprovePause)
	}
}

// ApproveTimeoutOf is how long a request of the profile waits.
func (c *Config) ApproveTimeoutOf(p *Profile) time.Duration {
	if p.ApproveTimeout > 0 {
		return p.ApproveTimeout.D()
	}
	return c.Approve.Timeout.D()
}

// Approvals reports whether a profile asks people to confirm sign-ins.
func (c *Config) Approvals() bool {
	for _, p := range c.Profiles {
		if p != nil && p.Approval() {
			return true
		}
	}
	return false
}

// validateApprovals checks what the profiles that ask people to confirm
// sign-ins need together (SPEC §36.1): a user page to confirm on, and a
// notification of a person who did not sign in.
func validateApprovals(c *Config, rep *Report) {
	if !c.Approvals() {
		return
	}
	if !c.portalServed() && !c.DirectoryCodes() { // else validateDirectoryCodes says it
		rep.errorf("web.client", "second_factor = approve or totp_or_approve needs a [[web.client]] with role = \"portal\": people confirm their sign-ins on the user page")
	}
	for _, ev := range []string{"approval_decided", "approval_paused"} {
		if !channelGets(c.Notify.Channels, ev, "high") {
			rep.warnf("notify.channel", "no channel delivers %s: administrators learn that a person did not sign in, or that requests stopped, only from the event log", ev)
		}
	}
}

// Validate checks the section on its own (the mode is checked with the
// whole configuration).
func (m *Migration) Validate() error {
	return sectionError(func(p string, r *Report) { Validator{}.withDefaults().validateMigration(p, m, r) }, "migration")
}

// migrationTargets are the fields an attribute of the server cannot be
// moved into: the import reads them itself.
var migrationTargets = []string{"objectclass", "userpassword", "member", "uniquemember", "memberuid", "unit", "groups", "entryuuid", "objectguid", "nsuniqueid"}

// validateMigration checks [migration] (SPEC §26.2, §26.3). Without url
// the section is unused and its keys must keep their defaults.
func (v Validator) validateMigration(path string, m *Migration, rep *Report) {
	if m.URL == "" {
		if !migrationUnset(m) {
			rep.errorf(path+".url", "required when any other key of [migration] is set")
		}
		return
	}
	if !migrationURL(m.URL) {
		rep.errorf(path+".url", "must be ldaps://host[:port], or ldap://host[:port] upgraded with StartTLS")
	}
	oneOf(rep, path+".kind", m.Kind, "ad", "generic")
	src := m.BindPasswordSource()
	if m.BindDN == "" && src.IsSet() {
		rep.errorf(path+".bind_dn", "required when bind_password is set")
	}
	v.checkDN(rep, path+".bind_dn", m.BindDN)
	v.checkSecret(rep, path+".bind_password", src, m.BindDN != "")
	if m.BaseDN == "" {
		rep.errorf(path+".base_dn", "required with url: the subtree that is moved")
	}
	v.checkDN(rep, path+".base_dn", m.BaseDN)
	v.checkFilter(rep, path+".user_filter", m.UserFilter)
	v.checkFilter(rep, path+".group_filter", m.GroupFilter)
	switch {
	case !m.KeepTree && m.TargetOU == "":
		rep.errorf(path+".target_ou", "required with keep_tree = false")
	case m.KeepTree && m.TargetOU != "":
		rep.errorf(path+".target_ou", "only with keep_tree = false")
	}
	v.checkDN(rep, path+".target_ou", m.TargetOU)
	validateMigrationMap(path, m.Map, rep)
	if m.CaptureUntil != "" {
		if _, err := time.Parse(time.RFC3339, m.CaptureUntil); err != nil {
			rep.errorf(path+".capture_until", "must be an RFC 3339 time, such as 2027-03-31T18:00:00Z")
		}
	}
}

// migrationURL reports a URL of one server: ldap or ldaps, a host, no
// path, user, query or fragment.
func migrationURL(s string) bool {
	pu, err := url.Parse(s)
	return err == nil && pu.Host != "" && (pu.Scheme == "ldap" || pu.Scheme == "ldaps") && (pu.Path == "" || pu.Path == "/") &&
		pu.User == nil && pu.RawQuery == "" && pu.Fragment == ""
}

// validateMigrationMap checks [migration.map]: attribute names, and no
// attribute the import moves itself on either side.
func validateMigrationMap(path string, m map[string]string, rep *Report) {
	for _, k := range sortedKeys(m) {
		f := m[k]
		switch {
		case !attrName.MatchString(k):
			rep.errorf(path+".map", "%q must be an attribute name", k)
		case !attrName.MatchString(f):
			rep.errorf(path+".map."+k, "%q must be the name of a field", f)
		case slices.Contains(migrationTargets, strings.ToLower(k)):
			rep.errorf(path+".map."+k, "the import moves %s itself", strings.ToLower(k))
		case slices.Contains(migrationTargets, strings.ToLower(f)):
			rep.errorf(path+".map."+k, "the import moves %s itself", strings.ToLower(f))
		}
	}
}

// migrationUnset reports a [migration] that keeps its defaults.
func migrationUnset(m *Migration) bool {
	d := DefaultMigration()
	return m.URL == "" && m.Kind == d.Kind && m.KeepTree == d.KeepTree && m.TargetOU == "" && m.BindDN == "" && !m.BindPasswordSource().IsSet() &&
		m.TLSCAFile == "" && m.TLSServerName == "" && m.BaseDN == "" && m.UserFilter == "" && m.GroupFilter == "" && len(m.Map) == 0 && m.CaptureUntil == ""
}

// validateStandalone checks what server.mode = standalone needs and
// forbids (SPEC §25.1): the root of the own directory, and no upstream.
// The own directory exists in this mode only.
func validateStandalone(c *Config, rep *Report) {
	const path = "directory.local.base_dn"
	if c.Server.Mode != "standalone" {
		if c.Directory.Local.BaseDN != "" {
			rep.errorf(path, "needs server.mode = standalone")
		}
		if c.Directory.Posix != DefaultPosix() {
			rep.errorf("directory.posix", "needs server.mode = standalone")
		}
		if c.Directory.Local.LDAPPasswordChange {
			rep.errorf("directory.local.ldap_password_change", "needs server.mode = standalone")
		}
		if !migrationUnset(&c.Migration) {
			rep.errorf("migration", "needs server.mode = standalone")
		}
		return
	}
	if c.Directory.Local.BaseDN == "" {
		rep.errorf(path, "required for server.mode = standalone")
	}
	if c.Directory.Local.MemberOf == "" {
		rep.errorf("directory.local.member_of", "must be nested or direct")
	}
	for _, name := range sortedKeys(c.Upstreams) {
		rep.errorf("upstream."+name, "not allowed with server.mode = standalone: the own directory has no upstream")
	}
	if n := c.Web.Portal.DirectoryPasswordName; n != "" && n != PortalPasswordNameDefault {
		rep.warnf("web.portal.directory_password_name", "has no effect with server.mode = standalone: there is no other directory whose password the texts could name")
	}
	base, err := ldapfilter.ParseDN(c.Directory.Local.BaseDN)
	if err != nil {
		base = nil // directory.local.base_dn reports it; the subtrees are not checked
	}
	if t := c.Migration.TargetOU; t != "" && base != nil {
		if dn, err := ldapfilter.ParseDN(t); err == nil && !dn.IsUnder(base) {
			rep.errorf("migration.target_ou", "must be a unit under directory.local.base_dn")
		}
	}
	for _, name := range sortedKeys(c.Profiles) {
		validateOwnProfile("profile."+name, c.Profiles[name], base, rep)
	}
}

// validateOwnProfile checks a profile of the own directory (SPEC §25.7):
// it reads the copy in memory and checks own passwords, so auth and
// cache.mode take one value, and there is no upstream to name or to check
// passwords with in a transition period. Its subtrees lie in the
// directory.
func validateOwnProfile(path string, p *Profile, base *ldapfilter.DN, rep *Report) {
	if p.Mode != "proxy" {
		return
	}
	if p.Upstream != "" {
		rep.errorf(path+".upstream", "not allowed with server.mode = standalone: the profile reads the own directory; remove the key")
	}
	if p.Auth != "local" {
		rep.errorf(path+".auth", "must be local with server.mode = standalone: Insigno itself checks the passwords; remove the key")
	}
	if p.Cache.Mode != "replica" {
		rep.errorf(path+".cache.mode", "must be replica with server.mode = standalone: the profile reads the own directory from memory; remove the key")
	}
	if p.TransitionUntil != "" {
		rep.errorf(path+".transition_until", "not allowed with server.mode = standalone: there is no other directory to check passwords with")
	}
	if base == nil || len(base.RDNs) == 0 {
		return
	}
	check := func(field, dn string) {
		d, err := ldapfilter.ParseDN(dn)
		if err == nil && !d.IsUnder(base) {
			rep.errorf(field, "%q must lie under directory.local.base_dn", dn)
		}
	}
	for _, b := range p.Bases {
		check(path+".bases", b)
	}
	for i, s := range p.Sources {
		check(fmt.Sprintf("%s.sources[%d].base", path, i), s.Base)
	}
}

// Validate checks the section on its own (the store, the mode and the
// upstreams are checked with the whole configuration).
func (w *Web) Validate() error {
	return sectionError(func(p string, r *Report) {
		Validator{}.withDefaults().validateWeb(p, &Config{Web: *w}, false, r)
	}, "web")
}

// Validate checks the section on its own.
func (t *WebTLS) Validate() error {
	return sectionError(func(p string, r *Report) { t.validate(p, r) }, "web.tls")
}

func (t *WebTLS) validate(path string, rep *Report) {
	if t.Cert != "" || t.Key != "" {
		if t.Cert == "" || t.Key == "" {
			rep.errorf(path+".cert", "cert and key must be set together")
		}
		if t.Builtin {
			rep.errorf(path+".builtin", "cannot be combined with tls.cert and tls.key")
		}
	}
}

// Validate checks the client on its own.
func (c *WebClient) Validate() error {
	return sectionError(func(p string, r *Report) { Validator{}.withDefaults().validateWebClient(p, c, r) }, "web.client")
}

// Validate checks the section on its own.
func (a *WebAdmin) Validate() error {
	return sectionError(func(p string, r *Report) {
		Validator{}.withDefaults().validateWebAdmin(p, &Config{Web: Web{Admin: *a}}, false, r)
	}, "web.admin")
}

// Validate checks the section on its own.
func (p *WebPortal) Validate() error { return sectionError(p.validate, "web.portal") }

// Bounds of the texts of the user page.
const (
	WebMaxOrgName         = 128
	WebMaxSupportContacts = 512
	WebMaxUsernameHint    = 128
)

// PageText reports why s cannot be shown on the user page ("" = it can):
// at most limit characters, no control characters; line breaks only when
// multiline.
func PageText(s string, limit int, multiline bool) string {
	if utf8.RuneCountInString(s) > limit {
		return fmt.Sprintf("must be at most %d characters", limit)
	}
	if !utf8.ValidString(s) {
		return "must be valid UTF-8"
	}
	for _, r := range s {
		if unicode.IsControl(r) && (!multiline || r != '\n') {
			return "must not contain control characters"
		}
	}
	return ""
}

func (p *WebPortal) validate(path string, rep *Report) {
	idle, full := p.SessionIdle.D(), p.SessionMax.D()
	if idle < WebMinSessionIdle || idle > WebMaxSessionIdle {
		rep.errorf(path+".session_idle", "must be between %s and %s", WebMinSessionIdle, WebMaxSessionIdle)
	}
	if full < idle || full > WebMaxSessionMax {
		rep.errorf(path+".session_max", "must be between session_idle and %s", WebMaxSessionMax)
	}
	oneOf(rep, path+".password", p.Password, PortalPasswordAldap, PortalPasswordDirectory)
	oneOf(rep, path+".style", p.Style, PortalStyles...)
	oneOf(rep, path+".color", p.Color, PortalColors...)
	oneOf(rep, path+".background", p.Background, PortalBackgrounds...)
	oneOf(rep, path+".directory_password_name", p.DirectoryPasswordName, PortalPasswordNames...)
	p.validateUsernameHint(path, rep)
	if msg := PageText(p.OrgName, WebMaxOrgName, false); msg != "" {
		rep.errorf(path+".org_name", "%s", msg)
	}
	if msg := PageText(p.SupportContacts, WebMaxSupportContacts, true); msg != "" {
		rep.errorf(path+".support_contacts", "%s", msg)
	}
	for key, text := range map[string]string{"uk": p.Subtitle.UK, "en": p.Subtitle.EN} {
		if msg := PageText(text, WebMaxOrgName, false); msg != "" {
			rep.errorf(path+".subtitle."+key, "%s", msg)
		}
	}
	if p.BaseURL != "" {
		if err := CheckSiteURL(p.BaseURL); err != nil {
			rep.errorf(path+".base_url", "%v", err)
		}
	}
	if p.TermsURL != "" {
		if err := CheckTermsURL(p.TermsURL); err != nil {
			rep.errorf(path+".terms_url", "%v", err)
		}
	}
	p.validateSelfEnroll(path, rep)
}

// validateSelfEnroll checks the window in which people connect 2FA
// themselves (SPEC §35.4): its end and the networks it is open to.
func (p *WebPortal) validateSelfEnroll(path string, rep *Report) {
	checkCIDRs(rep, path+".self_enroll_cidrs", p.SelfEnrollCIDRs)
	if p.SelfEnrollUntil == "" {
		return
	}
	if _, err := time.Parse(time.RFC3339, p.SelfEnrollUntil); err != nil {
		rep.errorf(path+".self_enroll_until", "must be an RFC 3339 time, e.g. 2027-03-01T00:00:00Z")
	}
	if len(p.SelfEnrollCIDRs) == 0 {
		rep.errorf(path+".self_enroll_cidrs", "required with self_enroll_until: the networks the browsers of these people come from")
	}
}

// SelfEnrollEnd is the end of the window in which people connect 2FA
// themselves (the zero time: none). The value was checked by the
// validator.
func (p *WebPortal) SelfEnrollEnd() time.Time {
	t, err := time.Parse(time.RFC3339, p.SelfEnrollUntil)
	if err != nil {
		return time.Time{}
	}
	return t
}

// SelfEnrollOpen reports whether that window is open at now.
func (p *WebPortal) SelfEnrollOpen(now time.Time) bool { return now.Before(p.SelfEnrollEnd()) }

// SelfEnrollFrom reports whether addr is in the networks the window is
// open to.
func (p *WebPortal) SelfEnrollFrom(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, c := range p.SelfEnrollCIDRs {
		if pfx, err := netip.ParsePrefix(c); err == nil {
			if pfx.Contains(addr) {
				return true
			}
			continue
		}
		if one, err := netip.ParseAddr(c); err == nil && one.Unmap() == addr {
			return true
		}
	}
	return false
}

// WebMaxTermsURL bounds the address of the rules of use.
const WebMaxTermsURL = 2048

// CheckTermsURL checks the address of the rules of use of the user page
// (SPEC §22.1): an https address with a host and no user, at most
// WebMaxTermsURL bytes, without spaces or control characters. A path, a
// query and a fragment are allowed.
func CheckTermsURL(raw string) error {
	const form = "must be an https:// address with a host and no user name"
	if len(raw) > WebMaxTermsURL {
		return fmt.Errorf("must be at most %d characters", WebMaxTermsURL)
	}
	if !utf8.ValidString(raw) {
		return errors.New("must be valid UTF-8")
	}
	for _, r := range raw {
		if unicode.IsControl(r) || unicode.IsSpace(r) || r == '\\' {
			return errors.New("must not contain spaces, control characters or backslashes")
		}
	}
	if !strings.HasPrefix(raw, "https://") {
		return errors.New(form)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Opaque != "" {
		return errors.New(form)
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return errors.New("port must be 1-65535")
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return errors.New(form)
	}
	return nil
}

// webMaxSiteURL bounds the address of a site.
const webMaxSiteURL = 255

// CheckSiteURL checks the address of a site as people open it: https, a
// host, an optional port and nothing more. A link built from it must
// lead where the administrator wrote, so no user, path, query or
// fragment is accepted.
func CheckSiteURL(raw string) error {
	const form = "must be https://host or https://host:port without a path"
	if len(raw) > webMaxSiteURL {
		return fmt.Errorf("must be at most %d characters", webMaxSiteURL)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		u.Opaque != "" || u.ForceQuery || u.Path != "" || strings.ContainsAny(raw, " \t\r\n#?\\") {
		return errors.New(form)
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return errors.New("port must be 1-65535")
		}
	} else if strings.HasSuffix(u.Host, ":") {
		return errors.New(form)
	}
	return nil
}

// Bounds of the panel sessions (SPEC §20.2, §21): a longer idle time or a
// later 2FA check would leave an unattended browser signed in.
const (
	WebMinSessionIdle = time.Minute
	WebMaxSessionIdle = time.Hour
	WebMaxSessionMax  = 24 * time.Hour
	WebMinStepUpAfter = time.Minute
	WebMaxStepUpAfter = time.Hour
	// WebMinSessionProof and WebMaxSessionProof bound session_proof (SPEC
	// §33.7): the page signs at half of it.
	WebMinSessionProof = time.Minute
	WebMaxSessionProof = 15 * time.Minute
	// WebMinPermitMax and WebMaxPermitMax bound permit_max (SPEC §33.4).
	WebMinPermitMax = time.Minute
	WebMaxPermitMax = time.Hour
	// WebMinTokenBytes is the shortest token of a web client.
	WebMinTokenBytes = 32
	// WebMaxNameLen bounds the names of web clients and of the emergency
	// administrator.
	WebMaxNameLen = 64
)

// validateWeb checks [web] (SPEC §20.2): the listener with its TLS, the
// web clients and [web.admin]. whole is false for a check of the section
// alone, without the mode, the store and the upstreams.
func (v Validator) validateWeb(path string, c *Config, whole bool, rep *Report) {
	w := &c.Web
	w.TLS.validate(path+".tls", rep)
	if w.Listen == "" {
		if len(w.Clients) > 0 {
			rep.errorf(path+".listen", "required with [[web.client]]: the web containers call the core on this address")
		}
	} else {
		checkListen(rep, path+".listen", w.Listen)
		if !w.TLS.Builtin && w.TLS.Cert == "" {
			rep.errorf(path+".tls", "TLS is mandatory for the web listener: set tls.builtin = true or tls.cert and tls.key")
		}
		if len(w.Clients) == 0 {
			rep.warnf(path+".client", "no [[web.client]]: nothing can call the web listener")
		}
	}
	names := map[string]bool{}
	admins := 0
	for i := range w.Clients {
		cl := &w.Clients[i]
		p := fmt.Sprintf("%s.client[%d]", path, i)
		if cl.Name != "" && names[cl.Name] {
			rep.errorf(p+".name", "%q is already used", cl.Name)
		}
		names[cl.Name] = true
		v.validateWebClient(p, cl, rep)
		switch {
		case cl.Role == WebRoleAdmin:
			admins++
		case cl.Role == WebRolePortal && whole && c.Server.Mode != "vault" && c.Server.Mode != "standalone" && !c.DirectoryCodes():
			rep.errorf(p+".role", "the user page works in server.mode = \"vault\" or \"standalone\"; in proxy it needs [store] and a profile with second_factor = \"totp\", \"approve\" or \"totp_or_approve\"")
		}
	}
	v.validateWebAdmin(path+".admin", c, whole, rep)
	w.Portal.validate(path+".portal", rep)
	if admins > 0 && !w.Admin.EmergencySet() && len(w.Admin.Groups()) == 0 {
		rep.warnf(path+".admin", "no administrator can sign in: set the emergency administrator (aldapctl admin init) or the administrator groups")
	}
}

func (v Validator) validateWebClient(p string, cl *WebClient, rep *Report) {
	switch {
	case cl.Name == "":
		rep.errorf(p+".name", "required")
	case !validWebName(cl.Name):
		rep.errorf(p+".name", "at most %d printable characters without spaces", WebMaxNameLen)
	}
	oneOf(rep, p+".role", cl.Role, WebRoleAdmin, WebRolePortal)
	src := cl.TokenSource()
	v.checkSecret(rep, p+".token", src, true)
	if src.Kind() == "inline" && len(cl.Token.Reveal()) < WebMinTokenBytes {
		rep.errorf(p+".token", "must be at least %d bytes", WebMinTokenBytes)
	}
	checkCIDRs(rep, p+".allow_cidrs", cl.AllowCIDRs)
}

// validWebName accepts a short name of printable characters without spaces.
func validWebName(s string) bool {
	if s == "" || len(s) > WebMaxNameLen {
		return false
	}
	for _, r := range s {
		if r <= ' ' || r == 0x7f || !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// validateWebEmergency checks the emergency administrator (SPEC §19.2):
// the name, the hash and the 2FA secret come together, so the code can
// never be left out.
func (v Validator) validateWebEmergency(path string, a *WebAdmin, rep *Report) {
	if !a.EmergencySet() {
		return
	}
	hash, code := a.EmergencyHashSource(), a.EmergencyTOTPSource()
	switch {
	case a.EmergencyUser == "":
		rep.errorf(path+".emergency_user", "required with the password hash and the 2FA secret of the emergency administrator")
	case !validWebName(a.EmergencyUser):
		rep.errorf(path+".emergency_user", "at most %d printable characters without spaces", WebMaxNameLen)
	}
	v.checkSecret(rep, path+".emergency_password_hash", hash, true)
	if hash.Kind() == "inline" && hash.Inline.Reveal() != secret.Redacted {
		if err := ValidateArgon2PHC(hash.Inline.Reveal()); err != nil {
			rep.errorf(path+".emergency_password_hash", "%v", err)
		}
	}
	v.checkSecret(rep, path+".emergency_totp_secret", code, true)
	if code.Kind() == "inline" && code.Inline.Reveal() != secret.Redacted {
		if _, err := totp.DecodeSecret(code.Inline.Reveal()); err != nil {
			rep.errorf(path+".emergency_totp_secret", "must be base32 of at least 160 bits")
		}
	}
}

func (a *WebAdmin) validateSessions(path string, rep *Report) {
	idle, full, step := a.SessionIdle.D(), a.SessionMax.D(), a.StepUpAfter.D()
	if idle < WebMinSessionIdle || idle > WebMaxSessionIdle {
		rep.errorf(path+".session_idle", "must be between %s and %s", WebMinSessionIdle, WebMaxSessionIdle)
	}
	if full < idle || full > WebMaxSessionMax {
		rep.errorf(path+".session_max", "must be between session_idle and %s", WebMaxSessionMax)
	}
	if step < WebMinStepUpAfter || step > WebMaxStepUpAfter {
		rep.errorf(path+".step_up_after", "must be between %s and %s", WebMinStepUpAfter, WebMaxStepUpAfter)
	}
	if proof := a.SessionProof.D(); proof < WebMinSessionProof || proof > WebMaxSessionProof {
		rep.errorf(path+".session_proof", "must be between %s and %s", WebMinSessionProof, WebMaxSessionProof)
	}
	if pm := a.PermitMax.D(); pm < WebMinPermitMax || pm > WebMaxPermitMax {
		rep.errorf(path+".permit_max", "must be between %s and %s", WebMinPermitMax, WebMaxPermitMax)
	}
}

// validateWebAdmin checks the administrator groups of [web.admin] (SPEC
// §17.1, §19.2): DNs, a store to keep the selection in and one upstream
// to read the groups from. whole is false for a check of the section
// alone, without the store and the upstreams.
func (v Validator) validateWebAdmin(path string, c *Config, whole bool, rep *Report) {
	a := &c.Web.Admin
	v.validateWebEmergency(path, a, rep)
	a.validateSessions(path, rep)
	validateUserFields(path+".user_fields", a.UserFields, rep)
	groups := a.Groups()
	for _, g := range groups {
		if err := v.ParseDN(g.DN); err != nil {
			rep.errorf(path+"."+g.Role+"_group", "invalid DN: %v", err)
		}
	}
	seen := map[string]string{}
	for _, g := range groups {
		k := strings.ToLower(strings.TrimSpace(g.DN))
		if prev, dup := seen[k]; dup {
			rep.errorf(path+"."+g.Role+"_group", "the same group as %s_group: one group gives one role", prev)
		}
		seen[k] = g.Role
	}
	if len(groups) == 0 {
		if a.Upstream != "" {
			rep.errorf(path+".upstream", "set only together with admin_group, operator_group or viewer_group")
		}
		return
	}
	if !whole {
		return
	}
	if !c.Store.Enabled() {
		rep.errorf(path+"."+groups[0].Role+"_group", "the administrator selection is kept in the store: [store] is required")
	}
	if c.Server.Mode == "standalone" {
		// The groups are groups of the own directory (SPEC §25.4).
		if a.Upstream != "" {
			rep.errorf(path+".upstream", "not allowed with server.mode = standalone: the groups are groups of the own directory")
		}
		base, err := ldapfilter.ParseDN(c.Directory.Local.BaseDN)
		for _, g := range groups {
			if d, derr := ldapfilter.ParseDN(g.DN); err == nil && derr == nil && len(base.RDNs) > 0 && !d.IsUnder(base) {
				rep.errorf(path+"."+g.Role+"_group", "must lie under directory.local.base_dn")
			}
		}
		return
	}
	name := a.UpstreamName(c)
	switch {
	case name == "":
		rep.errorf(path+".upstream", "required when more than one upstream is configured")
	case c.Upstreams[name] == nil:
		rep.errorf(path+".upstream", "unknown upstream %q", name)
	}
}
