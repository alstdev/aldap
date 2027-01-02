package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"time"
	"unicode/utf8"

	"aldap/internal/breached"
	"aldap/internal/config"
	"aldap/internal/keyholder"
	"aldap/internal/secret"
	"aldap/internal/term"
	"aldap/internal/upstream"
)

// envOnlySource is printed instead of a path when no configuration file was
// read and everything came from ALDAP_* environment variables.
const envOnlySource = "(environment only)"

// checkResult is the JSON shape of `aldap check --json`. Config is "" when the
// configuration came from the environment only.
type checkResult struct {
	OK       bool           `json:"ok"`
	Config   string         `json:"config"`
	Errors   []config.Issue `json:"errors"`
	Warnings []config.Issue `json:"warnings"`
	// Online lists every probe of --online (also the successful ones).
	Online []onlineCheck `json:"online,omitempty"`
	// ClientTest is the result of --as-client.
	ClientTest *clientTest `json:"client_test,omitempty"`
}

// onlineCheck is one upstream probe of `aldap check --online`.
type onlineCheck struct {
	Upstream string `json:"upstream"`
	Server   string `json:"server,omitempty"`
	Check    string `json:"check"`
	OK       bool   `json:"ok"`
	Warn     bool   `json:"warn,omitempty"`
	Msg      string `json:"msg"`
}

// onlineTimeout bounds the whole --online run.
const onlineTimeout = 2 * time.Minute

// checkFlags are the parsed flags of `aldap check`.
type checkFlags struct {
	cfgPath                         string
	asJSON, quick, online, asClient bool
	ct                              clientTestRequest
}

// parseCheckFlags parses and cross-validates the flags; a non-nil error
// was already reported on stderr (usage error, exit 2).
func parseCheckFlags(args []string, stderr io.Writer) (*checkFlags, error) {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	f := &checkFlags{}
	fs.StringVar(&f.cfgPath, "config", "", "configuration file (default $"+config.EnvConfigPath+" or "+config.DefaultConfigPath+")")
	fs.BoolVar(&f.asJSON, "json", false, "print the report as JSON")
	fs.BoolVar(&f.quick, "quick", false, "the health check of a container: offline checks only; a recipient of data without data_location is a warning")
	fs.BoolVar(&f.online, "online", false, "also connect to every upstream: bind, root DSE, profile bases, service account audit")
	fs.BoolVar(&f.asClient, "as-client", false, "run one search through the virtual directory of --profile and print what a client sees (connects to its upstream)")
	fs.StringVar(&f.ct.Profile, "profile", "", "profile name for --as-client")
	fs.StringVar(&f.ct.Base, "base", "", "search base for --as-client (default ou=users,<virtual_base>)")
	fs.StringVar(&f.ct.Scope, "scope", "sub", "search scope for --as-client: base, one or sub")
	fs.StringVar(&f.ct.Filter, "filter", "(objectClass=*)", "search filter for --as-client")
	fs.StringVar(&f.ct.Attrs, "attrs", "", "comma-separated attributes for --as-client (default all allowed)")
	fs.IntVar(&f.ct.Size, "size", 20, "size limit for --as-client (0 = profile limit)")
	fs.Usage = func() {
		fmt.Fprint(stderr, "Usage: aldap check [--config FILE] [--json] [--quick] [--online]\n"+
			"       aldap check --as-client --profile NAME [--base DN] [--scope base|one|sub] [--filter F] [--attrs a,b] [--size N]\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	var err error
	switch {
	case fs.NArg() > 0:
		err = fmt.Errorf("unexpected argument %q", fs.Arg(0))
	case f.quick && (f.online || f.asClient):
		err = errors.New("--quick is mutually exclusive with --online and --as-client")
	case f.asClient != (f.ct.Profile != ""):
		err = errors.New("--as-client and --profile go together")
	default:
		_, err = parseScope(f.ct.Scope)
	}
	if err != nil {
		fmt.Fprintf(stderr, "aldap check: %v\n", err)
		return nil, err
	}
	return f, nil
}

// runCheck validates the configuration offline and, with --online, probes
// every upstream and asks the running server for the names of its own
// directory (SPEC §3.5); --as-client runs one search through a
// profile. Without --quick it also asks the running server for the
// recipients of data the console set (SPEC §47.5). Exit codes: 0 valid, 1 errors found, 2 usage error.
func runCheck(args []string, stdout, stderr io.Writer) int {
	f, err := parseCheckFlags(args, stderr)
	if err != nil {
		return 2
	}
	cfgPath, asJSON, online, asClient, ct := &f.cfgPath, &f.asJSON, &f.online, &f.asClient, f.ct

	path, required := config.ResolvePath(*cfgPath, os.LookupEnv)
	res := checkResult{Config: path, Errors: []config.Issue{}, Warnings: []config.Issue{}}
	cfg, err := config.LoadFile(path, required)
	if err != nil {
		res.Errors = append(res.Errors, config.Issue{Path: "config", Msg: err.Error()})
	} else {
		if !required && !fileExists(path) {
			res.Config = ""
		}
		rep := config.Validator{StrictFiles: *online || *asClient}.Validate(cfg)
		res.Errors, res.Warnings = rep.Errors, rep.Warnings
		res.Warnings = append(platformIssues(hostOS), res.Warnings...)
		if len(res.Errors) == 0 {
			res.Warnings = append(res.Warnings, staleBreached(cfg, time.Now())...)
			res.Warnings = append(res.Warnings, shortClientPasswords(cfg, secret.Default)...)
		}
	}
	if *online && len(res.Errors) == 0 {
		ctx, cancel := context.WithTimeout(context.Background(), onlineTimeout)
		defer cancel()
		checkOnline(ctx, cfg, &res)
	}
	if *asClient && len(res.Errors) == 0 {
		ctx, cancel := context.WithTimeout(context.Background(), onlineTimeout)
		defer cancel()
		out, err := runAsClient(ctx, cfg, ct, secret.Default)
		res.ClientTest = out
		if err != nil {
			res.Errors = append(res.Errors, config.Issue{Path: "profile." + ct.Profile, Msg: err.Error()})
		}
	}
	if err == nil {
		checkMembership(cfg, &res)
		if checkPlaces(cfg, f.quick, &res) {
			checkTwice(cfg, f.quick, &res)
		}
	}
	res.OK = len(res.Errors) == 0
	if *asJSON {
		b, err := json.MarshalIndent(res, "", "  ")
		if err == nil {
			_, err = stdout.Write(append(term.CleanJSON(b), '\n'))
		}
		if err != nil {
			fmt.Fprintf(stderr, "aldap check: %v\n", err)
			return 2
		}
	} else {
		printReport(stdout, res)
	}
	if res.OK {
		return 0
	}
	return 1
}

// checkOnline probes every upstream with the bases of the proxy profiles
// that use it and folds the findings into the report.
func checkOnline(ctx context.Context, cfg *config.Config, res *checkResult) {
	names := make([]string, 0, len(cfg.Upstreams))
	for name := range cfg.Upstreams {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		ucfg := cfg.Upstreams[name]
		path := "upstream." + name
		pw, _, err := secret.Default.Resolve(ucfg.BindPasswordSource())
		if err != nil {
			res.Errors = append(res.Errors, config.Issue{Path: path + ".bind_password", Msg: err.Error()})
			continue
		}
		u, err := upstream.New(name, ucfg, pw.Reveal(), upstream.Options{Logger: slog.New(slog.DiscardHandler)})
		if err != nil {
			res.Errors = append(res.Errors, config.Issue{Path: path, Msg: err.Error()})
			continue
		}
		findings := u.Check(ctx, profileBases(cfg, name), profilePeople(cfg, name)...)
		u.Close()
		for _, f := range findings {
			res.Online = append(res.Online, onlineCheck{Upstream: name, Server: f.Server, Check: f.Check, OK: f.OK, Warn: f.Warn, Msg: f.Msg})
			switch {
			case f.Warn:
				res.Warnings = append(res.Warnings, config.Issue{Path: path, Msg: f.String()})
			case !f.OK:
				res.Errors = append(res.Errors, config.Issue{Path: path, Msg: f.String()})
			}
		}
	}
	checkKeyholder(ctx, cfg, res)
	checkOwnNames(ctx, cfg, res)
}

// skewWarn is the clock difference --online warns about: the Keyholder
// refuses requests beyond keyholder.MaxSkew.
const skewWarn = keyholder.MaxSkew / 2

// checkKeyholder probes the Keyholder of [store.key.keyholder] without
// asking for the secret: the certificate fingerprint and the clock
// difference (a GET the service does not count).
func checkKeyholder(ctx context.Context, cfg *config.Config, res *checkResult) {
	k := cfg.Store.Key.Keyholder
	if !cfg.Store.Enabled() || !k.Enabled() {
		return
	}
	const path = "store.key.keyholder"
	v := &vaultState{secrets: secret.Default, log: slog.New(slog.DiscardHandler)}
	c, key, err := v.keyholderClient(k)
	if err != nil {
		res.Errors = append(res.Errors, config.Issue{Path: path, Msg: err.Error()})
		return
	}
	skew, err := c.Probe(ctx)
	wipe(key)
	oc := onlineCheck{Upstream: path, Server: k.URL, Check: "keyholder"}
	switch {
	case err != nil:
		oc.Msg = err.Error()
		res.Errors = append(res.Errors, config.Issue{Path: path, Msg: err.Error()})
	case skew > skewWarn || skew < -skewWarn:
		oc.OK, oc.Warn = true, true
		oc.Msg = fmt.Sprintf("clocks differ by %s; the Keyholder refuses requests beyond %s", skew, keyholder.MaxSkew)
		res.Warnings = append(res.Warnings, config.Issue{Path: path, Msg: oc.Msg})
	default:
		oc.OK = true
		oc.Msg = fmt.Sprintf("certificate matches the fingerprint, clocks differ by %s", skew)
	}
	res.Online = append(res.Online, oc)
}

// profileBases returns the distinct bases and source bases of the proxy
// profiles using the upstream, in first-seen order: every source is
// checked like a base.
func profileBases(cfg *config.Config, upstreamName string) []string {
	names := make([]string, 0, len(cfg.Profiles))
	for name := range cfg.Profiles {
		names = append(names, name)
	}
	sort.Strings(names)
	seen := map[string]bool{}
	var bases []string
	for _, name := range names {
		p := cfg.Profiles[name]
		if p.Upstream != upstreamName || p.Mode != "proxy" {
			continue
		}
		all := append([]string(nil), p.Bases...)
		for _, src := range p.Sources {
			all = append(all, src.Base)
		}
		for _, b := range all {
			if !seen[b] {
				seen[b] = true
				bases = append(bases, b)
			}
		}
	}
	return bases
}

// profilePeople returns the subtrees with the people of the proxy profiles
// that use the named upstream, each once; none without [store], where nothing
// is kept about people and nobody needs an identifier (SPEC §50.2, rule 2).
func profilePeople(cfg *config.Config, upstreamName string) []upstream.People {
	if !cfg.Store.Enabled() {
		return nil
	}
	var out []upstream.People
	for _, name := range sortedKeys(cfg.Profiles) {
		p := cfg.Profiles[name]
		if p.Upstream != upstreamName || p.Mode != "proxy" {
			continue
		}
		filter := p.Filter
		if filter == "" {
			filter = anyPerson
		}
		if p.ExcludeFilter != "" {
			filter = "(&" + filter + "(!" + p.ExcludeFilter + "))"
		}
		sources := slices.Clone(p.Sources)
		for _, b := range p.Bases {
			sources = append(sources, config.ProfileSource{Base: b})
		}
		for _, src := range sources {
			one := upstream.People{Base: src.Base, Filter: filter}
			if src.Filter != "" {
				one.Filter = "(&" + filter + src.Filter + ")"
			}
			if !slices.Contains(out, one) {
				out = append(out, one)
			}
		}
	}
	return out
}

// anyPerson finds the people of an application without a filter.
const anyPerson = "(|(objectClass=person)(objectClass=posixAccount))"

// printReport prints the report for a terminal: a message may hold a text of
// the directory server.
func printReport(w io.Writer, res checkResult) {
	if res.ClientTest != nil {
		term.Printf(w, "%s", term.Text(res.ClientTest.Text))
	}
	for _, c := range res.Online {
		if c.OK && !c.Warn {
			where := c.Upstream
			if c.Server != "" {
				where += " " + c.Server
			}
			term.Printf(w, "OK    %s %s: %s\n", where, c.Check, c.Msg)
		}
	}
	for _, e := range res.Errors {
		term.Printf(w, "ERROR %s\n", e)
	}
	for _, wn := range res.Warnings {
		term.Printf(w, "WARN  %s\n", wn)
	}
	status := "OK"
	if !res.OK {
		status = "FAILED"
	}
	source := res.Config
	if source == "" {
		source = envOnlySource
	}
	term.Printf(w, "%s: %s, %d errors, %d warnings\n", status, source, len(res.Errors), len(res.Warnings))
}

// fileExists reports whether path names an existing file; any error other
// than "not exist" is treated as existing so that LoadFile's error wins.
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return !errors.Is(err, fs.ErrNotExist)
}

// minClientPassword is the length of a client_bind password below which
// aldap check and the start warn: wrong passwords of a technical login
// close only the address they came from (SPEC §42.7), so its strength is
// what stops guesses from many addresses.
const minClientPassword = 20

// shortClientPassword is the warning about the password of a technical
// login; "" for one that is long enough. It never repeats the password.
func shortClientPassword(pw string) string {
	if n := utf8.RuneCountInString(pw); n < minClientPassword {
		return fmt.Sprintf("the password of the technical login has %d characters; use a random one of at least %d", n, minClientPassword)
	}
	return ""
}

// shortClientPasswords warns about the short passwords of client_bind. A
// password that cannot be read here (the check may run elsewhere, before
// the secret exists) is left to the start.
func shortClientPasswords(cfg *config.Config, secrets secret.Resolver) []config.Issue {
	var out []config.Issue
	for _, name := range sortedKeys(cfg.Profiles) {
		cb := &cfg.Profiles[name].ClientBind
		if cb.DN == "" || cb.PasswordHash.IsSet() {
			continue
		}
		pw, _, err := secrets.Resolve(cb.PasswordSource())
		if err != nil {
			continue
		}
		if msg := shortClientPassword(pw.Reveal()); msg != "" {
			out = append(out, config.Issue{Path: "profile." + name + ".client_bind.password", Msg: msg})
		}
	}
	return out
}

// staleBreached warns about the lists of breached_urls whose stored copy
// is older than twice breached_refresh or missing (SPEC §31.8). Only the
// links of the file are known here, and only when the store directory
// can be read; the message names the host, never the link.
func staleBreached(cfg *config.Config, now time.Time) []config.Issue {
	p := cfg.Vault.Policy
	if cfg.Server.Mode != "vault" && cfg.Server.Mode != "standalone" || len(p.BreachedURLs) == 0 || p.BreachedCheck == "off" {
		return nil
	}
	dir := filepath.Join(cfg.Store.Dir, breachedDir)
	if _, err := os.Stat(dir); err != nil {
		return nil
	}
	var out []config.Issue
	for _, host := range breached.Stale(dir, p.BreachedURLs, p.BreachedRefresh.D(), now) {
		out = append(out, config.Issue{Path: "vault.policy.breached_urls",
			Msg: fmt.Sprintf("the list from %s is older than twice breached_refresh or was never downloaded", host)})
	}
	return out
}
