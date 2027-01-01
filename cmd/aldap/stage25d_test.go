package main

import (
	"net"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"aldap/internal/config"
)

// Stage 25d: the examples deploy/compose/proxy.yml and vault.yml (SPEC §24.2);
// Stage 29a: standalone.yml (SPEC §29.6).

// exampleConfig loads and checks the configuration of the core of an
// example and returns it with its text.
func exampleConfig(t *testing.T, example string) (*config.Config, string) {
	t.Helper()
	path := repoPath(t, "deploy", "compose", example, "aldap", "aldap.toml")
	cfg, err := config.LoadFile(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if rep := (config.Validator{}).Validate(cfg); !rep.OK() {
		t.Fatalf("configuration invalid:\n%s", rep.Error())
	}
	return cfg, repoFile(t, filepath.Join("deploy", "compose", example, "aldap", "aldap.toml"))
}

// sameSecrets fails unless the secret files a configuration names are the
// secrets its service gets.
func sameSecrets(t *testing.T, what, text string, svc composeService) {
	t.Helper()
	got, want := runSecrets(uncommented(text)), svc.list("secrets")
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("%s: secret files of the configuration %v, secrets of the service %v", what, got, want)
	}
}

// uncommented drops the comment lines of a TOML text: a commented-out
// variant names secrets the service does not get until it is switched on.
func uncommented(text string) string {
	var b strings.Builder
	for line := range strings.Lines(text) {
		if !strings.HasPrefix(strings.TrimSpace(line), "#") {
			b.WriteString(line)
		}
	}
	return b.String()
}

// TestComposeExamples_Four: the examples of SPEC §24.2 and §29.6 exist, and
// their projects and the subnets of their internal networks differ, so
// two of them run on one host.
func TestComposeExamples_Four(t *testing.T) {
	names, subnets := map[string]string{}, map[string]string{}
	for _, name := range []string{"proxy.yml", "proxy-admin.yml", "vault.yml", "standalone.yml"} {
		text := repoFile(t, filepath.Join("deploy", "compose", name))
		project := match1(t, `(?m)^name: (\S+)$`, text, "project name of "+name)
		if other, ok := names[project]; ok {
			t.Errorf("%s and %s share the project name %s", name, other, project)
		}
		names[project] = name
		if !strings.Contains(text, "subnet:") {
			continue
		}
		subnet := match1(t, `subnet: (\S+)`, text, "subnet of "+name)
		if other, ok := subnets[subnet]; ok {
			t.Errorf("%s and %s share the subnet %s", name, other, subnet)
		}
		subnets[subnet] = name
	}
	if got := composeExamples(t); len(got) != 4 {
		t.Errorf("%d examples in deploy/compose, want 4: %v", len(got), got)
	}
}

// TestComposeExample_Proxy: the core alone, in proxy mode without a store
// and without the API for web containers; the configuration names only the
// secret files its service gets.
func TestComposeExample_Proxy(t *testing.T) {
	services := composeServices(t, repoPath(t, "deploy", "compose", "proxy.yml"))
	if len(services) != 1 || services[0].name != "aldap" {
		t.Fatalf("services of proxy.yml: %d", len(services))
	}
	cfg, text := exampleConfig(t, "proxy")
	if cfg.Server.Mode != "" && cfg.Server.Mode != "proxy" {
		t.Errorf("server.mode %q, want proxy", cfg.Server.Mode)
	}
	if cfg.Store.Enabled() || cfg.Web.Listen != "" || len(cfg.Web.Clients) != 0 {
		t.Error("the proxy example has a store or the API for web containers")
	}
	sameSecrets(t, "aldap", text, services[0])
	if !strings.Contains(services[0].key("ports"), `"${ALDAP_LDAPS_PORT:-1636}:636"`) {
		t.Errorf("ports: %s", services[0].key("ports"))
	}
}

// TestComposeExample_Vault: the core in vault mode (pagesExample).
func TestComposeExample_Vault(t *testing.T) {
	pagesExample(t, "vault")
}

// pagesExample checks an example with the administrator panel and the user
// page (vault.yml, standalone.yml): the core in the mode of the example with
// a store, a profile that checks own passwords, and one web client for each
// web container, admitted from the address of that container alone. The
// breached-password check is refused explicitly; the address of the user
// page in the core is the one the user page answers to. The Keyholder
// variant is present and commented out.
func pagesExample(t *testing.T, example string) *config.Config {
	t.Helper()
	file := repoPath(t, "deploy", "compose", example+".yml")
	byName := map[string]composeService{}
	for _, svc := range composeServices(t, file) {
		byName[svc.name] = svc
	}
	core, admin, portal := byName["aldap"], byName["admin"], byName["portal"]
	if core.name == "" || admin.name == "" || portal.name == "" || byName["aldapctl"].name == "" || len(byName) != 4 {
		t.Fatalf("services of %s.yml: %d", example, len(byName))
	}
	cfg, text := exampleConfig(t, example)
	if cfg.Server.Mode != example {
		t.Errorf("server.mode %q, want %s", cfg.Server.Mode, example)
	}
	if !cfg.Store.Enabled() || !strings.HasPrefix(cfg.Store.Dir, "/var/lib/aldap/") {
		t.Errorf("store.dir %q is not inside the state volume", cfg.Store.Dir)
	}
	if cfg.Vault.Policy.BreachedCheck != "off" || cfg.Vault.Policy.BreachedFile != "" {
		t.Errorf("breached_check %q, breached_file %q", cfg.Vault.Policy.BreachedCheck, cfg.Vault.Policy.BreachedFile)
	}
	app, ok := cfg.Profiles["app"]
	if !ok || app.Auth != "local" || app.Cache.Mode != "replica" {
		t.Errorf("profile app: auth %q, cache.mode %q", app.Auth, app.Cache.Mode)
	}
	if app.TransitionUntil != "" {
		t.Error("the example starts a transition period nobody asked for")
	}
	sameSecrets(t, "aldap", text, core)
	if !slices.Contains(cfg.TLS.SAN, "aldap") {
		t.Errorf("tls.san %v lacks the service name aldap", cfg.TLS.SAN)
	}
	_, port, err := net.SplitHostPort(cfg.Web.Listen)
	if err != nil || port != "8637" || !cfg.Web.TLS.Builtin {
		t.Errorf("web.listen %q, builtin %v", cfg.Web.Listen, cfg.Web.TLS.Builtin)
	}
	if cfg.Web.Admin.EmergencyUser == "" {
		t.Error("no emergency administrator: nobody can sign in before the directory groups are set")
	}

	// One client for each web container, from its address alone.
	if len(cfg.Web.Clients) != 2 {
		t.Fatalf("%d web clients, want 2", len(cfg.Web.Clients))
	}
	for _, tc := range []struct {
		svc              composeService
		role, dir, token string
		port             string
	}{
		{admin, "admin", "admin", "web_admin_token", "8443"},
		{portal, "portal", "portal", "web_portal_token", "8444"},
	} {
		addr := match1(t, `ipv4_address: ([0-9.]+)`, tc.svc.key("networks"), "address of "+tc.svc.name)
		found := false
		for _, c := range cfg.Web.Clients {
			if c.Role != tc.role {
				continue
			}
			found = true
			if !slices.Equal(c.AllowCIDRs, []string{addr + "/32"}) || c.TokenFile != "/run/secrets/"+tc.token {
				t.Errorf("web client %s: allow_cidrs %v, token_file %s; want %s/32 and %s", c.Name, c.AllowCIDRs, c.TokenFile, addr, tc.token)
			}
		}
		if !found {
			t.Errorf("no web client with the role %s", tc.role)
		}
		if got := tc.svc.list("command"); !slices.Equal(got, []string{tc.role}) {
			t.Errorf("%s: command %v, want %s", tc.svc.name, got, tc.role)
		}
		web := repoFile(t, filepath.Join("deploy", "compose", example, tc.dir, "web.toml"))
		sameSecrets(t, tc.svc.name, web, tc.svc)
		if u := match1(t, `(?m)^core_url\s*= "([^"]+)"`, web, "core_url"); u != "https://aldap:"+port {
			t.Errorf("%s: core_url %s", tc.svc.name, u)
		}
		if tok := match1(t, `(?m)^token_file\s*= "([^"]+)"`, web, "token_file"); tok != "/run/secrets/"+tc.token {
			t.Errorf("%s: token_file %s", tc.svc.name, tok)
		}
		if ca := match1(t, `(?m)^core_ca_file\s*= "([^"]+)"`, web, "core_ca_file"); !strings.HasPrefix(ca, "/etc/aldap-web/") ||
			!strings.Contains(tc.svc.key("volumes"), "./"+example+"/"+tc.dir+":/etc/aldap-web:ro") {
			t.Errorf("%s: core_ca_file %s is not in the read-only directory of the service", tc.svc.name, ca)
		}
		// Published on this host only unless the address is set.
		upper := strings.ToUpper(tc.dir)
		want := `"${ALDAP_` + upper + `_ADDR:-127.0.0.1}:${ALDAP_` + upper + `_PORT:-` + tc.port + `}:` + tc.port + `"`
		if !strings.Contains(tc.svc.key("ports"), want) {
			t.Errorf("%s: ports %s, want %s", tc.svc.name, tc.svc.key("ports"), want)
		}
		if l := match1(t, `(?m)^listen\s*= "([^"]+)"`, web, "listen"); l != ":"+tc.port {
			t.Errorf("%s: listen %s", tc.svc.name, l)
		}
	}
	// The two web containers share no secret and no network but "web".
	for _, s := range admin.list("secrets") {
		if slices.Contains(portal.list("secrets"), s) {
			t.Errorf("the admin panel and the user page share the secret %s", s)
		}
	}
	if strings.Contains(portal.key("networks"), "      panel:") || strings.Contains(admin.key("networks"), "      users:") {
		t.Error("the admin panel and the user page share a network of browsers")
	}

	// The address of the user page: the core gives links to the address
	// the user page answers to.
	page := repoFile(t, filepath.Join("deploy", "compose", example, "portal", "web.toml"))
	if base := match1(t, `(?m)^base_url\s*= "([^"]+)"`, page, "base_url of the user page"); cfg.Web.Portal.BaseURL != base {
		t.Errorf("web.portal.base_url %q, base_url of the user page %q", cfg.Web.Portal.BaseURL, base)
	}
	if cfg.Web.Portal.OrgName == "" || cfg.Web.Portal.SupportContacts == "" {
		t.Error("the user page has no name of the organization or no contacts")
	}

	// The Keyholder variant: commented out in both files, with the same
	// secret; the half in a file is what runs.
	if cfg.Store.Key.Half2File == "" {
		t.Error("the example runs without the second half in a file")
	}
	compose := repoFile(t, filepath.Join("deploy", "compose", example+".yml"))
	for _, want := range []string{"      # - keyholder_key", "  # keyholder_key:"} {
		if !strings.Contains(compose, want) {
			t.Errorf("%s.yml lacks the commented line %q", example, want)
		}
	}
	for _, want := range []string{"# [store.key.keyholder]", `# key_file    = "/run/secrets/keyholder_key"`, "# url ", "# id ", "# fingerprint "} {
		if !strings.Contains(text, want) {
			t.Errorf("aldap.toml of the %s example lacks the commented line %q", example, want)
		}
	}
	return cfg
}

// composeMemory returns mem_limit and GOMEMLIMIT of the aldap service of
// a Compose example (deploy/compose/<file>), in bytes.
func composeMemory(t *testing.T, file string) (limit, goLimit int64) {
	t.Helper()
	for _, svc := range composeServices(t, repoPath(t, "deploy", "compose", file)) {
		if svc.name != "aldap" {
			continue
		}
		m := regexp.MustCompile(`(?m)^    mem_limit: (\d+)([mg])$`).FindStringSubmatch(svc.body)
		g := regexp.MustCompile(`(?m)^      GOMEMLIMIT: (\d+)MiB$`).FindStringSubmatch(svc.body)
		if m == nil || g == nil {
			t.Fatalf("aldap service of %s: mem_limit %q, GOMEMLIMIT %q", file, m, g)
		}
		limit, _ = strconv.ParseInt(m[1], 10, 64)
		limit <<= map[string]int{"m": 20, "g": 30}[m[2]]
		goLimit, _ = strconv.ParseInt(g[1], 10, 64)
		return limit, goLimit << 20
	}
	t.Fatalf("no aldap service in deploy/compose/%s", file)
	return 0, 0
}

// TestComposeExample_Vault_MemoryLimit: the Go runtime of the vault example
// is kept under the limit of its container, with room for the password
// checks that run at once.
func TestComposeExample_Vault_MemoryLimit(t *testing.T) {
	t.Parallel()
	limit, goLimit := composeMemory(t, "vault.yml")
	cfg, _ := exampleConfig(t, "vault")
	checks := int64(cfg.Vault.Hash.Memory) * int64(cfg.Vault.Hash.MaxParallel)
	if goLimit >= limit || goLimit < 2*checks {
		t.Errorf("GOMEMLIMIT %d MiB: want below mem_limit %d MiB and at least twice the password checks at once (%d MiB)", goLimit>>20, limit>>20, checks>>20)
	}
}
