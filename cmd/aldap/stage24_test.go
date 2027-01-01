package main

import (
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"aldap/internal/config"
)

// Stage 24d: the examples of deploy/compose (SPEC §24.1, §24.2).

const (
	composeCoreImage = "${ALDAP_IMAGE:-aldap/aldap:latest}"
	composeWebImage  = "${ALDAP_WEB_IMAGE:-aldap/aldap-web:latest}"
)

func composeExamples(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(repoPath(t, "deploy", "compose", "*.yml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("deploy/compose: %v %v", files, err)
	}
	return files
}

// key returns the lines of one key of the service.
func (s composeService) key(name string) string {
	return strings.Join(yamlBlocks(strings.Split(s.body, "\n"), "", 4)[name], "\n")
}

// list returns the items of a key of the service written as a block list
// ("- item") or as one line ("[a, b]"), without comments.
func (s composeService) list(name string) []string {
	var out []string
	for i, l := range strings.Split(s.key(name), "\n") {
		l = regexp.MustCompile(`\s+#.*$`).ReplaceAllString(l, "")
		if i == 0 {
			if m := regexp.MustCompile(`\[(.*)\]`).FindStringSubmatch(l); m != nil {
				for _, v := range strings.Split(m[1], ",") {
					out = append(out, strings.Trim(strings.TrimSpace(v), `"`))
				}
			}
			continue
		}
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "- "); ok {
			out = append(out, strings.Trim(v, `"`))
		}
	}
	return out
}

func (s composeService) image() string {
	return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(strings.SplitN(s.key("image"), "\n", 2)[0]), "image:"))
}

// oneTime reports a service that is a command and not a server: it is
// started by "compose run" only.
func (s composeService) oneTime() bool { return s.key("profiles") != "" }

// TestComposeExamples_Hardening: every service of every example runs one of
// the two images built here, never pulled, with a read-only root file system,
// temporary paths in memory, no capabilities, no new privileges and the
// health check of its program. A service without a health check is a one-time
// command: behind a profile, without a network, a restart policy and ports.
func TestComposeExamples_Hardening(t *testing.T) {
	checks := map[string]string{
		composeCoreImage: `test: ["CMD", "/usr/local/bin/aldap", "check", "--quick"]`,
		composeWebImage:  `test: ["CMD", "/usr/local/bin/aldap-web", "healthcheck"]`,
	}
	for _, f := range composeExamples(t) {
		for _, svc := range composeServices(t, f) {
			check, ok := checks[svc.image()]
			if !ok {
				t.Errorf("%s %s: image %q is not one of the two images of the project", svc.file, svc.name, svc.image())
				continue
			}
			for _, want := range []string{
				"    pull_policy: never",
				"    read_only: true",
				"    cap_drop: [ALL]",
				`    security_opt: ["no-new-privileges:true"]`,
				"    tmpfs:\n      - /tmp:",
			} {
				if !strings.Contains(svc.body, want) {
					t.Errorf("%s %s: no %q", svc.file, svc.name, strings.TrimSpace(want))
				}
			}
			hc := svc.key("healthcheck")
			switch {
			case svc.oneTime():
				if !strings.Contains(hc, "disable: true") || !strings.Contains(svc.body, "    network_mode: none") {
					t.Errorf("%s %s: a one-time command has no health check and no network", svc.file, svc.name)
				}
				for _, k := range []string{"restart", "ports", "networks", "secrets"} {
					if svc.key(k) != "" {
						t.Errorf("%s %s: a one-time command has %s", svc.file, svc.name, k)
					}
				}
			case !strings.Contains(hc, check):
				t.Errorf("%s %s: health check is not %s", svc.file, svc.name, check)
			case !strings.Contains(svc.body, "    restart: always"):
				t.Errorf("%s %s: no restart policy", svc.file, svc.name)
			}
		}
	}
}

// composeTop returns the keys of a top-level block of a Compose file.
func composeTop(t *testing.T, path, block string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for name, lines := range yamlBlocks(strings.Split(string(b), "\n"), block+":", 2) {
		out[name] = strings.Join(lines, "\n")
	}
	return out
}

// TestEgressRules_DocsInSync: the firewall rules of docs/web.md are the ones
// scripts/check-compose-egress.sh checks on running containers.
func TestEgressRules_DocsInSync(t *testing.T) {
	re := regexp.MustCompile(`(?m)^\s*(?:sudo|"\$\{as_root\[@\]\}") iptables (?:-I|"\$1") (.*)$`)
	rules := func(file string) []string {
		found := re.FindAllStringSubmatch(repoFile(t, file), -1)
		out := make([]string, 0, len(found))
		for _, m := range found {
			out = append(out, m[1])
		}
		return out
	}
	doc, script := rules("docs/web.md"), rules("scripts/check-compose-egress.sh")
	if len(doc) != 2 || !slices.Equal(doc, script) {
		t.Errorf("docs/web.md: %q, scripts/check-compose-egress.sh: %q", doc, script)
	}
}

// TestComposeExamples_NoWayOut (TESTING.md 475): no network of a web
// container of the examples lets it out: it is the closed one of the core or
// hides no address behind the host, so that no answer comes back from
// outside; and names the example does not have go to no DNS server.
// scripts/check-compose-egress.sh checks the same on running containers.
func TestComposeExamples_NoWayOut(t *testing.T) {
	closed := regexp.MustCompile(`(?m)^    (internal: true|driver_opts:\n      com\.docker\.network\.bridge\.enable_ip_masquerade: "false")$`)
	webs := 0
	for _, f := range composeExamples(t) {
		networks := composeTop(t, f, "networks")
		for _, svc := range composeServices(t, f) {
			if svc.image() != composeWebImage {
				continue
			}
			webs++
			if got := svc.list("dns"); !slices.Equal(got, []string{"127.0.0.1"}) {
				t.Errorf("%s %s: dns %v: names go to the DNS server of the host", svc.file, svc.name, got)
			}
			joined := 0
			for n, body := range networks {
				if !strings.Contains(svc.key("networks"), "      "+n+":") {
					continue
				}
				joined++
				if !closed.MatchString(body) {
					t.Errorf("%s %s: the network %s lets the container out", svc.file, svc.name, n)
				}
			}
			if joined != 2 {
				t.Errorf("%s %s: in %d networks of the file, want 2", svc.file, svc.name, joined)
			}
		}
	}
	if webs != 5 {
		t.Errorf("%d web containers in the examples, want 5", webs)
	}
}

// TestComposeExamples_WebContainerHoldsNoCoreData: a web container mounts no
// named volume (the store lives in one of them) and nothing of /etc/aldap or
// /var/lib/aldap, shares with the core no secret but its own token, reaches
// the core over a network without a route outside, and the API of the core
// for the web containers is not published on the host (SPEC §20.1, §24.2).
func TestComposeExamples_WebContainerHoldsNoCoreData(t *testing.T) {
	for _, f := range composeExamples(t) {
		services := composeServices(t, f)
		volumes, networks, secrets := composeTop(t, f, "volumes"), composeTop(t, f, "networks"), composeTop(t, f, "secrets")
		var core, webs []composeService
		used := map[string]bool{}
		for _, svc := range services {
			for _, s := range svc.list("secrets") {
				used[s] = true
				if _, ok := secrets[s]; !ok {
					t.Errorf("%s %s: secret %s is not defined", svc.file, svc.name, s)
				}
			}
			switch {
			case svc.oneTime():
			case svc.image() == composeWebImage:
				webs = append(webs, svc)
			default:
				core = append(core, svc)
			}
		}
		for s := range secrets {
			if !used[s] {
				t.Errorf("%s: secret %s is given to no service", f, s)
			}
		}
		if len(core) != 1 {
			t.Fatalf("%s: %d core services, want 1", f, len(core))
		}
		if strings.Contains(core[0].key("ports"), ":8637") {
			t.Errorf("%s: the API of the core for the web containers is published on the host", f)
		}
		coreSecrets := core[0].list("secrets")
		for _, svc := range webs {
			for _, v := range svc.list("volumes") {
				src, dst, _ := strings.Cut(v, ":")
				if _, named := volumes[src]; named || strings.HasPrefix(dst, "/etc/aldap:") || dst == "/etc/aldap" || strings.HasPrefix(dst, "/var/lib/aldap") {
					t.Errorf("%s %s: volume %s gives the web container data of the core", svc.file, svc.name, v)
				}
			}
			own := 0
			for _, s := range svc.list("secrets") {
				if !slices.Contains(coreSecrets, s) {
					continue
				}
				own++
				if !strings.HasSuffix(s, "_token") {
					t.Errorf("%s %s: secret %s of the core is given to the web container", svc.file, svc.name, s)
				}
			}
			if own != 1 {
				t.Errorf("%s %s: %d secrets shared with the core, want its token alone", svc.file, svc.name, own)
			}
			shared := false
			for n, body := range networks {
				onBoth := strings.Contains(svc.key("networks"), "      "+n+":") && strings.Contains(core[0].key("networks"), "      "+n+":")
				if !onBoth {
					continue
				}
				shared = true
				if !strings.Contains(body, "    internal: true") {
					t.Errorf("%s %s: network %s to the core has a route outside", svc.file, svc.name, n)
				}
			}
			if !shared {
				t.Errorf("%s %s: no network shared with the core", svc.file, svc.name)
			}
		}
	}
}

// runSecrets returns the names of the /run/secrets files a text names.
func runSecrets(text string) []string {
	found := regexp.MustCompile(`"/run/secrets/([A-Za-z0-9_.-]+)"`).FindAllStringSubmatch(text, -1)
	out := make([]string, 0, len(found))
	for _, m := range found {
		out = append(out, m[1])
	}
	return out
}

// TestComposeExample_ProxyAdmin: the configuration of the core in the
// proxy-admin example is valid, runs proxy mode with a store, names only
// secret files its service gets, admits the token of the panel from the
// address of the panel alone, and carries the name the panel calls it by.
func TestComposeExample_ProxyAdmin(t *testing.T) {
	file := repoPath(t, "deploy", "compose", "proxy-admin.yml")
	var core, admin composeService
	for _, svc := range composeServices(t, file) {
		switch svc.name {
		case "aldap":
			core = svc
		case "admin":
			admin = svc
		}
	}
	if core.name == "" || admin.name == "" {
		t.Fatal("services aldap and admin not found")
	}
	path := repoPath(t, "deploy", "compose", "proxy-admin", "aldap", "aldap.toml")
	cfg, err := config.LoadFile(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if rep := (config.Validator{}).Validate(cfg); !rep.OK() {
		t.Fatalf("configuration invalid:\n%s", rep.Error())
	}
	if cfg.Server.Mode != "" && cfg.Server.Mode != "proxy" {
		t.Errorf("server.mode %q, want proxy", cfg.Server.Mode)
	}
	if !cfg.Store.Enabled() || !strings.HasPrefix(cfg.Store.Dir, "/var/lib/aldap/") {
		t.Errorf("store.dir %q is not inside the state volume", cfg.Store.Dir)
	}
	text := repoFile(t, filepath.Join("deploy", "compose", "proxy-admin", "aldap", "aldap.toml"))
	got, want := runSecrets(text), core.list("secrets")
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("secret files of the configuration %v, secrets of the service %v", got, want)
	}
	if !slices.Contains(cfg.TLS.SAN, "aldap") {
		t.Errorf("tls.san %v lacks the service name aldap", cfg.TLS.SAN)
	}
	_, port, err := net.SplitHostPort(cfg.Web.Listen)
	if err != nil || port != "8637" {
		t.Errorf("web.listen %q, want port 8637", cfg.Web.Listen)
	}
	if !cfg.Web.TLS.Builtin {
		t.Error("web.tls.builtin is off: the admin panel trusts the built-in CA")
	}
	panelAddr := match1(t, `ipv4_address: ([0-9.]+)`, admin.key("networks"), "address of the admin panel")
	if len(cfg.Web.Clients) != 1 {
		t.Fatalf("%d web clients, want 1", len(cfg.Web.Clients))
	}
	if c := cfg.Web.Clients[0]; c.Role != "admin" || !slices.Equal(c.AllowCIDRs, []string{panelAddr + "/32"}) {
		t.Errorf("web client %s: role %s, allow_cidrs %v; want admin from %s/32", c.Name, c.Role, c.AllowCIDRs, panelAddr)
	}
	if cfg.Web.Admin.EmergencyUser == "" {
		t.Error("no emergency administrator: nobody can sign in before the directory groups are set")
	}
	// The panel: its secret files are the secrets of its service, it calls the
	// core by the service name on the port of [web], and its CA file lies in
	// the directory the service mounts.
	web := repoFile(t, filepath.Join("deploy", "compose", "proxy-admin", "admin", "web.toml"))
	got, want = runSecrets(web), admin.list("secrets")
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("secret files of web.toml %v, secrets of the service %v", got, want)
	}
	if u := match1(t, `(?m)^core_url\s*= "([^"]+)"`, web, "core_url"); u != "https://aldap:"+port {
		t.Errorf("core_url %s, want https://aldap:%s", u, port)
	}
	if ca := match1(t, `(?m)^core_ca_file\s*= "([^"]+)"`, web, "core_ca_file"); !strings.HasPrefix(ca, "/etc/aldap-web/") || !strings.Contains(admin.key("volumes"), ":/etc/aldap-web:ro") {
		t.Errorf("core_ca_file %s is not in the read-only directory of the service", ca)
	}
	// The panel is published on this host only unless the address is set.
	if !strings.Contains(admin.key("ports"), `"${ALDAP_ADMIN_ADDR:-127.0.0.1}:${ALDAP_ADMIN_PORT:-8443}:8443"`) {
		t.Errorf("ports of the admin panel: %s", admin.key("ports"))
	}
}
