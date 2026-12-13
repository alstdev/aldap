package main

import (
	"io/fs"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Stage 25e, security audit of the vault mode, area V.10 (deployment):
// regression tests, each citing its finding.

// TestAudit25e_Dockerignore_ExcludesSecrets: the secrets, keys and local
// files of a working copy never reach an image builder, its cache or a
// build stage (finding E-34). build.sh builds with the checkout as the
// context and the build stages run "COPY . .", while the first-start
// commands create the secrets of the examples inside the checkout; the
// Samba bench writes its passwords and keys into its own build context.
func TestAudit25e_Dockerignore_ExcludesSecrets(t *testing.T) {
	for _, tc := range []struct {
		context string
		paths   []string
	}{
		{".", []string{
			"deploy/compose/vault/secrets/store_half2",
			"deploy/compose/vault/secrets/keyholder_key",
			"deploy/compose/standalone/secrets/store_half1",
			"deploy/compose/proxy-admin/secrets/web_admin_token",
			"deploy/compose/proxy/secrets/ad_pass",
			"deploy/quickstart/secrets/ad_pass",
			"deploy/app-stack/secrets/ad_pass",
			"deploy/samba-dc/secrets/admin_pass",
			"deploy/compose/panel-key.pem",
			"internal/web/testdata/server.key",
			"secrets/ad_pass",
			"tls/server.key",
			"aldap.toml",
			".git/config",
			".claude/settings.local.json",
			"dist/aldap_linux_amd64",
			"artifacts/samba.log",
		}},
		{"deploy/samba-dc", []string{"secrets/admin_pass", "secrets/tls_key", "secrets/apt_ca"}},
	} {
		lines := dockerignoreLines(t, tc.context)
		for _, p := range tc.paths {
			if !dockerignoreExcludes(lines, p) {
				t.Errorf("%s: %s is sent to the image build", tc.context, p)
			}
		}
	}
}

// TestAudit25e_Dockerignore_KeepsBuildInputs: the files the builds read stay
// in their contexts (finding E-34): the sources of every COPY of a
// Dockerfile and, for "COPY . .", every Go file of cmd/ and internal/ that
// is not a test with the files it embeds. No test fixture is needed.
func TestAudit25e_Dockerignore_KeepsBuildInputs(t *testing.T) {
	copyRe := regexp.MustCompile(`(?m)^COPY\s+(.+)$`)
	for _, context := range []string{".", "deploy/samba-dc"} {
		lines := dockerignoreLines(t, context)
		inputs := map[string]bool{}
		for _, m := range copyRe.FindAllStringSubmatch(repoFile(t, filepath.Join(context, "Dockerfile")), -1) {
			if strings.Contains(m[1], "--from=") {
				continue // a file of another build stage
			}
			args := strings.Fields(m[1])
			for _, src := range args[:len(args)-1] {
				switch {
				case strings.HasPrefix(src, "--"):
				case src == ".":
					for _, p := range goBuildInputs(t, context) {
						inputs[p] = true
					}
				default:
					inputs[src] = true
				}
			}
		}
		if len(inputs) == 0 {
			t.Fatalf("%s: the Dockerfile copies nothing of its context", context)
		}
		for p := range inputs {
			if dockerignoreExcludes(lines, p) {
				t.Errorf("%s: %s is left out of the build context, the build needs it", context, p)
			}
		}
	}
}

// goBuildInputs returns the files of cmd/ and internal/ that go build reads:
// the Go files that are not tests and the files they embed.
func goBuildInputs(t *testing.T, context string) []string {
	t.Helper()
	base := repoPath(t, context)
	embedRe := regexp.MustCompile(`(?m)^//go:embed\s+(.+)$`)
	var out []string
	add := func(p string) error {
		rel, err := filepath.Rel(base, p)
		if err == nil {
			out = append(out, filepath.ToSlash(rel))
		}
		return err
	}
	for _, dir := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(base, dir), func(p string, d fs.DirEntry, err error) error {
			switch {
			case err != nil:
				return err
			case d.IsDir() && d.Name() == "testdata":
				return filepath.SkipDir
			case d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go"):
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, m := range embedRe.FindAllStringSubmatch(string(b), -1) {
				for _, pattern := range strings.Fields(m[1]) {
					files, err := filepath.Glob(filepath.Join(filepath.Dir(p), pattern))
					if err != nil || len(files) == 0 {
						t.Errorf("%s: //go:embed %s matches nothing", p, pattern)
					}
					for _, f := range files {
						if err := add(f); err != nil {
							return err
						}
					}
				}
			}
			return add(p)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// dockerignoreLines returns the lines of the .dockerignore of a build
// context of the repository.
func dockerignoreLines(t *testing.T, context string) []string {
	t.Helper()
	b, err := os.ReadFile(repoPath(t, context, ".dockerignore"))
	if err != nil {
		t.Fatalf("%s: no .dockerignore, so the whole directory with its secrets goes to the image build: %v", context, err)
	}
	return strings.Split(string(b), "\n")
}

// dockerignoreExcludes reports whether the .dockerignore lines exclude name
// (a slash-separated path relative to the context): the last pattern that
// matches the path or one of its parents wins, "!" includes again, "**"
// spans directories.
func dockerignoreExcludes(lines []string, name string) bool {
	excluded := false
	for _, raw := range lines {
		p := strings.TrimSpace(raw)
		if p == "" || strings.HasPrefix(p, "#") {
			continue
		}
		neg := strings.HasPrefix(p, "!")
		p = strings.TrimPrefix(path.Clean("/"+strings.TrimPrefix(p, "!")), "/")
		re := dockerignoreRegexp(p)
		for cand := name; ; {
			if re.MatchString(cand) {
				excluded = !neg
				break
			}
			i := strings.LastIndex(cand, "/")
			if i < 0 {
				break
			}
			cand = cand[:i]
		}
	}
	return excluded
}

// dockerignoreRegexp translates a .dockerignore pattern: "*" and "?" stay
// within one path element, "**/" spans any number of them.
func dockerignoreRegexp(p string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(p); i++ {
		switch c := p[i]; {
		case c == '*' && i+1 < len(p) && p[i+1] == '*':
			i++
			if i+1 < len(p) && p[i+1] == '/' {
				i++
				b.WriteString("(.*/)?")
			} else {
				b.WriteString(".*")
			}
		case c == '*':
			b.WriteString("[^/]*")
		case c == '?':
			b.WriteString("[^/]")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	return regexp.MustCompile(b.String())
}

// TestAudit25e_WebAPI_ListensOnWebNetworkOnly: in the examples with web
// containers the API of the core for them listens on the address of the
// core in the internal network "web" alone, not on every network of the
// core container such as "apps" (finding E-36).
func TestAudit25e_WebAPI_ListensOnWebNetworkOnly(t *testing.T) {
	for _, ex := range []string{"proxy-admin", "vault", "standalone"} {
		var core composeService
		for _, svc := range composeServices(t, repoPath(t, "deploy", "compose", ex+".yml")) {
			if svc.name == "aldap" {
				core = svc
			}
		}
		addr := match1(t, `(?m)^      web:\s*\n\s+ipv4_address: ([0-9.]+)`, core.key("networks"), ex+": address of the core in the network web")
		cfg, _ := exampleConfig(t, ex)
		host, _, err := net.SplitHostPort(cfg.Web.Listen)
		if err != nil {
			t.Fatal(err)
		}
		if host != addr {
			t.Errorf("%s: web.listen %q binds every network of the core; want %s:<port> (network web only)", ex, cfg.Web.Listen, addr)
		}
	}
}

// TestAudit25e_SecretFiles_CreatedPrivate: the first-start commands of
// docs/web.md create every secret file and its directory readable by the
// owner alone (finding E-37): umask 077, set in a subshell so that the shell
// of the operator keeps its own, comes before each command that writes
// into a secrets directory or creates one.
func TestAudit25e_SecretFiles_CreatedPrivate(t *testing.T) {
	doc := repoFile(t, filepath.Join("docs", "web.md"))
	start := strings.Index(doc, "\n## Running in containers")
	if start < 0 {
		t.Fatal("docs/web.md: no section Running in containers")
	}
	section := doc[start+1:]
	if end := strings.Index(section[3:], "\n## "); end >= 0 {
		section = section[:end+3]
	}
	write := regexp.MustCompile(`>\s*\S*secrets/\S+|\bcp\s+\S+\s+\S*secrets/|-(?:key)?out\s+\S*secrets/|\bmkdir\b.*\bsecrets\b`)
	umask := regexp.MustCompile(`(^|[\s;(])umask 0?077\b`)
	writes := 0
	for _, block := range strings.Split(section, "```sh")[1:] {
		block, _, _ = strings.Cut(block, "```")
		depth, private := 0, false
		for line := range strings.Lines(block) {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			code, _, _ := strings.Cut(line, " #")
			opens := strings.Count(code, "(")
			if umask.MatchString(code) {
				if depth+opens == 0 {
					t.Errorf("docs/web.md sets umask 077 outside a subshell: %s", strings.TrimSpace(line))
				}
				private = true
			}
			if write.MatchString(code) {
				writes++
				if !private {
					t.Errorf("docs/web.md writes a secret readable by every user (no umask 077 before it): %s", strings.TrimSpace(line))
				}
			}
			if depth += opens - strings.Count(code, ")"); depth <= 0 {
				depth, private = 0, false
			}
		}
	}
	if writes == 0 {
		t.Fatal("docs/web.md: no command writes a secret file")
	}
}

// TestAudit25e_ContainerLogs_Bounded: every service of the examples keeps
// its log within the size limit of docker-compose.yml (finding E-38):
// without it the requests to the published ports fill the disk that also
// holds the store volume.
func TestAudit25e_ContainerLogs_Bounded(t *testing.T) {
	keyLines := func(s string) string {
		var b strings.Builder
		for line := range strings.Lines(s) {
			if l := strings.TrimSpace(line); l != "" && !strings.HasPrefix(l, "#") {
				b.WriteString(line)
			}
		}
		return strings.TrimSpace(b.String())
	}
	root := composeServices(t, repoPath(t, "docker-compose.yml"))
	if len(root) != 1 || !strings.Contains(root[0].key("logging"), "max-size") {
		t.Fatalf("docker-compose.yml: no service with a log size limit")
	}
	want := keyLines(root[0].key("logging"))
	for _, f := range composeExamples(t) {
		for _, svc := range composeServices(t, f) {
			if got := keyLines(svc.key("logging")); got != want {
				t.Errorf("%s: %s: logging %q, want the limits of docker-compose.yml %q", svc.file, svc.name, got, want)
			}
		}
	}
}
