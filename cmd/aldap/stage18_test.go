package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Stage 18: compliance of CI, Compose files, images and the version with the
// shared rules (.claude/rules, docs/DECISIONS.md 2026-12-08).

func repoPath(t *testing.T, elem ...string) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join(append([]string{"..", ".."}, elem...)...))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func workflowFiles(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(repoPath(t, ".github", "workflows", "*.yml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("workflows: %v %v", files, err)
	}
	return files
}

// yamlBlocks splits lines into the blocks of the keys at the given indent
// below the line equal to parent ("" = top level), keyed by name.
func yamlBlocks(lines []string, parent string, indent int) map[string][]string {
	key := regexp.MustCompile(`^` + strings.Repeat(" ", indent) + `([A-Za-z0-9_.-]+):(.*)$`)
	out := map[string][]string{}
	inside := parent == ""
	cur := ""
	for _, l := range lines {
		if parent != "" && l == parent {
			inside = true
			continue
		}
		if !inside {
			continue
		}
		if strings.TrimSpace(l) == "" || strings.HasPrefix(strings.TrimSpace(l), "#") {
			if cur != "" {
				out[cur] = append(out[cur], l)
			}
			continue
		}
		lead := len(l) - len(strings.TrimLeft(l, " "))
		if parent != "" && lead < indent {
			break
		}
		if m := key.FindStringSubmatch(l); m != nil {
			cur = m[1]
			out[cur] = []string{l}
			continue
		}
		if cur != "" && lead > indent {
			out[cur] = append(out[cur], l)
		}
	}
	return out
}

// yamlPlainFaults lists the lines of a workflow whose unquoted value holds
// ": ", which ends the file for a YAML reader: GitHub then starts no job at
// all. Block values (| and >), quoted and flow values are left out.
func yamlPlainFaults(lines []string) []int {
	key := regexp.MustCompile(`^( *(?:- +)*)(?:([A-Za-z0-9_.-]+):(?: +(.*))?|.*)$`)
	var out []int
	block := -1
	for i, l := range lines {
		text := strings.TrimLeft(l, " ")
		if text == "" || block >= 0 && len(l)-len(text) > block {
			continue
		}
		block = -1
		m := key.FindStringSubmatch(l)
		if strings.HasPrefix(text, "#") || m[2] == "" || m[3] == "" {
			continue
		}
		value, _, _ := strings.Cut(m[3], " #")
		switch value = strings.TrimRight(value, " "); {
		case strings.ContainsRune("|>", rune(value[0])):
			block = len(m[1])
		case strings.ContainsRune(`"'{[&*`, rune(value[0])):
		case strings.Contains(value, ": ") || strings.HasSuffix(value, ":"):
			out = append(out, i+1)
		}
	}
	return out
}

// TestWorkflowsReadable: no workflow has an unquoted value that breaks it.
func TestWorkflowsReadable(t *testing.T) {
	for _, f := range workflowFiles(t) {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range yamlPlainFaults(strings.Split(string(b), "\n")) {
			t.Errorf("%s:%d: quote the value: it holds a colon before a space", filepath.Base(f), n)
		}
	}
	sample := strings.Split(`jobs:
  a:
    if: github.event_name == 'schedule'
    steps:
      - run: pip install --only-binary=:all: --require-hashes
      - run: "pip install --only-binary=:all: --require-hashes"
      - run: |
          echo a: b
        name: one: two
      - with: { ref: develop }
      - run: true # a: b`, "\n")
	if got := yamlPlainFaults(sample); !slices.Equal(got, []int{5, 9}) {
		t.Errorf("faults of the sample at lines %v, want 5 and 9", got)
	}
}

// askingPackages are the packages under internal/ of the repository root whose
// code, tests left out, sends a search or a bind to a directory server.
func askingPackages(t *testing.T, root string) []string {
	t.Helper()
	asks := regexp.MustCompile(`\bldap\.New(Search|SimpleBind)Request\(|\bupstream\.SearchRequest\{|\.UserBind\(`)
	var out []string
	err := filepath.WalkDir(filepath.Join(root, "internal"), func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil || !asks.Match(b) {
			return err
		}
		rel, err := filepath.Rel(root, filepath.Dir(p))
		out = append(out, filepath.ToSlash(rel))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// TestSambaWorkflow_Packages: a pull request that changes a package that asks
// the directory runs the tests against Samba AD, and the filter names no
// package that is not there: the nightly run takes the default branch only.
func TestSambaWorkflow_Packages(t *testing.T) {
	b, err := os.ReadFile(repoPath(t, ".github", "workflows", "samba.yml"))
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(b), "\n  pull_request:\n    paths:\n")
	if !ok {
		t.Fatal("samba.yml: no paths of pull requests")
	}
	var listed []string
	for l := range strings.Lines(rest) {
		p, ok := strings.CutPrefix(strings.TrimRight(l, "\n"), "      - ")
		if !ok {
			break
		}
		if strings.HasPrefix(p, "internal/") {
			listed = append(listed, strings.TrimSuffix(p, "/**"))
		}
	}
	slices.Sort(listed)
	want := askingPackages(t, repoPath(t))
	if len(want) == 0 {
		t.Fatal("no package asks the directory")
	}
	if !slices.Equal(listed, want) {
		t.Errorf("samba.yml runs on changes of %v, the directory is asked by %v", listed, want)
	}
}

// TestWorkflowsHardening: every workflow starts with read-only permissions,
// cancels superseded pull request runs, every job has a timeout (a job that
// calls a reusable workflow gets it from the called job), and every checkout
// leaves no credentials behind (.claude/rules/security.md, testing.md).
func TestWorkflowsHardening(t *testing.T) {
	cancel := "cancel-in-progress: ${{ github.event_name == 'pull_request' }}"
	timeout := regexp.MustCompile(`(?m)^    timeout-minutes: [1-9][0-9]*$`)
	for _, f := range workflowFiles(t) {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		name, s := filepath.Base(f), string(b)
		if !strings.Contains(s, "\npermissions:\n  contents: read\n") {
			t.Errorf("%s: no top-level permissions: contents: read", name)
		}
		if !strings.Contains(s, cancel) {
			t.Errorf("%s: no concurrency group with %q", name, cancel)
		}
		lines := strings.Split(s, "\n")
		jobs := yamlBlocks(lines, "jobs:", 2)
		if len(jobs) == 0 {
			t.Errorf("%s: no jobs found", name)
		}
		for job, body := range jobs {
			text := strings.Join(body, "\n")
			if regexp.MustCompile(`(?m)^    uses: `).MatchString(text) {
				continue
			}
			if !timeout.MatchString(text) {
				t.Errorf("%s: job %s has no timeout-minutes", name, job)
			}
		}
		for i, l := range lines {
			if !strings.Contains(l, "uses: actions/checkout@") {
				continue
			}
			indent := len(l) - len(strings.TrimLeft(l, " -"))
			ok := false
			for _, next := range lines[i+1:] {
				trimmed := strings.TrimLeft(next, " ")
				lead := len(next) - len(trimmed)
				if strings.TrimSpace(next) != "" && (lead < indent || strings.HasPrefix(trimmed, "- ")) {
					break
				}
				if strings.Contains(next, "persist-credentials: false") {
					ok = true
				}
			}
			if !ok {
				t.Errorf("%s:%d: checkout without persist-credentials: false", name, i+1)
			}
		}
	}
}

// TestWorkflowsHardening_Detects: the checks above report a job without a
// timeout and a checkout that keeps credentials.
func TestWorkflowsHardening_Detects(t *testing.T) {
	wf := strings.Split(`jobs:
  a:
    runs-on: x
    steps:
      - uses: actions/checkout@0123
      - run: true
  b:
    uses: ./.github/workflows/other.yml
  c:
    runs-on: x
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@0123
        with: { persist-credentials: false }`, "\n")
	jobs := yamlBlocks(wf, "jobs:", 2)
	if got := slices.Sorted(func(yield func(string) bool) {
		for k := range jobs {
			if !yield(k) {
				return
			}
		}
	}); !slices.Equal(got, []string{"a", "b", "c"}) {
		t.Fatalf("jobs %v", got)
	}
	if strings.Contains(strings.Join(jobs["a"], "\n"), "timeout-minutes") {
		t.Error("job a has a timeout")
	}
	if !strings.Contains(strings.Join(jobs["c"], "\n"), "persist-credentials: false") {
		t.Error("job c lost its checkout options")
	}
}

// TestDependabotEcosystems: weekly updates for every ecosystem of the
// repository; minor and patch version updates grouped, security updates never
// (groups apply to version updates only), majors left out of the groups;
// version updates go to the branch develop.
func TestDependabotEcosystems(t *testing.T) {
	s := repoFile(t, ".github/dependabot.yml")
	entries := strings.Split(s, "  - package-ecosystem: ")[1:]
	type eco struct{ kind, dirs string }
	got := make([]eco, 0, len(entries))
	for _, e := range entries {
		kind := strings.TrimSpace(strings.SplitN(e, "\n", 2)[0])
		dirs := match1(t, `(?m)^    director(?:y|ies): (.+)$`, e, kind+" directory")
		got = append(got, eco{kind, dirs})
		for _, want := range []string{
			"schedule: { interval: weekly }",
			"applies-to: version-updates",
			"update-types: [minor, patch]",
			"target-branch: develop",
		} {
			if !strings.Contains(e, want) {
				t.Errorf("%s %s: missing %q", kind, dirs, want)
			}
		}
		if strings.Contains(e, "major") || strings.Contains(e, "security-updates") {
			t.Errorf("%s %s: majors or security updates are grouped", kind, dirs)
		}
	}
	has := func(kind, dir string) bool {
		for _, g := range got {
			if g.kind == kind && (g.dirs == dir || strings.Contains(g.dirs, dir+",") || strings.Contains(g.dirs, dir+"]")) {
				return true
			}
		}
		return false
	}
	if !has("github-actions", "/") {
		t.Error("github-actions is not updated")
	}
	root := repoPath(t)
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "dist", "artifacts", "secrets", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(root, filepath.Dir(p))
		dir := "/" + filepath.ToSlash(rel)
		if rel == "." {
			dir = "/"
		}
		switch d.Name() {
		case "go.mod":
			if !has("gomod", dir) {
				t.Errorf("go.mod in %s: no gomod update", dir)
			}
		case "Dockerfile":
			if !has("docker", dir) {
				t.Errorf("Dockerfile in %s: no docker update", dir)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestVersionInSync: VERSION is MAJOR.MINOR.PATCH, it is the newest section of
// CHANGELOG.md, and the release notes script finds that section.
func TestVersionInSync(t *testing.T) {
	v := strings.TrimSpace(repoFile(t, "VERSION"))
	if !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(v) {
		t.Fatalf("VERSION %q is not MAJOR.MINOR.PATCH", v)
	}
	top := match1(t, `(?m)^## \[([^\]]+)\]`, repoFile(t, "CHANGELOG.md"), "CHANGELOG section")
	if top != v {
		t.Errorf("newest CHANGELOG section [%s], VERSION %s", top, v)
	}
	if strings.Contains(repoFile(t, "CHANGELOG.md"), "## [Unreleased]") {
		t.Error("CHANGELOG.md has an [Unreleased] section: every change carries its version")
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	cmd := exec.CommandContext(t.Context(), "bash", repoPath(t, "scripts", "release-notes.sh"), "v"+v, repoPath(t, "CHANGELOG.md"))
	out, err := cmd.Output()
	if err != nil || len(bytes.TrimSpace(out)) == 0 {
		t.Errorf("release-notes.sh v%s: %v %q", v, err, out)
	}
}

// changeClass returns the two answers of scripts/changes.sh.
func changeClass(t *testing.T, paths ...string) (docsOnly bool, docTests string) {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	cmd := exec.CommandContext(t.Context(), "bash", append([]string{repoPath(t, "scripts", "changes.sh")}, paths...)...)
	cmd.Stdin = strings.NewReader("")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("changes.sh %v: %v", paths, err)
	}
	m := regexp.MustCompile(`^docs_only=(true|false)\ndoc_tests=(.*)\n$`).FindStringSubmatch(string(out))
	if m == nil || m[1] == "true" && m[2] != "" {
		t.Fatalf("changes.sh %v: %q", paths, out)
	}
	return m[1] == "true", m[2]
}

func docsOnly(t *testing.T, paths ...string) bool {
	t.Helper()
	only, _ := changeClass(t, paths...)
	return only
}

// TestChanges_Classify: documentation-only means every path is under docs/
// or a .md file, and none of them is read by code.
func TestChanges_Classify(t *testing.T) {
	cases := []struct {
		paths []string
		want  bool
	}{
		{[]string{"docs/cache.md"}, true},
		{docRecords, true},
		{[]string{"docs/AUDIT.md", "docs/vault.md"}, false},
		{[]string{"SPEC.md", "docs/notify.md", "deploy/samba-dc/README.md"}, true},
		{nil, false},
		{[]string{"docs/cache.md", "cmd/aldap/main.go"}, false},
		{[]string{"docs/config.md"}, false},
		{[]string{"docs/podman.md"}, false},
		{[]string{"docs/parity.md"}, false},
		{[]string{"docs/openapi.yaml"}, false},
		{[]string{"docs/events.schema.json"}, false},
		{[]string{"docs/ui/mockups/admin.html"}, false},
		{[]string{"CHANGELOG.md"}, false},
		{[]string{".github/workflows/ci.yml"}, false},
		{[]string{"VERSION"}, false},
	}
	for _, c := range cases {
		if got := docsOnly(t, c.paths...); got != c.want {
			t.Errorf("%v: docs_only=%v, want %v", c.paths, got, c.want)
		}
	}
}

// TestDocsReadByCodeListed: a documentation file that code, a test or a build
// reads (a relative path in a Go string, a filepath.Join with "docs", an
// embed, a repoFile argument, a path in a script, the Makefile or a workflow)
// is not documentation-only for scripts/changes.sh.
func TestDocsReadByCodeListed(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	root := repoPath(t)
	goRes := []*regexp.Regexp{
		regexp.MustCompile(`"(?:\.\./)+((?:docs/)?[A-Za-z0-9_./-]+\.(?:md|ya?ml|json|html|css|js))"`),
		regexp.MustCompile(`"docs",\s*((?:"[A-Za-z0-9_.-]+",?\s*)+)\)`),
		regexp.MustCompile(`(?:repoFile|docSection)\(t, "([A-Za-z0-9_./-]+\.md)"[,)]`),
		regexp.MustCompile(`(?m)^//go:embed\s+(.+)$`),
	}
	trailingComment := regexp.MustCompile(`\s+#\s.*$`)
	otherRe := regexp.MustCompile(`(?:^|[\s"'=(])((?:docs/[A-Za-z0-9_./*-]+)|(?:[A-Z][A-Z_]+\.md))`)
	found := map[string]string{}
	add := func(p, from string) {
		p = strings.TrimPrefix(filepath.ToSlash(filepath.Clean(p)), "./")
		if !strings.HasPrefix(p, "docs/") && !strings.HasSuffix(p, ".md") {
			return
		}
		if _, err := os.Stat(filepath.Join(root, p)); err == nil {
			found[p] = from
		}
	}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			switch d.Name() {
			case ".git", "dist", "artifacts", "secrets", "testdata", "docs":
				return filepath.SkipDir
			}
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		switch {
		case strings.HasSuffix(p, ".go"):
			for _, re := range goRes {
				for _, m := range re.FindAllStringSubmatch(string(b), -1) {
					if strings.Contains(m[0], `"docs",`) {
						parts := regexp.MustCompile(`"([^"]+)"`).FindAllStringSubmatch(m[1], -1)
						segs := []string{"docs"}
						for _, s := range parts {
							segs = append(segs, s[1])
						}
						add(strings.Join(segs, "/"), rel)
						continue
					}
					for _, f := range strings.Fields(m[1]) {
						add(f, rel)
					}
				}
			}
		case strings.HasSuffix(p, ".sh") || d.Name() == "Makefile" || strings.HasPrefix(rel, ".github/workflows/"):
			for _, l := range strings.Split(string(b), "\n") {
				// Comments, whole-line and trailing, name files without reading them.
				l = trailingComment.ReplaceAllString(l, "")
				if strings.HasPrefix(strings.TrimSpace(l), "#") {
					continue
				}
				for _, m := range otherRe.FindAllStringSubmatch(l, -1) {
					add(m[1], rel)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"docs/config.md", "docs/openapi.yaml", "docs/events.schema.json", "CHANGELOG.md"} {
		if _, ok := found[want]; !ok {
			t.Errorf("the scan did not find the read of %s", want)
		}
	}
	for p, from := range found {
		if docsOnly(t, p) {
			t.Errorf("%s is read by %s but scripts/changes.sh treats it as documentation-only", p, from)
		}
	}
}

type composeService struct {
	file, name string
	body       string
}

// composeServices returns the services of a Compose file with the bodies of
// the anchors they merge (<<: *name) appended.
func composeServices(t *testing.T, path string) []composeService {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(b), "\n")
	anchors := map[string]string{}
	anchorRe := regexp.MustCompile(`^[A-Za-z0-9_-]+: &([A-Za-z0-9_-]+)$`)
	for i, l := range lines {
		if m := anchorRe.FindStringSubmatch(l); m != nil {
			var body []string
			for _, n := range lines[i+1:] {
				if n != "" && !strings.HasPrefix(n, " ") {
					break
				}
				body = append(body, "  "+n)
			}
			anchors[m[1]] = strings.Join(body, "\n")
		}
	}
	services := yamlBlocks(lines, "services:", 2)
	out := make([]composeService, 0, len(services))
	for name, body := range services {
		text := strings.Join(body, "\n")
		for _, m := range regexp.MustCompile(`<<: \*([A-Za-z0-9_-]+)`).FindAllStringSubmatch(text, -1) {
			text += "\n" + anchors[m[1]]
		}
		out = append(out, composeService{filepath.Base(filepath.Dir(path)) + "/" + filepath.Base(path), name, text})
	}
	return out
}

func composeFiles(t *testing.T) (base, overlays []string) {
	t.Helper()
	root := repoPath(t)
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "dist", "artifacts", "secrets", "tools":
				return filepath.SkipDir
			}
			return nil
		}
		switch n := d.Name(); {
		case n == "compose.yml" || n == "docker-compose.yml":
			base = append(base, p)
		case filepath.Base(filepath.Dir(p)) == "compose" && strings.HasSuffix(n, ".yml"):
			// The examples of deploy/compose are whole files, not overlays.
			base = append(base, p)
		case strings.HasPrefix(n, "compose.") && strings.HasSuffix(n, ".yml"):
			overlays = append(overlays, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(base) < 5 {
		t.Fatalf("compose files: %v", base)
	}
	return base, overlays
}

// composeHostPorts returns the host ports of the port mappings in a Compose
// file; a variable with a default counts with its default.
func composeHostPorts(s string) []int {
	re := regexp.MustCompile(`"(?:[0-9.]+:|\$\{[A-Z0-9_]+:-[0-9.]+\}:)?(?:\$\{[A-Z0-9_]+:-(\d+)\}|(\d+)):\d+(?:/(?:tcp|udp))?"`)
	var ports []int
	for _, m := range re.FindAllStringSubmatch(s, -1) {
		p := m[1] + m[2]
		n, err := strconv.Atoi(p)
		if err == nil {
			ports = append(ports, n)
		}
	}
	return ports
}

// TestComposeHardening: every service of every Compose file has resource
// limits and no core dumps, publishes host ports of 1024 or higher only, and
// passes no secret through environment: (.claude/rules/containers.md).
func TestComposeHardening(t *testing.T) {
	base, overlays := composeFiles(t)
	secretKey := regexp.MustCompile(`(?im)^\s+-?\s*([A-Z0-9_]*(?:PASS|PASSWORD|TOKEN|SECRET|KEY|HMAC)[A-Z0-9_]*)\s*[:=]`)
	for _, f := range append(base, overlays...) {
		s, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range composeHostPorts(string(s)) {
			if p < 1024 {
				t.Errorf("%s: host port %d is below 1024", f, p)
			}
		}
		for _, svc := range composeServices(t, f) {
			envBlock := yamlBlocks(strings.Split(svc.body, "\n"), "", 4)["environment"]
			for _, m := range secretKey.FindAllStringSubmatch(strings.Join(envBlock, "\n"), -1) {
				if !strings.HasSuffix(m[1], "_FILE") {
					t.Errorf("%s %s: environment %s looks like a secret: use secrets:", svc.file, svc.name, m[1])
				}
			}
		}
	}
	for _, f := range base {
		for _, svc := range composeServices(t, f) {
			for _, re := range []string{
				`(?m)^\s+mem_limit: \d+[kmg]$`,
				`(?m)^\s+cpus: [0-9.]+$`,
				`(?m)^\s+pids_limit: \d+$`,
				`(?m)^\s+ulimits:\n\s+core: 0$`,
			} {
				if !regexp.MustCompile(re).MatchString(svc.body) {
					t.Errorf("%s %s: no %s", svc.file, svc.name, re)
				}
			}
		}
	}
}

// TestComposeHostPorts_Parse: the port parser sees defaults of variables,
// addresses and protocols.
func TestComposeHostPorts_Parse(t *testing.T) {
	s := `ports:
  - "${ALDAP_LDAPS_PORT:-1636}:636"
  - "127.0.0.1:8636:8636"
  - "636:636"
  - "8888:7777/udp"
  - "${ALDAP_ADMIN_ADDR:-127.0.0.1}:${ALDAP_ADMIN_PORT:-8443}:8443"
  - "${ALDAP_ADMIN_ADDR:-127.0.0.1}:443:8443"
ports: ["127.0.0.1:6636:636"]`
	if got, want := composeHostPorts(s), []int{1636, 8636, 636, 8888, 8443, 443, 6636}; !slices.Equal(got, want) {
		t.Errorf("ports %v, want %v", got, want)
	}
}

// TestDockerfileBaseDigests: a DHI base image takes a digest build argument,
// and build.sh passes each of them; every other base image of every
// Dockerfile has its digest in the FROM line, where Dependabot updates it.
// The public golang image has the Go of go.mod.
func TestDockerfileBaseDigests(t *testing.T) {
	build := repoFile(t, "build.sh")
	from := regexp.MustCompile(`(?m)^FROM (\S+)`)
	arg := regexp.MustCompile(`\$\{([A-Z_]+_DIGEST):\+@\$\{([A-Z_]+_DIGEST)\}\}$`)
	pinned := regexp.MustCompile(`^[a-z0-9./-]+:[\w.-]+@sha256:[0-9a-f]{64}$`)
	found := map[string][]string{}
	for _, f := range dockerfiles(t) {
		docker := repoFile(t, f)
		for _, m := range from.FindAllStringSubmatch(docker, -1) {
			if m[1] == "scratch" {
				continue
			}
			found[f] = append(found[f], m[1])
			if !strings.HasPrefix(m[1], "dhi.io/") {
				if !pinned.MatchString(m[1]) {
					t.Errorf("%s: FROM %s has no digest of its own", f, m[1])
				}
				continue
			}
			d := arg.FindStringSubmatch(m[1])
			if d == nil || d[1] != d[2] {
				t.Errorf("%s: FROM %s: no digest build argument", f, m[1])
				continue
			}
			if !strings.Contains(docker, "ARG "+d[1]+"=") {
				t.Errorf("%s: no ARG %s before FROM", f, d[1])
			}
			if !strings.Contains(build, `--build-arg "`+d[1]+`=`) {
				t.Errorf("build.sh does not pass %s", d[1])
			}
		}
	}
	if len(found["Dockerfile"]) != 4 || len(found) != 4 {
		t.Errorf("base images %v, want 4 in Dockerfile and one in each of 3 others", found)
	}
	if bench := repoFile(t, "deploy/samba-dc/compose.yml"); strings.Contains(bench, "args:") {
		t.Error("the Samba bench passes a build argument its Dockerfile does not have")
	}
	if minor := match1(t, `(?m)^go (\d+\.\d+)`, repoFile(t, "go.mod"), "go of go.mod"); !strings.HasPrefix(goImage(t), "golang:"+minor+"-alpine@") {
		t.Errorf("the image %s is not of go %s", goImage(t), minor)
	}
}

// dockerfiles lists the Dockerfiles of the repository.
func dockerfiles(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, pattern := range []string{"Dockerfile", "*/Dockerfile", "*/*/Dockerfile"} {
		m, err := filepath.Glob(filepath.Join(repoPath(t), pattern))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range m {
			rel, err := filepath.Rel(repoPath(t), f)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, filepath.ToSlash(rel))
		}
	}
	return out
}

// goImage is the golang image of the --plain build, tag and digest.
func goImage(t *testing.T) string {
	t.Helper()
	return match1(t, `(?m)^FROM (golang:\S+) AS build-plain$`, repoFile(t, "Dockerfile"), "golang image of Dockerfile")
}

const fakeDigest = "sha256:" + "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"

// runBuildScript runs build.sh in a copy of the files it reads, with a fake
// docker that records its arguments; inspectOut is what `docker image inspect`
// prints.
func runBuildScript(t *testing.T, inspectOut string, args []string, env ...string) (log, baseImages string, code int) {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "tools", "grype"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"build.sh", "Dockerfile", "go.mod", "VERSION", "tools/grype/Dockerfile"} {
		b, err := os.ReadFile(repoPath(t, f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, f), b, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	fake := "#!/usr/bin/env bash\n" +
		"printf '%s\\n' \"$*\" >> \"$FAKE_LOG\"\n" +
		"if [ \"$1 $2\" = \"image inspect\" ]; then cat \"$FAKE_INSPECT\"; fi\n" +
		"if [ \"$1\" = save ]; then : > \"$3\"; fi\n" +
		"if [ \"$1\" = run ]; then exit \"${FAKE_SCAN:-0}\"; fi\n"
	for name, body := range map[string]string{"docker": fake, "inspect": inspectOut} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	logFile := filepath.Join(dir, "docker.log")
	cmd := exec.CommandContext(t.Context(), "bash", "build.sh")
	cmd.Args = append(cmd.Args, args...)
	cmd.Dir = dir
	path := bin + string(os.PathListSeparator) + "/usr/bin" + string(os.PathListSeparator) + "/bin"
	cmd.Env = append([]string{"PATH=" + path, "HOME=" + dir, "FAKE_LOG=" + logFile,
		"FAKE_INSPECT=" + filepath.Join(bin, "inspect"), "NO_SIGN=1", "GIT_CEILING_DIRECTORIES=" + filepath.Dir(dir)}, env...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	l, _ := os.ReadFile(logFile)
	bi, _ := os.ReadFile(filepath.Join(dir, "dist", "base-images.txt"))
	return string(l) + "\n--- output ---\n" + out.String(), string(bi), code
}

// TestBuildScript_PinsBaseDigests: build.sh builds --dhi by the digest of the
// pulled tag (or the digest given) and --plain by the digest of Dockerfile,
// records it, and refuses a malformed or missing digest without building.
func TestBuildScript_PinsBaseDigests(t *testing.T) {
	other := "sha256:" + strings.Repeat("0f", 32)
	v := strings.TrimSpace(repoFile(t, "VERSION"))
	cases := []struct {
		name, inspect string
		args, env     []string
		code          int
		want, base    []string
	}{
		{
			name: "plain takes the digest of Dockerfile", inspect: "golang@" + fakeDigest + "\n",
			args: []string{"--plain"},
			want: []string{"pull " + goImage(t) + "\n", "--build-arg VERSION=v" + v,
				"--target plain ", "-t aldap/aldap:v" + v + "-plain", "--target plain-web ", "-t aldap/aldap-web:v" + v + "-plain"},
			base: []string{goImage(t) + "\n"},
		},
		{
			name: "dhi resolves both tags", inspect: "dhi.io/golang@" + fakeDigest + "\ndhi.io/static@" + fakeDigest + "\n",
			args: []string{"--dhi"},
			want: []string{"--build-arg DHI_GOLANG_DIGEST=" + fakeDigest, "--build-arg DHI_STATIC_DIGEST=" + fakeDigest,
				"--target dhi ", "tag aldap/aldap:v" + v + " aldap/aldap:latest", "--target dhi-web ", "tag aldap/aldap-web:v" + v + " aldap/aldap-web:latest"},
			base: []string{"dhi.io/golang:", "dhi.io/static:"},
		},
		{
			name: "given digest is pulled", inspect: "",
			args: []string{"--dhi"}, env: []string{"DHI_GOLANG_DIGEST=" + other, "DHI_STATIC_DIGEST=" + other},
			want: []string{"-dev@" + other, "--build-arg DHI_GOLANG_DIGEST=" + other, "--build-arg DHI_STATIC_DIGEST=" + other},
			base: []string{"dhi.io/golang:", "@" + other},
		},
		{
			name: "one name for both images", inspect: "golang@" + fakeDigest + "\n",
			args: []string{"--plain"}, env: []string{"WEB_IMAGE=aldap/aldap"}, code: 1,
		},
		{
			name: "malformed digest", inspect: "dhi.io/golang@" + fakeDigest + "\ndhi.io/static@" + fakeDigest + "\n",
			args: []string{"--dhi"}, env: []string{"DHI_GOLANG_DIGEST=sha256:short"}, code: 1,
		},
		{
			name: "no digest from the registry", inspect: "other/golang@" + other + "\n",
			args: []string{"--dhi"}, code: 1,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			log, base, code := runBuildScript(t, c.inspect, c.args, c.env...)
			if code != c.code {
				t.Fatalf("exit %d, want %d\n%s", code, c.code, log)
			}
			if c.code != 0 {
				if strings.Contains(log, "build --target") {
					t.Errorf("built despite the failure:\n%s", log)
				}
				return
			}
			for _, w := range c.want {
				if !strings.Contains(log, w) {
					t.Errorf("docker calls lack %q:\n%s", w, log)
				}
			}
			for _, w := range c.base {
				if !strings.Contains(base, w) {
					t.Errorf("base-images.txt %q lacks %q", base, w)
				}
			}
		})
	}
}

type secretsRun struct {
	out  string
	code int
}

func runCheckSecrets(t *testing.T, files map[string]string) secretsRun {
	t.Helper()
	for _, tool := range []string{"bash", "git", "go"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not available")
		}
	}
	dir := t.TempDir()
	git := func(args ...string) {
		cmd := exec.CommandContext(t.Context(), "git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "HOME="+dir, "GIT_CEILING_DIRECTORIES="+filepath.Dir(dir))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	git("init", "-q")
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		git("add", name)
	}
	git("-c", "user.name=test", "-c", "user.email=test@example.org", "commit", "-q", "--allow-empty", "-m", "test")
	cmd := exec.CommandContext(t.Context(), "bash", repoPath(t, "scripts", "check-secrets.sh"), dir)
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return secretsRun{buf.String(), code}
}

// TestCheckSecrets: the secret scan passes a clean history and the fake
// credentials of Go tests, and fails on a token committed anywhere, a test file
// included, without printing it. The planted values are generated at run time.
func TestCheckSecrets(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the secret scanner")
	}
	random := func(n int) string {
		b := make([]byte, n)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(b)
	}
	token := "ghp_" + random(18)
	// The generic rule of gitleaks reports a value whose entropy is 3.5
	// bits per character or more: a fake is drawn until it is well above
	// that, so the case outside tests does not depend on the draw.
	fakeTest := "S3CR3T-" + random(12)
	for shannon(fakeTest) < 4 {
		fakeTest = "S3CR3T-" + random(12)
	}
	cases := []struct {
		name  string
		files map[string]string
		code  int
	}{
		{"clean", map[string]string{"a.go": "package a\n"}, 0},
		{"test fake", map[string]string{"a_test.go": "package a\n\nconst apiKey = \"" + fakeTest + "\"\n"}, 0},
		{"token", map[string]string{"a.md": "token " + token + "\n"}, 1},
		{"token in a test", map[string]string{"a_test.go": "package a\n\nconst token = \"" + token + "\"\n"}, 1},
		{"test fake outside tests", map[string]string{"a.go": "package a\n\nconst apiKey = \"" + fakeTest + "\"\n"}, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := runCheckSecrets(t, c.files)
			if r.code != c.code {
				t.Fatalf("exit %d, want %d: %s", r.code, c.code, r.out)
			}
			if !strings.Contains(r.out, "self-test passed") {
				t.Errorf("no self-test: %s", r.out)
			}
			for _, s := range []string{token, fakeTest} {
				if strings.Contains(r.out, s) {
					t.Errorf("output leaks %q", s)
				}
			}
		})
	}
}

// shannon is the entropy of s in bits per character, as gitleaks counts
// it.
func shannon(s string) float64 {
	counts := map[rune]int{}
	n := 0
	for _, r := range s {
		counts[r]++
		n++
	}
	var h float64
	for _, c := range counts {
		p := float64(c) / float64(n)
		h -= p * math.Log2(p)
	}
	return h
}
