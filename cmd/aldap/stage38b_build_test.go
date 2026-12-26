package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestStage38b_ImageScan: build.sh scans both images with the scanner pinned
// by digest before it names them latest, pushes or signs them, and stops on a
// finding and on a scan that did not finish. The test images are scanned on
// request only.
func TestStage38b_ImageScan(t *testing.T) {
	scanner := match1(t, `(?m)^FROM (\S+@sha256:[0-9a-f]{64})$`, repoFile(t, "tools/grype/Dockerfile"), "scanner by digest")
	inspect := "golang@" + fakeDigest + "\ndhi.io/golang@" + fakeDigest + "\ndhi.io/static@" + fakeDigest + "\n"
	cases := []struct {
		name      string
		args, env []string
		scans     int
		fails     bool
		says      string
	}{
		{name: "release images", args: []string{"--dhi"}, env: []string{"PUSH=1"}, scans: 2},
		{name: "a finding", args: []string{"--dhi"}, env: []string{"PUSH=1", "FAKE_SCAN=2"}, scans: 1, fails: true, says: "a critical or high vulnerability with an available fix"},
		{name: "the scan did not run", args: []string{"--dhi"}, env: []string{"PUSH=1", "FAKE_SCAN=125"}, scans: 1, fails: true, says: "the scan did not finish (exit 125)"},
		{name: "test images", args: []string{"--plain"}, says: "not scanned"},
		{name: "test images on request", args: []string{"--plain"}, env: []string{"SCAN=1"}, scans: 2},
		{name: "test images on request, a finding", args: []string{"--plain"}, env: []string{"SCAN=1", "FAKE_SCAN=2"}, scans: 1, fails: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			log, _, code := runBuildScript(t, inspect, c.args, c.env...)
			if (code != 0) != c.fails {
				t.Fatalf("exit %d\n%s", code, log)
			}
			calls, _, _ := strings.Cut(log, "--- output ---")
			scans, last := 0, -1
			for i, l := range strings.Split(calls, "\n") {
				if !strings.HasPrefix(l, "run ") {
					continue
				}
				scans, last = scans+1, i
				if !strings.HasSuffix(l, " "+scanner+" docker-archive:/image.tar --only-fixed --fail-on high") {
					t.Errorf("scan %q", l)
				}
				for _, w := range []string{"--read-only", "--cap-drop ALL", "no-new-privileges"} {
					if !strings.Contains(l, w) {
						t.Errorf("the scanner runs without %s: %q", w, l)
					}
				}
				if strings.Contains(l, "docker.sock") {
					t.Errorf("the scanner gets the socket of the engine: %q", l)
				}
			}
			if scans != c.scans {
				t.Errorf("%d scans, want %d:\n%s", scans, c.scans, calls)
			}
			for i, l := range strings.Split(calls, "\n") {
				if (strings.HasPrefix(l, "tag ") || strings.HasPrefix(l, "push ")) && (c.fails || i < last) {
					t.Errorf("%q although not every image passed the scan:\n%s", l, calls)
				}
			}
			if !strings.Contains(log, c.says) {
				t.Errorf("the output lacks %q:\n%s", c.says, log)
			}
		})
	}
}

// TestStage38b_ComposeImages: no Compose file lets the engine fetch an image
// of the project from a registry (the project publishes none), and every
// other image is named by the administrator or built from the file.
func TestStage38b_ComposeImages(t *testing.T) {
	base, overlays := composeFiles(t)
	own := 0
	for _, f := range append(base, overlays...) {
		for _, svc := range composeServices(t, f) {
			image := svc.image()
			switch {
			case strings.Contains(image, "aldap/aldap"):
				own++
				if !strings.Contains(svc.body, "    pull_policy: never") {
					t.Errorf("%s %s: image %s without pull_policy: never", svc.file, svc.name, image)
				}
			case image != "" && svc.key("build") == "" && !strings.HasPrefix(image, "${") && !strings.Contains(image, "@sha256:"):
				t.Errorf("%s %s: image %s is neither built here nor pinned by digest", svc.file, svc.name, image)
			}
		}
	}
	if own < 13 {
		t.Errorf("%d services with an image of the project, want at least 13", own)
	}
}

func readText(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestStage38b_ToolsPinned: the tools of the build and the checks have a
// version: nothing is fetched as the latest one, and Python packages come
// from a lock file with hashes.
func TestStage38b_ToolsPinned(t *testing.T) {
	files := append(workflowFiles(t), repoPath(t, "Makefile"), repoPath(t, "build.sh"))
	scripts, err := filepath.Glob(repoPath(t, "scripts", "*.sh"))
	if err != nil {
		t.Fatal(err)
	}
	latest := regexp.MustCompile(`@latest\b|version: latest\b`)
	pip := regexp.MustCompile(`\bpip3? install\b`)
	for _, f := range append(files, scripts...) {
		for i, l := range strings.Split(readText(t, f), "\n") {
			if latest.MatchString(l) {
				t.Errorf("%s:%d: the latest version of a tool: %s", filepath.Base(f), i+1, strings.TrimSpace(l))
			}
			if pip.MatchString(l) && !strings.Contains(l, "--require-hashes -r ") {
				t.Errorf("%s:%d: a Python package without its hash: %s", filepath.Base(f), i+1, strings.TrimSpace(l))
			}
		}
	}
	lock := repoFile(t, "tools/ldap3/requirements.txt")
	pinned := regexp.MustCompile(`(?m)^([a-z0-9]+)==\S+ \\\n    --hash=sha256:[0-9a-f]{64}$`).FindAllStringSubmatch(lock, -1)
	if len(pinned) != 2 {
		t.Errorf("tools/ldap3/requirements.txt pins %d packages with a hash, want ldap3 and pyasn1", len(pinned))
	}
	makefile := match1(t, `(?m)^GOLANGCI_VERSION \?= (v\S+)$`, repoFile(t, "Makefile"), "Makefile GOLANGCI_VERSION")
	action := match1(t, `golangci/golangci-lint-action@[^\n]*\n\s+with: \{ version: (v\S+) \}`, repoFile(t, ".github/workflows/ci.yml"), "golangci-lint in ci.yml")
	if makefile != action {
		t.Errorf("golangci-lint %s in the Makefile, %s in ci.yml", makefile, action)
	}
}

// TestStage38b_UnitLimits: the units of systemd and Podman bound the memory
// and the tasks of the core and write no core dump: a dump would hold
// passwords and keys. The unit of docs/podman.md that runs podman itself has
// the same limits.
func TestStage38b_UnitLimits(t *testing.T) {
	for _, want := range []string{"\nLimitCORE=0\n", "\nMemoryMax=1G\n", "\nTasksMax=256\n", "\nEnvironment=GOMEMLIMIT=768MiB\n"} {
		if !strings.Contains(systemdUnit, want) {
			t.Errorf("the systemd unit lacks %s", strings.TrimSpace(want))
		}
	}
	for _, unit := range []string{"aldap.container", "aldap-app.container"} {
		args := " " + strings.Join(unitKeys(t, unit)["[Container]PodmanArgs"], " ") + " "
		for _, want := range []string{" --memory=1g ", " --pids-limit=256 ", " --ulimit=core=0 "} {
			if !strings.Contains(args, want) {
				t.Errorf("%s: PodmanArgs lack %s: %q", unit, strings.TrimSpace(want), args)
			}
		}
		if env := strings.Join(unitKeys(t, unit)["[Container]Environment"], " "); !strings.Contains(env, "GOMEMLIMIT=768MiB") {
			t.Errorf("%s: no GOMEMLIMIT: %q", unit, env)
		}
	}
	runs := regexp.MustCompile(`(?m)^ExecStart=\S*podman run (?:.*\\\n)*.*$`).FindAllString(repoFile(t, "docs/podman.md"), -1)
	if len(runs) == 0 {
		t.Fatal("no unit with podman run found: the test does not read the document")
	}
	for _, run := range runs {
		for _, want := range []string{" --memory=1g ", " --pids-limit=256 ", " --ulimit=core=0 ", " -e GOMEMLIMIT=768MiB "} {
			if !strings.Contains(run, want) {
				t.Errorf("docs/podman.md: a unit with podman run lacks %s", strings.TrimSpace(want))
			}
		}
	}
}

// TestStage38b_LinterRules: no security rule of the linter is off for the
// whole project (security.md): gosec is on, without a list of excluded or
// of only included rules, and nothing drops its findings by a preset.
func TestStage38b_LinterRules(t *testing.T) {
	cfg := repoFile(t, ".golangci.yml")
	if !regexp.MustCompile(`(?m)^    - gosec$`).MatchString(cfg) {
		t.Error("gosec is not in linters.enable")
	}
	for _, key := range []string{"excludes", "includes", "presets", "severity", "confidence", "disable", "exclude-generated", "generated"} {
		if regexp.MustCompile(`(?m)^\s+` + key + `:`).MatchString(cfg) {
			t.Errorf(".golangci.yml has the key %s: it switches security rules off", key)
		}
	}
	// The exceptions for product code are those with a reason above them.
	exceptions := regexp.MustCompile(`(?s)- path: (\S+)\n\s+linters:\n((?:\s+- \w+\n)+)`).FindAllStringSubmatch(cfg, -1)
	allowed := map[string]bool{`_test\.go`: true, "internal/testdir/": true, "cmd/aldapctl/": true}
	if len(exceptions) == 0 {
		t.Fatal("no exceptions found: the test does not read the file")
	}
	for _, m := range exceptions {
		if strings.Contains(m[2], "gosec") && !allowed[m[1]] {
			t.Errorf("gosec is off for %s", m[1])
		}
	}
}
