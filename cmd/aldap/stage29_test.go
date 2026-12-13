package main

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"aldap/internal/config"
	"aldap/internal/ldapfilter"
)

// Stage 29a: the example deploy/compose/standalone.yml (SPEC §29.6).
// Stage 29b: the Linux server of docs/standalone.md (deploy/linux-client).

// TestComposeExample_Standalone: the core in standalone mode with the panel
// and the user page (pagesExample), the own directory and no other: no
// upstream, no directory password among the secrets, the bases of the
// profile inside the root of the directory, the Linux fields on.
func TestComposeExample_Standalone(t *testing.T) {
	cfg := pagesExample(t, "standalone")
	if len(cfg.Upstreams) != 0 || cfg.Migration.URL != "" {
		t.Errorf("upstreams %d, migration.url %q: the own directory reads no other", len(cfg.Upstreams), cfg.Migration.URL)
	}
	root, err := ldapfilter.ParseDN(cfg.Directory.Local.BaseDN)
	if err != nil || root.Depth() == 0 {
		t.Fatalf("directory.local.base_dn %q: %v", cfg.Directory.Local.BaseDN, err)
	}
	if !cfg.Directory.Local.UniqueMail || !cfg.Directory.Posix.Enabled {
		t.Errorf("unique_mail %v, posix.enabled %v", cfg.Directory.Local.UniqueMail, cfg.Directory.Posix.Enabled)
	}
	for name, p := range cfg.Profiles {
		for _, b := range p.Bases {
			dn, err := ldapfilter.ParseDN(b)
			if err != nil || !dn.IsUnder(root) {
				t.Errorf("profile %s: base %q is not under %s", name, b, cfg.Directory.Local.BaseDN)
			}
		}
	}
	for _, svc := range composeServices(t, repoPath(t, "deploy", "compose", "standalone.yml")) {
		if slices.Contains(svc.list("secrets"), "ad_pass") {
			t.Errorf("%s: the secret ad_pass of a directory server", svc.name)
		}
	}
	// The header of the Compose file says that the store is the only copy
	// of the directory and where its backup is described.
	head := repoFile(t, filepath.Join("deploy", "compose", "standalone.yml"))
	if !strings.Contains(head, "only copy of the directory") || !strings.Contains(head, `"Backup and restore"`) {
		t.Error("standalone.yml does not say that the store is the only copy of the directory")
	}
}

// TestLinuxClient_DocsInSync: the settings docs/standalone.md gives for a
// Linux server are the files the bench of `make integration-linux` tests,
// word for word (a block inside a list item is indented by three spaces).
func TestLinuxClient_DocsInSync(t *testing.T) {
	doc := repoFile(t, filepath.Join("docs", "standalone.md"))
	for _, name := range []string{"profile.toml", "sssd.conf", "sshd_config", "pam_sshd"} {
		want := repoFile(t, filepath.Join("deploy", "linux-client", name))
		var indented strings.Builder
		for line := range strings.Lines(want) {
			if strings.TrimSpace(line) != "" {
				indented.WriteString("   ")
			}
			indented.WriteString(line)
		}
		if !strings.Contains(doc, "\n"+want+"```") && !strings.Contains(doc, "\n"+indented.String()+"   ```") {
			t.Errorf("docs/standalone.md has no block equal to deploy/linux-client/%s", name)
		}
	}
}

// TestLinuxClient_ProfileFitsExample: the profile of a Linux server,
// added to the configuration of standalone.yml as docs/standalone.md
// says, is valid and draws no warning.
func TestLinuxClient_ProfileFitsExample(t *testing.T) {
	_, text := exampleConfig(t, "standalone")
	text += "\n" + repoFile(t, filepath.Join("deploy", "linux-client", "profile.toml"))
	path := filepath.Join(t.TempDir(), "aldap.toml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadFile(path, true)
	if err != nil {
		t.Fatal(err)
	}
	rep := (config.Validator{}).Validate(cfg)
	if !rep.OK() {
		t.Fatalf("configuration invalid:\n%s", rep.Error())
	}
	for _, w := range rep.Warnings {
		// The secret file exists in the container only.
		if strings.HasPrefix(w.Path, "profile.linux") && w.Path != "profile.linux.client_bind.password_file" {
			t.Errorf("warning: %s", w)
		}
	}
	p := cfg.Profiles["linux"]
	if p.VirtualBase == "" || !p.UserBind.RequireMembership || slices.Contains(p.Attrs.Allow, "mail") {
		t.Errorf("profile linux: virtual_base %q, require_membership %v, allow %v", p.VirtualBase, p.UserBind.RequireMembership, p.Attrs.Allow)
	}
	if g := p.Groups["aldap-users"]; g.ObjectClass != "posixGroup" || g.GIDNumber != cfg.Directory.Posix.GIDMin {
		t.Errorf("group aldap-users: %q %d, want posixGroup with the gidNumber of the first group", g.ObjectClass, g.GIDNumber)
	}
}

// composeMemory returns mem_limit and GOMEMLIMIT of the aldap service of
// the standalone example, in bytes.
func composeMemory(t *testing.T) (limit, goLimit int64) {
	t.Helper()
	for _, svc := range composeServices(t, repoPath(t, "deploy", "compose", "standalone.yml")) {
		if svc.name != "aldap" {
			continue
		}
		m := regexp.MustCompile(`(?m)^    mem_limit: (\d+)([mg])$`).FindStringSubmatch(svc.body)
		g := regexp.MustCompile(`(?m)^      GOMEMLIMIT: (\d+)MiB$`).FindStringSubmatch(svc.body)
		if m == nil || g == nil {
			t.Fatalf("aldap service: mem_limit %q, GOMEMLIMIT %q", m, g)
		}
		limit, _ = strconv.ParseInt(m[1], 10, 64)
		limit <<= map[string]int{"m": 20, "g": 30}[m[2]]
		goLimit, _ = strconv.ParseInt(g[1], 10, 64)
		return limit, goLimit << 20
	}
	t.Fatal("no aldap service in deploy/compose/standalone.yml")
	return 0, 0
}

// TestComposeExample_Standalone_MemoryLimit: the Go runtime of the example
// is kept under the limit of its container, with room for the password
// checks that run at once.
func TestComposeExample_Standalone_MemoryLimit(t *testing.T) {
	t.Parallel()
	limit, goLimit := composeMemory(t)
	hash := pagesExample(t, "standalone").Vault.Hash
	checks := int64(hash.Memory) * int64(hash.MaxParallel)
	if goLimit >= limit || goLimit < 2*checks {
		t.Errorf("GOMEMLIMIT %d MiB: want below mem_limit %d MiB and at least twice the password checks at once (%d MiB)", goLimit>>20, limit>>20, checks>>20)
	}
}
