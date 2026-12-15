package main

import (
	"os"
	"path/filepath"
	"slices"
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
	// Each posixGroup takes the gidNumber of its one group of the own
	// directory: none is typed (TESTING.md 209).
	for _, name := range []string{"aldap-users", "linux-users"} {
		if g := p.Groups[name]; g.ObjectClass != "posixGroup" || g.GIDNumber != 0 || !config.OwnGroupGID(cfg, g) {
			t.Errorf("group %s: %q gid_number %d, want posixGroup with the number of its group of the own directory", name, g.ObjectClass, g.GIDNumber)
		}
	}
	if got := p.Groups["aldap-users"].Members.ADGroups; len(got) != 1 || got[0] != "cn="+cfg.Directory.Posix.PrimaryGroup+",ou=groups,dc=example,dc=org" {
		t.Errorf("aldap-users takes its number from %v, want the primary group", got)
	}
}

// TestComposeExample_Standalone_MemoryLimit: the Go runtime of the example
// is kept under the limit of its container, with room for the password
// checks that run at once.
func TestComposeExample_Standalone_MemoryLimit(t *testing.T) {
	t.Parallel()
	limit, goLimit := composeMemory(t, "standalone.yml")
	hash := pagesExample(t, "standalone").Vault.Hash
	checks := int64(hash.Memory) * int64(hash.MaxParallel)
	if goLimit >= limit || goLimit < 2*checks {
		t.Errorf("GOMEMLIMIT %d MiB: want below mem_limit %d MiB and at least twice the password checks at once (%d MiB)", goLimit>>20, limit>>20, checks>>20)
	}
}
