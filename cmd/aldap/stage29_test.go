package main

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"aldap/internal/ldapfilter"
)

// Stage 29a: the example deploy/compose/standalone.yml (SPEC §29.6).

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
