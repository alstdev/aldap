package config

import "testing"

// TestValidate_SealDir covers privacy.seal_dir (SPEC §42.4): a directory of
// its own, outside the store and its copies, and a file no output may
// overwrite.
func TestValidate_SealDir(t *testing.T) {
	t.Parallel()
	const path = "privacy.seal_dir"
	seals := func(dir string) string { return "[privacy]\nseal_dir = \"" + dir + "\"\n" }
	const backup = "[store.backup]\ndir = \"/var/backups/aldap\"\n"
	for _, tt := range []struct {
		name, body, path, msg string // msg "" = valid
		warn                  bool   // the warning without seals
	}{
		{"standalone_off", standaloneTOML, "", "", true},
		{"proxy_off", minimalTOML, "", "", false},
		{"on", standaloneTOML + backup + seals("/var/lib/aldap-seals"), "", "", false},
		{"no_store", minimalTOML + seals("/var/lib/aldap-seals"), path, "[store] is required", false},
		{"relative", standaloneTOML + seals("seals"), path, "absolute path", false},
		{"same_as_store", standaloneTOML + seals("/var/lib/aldap/store"), path, "its own directory", false},
		{"inside_store", standaloneTOML + seals("/var/lib/aldap/store/seals"), path, "its own directory", false},
		{"holds_store", standaloneTOML + seals("/var/lib/aldap/"), path, "its own directory", false},
		{"same_as_copies", standaloneTOML + backup + seals("/var/backups/aldap"), path, "outside /var/backups/aldap", false},
		{"next_to_store", standaloneTOML + seals("/var/lib/aldap/store-seals"), "", "", false},
		{"events_file", standaloneTOML + seals("/var/lib/aldap-seals") + "[events.file]\nenabled = true\npath = \"/var/lib/aldap-seals/" + SealsFile + "\"\n",
			"events.file.path", "the file of the seals", false},
		{"events_file_list", standaloneTOML + seals("/var/lib/aldap-seals") + "[events.file]\nenabled = true\npath = \"/var/lib/aldap-seals/" + EndedFile + "\"\n",
			"events.file.path", "the list of deleted and blocked people", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rep := validate(mustLoad(t, tt.body))
			if got := hasIssue(rep.Warnings, path, "gets no seals"); got != tt.warn {
				t.Errorf("warning = %v, want %v (%v)", got, tt.warn, rep.Warnings)
			}
			switch {
			case tt.msg == "" && !rep.OK():
				t.Errorf("want valid, got %v", rep.Errors)
			case tt.msg != "" && !hasIssue(rep.Errors, tt.path, tt.msg):
				t.Errorf("want error containing %q at %s; got %v", tt.msg, tt.path, rep.Errors)
			}
		})
	}
}
