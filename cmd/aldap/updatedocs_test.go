package main

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"aldap/internal/config"
)

// TestUpdateInstruction_Keys: docs/update-from-0.19.md names only keys that
// exist, the settings of its step 4 are accepted as they are written, and each
// key whose absence closes a sign-in has its step (scenario 687).
func TestUpdateInstruction_Keys(t *testing.T) {
	b, err := os.ReadFile(repoPath(t, "docs", "update-from-0.19.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	known := map[string]bool{}
	for _, k := range config.Keys() {
		for _, part := range strings.FieldsFunc(k.Path, func(r rune) bool { return strings.ContainsRune(".[]<>", r) }) {
			known[part] = true
		}
	}
	// The keys of the web containers, the kinds of events, the reasons of
	// refusals, the keys of Compose, what a program of the system prints, and
	// the key the update removes.
	other := map[string]bool{"id_attribute": true, "hsts_include_subdomains": true, "trusted_proxies": true, "api_denied": true, "api_call": true, "driver_opts": true, "stop_grace_period": true, "unknown_account": true}
	checked := 0
	for _, m := range regexp.MustCompile("`(?:\\[[a-z.<>\\[\\]]+\\] )?([a-z]+(?:_[a-z]+)+)(?: = [^`]*)?`").FindAllStringSubmatch(text, -1) {
		checked++
		if !known[m[1]] && !other[m[1]] {
			t.Errorf("the instruction names %s, which is no key", m[1])
		}
	}
	if checked < 20 {
		t.Errorf("found %d keys in the instruction", checked)
	}
	_, step4, _ := strings.Cut(text, "\n## Step 4.")
	_, block, _ := strings.Cut(step4, "```toml\n")
	block, _, _ = strings.Cut(block, "```")
	for _, k := range []string{"data_location", "require_membership"} {
		if !strings.Contains(block, k+" = ") {
			t.Errorf("step 4 does not set %s", k)
		}
	}
	if !strings.Contains(text, "`transition_until` in `[profile.<name>]`") {
		t.Error("step 2 does not name transition_until")
	}
	_, err = config.Loader{ReadFile: func(string) ([]byte, error) { return []byte(block), nil }, Environ: func() []string { return nil }}.Load("aldap.toml", true)
	if err != nil {
		t.Errorf("the settings of step 4: %v", err)
	}
}
