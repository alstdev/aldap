package main

import (
	"testing"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/privacy"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// TestSettingOrigins is TESTING.md 342: a value saved in the console of a
// group it may change comes from the console; the others come from the
// file or the environment, or have their defaults; every key named is a
// key of a group of console_edit.
func TestSettingOrigins(t *testing.T) {
	file := "[server]\nmode = \"vault\"\n[vault.policy]\nmin_length = 16\n[privacy]\ncontact = \"privacy@example.org\"\n"
	cfg, err := config.Loader{ReadFile: func(string) ([]byte, error) { return []byte(file), nil },
		Environ: func() []string { return []string{"ALDAP_VAULT_GENERATOR_KIND=chars"} }}.Load("aldap.toml", true)
	if err != nil {
		t.Fatal(err)
	}
	s := webapi.Settings{
		Editable: []string{config.GroupPolicy, config.GroupLink, config.GroupGenerator, config.GroupPortal},
		Link:     api.LinkSettings{StoredS: ptr(int64(3600))},
		Policy:   &api.PolicySettings{Stored: vault.PolicyOverride{MaxAge: ptr(int64(86400)), History: ptr(3)}},
		Page: &api.PageSettings{Stored: vault.PageOverride{Generator: vault.GeneratorOverride{Words: ptr(6)},
			SubtitleUK: ptr("Паролі"), OrgName: ptr("Example Org")}},
		Privacy: &api.PrivacySettings{Stored: privacy.TermsOverride{ControllerName: ptr("Example Org"), Contact: ptr("it@example.org"), Days: map[string]int{"grace_days": 10}}},
	}
	got := settingOrigins(cfg, s)
	for key, want := range map[string]string{
		"vault.link.ttl": config.OriginConsole, "vault.policy.max_age": config.OriginConsole, "vault.policy.history": config.OriginConsole,
		"vault.policy.min_length": config.OriginFile, "vault.generator.words": config.OriginConsole, "vault.generator.kind": config.OriginEnvironment,
		"web.portal.subtitle.uk": config.OriginConsole, "web.portal.org_name": config.OriginConsole,
		// No group is named in console_edit: a saved value of a key the
		// file gives does not apply.
		"privacy.contact": config.OriginFile, "privacy.controller_name": config.OriginConsole, "privacy.grace_days": config.OriginConsole,
		"vault.policy.max_length": "",
	} {
		if got[key] != want {
			t.Errorf("%s: %q, want %q", key, got[key], want)
		}
	}
	for key := range got {
		if k, err := cfg.LookupKey(key); err != nil || k.Class != config.KeyGroup {
			t.Errorf("%s is not a key of a group of console_edit: %+v %v", key, k, err)
		}
	}
}
