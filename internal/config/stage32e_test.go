package config

import (
	"strings"
	"testing"
)

// TestValidate_Stage32e (SPEC §31.9, §3.4): events that name a person are
// refused in a channel; breached_on_sign_in takes three values;
// passwords:read needs allow_cidrs.
func TestValidate_Stage32e(t *testing.T) {
	t.Parallel()
	const channel = "[[notify.channel]]\nname = \"c\"\ntype = \"webhook\"\nurl = \"https://hooks.example.org/x\"\n"
	const token = "[[api.token]]\nname = \"reminders\"\ntoken_env = \"T\"\nscopes = [\"passwords:read\"]\n"
	tests := []struct {
		name, keys, path, msg string
	}{
		{"password_breached", channel + "events = [\"lock\", \"password_breached\"]\n", "notify.channel[0].events[1]", "names a person"},
		{"password_must_change", channel + "events = [\"password_must_change\"]\n", "notify.channel[0].events[0]", "names a person"},
		{"on_sign_in", "[vault.policy]\nbreached_check = \"off\"\nbreached_on_sign_in = \"block\"\n", "vault.policy.breached_on_sign_in", "one of"},
		{"no_cidrs", token, "api.token[0].allow_cidrs", "passwords:read"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rep := validate(mustLoad(t, testVaultMode+tt.keys+minimalTOML))
			if !hasIssue(rep.Errors, tt.path, tt.msg) {
				t.Errorf("want %q at %s; errors=%v", tt.msg, tt.path, rep.Errors)
			}
		})
	}
	for name, keys := range map[string]string{
		"count":       "[vault.policy]\nbreached_check = \"off\"\n" + channel + "events = [\"breached_passwords_found\"]\n",
		"must_change": "[vault.policy]\nbreached_check = \"off\"\nbreached_on_sign_in = \"must_change\"\n",
		"off":         "[vault.policy]\nbreached_check = \"off\"\nbreached_on_sign_in = \"off\"\n",
		"cidrs":       "[vault.policy]\nbreached_check = \"off\"\n" + token + "allow_cidrs = [\"192.0.2.0/24\"]\n",
	} {
		t.Run("valid_"+name, func(t *testing.T) {
			t.Parallel()
			rep := validate(mustLoad(t, testVaultMode+keys+minimalTOML))
			for _, i := range rep.Errors {
				if strings.HasPrefix(i.Path, "notify.") || strings.HasPrefix(i.Path, "vault.") || strings.HasPrefix(i.Path, "api.") {
					t.Errorf("unexpected error %s: %s", i.Path, i.Msg)
				}
			}
		})
	}
	// The default: a sign-in with a breached password warns, and channels
	// get the count without names.
	cfg := mustLoad(t, testVaultMode+minimalTOML)
	if cfg.Vault.Policy.BreachedOnSignIn != BreachedOnSignInWarn {
		t.Errorf("breached_on_sign_in = %q", cfg.Vault.Policy.BreachedOnSignIn)
	}
	for _, e := range PersonalEvents {
		for _, d := range DefaultChannelEvents {
			if d == e {
				t.Errorf("%s is among the default events of a channel", e)
			}
		}
	}
}
