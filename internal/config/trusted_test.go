package config

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// TestTrustedBrowsers_Validate covers SPEC §39.2 (TESTING 360): the mode
// learn is the default, «on» and values out of the bounds are errors that
// name the key, and so is a key that nothing reads yet.
func TestTrustedBrowsers_Validate(t *testing.T) {
	t.Parallel()
	c := Default()
	if got := c.Trusted; got != (TrustedBrowsers{Portal: TrustedLearn, Console: TrustedLearn, MaxPerAccount: 5, Idle: Duration(90 * 24 * time.Hour)}) || got.IdleDays() != 90 {
		t.Errorf("defaults: %+v", got)
	}
	if err := c.Trusted.Validate(); err != nil {
		t.Errorf("defaults: %v", err)
	}
	for _, tt := range []struct {
		name, key string
		set       func(*TrustedBrowsers)
		want      string
	}{
		{"on for the user page", "portal", func(b *TrustedBrowsers) { b.Portal = TrustedOn }, "not supported"},
		{"on for the admin panel", "console", func(b *TrustedBrowsers) { b.Console = TrustedOn }, "not supported"},
		{"an unknown mode", "portal", func(b *TrustedBrowsers) { b.Portal = "remember" }, "off"},
		{"no mode", "console", func(b *TrustedBrowsers) { b.Console = "" }, "learn"},
		{"no browsers", "max_per_account", func(b *TrustedBrowsers) { b.MaxPerAccount = 0 }, "between 1 and 20"},
		{"too many browsers", "max_per_account", func(b *TrustedBrowsers) { b.MaxPerAccount = 21 }, "between 1 and 20"},
		{"too short", "idle", func(b *TrustedBrowsers) { b.Idle = Duration(24 * time.Hour) }, "between"},
		{"too long", "idle", func(b *TrustedBrowsers) { b.Idle = Duration(8784 * time.Hour) }, "between"},
		{"half a day", "idle", func(b *TrustedBrowsers) { b.Idle = Duration(180 * time.Hour) }, "whole days"},
	} {
		b := DefaultTrustedBrowsers()
		tt.set(&b)
		err := b.Validate()
		if err == nil || !strings.Contains(err.Error(), "trusted_browsers."+tt.key) || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: %v", tt.name, err)
		}
	}
}

func TestTrustedBrowsers_UnknownKey(t *testing.T) {
	t.Parallel()
	for _, key := range []string{"passwd = \"on\"", "guest_session = \"15m\"", "add_by = [\"link\"]"} {
		if _, err := loadString(t, "[trusted_browsers]\n"+key+"\n"); !errors.Is(err, ErrUnknownKey) {
			t.Errorf("%s: %v", key, err)
		}
	}
}
