package admin

import (
	"strings"
	"testing"

	"aldap/internal/web/core"
)

// TestStage38b_PlainOnOverview: an allowed connection without encryption
// is among the weaker settings, with the key and what to do (SPEC §42.9).
func TestStage38b_PlainOnOverview(t *testing.T) {
	t.Parallel()
	e := consoleEnv(t, core.RoleAdmin)
	e.core.set(func(f *fakeCore) {
		f.overview.Warnings = []core.SettingWarning{
			{Key: "events.syslog.allow_plaintext", Message: "m"},
			{Key: "events.webhook[1].allow_plaintext", Message: "m"},
			{Key: "notify.channel[0].allow_plaintext"},
		}
	})
	r := e.get(pathHome)
	e.has(r, "overview.weaker.plain_syslog", "overview.weaker.plain_webhook", "overview.weaker.plain_channel")
	for _, want := range []string{"<code>[events.syslog] allow_plaintext = true</code>", "<code>events.webhook[1].allow_plaintext = true</code>",
		"<code>notify.channel[0].allow_plaintext = true</code>"} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the overview lacks %s", want)
		}
	}
}

// TestStage38b_PlainPinned: values of the console left out because of a
// connection without encryption have a text of their own.
func TestStage38b_PlainPinned(t *testing.T) {
	t.Parallel()
	e := consoleEnv(t, core.RoleAdmin)
	e.core.set(func(f *fakeCore) {
		f.con.info.Notice = &core.ConsoleNotice{Fingerprint: "abc123", Items: []core.Unapplied{{Kind: core.UnappliedPlaintext, Detail: "x"}}}
	})
	r := e.get(pathHome)
	e.has(r, "console.pinned.plaintext")
	e.hasNot(r, "console.pinned.invalid")
}

// TestStage38f_LockedPinned: values of the console that wait for the store
// have a text of their own.
func TestStage38f_LockedPinned(t *testing.T) {
	t.Parallel()
	e := consoleEnv(t, core.RoleAdmin)
	e.core.set(func(f *fakeCore) {
		f.con.info.Notice = &core.ConsoleNotice{Fingerprint: "abc123", Items: []core.Unapplied{{Kind: core.UnappliedLocked, Detail: "x"}}}
	})
	r := e.get(pathHome)
	e.has(r, "console.pinned.locked")
	e.hasNot(r, "console.pinned.invalid")
}

// TestStage38b_WindowsOnOverview: an administrator of a core on Windows
// always sees that it is experimental and cannot close the line; on the
// other systems it is absent (SPEC §42.10).
func TestStage38b_WindowsOnOverview(t *testing.T) {
	t.Parallel()
	e := consoleEnv(t, core.RoleAdmin)
	e.hasNot(e.get(pathHome), "overview.experimental")
	e.core.set(func(f *fakeCore) { f.overview.Experimental = true })
	r := e.get(pathHome)
	e.has(r, "overview.experimental")
	_, rest, _ := strings.Cut(r.body, `aria-labelledby="ex-h"`)
	line, _, _ := strings.Cut(rest, "</section>")
	if strings.Contains(line, "<button") || strings.Contains(line, "<a ") || strings.Contains(line, "<form") {
		t.Errorf("the line has a control: %s", line)
	}
}
