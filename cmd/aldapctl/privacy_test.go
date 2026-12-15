package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/privacy"
	"aldap/internal/store"
)

// cliPrivacy is the personal data section behind the API of the tests:
// the service of the daemon over a store of its own.
type cliPrivacy struct {
	s   *privacy.Service
	cfg config.Privacy
	mu  sync.Mutex
	org string
}

func (p *cliPrivacy) NoticeAdmin(ctx context.Context) (api.PrivacyNotice, error) {
	st, err := p.s.Notice(ctx)
	if err != nil {
		return api.PrivacyNotice{}, err
	}
	out := api.PrivacyNotice{NoticeState: st}
	out.Versions, err = p.s.Versions()
	return out, err
}

func (p *cliPrivacy) SetNoticeDraft(t privacy.Texts) error {
	_, err := p.s.SetDraft(t)
	return err
}

func (p *cliPrivacy) PublishNotice(ctx context.Context, by string, n int) (privacy.VersionInfo, error) {
	return p.s.Publish(ctx, by, n)
}

func (p *cliPrivacy) Acknowledgements(version int, account string) ([]byte, int, error) {
	return p.s.AcksCSV(privacy.AckFilter{Version: version, Account: account})
}

func (p *cliPrivacy) PrivacySettings() (api.PrivacySettings, error) {
	stored, err := p.s.TermsOverride()
	return api.NewPrivacySettings(p.cfg, stored), err
}

func (p *cliPrivacy) SetPrivacySettings(o privacy.TermsOverride) (api.PrivacySettings, []string, error) {
	if err := o.Validate(); err != nil {
		return api.PrivacySettings{}, nil, fmt.Errorf("%w: %v", api.ErrBadRequest, err) //nolint:errorlint // one sentinel, the cause as text
	}
	if err := p.s.SetTermsOverride(o); err != nil {
		return api.PrivacySettings{}, nil, err
	}
	s, err := p.PrivacySettings()
	return s, nil, err
}

// newPrivacyAPI is the real API with the personal data section of a core
// in standalone; org is the name of the organization of the user page.
func newPrivacyAPI(t *testing.T, org string) (*realAPI, *cliPrivacy) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "store")
	var halves [2][]byte
	for i := range halves {
		text, err := store.NewHalf()
		if err != nil {
			t.Fatal(err)
		}
		if halves[i], err = store.ParseHalf(text); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Init(dir, halves[0], halves[1]); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Unlock(halves[0], halves[1]); err != nil {
		t.Fatal(err)
	}
	p := &cliPrivacy{cfg: config.DefaultPrivacy(), org: org}
	basis := func(context.Context) (privacy.Basis, error) {
		p.mu.Lock()
		defer p.mu.Unlock()
		return privacy.Basis{OrgName: p.org, Fields: []privacy.Field{{Attr: "uid"}, {Attr: "mail"}},
			Recipients: []privacy.Recipient{{Name: "Mail", Fields: []privacy.Field{{Attr: "uid"}, {Attr: "mail"}}}}, Channels: []string{"email"}, People: 2}, nil
	}
	p.s, err = privacy.New(privacy.Options{Store: st, Events: events.Discard, Basis: basis}, privacy.Config{Mode: privacy.ModeStandalone, Terms: p.cfg})
	if err != nil {
		t.Fatal(err)
	}
	return newRealAPIWith(t, func(o *api.Options) { o.Privacy = p }), p
}

// TestPrivacyCommands runs the privacy commands against the real API
// over IPC and TCP: the notice is drafted, published and read; the
// export needs a version or a user; a changed term makes the notice out
// of date (SPEC §29.9).
func TestPrivacyCommands(t *testing.T) {
	r, p := newPrivacyAPI(t, "Example Org")
	texts := filepath.Join(t.TempDir(), "texts.json")
	if err := os.WriteFile(texts, []byte(`{"intro":{"uk":"Вступ.","en":"Introduction."},"where":{"uk":"В Україні.","en":"In Ukraine."},"abroad":{"uk":"","en":""}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte(`{"intro":{"uk":"x"},"other":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	conns := r.conns(t)
	var first []string
	for _, name := range []string{"ipc", "tcp"} {
		conn, ok := conns[name]
		if !ok {
			continue
		}
		run := func(want int, args ...string) string {
			t.Helper()
			res := runApp(t, "", false, append(append([]string{}, conn...), args...)...)
			if res.code != want {
				t.Fatalf("%s %v: exit %d (want %d)\nstdout %s\nstderr %s", name, args, res.code, want, res.stdout, res.stderr)
			}
			return res.stdout + res.stderr
		}
		if first == nil {
			first = conn
			if out := run(0, "privacy", "notice"); !strings.Contains(out, "version in force: none published") || !strings.Contains(out, "email") {
				t.Fatalf("notice before publishing: %s", out)
			}
			if out := run(exitUsage, "privacy", "notice", "draft", "--yes"); !strings.Contains(out, "--texts FILE is required") {
				t.Errorf("draft without texts: %s", out)
			}
			if out := run(exitError, "privacy", "notice", "draft", "--texts", bad, "--yes"); !strings.Contains(out, "unknown field") {
				t.Errorf("draft with an unknown key: %s", out)
			}
			if out := run(exitAborted, "privacy", "notice", "publish"); !strings.Contains(out, "pass --yes") {
				t.Errorf("publish without --yes: %s", out)
			}
			run(0, "privacy", "notice", "draft", "--texts", texts, "--yes")
			if out := run(0, "privacy", "notice", "publish", "--yes"); !strings.Contains(out, "version 1 published") {
				t.Fatalf("publish: %s", out)
			}
			if err := p.s.Acknowledge(privacy.Account{Key: "key-koval", Name: "o.koval"}, 1); err != nil {
				t.Fatal(err)
			}
		}
		if out := run(0, "privacy", "notice"); !strings.Contains(out, "version in force: 1") || !strings.Contains(out, "read by: 1 of 2") ||
			!strings.Contains(out, "up to date") {
			t.Errorf("%s: notice after publishing: %s", name, out)
		}
		if out := run(exitError, "privacy", "notice", "publish", "--yes"); !strings.Contains(out, "nothing to publish") {
			t.Errorf("%s: publish of an unchanged notice: %s", name, out)
		}
		if out := run(exitUsage, "privacy", "acknowledgements"); !strings.Contains(out, "give --version N or --user NAME") {
			t.Errorf("%s: export without a filter: %s", name, out)
		}
		if out := run(exitUsage, "privacy", "acknowledgements", "--version", "1", "--user", "o.koval"); !strings.Contains(out, "one of them") {
			t.Errorf("%s: export with both filters: %s", name, out)
		}
		for _, args := range [][]string{{"--version", "1"}, {"--user", "o.koval"}} {
			if out := run(0, append([]string{"privacy", "acknowledgements"}, args...)...); !strings.Contains(out, "o.koval") {
				t.Errorf("%s: export %v: %s", name, args, out)
			}
		}
	}

	// A changed term: the notice is out of date.
	if out := runApp(t, "", false, append(first, "privacy", "settings", "set", "--set", "grace_days=45", "--yes")...); out.code != 0 {
		t.Fatalf("settings set: %d %s", out.code, out.stderr)
	}
	if out := runApp(t, "", false, append(first, "privacy", "notice")...); !strings.Contains(out.stdout, "out of date: grace_days; publish version 2") {
		t.Errorf("notice after a changed term: %s", out.stdout)
	}
	if out := runApp(t, "", false, append(first, "privacy", "settings", "set", "--set", "grace_days=5", "--yes")...); out.code != exitError {
		t.Errorf("a term out of bounds: %d %s", out.code, out.stderr)
	}
}

// TestPrivacyCommands_NoController: without a controller name and an
// organization name the notice is not published, and the CLI says what
// to set.
func TestPrivacyCommands_NoController(t *testing.T) {
	r, _ := newPrivacyAPI(t, "")
	conn := r.conns(t)["ipc"]
	res := runApp(t, "", false, append(conn, "privacy", "notice")...)
	if res.code != 0 || !strings.Contains(res.stdout, "data controller: not named") {
		t.Fatalf("notice: %d %s %s", res.code, res.stdout, res.stderr)
	}
	res = runApp(t, "", false, append(conn, "privacy", "notice", "publish", "--yes")...)
	if res.code != exitError || !strings.Contains(res.stderr, "names no data controller") {
		t.Errorf("publish: %d %s %s", res.code, res.stdout, res.stderr)
	}
}

// TestPrivacyCommands_NotVault: without the section the commands say so.
func TestPrivacyCommands_NotVault(t *testing.T) {
	r := newRealAPI(t)
	res := runApp(t, "", false, append(r.conns(t)["ipc"], "privacy", "notice")...)
	if res.code != exitError || res.stderr == "" {
		t.Errorf("notice without the section: %d %s %s", res.code, res.stdout, res.stderr)
	}
}
