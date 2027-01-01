//go:build integration

package main

// Integration tests of the texts of the user page (SPEC §40.4, §40.5,
// TESTING.md 411, 414-418).

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/totp"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// manyFailures lets one test try many wrong passwords of one account; it
// is not a test of the limits.
const manyFailures = `[ratelimit]
negative_cache_ttl = "1s"
[ratelimit.ip]
max_failures = 1000
bind_rps = 1000
bind_burst = 1000
[ratelimit.account]
max_failures = 1000
[ratelimit.delay]
base = "1ms"
max = "4ms"
`

// ownOfAll is the own password of the people of the matrix.
const ownOfAll = "S3CR3T-own-Passw0rd-m79"

// mainPerson is an account of the matrix of mainOf.
type mainPerson struct {
	name     string
	own, set bool
	app      string
	secret   []byte
}

// TestStage37f_WhichPasswords is the core part of TESTING.md 414: what the
// page says about the passwords an application takes is what a bind does,
// for every kind of application, with and without 2FA, before and after
// the end of the transition period, with both passwords of the page and
// for a person with and without a password of each kind.
func TestStage37f_WhichPasswords(t *testing.T) {
	for _, password := range []string{config.PasswordMain, config.PasswordPerProfile, config.PasswordMainOrProfile} {
		for _, factor := range []string{"", "totp"} {
			t.Run(password+" "+factor, func(t *testing.T) {
				app := fmt.Sprintf("password = %q\nconsole = \"edit\"\n", password)
				if factor != "" {
					app += fmt.Sprintf("second_factor = %q\n", factor)
				}
				p := startDirectoryPage(t, app+transition(), manyFailures)
				v := p.r.d.state.vault
				people := []*mainPerson{{name: "bob.brown"}, {name: "dan.davis", own: true}}
				if password != config.PasswordMain {
					people = append(people, &mainPerson{name: "kate.king", set: true}, &mainPerson{name: "grace.green", own: true, set: true})
				}
				for _, h := range people {
					acct := p.r.ownAccount(t, h.name)
					if h.own {
						p.r.setOwnPassword(t, h.name, ownOfAll)
					}
					if h.set {
						var err error
						if h.app, err = v.pw.GenerateAppPassword(context.Background(), acct, "app"); err != nil {
							t.Fatal(err)
						}
					}
					if factor != "" {
						secret, err := totp.NewSecret()
						if err != nil {
							t.Fatal(err)
						}
						if err := v.twofa.EnrollTOTP(acct, secret, p.stepCode(secret, -1), h.name, vault.OriginLink); err != nil {
							t.Fatal(err)
						}
						h.secret = secret
					}
				}
				for _, page := range []string{config.PortalPasswordDirectory, config.PortalPasswordAldap} {
					p.setPagePassword(t, page)
					p.checkMain(t, page+", in the period", people)
				}
				past := time.Now().Add(-time.Hour)
				p.setPagePassword(t, config.PortalPasswordDirectory)
				if _, err := p.ctl.SetTransition("app", &past, "test", ""); err != nil {
					t.Fatal(err)
				}
				for _, page := range []string{config.PortalPasswordDirectory, config.PortalPasswordAldap} {
					p.setPagePassword(t, page)
					p.checkMain(t, page+", after the period", people)
				}
			})
		}
	}
}

// checkMain compares what the page says about the passwords of the
// application with the binds of the people.
func (p *pageRun) checkMain(t *testing.T, when string, people []*mainPerson) {
	t.Helper()
	v := p.r.d.state.vault
	i := slices.IndexFunc(p.r.d.profiles, func(sp *servedProfile) bool { return sp.name == "app" })
	sp := p.r.d.profiles[i]
	takes := func(h *mainPerson, password string) bool {
		t.Helper()
		if h.secret != nil {
			p.later()
			password += p.stepCode(h.secret, 0)
		}
		_, err := p.sent(t, h.name+"@test.aldap", password)
		return err == nil
	}
	for _, h := range people {
		main, until := v.mainOf(sp, h.own, h.set)
		if (until != nil) != (main == webapi.MainDirectory) {
			t.Errorf("%s, %s: %q until %v", when, h.name, main, until)
		}
		if got, want := takes(h, ownOfAll), main == webapi.MainOwn; got != want {
			t.Errorf("%s, %s (own %v, application %v): the page says %q, the application takes the own password: %v", when, h.name, h.own, h.set, main, got)
		}
		if got, want := takes(h, h.name+"-pass"), main == webapi.MainDirectory; got != want {
			t.Errorf("%s, %s (own %v, application %v): the page says %q, the application takes the password of the directory: %v", when, h.name, h.own, h.set, main, got)
		}
		if h.set && !takes(h, h.app) {
			t.Errorf("%s, %s: the application refuses its own password", when, h.name)
		}
	}
}

// hintOverride is an own hint under the user name.
func hintOverride(uk, en string) *vault.PageOverride {
	custom := config.UsernameHintCustom
	return &vault.PageOverride{UsernameHint: &custom, UsernameHintUK: &uk, UsernameHintEN: &en}
}

// TestStage37f_HintNames is TESTING.md 417: an own hint with the name of
// an account is kept only once the administrator has confirmed that very
// name, and neither the events nor the log repeat it.
func TestStage37f_HintNames(t *testing.T) {
	p := startPage(t, "")
	em := p.rescue(t)
	put := func(o *vault.PageOverride, confirmed ...string) (int, string) {
		t.Helper()
		return p.do(t, http.MethodPut, "settings", em, webapi.SettingsRequest{Page: o, ConfirmNames: confirmed}, nil)
	}
	shown := func() string {
		t.Helper()
		var info webapi.PortalInfo
		status, body := p.page(t, http.MethodGet, "info", webapi.PortalLogin{}, nil, &info)
		want(t, "info", status, body, http.StatusOK, "")
		return info.UsernameHint + " " + info.UsernameHintText["en"]
	}
	was := shown()
	for text, name := range map[string]string{
		"For example dan.davis":               "dan.davis",
		"For example, DAN.DAVIS.":             "dan.davis",
		"Such as «dan.davis@test.aldap»":      "dan.davis@test.aldap",
		`Such as TEST\dan.davis (or the UPN)`: "dan.davis",
		"Names:dan.davis;others":              "dan.davis",
	} {
		for _, o := range []*vault.PageOverride{hintOverride("Імʼя", text), hintOverride(text, "The name")} {
			status, body := put(o)
			want(t, text, status, body, http.StatusConflict, "confirm")
			if !strings.Contains(body, `"names":["`+name+`"]`) {
				t.Errorf("%s: %s", text, body)
			}
			// Another name confirms nothing.
			status, body = put(o, "bob.brown")
			want(t, text+", another name", status, body, http.StatusConflict, "confirm")
		}
		if got := shown(); got != was {
			t.Fatalf("%s: a refused text is shown: %q", text, got)
		}
	}
	// What is no name of an account asks nothing.
	status, body := put(hintOverride("Номер вашої перепустки", "The number on your badge, not davis"))
	want(t, "no name", status, body, http.StatusOK, "")
	// The same words of the interface of aldapctl.
	_, _, err := p.ctl.SetSettings(api.SettingsRequest{Page: hintOverride("Імʼя", "Like dan.davis")}, "test", "")
	var he *api.HintNamesError
	if !errors.As(err, &he) || !slices.Equal(he.Names, []string{"dan.davis"}) || strings.Contains(err.Error(), "dan.davis") {
		t.Fatalf("the settings of the API: %v", err)
	}
	status, body = put(hintOverride("Імʼя", "Like dan.davis"), "dan.davis")
	want(t, "confirmed", status, body, http.StatusOK, "")
	if got := shown(); got != "custom Like dan.davis" {
		t.Fatalf("the page: %q", got)
	}
	// A later change of another setting asks nothing about the kept text.
	color, o := "pine", hintOverride("Імʼя", "Like dan.davis")
	o.Color = &color
	status, body = put(o)
	want(t, "another setting", status, body, http.StatusOK, "")

	waitFor(t, func() bool {
		return len(p.events(events.SettingsChanged, func(e events.Record) bool {
			return strings.Contains(fmt.Sprint(e.Data["keys"]), config.KeyUsernameHintText+".en")
		})) >= 2
	})
	if logs := p.r.logs.String(); strings.Contains(logs, "dan.davis") || strings.Contains(logs, "Like ") {
		t.Error("the log or an event has the name or the text")
	}
	schematest.Check(t, p.events("", nil)...)
}

// TestStage37f_HintFile is TESTING.md 418: a hint of the configuration
// file with the name of an account gets a warning in the overview that
// does not repeat the name; the page shows the text.
func TestStage37f_HintFile(t *testing.T) {
	const custom = "username_hint = \"custom\"\nusername_hint_text = { uk = %q, en = %q }\n"
	warned := func(p *pageRun) bool {
		t.Helper()
		var o webapi.Overview
		status, body := p.do(t, http.MethodGet, "overview", p.rescue(t), nil, &o)
		want(t, "overview", status, body, http.StatusOK, "")
		if strings.Contains(body, "dan.davis") {
			t.Errorf("the overview repeats the name: %s", body)
		}
		return slices.ContainsFunc(o.Warnings, func(w webapi.Warning) bool { return w.Key == config.KeyUsernameHintText })
	}
	p := startPageWith(t, "", fmt.Sprintf(custom, "Наприклад, dan.davis", "The name"))
	if !warned(p) {
		t.Error("no warning about the name in the file")
	}
	support := config.UsernameHintSupport
	if _, _, err := p.ctl.SetSettings(api.SettingsRequest{Page: &vault.PageOverride{UsernameHint: &support}}, "test", ""); err != nil {
		t.Fatal(err)
	}
	if warned(p) {
		t.Error("a warning about a text nobody sees")
	}
	if warned(startPageWith(t, "", fmt.Sprintf(custom, "Номер перепустки", "The number on your badge"))) {
		t.Error("a warning without a name")
	}
}

// TestStage37f_HintDefault is TESTING.md 415 on the daemon: without the
// key the hint follows the directory, and the page never gets a text of a
// hint that is not in force.
func TestStage37f_HintDefault(t *testing.T) {
	p := startPage(t, "")
	var info webapi.PortalInfo
	read := func() {
		t.Helper()
		info = webapi.PortalInfo{}
		status, body := p.page(t, http.MethodGet, "info", webapi.PortalLogin{}, nil, &info)
		want(t, "info", status, body, http.StatusOK, "")
	}
	if read(); info.UsernameHint != config.UsernameHintComputer || info.DirectoryPassword != config.PortalPasswordNameDefault || info.UsernameHintText != nil {
		t.Fatalf("without the keys: %+v", info)
	}
	em := p.rescue(t)
	put := func(o *vault.PageOverride) (int, string) {
		return p.do(t, http.MethodPut, "settings", em, webapi.SettingsRequest{Page: o}, nil)
	}
	for _, name := range config.PortalPasswordNames {
		status, body := put(&vault.PageOverride{DirectoryPasswordName: &name})
		want(t, name, status, body, http.StatusOK, "")
		if read(); info.DirectoryPassword != name {
			t.Errorf("%s: the page has %q", name, info.DirectoryPassword)
		}
		if got := p.ctl.DirectoryPassword(); got != name {
			t.Errorf("%s: the admin panel has %q", name, got)
		}
	}
	for _, hint := range config.PortalUsernameHints {
		if hint == config.UsernameHintCustom {
			continue
		}
		status, body := put(&vault.PageOverride{UsernameHint: &hint})
		want(t, hint, status, body, http.StatusOK, "")
		if read(); info.UsernameHint != hint || info.UsernameHintText != nil {
			t.Errorf("%s: %+v", hint, info)
		}
	}
	long, text, empty, custom, unknown := strings.Repeat("я", config.WebMaxUsernameHint+1), "Імʼя", "", config.UsernameHintCustom, "anything"
	for what, o := range map[string]*vault.PageOverride{
		"an unknown hint":     {UsernameHint: &unknown},
		"an unknown name":     {DirectoryPasswordName: &unknown},
		"no text":             {UsernameHint: &custom},
		"one language":        {UsernameHint: &custom, UsernameHintUK: &text},
		"an empty language":   hintOverride(text, empty),
		"a long text":         hintOverride(long, "The name"),
		"two lines":           hintOverride("Імʼя\nще", "The name"),
		"a control character": hintOverride("Імʼя\x07", "The name"),
	} {
		status, body := put(o)
		want(t, what, status, body, http.StatusBadRequest, "bad_request")
	}
}
