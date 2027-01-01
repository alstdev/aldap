package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"aldap/internal/cfgstore"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/webapi"
)

// plainChannel is a channel that sends to another host without encryption.
// No event of a test is one of its events, so it never connects.
const plainChannel = `[[notify.channel]]
name = "duty"
type = "email"
smtp_host = "192.0.2.25"
from = "insigno@example.org"
to = ["duty@example.org"]
tls = "none"
events = ["attack_start"]
`

// plainReported waits for the event about the allowed connection of key.
func plainReported(t *testing.T, r *running, key string) {
	t.Helper()
	eventually(t, "the event insecure_config of "+key, func() bool {
		return slices.ContainsFunc(r.d.state.bus.Last(200), func(e events.Record) bool {
			return e.Event == events.InsecureConfig && e.Data["what"] == whatPlaintextSink && e.Data["key"] == key
		})
	})
}

// TestStage38b_PlaintextAllowed: an allowed connection without encryption
// is a warning at the start, an event and a line of the overview; without
// the permission the core does not start (SPEC §42.9).
func TestStage38b_PlaintextAllowed(t *testing.T) {
	const key = "notify.channel[0].allow_plaintext"
	l := startLevels(t, "proxy", plainChannel+"allow_plaintext = true\n", "")
	plainReported(t, l.r, key)
	if logs := l.r.logs.String(); !strings.Contains(logs, key) || !strings.Contains(logs, `"level":"WARN"`) {
		t.Error("the log has no warning about the connection")
	}
	var ov webapi.Overview
	status, raw := l.do(t, http.MethodGet, "overview", l.em, nil, &ov)
	want(t, "overview", status, raw, http.StatusOK, "")
	if !slices.ContainsFunc(ov.Warnings, func(w webapi.Warning) bool { return w.Key == key }) {
		t.Errorf("weaker settings %+v, want %s", ov.Warnings, key)
	}
	if ov.Experimental {
		t.Error("the overview of this system says that it is experimental")
	}
}

// TestStage38b_PlaintextOfConsole: values of the console kept from before
// the permission was needed leave out the sinks and the channels alone.
// The others apply, and the console says what does not and why.
func TestStage38b_PlaintextOfConsole(t *testing.T) {
	channel := func(allow bool) cfgstore.Value {
		return cfgstore.Value{Key: "notify.channel", Changed: time.Now().UTC(), By: "it",
			Value: `[{"name":"duty","type":"email","smtp_host":"192.0.2.25","from":"insigno@example.org","to":["duty@example.org"],"tls":"none","events":["attack_start"],"smtp_port":587,"min_level":"high","parse_mode":"MarkdownV2","api_base":"https://api.telegram.org","method":"POST","timeout":"10s","retry":{"max":1,"backoff":"1s","max_backoff":"1s"},"allow_plaintext":` + strconv.FormatBool(allow) + `}]`}
	}
	l := startLevels(t, "proxy", "", "")
	cfgs := l.r.d.state.vault.cfgs
	if err := cfgs.Apply("", []cfgstore.Value{channel(false), {Key: "server.shutdown_timeout", Value: `"7s"`, Changed: time.Now().UTC(), By: "it"}}, nil); err != nil {
		t.Fatal(err)
	}
	r2 := l.again(t)
	if got := time.Duration(r2.d.cfg.Server.ShutdownTimeout); got != 7*time.Second {
		t.Errorf("another value of the admin panel is left out too: %v", got)
	}
	if n := len(r2.d.cfg.Notify.Channels); n != 0 {
		t.Errorf("%d channels, want none", n)
	}
	items, err := r2.controller().unapplied(r2.d)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Kind != webapi.UnappliedPlaintext || !strings.Contains(items[0].Detail, "allow_plaintext = true") {
		t.Errorf("not applied: %+v", items)
	}
	if !r2.d.console.applies("server.shutdown_timeout") || r2.d.console.applies("notify.channel") {
		t.Error("the values shown as applied are not those that apply")
	}

	if err := r2.d.state.vault.cfgs.Apply("", []cfgstore.Value{channel(true)}, nil); err != nil {
		t.Fatal(err)
	}
	r2.d.stop()
	r2.d.state.close()
	r3 := restart(t, r2)
	if len(r3.d.cfg.Notify.Channels) != 1 || len(r3.d.console.reasons()) != 0 {
		t.Errorf("with the permission: %d channels, %q", len(r3.d.cfg.Notify.Channels), r3.d.console.reasons())
	}
	plainReported(t, r3, "notify.channel[0].allow_plaintext")
	if !strings.Contains(r3.logs.String(), "notify.channel[0].allow_plaintext") {
		t.Error("the log has no warning about the connection of the admin panel")
	}
}

// TestStage38b_CheckNamesPlaintext: aldap check names the key and the line
// to add.
func TestStage38b_CheckNamesPlaintext(t *testing.T) {
	path := checkConfig(t, plainChannel)
	var out, errb bytes.Buffer
	if code := runCheck([]string{"--config", path}, &out, &errb); code != 1 {
		t.Fatalf("exit code %d, want 1\n%s%s", code, out.String(), errb.String())
	}
	if s := out.String(); !strings.Contains(s, "ERROR notify.channel[0].tls") || !strings.Contains(s, `add the line allow_plaintext = true to [[notify.channel]] "duty"`) {
		t.Errorf("the report does not name the key and the line:\n%s", s)
	}
}

// TestStage38b_Windows: the warning about Windows is in aldap check, in
// the log of the start and in the overview of a core on Windows, and
// nowhere on the other systems (SPEC §42.10).
func TestStage38b_Windows(t *testing.T) {
	const text = "Insigno on Windows is experimental: it has not been tested on Windows and is not recommended for production."
	path := checkConfig(t, "")
	check := func() (string, []config.Issue) {
		t.Helper()
		var out, js, errb bytes.Buffer
		runCheck([]string{"--config", path}, &out, &errb)
		runCheck([]string{"--config", path, "--json"}, &js, &errb)
		var res checkResult
		if err := json.Unmarshal(js.Bytes(), &res); err != nil {
			t.Fatalf("%v: %s", err, js.String())
		}
		return out.String(), res.Warnings
	}
	has := func(list []config.Issue) bool {
		return slices.ContainsFunc(list, func(i config.Issue) bool { return i.Msg == text })
	}
	if out, warnings := check(); strings.Contains(out, text) || has(warnings) {
		t.Errorf("the warning is on this system too:\n%s", out)
	}

	defer func(was string) { hostOS = was }(hostOS)
	hostOS = "windows"
	if out, warnings := check(); !strings.Contains(out, text) || !has(warnings) {
		t.Errorf("aldap check on Windows does not warn:\n%s", out)
	}
	l := startLevels(t, "proxy", "", "")
	if n := strings.Count(l.r.logs.String(), text); n != 1 {
		t.Errorf("the log of the start has the warning %d times, want once", n)
	}
	var ov webapi.Overview
	status, raw := l.do(t, http.MethodGet, "overview", l.em, nil, &ov)
	want(t, "overview", status, raw, http.StatusOK, "")
	if !ov.Experimental {
		t.Error("the overview of a core on Windows does not say so")
	}
}

// checkConfig is a small valid configuration with extra at its end.
func checkConfig(t *testing.T, extra string) string {
	t.Helper()
	return writeTemp(t, validTOML(t)+extra)
}
