package main

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"aldap/internal/cfgstore"
	"aldap/internal/events"
	"aldap/internal/secret"
	"aldap/internal/signin"
)

// startSilent is startDaemonApp with a store and the default of
// [events.stdout]; the standard output of events is apart from the log.
func startSilent(t *testing.T, extra, appExtra string) (r *running, stdout *safeBuffer) {
	t.Helper()
	k := newStoreKeys(t)
	r = startDaemonApp(t, extra+strings.Replace(k.fileTOML(), stdoutTOML, "", 1), appExtra)
	r.d.stop()
	r.d.state.close()
	stdout = &safeBuffer{}
	r.logs = &safeBuffer{}
	d, err := loadDaemon(r.path, true, daemonOptions{LogOut: r.logs, EventsOut: stdout, Secrets: secret.Default, Argon2: fastArgon, Hostname: "aldap-test"})
	if err != nil {
		t.Fatal(err)
	}
	waitUpTo(t, 10*time.Second, func() bool { err = d.start(context.Background()); return err == nil })
	r.d = d
	t.Cleanup(func() { d.stop(); d.state.close() })
	return r, stdout
}

// TestLog_LevelOfConsole: the level and the form of the log that the console
// set are in force from the start on, and a change is in force without a
// restart, for the loggers made before it too (SPEC §47.6, N108).
func TestLog_LevelOfConsole(t *testing.T) {
	set := func(r *running, level, format string) {
		t.Helper()
		vals := []cfgstore.Value{
			{Key: "server.log_level", Value: strconv.Quote(level), Changed: time.Now().UTC(), By: "it"},
			{Key: "server.log_format", Value: strconv.Quote(format), Changed: time.Now().UTC(), By: "it"},
		}
		if err := r.d.state.vault.cfgs.Apply("", vals, nil); err != nil {
			t.Fatal(err)
		}
	}
	l := startLevels(t, "proxy", "", "") // the file: debug, json
	set(l.r, "warn", "text")
	r := l.again(t)
	held := r.d.state.vault.logger()
	held.Info("probe info")
	held.Warn("probe warn")
	if s := r.logs.String(); strings.Contains(s, "probe info") || !strings.Contains(s, `level=WARN msg="probe warn"`) {
		t.Errorf("after a start: the lines are not of the level and the form of the admin panel:\n%s", linesWith(s, "probe"))
	}

	set(r, "debug", "json")
	o := r.d.opts
	o.State = r.d.state
	next, err := reload(context.Background(), r.d, r.path, true, o, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.d = next
	t.Cleanup(next.stop)
	held.Debug("probe held")
	next.log.Debug("probe new")
	for _, msg := range []string{"probe held", "probe new"} {
		if s := r.logs.String(); !strings.Contains(s, `"level":"DEBUG","msg":"`+msg+`"`) {
			t.Errorf("after a reload: %s", linesWith(s, "probe"))
		}
	}
}

func linesWith(s, part string) string {
	var out []string
	for line := range strings.Lines(s) {
		if strings.Contains(line, part) {
			out = append(out, line)
		}
	}
	return strings.Join(out, "")
}

// TestLog_NoPeople is TESTING.md 593: with a store the log of the process has
// no names of people, no DN of theirs and no addresses of clients, even with
// the level debug, and the events are not written to the standard output unless
// it is asked for. They are in the store.
func TestLog_NoPeople(t *testing.T) {
	r, stdout := startSilent(t, "", "")
	people := []string{"alice.adams", "bob.brown", "nobody.here", "Alice", "alice@", "OU=Office"}
	for _, who := range []string{"alice.adams", "alice.adams@test.aldap", "nobody.here"} {
		for _, pw := range []string{"alice.adams-pass", "wrong-pass", "wrong-pass", "wrong-pass", "wrong-pass", "wrong-pass", "wrong-pass", "wrong-pass", "wrong-pass", "wrong-pass", "wrong-pass", "wrong-pass"} {
			_ = r.userBind(t, who, pw) // the refusals are what the log might tell
		}
	}
	c := r.ldaps(t)
	if err := c.Bind(tClientDN, clientPassword); err != nil {
		t.Fatal(err)
	}
	search(t, c, "ou=app,dc=aldap", "(uid=bob.brown)")
	_ = c.Close()

	v := r.d.state.vault
	kept := func() (n int) {
		t.Helper()
		q, _ := signin.EventsOf(nil)
		list, err := v.history.h.Find(q)
		if err != nil {
			t.Fatal(err)
		}
		for i := range list {
			if list[i].Event == events.BindFail && list[i].ClientIP == "127.0.0.1" && strings.Contains(list[i].Account, "alice") {
				n++
			}
		}
		return n
	}
	eventually(t, "the refused sign-ins in the store", func() bool { return kept() > 0 })
	r.d.state.bus.Flush()
	if s := stdout.String(); s != "" {
		t.Errorf("events on the standard output by default:\n%.500s", s)
	}
	lines := 0
	for line := range strings.Lines(r.logs.String()) {
		lines++
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("a line that is no JSON: %s", line)
		}
		for _, p := range people {
			if strings.Contains(line, p) {
				t.Errorf("the log has %q: %s", p, line)
			}
		}
		for k, val := range m {
			s, _ := val.(string)
			if strings.Contains(s, "127.0.0.1") && !slices.Contains([]string{"addr", "listen", "server", "url", "address"}, k) {
				t.Errorf("the log has an address of a client in %s: %s", k, line)
			}
		}
	}
	if lines < 10 {
		t.Errorf("only %d lines: the level debug is not in force", lines)
	}
}
