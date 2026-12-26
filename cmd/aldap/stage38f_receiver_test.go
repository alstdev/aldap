package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/secret"
	"aldap/internal/testdir"
)

// serveDeadReceiver runs serve with a receiver of events that answers 503
// until mend is called; asked waits until it was asked once. keys are added
// to its table.
func serveDeadReceiver(t *testing.T, extra, keys string) (r *running, sigs chan os.Signal, done chan int, asked, mend func()) {
	t.Helper()
	up, first := make(chan struct{}), make(chan struct{})
	var once sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		once.Do(func() { close(first) })
		select {
		case <-up:
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(srv.Close)
	dc := testdir.StartFixture(t)
	caDir := filepath.Join(t.TempDir(), "ca")
	path, lp, _ := daemonConfig(t, dc, caDir, extra+fmt.Sprintf("\n[[events.webhook]]\nname = \"siem\"\nurl = %q\nbatch_interval = \"10ms\"\n", srv.URL)+keys)
	logs, stdout := &safeBuffer{}, &safeBuffer{}
	sigs, done = make(chan os.Signal, 2), make(chan int, 1)
	opts := daemonOptions{LogOut: logs, EventsOut: logs, Secrets: secret.Default, Argon2: fastArgon, NoPersistCerts: true}
	go func() { done <- serve(context.Background(), path, true, opts, sigs, stdout) }()
	waitFor(t, func() bool { return strings.Contains(stdout.String(), "listening") })
	return &running{dc: dc, logs: logs, ldapsAddr: "127.0.0.1:" + strconv.Itoa(lp), caDir: caDir, path: path}, sigs, done,
		func() { <-first }, sync.OnceFunc(func() { close(up) })
}

// TestStage38f_DeadReceiver_Reload: a token taken out of the file ends with
// the reload, although a receiver of events is down.
func TestStage38f_DeadReceiver_Reload(t *testing.T) {
	const tok = "made-up-api-token-0123456789abcdef-0123456"
	t.Setenv("ALDAP_TEST_API_TOKEN", tok)
	port := freePort(t)
	table := "[[api.token]]\nname = \"gone\"\ntoken_env = \"ALDAP_TEST_API_TOKEN\"\nscopes = [\"status:read\"]\n"
	r, sigs, done, asked, mend := serveDeadReceiver(t, fmt.Sprintf("[api]\nenabled = true\nlisten = \"127.0.0.1:%d\"\n[api.tls]\nbuiltin = true\n", port)+table, "")
	asked()
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: r.tlsConfig(t)}}
	status := func() int {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, fmt.Sprintf("https://127.0.0.1:%d/v1/status", port), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if got := status(); got != http.StatusOK {
		t.Fatalf("the token before: %d", got)
	}
	raw, err := os.ReadFile(r.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.path, bytes.Replace(raw, []byte(table), nil, 1), 0o600); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	sigs <- syscall.SIGHUP
	waitFor(t, func() bool { return status() == http.StatusUnauthorized })
	waitFor(t, func() bool { return strings.Contains(r.logs.String(), "configuration reloaded") })
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("the reload took %s", took)
	}
	mend()
	sigs <- syscall.SIGTERM
	<-done
}

// TestStage38f_DeadReceiver_Stop: the last records are in the file and
// under a seal before the stop waits for a receiver that is down.
func TestStage38f_DeadReceiver_Stop(t *testing.T) {
	stopWithDeadReceiver(t, "", func(r *running) {
		if err := r.userBind(t, "alice.adams@test.aldap", "alice.adams-pass"); err != nil {
			t.Fatal(err)
		}
	})
}

// TestStage38f_DeadReceiver_StopBlock is the same with a receiver whose full
// queue holds the sign-ins: the stop does not wait for room.
func TestStage38f_DeadReceiver_StopBlock(t *testing.T) {
	stopWithDeadReceiver(t, "queue_size = 40\nbatch_size = 1\non_overflow = \"block\"\n", func(r *running) {
		for range 200 {
			answered := make(chan struct{})
			go func() {
				defer close(answered)
				if err := r.userBind(t, "alice.adams@test.aldap", "alice.adams-pass"); err != nil {
					return // the core stops
				}
			}()
			select {
			case <-answered:
			case <-time.After(time.Second):
				return
			}
		}
		t.Fatal("a full queue does not hold a sign-in")
	})
}

func stopWithDeadReceiver(t *testing.T, keys string, use func(r *running)) {
	t.Helper()
	dir, file := t.TempDir(), filepath.Join(t.TempDir(), "events.jsonl")
	r, sigs, done, asked, mend := serveDeadReceiver(t, eventsFile(file)+fmt.Sprintf("[privacy]\nseal_dir = %q\n", dir), keys)
	asked()
	use(r)
	before := len(sealLines(t, dir))
	start := time.Now()
	sigs <- syscall.SIGTERM
	waitFor(t, func() bool { return len(sealLines(t, dir)) > before })
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"event":"shutdown"`)) {
		t.Error("the seal of the stop does not cover the event shutdown")
	}
	if took := time.Since(start); took > 8*time.Second {
		t.Errorf("the seal of the stop took %s", took)
	}
	mend()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Error("not stopped")
	}
}

// TestStage38f_StopWaitsOnce: the last events and the last notifications
// take their time together, not one after the other.
func TestStage38f_StopWaitsOnce(t *testing.T) {
	notified, noteGone := make(chan struct{}, 10), make(chan struct{})
	var gone sync.Once
	silent := func(asked func(), answer func(r *http.Request)) string {
		srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body) // or the end of the client goes unseen
			asked()
			answer(r)
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	note := silent(func() { notified <- struct{}{} }, func(r *http.Request) {
		<-r.Context().Done()
		gone.Do(func() { close(noteGone) })
	})
	// The receiver of events answers once the notifications are given up.
	event := silent(func() {}, func(r *http.Request) {
		select {
		case <-noteGone:
		case <-r.Context().Done():
		}
	})
	r := startDaemonApp(t, fmt.Sprintf("[[events.webhook]]\nname = \"siem\"\nurl = %q\nbatch_interval = \"10ms\"\ntimeout = \"1m\"\n[[notify.channel]]\nname = \"desk\"\ntype = \"webhook\"\nurl = %q\ntimeout = \"1m\"\nevents = [\"config_reload\"]\nmin_level = \"low\"\n", event, note), "")
	r.d.state.Emit(events.Event{Event: events.ConfigReload, Level: events.LevelHigh})
	select {
	case <-notified:
	case <-time.After(10 * time.Second):
		t.Fatal("no notification")
	}
	r.d.stop()
	start := time.Now()
	r.d.state.close()
	if took := time.Since(start); took > 15*time.Second {
		t.Errorf("the end took %s", took)
	}
}

// TestStage38f_RefusedReloadKeepsReceivers: a configuration that is refused
// changes neither the receivers of events nor the channels of
// notifications nor the thresholds of the detectors.
func TestStage38f_RefusedReloadKeepsReceivers(t *testing.T) {
	var sent, notes [2]counter
	receiver := func(n *counter) string {
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { n.add() }))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	tables := func(i int) string {
		return fmt.Sprintf("[[events.webhook]]\nname = \"siem\"\nurl = %q\nbatch_interval = \"10ms\"\n[notify]\ncooldown = \"1ms\"\n[[notify.channel]]\nname = \"desk\"\ntype = \"webhook\"\nurl = %q\nevents = [\"config_reload\"]\nmin_level = \"low\"\n",
			receiver(&sent[i]), receiver(&notes[i]))
	}
	was, next := tables(0), tables(1)
	r := startDaemon(t, was)
	src, err := os.ReadFile(r.path)
	if err != nil {
		t.Fatal(err)
	}
	// Refused by the build of the generation, and by its start.
	taken, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	busy := strings.Replace(string(src), "listen = [", fmt.Sprintf("listen = [%q, ", taken.Addr().String()), 1)
	o := r.d.opts
	o.State = r.d.state
	for name, body := range map[string]string{
		"build": string(src) + fmt.Sprintf("\n[profile.mock]\nlisten = [\"127.0.0.1:%d\"]\ntransport = \"ldap\"\nmode = \"mock\"\nvirtual_base = \"dc=mock\"\n[profile.mock.mock]\nfile = \"/nonexistent/mock.toml\"\n[profile.mock.attrs]\nallow = [\"cn\"]\n", freePort(t)),
		"start": busy,
	} {
		t.Run(name, func(t *testing.T) {
			log := filepath.Join(t.TempDir(), "refused.jsonl")
			more := fmt.Sprintf("[events.file]\nenabled = true\npath = %q\n[ratelimit.lockdown]\nauto = true\n", log)
			if err := os.WriteFile(r.path, []byte(strings.Replace(body, was, next+more, 1)), 0o600); err != nil {
				t.Fatal(err)
			}
			seen, told := sent[0].get(), notes[0].get()
			now, err := reload(t.Context(), r.d, r.path, true, o, nil)
			if err == nil {
				now.stop()
				t.Fatal("the configuration is taken")
			}
			t.Log(err)
			waitFor(t, func() bool { return sent[0].get() > seen && notes[0].get() > told })
			if r.d.state.lockdownAuto.Load() {
				t.Error("the detectors follow the refused configuration")
			}
			if sent[1].get()+notes[1].get() != 0 {
				t.Error("the receivers of the refused configuration were asked")
			}
			if _, err := os.Stat(log); err != nil {
				t.Fatal(err) // its file was opened
			}
			if fds, err := os.ReadDir("/proc/self/fd"); err == nil { // Linux
				for _, fd := range fds {
					if to, err := os.Readlink("/proc/self/fd/" + fd.Name()); err == nil && to == log {
						t.Error("the file of the refused configuration is still open")
					}
				}
			}
		})
	}
	if err := os.WriteFile(r.path, []byte(strings.Replace(string(src), was, next, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	now, err := reload(t.Context(), r.d, r.path, true, o, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer now.stop()
	waitFor(t, func() bool { return sent[1].get() > 0 && notes[1].get() > 0 })
}

// counter counts requests.
type counter struct {
	mu sync.Mutex
	n  int
}

func (c *counter) add() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n++
}

func (c *counter) get() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n
}

// TestStage38f_StopTimeFits: the units and the compose examples give the
// core the time a stop takes at worst: the connections, the API, the last
// events.
func TestStage38f_StopTimeFits(t *testing.T) {
	need := config.Default().Server.ShutdownTimeout.D() + 10*time.Second + 10*time.Second
	files := map[string]string{
		"deploy/aldap.service":              `(?m)^TimeoutStopSec=(\d+)s$`,
		"deploy/podman/aldap.container":     `(?m)^PodmanArgs=--stop-timeout=(\d+)$`,
		"deploy/podman/aldap-app.container": `(?m)^PodmanArgs=--stop-timeout=(\d+)$`,
		"docs/podman.md":                    `--stop-timeout (\d+) `,
		"deploy/app-stack/compose.yml":      `(?m)^    stop_grace_period: (\d+)s$`,
		"deploy/quickstart/compose.yml":     `(?m)^    stop_grace_period: (\d+)s$`,
	}
	for _, name := range composeExamples(t) {
		files[filepath.ToSlash(filepath.Join("deploy", "compose", filepath.Base(name)))] = `(?m)^    stop_grace_period: (\d+)s$`
	}
	for name, pattern := range files {
		n, err := strconv.Atoi(match1(t, pattern, repoFile(t, filepath.FromSlash(name)), "time of a stop in "+name))
		if err != nil {
			t.Fatal(err)
		}
		if got := time.Duration(n) * time.Second; got < need {
			t.Errorf("%s gives a stop %v, want at least %v", name, got, need)
		}
	}
	// The manager of a unit waits longer than Podman does.
	for _, name := range []string{"deploy/podman/aldap.container", "deploy/podman/aldap-app.container"} {
		text := repoFile(t, filepath.FromSlash(name))
		if match1(t, `(?m)^TimeoutStopSec=(\d+)$`, text, "TimeoutStopSec") <= match1(t, files[name], text, "stop-timeout") {
			t.Errorf("%s: systemd gives up before Podman", name)
		}
	}
}
