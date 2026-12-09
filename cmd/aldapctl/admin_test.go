package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/ids"
	"aldap/internal/metrics"
	"aldap/internal/profile"
	"aldap/internal/ratelimit"
	"aldap/internal/secret"
	"aldap/internal/totp"
	"aldap/internal/webapi"
)

const (
	// adminTestPassword is a made-up value for the tests.
	adminTestPassword = "S3CR3T-emergency-passphrase"
	adminWebToken     = "S3CR3T-web-client-token-0123456789abcdef"
)

// runAppAsk runs the CLI on a terminal whose hidden prompts answer with
// the given lines.
func runAppAsk(t *testing.T, answers []string, args ...string) (cliResult, []string) {
	t.Helper()
	var out, errb bytes.Buffer
	var prompts []string
	a := &app{stdin: strings.NewReader(""), stdout: &out, stderr: &errb, interactive: true, now: func() time.Time { return fixedNow },
		runTUI: func(context.Context, tuiAPI, io.Writer) error { return nil },
		askSecret: func(_ context.Context, prompt string, _ io.Writer) (string, error) {
			prompts = append(prompts, prompt)
			if len(answers) == 0 {
				return "", abortedError{"admin init: aborted"}
			}
			v := answers[0]
			answers = answers[1:]
			return v, nil
		}}
	code := a.run(context.Background(), args)
	return cliResult{code, out.String(), errb.String()}, prompts
}

func adminFiles(dir string) (hash, sec string) {
	return filepath.Join(dir, adminHashName), filepath.Join(dir, adminTOTPName)
}

// TestAdminInit creates the files of the emergency administrator: 0600
// in a 0700 directory, never overwritten, and only their names printed.
func TestAdminInit(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "secrets")
	r := runApp(t, adminTestPassword+"\n", false, "admin", "init", "--dir", dir)
	if r.code != 0 {
		t.Fatalf("init: %+v", r)
	}
	hashPath, secPath := adminFiles(dir)
	if runtime.GOOS != "windows" && (mode(t, dir) != 0o700 || mode(t, hashPath) != 0o600 || mode(t, secPath) != 0o600) {
		t.Fatalf("modes %v %v %v", mode(t, dir), mode(t, hashPath), mode(t, secPath))
	}
	hashText, err := os.ReadFile(hashPath)
	if err != nil {
		t.Fatal(err)
	}
	secText, err := os.ReadFile(secPath)
	if err != nil {
		t.Fatal(err)
	}
	h, err := profile.ParsePasswordHash(strings.TrimSpace(string(hashText)))
	if err != nil {
		t.Fatalf("hash file: %v", err)
	}
	if !h.Verify([]byte(adminTestPassword)) || h.Verify([]byte(adminTestPassword+"x")) {
		t.Fatal("the hash does not match the password given")
	}
	if err := config.ValidateArgon2PHC(strings.TrimSpace(string(hashText))); err != nil {
		t.Fatalf("the hash is refused by the configuration: %v", err)
	}
	sec, err := totp.DecodeSecret(string(secText))
	if err != nil || len(sec) != totp.SecretBytes {
		t.Fatalf("secret file: %d bytes, %v", len(sec), err)
	}
	all := r.stdout + r.stderr
	for _, leak := range []string{adminTestPassword, strings.TrimSpace(string(hashText)), strings.TrimSpace(string(secText))} {
		if strings.Contains(all, leak) {
			t.Fatal("init printed a secret")
		}
	}
	for _, want := range []string{"created " + hashPath, "created " + secPath, "[web.admin]", "emergency_user = ",
		"emergency_password_hash_file = ", "emergency_totp_secret_file = ", "admin totp-show"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("init output lacks %q:\n%s", want, r.stdout)
		}
	}

	// A second run changes nothing.
	r = runApp(t, "another-long-passphrase\n", false, "admin", "init", "--dir", dir)
	if r.code != exitError || !strings.Contains(r.stderr, "never overwritten") {
		t.Fatalf("second init: %+v", r)
	}
	again, _ := os.ReadFile(hashPath)
	if !bytes.Equal(again, hashText) {
		t.Fatal("the hash file was replaced")
	}
}

func TestAdminInit_Refusals(t *testing.T) {
	cases := []struct {
		name, stdin, want string
	}{
		{"empty", "", "too short"},
		{"short", "eleven-char\n", "too short"},
		{"nul", "0123456789ab\x00cdef\n", "one line of text"},
		{"invalid_utf8", "0123456789ab\xffcdef\n", "one line of text"},
		{"huge", strings.Repeat("p", adminPasswordMax+1) + "\n", "too long"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "secrets")
			r := runApp(t, tc.stdin, false, "admin", "init", "--dir", dir)
			if r.code != exitError || !strings.Contains(r.stderr, tc.want) {
				t.Fatalf("%+v", r)
			}
			hashPath, secPath := adminFiles(dir)
			for _, p := range []string{hashPath, secPath} {
				if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("%s was created", p)
				}
			}
			if tc.stdin != "" && strings.Contains(r.stdout+r.stderr, strings.TrimSpace(tc.stdin)) {
				t.Error("the refused password was printed")
			}
		})
	}
	if r := runApp(t, adminTestPassword+"\n", false, "admin", "init"); r.code != exitUsage || !strings.Contains(r.stderr, "--dir") {
		t.Errorf("without --dir: %+v", r)
	}
	// One of the two files exists: neither is written.
	dir := t.TempDir()
	_, secPath := adminFiles(dir)
	if err := os.WriteFile(secPath, []byte("kept\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := runApp(t, adminTestPassword+"\n", false, "admin", "init", "--dir", dir)
	hashPath, _ := adminFiles(dir)
	if _, err := os.Lstat(hashPath); r.code != exitError || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("partly initialized directory: %+v, hash file: %v", r, err)
	}
	if b, _ := os.ReadFile(secPath); string(b) != "kept\n" {
		t.Error("the existing file was changed")
	}
}

// TestAdminInit_Terminal: on a terminal the password is asked twice
// without echo and both entries must match.
func TestAdminInit_Terminal(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "secrets")
	hashPath, _ := adminFiles(dir)
	r, prompts := runAppAsk(t, []string{adminTestPassword, adminTestPassword + "x"}, "admin", "init", "--dir", dir)
	if r.code != exitError || !strings.Contains(r.stderr, "differ") || len(prompts) != 2 {
		t.Fatalf("different entries: %+v, prompts %q", r, prompts)
	}
	if _, err := os.Lstat(hashPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a file was created although the entries differ")
	}
	r, prompts = runAppAsk(t, []string{"short"}, "admin", "init", "--dir", dir)
	if r.code != exitError || !strings.Contains(r.stderr, "too short") || len(prompts) != 1 {
		t.Fatalf("short password: %+v, prompts %q", r, prompts)
	}
	r, _ = runAppAsk(t, nil, "admin", "init", "--dir", dir)
	if r.code != exitAborted {
		t.Fatalf("closed prompt: %+v", r)
	}
	r, prompts = runAppAsk(t, []string{adminTestPassword, adminTestPassword}, "admin", "init", "--dir", dir)
	if r.code != 0 || len(prompts) != 2 {
		t.Fatalf("init: %+v", r)
	}
	if strings.Contains(r.stdout+r.stderr, adminTestPassword) {
		t.Fatal("the password was printed")
	}
	text, err := os.ReadFile(hashPath)
	if err != nil {
		t.Fatal(err)
	}
	if h, err := profile.ParsePasswordHash(strings.TrimSpace(string(text))); err != nil || !h.Verify([]byte(adminTestPassword)) {
		t.Fatalf("hash file: %v", err)
	}
}

// TestSecretPrompt drives the hidden prompt itself: the typed text never
// reaches the view.
func TestSecretPrompt(t *testing.T) {
	var m tea.Model = newSecretPrompt("Password: ")
	for i, r := range adminTestPassword {
		m, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
		// Neither the text typed so far nor a mask that gives its length.
		if v := m.View(); (i >= 1 && strings.Contains(v, adminTestPassword[:i+1])) || strings.Contains(v, "*") || len(v) > len("Password: ")+2 {
			t.Fatalf("the view shows the input: %q", v)
		}
	}
	m, cmd := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	p := m.(secretPrompt)
	if cmd == nil || !p.done || p.input.Value() != adminTestPassword {
		t.Fatalf("enter: done=%v", p.done)
	}
	if v := p.View(); strings.Contains(v, "S3CR3T") || !strings.HasPrefix(v, "Password: ") {
		t.Errorf("final view %q", v)
	}
	var c tea.Model = newSecretPrompt("Password: ")
	c, cmd = c.Update(tea.KeyMsg{Type: tea.KeyCtrlC})
	if cmd == nil || c.(secretPrompt).done {
		t.Error("Ctrl+C must end the prompt without a value")
	}
	if newSecretPrompt("x").Init() != nil {
		t.Error("the prompt starts no timer")
	}
}

// adminDaemon is the web API and the management API of one process, as
// cmd/aldap wires them: the web API is the emergency source of the API.
type adminDaemon struct {
	web    *webapi.Server
	bus    *events.Bus
	socket string
	url    string
}

func newAdminDaemon(t *testing.T, w config.Web) *adminDaemon {
	t.Helper()
	log := slog.New(slog.DiscardHandler)
	bus := events.NewBus(events.Options{Host: "h", BufferSize: 1000, Logger: log})
	web := webapi.New(webapi.Options{Mode: "proxy", Events: bus, Logger: log})
	if err := web.Configure(w, config.Default().Ratelimit, secret.Default); err != nil {
		t.Fatal(err)
	}
	lim := ratelimit.New(ratelimit.Options{Events: bus, Logger: log, Salt: []byte("s")})
	eng := ids.New(config.Default().Intrusion, ids.Options{Events: bus, Logger: log})
	srv := api.New(api.Options{Backend: &realBackend{}, Bus: bus, Limiter: lim, IDs: eng, Metrics: metrics.New("v", "c", "d"), Logger: log, Version: "v", Emergency: web})
	a := config.Default().API
	a.Enabled, a.RateLimitRPS = true, 0
	a.Tokens = []config.APIToken{{Name: "ops", Token: secret.Inline(testToken), Scopes: []string{"admin"}}}
	if err := srv.Configure(a, secret.Default); err != nil {
		t.Fatal(err)
	}
	d := &adminDaemon{web: web, bus: bus}
	sockDir, err := os.MkdirTemp("", "actl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	d.socket = filepath.Join(sockDir, "aldap.sock")
	ipc, err := api.ListenIPC(d.socket)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.ServeIPC(ipc); err != nil {
		t.Fatal(err)
	}
	tcp := httptest.NewServer(srv.Handler())
	d.url = tcp.URL
	t.Cleanup(func() {
		tcp.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(ctx)
		web.Shutdown(ctx)
	})
	return d
}

// login signs the emergency administrator in through the web API.
func (d *adminDaemon) login(t *testing.T, user, password, code string) int {
	t.Helper()
	body, err := json.Marshal(webapi.LoginRequest{Kind: webapi.KindEmergency, Username: user, Password: password, Code: code})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/web/admin/login", bytes.NewReader(body))
	r.RemoteAddr = "192.0.2.20:40000"
	r.Header.Set("Authorization", "Bearer "+adminWebToken)
	r.Header.Set(webapi.HeaderClientAddr, "192.0.2.77")
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	d.web.Handler().ServeHTTP(w, r)
	return w.Code
}

// TestAdminInit_TOTPShow_Login is the path of a new installation: admin
// init writes the files, the daemon reads them, totp-show gives the 2FA
// secret over the IPC socket and nowhere else, and the code it yields
// signs the emergency administrator in.
func TestAdminInit_TOTPShow_Login(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the IPC socket of the test harness is a unix socket")
	}
	dir := filepath.Join(t.TempDir(), "secrets")
	if r := runApp(t, adminTestPassword+"\n", false, "admin", "init", "--dir", dir); r.code != 0 {
		t.Fatalf("init: %+v", r)
	}
	hashPath, secPath := adminFiles(dir)
	w := config.Default().Web
	w.Listen = "127.0.0.1:0"
	w.TLS.Builtin = true
	w.Clients = []config.WebClient{{Name: "panel", Role: config.WebRoleAdmin, Token: secret.Inline(adminWebToken)}}
	w.Admin.EmergencyUser = "rescue"
	w.Admin.EmergencyPasswordHashFile = hashPath
	w.Admin.EmergencyTOTPSecretFile = secPath
	d := newAdminDaemon(t, w)

	// Over TCP the command refuses before any call, and the API refuses
	// an admin token as well.
	r := runApp(t, "", false, "--url", d.url, "--token-file", tokenFile(t), "admin", "totp-show")
	if r.code != exitUsage || !strings.Contains(r.stderr, "IPC socket only") || r.stdout != "" {
		t.Fatalf("totp-show over TCP: %+v", r)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, d.url+"/v1/admin/totp", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+testToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	secText, err := os.ReadFile(secPath)
	if err != nil {
		t.Fatal(err)
	}
	secret32 := strings.TrimSpace(string(secText))
	if resp.StatusCode != http.StatusForbidden || strings.Contains(string(raw), secret32) {
		t.Fatalf("GET /v1/admin/totp over TCP with an admin token: %d", resp.StatusCode)
	}

	r = runApp(t, "", false, "--socket", d.socket, "admin", "totp-show")
	if r.code != 0 {
		t.Fatalf("totp-show: %+v", r)
	}
	if !strings.Contains(r.stderr, "warning") || !strings.Contains(r.stderr, "secret") {
		t.Errorf("no warning before the secret: %q", r.stderr)
	}
	for _, want := range []string{"user:    rescue", "secret:  " + secret32, "otpauth://totp/ALDAP:rescue?"} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("totp-show output lacks %q", want)
		}
	}
	sec, err := totp.DecodeSecret(secret32)
	if err != nil {
		t.Fatal(err)
	}
	code := totp.Code(sec, totp.Step(time.Now()))
	if got := d.login(t, "rescue", adminTestPassword+"x", code); got != http.StatusUnauthorized {
		t.Fatalf("wrong password: %d", got)
	}
	if got := d.login(t, "rescue", adminTestPassword, code); got != http.StatusOK {
		t.Fatalf("sign-in with the files of admin init: %d", got)
	}
	d.bus.Flush()
	for _, rec := range d.bus.Since(0, 0) {
		js := string(rec.JSON())
		if strings.Contains(js, secret32) || strings.Contains(js, adminTestPassword) || strings.Contains(js, adminWebToken) {
			t.Fatalf("secret in an event: %s", js)
		}
	}
}

// TestAdminTOTPShow_NotConfigured: without an emergency administrator the
// command says what to set.
func TestAdminTOTPShow_NotConfigured(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the IPC socket of the test harness is a unix socket")
	}
	w := config.Default().Web
	d := newAdminDaemon(t, w)
	r := runApp(t, "", false, "--socket", d.socket, "admin", "totp-show")
	if r.code != exitError || !strings.Contains(r.stderr, "no emergency administrator is configured") {
		t.Fatalf("%+v", r)
	}
}
