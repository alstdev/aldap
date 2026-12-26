package main

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestBinary_Egress covers TESTING.md 474 for the program itself, built as
// it is shipped: it starts with the limit on every thread, still reaches the
// core for each page and tells it what is limited.
func TestBinary_Egress(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	bin := filepath.Join(dir, "aldap-web")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", bin, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	var mu sync.Mutex
	told := map[string]int{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		told[r.Header.Get("X-Aldap-Web-Egress")]++
		mu.Unlock()
		_, _ = io.WriteString(w, `{"org_name":"Example Org","policy":{"min_length":15,"max_length":128},"generator":{"kind":"words","words":4,"length":20}}`)
	}))
	t.Cleanup(srv.Close)
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	port := freePort(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "portal")
	cmd.Env = []string{
		"ALDAP_WEB_CORE_URL=" + srv.URL, "ALDAP_WEB_CORE_CA_FILE=" + write("ca.pem", string(pemOf(srv.Certificate().Raw))), "ALDAP_WEB_TOKEN_FILE=" + write("token", testToken),
		"ALDAP_WEB_LISTEN=127.0.0.1:" + port, "ALDAP_WEB_ALLOWED_HOSTS=portal.example.org", "ALDAP_WEB_BASE_URL=https://portal.example.org",
		"ALDAP_WEB_TRUSTED_PROXIES=127.0.0.1",
	}
	var logs output
	cmd.Stderr = &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	deadline := time.Now().Add(20 * time.Second)
	for !strings.Contains(logs.String(), "user page started") {
		if time.Now().After(deadline) {
			t.Fatalf("not started:\n%s", logs.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	for range 5 {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+port+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "portal.example.org"
		req.Header.Set("X-Forwarded-For", "192.0.2.7")
		req.Header.Set("X-Forwarded-Proto", "https")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Example Org") {
			t.Fatalf("the page: %d\n%s", resp.StatusCode, body)
		}
	}
	want := "tcp_udp"
	switch abi, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION); {
	case errno != 0 || abi < 4:
		want = "none"
	case abi < 10:
		want = "tcp"
	}
	mu.Lock()
	defer mu.Unlock()
	if len(told) != 1 || told[want] == 0 {
		t.Errorf("the core was told %v, want only %q", told, want)
	}
	if want == "none" {
		if !strings.Contains(logs.String(), "outgoing connections are not limited") {
			t.Errorf("no warning:\n%s", logs.String())
		}
		return
	}
	tasks, err := filepath.Glob("/proc/" + strconv.Itoa(cmd.Process.Pid) + "/task/*/status")
	if err != nil || len(tasks) < 2 {
		t.Fatalf("threads %v: %v", tasks, err)
	}
	for _, p := range tasks {
		f, err := os.Open(p)
		if err != nil {
			continue // the thread ended
		}
		got := map[string]string{}
		for sc := bufio.NewScanner(f); sc.Scan(); {
			if k, v, ok := strings.Cut(sc.Text(), ":"); ok {
				got[k] = strings.TrimSpace(v)
			}
		}
		_ = f.Close()
		if got["NoNewPrivs"] != "1" || got["Seccomp"] != "2" {
			t.Errorf("%s: NoNewPrivs %s, Seccomp %s", p, got["NoNewPrivs"], got["Seccomp"])
		}
	}
}
