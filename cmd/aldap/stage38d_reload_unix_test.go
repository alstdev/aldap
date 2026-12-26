//go:build unix

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"aldap/internal/secret"
	"aldap/internal/testdir"
	"aldap/internal/tlsutil"
)

// TestStage38d_ReloadPipe (N48): a reload whose CA file of the directory is
// a pipe fails at once; the core goes on, reloads again and stops.
func TestStage38d_ReloadPipe(t *testing.T) {
	dc := testdir.StartFixture(t)
	path, _, _ := daemonConfig(t, dc, filepath.Join(t.TempDir(), "ca"), "")
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	pipe := filepath.Join(t.TempDir(), "ca.pem")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Skip(err)
	}
	bad := bytes.Replace(good, []byte("[upstream.ad]\n"), []byte("[upstream.ad]\ntls_ca_file = \""+pipe+"\"\n"), 1)
	logs, stdout := &safeBuffer{}, &safeBuffer{}
	sigs, done := make(chan os.Signal, 1), make(chan int, 1)
	opts := daemonOptions{LogOut: logs, EventsOut: logs, Secrets: secret.Default, Argon2: fastArgon, NoPersistCerts: true}
	go func() { done <- serve(context.Background(), path, true, opts, sigs, stdout) }()
	waitFor(t, func() bool { return strings.Contains(stdout.String(), "listening") })
	for _, step := range []struct {
		body []byte
		log  string
	}{{bad, secret.ErrNotRegular.Error()}, {good, "configuration reloaded"}} {
		if err := os.WriteFile(path, step.body, 0o600); err != nil {
			t.Fatal(err)
		}
		sigs <- syscall.SIGHUP
		eventually(t, "the reload says: "+step.log, func() bool { return strings.Contains(logs.String(), step.log) })
	}
	sigs <- syscall.SIGTERM
	select {
	case code := <-done:
		if code != 0 {
			t.Errorf("exit %d", code)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the core does not stop")
	}
}

// TestStage38d_ServerPairFollowsReload (N47): the pair of the built-in CA
// taken away in a running core is replaced for the LDAP listeners, for the
// API and for the web API by the same reload.
func TestStage38d_ServerPairFollowsReload(t *testing.T) {
	dc := testdir.StartFixture(t)
	ca := filepath.Join(t.TempDir(), "ca")
	apiPort, webPort := freePort(t), freePort(t)
	t.Setenv("ALDAP_TEST_API_TOKEN", "S3CR3T-api-token-0123456789abcdef0123456")
	path, ldapsPort, _ := daemonConfig(t, dc, ca, fmt.Sprintf(`[api]
enabled = true
listen = "127.0.0.1:%d"
[api.tls]
builtin = true
[[api.token]]
name = "ops"
token_env = "ALDAP_TEST_API_TOKEN"
scopes = ["status:read"]
[web]
listen = "127.0.0.1:%d"
[web.tls]
builtin = true
`, apiPort, webPort))
	logs, stdout := &safeBuffer{}, &safeBuffer{}
	sigs, done := make(chan os.Signal, 1), make(chan int, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer func() { cancel(); <-done }()
	go func() {
		done <- serve(ctx, path, true, daemonOptions{LogOut: logs, EventsOut: logs, Secrets: secret.Default, Argon2: fastArgon, Hostname: "aldap-test"}, sigs, stdout)
	}()
	waitFor(t, func() bool { return strings.Contains(stdout.String(), "listening") })
	served := func(port int) *big.Int {
		t.Helper()
		n, err := servedSerial(ctx, port, tls.VersionTLS13)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	old := map[string]bool{}
	for _, port := range []int{ldapsPort, apiPort, webPort} {
		old[served(port).String()] = true
	}
	for _, f := range []string{tlsutil.ServerCertFile, tlsutil.ServerKeyFile} {
		if err := os.Remove(filepath.Join(ca, f)); err != nil {
			t.Fatal(err)
		}
	}
	n := strings.Count(logs.String(), `"event":"config_reload"`)
	sigs <- syscall.SIGHUP
	waitFor(t, func() bool { return strings.Count(logs.String(), `"event":"config_reload"`) > n })
	eventually(t, "no listener serves the pair that was taken away", func() bool {
		return !old[served(ldapsPort).String()] && !old[served(apiPort).String()] && !old[served(webPort).String()]
	})
}
