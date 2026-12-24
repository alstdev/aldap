//go:build !windows

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/secret"
	"aldap/internal/store"
	"aldap/internal/testdir"
)

// TestStage38b_IncludeNoContent: the answer to PUT /v1/config?dry_run=true
// quotes nothing of an included file that is no configuration.
func TestStage38b_IncludeNoContent(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "aldap.toml")
	raw := make([]byte, 32) // made-up value, letters only in base64
	for i := range raw {
		raw[i] = byte(i * 5 % 200)
	}
	half := base64.StdEncoding.EncodeToString(raw)
	bare := strings.TrimRight(half, "=")
	if strings.ContainsAny(half, "+/") {
		t.Fatalf("fixture: %s", half)
	}
	for name, content := range map[string]string{
		"half": half + "\n", "pair": bare + " = \"x\"\n", "table": "[" + bare + "]\n", "word": bare + "\n",
		"quoted": "\"" + bare + "\" = 1\n", "value": "x = " + bare + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			f := filepath.Join(dir, name)
			if err := os.WriteFile(f, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			c := newController(path, true, daemonOptions{Secrets: secret.Default}, &daemon{cfg: config.Default()})
			err := c.ValidateConfig(context.Background(), []byte("[server]\ninclude = [\""+f+"\"]\n"))
			if err == nil || !strings.Contains(err.Error(), f) {
				t.Fatalf("answer: %v", err)
			}
			if strings.Contains(err.Error(), bare) {
				t.Errorf("the answer quotes the file: %v", err)
			}
		})
	}
}

// TestStage38b_IncludeNoRegularFile: a pipe is refused at once.
func TestStage38b_IncludeNoRegularFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "aldap.toml")
	fifo := filepath.Join(dir, "p")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	c := newController(path, true, daemonOptions{Secrets: secret.Default}, &daemon{cfg: config.Default()})
	done := make(chan error, 1)
	go func() {
		done <- c.ValidateConfig(context.Background(), []byte("[server]\ninclude = [\""+fifo+"\"]\n"))
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("answer: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Error("the call waits for the pipe")
	}
}

// certFiles writes a pair for 127.0.0.1 to dir/api.crt and dir/api.key.
func certFiles(t *testing.T, dir, name string) *big.Int {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(400 * 24 * time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for file, b := range map[string][]byte{
		"api.crt": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		"api.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}),
	} {
		if err := os.WriteFile(filepath.Join(dir, file), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return serial
}

// servedSerial is the serial number of the certificate a new connection of
// at most the given version gets.
func servedSerial(ctx context.Context, port int, version uint16) (*big.Int, error) {
	d := &tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12, MaxVersion: version}}
	c, err := d.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return c.(*tls.Conn).ConnectionState().PeerCertificates[0].SerialNumber, nil
}

// TestStage38b_CertificatesFollowReload: a certificate replaced under the
// same path is served by the API and by the web API after a reload; a pair
// that does not fit leaves the one in force and is told in the log.
func TestStage38b_CertificatesFollowReload(t *testing.T) {
	dc := testdir.StartFixture(t)
	dir := t.TempDir()
	first := certFiles(t, dir, "old.example.org")
	crt, key := filepath.Join(dir, "api.crt"), filepath.Join(dir, "api.key")
	apiPort, webPort := freePort(t), freePort(t)
	t.Setenv("ALDAP_TEST_API_TOKEN", "S3CR3T-api-token-0123456789abcdef0123456")
	path, _, _ := daemonConfig(t, dc, filepath.Join(t.TempDir(), "ca"), fmt.Sprintf(`[api]
enabled = true
listen = "127.0.0.1:%d"
[api.tls]
cert = %q
key = %q
[[api.token]]
name = "ops"
token_env = "ALDAP_TEST_API_TOKEN"
scopes = ["status:read"]
[web]
listen = "127.0.0.1:%d"
[web.tls]
cert = %q
key = %q
`, apiPort, crt, key, webPort, crt, key))
	logs, stdout := &safeBuffer{}, &safeBuffer{}
	sigs, done := make(chan os.Signal, 1), make(chan int, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer func() { cancel(); <-done }()
	go func() {
		done <- serve(ctx, path, true, daemonOptions{LogOut: logs, EventsOut: logs, Secrets: secret.Default, Argon2: fastArgon, NoPersistCerts: true, Hostname: "aldap-test"}, sigs, stdout)
	}()
	waitFor(t, func() bool { return strings.Contains(stdout.String(), "listening") })
	wants := func(serial *big.Int, version uint16) {
		t.Helper()
		for _, port := range []int{apiPort, webPort} {
			got, err := servedSerial(ctx, port, version)
			if err != nil || got.Cmp(serial) != 0 {
				t.Errorf("port %d serves %v, want %v: %v", port, got, serial, err)
			}
		}
	}
	reload := func() {
		t.Helper()
		n := strings.Count(logs.String(), `"event":"config_reload"`)
		sigs <- syscall.SIGHUP
		waitFor(t, func() bool { return strings.Count(logs.String(), `"event":"config_reload"`) > n })
	}
	wants(first, tls.VersionTLS12)
	reload()
	if strings.Contains(logs.String(), "certificate loaded again") {
		t.Error("a reload without a change loaded the certificate again")
	}
	second := certFiles(t, dir, "new.example.org")
	reload()
	waitFor(t, func() bool { return strings.Count(logs.String(), "certificate loaded again") == 2 })
	wants(second, tls.VersionTLS12)

	if err := os.WriteFile(key, []byte("no key"), 0o600); err != nil {
		t.Fatal(err)
	}
	sigs <- syscall.SIGHUP
	waitFor(t, func() bool {
		return strings.Contains(logs.String(), "not loaded again") || strings.Contains(logs.String(), "config_reload_failed")
	})
	wants(second, tls.VersionTLS12)

	third := certFiles(t, dir, "third.example.org")
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(body), "[tls]\n", "[tls]\nmin_version = \"1.3\"\n", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	reload()
	waitFor(t, func() bool { return strings.Count(logs.String(), "certificate loaded again") == 4 })
	wants(third, tls.VersionTLS13)
	if _, err := servedSerial(ctx, apiPort, tls.VersionTLS12); err == nil {
		t.Error("tls.min_version = 1.3 does not follow the reload")
	}
}

// TestStage38b_NamesArePrintable: a name with control characters is kept
// under a key that can be shown and typed.
func TestStage38b_NamesArePrintable(t *testing.T) {
	r := startDaemon(t, "")
	c := r.ldaps(t)
	for range 3 {
		_ = c.Bind("bob\x1b[2K\x1b[1A\rjdoe", "wrong")
	}
	got := fmt.Sprintf("%q", fmt.Sprint(r.d.state.ids.Indicators(0), r.d.state.limiter.Locks()))
	if strings.Contains(got, `\x1b`) || strings.Contains(got, `\r`) || !strings.Contains(got, "bob\uFFFD[2k") {
		t.Errorf("the key of the name: %.300s", got)
	}
}

// TestStage38b_ReadyInStandalone: a standalone core that serves its
// applications is ready, and one with a locked store is not.
func TestStage38b_ReadyInStandalone(t *testing.T) {
	r := startOwnApp(t)
	ctl := r.controller()
	if err := r.ldaps(t).Close(); err != nil {
		t.Fatal(err)
	}
	if !ctl.Ready() {
		t.Error("the applications are served, and /readyz says no")
	}
	st, err := store.Open(newStoreKeys(t).dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	locked := &daemon{cfg: r.d.cfg, state: &runtimeState{vault: &vaultState{st: st, dir: r.d.state.vault.dir}}}
	if newController("", true, daemonOptions{Secrets: secret.Default}, locked).Ready() {
		t.Error("the store is locked, and /readyz says yes")
	}
}
