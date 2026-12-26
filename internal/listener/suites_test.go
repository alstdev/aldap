package listener

import (
	"crypto/tls"
	"log/slog"
	"strings"
	"testing"
	"time"

	"aldap/internal/ciphers"

	"github.com/go-ldap/ldap/v3"
)

// TestServe_OldSuiteInLog: a client that shares no cipher suite with the
// listener is refused, and the log names its address and the key that lets
// it in, over LDAPS and after StartTLS; another failed handshake gives no
// such line.
func TestServe_OldSuiteInLog(t *testing.T) {
	for _, tc := range []struct {
		name      string
		transport string
		connect   func(ts *testServer, c *tls.Config) error
	}{
		{"ldaps", TransportLDAPS, func(ts *testServer, c *tls.Config) error {
			conn, err := ldap.DialURL("ldaps://"+ts.addr, ldap.DialWithTLSConfig(c))
			if err == nil {
				_ = conn.Close()
			}
			return err
		}},
		{"starttls", TransportStartTLS, func(ts *testServer, c *tls.Config) error {
			conn, err := ldap.DialURL("ldap://" + ts.addr)
			if err != nil {
				return err
			}
			defer func() { _ = conn.Close() }()
			return conn.StartTLS(c)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs syncBuffer
			server, pool := serverTLS(t)
			server.CipherSuites = ciphers.Modern()
			ts := start(t, Config{Profile: "p", Transport: tc.transport, TLS: server, Logger: slog.New(slog.NewTextHandler(&logs, nil))})
			ts.pool = pool
			strange := ts.clientTLS()
			strange.RootCAs = nil
			if err := tc.connect(ts, strange); err == nil {
				t.Fatal("a client that does not trust the certificate connected")
			}
			old := ts.clientTLS()
			old.MaxVersion = tls.VersionTLS12
			old.CipherSuites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA}
			if err := tc.connect(ts, old); err == nil {
				t.Fatal("a client with AES-CBC only connected")
			}
			deadline := time.Now().Add(5 * time.Second)
			for !strings.Contains(logs.String(), "TLS refused") && time.Now().Before(deadline) {
				time.Sleep(5 * time.Millisecond)
			}
			got := logs.String()
			if strings.Count(got, "TLS refused") != 1 || !strings.Contains(got, "client_ip=127.0.0.1") || !strings.Contains(got, "tls.legacy_ciphers") || !strings.Contains(got, "profile=p") {
				t.Errorf("log: %q", got)
			}
		})
	}
}
