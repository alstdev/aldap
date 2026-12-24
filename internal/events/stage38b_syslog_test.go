package events

import (
	"bufio"
	"crypto/tls"
	"encoding/pem"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"aldap/internal/config"
)

// syslogServer accepts TLS connections with the certificate of httptest
// (127.0.0.1 and example.com) and sends every message it reads to the
// channel; ca is the file with the certificate.
func syslogServer(t *testing.T) (addr, ca string, got <-chan string) {
	t.Helper()
	h := httptest.NewTLSServer(nil)
	t.Cleanup(h.Close)
	ca = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: h.TLS.Certificates, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	msgs := make(chan string, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go readFrames(c, msgs)
		}
	}()
	return ln.Addr().String(), ca, msgs
}

// readFrames reads messages framed as RFC 5425 says: the length in octets,
// a space, the message.
func readFrames(c net.Conn, msgs chan<- string) {
	defer c.Close()
	r := bufio.NewReader(c)
	for {
		size, err := r.ReadString(' ')
		if err != nil {
			return
		}
		n, err := strconv.Atoi(strings.TrimSpace(size))
		if err != nil {
			msgs <- "bad length " + size
			return
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(r, buf); err != nil {
			return
		}
		msgs <- string(buf)
	}
}

// TestStage38b_SyslogTLS: with network = "tls" the records arrive framed
// as RFC 5425 says, and a server whose certificate is not trusted or is
// for another name gets nothing (SPEC §42.9).
func TestStage38b_SyslogTLS(t *testing.T) {
	t.Parallel()
	addr, ca, got := syslogServer(t)
	records := []Record{{Event: "auth_fail", Level: LevelHigh}, {Event: "auth_ok", Level: LevelLow}}

	cfg := config.SyslogSink{Enabled: true, Network: "tls", Address: addr, Facility: "auth", TLSCAFile: ca}
	s, err := newSyslog(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Write(t.Context(), records); err != nil {
		t.Fatalf("a trusted server: %v", err)
	}
	for _, r := range records {
		if m := <-got; !strings.HasPrefix(m, "<") || !strings.Contains(m, " "+r.Event+" - {") || strings.HasSuffix(m, "\n") {
			t.Errorf("message %q, want one of %s without a line end", m, r.Event)
		}
	}
	if err := s.Close(); err != nil {
		t.Errorf("close: %v", err)
	}

	cfg.TLSCAFile = ""
	untrusted, err := newSyslog(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := untrusted.Write(t.Context(), records); err == nil || !strings.Contains(err.Error(), "tls") {
		t.Errorf("a certificate of an unknown CA: %v, want a TLS error", err)
	}

	cfg.TLSCAFile, cfg.Address = ca, strings.Replace(addr, "127.0.0.1", "localhost", 1)
	other, err := newSyslog(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := other.Write(t.Context(), records); err == nil || !strings.Contains(err.Error(), "tls") {
		t.Errorf("a certificate for another name: %v, want a TLS error", err)
	}
	select {
	case m := <-got:
		t.Errorf("a server that is not verified got %q", m)
	default:
	}
}

// TestStage38b_SyslogCA: a CA file that cannot be used is an error, not a
// fall back to the system roots.
func TestStage38b_SyslogCA(t *testing.T) {
	t.Parallel()
	empty := filepath.Join(t.TempDir(), "empty.pem")
	if err := os.WriteFile(empty, []byte("no certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{empty, empty + ".missing"} {
		cfg := config.SyslogSink{Enabled: true, Network: "tls", Address: "siem.example.org:6514", Facility: "auth", TLSCAFile: file}
		if _, err := newSyslog(cfg); err == nil || !strings.Contains(err.Error(), "tls_ca_file") {
			t.Errorf("%s: %v, want an error of tls_ca_file", filepath.Base(file), err)
		}
	}
	if _, err := NewSyslogSink("tls", "siem.example.org", "auth"); err == nil {
		t.Error("an address without a port is accepted")
	}
}
