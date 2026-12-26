package events

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"aldap/internal/ciphers"
	"aldap/internal/config"
	"aldap/internal/secret"
)

// facilities maps [events.syslog].facility names to RFC 5424 codes.
var facilities = map[string]int{
	"kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4, "syslog": 5, "lpr": 6, "news": 7,
	"uucp": 8, "cron": 9, "authpriv": 10, "ftp": 11,
	"local0": 16, "local1": 17, "local2": 18, "local3": 19, "local4": 20, "local5": 21, "local6": 22, "local7": 23,
}

// Facility returns the code of a facility name.
func Facility(name string) (int, bool) {
	f, ok := facilities[strings.ToLower(name)]
	return f, ok
}

// SyslogSink sends records as RFC 5424 messages over tls (RFC 5425: the
// length of a message before it), udp, tcp or unix (newline framing on
// stream sockets). The connection is re-established after a write failure.
type SyslogSink struct {
	Network  string
	Address  string
	Facility int
	AppName  string
	Timeout  time.Duration
	// TLS verifies the server of network = tls.
	TLS *tls.Config
	// Dial overrides net.DialTimeout (tests).
	Dial func(network, address string, timeout time.Duration) (net.Conn, error)

	mu   sync.Mutex
	conn net.Conn
}

// NewSyslogSink validates the parameters; the connection is opened lazily.
func NewSyslogSink(network, address, facility string) (*SyslogSink, error) {
	switch network {
	case "tls", "udp", "tcp", "unix", "unixgram":
	default:
		return nil, fmt.Errorf("events: syslog network %q not supported", network)
	}
	f, ok := Facility(facility)
	if !ok {
		return nil, fmt.Errorf("events: syslog facility %q unknown", facility)
	}
	if address == "" {
		return nil, fmt.Errorf("events: syslog address required")
	}
	s := &SyslogSink{Network: network, Address: address, Facility: f, AppName: "aldap", Timeout: 5 * time.Second}
	if network == "tls" {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("events: syslog address: %w", err)
		}
		s.TLS = &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, CipherSuites: ciphers.Modern()}
	}
	return s, nil
}

// newSyslog is the sink of [events.syslog].
func newSyslog(cfg config.SyslogSink) (*SyslogSink, error) {
	s, err := NewSyslogSink(cfg.Network, cfg.Address, cfg.Facility)
	if err != nil {
		return nil, err
	}
	if cfg.TLSCAFile != "" && s.TLS != nil {
		if err := s.trustCA(cfg.TLSCAFile); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// trustCA replaces the system roots by the certificates of a file.
func (s *SyslogSink) trustCA(file string) error {
	pem, err := secret.ReadRegular(file, secret.MaxPEMBytes)
	if err != nil {
		return fmt.Errorf("events: syslog tls_ca_file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return fmt.Errorf("events: syslog tls_ca_file %s: no certificates", file)
	}
	s.TLS.RootCAs = pool
	return nil
}

func severity(level string) int {
	switch level {
	case LevelHigh:
		return 4 // warning
	case LevelMedium:
		return 5 // notice
	default:
		return 6 // informational
	}
}

// Message renders one RFC 5424 message for r with the framing of the
// network.
func (s *SyslogSink) Message(r Record) []byte {
	host := r.Host
	if host == "" {
		host = "-"
	}
	msgid := r.Event
	if msgid == "" {
		msgid = "-"
	}
	pri := s.Facility*8 + severity(r.Level)
	msg := fmt.Sprintf("<%d>1 %s %s %s %d %s - %s", pri, r.TS, host, s.AppName, os.Getpid(), msgid, r.JSON())
	if s.Network == "tls" {
		return fmt.Appendf(nil, "%d %s", len(msg), msg)
	}
	return []byte(msg + "\n")
}

func (s *SyslogSink) connect() error {
	dial := s.Dial
	if dial == nil {
		dial = net.DialTimeout
	}
	network := s.Network
	if network == "tls" {
		network = "tcp"
	}
	c, err := dial(network, s.Address, s.Timeout)
	if err != nil {
		return fmt.Errorf("events: syslog connect: %w", err)
	}
	if s.TLS != nil {
		ctx, cancel := context.WithTimeout(context.Background(), s.Timeout)
		defer cancel()
		tc := tls.Client(c, s.TLS)
		if err := tc.HandshakeContext(ctx); err != nil {
			closeQuietly(c)
			return fmt.Errorf("events: syslog tls: %w", err)
		}
		c = tc
	}
	s.conn = c
	return nil
}

// Write implements RecordSink.
func (s *SyslogSink) Write(ctx context.Context, batch []Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, r := range batch {
		if err := ctx.Err(); err != nil {
			return &PartialError{Written: i, Err: fmt.Errorf("events: syslog: %w", err)}
		}
		msg := s.Message(r)
		if s.conn == nil {
			if err := s.connect(); err != nil {
				return err
			}
		}
		if err := s.send(msg); err != nil {
			// One reconnect per record; a second failure drops the batch.
			if err := s.connect(); err != nil {
				return err
			}
			if err := s.send(msg); err != nil {
				return fmt.Errorf("events: syslog write: %w", err)
			}
		}
	}
	return nil
}

// send writes one message on the current connection; on failure the
// connection is dropped so the next call reconnects.
func (s *SyslogSink) send(msg []byte) error {
	if s.Timeout > 0 {
		if err := s.conn.SetWriteDeadline(time.Now().Add(s.Timeout)); err != nil {
			closeQuietly(s.conn)
			s.conn = nil
			return err
		}
	}
	if _, err := s.conn.Write(msg); err != nil {
		closeQuietly(s.conn)
		s.conn = nil
		return err
	}
	return nil
}

// Close implements RecordSink.
func (s *SyslogSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == nil {
		return nil
	}
	err := s.conn.Close()
	s.conn = nil
	return err
}
