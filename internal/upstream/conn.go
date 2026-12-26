package upstream

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/ciphers"
	"aldap/internal/config"
	"aldap/internal/metrics"
	"aldap/internal/secret"
)

// ldapConn is the subset of *ldap.Conn the package uses; tests substitute fakes.
type ldapConn interface {
	Bind(username, password string) error
	Search(*ldap.SearchRequest) (*ldap.SearchResult, error)
	StartTLS(*tls.Config) error
	SetTimeout(time.Duration)
	IsClosing() bool
	TLSConnectionState() (tls.ConnectionState, bool)
	Close() error
}

var _ ldapConn = (*ldap.Conn)(nil)

// dialFunc opens a connection to one server (transport only, no bind).
type dialFunc func(ctx context.Context, srv ServerURL) (ldapConn, error)

// buildTLSConfig builds the client TLS configuration of an upstream: the
// one connection that may still need AES-CBC, because an old domain
// controller has nothing newer (SPEC §43.3).
func buildTLSConfig(cfg *config.Upstream) (*tls.Config, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12, CipherSuites: ciphers.WithCBC(), ServerName: cfg.TLSServerName}
	if cfg.TLSCAFile != "" {
		pem, err := secret.ReadRegular(cfg.TLSCAFile, secret.MaxPEMBytes)
		if err != nil {
			return nil, fmt.Errorf("tls_ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("tls_ca_file %q: no certificates found", cfg.TLSCAFile)
		}
		tc.RootCAs = pool
	}
	if cfg.TLSInsecureSkipVerify {
		// Explicit operator choice; config validation warns and the daemon
		// emits insecure_config on every start.
		tc.InsecureSkipVerify = true //nolint:gosec // G402: only with tls_insecure_skip_verify set by the operator, false by default
	}
	return tc, nil
}

// dialer opens real connections honoring the connect timeout, ldaps and
// StartTLS settings.
type dialer struct {
	cfg *config.Upstream
	tls *tls.Config
	log *slog.Logger
	// name and metrics label the key exchange of each TLS handshake; kex
	// keeps the last one of each server.
	name    string
	metrics *metrics.Metrics
	kex     *sync.Map
}

// handshake records the key exchange group of a TLS handshake.
func (d *dialer) handshake(srv ServerURL, id tls.CurveID) {
	d.metrics.UpstreamTLS(d.name, srv.String(), id)
	if d.kex != nil {
		d.kex.Store(srv.String(), metrics.KeyExchangeName(id))
	}
}

func (d *dialer) dial(ctx context.Context, srv ServerURL) (ldapConn, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(d.cfg.Timeouts.Connect))
	defer cancel()
	nd := net.Dialer{}
	nc, err := nd.DialContext(ctx, "tcp", srv.Addr())
	if err != nil {
		return nil, fmt.Errorf("connect %s: %w", srv, err)
	}
	tc := d.tlsConfigFor(srv)
	if srv.TLS() {
		tlsConn := tls.Client(nc, tc)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			closeQuietly(nc, nil)
			return nil, fmt.Errorf("tls %s: %w", srv, tlsFailure{err})
		}
		nc = tlsConn
		d.handshake(srv, tlsConn.ConnectionState().CurveID)
	}
	c := ldap.NewConn(nc, srv.TLS())
	c.Start()
	c.SetTimeout(time.Duration(d.cfg.Timeouts.Connect))
	if !srv.TLS() && d.cfg.StartTLS {
		// Any StartTLS failure is fatal for the connection: go-ldap leaves it
		// unusable after a refused or failed negotiation, and re-dialing in
		// clear text would be a silent downgrade (docs/DECISIONS.md).
		if err := c.StartTLS(tc); err != nil {
			closeQuietly(c, d.log)
			return nil, fmt.Errorf("starttls %s: %w", srv, tlsFailure{err})
		}
		if st, ok := c.TLSConnectionState(); ok {
			d.handshake(srv, st.CurveID)
		}
	}
	return c, nil
}

func (d *dialer) tlsConfigFor(srv ServerURL) *tls.Config {
	tc := d.tls.Clone()
	if tc.ServerName == "" {
		tc.ServerName = srv.Host
	}
	return tc
}

// closeQuietly closes c and logs a failure at debug level: a close error on
// a connection that is being discarded is not actionable.
func closeQuietly(c io.Closer, log *slog.Logger) {
	if err := c.Close(); err != nil && log != nil {
		log.Debug("close", "err", err)
	}
}

// isConnError reports whether err means the server (not the request) failed:
// network errors, timeouts, serverDown/unavailable/busy results and closed
// connections. A context canceled by the caller is not a server failure.
func isConnError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	if ldap.IsErrorAnyOf(err, ldap.ErrorNetwork, ldap.ErrorUnexpectedResponse, ldap.LDAPResultServerDown,
		ldap.LDAPResultUnavailable, ldap.LDAPResultBusy, ldap.LDAPResultConnectError, ldap.LDAPResultTimeLimitExceeded) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return true
	}
	// go-ldap reports a broken read and a failed write with plain,
	// unwrapped errors.
	if strings.Contains(err.Error(), "unable to read LDAP response packet") || strings.Contains(err.Error(), writeFailed) {
		return true
	}
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrPoolExhausted) || errors.Is(err, ErrConnect)
}

// The errors of go-ldap for a request the server cannot have received: the
// connection was closed before the write, or the write failed. The library
// has no type for either.
const (
	closedBefore = "ldap: connection closed"
	writeFailed  = "unable to send request"
)

// notSent reports whether a failed bind never reached the server whole.
func notSent(err error) bool {
	var le *ldap.Error
	if errors.As(err, &le) {
		return le.ResultCode == ldap.ErrorNetwork && le.Err != nil && le.Err.Error() == closedBefore
	}
	return strings.HasPrefix(err.Error(), writeFailed)
}

// sentPassword marks the connection failure of a user bind by what became
// of the password: nothing for one that was not sent, errSent for a server
// that answered that it is busy or unavailable, ErrNoAnswer otherwise.
func sentPassword(err error) error {
	switch {
	case notSent(err):
		return err
	case ldap.IsErrorAnyOf(err, ldap.LDAPResultBusy, ldap.LDAPResultUnavailable):
		return fmt.Errorf("%w: %w", errSent, err)
	}
	return fmt.Errorf("%w: %w", ErrNoAnswer, err)
}
