package main

import (
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"path/filepath"
	"sync/atomic"
	"time"

	"aldap/internal/ciphers"
	"aldap/internal/secret"
	"aldap/internal/tlsutil"
)

// liveTLS is the TLS of a listener that stays open over a reload (the API
// and the web API): new connections get the certificate, the CA of the
// clients and the version of the last load.
type liveTLS struct {
	name string // "api" or "web", for the log
	log  *slog.Logger
	cur  atomic.Pointer[loadedTLS]
}

type loadedTLS struct {
	m   *tlsutil.Manager
	cfg *tls.Config
	sum [sha256.Size]byte
}

// load reads the files of o again and puts them in force; without a change
// of a file or a setting nothing happens. On an error what is in force
// stays.
func (l *liveTLS) load(o tlsutil.Options) error {
	sum, err := tlsSum(o)
	if err != nil {
		return err
	}
	before := l.cur.Load()
	if before != nil && before.sum == sum {
		return nil
	}
	m, err := tlsutil.New(o)
	if err != nil {
		return err
	}
	cfg := m.Config()
	cfg.SessionTicketsDisabled = true // no session of the former certificate goes on
	l.cur.Store(&loadedTLS{m: m, cfg: cfg, sum: sum})
	if before != nil {
		leaf := m.Leaf()
		l.log.Info("certificate loaded again", "listener", l.name, "subject", leaf.Subject.String(), "not_after", leaf.NotAfter.UTC().Format(time.RFC3339))
		m.Check()
	}
	return nil
}

// config is the TLS configuration of the listener: the one in force answers
// every handshake, with its own suites.
func (l *liveTLS) config() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12, CipherSuites: ciphers.Modern(), SessionTicketsDisabled: true,
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) { return l.cur.Load().cfg, nil },
	}
}

// Check renews and reports the certificate in force.
func (l *liveTLS) Check() { l.cur.Load().m.Check() }

// tlsSum is a digest of the settings of o and of the content of the files
// they name.
func tlsSum(o tlsutil.Options) (sum [sha256.Size]byte, err error) {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%q %q %q %q %q %v %q %v %q %q %v %v\n", o.Mode, o.CADir, o.Cert, o.Key, o.KeyType, o.SANs, o.MinVersion, o.LegacyCiphers, o.ClientAuth, o.ClientCA,
		o.AutoRenewBefore, o.ExpiryAlertBefore)
	files := []string{o.Cert, o.Key, o.ClientCA}
	if o.Cert == "" {
		// The built-in CA and the pair of the server it stored: the
		// listener serves that pair when it covers its names.
		for _, name := range []string{tlsutil.CACertFile, tlsutil.CAKeyFile, tlsutil.ServerCertFile, tlsutil.ServerKeyFile} {
			files = append(files, filepath.Join(o.CADir, name))
		}
	}
	for _, p := range files {
		if p == "" {
			continue
		}
		n, err := hashFile(h, p)
		if err != nil && !errors.Is(err, fs.ErrNotExist) { // tlsutil.New creates or misses it
			return sum, err
		}
		_, _ = fmt.Fprintf(h, "\n%q %d\n", p, n)
	}
	return [sha256.Size]byte(h.Sum(nil)), nil
}

func hashFile(h io.Writer, path string) (int64, error) {
	b, err := secret.ReadRegular(path, secret.MaxPEMBytes)
	if err != nil {
		return 0, err
	}
	n, err := h.Write(b)
	return int64(n), err
}
