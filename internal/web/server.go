package web

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// Limits of the listener (SPEC §20.3).
const (
	// MaxConns bounds the open connections.
	MaxConns = 256
	// MaxBodyBytes bounds the body of a request.
	MaxBodyBytes = 64 << 10
	// MaxHeaderBytes bounds the request line and the headers.
	MaxHeaderBytes    = 16 << 10
	readHeaderTimeout = 5 * time.Second
	readTimeout       = 10 * time.Second
	// writeTimeout covers a sign-in that waits for a free password check.
	writeTimeout    = 30 * time.Second
	idleTimeout     = 60 * time.Second
	shutdownTimeout = 10 * time.Second
)

// HealthPath answers 204 to the health check of the container; only a
// loopback peer may ask.
const HealthPath = "/healthz"

// Server is the HTTP server of a web container.
type Server struct {
	cfg     Config
	trusted []netip.Prefix
	origin  string
	host    string
	log     *slog.Logger
	// app serves the pages; fail writes the page of a refusal.
	app  http.Handler
	fail func(w http.ResponseWriter, r *http.Request, status int)
}

// Options wire a Server.
type Options struct {
	Config Config
	// App serves the pages after the checks of the server.
	App http.Handler
	// Fail writes the page of a refusal (403, 405, 413); nil writes the
	// status alone. A request with a wrong Host never reaches it.
	Fail   func(w http.ResponseWriter, r *http.Request, status int)
	Logger *slog.Logger
}

// NewServer checks the configuration and returns a server.
func NewServer(o Options) (*Server, error) {
	if err := o.Config.Validate(); err != nil {
		return nil, err
	}
	trusted, err := ParsePrefixes(o.Config.TrustedProxies)
	if err != nil {
		return nil, fmt.Errorf("trusted_proxies: %w", err)
	}
	host, err := o.Config.baseHost()
	if err != nil {
		return nil, fmt.Errorf("base_url: %w", err)
	}
	s := &Server{cfg: o.Config, trusted: trusted, origin: "https://" + host, host: host, log: o.Logger, app: o.App, fail: o.Fail}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.fail == nil {
		s.fail = func(w http.ResponseWriter, _ *http.Request, status int) { w.WriteHeader(status) }
	}
	return s, nil
}

// Listen opens the listener with the connection limit and, when set, the
// PROXY protocol.
func (s *Server) Listen(ctx context.Context) (net.Listener, error) {
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", s.cfg.Listen)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", s.cfg.Listen, err)
	}
	return s.wrap(ln), nil
}

func (s *Server) wrap(ln net.Listener) net.Listener {
	ln = &limitListener{Listener: ln, slots: make(chan struct{}, MaxConns)}
	if s.cfg.ProxyProtocol {
		ln = &proxyListener{Listener: ln, trusted: s.trusted}
	}
	return ln
}

// Serve serves ln until ctx ends, then closes the listener and waits for
// the open requests. With tls.cert and tls.key the listener speaks TLS.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	hs := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    MaxHeaderBytes,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelDebug),
		ConnContext:       connContext,
	}
	if s.cfg.OwnTLS() {
		cert, err := tls.LoadX509KeyPair(s.cfg.TLS.Cert, s.cfg.TLS.Key)
		if err != nil {
			_ = ln.Close() //nolint:errcheck // the listener is not used
			return fmt.Errorf("tls: %w", err)
		}
		hs.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
		ln = tls.NewListener(ln, hs.TLSConfig)
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			// ctx has ended; the open requests get their own time.
			sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
			defer cancel()
			_ = hs.Shutdown(sctx) //nolint:errcheck // the process ends either way
		case <-done:
		}
	}()
	err := hs.Serve(ln)
	close(done)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

type connKey struct{}

// connContext keeps the peer of the TCP connection: behind the PROXY
// protocol the address of the request is the one the header gives. It
// runs in the accept loop, so it never reads: RemoteAddr of a proxyConn
// would wait there for the header, which the goroutine of the connection
// reads instead.
func connContext(ctx context.Context, c net.Conn) context.Context {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	if pc, ok := c.(*proxyConn); ok {
		c = pc.Conn
	}
	return context.WithValue(ctx, connKey{}, addrOf(c.RemoteAddr()))
}

// limitListener bounds the open connections: Accept waits for a free slot.
type limitListener struct {
	net.Listener
	slots chan struct{}
}

func (l *limitListener) Accept() (net.Conn, error) {
	l.slots <- struct{}{}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.slots
		return nil, err
	}
	return &limitConn{Conn: c, release: func() { <-l.slots }}, nil
}

type limitConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}
