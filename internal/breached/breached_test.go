package breached

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"aldap/internal/tlsutil"
)

// listToken is the secret part of the test links: it must never appear
// in the log, the results, the status or the files.
const listToken = "S3CR3T-link-token-q7Lz2Vx9KpR4"

const testList = "first-breached-passphrase-1\nsecond-breached-passphrase-2\nthird-breached-passphrase-3\n"

// tlsServer serves h over TLS with a certificate of a test CA for the
// loopback addresses and the names of the tests; caFile holds the CA.
type tlsServer struct {
	*httptest.Server
	caFile string
	hits   atomic.Int32
}

func newTLSServer(t *testing.T, h http.HandlerFunc) *tlsServer {
	t.Helper()
	ca, err := tlsutil.NewCA(tlsutil.ECDSAP256, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ca.Issue(tlsutil.ParseSANs("127.0.0.1", "::1", "localhost", "list.example.org", "internal.example.org"),
		tlsutil.ECDSAP256, time.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	s := &tlsServer{caFile: filepath.Join(t.TempDir(), "ca.pem")}
	if err := os.WriteFile(s.caFile, ca.PEM, 0o600); err != nil {
		t.Fatal(err)
	}
	s.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		h(w, r)
	}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

// link is a link to path on the server with the secret token.
func (s *tlsServer) link(path string) string { return s.URL + path + "?token=" + listToken }

// env is an Updater with what it reported.
type env struct {
	u       *Updater
	dir     string
	log     *bytes.Buffer
	mu      sync.Mutex
	results []Result
	changed atomic.Int32
}

func (e *env) last(t *testing.T) Result {
	t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.results) == 0 {
		t.Fatal("no result")
	}
	return e.results[len(e.results)-1]
}

func newEnv(t *testing.T, co ClientOptions, dir string) *env {
	t.Helper()
	if dir == "" {
		dir = filepath.Join(t.TempDir(), "breached")
	}
	c, err := NewClient(co)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{dir: dir, log: &bytes.Buffer{}}
	var logMu sync.Mutex
	e.u, err = New(Options{Dir: dir, Client: c, Log: slog.New(slog.NewTextHandler(lockedWriter{&logMu, e.log}, nil)),
		Changed: func() { e.changed.Add(1) },
		Done: func(r Result) {
			e.mu.Lock()
			e.results = append(e.results, r)
			e.mu.Unlock()
		}})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// noLink checks that nothing the package wrote holds the secret part of
// a link (SPEC §31.8).
func (e *env) noLink(t *testing.T) {
	t.Helper()
	if strings.Contains(e.log.String(), listToken) || strings.Contains(e.log.String(), "/l.txt") {
		t.Errorf("the log holds the link: %s", e.log.String())
	}
	e.mu.Lock()
	if s := fmt.Sprint(e.results); strings.Contains(s, listToken) {
		t.Errorf("a result holds the link: %s", s)
	}
	e.mu.Unlock()
	if s := fmt.Sprint(e.u.Status()); strings.Contains(s, listToken) || strings.Contains(s, "/l.txt") {
		t.Errorf("the status holds the link: %s", s)
	}
	entries, _ := os.ReadDir(e.dir)
	for _, f := range entries {
		raw, _ := os.ReadFile(filepath.Join(e.dir, f.Name()))
		if strings.Contains(f.Name(), listToken) || bytes.Contains(raw, []byte(listToken)) {
			t.Errorf("%s holds the link", f.Name())
		}
	}
}

func (e *env) run(t *testing.T, s Settings) {
	t.Helper()
	e.u.Configure(s)
	e.u.runDue(context.Background())
}

func week() Settings { return Settings{Refresh: 168 * time.Hour} }

func with(links ...string) Settings {
	s := week()
	s.URLs = links
	return s
}

// TestUpdater_Download: a list is downloaded, checked and kept; the
// status and the result name the host only.
func TestUpdater_Download(t *testing.T) {
	t.Parallel()
	srv := newTLSServer(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, testList) })
	e := newEnv(t, ClientOptions{CAFile: srv.caFile, AllowPrivate: true}, "")
	e.run(t, with(srv.link("/l.txt")))
	r := e.last(t)
	if r.Reason != "" || r.Entries != 3 || r.Host != "127.0.0.1" || r.NotModified {
		t.Fatalf("result = %+v", r)
	}
	if e.changed.Load() != 1 {
		t.Errorf("Changed called %d times", e.changed.Load())
	}
	copies := e.u.Copies()
	if len(copies) != 1 || copies[0].Size != int64(len(testList)) {
		t.Fatalf("copies = %+v", copies)
	}
	if raw, _ := os.ReadFile(copies[0].Path); string(raw) != testList {
		t.Errorf("copy = %q", raw)
	}
	st := e.u.Status()
	if len(st.Sources) != 1 {
		t.Fatalf("status = %+v", st)
	}
	s := st.Sources[0]
	if s.Index != 1 || s.Host != "127.0.0.1" || s.Entries != 3 || s.Size != int64(len(testList)) || s.Error != "" || s.LastSuccess == nil || s.LastAttempt == nil {
		t.Errorf("source = %+v", s)
	}
	e.noLink(t)
}

// TestUpdater_NotModified: the request is conditional; a 304 keeps the
// copy and changes nothing.
func TestUpdater_NotModified(t *testing.T) {
	t.Parallel()
	var conditional atomic.Int32
	srv := newTLSServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"v1"` && r.Header.Get("If-Modified-Since") == "Mon, 14 Dec 2026 10:00:00 GMT" {
			conditional.Add(1)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		w.Header().Set("Last-Modified", "Mon, 14 Dec 2026 10:00:00 GMT")
		_, _ = io.WriteString(w, testList)
	})
	e := newEnv(t, ClientOptions{CAFile: srv.caFile, AllowPrivate: true}, "")
	e.run(t, with(srv.link("/l.txt")))
	before := e.u.Copies()[0].Version
	if !e.u.UpdateNow() {
		t.Fatal("UpdateNow = false with a link")
	}
	e.u.runDue(context.Background())
	if r := e.last(t); !r.NotModified || r.Reason != "" {
		t.Fatalf("result = %+v", r)
	}
	if conditional.Load() != 1 || e.changed.Load() != 1 || e.u.Copies()[0].Version != before {
		t.Errorf("conditional %d, changed %d", conditional.Load(), e.changed.Load())
	}
	if s := e.u.Status().Sources[0]; s.Entries != 3 || s.Error != "" {
		t.Errorf("source = %+v", s)
	}
}

// TestUpdater_FailureKeepsCopy: a failed download or a list in another
// format leaves the previous copy in force.
func TestUpdater_FailureKeepsCopy(t *testing.T) {
	t.Parallel()
	var mode atomic.Value
	mode.Store("ok")
	srv := newTLSServer(t, func(w http.ResponseWriter, _ *http.Request) {
		switch mode.Load() {
		case "error":
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		case "binary":
			_, _ = w.Write([]byte("abc\x00def\n"))
		case "empty":
		default:
			_, _ = io.WriteString(w, testList)
		}
	})
	e := newEnv(t, ClientOptions{CAFile: srv.caFile, AllowPrivate: true}, "")
	e.run(t, with(srv.link("/l.txt")))
	first := e.u.Status().Sources[0].LastSuccess
	for _, c := range []struct{ mode, reason string }{{"error", ReasonStatus}, {"binary", ReasonFormat}, {"empty", ReasonFormat}} {
		mode.Store(c.mode)
		e.u.UpdateNow()
		e.u.runDue(context.Background())
		if r := e.last(t); r.Reason != c.reason || r.Entries != 0 {
			t.Errorf("%s: result = %+v", c.mode, r)
		}
		s := e.u.Status().Sources[0]
		if s.Error != c.reason || !s.LastSuccess.Equal(*first) || s.Entries != 3 {
			t.Errorf("%s: source = %+v", c.mode, s)
		}
		if raw, _ := os.ReadFile(e.u.Copies()[0].Path); string(raw) != testList {
			t.Errorf("%s: the copy changed: %q", c.mode, raw)
		}
		if _, err := os.Stat(e.u.path(ID(srv.link("/l.txt")), ".txt.partial")); err == nil {
			t.Errorf("%s: the partial file stays", c.mode)
		}
	}
	if e.changed.Load() != 1 {
		t.Errorf("Changed called %d times", e.changed.Load())
	}
	e.noLink(t)
}

// TestUpdater_Refused: the internal network, a redirect to http or more
// than three redirects, an untrusted certificate and a list over the limit
// are refused (SPEC §31.8).
func TestUpdater_Refused(t *testing.T) {
	t.Parallel()
	var reached sync.Map // paths requested: the subtests share the server
	srv := newTLSServer(t, func(w http.ResponseWriter, r *http.Request) {
		reached.Store(r.URL.Path, true)
		switch {
		case r.URL.Path == "/plain":
			http.Redirect(w, r, "http://127.0.0.1/l.txt", http.StatusFound)
		case strings.HasPrefix(r.URL.Path, "/hop/"):
			var n int
			_, _ = fmt.Sscanf(r.URL.Path, "/hop/%d", &n)
			if n > 0 {
				http.Redirect(w, r, fmt.Sprintf("/hop/%d?token=%s", n-1, listToken), http.StatusFound)
				return
			}
			_, _ = io.WriteString(w, testList)
		case r.URL.Path == "/missing":
			http.NotFound(w, r)
		case r.URL.Path == "/big":
			_, _ = io.WriteString(w, strings.Repeat("a-long-breached-passphrase\n", 100))
		case r.URL.Path == "/chunked":
			for range 100 {
				_, _ = io.WriteString(w, "a-long-breached-passphrase\n")
				w.(http.Flusher).Flush()
			}
		default:
			_, _ = io.WriteString(w, testList)
		}
	})
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	cases := []struct {
		name   string
		co     ClientOptions
		link   string
		reason string
	}{
		{"loopback", ClientOptions{CAFile: srv.caFile}, srv.link("/loopback.txt"), ReasonAddress},
		{"name of loopback", ClientOptions{CAFile: srv.caFile}, fmt.Sprintf("https://localhost:%d/name.txt?token=%s", port, listToken), ReasonAddress},
		{"to http", ClientOptions{CAFile: srv.caFile, AllowPrivate: true}, srv.link("/plain"), ReasonRedirect},
		{"four redirects", ClientOptions{CAFile: srv.caFile, AllowPrivate: true}, srv.link("/hop/4"), ReasonRedirect},
		{"three redirects", ClientOptions{CAFile: srv.caFile, AllowPrivate: true}, srv.link("/hop/3"), ""},
		{"untrusted", ClientOptions{AllowPrivate: true}, srv.link("/l.txt"), ReasonTLS},
		{"too large", ClientOptions{CAFile: srv.caFile, AllowPrivate: true, Limit: 1000}, srv.link("/big"), ReasonTooLarge},
		{"too large chunked", ClientOptions{CAFile: srv.caFile, AllowPrivate: true, Limit: 1000}, srv.link("/chunked"), ReasonTooLarge},
		{"not found", ClientOptions{CAFile: srv.caFile, AllowPrivate: true}, srv.link("/missing"), ReasonStatus},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, c.co, "")
			e.run(t, with(c.link))
			if r := e.last(t); r.Reason != c.reason {
				t.Errorf("reason = %q, want %q", r.Reason, c.reason)
			}
			u, err := url.Parse(c.link)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := reached.Load(u.Path); c.reason == ReasonAddress && ok {
				t.Error("the internal address was reached")
			}
			if c.reason != "" && len(e.u.Copies()) != 0 {
				t.Error("a refused list was kept")
			}
			e.noLink(t)
		})
	}
}

// connectProxy is an HTTP proxy that tunnels every CONNECT to target,
// whatever host it names, and records the hosts asked for.
func connectProxy(t *testing.T, target string) (*url.URL, *[]string) {
	t.Helper()
	var mu sync.Mutex
	asked := &[]string{}
	p := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		mu.Lock()
		*asked = append(*asked, r.Host)
		mu.Unlock()
		up, err := (&net.Dialer{}).DialContext(r.Context(), "tcp", target)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("no hijacker")
			return
		}
		w.WriteHeader(http.StatusOK)
		c, buf, err := hj.Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		go func() { _, _ = io.Copy(up, buf); _ = up.Close() }()
		_, _ = io.Copy(c, up)
		_ = c.Close()
	}))
	t.Cleanup(p.Close)
	u, _ := url.Parse(p.URL)
	return u, asked
}

type tableResolver map[string]string

func (r tableResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	a, ok := r[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return []netip.Addr{netip.MustParseAddr(a)}, nil
}

// TestUpdater_Proxy: through HTTPS_PROXY the core resolves the name of
// the link and of every redirect itself and refuses an internal one
// before the proxy is asked; the proxy itself may be internal.
func TestUpdater_Proxy(t *testing.T) {
	t.Parallel()
	srv := newTLSServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/move" {
			http.Redirect(w, r, "https://internal.example.org/l.txt?token="+listToken, http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, testList)
	})
	proxy, asked := connectProxy(t, srv.Listener.Addr().String())
	co := ClientOptions{CAFile: srv.caFile, Proxy: http.ProxyURL(proxy),
		Resolver: tableResolver{"list.example.org": "203.0.113.10", "internal.example.org": "10.0.0.5"}}
	e := newEnv(t, co, "")
	e.run(t, with("https://list.example.org/l.txt?token="+listToken))
	if r := e.last(t); r.Reason != "" || r.Entries != 3 || r.Host != "list.example.org" {
		t.Fatalf("through the proxy: %+v", r)
	}
	e2 := newEnv(t, co, "")
	e2.run(t, with("https://list.example.org/move?token="+listToken))
	if r := e2.last(t); r.Reason != ReasonAddress {
		t.Fatalf("redirect to an internal name: %+v", r)
	}
	e3 := newEnv(t, co, "")
	e3.run(t, with("https://internal.example.org/l.txt?token="+listToken))
	if r := e3.last(t); r.Reason != ReasonAddress {
		t.Fatalf("internal name: %+v", r)
	}
	for _, h := range *asked {
		if strings.HasPrefix(h, "internal.example.org") {
			t.Errorf("the proxy was asked for %s", h)
		}
	}
	e.noLink(t)
	e2.noLink(t)
}

// TestUpdater_StartWithoutNetwork: a new Updater reads the stored copy
// and its state, and downloads only when the refresh is due.
func TestUpdater_StartWithoutNetwork(t *testing.T) {
	t.Parallel()
	srv := newTLSServer(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, testList) })
	e := newEnv(t, ClientOptions{CAFile: srv.caFile, AllowPrivate: true}, "")
	e.run(t, with(srv.link("/l.txt")))
	srv.Close()
	again := newEnv(t, ClientOptions{CAFile: srv.caFile, AllowPrivate: true}, e.dir)
	again.u.Configure(with(srv.link("/l.txt")))
	if c := again.u.Copies(); len(c) != 1 {
		t.Fatalf("copies after a restart = %+v", c)
	}
	s := again.u.Status().Sources[0]
	if s.Entries != 3 || s.LastSuccess == nil || s.Error != "" {
		t.Errorf("source after a restart = %+v", s)
	}
	if wait, ok := again.u.untilNext(); !ok || wait < 167*time.Hour {
		t.Errorf("next download in %v", wait)
	}
}

// TestUpdater_Sources: copies of links no longer named are removed, other
// files stay; the order of the links is the order of the copies.
func TestUpdater_Sources(t *testing.T) {
	t.Parallel()
	srv := newTLSServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat(r.URL.Path+"-breached-passphrase\n", 2))
	})
	e := newEnv(t, ClientOptions{CAFile: srv.caFile, AllowPrivate: true}, "")
	other := filepath.Join(e.dir, "notes.txt")
	if err := os.WriteFile(other, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	a, b := srv.link("/a"), srv.link("/b")
	e.run(t, with(a, b))
	if c := e.u.Copies(); len(c) != 2 || c[0].ID != ID(a) || c[1].ID != ID(b) {
		t.Fatalf("copies = %+v", c)
	}
	e.u.Configure(with(b))
	if c := e.u.Copies(); len(c) != 1 || c[0].ID != ID(b) {
		t.Fatalf("copies = %+v", c)
	}
	for _, ext := range []string{".txt", ".json"} {
		if _, err := os.Stat(e.u.path(ID(a), ext)); err == nil {
			t.Errorf("the %s of a dropped link stays", ext)
		}
	}
	if _, err := os.Stat(other); err != nil {
		t.Error("a file of another kind was removed")
	}
	if e.u.UpdateNow(); false {
		t.Fatal()
	}
	e.u.Configure(week())
	if e.u.UpdateNow() {
		t.Error("UpdateNow = true without links")
	}
}

// TestUpdater_MaxEntries: only the first entries count.
func TestUpdater_MaxEntries(t *testing.T) {
	t.Parallel()
	srv := newTLSServer(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, testList) })
	e := newEnv(t, ClientOptions{CAFile: srv.caFile, AllowPrivate: true}, "")
	s := with(srv.link("/l.txt"))
	s.MaxEntries = 2
	e.run(t, s)
	if r := e.last(t); r.Entries != 2 {
		t.Errorf("entries = %d, want 2", r.Entries)
	}
	e.u.SetUsed(map[string]int{})
	if st := e.u.Status().Sources[0]; st.Error != ReasonTooLarge || st.Entries != 0 {
		t.Errorf("a copy left out: %+v", st)
	}
}

// TestUpdater_Run: the loop downloads a due list at once, waits for the
// refresh, and downloads again on UpdateNow.
func TestUpdater_Run(t *testing.T) {
	t.Parallel()
	srv := newTLSServer(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, testList) })
	e := newEnv(t, ClientOptions{CAFile: srv.caFile, AllowPrivate: true}, "")
	waits := make(chan time.Duration, 8)
	e.u.o.After = func(d time.Duration) <-chan time.Time {
		waits <- d
		return make(chan time.Time) // never fires: only UpdateNow wakes the loop
	}
	e.u.Configure(with(srv.link("/l.txt")))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.u.Run(ctx); close(done) }()
	waitHits := func(n int32) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for srv.hits.Load() < n {
			if time.Now().After(deadline) {
				t.Fatalf("%d downloads, want %d", srv.hits.Load(), n)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	waitHits(1)
	select {
	case d := <-waits:
		if d < 167*time.Hour {
			t.Errorf("waits %v after a download", d)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the loop does not wait")
	}
	e.u.UpdateNow()
	waitHits(2)
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run does not stop")
	}
}

// TestStale: a missing copy or one older than twice the refresh is
// reported by host.
func TestStale(t *testing.T) {
	t.Parallel()
	srv := newTLSServer(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, testList) })
	e := newEnv(t, ClientOptions{CAFile: srv.caFile, AllowPrivate: true}, "")
	fresh := srv.link("/l.txt")
	e.run(t, with(fresh))
	missing := "https://list.example.org/missing?token=" + listToken
	got := Stale(e.dir, []string{fresh, missing}, time.Hour, time.Now())
	if len(got) != 1 || got[0] != "list.example.org" {
		t.Errorf("Stale now = %v", got)
	}
	if got := Stale(e.dir, []string{fresh}, time.Hour, time.Now().Add(3*time.Hour)); len(got) != 1 || got[0] != "127.0.0.1" {
		t.Errorf("Stale later = %v", got)
	}
}

// TestNewClient_CAFile: a CA file that cannot be read or holds no
// certificate is refused.
func TestNewClient_CAFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.pem")
	if err := os.WriteFile(empty, []byte("no certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{filepath.Join(dir, "missing.pem"), empty} {
		if _, err := NewClient(ClientOptions{CAFile: f}); err == nil {
			t.Errorf("%s accepted", filepath.Base(f))
		}
	}
}

// TestClassify_Proxy: a bad proxy address never reaches the log: it may
// hold the credentials of the proxy.
func TestClassify_Proxy(t *testing.T) {
	t.Parallel()
	f := classify(&url.Error{Op: "Get", URL: "https://list.example.org/?token=" + listToken,
		Err: fmt.Errorf("invalid proxy address %q: bad", "http://user:pr0xy-secret@proxy.example.org")})
	if f.Reason != ReasonNetwork || strings.Contains(f.Detail, "pr0xy-secret") || strings.Contains(f.Error(), listToken) {
		t.Errorf("failure = %+v", f)
	}
}
