package web

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// TestAudit25e_ProxyProtocol_SilentPeerDoesNotHoldAccept: with
// proxy_protocol a connection of a trusted proxy that sends nothing does
// not hold the listener. The header is read on the goroutine of its own
// connection, never in the accept loop, so the next connection is served
// at once and still gets the address its header gives (finding E-28).
func TestAudit25e_ProxyProtocol_SilentPeerDoesNotHoldAccept(t *testing.T) {
	t.Parallel()
	l := startLive(t, func(c *Config) { c.ProxyProtocol, c.TrustedProxies = true, []string{"127.0.0.1"} })
	silent, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", l.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	time.Sleep(200 * time.Millisecond) // the silent connection is accepted first
	start := time.Now()
	status, err := proxyDial(t, l, []byte("PROXY TCP4 203.0.113.9 192.0.2.1 40000 8443\r\n"))
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK || elapsed > 2*time.Second {
		t.Fatalf("a connection with a header was served after %v (status %d): the accept loop waited for the header of a silent connection",
			elapsed.Round(100*time.Millisecond), status)
	}
	if got := l.app.client.String(); got != "203.0.113.9" {
		t.Fatalf("client %s, want the address of the header", got)
	}
}

// TestAudit25e_ConnectionLimit_OnePeerCannotTakeAll: one address outside
// trusted_proxies cannot hold every connection of the listener; a browser
// at another address is still served (finding E-29).
func TestAudit25e_ConnectionLimit_OnePeerCannotTakeAll(t *testing.T) {
	t.Parallel()
	l := startLive(t, nil)
	attacker := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2)}}
	conns := make([]net.Conn, 0, MaxConns)
	t.Cleanup(func() {
		for _, c := range conns {
			_ = c.Close()
		}
	})
	for i := 0; i < MaxConns; i++ {
		c, err := attacker.DialContext(context.Background(), "tcp", l.addr)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	time.Sleep(300 * time.Millisecond) // every connection of the attacker is accepted
	tr := l.client.Transport.(*http.Transport).Clone()
	defer tr.CloseIdleConnections()
	victim := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 3)}}
	tr.DialContext = victim.DialContext
	client := &http.Client{Transport: tr, Timeout: 2 * time.Second}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://"+l.addr+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "admin.example.org"
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("another browser is not served while one address holds %d connections: %v", MaxConns, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("another browser: status %d", resp.StatusCode)
	}
}

// TestAudit25e_ConnectionLimit_PerPeer: a peer outside trusted_proxies
// holds at most a quarter of the connections and the next one is closed
// at once; a closed connection frees its place, another peer is not
// affected and a trusted proxy is bounded only by the total (finding
// E-29).
func TestAudit25e_ConnectionLimit_PerPeer(t *testing.T) {
	t.Parallel()
	inner, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	trusted, err := ParsePrefixes([]string{"127.0.0.4"})
	if err != nil {
		t.Fatal(err)
	}
	ln := &limitListener{Listener: inner, slots: make(chan struct{}, MaxConns), trusted: trusted}
	defer ln.Close()
	accepted := make(chan net.Conn, MaxConns)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	var open []net.Conn
	t.Cleanup(func() {
		for _, c := range open {
			_ = c.Close()
		}
	})
	dial := func(ip byte) net.Conn {
		d := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, ip)}}
		c, err := d.DialContext(context.Background(), "tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		open = append(open, c)
		return c
	}
	accept := func(ip byte) net.Conn {
		dial(ip)
		select {
		case c := <-accepted:
			open = append(open, c)
			return c
		case <-time.After(5 * time.Second):
			t.Fatalf("a connection of 127.0.0.%d is not accepted", ip)
			return nil
		}
	}
	refused := func(ip byte) {
		c := dial(ip)
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("a connection of 127.0.0.%d over its share is not closed: %v", ip, err)
		}
	}
	held := make([]net.Conn, 0, MaxConns/4)
	for i := 0; i < MaxConns/4; i++ {
		held = append(held, accept(2))
	}
	refused(2)
	accept(3)
	_ = held[0].Close()
	accept(2)
	refused(2)
	for i := 0; i <= MaxConns/4; i++ {
		accept(4)
	}
	select {
	case c := <-accepted:
		_ = c.Close()
		t.Fatal("a connection over the share of its peer was accepted")
	default:
	}
}

// TestAudit25e_ConnectionLimit_PeerKey: an IPv6 peer counts for its /64
// whatever its zone, an IPv4 peer, mapped or not, as itself (finding
// E-29).
func TestAudit25e_ConnectionLimit_PeerKey(t *testing.T) {
	t.Parallel()
	cases := []struct {
		a, b string
		same bool
	}{
		{"192.0.2.1", "192.0.2.1", true},
		{"192.0.2.1", "192.0.2.2", false},
		{"::ffff:192.0.2.1", "192.0.2.1", true},
		{"::ffff:192.0.2.1", "::ffff:192.0.2.2", false},
		{"2001:db8:1:2::1", "2001:db8:1:2:ffff:ffff:ffff:ffff", true},
		{"2001:db8:1:2::1", "2001:db8:1:3::1", false},
		{"fe80::1%eth0", "fe80::2%eth1", true},
	}
	for _, tc := range cases {
		a, b := peerKey(netip.MustParseAddr(tc.a)), peerKey(netip.MustParseAddr(tc.b))
		if (a == b) != tc.same {
			t.Errorf("%s and %s: keys %s and %s, the same = %v, want %v", tc.a, tc.b, a, b, a == b, tc.same)
		}
	}
}

// TestAudit25e_Redirect_OpaqueTarget: the redirect to base_url never
// leaves its host. An opaque request target ("http:@host/") would turn
// the origin of base_url into the user part of another host. Checked
// over a real connection, so net/http itself parses the request line
// (finding E-30).
func TestAudit25e_Redirect_OpaqueTarget(t *testing.T) {
	t.Parallel()
	l := startLive(t, func(c *Config) { c.AllowedHosts = append(c.AllowedHosts, "www.admin.example.org") })
	raw, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", l.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	tc := tls.Client(raw, l.client.Transport.(*http.Transport).TLSClientConfig)
	fmt.Fprintf(tc, "GET http:@evil.example.org/ HTTP/1.1\r\nHost: www.admin.example.org\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	loc := resp.Header.Get("Location")
	u, err := url.Parse(loc)
	if err != nil || (loc != "" && u.Hostname() != "admin.example.org") {
		t.Fatalf("%d redirect to %q leaves the host of base_url", resp.StatusCode, loc)
	}
	if resp.StatusCode != http.StatusBadRequest || loc != "" || l.app.hits != 0 {
		t.Fatalf("an opaque target: %d %q, reached the pages %d times; want 400 without a redirect", resp.StatusCode, loc, l.app.hits)
	}
}

// TestAudit25e_Redirect_Location: the Location of the redirect to
// base_url is its origin followed by the escaped path and the query of
// the request; a target that is not a path gets the start page, and an
// opaque target is refused on every host (finding E-30).
func TestAudit25e_Redirect_Location(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, func(c *Config) { c.AllowedHosts = append(c.AllowedHosts, "www.admin.example.org") })
	cases := []struct {
		target, host string
		want         int
		location     string
	}{
		{"/users?q=a", "www.admin.example.org", http.StatusPermanentRedirect, baseOrigin + "/users?q=a"},
		{"/a%2Fb/%C3%A9?x=%41&y", "www.admin.example.org", http.StatusPermanentRedirect, baseOrigin + "/a%2Fb/%C3%A9?x=%41&y"},
		{"/a\\b", "www.admin.example.org", http.StatusPermanentRedirect, baseOrigin + "/a%5Cb"},
		{"//evil.example.org/x", "www.admin.example.org", http.StatusPermanentRedirect, baseOrigin + "//evil.example.org/x"},
		{"*", "www.admin.example.org", http.StatusPermanentRedirect, baseOrigin + "/"},
		{"http://www.admin.example.org", "", http.StatusPermanentRedirect, baseOrigin + "/"},
		{"http:@evil.example.org/", "www.admin.example.org", http.StatusBadRequest, ""},
		{"https:@evil.example.org/?q=a", "www.admin.example.org", http.StatusBadRequest, ""},
		{"http:@evil.example.org/", "admin.example.org", http.StatusBadRequest, ""},
		{"mailto:a@evil.example.org", "admin.example.org", http.StatusBadRequest, ""},
	}
	for _, tc := range cases {
		line := "GET " + tc.target + " HTTP/1.1\r\n"
		if tc.host != "" {
			line += "Host: " + tc.host + "\r\n"
		}
		r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(line + "\r\n")))
		if err != nil {
			t.Fatalf("%s: %v", tc.target, err)
		}
		r.RemoteAddr = browser
		w := httptest.NewRecorder()
		ts.Handler().ServeHTTP(w, r)
		if w.Code != tc.want || w.Header().Get("Location") != tc.location {
			t.Errorf("%s (Host %s): %d %q, want %d %q", tc.target, tc.host, w.Code, w.Header().Get("Location"), tc.want, tc.location)
		}
		checkHeaders(t, w.Header(), ruleBelow)
	}
	if ts.app.hits != 0 {
		t.Fatalf("%d requests reached the pages", ts.app.hits)
	}
}

// TestAudit25e_OptionsAsterisk_GoesThroughChecks: "OPTIONS *" goes
// through the checks of every request: a Host outside allowed_hosts gets
// 400, a method the pages do not serve gets 405, and the answer carries
// the security headers. net/http answers this request itself unless the
// server turns that off (finding E-40).
func TestAudit25e_OptionsAsterisk_GoesThroughChecks(t *testing.T) {
	t.Parallel()
	l := startLive(t, nil)
	for _, tc := range []struct {
		host string
		want int
		hsts string
	}{
		{"evil.example.org", http.StatusBadRequest, ruleHost},
		{"admin.example.org", http.StatusMethodNotAllowed, ruleBelow},
	} {
		raw, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", l.addr)
		if err != nil {
			t.Fatal(err)
		}
		_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
		tc2 := tls.Client(raw, l.client.Transport.(*http.Transport).TLSClientConfig)
		fmt.Fprintf(tc2, "OPTIONS * HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", tc.host)
		resp, err := http.ReadResponse(bufio.NewReader(tc2), nil)
		if err != nil {
			_ = raw.Close()
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		_ = raw.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("OPTIONS * with Host %s: %d, want %d", tc.host, resp.StatusCode, tc.want)
		}
		checkHeaders(t, resp.Header, tc.hsts)
	}
	if l.app.hits != 0 {
		t.Fatalf("%d requests reached the pages", l.app.hits)
	}
}
