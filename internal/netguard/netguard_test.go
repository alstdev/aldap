package netguard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"testing"
)

// TestInternal: the ranges of SPEC §31.8 are internal, also in their IPv6
// forms; addresses of the internet are not.
func TestInternal(t *testing.T) {
	t.Parallel()
	internal := []string{
		"127.0.0.1", "127.8.9.10", "10.1.2.3", "172.16.0.1", "172.31.255.255", "192.168.1.1", // loopback, private
		"169.254.169.254", "169.254.1.1", // link-local, cloud metadata
		"100.64.0.1", "100.100.100.200", "100.127.255.255", // shared address space, cloud metadata
		"192.0.0.192",        // IETF protocol assignments, cloud metadata
		"0.0.0.0", "0.1.2.3", // this network
		"255.255.255.255", "240.0.0.1", // reserved
		"224.0.0.1", "239.1.2.3", // multicast
		"198.18.0.1", // benchmarking
		"::1", "::", "fe80::1", "fc00::1", "fd00:ec2::254", "ff02::1", "fec0::1", "100::1",
		"::ffff:127.0.0.1", "::ffff:10.0.0.1", // IPv4-mapped
		"64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::a00:1", // NAT64 of loopback, metadata, private
		"2002:7f00:1::1", "2002:a9fe:a9fe::", // 6to4 of loopback and metadata
		"2001::1",                                        // Teredo
		"::127.0.0.1", "::10.0.0.1", "::169.254.169.254", // IPv4-compatible
		"168.63.129.16", "::ffff:168.63.129.16", // the platform address of a cloud provider
	}
	external := []string{
		"203.0.113.10", "198.51.100.7", "192.0.2.1", "2001:db8::10",
		"64:ff9b::cb00:710a", // NAT64 of 203.0.113.10
		"2002:cb00:710a::1",  // 6to4 of 203.0.113.10
		"::203.0.113.10", "168.63.129.17",
	}
	for _, s := range internal {
		if !Internal(netip.MustParseAddr(s)) {
			t.Errorf("Internal(%s) = false, want true", s)
		}
	}
	for _, s := range external {
		if Internal(netip.MustParseAddr(s)) {
			t.Errorf("Internal(%s) = true, want false", s)
		}
	}
	if !Internal(netip.Addr{}) {
		t.Error("the zero address is not refused")
	}
}

// fakeResolver answers from a table.
type fakeResolver map[string][]string

func (f fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	list, ok := f[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	out := make([]netip.Addr, len(list))
	for i, s := range list {
		out[i] = netip.MustParseAddr(s)
	}
	return out, nil
}

// TestGuard_Lookup: a name is refused when any of its addresses is
// internal; an address in the link is checked as it is.
func TestGuard_Lookup(t *testing.T) {
	t.Parallel()
	g := &Guard{Resolver: fakeResolver{
		"list.example.org":  {"203.0.113.10"},
		"mixed.example.org": {"203.0.113.10", "10.0.0.1"},
		"meta.example.org":  {"169.254.169.254"},
		"empty.example.org": {},
	}}
	cases := []struct {
		host string
		want error
	}{
		{"list.example.org", nil},
		{"mixed.example.org", ErrInternal},
		{"meta.example.org", ErrInternal},
		{"127.0.0.1", ErrInternal},
		{"::1", ErrInternal},
		{"203.0.113.10", nil},
	}
	for _, c := range cases {
		_, err := g.lookup(context.Background(), c.host)
		if !errors.Is(err, c.want) || (c.want == nil) != (err == nil) {
			t.Errorf("lookup(%s) = %v, want %v", c.host, err, c.want)
		}
	}
	if _, err := g.lookup(context.Background(), "empty.example.org"); err == nil || errors.Is(err, ErrInternal) {
		t.Errorf("a name without addresses: %v", err)
	}
	if _, err := g.lookup(context.Background(), "unknown.example.org"); err == nil {
		t.Error("an unknown name is not refused")
	}
}

// TestGuard_Dial: without a proxy the dialed address is checked after the
// name is resolved; AllowPrivate turns the check off.
func TestGuard_Dial(t *testing.T) {
	t.Parallel()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	ctx := context.Background()
	for _, host := range []string{"127.0.0.1", "localhost"} {
		if _, err := (&Guard{}).DialContext(ctx, "tcp", net.JoinHostPort(host, port)); !errors.Is(err, ErrInternal) {
			t.Errorf("dial %s: %v, want ErrInternal", host, err)
		}
	}
	c, err := (&Guard{AllowPrivate: true}).DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("AllowPrivate: %v", err)
	}
	_ = c.Close()
	// The connection goes to the address checked: a name resolved to an
	// external address is dialed there, never resolved again.
	g := &Guard{Resolver: fakeResolver{"list.example.org": {"203.0.113.10"}}, Dialer: &net.Dialer{}}
	dctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := g.DialContext(dctx, "tcp", net.JoinHostPort("list.example.org", port)); errors.Is(err, ErrInternal) || err == nil {
		t.Errorf("external name: %v, want a dial error", err)
	}
}

// TestGuard_Proxy: with a proxy the name of the request is checked
// before the proxy is asked; the proxy itself may be internal.
func TestGuard_Proxy(t *testing.T) {
	t.Parallel()
	proxy, _ := url.Parse("http://127.0.0.1:3128")
	g := &Guard{Proxy: func(*http.Request) (*url.URL, error) { return proxy, nil },
		Resolver: fakeResolver{"list.example.org": {"203.0.113.10"}, "internal.example.org": {"10.0.0.5"}, "localhost": {"127.0.0.1", "::1"}}}
	req := func(raw string) *http.Request {
		r, err := http.NewRequestWithContext(context.Background(), http.MethodGet, raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, raw := range []string{"https://internal.example.org/l.txt", "https://localhost/l.txt", "https://169.254.169.254/latest", "https://[::1]/l.txt"} {
		if _, err := g.ProxyFor(req(raw)); !errors.Is(err, ErrInternal) {
			t.Errorf("ProxyFor(%s) = %v, want ErrInternal", raw, err)
		}
	}
	u, err := g.ProxyFor(req("https://list.example.org/l.txt"))
	if err != nil || u != proxy {
		t.Fatalf("ProxyFor(external) = %v, %v", u, err)
	}
	if _, ok := g.proxies.Load("127.0.0.1:3128"); !ok {
		t.Error("the proxy is not known to the dialer")
	}
	if u, err := (&Guard{}).ProxyFor(req("https://list.example.org/")); u != nil || err != nil {
		t.Errorf("no proxy: %v, %v", u, err)
	}
	allow := &Guard{AllowPrivate: true, Proxy: g.Proxy}
	if _, err := allow.ProxyFor(req("https://localhost/l.txt")); err != nil {
		t.Errorf("AllowPrivate with a proxy: %v", err)
	}
	for in, want := range map[string]string{"http://p.example.org": "p.example.org:80", "https://p.example.org": "p.example.org:443",
		"socks5://p.example.org": "p.example.org:1080", "http://p.example.org:8080": "p.example.org:8080"} {
		u, _ := url.Parse(in)
		if got := hostPort(u); got != want {
			t.Errorf("hostPort(%s) = %s, want %s", in, got, want)
		}
	}
}
