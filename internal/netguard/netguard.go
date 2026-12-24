// Package netguard keeps outbound requests of the core away from the
// internal network (SPEC §31.8): addresses of loopback, private, link-local,
// shared and reserved ranges and of cloud metadata services are refused for
// the address in a link, for every redirect and after the name is resolved.
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
)

// ErrInternal reports an address of the internal network.
var ErrInternal = errors.New("an address of the internal network")

// ranges are the blocks that are not reachable on the internet, or reach a
// service of the host or of the cloud, beyond what netip reports itself.
var ranges = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),        // "this network"
	netip.MustParsePrefix("100.64.0.0/10"),    // shared address space (RFC 6598); cloud metadata of some providers
	netip.MustParsePrefix("192.0.0.0/24"),     // IETF protocol assignments; cloud metadata of some providers
	netip.MustParsePrefix("198.18.0.0/15"),    // benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),      // reserved, the limited broadcast included
	netip.MustParsePrefix("168.63.129.16/32"), // the platform address of a cloud provider, inside of its hosts
	netip.MustParsePrefix("100::/64"),         // discard only
	netip.MustParsePrefix("2001::/32"),        // Teredo: the IPv4 server is hidden
	netip.MustParsePrefix("fec0::/10"),        // site-local (deprecated)
}

// embeds are the IPv6 blocks that carry an IPv4 address: the IPv4
// address decides. offset is its position in bytes.
var embeds = []struct {
	prefix netip.Prefix
	offset int
}{
	{netip.MustParsePrefix("64:ff9b::/96"), 12},   // NAT64 (RFC 6052)
	{netip.MustParsePrefix("64:ff9b:1::/48"), 12}, // local NAT64 (RFC 8215)
	{netip.MustParsePrefix("2002::/16"), 2},       // 6to4
	{netip.MustParsePrefix("::/96"), 12},          // IPv4-compatible (RFC 4291, deprecated)
}

// Internal reports an address the core must not reach on its own: loopback,
// private, link-local, multicast, unspecified, shared, reserved, and the
// IPv6 forms that carry such an IPv4 address. The documentation ranges
// are not internal: no network routes them.
func Internal(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsInterfaceLocalMulticast() || a.IsMulticast() || a.IsUnspecified() {
		return true
	}
	for _, p := range ranges {
		if p.Contains(a) {
			return true
		}
	}
	for _, e := range embeds {
		if e.prefix.Contains(a) {
			b := a.As16()
			return Internal(netip.AddrFrom4([4]byte(b[e.offset : e.offset+4])))
		}
	}
	return false
}

// Resolver looks up the addresses of a name.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Guard builds the dialing and the proxy of an http.Transport that refuse
// the internal network. Without a proxy the address checked is the one
// dialed: the name is resolved once, every address must be external, and
// the connection goes to the checked address (no second lookup). With a
// proxy the core cannot see where the proxy connects: the name is resolved
// by the core and refused when any address is internal; the proxy itself
// is the administrator's choice and is not checked.
type Guard struct {
	// AllowPrivate turns the checks off (breached_allow_private).
	AllowPrivate bool
	// Proxy chooses the proxy of a request; nil is no proxy. Usually
	// http.ProxyFromEnvironment (HTTPS_PROXY).
	Proxy func(*http.Request) (*url.URL, error)
	// Resolver resolves names; nil is net.DefaultResolver.
	Resolver Resolver
	// Dialer dials; nil is a net.Dialer with defaults.
	Dialer *net.Dialer

	proxies sync.Map // host:port of the proxies chosen by Proxy
}

func (g *Guard) resolver() Resolver {
	if g.Resolver != nil {
		return g.Resolver
	}
	return net.DefaultResolver
}

func (g *Guard) dialer() *net.Dialer {
	if g.Dialer != nil {
		return g.Dialer
	}
	return &net.Dialer{}
}

// ProxyFor is the Proxy of the transport: it chooses the proxy and, when
// there is one, checks the name of the request first.
func (g *Guard) ProxyFor(req *http.Request) (*url.URL, error) {
	if g.Proxy == nil {
		return nil, nil
	}
	u, err := g.Proxy(req)
	if err != nil || u == nil {
		return u, err
	}
	g.proxies.Store(hostPort(u), true)
	if !g.AllowPrivate {
		if _, err := g.lookup(req.Context(), req.URL.Hostname()); err != nil {
			return nil, err
		}
	}
	return u, nil
}

// DialContext is the DialContext of the transport.
func (g *Guard) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if _, ok := g.proxies.Load(addr); ok || g.AllowPrivate {
		return g.dialer().DialContext(ctx, network, addr)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	addrs, err := g.lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	var last error
	for _, a := range addrs {
		c, err := g.dialer().DialContext(ctx, network, net.JoinHostPort(a.String(), port))
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, last
}

// lookup resolves host (an address is taken as it is) and refuses it when
// any of its addresses is internal.
func (g *Guard) lookup(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		if Internal(a) {
			return nil, ErrInternal
		}
		return []netip.Addr{a}, nil
	}
	addrs, err := g.resolver().LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("resolve: %w", err)
	}
	if len(addrs) == 0 {
		return nil, errors.New("resolve: no addresses")
	}
	for _, a := range addrs {
		if Internal(a) {
			return nil, ErrInternal
		}
	}
	return addrs, nil
}

// hostPort is the host:port a transport dials for the proxy u.
func hostPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		switch u.Scheme {
		case "https":
			port = "443"
		case "socks5", "socks5h":
			port = "1080"
		default:
			port = "80"
		}
	}
	return net.JoinHostPort(u.Hostname(), port)
}
