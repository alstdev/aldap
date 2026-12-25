package webapi

// This file: the reverse proxies whose own address reaches the core in
// place of the addresses of people (SPEC §20.3). People go on signing in
// and share the limits of that address; the console tells the
// administrators until addresses of people arrive again.

import (
	"net/netip"
	"sort"
	"sync"
	"time"
)

// proxyQuiet is how long after the last form with the address of a proxy
// a form with the address of a person ends the warning. Two proxies of
// one page, one of them wrong, keep it in the meantime.
const proxyQuiet = 15 * time.Minute

// ProxyAddress is a web container that names a reverse proxy as the
// browser of its people.
type ProxyAddress struct {
	// App is the application of the container: AppPortal or AppAdmin.
	App string
	// Address is the address of the proxy, the latest one of several.
	Address string
	// Since is the first form with such an address.
	Since time.Time
}

// proxyAddrs keeps one ProxyAddress for a web client, in memory only.
type proxyAddrs struct {
	mu sync.Mutex
	m  map[string]*proxyEntry // name of the web client
}

type proxyEntry struct {
	ProxyAddress
	last time.Time
}

// note records a form of a web client: proxied reports that its address
// is the one of a proxy.
func (p *proxyAddrs) note(client, app string, addr netip.Addr, proxied bool, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.m[client]
	if !proxied {
		if e != nil && now.Sub(e.last) >= proxyQuiet {
			delete(p.m, client)
		}
		return
	}
	if e == nil {
		if p.m == nil {
			p.m = map[string]*proxyEntry{}
		}
		e = &proxyEntry{ProxyAddress: ProxyAddress{App: app, Since: now}}
		p.m[client] = e
	}
	e.Address, e.last = addr.String(), now
}

// ProxyAddresses lists the web containers that name a proxy as the browser
// of their people, those of the configuration in force only.
func (s *Server) ProxyAddresses() []ProxyAddress {
	st := s.state.Load()
	if st == nil {
		return nil
	}
	s.proxies.mu.Lock()
	defer s.proxies.mu.Unlock()
	var out []ProxyAddress
	for i := range st.clients {
		if e := s.proxies.m[st.clients[i].name]; e != nil && e.App == st.clients[i].role {
			out = append(out, e.ProxyAddress)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].App < out[j].App || out[i].App == out[j].App && out[i].Address < out[j].Address
	})
	return out
}

// person is the address of the person for a rule that opens something to
// an address: the zero address, which no network holds, when the address
// is the one of a proxy.
func (c *call) person() netip.Addr {
	if c.proxied {
		return netip.Addr{}
	}
	return c.addr
}
