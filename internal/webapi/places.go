package webapi

// This file: where an attempt of a person on the user page comes from.
// The name of a person is no secret, so anybody can type wrong passwords
// under it. The failures from a browser and from a network the person has
// signed in from are counted apart from those of everybody else, each up
// to the same limit: strangers never close the page for the person (SPEC
// §20.2).

import (
	"sync"
	"time"

	"aldap/internal/browsers"
)

// The place of an attempt is the end of the name it is counted under; the
// attempts of strangers have none.
const (
	placeBrowser = "#browser"
	placeNetwork = "#network"
	maxPlaceLen  = len(placeBrowser)
)

const (
	// networkTerm is how long an address stays known after the last
	// complete sign-in from it.
	networkTerm = 30 * 24 * time.Hour
	// maxNetworks bounds the known addresses of an account; the one not
	// used longest goes first.
	maxNetworks = 8
)

// networks are the addresses people signed in to the user page from, as
// the counters count them (ipKey). They live in memory only.
type networks struct {
	mu sync.Mutex
	m  map[string]map[string]time.Time // account key, address: last sign-in
}

func newNetworks() *networks { return &networks{m: map[string]map[string]time.Time{}} }

// add notes a complete sign-in of the account key from ip.
func (n *networks) add(key, ip string, now time.Time) {
	if key == "" || ip == "" {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	known := n.m[key]
	if known == nil {
		known = map[string]time.Time{}
		n.m[key] = known
	}
	known[ipKey(ip)] = now
	if len(known) <= maxNetworks {
		return
	}
	oldest := ""
	for a, at := range known {
		if oldest == "" || at.Before(known[oldest]) {
			oldest = a
		}
	}
	delete(known, oldest)
}

// learnNetwork notes a complete sign-in of the account key. The address of
// a proxy is not the network of a person.
func (s *Server) learnNetwork(c *call, key string) {
	if !c.proxied {
		s.networks.add(key, c.ip, s.o.Now())
	}
}

// has reports whether the account key signed in from ip within
// networkTerm.
func (n *networks) has(key, ip string, now time.Time) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	at, ok := n.m[key][ipKey(ip)]
	return ok && now.Sub(at) < networkTerm
}

// forget drops the addresses of an account.
func (n *networks) forget(key string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.m, key)
}

// sweep drops the addresses past networkTerm.
func (n *networks) sweep(now time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for key, known := range n.m {
		for a, at := range known {
			if now.Sub(at) >= networkTerm {
				delete(known, a)
			}
		}
		if len(known) == 0 {
			delete(n.m, key)
		}
	}
}

// placeOf returns the place of a call for the account key: a trusted
// browser of the account, named by the thumbprint keyID of its key, a
// network the person signed in from, or "" for any other. A thumbprint
// is not guessed, so a stranger never counts as the browser of a person.
func (s *Server) placeOf(c *call, key, keyID string) string {
	switch {
	case key == "":
		return ""
	case keyID != "" && s.learnDays(browsers.PlacePortal) > 0 && s.o.Browsers.Knows(browsers.PlacePortal, key, keyID):
		return placeBrowser
	case !c.proxied && s.networks.has(key, c.ip, s.o.Now()):
		return placeNetwork
	}
	return ""
}

// userCounter returns the name the failures of a name typed on the user
// page are counted under (countName), with the place of the call.
func (s *Server) userCounter(c *call, typed, keyID string) string {
	key := ""
	name := countName(func(n string) (string, string) {
		if s.o.Portal == nil {
			return "", ""
		}
		var found string
		found, key = s.o.Portal.PortalName(n)
		return found, key
	}, typed)
	return name + s.placeOf(c, key, keyID)
}

// linkCounter is userCounter for the steps of a link, which have no key
// of the browser.
func (s *Server) linkCounter(c *call) func(string) string {
	return func(typed string) string { return s.userCounter(c, typed, "") }
}

// personCounter is sessionCounter for a session of the user page, with
// the place of the call: a session carried elsewhere counts there as a
// stranger.
func (s *Server) personCounter(c *call) string {
	return sessionCounter(c.sess) + s.placeOf(c, c.sess.key, c.sess.keyID)
}
