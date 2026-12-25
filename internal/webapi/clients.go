package webapi

import (
	"crypto/sha256"
	"crypto/subtle"
	"net/http"
	"net/netip"
	"strings"

	"aldap/internal/api"
)

// Applications behind the API: the role of a web client and the prefix
// of its calls (SPEC §20.2).
const (
	AppAdmin  = "admin"
	AppPortal = "portal"
)

// Path prefixes of the two applications.
const (
	adminPrefix  = "/v1/web/admin/"
	portalPrefix = "/v1/web/portal/"
)

// client is one web container of [[web.client]].
type client struct {
	name string
	role string
	sum  [sha256.Size]byte
	nets []netip.Prefix
}

// bearer extracts the token of an Authorization: Bearer header.
func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) < 7 || !strings.EqualFold(h[:7], "bearer ") {
		return ""
	}
	return strings.TrimSpace(h[7:])
}

// matchClient finds the client of a token in constant time: the presented
// value is hashed and compared with every token without an early exit.
func matchClient(clients []client, presented string) *client {
	if presented == "" {
		return nil
	}
	sum := sha256.Sum256([]byte(presented))
	found := -1
	for i := range clients {
		if subtle.ConstantTimeCompare(sum[:], clients[i].sum[:]) == 1 {
			found = i
		}
	}
	if found < 0 {
		return nil
	}
	return &clients[found]
}

// allowedFrom applies allow_cidrs (empty = any source).
func (c *client) allowedFrom(ip string) bool {
	if len(c.nets) == 0 {
		return true
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, n := range c.nets {
		if n.Contains(a) {
			return true
		}
	}
	return false
}

// refusedClient counts a call without a valid token of a web client, from
// an address outside its allow_cidrs or with the token of the other role for
// the event api_denied (SPEC §43.9). The event names the application and not
// the call: a path can hold the name of a person.
func (s *Server) refusedClient(r *http.Request, client, source, reason string) {
	path := "/"
	switch appOf(r.URL.Path) {
	case AppAdmin:
		path = adminPrefix
	case AppPortal:
		path = portalPrefix
	}
	s.denials.Add(api.Denial{Reason: reason, Method: r.Method, Path: path, Token: client, IP: source})
}

// appOf returns the application a path belongs to ("" = none).
func appOf(path string) string {
	switch {
	case strings.HasPrefix(path, adminPrefix):
		return AppAdmin
	case strings.HasPrefix(path, portalPrefix):
		return AppPortal
	}
	return ""
}
