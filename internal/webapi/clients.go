package webapi

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"aldap/internal/events"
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

// Bounds of the events of refused web clients: one for a source, a client
// and an answer in a minute; the log has every call.
const (
	refusalEvery = time.Minute
	maxRefusals  = 1024
	// maxMethod bounds the method in the event: any word is one.
	maxMethod = 16
)

// refusals remembers when a refusal was last an event.
type refusals struct {
	mu sync.Mutex
	at map[string]time.Time
}

// first reports whether the refusal named by key is the first of its minute.
func (f *refusals) first(key string, now time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if at, ok := f.at[key]; ok && now.Sub(at) < refusalEvery {
		return false
	}
	if f.at == nil || len(f.at) >= maxRefusals {
		f.at = map[string]time.Time{}
	}
	f.at[key] = now
	return true
}

// refusedClient reports a call without a valid token of a web client, from
// an address outside its allow_cidrs or with the token of the other role.
// The event names the application and not the call: a path can hold the name
// of a person.
func (s *Server) refusedClient(r *http.Request, client, source string, status int) {
	if !s.refused.first(fmt.Sprintf("%s %s %d", ipKey(source), client, status), s.o.Now()) {
		return
	}
	path := "/"
	switch appOf(r.URL.Path) {
	case AppAdmin:
		path = adminPrefix
	case AppPortal:
		path = portalPrefix
	}
	s.o.Events.Emit(events.Event{Event: events.APICall, Level: events.LevelMedium, ClientIP: source,
		Data: map[string]any{"method": r.Method[:min(len(r.Method), maxMethod)], "path": path, "token_name": client, "client_ip": source, "status": status}})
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
