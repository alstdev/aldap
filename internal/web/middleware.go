package web

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"runtime/debug"
	"strings"
)

// ContentSecurityPolicy is the policy of every answer (SPEC §20.3): no
// inline scripts or styles and no third-party resources.
const ContentSecurityPolicy = "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

// ConsoleContentSecurityPolicy is the policy of the admin console: the
// same, and the script may call its own server, which keeps the session
// with the key of the browser (SPEC §33.7).
const ConsoleContentSecurityPolicy = "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

// AllowManifest lets the page of the answer load a description of an
// application from its own server (SPEC §41.5): only the user page does it,
// and only when it offers to install itself.
func AllowManifest(h http.Header) {
	h.Set("Content-Security-Policy", ContentSecurityPolicy+"; manifest-src 'self'")
}

// The rule a browser keeps for a year (SPEC §42.15): only HTTPS for the name
// of the page and, as a rule, for every name below it. It is never offered
// for the lists built into browsers (preload): leaving those takes months.
const (
	hstsHost       = "max-age=31536000"
	hstsSubdomains = hstsHost + "; includeSubDomains"
)

// The headers that forbid what no page needs (SPEC §49.3), the same on every
// answer of both roles. A stage that needs one of them weaker opens it for
// the address its specification names, and for no other.
const (
	// robotsTag keeps the pages out of the search engines.
	robotsTag = "noindex, nofollow"
	// resourcePolicy lets no page of another origin load a file or an answer.
	resourcePolicy = "same-origin"
	// permissionsPolicy turns off the functions of the browser. It has no
	// name that Chromium does not know: the browser reports one as an error
	// on every page (docs/DECISIONS.md).
	permissionsPolicy = "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), hid=(), midi=(), display-capture=()"
)

// SecurityHeaders sets the headers of every answer with the policy of
// the user page. Pages are never stored; the handler of the static files
// replaces Cache-Control.
func SecurityHeaders(h http.Header) {
	securityHeaders(h, ContentSecurityPolicy, hstsSubdomains)
}

func securityHeaders(h http.Header, csp, hsts string) {
	h.Set("Strict-Transport-Security", hsts)
	h.Set("Content-Security-Policy", csp)
	h.Set("Referrer-Policy", "same-origin")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("X-Robots-Tag", robotsTag)
	h.Set("Cross-Origin-Resource-Policy", resourcePolicy)
	h.Set("Permissions-Policy", permissionsPolicy)
	h.Set("Cache-Control", "no-store")
}

type clientKey struct{}

// ClientAddr is the address of the browser of a request: the peer, or
// the address a trusted proxy gives.
func ClientAddr(r *http.Request) netip.Addr {
	if a, ok := r.Context().Value(clientKey{}).(netip.Addr); ok {
		return a
	}
	return addrOfHostPort(r.RemoteAddr)
}

// WithClientAddr returns the request with the address of the browser
// set, as the server does; handler tests use it.
func WithClientAddr(r *http.Request, a netip.Addr) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), clientKey{}, a))
}

type proxyKey struct{}

// ClientIsProxy reports whether ClientAddr is an address of
// trusted_proxies: the address of the person behind it is not known.
func ClientIsProxy(r *http.Request) bool {
	v, ok := r.Context().Value(proxyKey{}).(bool)
	return ok && v
}

func addrOfHostPort(hostport string) netip.Addr {
	ap, err := netip.ParseAddrPort(hostport)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

// Handler applies the checks of SPEC §20.3 and passes the request to the
// pages: the health check, the trust in proxies, HTTPS, Host, the
// methods, Origin of a form and the size of the body.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tw := &trackWriter{ResponseWriter: w}
		defer s.recover(tw, r)
		securityHeaders(tw.Header(), s.csp, s.hsts(r))
		s.serve(tw, r)
	})
}

// hsts is the Strict-Transport-Security of the answer. A name that is none
// of allowed_hosts gets no rule for the names below it: it is a name of
// another system that leads here by a mistake of a proxy or of the DNS, and
// the systems below it are not ours to change.
func (s *Server) hsts(r *http.Request) string {
	if s.cfg.HSTSSubdomains && s.cfg.hostAllowed(normalizeHost(r.Host)) {
		return hstsSubdomains
	}
	return hstsHost
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	// The target of a request is a path: an opaque one ("http:@host/")
	// names no page.
	if r.URL.Opaque != "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	peer := addrOfHostPort(r.RemoteAddr)
	direct, ok := r.Context().Value(connKey{}).(netip.Addr)
	if !ok {
		direct = peer
	}
	if r.URL.Path == HealthPath {
		// Only the health check of the container itself: nothing outside
		// learns more than that the port is open.
		if s.ownConn(r, direct) && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		return
	}
	// The connection is the one of a proxy when its TCP peer is trusted;
	// behind the PROXY protocol the address of the request is already the
	// one the proxy gave, and X-Forwarded-For is read only when that
	// address is a trusted proxy too.
	client, viaProxy := peer, trustedAddr(s.trusted, direct)
	silent := false
	if trustedAddr(s.trusted, peer) {
		client = s.forwardedFor(r, peer)
		silent = peer == direct && noForwardedFor(r)
	}
	if !client.IsValid() {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	host := normalizeHost(r.Host)
	if !s.cfg.hostAllowed(host) {
		s.quiet.Warn("request with a Host outside allowed_hosts", "client", client.String())
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if !s.cfg.OwnTLS() {
		// Without an own certificate only a reverse proxy that speaks
		// HTTPS to the browser is served.
		if !viaProxy {
			s.quiet.Warn("request without TLS from an address outside trusted_proxies", "peer", peer.String())
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if !strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
			s.redirectOrRefuse(w, r)
			return
		}
	}
	if host != s.host {
		s.redirectOrRefuse(w, r)
		return
	}
	r = s.withClient(r, client)
	switch r.Method {
	case http.MethodGet, http.MethodHead:
	case http.MethodPost:
		if !s.formAllowed(r, client, silent) {
			s.fail(w, r, http.StatusForbidden)
			return
		}
	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		s.fail(w, r, http.StatusMethodNotAllowed)
		return
	}
	limit := int64(MaxBodyBytes)
	if l, ok := s.bodyLimits[r.Method+" "+r.URL.Path]; ok && l > limit {
		limit = l
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	s.app.ServeHTTP(w, r)
}

// formAllowed refuses a form of another origin and, when silent, one a
// trusted proxy passed on without the address of the browser: every
// browser would count as the proxy, and the limits and rules for an
// address would hold for nobody. Pages are served, so a check of the proxy
// itself goes on.
func (s *Server) formAllowed(r *http.Request, client netip.Addr, silent bool) bool {
	switch {
	case !s.sameOrigin(r):
		s.quiet.Warn("form from another origin refused", "client", client.String(), "path", r.URL.Path)
		return false
	case silent:
		s.quiet.Error("form refused: the proxy of trusted_proxies sends no X-Forwarded-For", "proxy", client.String(), "path", r.URL.Path)
		return false
	}
	if ClientIsProxy(r) {
		s.warnProxied(client)
	}
	return true
}

// withClient gives the request the address of the browser and says when it
// is only the one of a proxy.
func (s *Server) withClient(r *http.Request, client netip.Addr) *http.Request {
	r = WithClientAddr(r, client)
	if trustedAddr(s.trusted, client) {
		r = r.WithContext(context.WithValue(r.Context(), proxyKey{}, true))
	}
	return r
}

// warnProxied tells the operator that a form carries the address of a
// proxy in place of the one of a person. The form is served: people go on
// signing in and share the limits of that address, and the core, which
// learns it from ClientIsProxy, opens nothing to it (SPEC §20.3).
func (s *Server) warnProxied(client netip.Addr) {
	s.quiet.Warn("the address of a person is not known: only an address of trusted_proxies arrived, and everybody behind it shares one limit of failed sign-ins; "+
		"let that proxy send X-Forwarded-For, or take its address out of trusted_proxies", "address", client.String())
}

// ownConn reports whether a connection comes from the machine (the
// container) itself: its peer is a loopback address, or the address the
// listener is bound to when that is not every address.
func (s *Server) ownConn(r *http.Request, direct netip.Addr) bool {
	if direct.IsLoopback() {
		return true
	}
	local, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	return ok && direct.IsValid() && addrOf(local) == direct
}

// redirectOrRefuse sends a page request to the address of base_url; a
// form is refused, because a redirect would repeat its body elsewhere.
// The Location is the origin of base_url followed by the path and the
// query of the request, so nothing of the request names another host.
func (s *Server) redirectOrRefuse(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		path := r.URL.EscapedPath()
		if !strings.HasPrefix(path, "/") {
			path = "/"
		}
		loc := s.origin + path
		if r.URL.RawQuery != "" {
			loc += "?" + r.URL.RawQuery
		}
		// No body: http.Redirect would write a text of its own.
		w.Header().Set("Location", loc)
		w.WriteHeader(http.StatusPermanentRedirect)
		return
	}
	w.WriteHeader(http.StatusBadRequest)
}

// sameOrigin checks that a form was sent by a page of this site. The
// pages carry Referrer-Policy: same-origin, so a browser sends the origin
// of base_url with its own forms. A browser that hides the referrer sends
// "Origin: null" instead, which alone proves nothing. The proof is
// Sec-Fetch-Site: same-origin, which a page cannot forge, or an Origin
// equal to the origin of base_url. An Origin that names another site
// refuses the form whatever else is sent. A browser that sends neither
// proof is refused: the form token and the SameSite cookies stay a
// second barrier, not the only one (docs/DECISIONS.md).
func (s *Server) sameOrigin(r *http.Request) bool {
	origin, site := r.Header.Get("Origin"), r.Header.Get("Sec-Fetch-Site")
	if origin != "" && origin != "null" && origin != s.origin {
		return false
	}
	if site != "" {
		return site == "same-origin"
	}
	return origin == s.origin
}

// noForwardedFor reports that a request carries no X-Forwarded-For, or an
// empty one.
func noForwardedFor(r *http.Request) bool {
	return strings.TrimSpace(strings.Join(r.Header.Values("X-Forwarded-For"), ",")) == ""
}

// forwardedFor returns the address of the browser from X-Forwarded-For:
// the rightmost address that is not a trusted proxy. When every address
// of the chain is one, it is the first of them, the closest to the
// browser. Without the header the peer itself is the client.
func (s *Server) forwardedFor(r *http.Request, peer netip.Addr) netip.Addr {
	if noForwardedFor(r) {
		return peer
	}
	client := peer
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			// An entry that is not an address ends the trusted part of
			// the chain: everything left of it is unverified.
			return netip.Addr{}
		}
		a = a.Unmap()
		if !trustedAddr(s.trusted, a) {
			return a
		}
		client = a
	}
	return client
}

// recover turns a panic of a handler into an answer without details. The
// log gets the kind of the failure and the stack, which holds no values
// of the request.
func (s *Server) recover(w *trackWriter, r *http.Request) {
	v := recover()
	if v == nil {
		return
	}
	if v == http.ErrAbortHandler { //nolint:errorlint // the sentinel is compared by identity, as net/http does
		panic(v)
	}
	what := fmt.Sprintf("%T", v)
	if re, ok := v.(runtime.Error); ok {
		what = re.Error()
	}
	s.quiet.Error("request handler failed", "panic", what, "path", r.URL.Path, "stack", string(debug.Stack()))
	if !w.wrote {
		s.fail(w, r, http.StatusInternalServerError)
	}
}

// trackWriter remembers whether an answer was started.
type trackWriter struct {
	http.ResponseWriter
	wrote bool
}

func (w *trackWriter) WriteHeader(code int) {
	w.wrote = true
	w.ResponseWriter.WriteHeader(code)
}

func (w *trackWriter) Write(b []byte) (int, error) {
	w.wrote = true
	return w.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the connection.
func (w *trackWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Redirect sends the browser to another page of this site after a form
// (303, so the next request is a GET) without a body.
func Redirect(w http.ResponseWriter, location string) {
	w.Header().Set("Location", location)
	w.WriteHeader(http.StatusSeeOther)
}
