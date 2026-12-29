package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"aldap/internal/config"
	"aldap/internal/secret"
)

// MinTokenBytes is the shortest accepted token (SPEC §3.4).
const MinTokenBytes = 32

// maxBuckets bounds the per-client rate-limit table.
const maxBuckets = 10000

// authState is the token and limit configuration; Apply swaps it.
type authState struct {
	tokens         []token
	metricsEnabled bool
	metricsPublic  bool
	buckets        *buckets
	// replaced is closed once another state is in force: the open streams
	// check their token again.
	replaced chan struct{}
}

// AuthSettings are the checked tokens, limits and metrics settings of [api],
// ready for Apply.
type AuthSettings struct {
	auth       *authState
	maxStreams int64
}

type token struct {
	name   string
	sum    [sha256.Size]byte
	scopes map[string]bool
	nets   []netip.Prefix
	// refused marks a token that opens no call (SPEC §47.5): it is called
	// for every refusal.
	refused func()
}

// SecretResolver resolves a token source (secret.Resolver implements it).
type SecretResolver interface {
	Resolve(secret.Source) (secret.Value, []secret.Warning, error)
}

// Configure is Prepare and Apply; the previous state stays on error.
func (s *Server) Configure(a config.API, res SecretResolver) error {
	set, err := Prepare(a, res, nil)
	if err != nil {
		return err
	}
	s.Apply(set)
	return nil
}

// Apply puts the tokens, scopes, allow_cidrs, rate limit and metrics
// settings in force. A stream opened with a token that is refused now ends.
func (s *Server) Apply(set *AuthSettings) {
	st := *set.auth
	st.replaced = make(chan struct{})
	s.maxStreams.Store(set.maxStreams)
	close(s.auth.Swap(&st).replaced)
}

// Prepare reads and checks the tokens of [api] and puts nothing in force:
// a configuration with a token that cannot be used is refused before it
// serves (SPEC §3.6). The error names the key, never a value.
//
// refused gives, by the table of a token ("api.token[0]"), what to call for
// every call the token is refused because its settings do not say where its
// holder keeps the data of people (SPEC §47.5); nil, or nil for a token: it
// opens its calls.
func Prepare(a config.API, res SecretResolver, refused func(path string) func()) (*AuthSettings, error) {
	st := &authState{metricsEnabled: a.Metrics.Enabled, metricsPublic: a.Metrics.Public, buckets: newBuckets(a.RateLimitRPS)}
	set := &AuthSettings{auth: st, maxStreams: DefaultMaxStreams}
	if a.MaxStreams > 0 {
		set.maxStreams = int64(a.MaxStreams)
	}
	for i := range a.Tokens {
		tc := &a.Tokens[i]
		v, _, err := res.Resolve(tc.TokenSource())
		if err != nil {
			return nil, fmt.Errorf("api.token[%d].token: %w", i, err)
		}
		if len(v.Reveal()) < MinTokenBytes {
			return nil, fmt.Errorf("api.token[%d].token: must be at least %d bytes", i, MinTokenBytes)
		}
		t := token{name: tc.Name, sum: sha256.Sum256(v.Bytes()), scopes: map[string]bool{}}
		v.Wipe()
		for j := range st.tokens {
			if subtle.ConstantTimeCompare(st.tokens[j].sum[:], t.sum[:]) == 1 {
				return nil, fmt.Errorf("api.token[%d].token: same value as api.token[%d] (%q); every token must be distinct", i, j, st.tokens[j].name)
			}
		}
		for _, sc := range tc.Scopes {
			t.scopes[sc] = true
		}
		if refused != nil {
			t.refused = refused(fmt.Sprintf("api.token[%d]", i))
		}
		for _, c := range tc.AllowCIDRs {
			p, err := netip.ParsePrefix(c)
			if err != nil {
				return nil, fmt.Errorf("api.token[%d].allow_cidrs: %w", i, err)
			}
			t.nets = append(t.nets, p.Masked())
		}
		st.tokens = append(st.tokens, t)
	}
	return set, nil
}

// bearer extracts the token of an Authorization: Bearer header.
func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) < 7 || !strings.EqualFold(h[:7], "bearer ") {
		return ""
	}
	return strings.TrimSpace(h[7:])
}

// match finds the token in constant time: the presented value is hashed
// and compared with every configured token without an early exit, so
// neither the length nor the position of a match leaks through timing.
func (st *authState) match(presented string) *token {
	if presented == "" {
		return nil
	}
	return st.matchSum(sha256.Sum256([]byte(presented)))
}

// matchSum is match for the hash of a token.
func (st *authState) matchSum(sum [sha256.Size]byte) *token {
	found := -1
	for i := range st.tokens {
		if subtle.ConstantTimeCompare(sum[:], st.tokens[i].sum[:]) == 1 {
			found = i
		}
	}
	if found < 0 {
		return nil
	}
	return &st.tokens[found]
}

// admits reports whether a call that was let in would be let in now, with
// its token, scope and address. The IPC socket has no token.
func (st *authState) admits(c *call) bool {
	if c.kind == kindIPC {
		return true
	}
	t := st.matchSum(c.sum)
	return t != nil && t.refused == nil && t.allowedFrom(c.ip) && t.has(c.route.Scope)
}

// admitted tells whether the settings in force still admit a call whose
// answer lasts; it is asked before every part of the answer.
func (s *Server) admitted(c *call) bool {
	now := s.auth.Load()
	if now != c.auth && !now.admits(c) {
		return false
	}
	c.auth = now
	return true
}

// has reports whether the token opens a call of scope. The scope admin opens
// every call but the answers of people: an administrator does not confirm
// the sign-in of another person (SPEC §36.3).
func (t *token) has(scope string) bool {
	if scope == ScopeApprovalsDecide {
		return t.scopes[scope] && !t.scopes[ScopeAdmin]
	}
	return t.scopes[ScopeAdmin] || t.scopes[scope]
}

// allowedFrom applies allow_cidrs (empty = any source).
func (t *token) allowedFrom(ip string) bool {
	if len(t.nets) == 0 {
		return true
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, n := range t.nets {
		if n.Contains(a) {
			return true
		}
	}
	return false
}

// buckets is a token bucket per client address, or per /64 of IPv6
// (rate_limit_rps).
type buckets struct {
	rps int
	mu  sync.Mutex
	m   map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newBuckets(rps int) *buckets { return &buckets{rps: rps, m: map[string]*bucket{}} }

// bucketKey is the counted form of a client address: an IPv6 address counts
// for its /64, the smallest network an end site is given (RFC 6177), so a
// client that changes the rest of its address stays one client.
func bucketKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is6() || addr.Is4In6() {
		return ip
	}
	p, err := addr.WithZone("").Prefix(64)
	if err != nil {
		return ip
	}
	return p.String()
}

// take spends one request of ip; rps <= 0 disables the limit.
func (b *buckets) take(ip string, now time.Time) bool {
	if b.rps <= 0 {
		return true
	}
	ip = bucketKey(ip)
	b.mu.Lock()
	defer b.mu.Unlock()
	k, ok := b.m[ip]
	if !ok {
		if len(b.m) >= maxBuckets {
			b.prune(now)
		}
		k = &bucket{tokens: float64(b.rps), last: now}
		b.m[ip] = k
	}
	k.tokens += now.Sub(k.last).Seconds() * float64(b.rps)
	if k.tokens > float64(b.rps) {
		k.tokens = float64(b.rps)
	}
	k.last = now
	if k.tokens < 1 {
		return false
	}
	k.tokens--
	return true
}

// prune drops the buckets that refilled completely; if none did, the table
// is cleared so it stays bounded. The caller holds mu.
func (b *buckets) prune(now time.Time) {
	for ip, k := range b.m {
		if now.Sub(k.last) > time.Second {
			delete(b.m, ip)
		}
	}
	if len(b.m) >= maxBuckets {
		b.m = map[string]*bucket{}
	}
}
