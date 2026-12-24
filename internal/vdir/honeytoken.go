package vdir

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"time"

	"aldap/internal/events"
	"aldap/internal/ids"
	"aldap/internal/ldapfilter"
	"aldap/internal/listener"
	"aldap/internal/profile"
	"aldap/internal/ratelimit"
	"aldap/internal/upstream"
)

// Guard is the rate limiter in front of the directory (internal/ratelimit
// implements it): source locks, the bind and search gates and the
// post-bind bookkeeping (failure windows, negative cache, delays).
type Guard interface {
	// LockIP locks ip until the given time; source names the cause.
	LockIP(ip string, until time.Time, source string)
	// IPLocked reports whether ip is locked at now and until when.
	IPLocked(ip string, now time.Time) (time.Time, bool)
	// HashPassword returns the salted hash used for negative caching and
	// spray detection; the password itself is never kept.
	HashPassword(password []byte) string
	// PreBind decides whether a bind may go to the upstream.
	PreBind(ip, account, pwHash string) ratelimit.Verdict
	// Rekey moves an admitted bind from the presented account key to the
	// resolved one and re-checks it; a refusal means the bind must be
	// answered as blocked without PostBind.
	Rekey(ip, from, to, pwHash string) ratelimit.Verdict
	// RekeyOrStay is Rekey for an auth = "local" bind: a refusal with Stay
	// keeps the presented key, and the bind is answered as for an unknown
	// name and recorded with PostBind.
	RekeyOrStay(ip, from, to, pwHash string) ratelimit.Verdict
	// Record records the outcome and returns how long to delay the answer.
	Record(o ratelimit.Outcome) time.Duration
	// Release gives back the reservation of a bind that waits for a
	// person; its outcome is recorded with Outcome.Released.
	Release(ip, account, pwHash string)
	// Closed looks at the lockdown and the locks again for a bind admitted
	// before and returns the refusal in force; it counts nothing.
	Closed(ip, account string) (ratelimit.Verdict, bool)
	// DirectoryLocked reports whether the account_directory lock of the
	// account is in force (SPEC §38.1): a password is then not sent to
	// the directory.
	DirectoryLocked(account string) bool
	// PreSearch decides whether a search may be served.
	PreSearch(ip, account string) ratelimit.Verdict
	// Exempt reports whether ip is a service source of ratelimit.allow_cidrs.
	Exempt(ip string) bool
}

// Observer receives what the intrusion detectors analyze (internal/ids).
type Observer interface {
	Bind(ids.BindObs)
	Search(ids.SearchObs)
}

// noGuard allows everything and keeps no locks: handler tests and
// `aldap check --as-client`.
type noGuard struct{}

func (noGuard) LockIP(string, time.Time, string)             {}
func (noGuard) IPLocked(string, time.Time) (time.Time, bool) { return time.Time{}, false }
func (noGuard) HashPassword(password []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(password))
}
func (noGuard) PreBind(string, string, string) ratelimit.Verdict {
	return ratelimit.Verdict{Allowed: true}
}
func (noGuard) Rekey(string, string, string, string) ratelimit.Verdict {
	return ratelimit.Verdict{Allowed: true}
}
func (noGuard) RekeyOrStay(string, string, string, string) ratelimit.Verdict {
	return ratelimit.Verdict{Allowed: true}
}
func (noGuard) Record(ratelimit.Outcome) time.Duration { return 0 }
func (noGuard) Release(string, string, string)         {}
func (noGuard) DirectoryLocked(string) bool            { return false }
func (noGuard) Closed(string, string) (ratelimit.Verdict, bool) {
	return ratelimit.Verdict{}, false
}
func (noGuard) PreSearch(string, string) ratelimit.Verdict { return ratelimit.Verdict{Allowed: true} }
func (noGuard) Exempt(string) bool                         { return false }

// Guard returns the guard of the directory.
func (d *Directory) Guard() Guard { return d.o.Guard }

// honeytokenHit records a trap hit (SPEC §4.5): a honeytoken event of level
// high and an IP lock for honeytoken_lock, reported as a lock event.
// by names the administrator whose test from the console hit the trap.
func (d *Directory) honeytokenHit(c *listener.Conn, op, account, by string) {
	ev := c.Event(events.Honeytoken, events.LevelHigh)
	ev.Account = account
	ev.Upstream = d.upstreamName()
	ev.Data = map[string]any{"account": account, "op": op}
	if by != "" {
		ev.Data["by"] = by
	}
	d.ev.Emit(ev)
	d.log.Warn("honeytoken hit", "conn_id", c.ID(), "client_ip", c.ClientIP(), "account", account, "op", op)
	ip := c.ClientIP()
	if ip == "" {
		return
	}
	// The guard records the lock and reports the lock event (SPEC §6 lock{source=honeytoken}).
	d.o.Guard.LockIP(ip, d.now().Add(d.o.HoneytokenLock), ratelimit.SourceHoneytoken)
}

// honeytokenTarget finds the trap a search targets unambiguously: an
// equality term on an identity attribute, or a single-user base whose RDN
// names it. It returns nil when none.
func (d *Directory) honeytokenTarget(f *ldapfilter.Filter, rdn string) *profile.Honeytoken {
	if len(d.rules.Honeytokens()) == 0 {
		return nil
	}
	if rdn != "" {
		if h := d.rules.MatchHoneytoken(rdn); h != nil {
			return h
		}
	}
	var hit *profile.Honeytoken
	ldapfilter.Walk(f, func(n *ldapfilter.Filter) bool {
		if hit != nil {
			return false
		}
		if n.Kind == ldapfilter.Equality {
			attr := n.Attr
			if i := strings.IndexByte(attr, ';'); i > 0 {
				attr = attr[:i]
			}
			hit = d.rules.HoneytokenValue(d.rules.UpstreamAttr(attr), n.Value)
		}
		return hit == nil
	})
	return hit
}

// honeytokenEntry renders a trap as an upstream entry so that it goes
// through the same transformation as real users.
func honeytokenEntry(h *profile.Honeytoken) upstream.Entry {
	e := upstream.Entry{DN: h.DN, Attrs: make(map[string][]string, len(h.Attrs))}
	for k, v := range h.Attrs {
		e.Attrs[strings.ToLower(k)] = append([]string(nil), v...)
	}
	return e
}
