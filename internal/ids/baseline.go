package ids

import (
	"crypto/sha256"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"aldap/internal/events"
	"aldap/internal/ldapfilter"
)

// baseline is what a profile looked like during learning. Its sets hold
// digests (digest), never the text a client sent.
type baseline struct {
	ips, filters, bases, attrs, fingerprints map[string]bool
	// reported holds the values reported as anomalies (once each), before
	// the ones older than them: with maxReported in reported, before is
	// dropped, so a flood of new values takes no more room.
	reported, before map[string]bool
	// perSecond counts searches in the current second; rates keeps the
	// learned per-second counts for the p95.
	second    time.Time
	perSecond int
	rates     []int
	lastSpike time.Time
}

func newBaseline() *baseline {
	return &baseline{ips: map[string]bool{}, filters: map[string]bool{}, bases: map[string]bool{}, attrs: map[string]bool{}, fingerprints: map[string]bool{}, reported: map[string]bool{}}
}

// Bounds of the baseline of a profile (SPEC §9: what a client sends does not
// decide how much the detectors keep).
const (
	maxBaseline = 100000 // values of one set
	maxReported = 50000  // values reported lately, twice
	maxObserved = 1024   // bytes of a value in an event and in the log
)

// digest is the form a value is remembered in, of one length whatever a
// client sent.
func digest(v string) string {
	sum := sha256.Sum256([]byte(v))
	return string(sum[:16])
}

// learn adds a value to a set of the baseline.
func learn(set map[string]bool, key string) {
	if len(set) < maxBaseline {
		set[key] = true
	}
}

// report tells whether a value, by its digest, was not reported lately, and
// remembers it.
func (b *baseline) report(key string) bool {
	if b.reported[key] || b.before[key] {
		return false
	}
	if len(b.reported) >= maxReported {
		b.reported, b.before = map[string]bool{}, b.reported
	}
	b.reported[key] = true
	return true
}

// FilterShape reduces a normalized filter to its structure: attribute
// names and operators with every value replaced by "?" so a new query
// pattern is an anomaly, not every new value.
func FilterShape(norm string) string {
	f, err := ldapfilter.Parse(norm)
	if err != nil {
		return norm
	}
	ldapfilter.Walk(f, func(n *ldapfilter.Filter) bool {
		switch n.Kind {
		case ldapfilter.Equality, ldapfilter.Approx, ldapfilter.GreaterOrEqual, ldapfilter.LessOrEqual, ldapfilter.Extensible:
			n.Value = "?"
		case ldapfilter.Substring:
			n.Initial, n.Any, n.Final = "?", nil, ""
		case ldapfilter.And, ldapfilter.Or, ldapfilter.Not, ldapfilter.Present:
		}
		return true
	})
	return f.String()
}

// Fingerprint records a client fingerprint for the profile; a fingerprint
// not seen during learning is an anomaly when the detector is enabled.
func (e *Engine) Fingerprint(profile, ip, connID, fp string) {
	if fp == "" {
		return
	}
	now := e.now()
	e.mu.Lock()
	cfg := e.cfg
	if !cfg.Fingerprint.Enabled {
		e.mu.Unlock()
		return
	}
	b := e.base(profile)
	learning := now.Before(e.learnTill)
	key := digest(fp)
	known := b.fingerprints[key]
	if learning {
		learn(b.fingerprints, key)
	}
	report := !learning && !known && b.report(digest("fp:"+fp))
	n := len(b.fingerprints)
	e.mu.Unlock()
	if report {
		e.anomaly(profile, ip, connID, AnomalyFingerprint, fp, n, now)
	}
}

func (e *Engine) base(profile string) *baseline {
	b := e.baselines[profile]
	if b == nil {
		b = newBaseline()
		e.baselines[profile] = b
	}
	return b
}

// baselineFinding is one value outside the learned baseline.
type baselineFinding struct {
	reason, observed string
	baseline         int
}

// baselineObserve learns or checks one observation; bind marks a bind
// (only the IP is relevant).
func (e *Engine) baselineObserve(profile, ip, connID, base, filterNorm string, attrs []string, now time.Time, bind bool) {
	e.mu.Lock()
	if !e.cfg.Anomaly.Enabled {
		e.mu.Unlock()
		return
	}
	b := e.base(profile)
	learning := now.Before(e.learnTill)
	var out []baselineFinding
	check := func(set map[string]bool, key, reason, observed string) {
		if observed == "" {
			return
		}
		k := digest(observed)
		if learning {
			learn(set, k)
			return
		}
		if set[k] || !b.report(digest(key+observed)) {
			return
		}
		out = append(out, baselineFinding{reason, observed, len(set)})
	}
	check(b.ips, "ip:", AnomalyNewIP, ip)
	if !bind {
		check(b.bases, "base:", AnomalyNewBase, strings.ToLower(base))
		check(b.filters, "filter:", AnomalyNewFilter, FilterShape(filterNorm))
		check(b.attrs, "attrs:", AnomalyNewAttrs, attrSetKey(attrs))
		if f, ok := b.observeRate(now, learning); ok {
			out = append(out, f)
		}
	}
	e.mu.Unlock()
	for _, f := range out {
		e.anomaly(profile, ip, connID, f.reason, f.observed, f.baseline, now)
	}
}

// attrSetKey is the order-independent, lower-cased key of a requested
// attribute set ("" for none).
func attrSetKey(attrs []string) string {
	if len(attrs) == 0 {
		return ""
	}
	cp := make([]string, len(attrs))
	for i, a := range attrs {
		cp[i] = strings.ToLower(a)
	}
	sort.Strings(cp)
	return strings.Join(cp, ",")
}

// observeRate counts one search in the current second against the learned
// p95 (rps_spike at most once a minute). The engine lock is held.
func (b *baseline) observeRate(now time.Time, learning bool) (baselineFinding, bool) {
	sec := now.Truncate(time.Second)
	if !sec.Equal(b.second) {
		if learning && !b.second.IsZero() {
			b.rates = append(b.rates, b.perSecond)
			if len(b.rates) > 3600 {
				b.rates = b.rates[len(b.rates)-3600:]
			}
		}
		b.second, b.perSecond = sec, 0
	}
	b.perSecond++
	if learning || len(b.rates) == 0 || now.Sub(b.lastSpike) < time.Minute {
		return baselineFinding{}, false
	}
	p95 := percentile(b.rates, 95)
	if b.perSecond <= max(2*p95, 10) {
		return baselineFinding{}, false
	}
	b.lastSpike = now
	return baselineFinding{AnomalyRPSSpike, strconv.Itoa(b.perSecond), p95}, true
}

func (e *Engine) anomaly(profile, ip, connID, reason, observed string, baseline int, now time.Time) {
	observed = clip(observed, maxObserved)
	e.ev.Emit(events.Event{Event: events.Anomaly, Level: events.LevelMedium, Profile: profile, ConnID: connID, ClientIP: ip, Reason: reason,
		Data: map[string]any{"reason": reason, "observed": observed, "baseline": baseline}})
	e.log.Warn("anomaly", "reason", reason, "observed", observed, "ip", ip, "profile", profile)
	e.score(keyIP(ip), weightAnomaly, now)
}

// clip cuts v to at most n bytes, on the boundary of a letter, and marks it.
func clip(v string, n int) string {
	if len(v) <= n {
		return v
	}
	const mark = "…"
	n -= len(mark)
	for n > 0 && !utf8.RuneStart(v[n]) {
		n--
	}
	return v[:n] + mark
}

func percentile(vals []int, p int) int {
	cp := append([]int(nil), vals...)
	sort.Ints(cp)
	idx := (len(cp)*p+99)/100 - 1 // nearest rank
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	if idx < 0 {
		return 0
	}
	return cp[idx]
}
