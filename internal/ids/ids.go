// Package ids detects attack patterns from what the proxy observes (SPEC
// §3.4 [ids]): password spray, credential stuffing, slow brute force and
// account enumeration on binds; reconnaissance signatures on searches; a
// learned baseline with anomaly reports; client fingerprints; client
// addresses masked by a NAT or container network. Detections
// become attack_start/attack_summary/attack_end, recon and anomaly events,
// and feed the indicator scores served by /v1/indicators.
package ids

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/ldapfilter"
	"aldap/internal/metrics"
)

// Attack kinds (SPEC §6 attack_start.kind).
const (
	KindSpray       = "spray"
	KindStuffing    = "stuffing"
	KindSlowBrute   = "slow_brute"
	KindEnumeration = "enumeration"
)

// Recon signatures (SPEC §3.4 recon).
const (
	SigRootDump    = "root_dump"
	SigSDDump      = "sd_dump"
	SigSIDHistory  = "sid_history"
	SigTrusts      = "trusts"
	SigMSDS        = "msds_attrs"
	SigAdminCount  = "admin_count"
	SigSPNSweep    = "spn_sweep"
	SigBaseOutside = "base_outside"
)

// Anomaly reasons (SPEC §6 anomaly.reason).
const (
	AnomalyNewIP       = "new_ip"
	AnomalyNewFilter   = "new_filter"
	AnomalyNewBase     = "new_base"
	AnomalyNewAttrs    = "new_attrs"
	AnomalyRPSSpike    = "rps_spike"
	AnomalyFingerprint = "fingerprint"
)

// Attack describes an active attack for callbacks and summaries.
type Attack struct {
	ID         string
	Kind       string
	Level      string
	IPs        []string
	Accounts   int
	Failures   int
	RatePerMin float64
	FirstSeen  time.Time
	LastSeen   time.Time
}

// Options tune an Engine.
type Options struct {
	Events events.Sink
	Logger *slog.Logger
	Now    func() time.Time
	// OnAttack is called after attack_start (lockdown auto, tarpit marking).
	OnAttack func(Attack)
	// OnAttackEnd is called after attack_end.
	OnAttackEnd func(Attack)
	// MaxSources bounds the per-IP tables (default 100000).
	MaxSources int
	// Metrics publishes attack_active (nil = none).
	Metrics *metrics.Metrics
}

// BindObs is one bind outcome.
type BindObs struct {
	Profile, IP, ConnID, Account string
	// KnownSource marks an address that cannot be masking clients (see
	// SearchObs); the masked-address detector does not count it.
	KnownSource bool
	// PwHash is the salted hash of the presented password (never the password).
	PwHash string
	OK     bool
	Reason string
	// Blocked marks a bind refused because its address is locked.
	Blocked bool
}

// SearchObs is one client search.
type SearchObs struct {
	Profile, IP, ConnID, Account string
	// KnownSource marks an address that cannot be masking clients: the
	// client's own (socket activation, trusted PROXY protocol header) or a
	// service source of the profile's ratelimit.allow_cidrs. The
	// masked-address detector does not count it; every other detector does.
	KnownSource             bool
	Base, Scope, FilterNorm string
	Filter                  *ldapfilter.Filter
	Attrs                   []string
	// BaseKind classifies the base: rootdse, subschema, virtual, users,
	// groups, user, group or outside.
	BaseKind string
}

// attempt is one bind attempt seen from a source.
type attempt struct {
	t       time.Time
	account string
	// pwHash is the hash of a refused password only. pwTag are its first bits
	// (tagOf), of a right password too: enough to tell that it was tried on
	// another account, and shared by too many passwords to tell this one.
	pwHash string
	pwTag  uint16
	tagged bool // pwTag is set
	ok     bool
}

// source is the recent history of one client IP.
type source struct {
	attempts  []attempt
	streak    map[string]time.Time // distinct accounts since the last success, and when each was tried last
	lastRecon map[string]time.Time
	lastSeen  time.Time
	// spared is when the source, one of an active attack, gave its history up
	// for the room of the others (makeRoom).
	spared time.Time
}

// size is how much of Engine.kept the source takes.
func (s *source) size() int { return len(s.attempts) + len(s.streak) }

// Bounds of the history.
const (
	maxAttempts = 10000 // attempts, and names of the streak, of one source
	maxKept     = 60000 // attempts and names of all sources together
	// maxAttacking is how much of maxKept the sources of the active attacks
	// keep when there is no room: the rest is for the others.
	maxAttacking = maxKept / 4
	maxName      = 256 // bytes of an account name kept as it is
	// maxAttackIPs is how many addresses an attack names.
	maxAttackIPs = 10000
	sweepEvery   = time.Minute
	// evidence is how many times what a detector needs stays of a source
	// when the history is cut short.
	evidence = 3
)

type attack struct {
	Attack
	ips         map[string]bool
	accounts    map[string]bool
	lastSummary time.Time
}

// Engine is the detector state of the process.
type Engine struct {
	o   Options
	ev  events.Sink
	log *slog.Logger
	now func() time.Time

	mu        sync.Mutex
	cfg       config.Intrusion
	sources   map[string]*source
	kept      int // size of all sources
	attacks   map[string]*attack
	baselines map[string]*baseline
	learnTill time.Time
	seq       atomic.Uint64
	lastSweep time.Time // of the sources
	ind       map[string]*indicator
	masked    *maskedTracker
}

// New creates an engine with cfg; learning starts now.
func New(cfg config.Intrusion, o Options) *Engine {
	if o.Events == nil {
		o.Events = events.Discard
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.MaxSources <= 0 {
		o.MaxSources = 100000
	}
	e := &Engine{o: o, ev: o.Events, log: o.Logger, now: o.Now, cfg: cfg, sources: map[string]*source{}, attacks: map[string]*attack{},
		baselines: map[string]*baseline{}, ind: map[string]*indicator{}, masked: newMaskedTracker()}
	e.learnTill = e.now().Add(cfg.Anomaly.LearnFor.D())
	return e
}

// Reconfigure replaces the detector settings (reload); state is kept.
func (e *Engine) Reconfigure(cfg config.Intrusion) {
	e.mu.Lock()
	e.cfg = cfg
	e.mu.Unlock()
}

// Learn restarts baseline learning for d (aldapctl baseline learn).
func (e *Engine) Learn(d time.Duration) {
	e.mu.Lock()
	e.learnTill = e.now().Add(d)
	e.mu.Unlock()
}

// LearningUntil returns the end of the baseline learning and whether the
// baseline is still being learned.
func (e *Engine) LearningUntil() (time.Time, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.learnTill, e.now().Before(e.learnTill)
}

// Learning reports whether the baseline is still being learned.
func (e *Engine) Learning() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.now().Before(e.learnTill)
}

func (e *Engine) src(ip string) *source {
	s := e.sources[ip]
	if s == nil {
		if len(e.sources) >= e.o.MaxSources {
			e.evictSources(nil, 0)
		}
		s = &source{streak: map[string]time.Time{}, lastRecon: map[string]time.Time{}}
		e.sources[ip] = s
	}
	return s
}

// evictSources makes room in the source table. About one percent of the
// sources go at once, and as many as it takes to free the attempts and names
// of size, the least interesting first: fewest recorded attempts, then least
// recently seen. Sources taking part in an active attack are never evicted,
// so an attacker cannot wipe their own history by presenting many fresh
// addresses (IPv6 rotation, PROXY headers); neither is keep. The caller holds
// mu.
func (e *Engine) evictSources(keep *source, size int) {
	type cand struct {
		ip string
		s  *source
	}
	cands := make([]cand, 0, len(e.sources))
	for ip, s := range e.sources {
		if s == keep || e.inActiveAttack(ip) {
			continue
		}
		cands = append(cands, cand{ip, s})
	}
	sort.Slice(cands, func(i, j int) bool {
		a, b := cands[i].s, cands[j].s
		if len(a.attempts) != len(b.attempts) {
			return len(a.attempts) < len(b.attempts)
		}
		return a.lastSeen.Before(b.lastSeen)
	})
	n := max(len(e.sources)/100, 1)
	for i, c := range cands {
		if i >= n && size <= 0 {
			return
		}
		size -= c.s.size()
		e.kept -= c.s.size()
		delete(e.sources, c.ip)
	}
}

// needed is how many attempts, one after another, every detector fires at.
func needed(cfg config.Intrusion) int {
	return max(cfg.Spray.MinAccounts, cfg.Stuffing.MinPairs, cfg.Stuffing.MinFailures, cfg.SlowBrute.MinFailures, cfg.Enumeration.MinAccounts, 1)
}

// enough is how many of the last attempts of a source every detector can do
// with, those between them that tell nothing included.
func enough(cfg config.Intrusion) int { return evidence * needed(cfg) }

// makeRoom keeps the history of all sources within maxKept. The longest
// histories give up their oldest part first, down to what the detectors can
// do with. Then the sources of the active attacks give theirs up, but for
// their share: the attack names their addresses, and what they filled would
// take the evidence of every other source. The rest keeps what the detectors
// need, and last of all sources go (evictSources). The source of the present
// bind, now, always keeps its own. A quarter of the room is free afterwards,
// so it runs seldom. The caller holds mu.
func (e *Engine) makeRoom(now *source, at time.Time) {
	if e.kept <= maxKept {
		return
	}
	const goal = maxKept * 3 / 4
	least := enough(e.cfg)
	for most := maxAttempts / 2; e.kept > goal && most > least; most /= 2 {
		e.cut(max(most, least))
	}
	e.cut(least)
	if e.kept > goal {
		e.spareAttacks(now, at)
	}
	if e.kept > goal {
		e.cut(needed(e.cfg))
	}
	if e.kept > goal {
		e.evictSources(now, e.kept-goal)
	}
}

// spareAttacks takes the history of sources of the active attacks, the least
// recently seen first, until those keep no more than maxAttacking; the source
// keep stays as it is. The caller holds mu.
func (e *Engine) spareAttacks(keep *source, at time.Time) {
	var list []*source
	size := 0
	for ip, s := range e.sources {
		if s != keep && s.size() > 0 && e.inActiveAttack(ip) {
			list = append(list, s)
			size += s.size()
		}
	}
	if size <= maxAttacking {
		return
	}
	slices.SortFunc(list, func(a, b *source) int { return a.lastSeen.Compare(b.lastSeen) })
	for _, s := range list {
		if size <= maxAttacking {
			return
		}
		size -= s.size()
		e.kept -= s.size()
		s.attempts, s.streak, s.spared = nil, map[string]time.Time{}, at
	}
}

// goesOn keeps the attacks of a source going whose history went to make room:
// its refused binds would do that with the history, as long as a detector
// looks back. The caller holds mu.
func (e *Engine) goesOn(ip string, s *source, now time.Time) {
	if s.spared.IsZero() || now.Sub(s.spared) >= maxWindow(e.cfg) {
		return
	}
	for _, a := range e.attacks {
		if a.ips[ip] {
			a.LastSeen = now
		}
	}
}

// cut leaves the last n attempts and names of every source.
func (e *Engine) cut(n int) {
	for _, s := range e.sources {
		was := s.size()
		s.cut(n)
		e.kept += s.size() - was
	}
}

func (s *source) cut(n int) {
	if len(s.attempts) > n {
		s.attempts = slices.Clone(s.attempts[len(s.attempts)-n:])
	}
	if len(s.streak) <= n {
		return
	}
	names := slices.SortedFunc(maps.Keys(s.streak), func(a, b string) int { return s.streak[b].Compare(s.streak[a]) })
	streak := make(map[string]time.Time, n)
	for _, name := range names[:n] {
		streak[name] = s.streak[name]
	}
	s.streak = streak
}

// inActiveAttack reports whether ip is one of the sources of an active
// attack; the caller holds mu.
func (e *Engine) inActiveAttack(ip string) bool {
	for _, a := range e.attacks {
		if a.ips[ip] {
			return true
		}
	}
	return false
}

// Bind feeds one bind outcome to the detectors.
func (e *Engine) Bind(o BindObs) {
	now := e.now()
	if o.IP == "" {
		return
	}
	e.mu.Lock()
	cfg := e.cfg
	s := e.src(o.IP)
	s.lastSeen = now
	was := s.size()
	acct := accountKey(o.Account)
	a := attempt{t: now, account: acct, pwHash: o.PwHash, pwTag: tagOf(o.PwHash), tagged: o.PwHash != "", ok: o.OK}
	if a.ok {
		a.pwHash = ""
	}
	s.attempts = append(s.attempts, a)
	s.prune(now, maxWindow(cfg))
	if o.OK {
		s.streak = map[string]time.Time{}
	} else if _, known := s.streak[acct]; acct != "" && (known || len(s.streak) < max(maxAttempts, cfg.Enumeration.MinAccounts)) {
		s.streak[acct] = now
	}
	if o.Blocked { // its history does not grow beyond what the detectors need
		s.cut(enough(cfg))
	}
	e.kept += s.size() - was
	e.makeRoom(s, now)
	var hits []detection
	if !o.OK {
		hits = s.detect(cfg, now)
		e.goesOn(o.IP, s, now)
	}
	e.mu.Unlock()
	e.masked.observe(cfg.ClientIPMasked, o.IP, acct, o.KnownSource, now)
	for _, h := range hits {
		e.record(h, o.IP, o.Profile, now)
	}
	e.baselineObserve(o.Profile, o.IP, o.ConnID, "", "", nil, now, true)
	if !o.OK {
		e.score(keyIP(o.IP), weightBindFail, now)
		if acct != "" {
			e.score(keyAccount(acct), weightBindFail, now)
		}
	}
}

// accountKey is an account name as the detectors keep it: in lower case, and
// of a bounded length whatever a client sent. A longer name stays apart from
// others by its digest.
func accountKey(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if len(name) <= maxName {
		return name
	}
	return clip(name, maxName-33) + "#" + hex.EncodeToString([]byte(digest(name)))
}

// tagOf is attempt.pwTag of a hash.
func tagOf(pwHash string) uint16 {
	sum := sha256.Sum256([]byte(pwHash))
	return binary.BigEndian.Uint16(sum[:])
}

func maxWindow(cfg config.Intrusion) time.Duration {
	w := cfg.Spray.Window.D()
	for _, d := range []time.Duration{cfg.Stuffing.Window.D(), cfg.SlowBrute.Window.D(), 10 * time.Minute} {
		if d > w {
			w = d
		}
	}
	return w
}

func (s *source) prune(now time.Time, span time.Duration) {
	cut := now.Add(-span)
	i := 0
	for i < len(s.attempts) && s.attempts[i].t.Before(cut) {
		i++
	}
	if i > 0 {
		s.attempts = append(s.attempts[:0], s.attempts[i:]...)
	}
	// Bound the history of a single source as well.
	if len(s.attempts) > maxAttempts {
		s.attempts = append(s.attempts[:0], s.attempts[len(s.attempts)-maxAttempts:]...)
	}
	if cap(s.attempts) > 1024 && cap(s.attempts) > 4*len(s.attempts) { // give the room back
		s.attempts = slices.Clone(s.attempts)
	}
}

// sweep forgets what no detector looks at any more, also of the sources that
// send nothing now: attempts and names older than the longest window, hashes
// of passwords older than the windows that compare them, and sources with
// nothing left. It runs once in sweepEvery; the caller holds mu.
func (e *Engine) sweep(now time.Time) {
	if now.Sub(e.lastSweep) < sweepEvery {
		return
	}
	e.lastSweep = now
	span := maxWindow(e.cfg)
	names, hashes := now.Add(-span), now.Add(-max(e.cfg.Spray.Window.D(), e.cfg.Stuffing.Window.D()))
	for ip, s := range e.sources {
		was := s.size()
		s.prune(now, span)
		for i := range s.attempts {
			if !s.attempts[i].t.Before(hashes) {
				break
			}
			s.attempts[i].pwHash, s.attempts[i].pwTag, s.attempts[i].tagged = "", 0, false
		}
		maps.DeleteFunc(s.streak, func(_ string, at time.Time) bool { return at.Before(names) })
		maps.DeleteFunc(s.lastRecon, func(_ string, at time.Time) bool { return now.Sub(at) >= reconRepeat })
		e.kept += s.size() - was
		if len(s.attempts)+len(s.streak)+len(s.lastRecon) == 0 && !e.inActiveAttack(ip) {
			delete(e.sources, ip)
		}
	}
}

// detection is one detector firing for a source.
type detection struct {
	kind     string
	accounts int
	failures int
	span     time.Duration
}

// detect runs the bind detectors over the source history.
func (s *source) detect(cfg config.Intrusion, now time.Time) []detection {
	var out []detection
	if cfg.Spray.Enabled {
		if d, ok := s.spray(cfg.Spray, now); ok {
			out = append(out, d)
		}
	}
	if cfg.Stuffing.Enabled {
		if d, ok := s.stuffing(cfg.Stuffing, now); ok {
			out = append(out, d)
		}
	}
	if cfg.SlowBrute.Enabled {
		if d, ok := s.slowBrute(cfg.SlowBrute, now); ok {
			out = append(out, d)
		}
	}
	if cfg.Enumeration.Enabled && cfg.Enumeration.MinAccounts > 0 && len(s.streak) >= cfg.Enumeration.MinAccounts {
		out = append(out, detection{kind: KindEnumeration, accounts: len(s.streak), failures: len(s.streak)})
	}
	return out
}

func (s *source) within(now time.Time, w time.Duration) []attempt {
	cut := now.Add(-w)
	i := 0
	for i < len(s.attempts) && s.attempts[i].t.Before(cut) {
		i++
	}
	return s.attempts[i:]
}

// spray: one password (hash) tried against min_accounts distinct accounts,
// those it opened too.
func (s *source) spray(c config.Spray, now time.Time) (detection, bool) {
	byHash := map[string]map[string]bool{}
	tags := map[uint16][]string{} // of a refused password → its hashes
	var opened []attempt
	all := map[string]bool{}
	failures := 0
	for _, a := range s.within(now, c.Window.D()) {
		if a.account == "" {
			continue
		}
		if !a.ok {
			failures++
		}
		all[a.account] = true
		if a.ok && a.tagged {
			opened = append(opened, a)
		}
		if a.pwHash == "" {
			continue
		}
		m := byHash[a.pwHash]
		if m == nil {
			m = map[string]bool{}
			byHash[a.pwHash] = m
			tags[a.pwTag] = append(tags[a.pwTag], a.pwHash)
		}
		m[a.account] = true
	}
	for _, a := range opened {
		for _, hash := range tags[a.pwTag] {
			byHash[hash][a.account] = true
		}
	}
	best := 0
	for _, m := range byHash {
		if len(m) > best {
			best = len(m)
		}
	}
	n := best
	if !c.SamePasswordHash {
		n = len(all)
	}
	if c.MinAccounts <= 0 || n < c.MinAccounts {
		return detection{}, false
	}
	return detection{kind: KindSpray, accounts: n, failures: failures, span: c.Window.D()}, true
}

// stuffing: min_pairs distinct (account, password) pairs with mostly
// distinct passwords (a leaked credential list, not a spray). The pairs that
// opened an account are pairs of the list too, but only among enough refused
// ones: min_failures of them and min_failure_percent of all. The people of an
// application server sign in from one address with a password each, and a few
// of them mistype it.
func (s *source) stuffing(c config.Stuffing, now time.Time) (detection, bool) {
	type pair struct {
		account string
		pwTag   uint16
	}
	pairs := map[pair]bool{} // → refused: it never opened the account
	passwords := map[uint16]bool{}
	accounts := map[string]bool{}
	failures := 0
	for _, a := range s.within(now, c.Window.D()) {
		if a.account == "" || !a.tagged {
			continue
		}
		if !a.ok {
			failures++
		}
		p := pair{a.account, a.pwTag}
		refused, known := pairs[p]
		pairs[p] = !a.ok && (refused || !known)
		passwords[a.pwTag] = true
		accounts[a.account] = true
	}
	if c.MinPairs <= 0 || len(pairs) < c.MinPairs || len(passwords) < (c.MinPairs+1)/2 {
		return detection{}, false
	}
	refused := 0
	for _, r := range pairs {
		if r {
			refused++
		}
	}
	if refused < c.MinFailures || refused*100 < c.MinFailurePercent*len(pairs) {
		return detection{}, false
	}
	return detection{kind: KindStuffing, accounts: len(accounts), failures: failures, span: c.Window.D()}, true
}

// slowBrute: min_failures within the window at a rate at or below
// max_rate_per_min.
func (s *source) slowBrute(c config.SlowBrute, now time.Time) (detection, bool) {
	var first time.Time
	failures := 0
	accounts := map[string]bool{}
	for _, a := range s.within(now, c.Window.D()) {
		if a.ok {
			continue
		}
		if first.IsZero() {
			first = a.t
		}
		failures++
		accounts[a.account] = true
	}
	if c.MinFailures <= 0 || failures < c.MinFailures {
		return detection{}, false
	}
	span := now.Sub(first)
	minutes := math.Max(span.Minutes(), 1)
	if float64(failures)/minutes > float64(c.MaxRatePerMin) {
		return detection{}, false
	}
	return detection{kind: KindSlowBrute, accounts: len(accounts), failures: failures, span: span}, true
}

// record updates or starts the attack of the detection's kind.
func (e *Engine) record(d detection, ip, profile string, now time.Time) {
	e.mu.Lock()
	a := e.attacks[d.kind]
	started := false
	if a == nil {
		started = true
		a = &attack{Attack: Attack{ID: fmt.Sprintf("%s-%d-%d", d.kind, now.Unix(), e.seq.Add(1)), Kind: d.kind, FirstSeen: now}, ips: map[string]bool{}, accounts: map[string]bool{}, lastSummary: now}
		e.attacks[d.kind] = a
	}
	if len(a.ips) < maxAttackIPs {
		a.ips[ip] = true
	}
	a.LastSeen = now
	if d.accounts > a.Accounts {
		a.Accounts = d.accounts
	}
	if d.failures > a.Failures {
		a.Failures = d.failures
	}
	span := a.LastSeen.Sub(a.FirstSeen)
	if d.span > span {
		span = d.span
	}
	a.RatePerMin = float64(a.Failures) / math.Max(span.Minutes(), 1)
	a.Level = e.level(d, a)
	level := a.Level
	var snap Attack
	if started { // it copies and sorts every address of the attack
		snap = a.snapshot()
	}
	e.mu.Unlock()
	e.score(keyIP(ip), weightAttack(level), now)
	if !started {
		return
	}
	e.o.Metrics.SetAttack(snap.Kind, true)
	e.emitAttack(events.AttackStart, snap, profile)
	e.log.Warn("attack detected", "kind", snap.Kind, "attack_id", snap.ID, "level", snap.Level, "ip", ip, "accounts", snap.Accounts, "failures", snap.Failures)
	if e.o.OnAttack != nil {
		e.o.OnAttack(snap)
	}
}

// level grades an attack: high when it is broad or fast, medium otherwise.
func (e *Engine) level(d detection, a *attack) string {
	threshold := 1
	switch d.kind {
	case KindSpray:
		threshold = e.cfg.Spray.MinAccounts
	case KindStuffing:
		threshold = e.cfg.Stuffing.MinPairs
	case KindSlowBrute:
		threshold = e.cfg.SlowBrute.MinFailures
	case KindEnumeration:
		threshold = e.cfg.Enumeration.MinAccounts
	}
	if threshold <= 0 {
		threshold = 1
	}
	if len(a.ips) >= 3 || a.Failures >= 3*threshold || a.Accounts >= 3*threshold || a.RatePerMin >= 60 {
		return events.LevelHigh
	}
	return events.LevelMedium
}

func (a *attack) snapshot() Attack {
	s := a.Attack
	s.IPs = make([]string, 0, len(a.ips))
	for ip := range a.ips {
		s.IPs = append(s.IPs, ip)
	}
	sort.Strings(s.IPs)
	return s
}

func (e *Engine) emitAttack(kind string, a Attack, profile string) {
	e.ev.Emit(events.Event{Event: kind, Level: a.Level, Profile: profile, Data: map[string]any{
		"kind": a.Kind, "attack_id": a.ID, "ips": a.IPs, "accounts_count": a.Accounts, "failures": a.Failures,
		"rate_per_min": math.Round(a.RatePerMin*100) / 100, "first_seen": a.FirstSeen.UTC().Format(time.RFC3339Nano), "last_seen": a.LastSeen.UTC().Format(time.RFC3339Nano)}})
}

// Attacks lists the active attacks.
func (e *Engine) Attacks() []Attack {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]Attack, 0, len(e.attacks))
	for _, a := range e.attacks {
		out = append(out, a.snapshot())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Kind < out[j].Kind })
	return out
}

// Tick emits attack_summary every summary_interval and attack_end after
// quiet_period without detections. Call it periodically (Run does).
func (e *Engine) Tick() {
	now := e.now()
	e.mu.Lock()
	cfg := e.cfg
	var ended, summaries []Attack
	for kind, a := range e.attacks {
		switch {
		case now.Sub(a.LastSeen) >= cfg.QuietPeriod.D():
			ended = append(ended, a.snapshot())
			delete(e.attacks, kind)
			for ip := range a.ips {
				if s := e.sources[ip]; s != nil {
					e.kept -= s.size()
					s.attempts = nil
					s.streak = map[string]time.Time{}
				}
			}
		case now.Sub(a.lastSummary) >= cfg.SummaryInterval.D():
			a.lastSummary = now
			summaries = append(summaries, a.snapshot())
		}
	}
	e.sweep(now)
	e.mu.Unlock()
	e.checkMasked(cfg.ClientIPMasked, now)
	for _, a := range summaries {
		e.emitAttack(events.AttackSummary, a, "")
	}
	for _, a := range ended {
		e.o.Metrics.SetAttack(a.Kind, false)
		e.emitAttack(events.AttackEnd, a, "")
		e.log.Info("attack ended", "kind", a.Kind, "attack_id", a.ID)
		if e.o.OnAttackEnd != nil {
			e.o.OnAttackEnd(a)
		}
	}
}

// Run calls Tick every interval until ctx ends.
func (e *Engine) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			e.Tick()
		}
	}
}
