package vdir

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/ids"
	"aldap/internal/ldapfilter"
	"aldap/internal/listener"
	"aldap/internal/metrics"
	"aldap/internal/profile"
	"aldap/internal/ratelimit"
	"aldap/internal/upstream"
)

// Searcher is the part of *upstream.Upstream the directory uses; *Mock
// implements it for mode = mock.
type Searcher interface {
	Name() string
	Search(ctx context.Context, req upstream.SearchRequest) (*upstream.Result, error)
	UserBind(ctx context.Context, name, password string) error
}

// SearchSource answers upstream searches: the ttl cache in front of the
// upstream (cache.mode = ttl).
type SearchSource interface {
	Search(ctx context.Context, req upstream.SearchRequest) (*upstream.Result, error)
}

// ReplicaSource holds the synced copy of the profile (cache.mode =
// replica, *cache.Replica); data is what SyncReplica returned.
type ReplicaSource interface {
	Current() (data any, at time.Time, ok bool)
}

// Options tune a Directory.
type Options struct {
	Logger *slog.Logger
	Events events.Sink
	// Version is reported as vendorVersion in the root DSE.
	Version string
	// StartTLS advertises the StartTLS extension in the root DSE.
	StartTLS bool
	// MaxPagingStates bounds the paged-results cursors kept per connection (0 = 8).
	MaxPagingStates int
	// Guard is the rate limiter (nil = no limits and no locks).
	Guard Guard
	// Observer feeds the intrusion detectors (nil = none).
	Observer Observer
	// HoneytokenLock is the IP lock applied on a honeytoken hit (0 = 24h).
	HoneytokenLock time.Duration
	Now            func() time.Time
	// Sleep performs the delays the guard asks for (nil = time.Sleep with ctx).
	Sleep func(context.Context, time.Duration)
	// Metrics receives counters and histograms (nil = none).
	Metrics *metrics.Metrics
	// Cache answers the searches in place of the upstream (cache.mode =
	// ttl). Binds never use it.
	Cache SearchSource
	// Replica serves every search from memory (cache.mode = replica);
	// binds still go to the upstream.
	Replica ReplicaSource
	// Taps observe every client search that ran the pipeline (record,
	// shadow); they are called after the entries were written.
	Taps []Tap
	// Blocks holds the ALDAP blocks (SPEC §17.4); nil without [store].
	Blocks Blocks
	// Store reports the state of the store for auth = "local" profiles;
	// nil without [store].
	Store StoreState
	// Access applies the access state of the directory copy to binds and
	// keeps the service fields with the copy (SPEC §17.1, §17.2);
	// server.mode = vault, and in proxy a profile that checks 2FA codes
	// (SPEC §35.1); nil otherwise.
	Access *AccessOptions
	// Local checks the own passwords of an auth = "local" profile (SPEC
	// §18); nil otherwise.
	Local *LocalOptions
	// Codes checks the 2FA codes of an auth = "upstream" profile with
	// second_factor = "totp" before the directory sees the password (SPEC
	// §35.2), and of an auth = "local" one that takes the password of the
	// directory with a code in its transition period (SPEC §35.7); nil
	// otherwise.
	Codes AccountCodes
	// Approvals asks people to confirm sign-ins (SPEC §36); nil in a
	// profile that asks nobody.
	Approvals *ApprovalOptions
	// Service reports whether the directory refuses the service account
	// of the upstream of the profile (SPEC §32.4); nil without an upstream.
	Service ServiceState
	// UseCopy lets an auth = "local" profile work from its copy while the
	// directory refuses the service account (on_service_refusal =
	// "use_copy"); otherwise binds of people and searches answer
	// unavailable.
	UseCopy bool
	// ClientBinds records the binds of the technical login of the profile
	// (client_bind, SPEC §32.9); nil: not recorded.
	ClientBinds ClientBindLog
	// Closed: the application gets no data of people, for its settings do
	// not say where it keeps them (SPEC §47.5). Binds and searches answer
	// as for a person without access to it, and the directory is not asked.
	Closed bool
	// Refusals counts the binds and searches refused for Closed; nil: not
	// counted.
	Refusals func()
	// RequestTime is how long the upstream takes to answer one request of a
	// bind, as measured of late: every refusal is answered as if it had
	// made all the requests a refusal may take (usualTime), and a closed
	// application waits in place of those it does not make. Nil: not known.
	RequestTime func() time.Duration
	// Inactive is the lock for inactivity (SPEC §34); nil outside vault
	// and standalone.
	Inactive Inactivity
	// Keys returns how the records of the accounts of a kind = "generic"
	// upstream are keyed (SPEC §16.1), in every server.mode; nil without
	// [store] or with an Active Directory: by objectGUID or DN.
	Keys func() dirstate.KeyScheme
	// Waits reports that records of the accounts of the upstream are not
	// where Keys looks for them yet: then nobody can be told from an account
	// without records, and every bind that needs them answers unavailable.
	// Nil: while Keys is Moving.
	Waits func() bool
	// Settle completes the keys that Keys read from an entry with what the
	// store knows of the directory (dirstate.Account.LastKey); Noted lists
	// the record keys noted for the entry of an account, under which a lock
	// for inactivity may be while the entry has another DN now. Nil: nothing.
	Settle func(a *dirstate.Account)
	Noted  func(a *dirstate.Account) []string
}

// Inactivity is the lock for inactivity (*inactivity.Tracker): Refusal is
// the reason a bind of the account key in the profile is refused
// (account_inactive, app_inactive; "" for none), Bound marks a successful
// bind of it.
type Inactivity interface {
	// Active reports whether a bind in the profile needs its account: a
	// limit is in force or somebody is locked.
	Active(profile string) bool
	Refusal(key, profile string) string
	// LeftRefusal is Refusal for a key of an earlier key scheme, Unread
	// tells that a lock may be of any account (SPEC §16.1).
	LeftRefusal(key, profile string) string
	Unread(profile string) bool
	Bound(key, profile string) error
}

// ClientBindLog records the binds of the technical login of a profile
// that reached the check of its password, with the address they came from.
// chars are the characters of a right password, 0 of a wrong one.
type ClientBindLog interface {
	ClientBind(profile, ip string, ok bool, chars int, at time.Time)
}

// ServiceState reports a refusal of the service account by the directory
// (*upstream.Upstream).
type ServiceState interface {
	Refused() bool
}

// AccessOptions tune the access state (server.mode = vault).
type AccessOptions struct {
	// RespectLockout is directory.respect_lockout.
	RespectLockout bool
	// Own marks a profile of the own directory (server.mode = standalone,
	// SPEC §25.3): the copy reads the access state from the service
	// attributes of the own directory, and an account without access is
	// left out of every search answer.
	Own bool
	// IncludeDisabled keeps in the copy the accounts that the directory
	// marks as disabled or whose end has passed (profile.<name>.
	// include_disabled, SPEC §32.3); without it the copy neither reads
	// nor keeps them.
	IncludeDisabled bool
	// Lost tells why an account that is not in the copy lost its access,
	// when the core keeps it with traces of activity (SPEC §32.3): by its
	// key or, for a bind name, by the name; dirstate.ReasonDisabled,
	// dirstate.ReasonExpired, or "" (unknown, or out of the selection).
	// Nil: an account outside the copy is unknown.
	Lost func(key, name string) string
}

// Blocks reports ALDAP blocks (internal/dirstate).
type Blocks interface {
	// BlockedAccount matches the account by the keys its entry tells
	// (entryAccount).
	BlockedAccount(a *dirstate.Account) bool
	Any() bool
	// Unread reports a block known by its key alone that may be of any
	// account (SPEC §16.1).
	Unread() bool
}

// StoreState reports whether the store is locked (second key half not
// obtained yet).
type StoreState interface {
	Locked() bool
}

// Tap observes client searches (the recorder and the shadow rules,
// internal/record). Search is called on the connection goroutine after
// the entries were sent and must not block: work belongs on its own
// goroutines. It must treat the TapSearch as read-only.
type Tap interface {
	Search(t TapSearch)
}

// TapSearch is one client search seen by a Tap: the request and the whole
// result before paging (a paged search is reported once, at its first
// page; pages served from the cookie are not reported). Searches refused
// by the rate limiter are not reported.
type TapSearch struct {
	Conn      *listener.Conn
	Base      string
	Scope     listener.Scope
	RawFilter string
	// Filter is nil when RawFilter does not parse.
	Filter    *ldapfilter.Filter
	Attrs     []string
	SizeLimit int
	Result    listener.Result
	Entries   []listener.Entry
	// Local marks an answer that does not depend on the filter or the
	// bases: root DSE, subschema, a base outside the virtual tree.
	Local bool
}

// Directory serves one profile. It implements listener.Handler. up is nil
// for mode = honeypot (no upstream at all).
type Directory struct {
	rules *profile.Rules
	up    Searcher
	// src serves searches: the ttl cache or up; binds use up only.
	src SearchSource
	log *slog.Logger
	ev  events.Sink
	o   Options
	now func() time.Time

	memMu sync.Mutex
	mem   *membership

	// ids caches the canonical identity of presented bind names (rekey).
	idMu sync.Mutex
	ids  map[string]identityEntry

	// fd caches the directory's spelling of the filtered source bases, or
	// fdErr a definitive failure to read it, until fdExp (filteredSources).
	fdMu  sync.Mutex
	fd    []filteredDN
	fdErr error
	fdExp time.Time
}

var _ listener.Handler = (*Directory)(nil)

// New builds the directory of a profile over its upstream (nil for honeypot).
func New(rules *profile.Rules, up Searcher, o Options) *Directory {
	d := &Directory{rules: rules, up: up, log: o.Logger, ev: o.Events, o: o, now: o.Now}
	if d.log == nil {
		d.log = slog.Default()
	}
	d.log = d.log.With("profile", rules.Name)
	if d.ev == nil {
		d.ev = events.Discard
	}
	if d.now == nil {
		d.now = time.Now
	}
	if d.o.MaxPagingStates <= 0 {
		d.o.MaxPagingStates = 8
	}
	if d.o.Guard == nil {
		d.o.Guard = noGuard{}
	}
	if d.o.Sleep == nil {
		d.o.Sleep = sleepCtx
	}
	if d.o.HoneytokenLock <= 0 {
		d.o.HoneytokenLock = 24 * time.Hour
	}
	if rules.Mode == "honeypot" {
		d.up = nil
	}
	if d.o.Closed {
		// Neither a copy of the requests nor a recording asks the directory
		// for an application that gets no data.
		d.o.Taps = nil
	}
	switch {
	case d.up == nil:
		d.o.Cache, d.o.Replica = nil, nil
	case d.o.Replica != nil:
		// Searches are answered from the replica; its sync reads the upstream.
		d.o.Cache, d.src = nil, d.up
	case d.o.Cache != nil:
		d.src = d.o.Cache
	default:
		d.src = d.up
	}
	return d
}

// Rules returns the compiled profile rules.
func (d *Directory) Rules() *profile.Rules { return d.rules }

// sleepCtx waits d or until ctx ends.
func sleepCtx(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

func (d *Directory) upstreamName() string {
	if d.up == nil {
		return ""
	}
	return d.up.Name()
}

// Attributes always fetched from the upstream for internal use.
const (
	attrObjectGUID = "objectGUID"
	attrDN         = "distinguishedName"
)

// ---------------------------------------------------------------- Search

// searchCtx carries one client search through the pipeline.
type searchCtx struct {
	conn   *listener.Conn
	req    *listener.SearchRequest
	start  time.Time
	filter *ldapfilter.Filter
	// leaf is the one user the search is about; empty for another search.
	leaf profile.Leaf
	// by names the administrator who runs a test from the admin console
	// ("" for a search of an application); quiet marks a test run with
	// the permission of the server, which raises no alarm on a trap
	// (SPEC §33.3).
	by    string
	quiet bool
	// post is the part of the filter evaluated on the transformed entries
	// (nil = none); upstream is the client part sent to the directory
	// (attribute names mapped), reqs the requests built from it per
	// source (scoped); reqErr refuses the search.
	post     *ldapfilter.Filter
	upstream *ldapfilter.Filter
	reqs     []upReq
	reqErr   error
	// want are the requested client attributes (lower-case); all means "*" or none.
	want    map[string]bool
	all     bool
	denied  []string
	terms   []string
	queries int
	server  string
	trap    string // honeytoken account targeted, "" when none
	kind    profile.BaseKind
	known   bool // kind is set (first page of a search)
	// hits counts upstream requests answered by the ttl cache; stale is
	// the age of the oldest stale result served (0 = none); replica marks
	// a search answered from the replica.
	hits    int
	stale   time.Duration
	replica bool
	// truncated marks a post-filtered search whose candidate set from the
	// upstream was cut at the size limit: the answer may be incomplete.
	truncated bool
}

// Search answers a client search (SPEC §4.2). A paged request with a
// cookie is served from the result kept on the connection; everything else
// runs the pipeline.
func (d *Directory) Search(ctx context.Context, c *listener.Conn, req *listener.SearchRequest, w listener.EntryWriter) listener.Result {
	sc := &searchCtx{conn: c, req: req, start: d.now()}
	if res, ok := d.searchGate(ctx, sc); !ok {
		return res
	}
	var paging *ldap.ControlPaging
	for _, ctl := range req.Controls {
		if p, ok := ctl.(*ldap.ControlPaging); ok {
			paging = p
		}
	}
	var res listener.Result
	var entries []listener.Entry
	var tap *TapSearch
	switch {
	case paging != nil && len(paging.Cookie) > 0 && !d.o.Closed:
		if f, err := ldapfilter.Parse(req.Filter); err == nil {
			sc.filter = f // for the event only; the stored result is served as is
		}
		res, entries = d.nextPage(c, sc, paging)
	default:
		res, entries = d.search(ctx, sc)
		if len(d.o.Taps) > 0 {
			tap = &TapSearch{Conn: c, Base: req.Base, Scope: req.Scope, RawFilter: req.Filter, Filter: sc.filter, Attrs: req.Attrs,
				SizeLimit: req.SizeLimit, Result: res, Entries: entries, Local: sc.kind == profile.BaseRootDSE || sc.kind == profile.BaseSubschema || sc.kind == profile.BaseOutside}
		}
		if paging != nil && (res.Code == ldap.LDAPResultSuccess || res.Code == ldap.LDAPResultSizeLimitExceeded) {
			res, entries = d.firstPage(c, sc, res, entries, paging)
		}
	}
	for _, e := range entries {
		if err := w.Entry(e); err != nil {
			d.log.Debug("entry write failed", "conn_id", c.ID(), "err", err)
			res = listener.Result{Code: ldap.LDAPResultOther}
			break
		}
	}
	d.emitSearch(sc, res, len(entries))
	d.observeSearch(sc)
	if tap != nil {
		for _, t := range d.o.Taps {
			t.Search(*tap)
		}
	}
	return res
}

// searchGate applies the rate limiter before any work: a refused search
// is answered with the guard's code and reported as rate_limited; a
// tarpitted one waits first.
func (d *Directory) searchGate(ctx context.Context, sc *searchCtx) (listener.Result, bool) {
	return d.gate(ctx, sc.conn, "search", d.o.Guard.PreSearch(sc.conn.ClientIP(), sc.conn.Bound().Name))
}

// BindAccount is the account a bind name of the profile names (SPEC §4.3):
// a DN under the virtual base names the user with its RDN.
func (d *Directory) BindAccount(name string) string { return d.rules.NormalizeBindName(name).Account }

// Refused implements listener.Refuser: a bind or a search the listener
// refuses for a critical control counts towards the limits of the address.
func (d *Directory) Refused(ctx context.Context, c *listener.Conn, op string) (listener.Result, bool) {
	ip := c.ClientIP()
	if op != "bind" {
		return d.gate(ctx, c, op, d.o.Guard.PreSearch(ip, c.Bound().Name))
	}
	v := d.o.Guard.PreBind(ip, "", "")
	if v.Allowed {
		d.o.Guard.Release(ip, "", "") // no password is checked
	}
	return d.gate(ctx, c, op, v)
}

// gate applies the verdict of the rate limiter to op of the connection.
func (d *Directory) gate(ctx context.Context, c *listener.Conn, op string, v ratelimit.Verdict) (listener.Result, bool) {
	if v.Done != nil {
		defer v.Done()
	}
	if v.Wait > 0 {
		d.o.Sleep(ctx, v.Wait)
	}
	if v.Allowed {
		return listener.Result{}, true
	}
	ev := c.Event(events.RateLimited, events.LevelLow)
	ev.Reason = v.Reason
	ev.Data = map[string]any{"target": "ip", "key": c.ClientIP(), "op": op, "reason": v.Reason}
	d.ev.Emit(ev)
	d.log.Info(op+" refused", "conn_id", c.ID(), "client_ip", c.ClientIP(), "reason", v.Reason)
	return listener.Result{Code: v.Code}, false
}

// observeSearch hands the first page of a search to the detectors.
func (d *Directory) observeSearch(sc *searchCtx) {
	if d.o.Observer == nil || !sc.known {
		return
	}
	if (sc.kind == profile.BaseRootDSE || sc.kind == profile.BaseSubschema) && sc.req.Scope == listener.ScopeBase {
		return
	}
	c := sc.conn
	d.o.Observer.Search(ids.SearchObs{Profile: d.rules.Name, IP: c.ClientIP(), ConnID: c.ID(), Account: c.Bound().Name, KnownSource: d.knownSource(c),
		Base: sc.req.Base, Scope: sc.req.Scope.String(), FilterNorm: redactFilter(sc.filter), Filter: sc.filter, Attrs: sc.req.Attrs, BaseKind: baseKindName(sc.kind)})
}

// knownSource reports a client address that cannot be a masking proxy or
// container gateway: the client's own (socket activation, trusted PROXY
// header) or a service source in the profile's ratelimit.allow_cidrs, such
// as an application server binding for many users.
func (d *Directory) knownSource(c *listener.Conn) bool {
	return c.DirectSource() || d.o.Guard.Exempt(c.ClientIP())
}

// baseKindName names a base kind for the detectors.
func baseKindName(k profile.BaseKind) string {
	switch k {
	case profile.BaseRootDSE:
		return "rootdse"
	case profile.BaseSubschema:
		return "subschema"
	case profile.BaseVirtual:
		return "virtual"
	case profile.BaseUsers:
		return "users"
	case profile.BaseGroups:
		return "groups"
	case profile.BaseUser:
		return "user"
	case profile.BaseGroup:
		return "group"
	case profile.BaseOutside:
	}
	return "outside"
}

// search runs the pipeline up to the merged, transformed, size-limited
// result (before paging).
func (d *Directory) search(ctx context.Context, sc *searchCtx) (listener.Result, []listener.Entry) {
	req := sc.req
	f, err := ldapfilter.ParseWithLimits(req.Filter, ldapfilter.Limits{MaxDepth: d.rules.Limits.MaxFilterDepth, MaxLen: d.rules.Limits.MaxFilterLen})
	if err != nil {
		if errors.Is(err, ldapfilter.ErrTooDeep) || errors.Is(err, ldapfilter.ErrTooLong) {
			return listener.Result{Code: ldap.LDAPResultAdminLimitExceeded, Diagnostic: "filter too complex"}, nil
		}
		return listener.Result{Code: ldap.LDAPResultProtocolError, Diagnostic: "invalid filter"}, nil
	}
	sc.filter = f
	sc.want, sc.all, sc.denied = d.requestedAttrs(req.Attrs)
	kind, leaf, err := d.rules.ClassifyBase(req.Base)
	sc.kind, sc.known = kind, true
	if err != nil || kind == profile.BaseOutside {
		sc.kind = profile.BaseOutside
		return listener.Result{Code: ldap.LDAPResultNoSuchObject}, nil
	}
	d.detectTrap(sc, kind, leaf.Name)
	if res, ok := d.requireBind(sc, kind); !ok {
		return res, nil
	}
	if d.o.Closed && kind != profile.BaseRootDSE && kind != profile.BaseSubschema {
		return d.closedSearch(sc, kind), nil
	}
	if kind != profile.BaseRootDSE && kind != profile.BaseSubschema && d.serviceRefused() {
		// The directory refuses the service account: nobody reads the
		// directory through this profile (SPEC §32.4).
		d.log.Warn("search refused: the directory refuses the service account", "conn_id", sc.conn.ID())
		return unavailable(), nil
	}
	out, res := d.entriesFor(ctx, sc, kind, leaf)
	if res.Code != ldap.LDAPResultSuccess {
		return res, nil
	}
	if kind == profile.BaseRootDSE || kind == profile.BaseSubschema {
		return listener.Success, out
	}
	return d.sizeLimit(sc, out)
}

// requireBind refuses a search of the virtual tree on a connection that has
// not completed a client or user bind while anonymous_bind is off: an
// anonymous session has no rights (SPEC §4.3, RFC 4513 §5.1), and a
// connection that never bound is anonymous (RFC 4511 §4.2.1). The root DSE
// and the subschema stay readable by everyone (RFC 4512 §5.1); a honeypot
// answers everyone and counts every search (SPEC §4.5).
func (d *Directory) requireBind(sc *searchCtx, kind profile.BaseKind) (listener.Result, bool) {
	if d.rules.AnonymousBind || d.rules.Mode == "honeypot" || kind == profile.BaseRootDSE || kind == profile.BaseSubschema {
		return listener.Result{}, true
	}
	if k := sc.conn.Bound().Kind; k == listener.BindClient || k == listener.BindUser {
		return listener.Result{}, true
	}
	ev := sc.conn.Event(events.OpDenied, events.LevelMedium)
	ev.Data = map[string]any{"op": "search", "reason": "not_bound"}
	d.ev.Emit(ev)
	d.log.Info("search refused: no bind", "conn_id", sc.conn.ID(), "client_ip", sc.conn.ClientIP())
	return listener.Result{Code: ldap.LDAPResultStrongAuthRequired, Diagnostic: "a successful bind is required"}, false
}

// detectTrap raises the honeytoken event for a search that targets a trap
// (SPEC §4.5) and, in honeypot mode, for every search of the virtual tree.
func (d *Directory) detectTrap(sc *searchCtx, kind profile.BaseKind, rdn string) {
	if kind == profile.BaseRootDSE || kind == profile.BaseSubschema {
		return
	}
	if h := d.honeytokenTarget(sc.filter, rdn); h != nil {
		sc.trap = h.Account
	} else if d.rules.Mode == "honeypot" {
		sc.trap = sc.conn.Bound().Name
		if sc.trap == "" {
			sc.trap = "anonymous"
		}
	}
	if sc.trap != "" && !sc.quiet {
		d.honeytokenHit(sc.conn, "search", sc.trap, sc.by)
	}
}

// entriesFor serves the entries of one base kind (SPEC §4.2 step 2).
func (d *Directory) entriesFor(ctx context.Context, sc *searchCtx, kind profile.BaseKind, leaf profile.Leaf) ([]listener.Entry, listener.Result) {
	scope := sc.req.Scope
	switch kind {
	case profile.BaseRootDSE:
		if scope == listener.ScopeBase {
			return d.static(sc, rootDSE(d.rules, d.o.Version, d.o.StartTLS)), listener.Success
		}
	case profile.BaseSubschema:
		if scope == listener.ScopeBase {
			return d.static(sc, subschema(d.rules)), listener.Success
		}
	case profile.BaseVirtual, profile.BaseUsers, profile.BaseGroups:
		return d.containerEntries(ctx, sc, kind)
	case profile.BaseUser:
		if scope != listener.ScopeOne {
			return d.users(ctx, sc, leaf)
		}
	case profile.BaseGroup:
		if scope != listener.ScopeOne {
			return d.groups(ctx, sc, leaf.Name)
		}
	case profile.BaseOutside:
	}
	return nil, listener.Success
}

// containerEntries serves <virtual_base>, ou=users and ou=groups with
// their children according to the scope.
func (d *Directory) containerEntries(ctx context.Context, sc *searchCtx, kind profile.BaseKind) ([]listener.Entry, listener.Result) {
	root := containerEntry(d.rules.VirtualBase, "ALDAP virtual directory")
	users := containerEntry(d.rules.UsersBase, "Users")
	groups := containerEntry(d.rules.GroupsBase, "Virtual groups")
	var out []listener.Entry
	withUsers, withGroups := false, false
	switch {
	case kind == profile.BaseVirtual && sc.req.Scope == listener.ScopeBase:
		out = d.static(sc, root)
	case kind == profile.BaseVirtual && sc.req.Scope == listener.ScopeOne:
		out = d.static(sc, users, groups)
	case kind == profile.BaseVirtual:
		out = d.static(sc, root, users, groups)
		withUsers, withGroups = true, true
	case kind == profile.BaseUsers && sc.req.Scope == listener.ScopeBase:
		out = d.static(sc, users)
	case kind == profile.BaseUsers:
		withUsers = true
	case kind == profile.BaseGroups && sc.req.Scope == listener.ScopeOne:
		withGroups = true
	case kind == profile.BaseGroups && sc.req.Scope == listener.ScopeBase:
		out = d.static(sc, groups)
	default:
		out = d.static(sc, groups)
		withGroups = true
	}
	if withUsers {
		es, res := d.users(ctx, sc, profile.Leaf{})
		if res.Code != ldap.LDAPResultSuccess {
			return nil, res
		}
		out = append(out, es...)
	}
	if withGroups {
		es, res := d.groups(ctx, sc, "")
		if res.Code != ldap.LDAPResultSuccess {
			return nil, res
		}
		out = append(out, es...)
	}
	return out, listener.Success
}

// static filters the locally served entries with the client filter (client
// attribute names, no rewriting) and projects the requested attributes.
func (d *Directory) static(sc *searchCtx, es ...*entry) []listener.Entry {
	var out []listener.Entry
	for _, e := range es {
		if e.matches(sc.filter) {
			out = append(out, e.project(sc.want, sc.all))
		}
	}
	return out
}

// groups serves the virtual groups (one when name is given) that match
// the client filter, evaluated locally (member is DN-compared).
func (d *Directory) groups(ctx context.Context, sc *searchCtx, name string) ([]listener.Entry, listener.Result) {
	if !d.rules.HasGroups() {
		return nil, listener.Success
	}
	m, err := d.membership(ctx)
	if err != nil {
		return nil, d.upstreamError(sc, err)
	}
	if d.o.Replica != nil {
		sc.replica = true
	} else {
		sc.queries++
	}
	var out []listener.Entry
	for _, gd := range m.groups {
		if name != "" && !strings.EqualFold(gd.g.Name, name) {
			continue
		}
		e := d.groupEntry(gd)
		if e.matches(sc.filter) {
			out = append(out, e.project(sc.want, sc.all))
		}
	}
	return out, listener.Success
}

// candidateLimit is the effective size limit of a search: the smaller of
// the client's sizeLimit and limits.max_result_size (0 = none).
func (d *Directory) candidateLimit(sc *searchCtx) int {
	limit := d.rules.Limits.MaxResultSize
	if sc.leaf.ID != "" {
		return limit // one entry is returned, whatever its namesakes are
	}
	if sc.req.SizeLimit > 0 && (limit <= 0 || sc.req.SizeLimit < limit) {
		limit = sc.req.SizeLimit
	}
	return limit
}

// sizeLimit applies the client sizeLimit and limits.max_result_size; a
// post-filtered search whose candidates were cut is incomplete and says so.
func (d *Directory) sizeLimit(sc *searchCtx, out []listener.Entry) (listener.Result, []listener.Entry) {
	limit := d.candidateLimit(sc)
	if limit > 0 && len(out) > limit {
		return listener.Result{Code: ldap.LDAPResultSizeLimitExceeded}, out[:limit]
	}
	if sc.truncated {
		return listener.Result{Code: ldap.LDAPResultSizeLimitExceeded}, out
	}
	return listener.Success, out
}

// requestedAttrs classifies the requested attribute list: lower-case client
// names that are allowed (or belong to ALDAP's own entries), whether
// everything was requested ("*", "+" alone or an empty list), and the
// names outside the allowlist.
func (d *Directory) requestedAttrs(attrs []string) (want map[string]bool, all bool, denied []string) {
	want = map[string]bool{}
	if len(attrs) == 0 {
		return want, true, nil
	}
	for _, a := range attrs {
		switch a {
		case "*":
			all = true
		case "1.1", "+":
			// 1.1 = no attributes; "+" = operational attributes, none of which are virtualized.
		default:
			l := strings.ToLower(a)
			if i := strings.IndexByte(l, ';'); i > 0 {
				l = l[:i]
			}
			if d.rules.IsAllowed(l) || isStaticAttr(l) || groupAttrs[l] {
				want[l] = true
			} else {
				denied = append(denied, a)
			}
		}
	}
	return want, all, denied
}

// isStaticAttr lists attributes of ALDAP's own entries that are always
// readable (root DSE, subschema and containers carry no directory data).
func isStaticAttr(l string) bool {
	switch l {
	case "objectclass", "namingcontexts", "defaultnamingcontext", "subschemasubentry", "supportedldapversion",
		"supportedcontrol", "supportedextension", "supportedsaslmechanisms", "vendorname", "vendorversion",
		"attributetypes", "objectclasses", "ou", "dc", "o", "cn", "description":
		return true
	}
	return false
}

// splitFilter separates the client filter into the upstream part and the
// local post-filter (SPEC §4.2 steps 3 and 7): denied terms are recorded
// and become false, computed attributes and memberOf are evaluated
// locally. The upstream part is rewritten to upstream names (attrs.map,
// objectclass.map); per source it is AND-ed with the mandatory filter of
// the source (profile filter, source filter, NOT exclude) and, for a
// single-user lookup, with (rdn_attr=value). Among the people of one name
// the filter is evaluated locally, on the one leaf.ID picks.
func (d *Directory) splitFilter(sc *searchCtx, leaf profile.Leaf) {
	for _, a := range sc.filter.Attrs() {
		if d.rules.Classify(a) == ldapfilter.Denied {
			sc.terms = append(sc.terms, a)
		}
	}
	sc.leaf = leaf
	exec, post := ldapfilter.Split(sc.filter, d.rules.Classify)
	if leaf.ID != "" {
		exec, post = ldapfilter.True(), sc.filter
	}
	if !post.IsTrue() {
		sc.post = post
	}
	if exec.IsFalse() {
		sc.upstream = exec
		return
	}
	up := exec.Clone()
	ldapfilter.Walk(up, func(n *ldapfilter.Filter) bool {
		if n.Kind == ldapfilter.Equality && strings.EqualFold(n.Attr, "objectClass") {
			n.Value = d.rules.UpstreamObjectClass(n.Value)
		}
		return true
	})
	up = ldapfilter.MapAttrs(up, d.rules.AttrMap())
	sc.upstream = up
	var extra []*ldapfilter.Filter
	if leaf.Name != "" {
		extra = append(extra, &ldapfilter.Filter{Kind: ldapfilter.Equality, Attr: d.rules.RDNAttr, Value: leaf.Name})
	}
	sc.reqs, sc.reqErr = d.scoped("", upstream.ScopeSub, up, extra...)
}

// refuseScope answers a search whose source filters could not be
// combined: the search is refused, never run without them.
func (d *Directory) refuseScope(sc *searchCtx) listener.Result {
	d.log.Error("search refused: source filter", "conn_id", sc.conn.ID(), "err", sc.reqErr)
	return listener.Result{Code: ldap.LDAPResultOperationsError, Diagnostic: "search refused"}
}

// upstreamAttrs lists the upstream attributes to fetch: rdn_attr and
// objectGUID, the requested allowed attributes, the dependencies of
// computed attributes and the allowed attributes the post-filter reads.
func (d *Directory) upstreamAttrs(sc *searchCtx) []string {
	seen := map[string]bool{}
	var out []string
	add := func(a string) {
		if l := strings.ToLower(a); !seen[l] {
			seen[l] = true
			out = append(out, a)
		}
	}
	add(d.rules.RDNAttr)
	if d.rules.Kind == "ad" {
		add(attrObjectGUID)
	}
	for _, client := range d.rules.AllowedAttrs() {
		if sc.all || sc.want[strings.ToLower(client)] {
			add(d.rules.UpstreamAttr(client))
		}
	}
	for _, c := range d.rules.Computed() {
		for _, dep := range c.Deps {
			add(dep)
		}
	}
	if sc.post != nil {
		for _, a := range sc.post.Attrs() {
			if d.rules.IsAllowed(a) && !d.rules.IsVirtualAttr(a) {
				add(d.rules.UpstreamAttr(a))
			}
		}
	}
	return out
}

// needMembership reports whether the search needs group membership:
// memberOf is returned or filtered on.
func (d *Directory) needMembership(sc *searchCtx) bool {
	if !d.rules.HasGroups() {
		return false
	}
	if sc.all || sc.want[strings.ToLower(profile.AttrMemberOf)] {
		return true
	}
	if sc.post != nil {
		for _, a := range sc.post.Attrs() {
			if strings.EqualFold(a, profile.AttrMemberOf) {
				return true
			}
		}
	}
	return false
}

// users searches every base, merges, de-duplicates and transforms the
// result into virtual user entries; honeytokens are added as if they came
// from the upstream. leaf restricts the search to the one user it names: a
// name that several people have names none of them (RFC 4511 §4.5.1.2).
func (d *Directory) users(ctx context.Context, sc *searchCtx, leaf profile.Leaf) ([]listener.Entry, listener.Result) {
	d.splitFilter(sc, leaf)
	if sc.upstream.IsFalse() {
		return nil, listener.Success
	}
	if sc.reqErr != nil {
		return nil, d.refuseScope(sc)
	}
	if d.o.Replica != nil {
		return d.replicaUsers(sc, leaf)
	}
	var merged []upstream.Entry
	if d.up != nil {
		var res listener.Result
		if merged, res = d.fetchUsers(ctx, sc); res.Code != ldap.LDAPResultSuccess {
			return nil, res
		}
		if sc.stale > 0 {
			d.emitStale(sc, len(merged))
		}
	}
	if sc.post != nil && len(merged) > d.candidateLimit(sc) {
		sc.truncated = true
	}
	traps := len(merged)
	for _, h := range d.rules.Honeytokens() {
		if leaf.Name == "" || strings.EqualFold(h.First(d.rules.RDNAttr), leaf.Name) {
			merged = append(merged, honeytokenEntry(h))
		}
	}
	if leaf.Name != "" {
		var ok bool
		if merged, traps, ok = named(merged, traps, leaf); !ok {
			return d.nobody(sc)
		}
	}
	var mem *membership
	if d.needMembership(sc) {
		m, err := d.membership(ctx)
		if err != nil {
			return nil, d.upstreamError(sc, err)
		}
		mem = m
	}
	return d.renderUsers(sc, merged, traps, mem), listener.Success
}

// named picks the entry leaf names among those of one name, the first traps
// of which are of the directory; false when it names none of them, because
// the name alone fits several or the identifier fits none.
func named(all []upstream.Entry, traps int, leaf profile.Leaf) (one []upstream.Entry, ofDirectory int, ok bool) {
	if leaf.ID == "" {
		return all, traps, len(all) <= 1
	}
	for i, e := range all {
		if leafID(e.First(attrObjectGUID), e.DN) == leaf.ID {
			return all[i : i+1], min(max(traps-i, 0), 1), true
		}
	}
	return nil, 0, false
}

// nobody answers a search under a DN that names no user.
func (d *Directory) nobody(sc *searchCtx) ([]listener.Entry, listener.Result) {
	if sc.leaf.ID == "" {
		d.log.Warn("a DN that several people of one name have names none of them; set a rdn_attr that does not repeat", "conn_id", sc.conn.ID(), "rdn_attr", d.rules.RDNAttr, "rdn", sc.leaf.Name)
	}
	return nil, listener.Result{Code: ldap.LDAPResultNoSuchObject}
}

// renderUsers turns the merged upstream entries (the first traps of them
// are upstream, the rest honeytokens) into virtual user entries that match
// the filter, sorted by DN.
func (d *Directory) renderUsers(sc *searchCtx, merged []upstream.Entry, traps int, mem *membership) []listener.Entry {
	rdns := map[string]int{}
	for _, e := range merged {
		rdns[strings.ToLower(d.virtualRDN(e))]++
	}
	out := make([]listener.Entry, 0, len(merged))
	for i, e := range merged {
		if i < traps && d.blockedEntry(e) {
			continue // an ALDAP block hides the account (SPEC §17.4)
		}
		collision := rdns[strings.ToLower(d.virtualRDN(e))] > 1
		if collision {
			d.log.Warn("virtual RDN collision", "conn_id", sc.conn.ID(), "rdn_attr", d.rules.RDNAttr, "rdn", d.virtualRDN(e), "upstream_dn", e.DN)
		}
		full := d.transform(e, mem, collision || sc.leaf.ID != "")
		// Upstream entries were selected by the directory and need only the
		// post-filter; traps never went upstream and face the whole filter.
		if i < traps && sc.post != nil && !full.matches(sc.post) || i >= traps && !full.matches(sc.filter) {
			continue
		}
		d.mask(full)
		out = append(out, full.project(sc.want, sc.all))
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].DN < out[j].DN })
	return out
}

// fetchUsers runs the upstream searches of the profile sources (sc.reqs)
// in parallel and merges them with de-duplication.
func (d *Directory) fetchUsers(ctx context.Context, sc *searchCtx) ([]upstream.Entry, listener.Result) {
	attrs := d.withKeyAttrs(d.upstreamAttrs(sc))
	limit := d.candidateLimit(sc)
	fetch := 0
	if limit > 0 {
		// One more than the limit detects the overflow. A post-filter is
		// evaluated on the same bounded candidate set: a search must never
		// pull the whole directory (one filter term on memberOf or a
		// computed attribute would otherwise cost a full scan per request);
		// a cut candidate set is answered sizeLimitExceeded.
		fetch = limit + 1
	}
	results := make([]*upstream.Result, len(sc.reqs))
	errs := make([]error, len(sc.reqs))
	par := d.rules.Limits.UpstreamParallel
	if par <= 0 {
		par = 1
	}
	sem := make(chan struct{}, par)
	var wg sync.WaitGroup
	for i, rq := range sc.reqs {
		wg.Add(1)
		go func(i int, rq upReq) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i], errs[i] = d.src.Search(ctx, upstream.SearchRequest{Base: rq.base, Scope: rq.scope, Filter: rq.filter,
				Attrs: attrs, SizeLimit: fetch, TimeLimit: sc.req.TimeLimit})
		}(i, rq)
	}
	wg.Wait()
	var merged []upstream.Entry
	seen := map[string]bool{}
	for i, r := range results {
		if errs[i] != nil {
			return nil, d.upstreamError(sc, errs[i])
		}
		switch {
		case r.Cached:
			sc.hits++
			if r.Stale {
				sc.stale = max(sc.stale, max(r.Age, time.Millisecond))
			}
		case r.Pages > 0:
			sc.queries++
		}
		if r.Server != "" && !r.Cached {
			sc.server = r.Server
		}
		es, err := d.dropFiltered(ctx, sc.reqs[i].src, r.Entries)
		if err != nil {
			return nil, d.upstreamError(sc, err)
		}
		for _, e := range es {
			key := d.dedupeKey(e)
			if seen[key] {
				continue
			}
			seen[key] = true
			merged = append(merged, e)
		}
	}
	return merged, listener.Success
}

// dedupeKey identifies an upstream entry across bases: objectGUID for AD,
// the canonical DN otherwise.
func (d *Directory) dedupeKey(e upstream.Entry) string {
	if d.rules.Kind == "ad" {
		if g := e.First(attrObjectGUID); g != "" {
			return "guid:" + g
		}
	}
	return dnKeyPrefix + canonicalDN(e.DN)
}

// dnKeyPrefix stands before the DN in dedupeKey.
const dnKeyPrefix = "dn:"

// opaqueRDN names an entry that has no rdn_attr value: the hex objectGUID
// or, without one, a hash of the upstream DN. The real DN must never become
// a virtual RDN (it would reveal the directory's structure to every client).
func (d *Directory) opaqueRDN(e upstream.Entry) string {
	if g := e.First(attrObjectGUID); g != "" {
		return hex.EncodeToString([]byte(g))
	}
	sum := sha256.Sum256([]byte(canonicalDN(e.DN)))
	return hex.EncodeToString(sum[:16])
}

// virtualRDN is the rdn_attr value of an entry, or its opaque stand-in.
func (d *Directory) virtualRDN(e upstream.Entry) string {
	if rdn := e.First(d.rules.RDNAttr); rdn != "" {
		return rdn
	}
	d.log.Debug("entry without rdn_attr gets an opaque RDN", "rdn_attr", d.rules.RDNAttr)
	return d.opaqueRDN(e)
}

// transform maps an upstream entry to its full virtual form (SPEC §4.2
// step 6): virtual DN from rdn_attr, allowed attributes renamed, computed
// attributes evaluated, object classes mapped and memberOf set from the
// virtual groups. Masking and projection happen afterwards.
func (d *Directory) transform(e upstream.Entry, mem *membership, collision bool) *entry {
	rdn := d.virtualRDN(e)
	out := &entry{dn: d.virtualUserDN(rdn, e.First(attrObjectGUID), e.DN, collision)}
	for _, client := range d.rules.AllowedAttrs() {
		if d.rules.IsVirtualAttr(client) {
			continue
		}
		vals := e.Get(d.rules.UpstreamAttr(client))
		if strings.EqualFold(client, "objectClass") {
			vals = d.rules.MapObjectClass(vals)
		}
		out.add(client, vals...)
	}
	for _, c := range d.rules.Computed() {
		data := make(map[string]string, len(c.Deps))
		for _, dep := range c.Deps {
			data[dep] = e.First(dep)
		}
		v, err := c.Eval(data)
		if err != nil {
			d.log.Debug("computed attribute failed", "attr", c.Name, "err", err)
			continue
		}
		if v != "" {
			out.set(c.Name, v)
		}
	}
	if mem != nil {
		out.set(profile.AttrMemberOf, mem.userGroups[d.dedupeKey(e)]...)
	}
	return out
}

// mask applies attrs.mask to the entry (after computed, before projection).
func (d *Directory) mask(e *entry) {
	for _, m := range d.rules.Masks() {
		vals := e.get(m.Name)
		if len(vals) == 0 {
			continue
		}
		masked := make([]string, len(vals))
		for i, v := range vals {
			masked[i] = m.Apply(v)
		}
		e.set(m.Name, masked...)
	}
}

// upstreamError maps an upstream failure to a client result.
func (d *Directory) upstreamError(sc *searchCtx, err error) listener.Result {
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return listener.Result{Code: ldap.LDAPResultTimeLimitExceeded}
	case errors.Is(err, errNoReplica):
		d.log.Warn("replica not synced yet", "conn_id", sc.conn.ID())
		return listener.Result{Code: ldap.LDAPResultUnavailable, Diagnostic: "directory unavailable"}
	case errors.Is(err, upstream.ErrUnavailable), errors.Is(err, upstream.ErrClosed):
		d.log.Warn("upstream unavailable", "conn_id", sc.conn.ID(), "err", err)
		return listener.Result{Code: ldap.LDAPResultUnavailable, Diagnostic: "directory unavailable"}
	case errors.Is(err, upstream.ErrServiceRefused):
		d.log.Warn("search refused: the directory refuses the service account", "conn_id", sc.conn.ID(), "err", err)
		return unavailable()
	default:
		d.log.Warn("upstream search failed", "conn_id", sc.conn.ID(), "err", err)
		return listener.Result{Code: ldap.LDAPResultOther}
	}
}

// ---------------------------------------------------------------- paging

// pagingState is a merged result kept for a paged search (SPEC §4.2 step 8).
type pagingState struct {
	cookie  string
	code    int
	entries []listener.Entry
	pos     int
	created time.Time
}

const pagingKey = "vdir.paging"

// pagingTTL is how long an unfinished paged search keeps its merged result
// on the connection; a client that abandons cursors cannot pin memory for
// the life of the connection.
const pagingTTL = 10 * time.Minute

func (d *Directory) pagingStates(c *listener.Conn) map[string]*pagingState {
	if v, ok := c.Load(pagingKey); ok {
		if m, ok := v.(map[string]*pagingState); ok {
			cut := d.now().Add(-pagingTTL)
			for k, st := range m {
				if st.created.Before(cut) {
					delete(m, k)
				}
			}
			return m
		}
	}
	m := map[string]*pagingState{}
	c.Store(pagingKey, m)
	return m
}

// firstPage stores the merged result on the connection under a random
// cookie and returns the first page; size 0 returns nothing (RFC 2696).
func (d *Directory) firstPage(c *listener.Conn, sc *searchCtx, res listener.Result, all []listener.Entry, ctl *ldap.ControlPaging) (listener.Result, []listener.Entry) {
	if ctl.PagingSize == 0 {
		res.Controls = append(res.Controls, &ldap.ControlPaging{})
		return res, nil
	}
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return listener.Result{Code: ldap.LDAPResultUnwillingToPerform, Diagnostic: "paging unavailable"}, nil
	}
	states := d.pagingStates(c)
	st := &pagingState{cookie: hex.EncodeToString(buf[:]), code: res.Code, entries: all, created: sc.start}
	if len(states) >= d.o.MaxPagingStates {
		d.evictOldest(states)
	}
	states[st.cookie] = st
	return d.servePage(states, st, ctl.PagingSize)
}

// nextPage continues a paged search; an unknown cookie is refused and a
// size of 0 abandons the cursor.
func (d *Directory) nextPage(c *listener.Conn, sc *searchCtx, ctl *ldap.ControlPaging) (listener.Result, []listener.Entry) {
	states := d.pagingStates(c)
	st, ok := states[string(ctl.Cookie)]
	if !ok {
		return listener.Result{Code: ldap.LDAPResultUnwillingToPerform, Diagnostic: "unknown paging cookie"}, nil
	}
	if ctl.PagingSize == 0 {
		delete(states, st.cookie)
		return listener.Result{Code: ldap.LDAPResultSuccess, Controls: []ldap.Control{&ldap.ControlPaging{}}}, nil
	}
	sc.queries = 0
	return d.servePage(states, st, ctl.PagingSize)
}

func (d *Directory) servePage(states map[string]*pagingState, st *pagingState, size uint32) (listener.Result, []listener.Entry) {
	resp := &ldap.ControlPaging{PagingSize: size}
	end := st.pos + int(size)
	if end >= len(st.entries) {
		end = len(st.entries)
		delete(states, st.cookie)
	} else {
		resp.Cookie = []byte(st.cookie)
	}
	page := st.entries[st.pos:end]
	st.pos = end
	return listener.Result{Code: st.code, Controls: []ldap.Control{resp}}, page
}

func (d *Directory) evictOldest(states map[string]*pagingState) {
	var oldest *pagingState
	for _, s := range states {
		if oldest == nil || s.created.Before(oldest.created) {
			oldest = s
		}
	}
	if oldest != nil {
		delete(states, oldest.cookie)
	}
}

// ---------------------------------------------------------------- events

// Bounds on client-controlled values copied into events, logs and tables
// (SPEC §9: the ring buffer must stay bounded whatever the request carries).
const (
	maxEventNames = 64   // attribute names kept per list in a search event
	maxEventName  = 128  // bytes of one of them
	maxBindName   = 1024 // bytes of a bind name kept as account
)

// clipString cuts s to at most n bytes (on a rune boundary) with a marker.
func clipString(s string, n int) string {
	if len(s) <= n {
		return s
	}
	const marker = "…"
	cut := n - len(marker)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + marker
}

// clipList keeps the first n names (each clipped) and returns how many
// were dropped.
func clipList(list []string, n int) ([]string, int) {
	dropped := 0
	if len(list) > n {
		dropped = len(list) - n
		list = list[:n]
	}
	out := make([]string, len(list))
	for i, v := range list {
		out[i] = clipString(v, maxEventName)
	}
	return out, dropped
}

// redactFilter renders the normalized filter with password values hidden.
func redactFilter(f *ldapfilter.Filter) string {
	if f == nil {
		return ""
	}
	n := f.Normalize()
	ldapfilter.Walk(n, func(x *ldapfilter.Filter) bool {
		switch strings.ToLower(x.Attr) {
		case "userpassword", "unicodepwd":
			if x.Kind != ldapfilter.Present {
				x.Value, x.Initial, x.Any, x.Final = "***", "", nil, ""
				if x.Kind == ldapfilter.Substring {
					x.Kind = ldapfilter.Equality
				}
			}
		}
		return true
	})
	// The serializer escapes '*' in values; show the SPEC §6 marker literally.
	return strings.ReplaceAll(n.String(), `\2a\2a\2a`, "***")
}

func (d *Directory) emitSearch(sc *searchCtx, res listener.Result, results int) {
	ev := sc.conn.Event(events.Search, events.LevelLow)
	ev.Upstream = d.upstreamName()
	ev.UpstreamServer = sc.server
	ev.Duration = d.now().Sub(sc.start)
	data := map[string]any{
		"base": clipString(sc.req.Base, ldapfilter.DefaultMaxDNLen), "scope": sc.req.Scope.String(), "filter_norm": redactFilter(sc.filter),
		"results": results, "upstream_queries": sc.queries, "cache_hit": sc.cacheHit(), "result_code": res.Code,
	}
	if sc.filter == nil {
		data["filter_norm"] = "(invalid)"
	}
	// Client-controlled lists are cut (the event stays bounded whatever the
	// request carried); the count of dropped names is kept.
	truncated := 0
	if len(sc.req.Attrs) > 0 {
		var n int
		data["attrs_requested"], n = clipList(sc.req.Attrs, maxEventNames)
		truncated += n
	}
	if len(sc.denied) > 0 {
		var n int
		data["attrs_denied"], n = clipList(sc.denied, maxEventNames)
		truncated += n
	}
	if len(sc.terms) > 0 {
		var n int
		data["denied_terms"], n = clipList(sc.terms, maxEventNames)
		truncated += n
	}
	if truncated > 0 {
		data["attrs_truncated"] = truncated
	}
	if sc.trap != "" {
		data["honeytoken"] = sc.trap
	}
	ev.Data = data
	d.ev.Emit(ev)
	d.o.Metrics.Search(d.rules.Name, d.cacheLabel(sc), results, sc.queries)
}

// cacheHit reports a search answered from memory without an upstream
// query: the replica, or the ttl cache for every upstream request.
func (sc *searchCtx) cacheHit() bool {
	return sc.replica || sc.hits > 0 && sc.queries == 0
}

// cacheLabel is the cache outcome of searches_total: replica, stale, hit
// or miss (ttl), local (nothing asked upstream) or none.
func (d *Directory) cacheLabel(sc *searchCtx) string {
	switch {
	case sc.replica:
		return "replica"
	case sc.stale > 0:
		return "stale"
	case sc.cacheHit():
		return "hit"
	case sc.queries == 0:
		return "local"
	case d.o.Cache != nil:
		return "miss"
	}
	return "none"
}

// emitStale reports a search answered with expired cache results while
// every upstream server was down (SPEC §5.1 stale_while_down).
func (d *Directory) emitStale(sc *searchCtx, entries int) {
	ev := sc.conn.Event(events.StaleServed, events.LevelMedium)
	ev.Upstream = d.upstreamName()
	ev.Data = map[string]any{"age_s": int(sc.stale / time.Second), "entries": entries}
	d.ev.Emit(ev)
	d.log.Warn("stale cache served, upstream down", "conn_id", sc.conn.ID(), "age_s", int(sc.stale/time.Second), "entries", entries)
}
