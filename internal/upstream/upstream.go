package upstream

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/ldapfilter"
	"aldap/internal/metrics"
)

// Options tune an Upstream. All fields are optional.
type Options struct {
	// Logger defaults to slog.Default().
	Logger *slog.Logger
	// Events receives upstream_down/upstream_up/insecure_config.
	Events EventSink
	// Now is the clock (tests).
	Now func() time.Time
	// Metrics receives upstream counters (nil = none).
	Metrics *metrics.Metrics
	// Times keeps how long the servers take to answer a bind over a reload
	// (nil = this Upstream alone).
	Times *Times

	dial dialFunc
}

// Upstream is one [upstream.<name>] with its servers, pools and health loops.
type Upstream struct {
	name     string
	cfg      config.Upstream
	password string
	servers  []*server
	dial     dialFunc
	log      *slog.Logger
	events   EventSink
	now      func() time.Time
	metrics  *metrics.Metrics

	rr      atomic.Uint32
	current atomic.Int64
	closed  atomic.Bool
	// suspended stops every bind of the service account after the
	// directory refused its credentials (SPEC §32.4), until Resume or a
	// new Upstream (a reload).
	suspended atomic.Bool
	// refusals orders refusals and Resume against the requests under way: a
	// late answer neither lifts a refusal nor brings one back (SPEC §32.4).
	// epoch counts both, resumed is the epoch of the last Resume.
	refusals       sync.Mutex
	epoch, resumed uint64
	// kex is the key exchange group of the last TLS handshake with each
	// server, by server URL.
	kex sync.Map

	mu     sync.Mutex
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// New builds an Upstream from a validated configuration. bindPassword is the
// resolved service account password ("" for anonymous service access).
func New(name string, cfg *config.Upstream, bindPassword string, opts Options) (*Upstream, error) {
	if cfg == nil {
		return nil, errors.New("upstream: nil config")
	}
	if len(cfg.Servers) == 0 {
		return nil, fmt.Errorf("upstream %s: no servers", name)
	}
	u := &Upstream{name: name, cfg: *cfg, password: bindPassword, log: opts.Logger, events: opts.Events, now: opts.Now, dial: opts.dial, metrics: opts.Metrics}
	if u.log == nil {
		u.log = slog.Default()
	}
	if opts.Times == nil {
		opts.Times = &Times{}
	}
	u.log = u.log.With("upstream", name)
	if u.now == nil {
		u.now = time.Now
	}
	if u.dial == nil {
		tc, err := buildTLSConfig(cfg)
		if err != nil {
			return nil, fmt.Errorf("upstream %s: %w", name, err)
		}
		d := &dialer{cfg: &u.cfg, tls: tc, log: u.log, name: name, metrics: u.metrics, kex: &u.kex}
		u.dial = d.dial
	}
	for i, raw := range cfg.Servers {
		su, err := ParseServerURL(raw)
		if err != nil {
			return nil, fmt.Errorf("upstream %s: %w", name, err)
		}
		s := &server{url: su, index: i, kick: make(chan struct{}, 1), times: opts.Times.of(name, su.String())}
		s.svc = newPool(cfg.Pool.Size, time.Duration(cfg.Pool.MaxIdle), u.now, u.log, u.serviceDialer(s))
		s.bind = newPool(cfg.Pool.Size, time.Duration(cfg.Pool.MaxIdle), u.now, u.log, u.plainDialer(s))
		u.servers = append(u.servers, s)
	}
	return u, nil
}

// Name returns the upstream name.
func (u *Upstream) Name() string { return u.name }

// Config returns a copy of the configuration.
func (u *Upstream) Config() config.Upstream { return u.cfg }

// serviceDialer opens a connection and binds the service account.
func (u *Upstream) serviceDialer(s *server) func(ctx context.Context) (ldapConn, error) {
	return func(ctx context.Context) (ldapConn, error) {
		if err := u.serviceAllowed(); err != nil {
			return nil, err
		}
		c, err := u.dial(ctx, s.url)
		if err != nil {
			return nil, err
		}
		if err := u.serviceBind(c, s); err != nil {
			closeQuietly(c, u.log)
			return nil, err
		}
		c.SetTimeout(time.Duration(u.cfg.Timeouts.Search))
		return c, nil
	}
}

// serviceAllowed refuses a bind of the service account while its binds
// are suspended.
func (u *Upstream) serviceAllowed() error {
	if u.cfg.BindDN == "" || !u.suspended.Load() {
		return nil
	}
	if err := u.refusedErr(); err != nil {
		return err
	}
	return &RefusalError{Server: u.name, Cause: Cause{Class: CauseServiceBind}, Suspended: true}
}

// begin returns the epoch a request starts in; it is asked before the
// request looks whether the service account is refused.
func (u *Upstream) begin() uint64 {
	u.refusals.Lock()
	defer u.refusals.Unlock()
	return u.epoch
}

// serviceBind binds the service account on c, a connection to s. It is
// the only place that sends the password of the service account in the
// daemon (pool, health check, synchronization and the search before a
// bind all come here). An answer of the directory other than success
// refuses the whole upstream; a failure without an answer is returned as
// a failure of the server (SPEC §32.4).
func (u *Upstream) serviceBind(c ldapConn, s *server) error {
	if u.cfg.BindDN == "" {
		return nil
	}
	begun := u.begin()
	if err := u.serviceAllowed(); err != nil {
		return err
	}
	c.SetTimeout(time.Duration(u.cfg.Timeouts.Bind))
	err := c.Bind(u.cfg.BindDN, u.password)
	if err == nil {
		return nil
	}
	cause, refused := serviceBindCause(err)
	if !refused {
		return fmt.Errorf("service bind %s: %w", s.url, err)
	}
	suspended := u.refuse(s, begun, cause, err)
	return &RefusalError{Server: s.url.String(), Cause: cause, Suspended: suspended, err: err}
}

// refuse records a refusal of the service account by s: the server is
// refused, its connections are closed, and a refusal of the credentials
// suspends every bind of the account. The refusal of a bind that began before
// the last Resume changes nothing: the check asked for then decides. It
// reports whether the binds are suspended.
func (u *Upstream) refuse(s *server, begun uint64, cause Cause, err error) bool {
	u.refusals.Lock()
	if begun < u.resumed {
		u.refusals.Unlock()
		return u.suspended.Load()
	}
	tr, changed := s.refuse(cause, err, u.now())
	if changed {
		u.epoch++
		s.since = u.epoch
	}
	stopped := cause.Credential() && !u.suspended.Swap(true)
	u.refusals.Unlock()
	url := s.url.String()
	if changed {
		u.metrics.SetUpstreamUp(u.name, url, false)
		u.metrics.SetUpstreamRefused(u.name, url, true)
		s.svc.drain()
		s.bind.drain()
		u.log.Error("upstream server refuses the service account", "server", url, "class", cause.Class,
			"reason_code", cause.ResultCode, "ad_data", cause.ADData, "err", err)
		u.emit(Event{Kind: EventUpstreamDown, Level: "high", Upstream: u.name, Server: url, Data: downData(url, tr)})
	}
	if !cause.Credential() {
		return u.suspended.Load()
	}
	if stopped {
		u.log.Error("binds of the service account suspended: the directory refused its credentials; change the secret or the configuration, or check again",
			"server", url, "reason_code", cause.ResultCode, "ad_data", cause.ADData)
		data := map[string]any{"server": url, "reason_code": cause.ResultCode}
		if cause.ADData != "" {
			data["ad_data"] = cause.ADData
		}
		u.emit(Event{Kind: EventServiceBindSuspended, Level: "high", Upstream: u.name, Server: url, Data: data})
	}
	return true
}

// downData is the data of upstream_down: the cause beside the reason.
func downData(url string, tr transition) map[string]any {
	data := map[string]any{"server": url, "reason": tr.reason, "consecutive": tr.consecutive, "state": tr.to.String(), "class": tr.cause.Class}
	if tr.cause.ResultCode != 0 {
		data["reason_code"] = tr.cause.ResultCode
	}
	if tr.cause.ADData != "" {
		data["ad_data"] = tr.cause.ADData
	}
	return data
}

// refusedErr returns the refusal of the upstream: a refusal by any of its
// servers refuses the whole upstream (SPEC §32.4); nil when none refuses.
func (u *Upstream) refusedErr() error {
	for _, s := range u.servers {
		if url, cause, ok := s.refusal(); ok {
			return &RefusalError{Server: url, Cause: cause, Suspended: u.suspended.Load()}
		}
	}
	return nil
}

// Refused reports whether the directory refuses the service account of
// the upstream: nobody signs in through it, unless on_service_refusal
// allows the copy (SPEC §32.4).
func (u *Upstream) Refused() bool {
	return u.suspended.Load() || u.refusedErr() != nil
}

// Resume lets the service account bind again after a refusal and checks
// every server at once (SPEC §32.4: an administrator checks again).
func (u *Upstream) Resume() {
	now := u.now()
	cleared := make([]bool, len(u.servers))
	u.refusals.Lock()
	u.suspended.Store(false)
	u.epoch++
	u.resumed = u.epoch
	for i, s := range u.servers {
		s.since = u.epoch
		cleared[i] = s.clearRefusal(now)
	}
	u.refusals.Unlock()
	for i, s := range u.servers {
		if cleared[i] {
			u.metrics.SetUpstreamRefused(u.name, s.url.String(), false)
			u.log.Info("upstream server checked again after a refusal of the service account", "server", s.url.String())
		}
		s.requestCheck()
	}
}

// plainDialer opens an unbound connection for the bind-only pool.
func (u *Upstream) plainDialer(s *server) func(ctx context.Context) (ldapConn, error) {
	return func(ctx context.Context) (ldapConn, error) {
		c, err := u.dial(ctx, s.url)
		if err != nil {
			return nil, err
		}
		c.SetTimeout(time.Duration(u.cfg.Timeouts.Bind))
		return c, nil
	}
}

// Start launches the health loops and the service-account audit. It returns
// immediately; servers stay "unknown" until their first check.
func (u *Upstream) Start(ctx context.Context) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.cancel != nil || u.closed.Load() {
		return
	}
	ctx, u.cancel = context.WithCancel(ctx)
	for _, s := range u.servers {
		u.wg.Add(1)
		go func(s *server) {
			defer u.wg.Done()
			u.healthLoop(ctx, s)
		}(s)
	}
	if u.cfg.TLSInsecureSkipVerify {
		u.log.Warn("tls_insecure_skip_verify is enabled: upstream certificates are not verified")
		u.emit(Event{Kind: EventInsecureConfig, Level: "medium", Upstream: u.name, Data: map[string]any{"what": "tls_insecure_skip_verify"}})
	}
	if !u.cfg.StartTLS {
		for _, s := range u.servers {
			if !s.url.TLS() {
				// SPEC §9: ldap:// without StartTLS sends the service password and
				// every user password to the directory in clear text.
				u.log.Warn("plain ldap:// to upstream without StartTLS: credentials cross the network unencrypted", "server", s.url.String())
				u.emit(Event{Kind: EventInsecureConfig, Level: "medium", Upstream: u.name, Server: s.url.String(),
					Data: map[string]any{"what": "plaintext_upstream", "server": s.url.String()}})
			}
		}
	}
	if u.cfg.AuditServiceAccount && u.cfg.BindDN != "" {
		u.wg.Add(1)
		go func() {
			defer u.wg.Done()
			u.runAudit(ctx)
		}()
	}
}

// Close stops the loops and closes every pooled connection.
func (u *Upstream) Close() {
	if u.closed.Swap(true) {
		return
	}
	u.mu.Lock()
	cancel := u.cancel
	u.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	u.wg.Wait()
	for _, s := range u.servers {
		s.svc.close()
		s.bind.close()
	}
}

// Status returns a snapshot of every server in list order.
func (u *Upstream) Status() []ServerStatus {
	out := make([]ServerStatus, len(u.servers))
	suspended := u.suspended.Load()
	for i, s := range u.servers {
		out[i] = s.status()
		out[i].Suspended = suspended
		if k, ok := u.kex.Load(s.url.String()); ok {
			if group, ok := k.(string); ok {
				out[i].KeyExchange = group
			}
		}
	}
	return out
}

// Healthy reports whether at least one server is up.
func (u *Upstream) Healthy() bool {
	for _, s := range u.servers {
		if s.getState() == StateUp {
			return true
		}
	}
	return false
}

// candidates returns the servers to try, in order (SPEC §5.2): down and
// refused servers are skipped; "primary" with prefer_primary uses list order, without it the
// server that served the last request stays first; "roundrobin" rotates
// the up servers. Unknown servers come after up ones.
func (u *Upstream) candidates() []*server {
	var up, unknown []*server
	for _, s := range u.servers {
		switch s.getState() {
		case StateUp:
			up = append(up, s)
		case StateUnknown:
			unknown = append(unknown, s)
		case StateDown, StateRefused:
		}
	}
	switch {
	case u.cfg.Failover.Strategy == "roundrobin" && len(up) > 1:
		n := int(u.rr.Add(1)-1) % len(up)
		up = append(append([]*server(nil), up[n:]...), up[:n]...)
	case !u.cfg.Failover.PreferPrimary && len(up) > 1:
		cur := int(u.current.Load())
		for i, s := range up {
			if s.index == cur {
				up = append(append([]*server{s}, up[:i]...), up[i+1:]...)
				break
			}
		}
	}
	return append(up, unknown...)
}

// do runs fn against the candidate servers until one answers. A server
// failure (connection error) is recorded against the server and, when retry
// is set, the next candidate is tried, unless the password of a user was
// sent already (sent); any other error is returned as is.
// While the directory refuses the service account nothing is sent: every
// operation, user binds included, gets the refusal (SPEC §32.4).
func (u *Upstream) do(ctx context.Context, op string, retry bool, fn func(ctx context.Context, s *server) error) error {
	if u.closed.Load() {
		return ErrClosed
	}
	begun := u.begin()
	if err := u.serviceAllowed(); err != nil {
		return err
	}
	if err := u.refusedErr(); err != nil {
		return err
	}
	cands := u.candidates()
	if len(cands) == 0 {
		return fmt.Errorf("%w: all servers down", ErrUnavailable)
	}
	var last error
	for _, s := range cands {
		start := u.now()
		err := fn(ctx, s)
		d := u.now().Sub(start)
		if err == nil {
			u.metrics.Upstream(u.name, s.url.String(), op, "ok", d)
			u.observe(s, begun, true, nil, d)
			u.current.Store(int64(s.index))
			return nil
		}
		if errors.Is(err, ErrServiceRefused) {
			// Recorded by serviceBind; no other server is asked.
			u.metrics.Upstream(u.name, s.url.String(), op, "refused", d)
			return err
		}
		if !isConnError(err) {
			// The server answered; the request itself failed.
			u.metrics.Upstream(u.name, s.url.String(), op, "error", d)
			u.observe(s, begun, true, nil, d)
			return err
		}
		u.metrics.Upstream(u.name, s.url.String(), op, "conn_error", d)
		u.observe(s, begun, false, err, d)
		last = err
		if ctx.Err() != nil || !retry || errors.Is(err, ErrNoAnswer) || errors.Is(err, errSent) {
			break
		}
	}
	return fmt.Errorf("%w: %w", ErrUnavailable, last)
}

// observe records the result of an operation or health check that began in
// the epoch begun and emits transitions. A result that began before the last
// refusal of the server or Resume is not recorded.
func (u *Upstream) observe(s *server, begun uint64, ok bool, err error, d time.Duration) {
	var tr transition
	changed := false
	u.refusals.Lock()
	if begun >= s.since {
		tr, changed = s.record(ok, err, d, u.cfg.Failover, u.now())
	}
	u.refusals.Unlock()
	if !ok {
		s.requestCheck()
	}
	if !changed {
		return
	}
	u.metrics.SetUpstreamUp(u.name, s.url.String(), tr.to == StateUp)
	switch tr.to {
	case StateUp:
		u.log.Info("upstream server up", "server", s.url.String(), "consecutive", tr.consecutive)
		if tr.from == StateRefused {
			u.metrics.SetUpstreamRefused(u.name, s.url.String(), false)
		}
		if tr.from == StateDown || tr.from == StateRefused {
			u.emit(Event{Kind: EventUpstreamUp, Level: "medium", Upstream: u.name, Server: s.url.String(),
				Data: map[string]any{"server": s.url.String(), "reason": "recovered", "consecutive": tr.consecutive}})
		}
	case StateDown:
		u.log.Warn("upstream server down", "server", s.url.String(), "reason", tr.reason, "class", tr.cause.Class, "consecutive", tr.consecutive)
		s.svc.drain()
		s.bind.drain()
		u.emit(Event{Kind: EventUpstreamDown, Level: "high", Upstream: u.name, Server: s.url.String(), Data: downData(s.url.String(), tr)})
	case StateUnknown, StateRefused:
	}
}

func (u *Upstream) emit(e Event) {
	if u.events != nil {
		u.events.Emit(e)
	}
}

// Scope of a search.
type Scope int

// Search scopes.
const (
	ScopeBase Scope = iota
	ScopeOne
	ScopeSub
)

func (s Scope) ldap() int {
	switch s {
	case ScopeOne:
		return ldap.ScopeSingleLevel
	case ScopeSub:
		return ldap.ScopeWholeSubtree
	default:
		return ldap.ScopeBaseObject
	}
}

// SearchRequest is a read-only search against the upstream.
type SearchRequest struct {
	Base  string
	Scope Scope
	// Filter is serialized with SerializeFilter; nil means (objectClass=*).
	Filter *ldapfilter.Filter
	// Attrs are the attributes to return; empty means all user attributes.
	Attrs []string
	// SizeLimit caps the number of entries (0 = unlimited).
	SizeLimit int
	// MaxBytes caps the bytes of the DNs and values of the result (0 =
	// unlimited): a larger one is ErrTooLarge.
	MaxBytes int64
	// NameOnly lists attributes in lower case whose values are dropped as
	// they come: the entry has one empty value in their place.
	NameOnly []string
	// TimeLimit is sent to the server (0 = none).
	TimeLimit time.Duration
	// OfBind marks a search a bind makes before it is answered, such as that
	// for the name: how long it takes counts for RequestTime.
	OfBind bool
}

// Entry is one result entry. Attribute names are lower-cased keys.
type Entry struct {
	DN    string
	Attrs map[string][]string
}

// Get returns the values of an attribute (case-insensitive).
func (e Entry) Get(name string) []string { return e.Attrs[strings.ToLower(name)] }

// First returns the first value of an attribute or "".
func (e Entry) First(name string) string {
	if v := e.Get(name); len(v) > 0 {
		return v[0]
	}
	return ""
}

// Result is the outcome of a Search.
type Result struct {
	Entries []Entry
	// Pages is the number of pages fetched (0 when no query was sent).
	Pages int
	// Server is the URL that answered ("" when no query was sent).
	Server string
	// Referrals counts ignored search references.
	Referrals int
	// Truncated is set when SizeLimit or the server size limit cut the result.
	Truncated bool
	// Cached is set by internal/cache when the result came from memory
	// (no query was sent); Stale when it had outlived the cache ttl and was
	// served because every server was down; Age is its age then.
	Cached, Stale bool
	Age           time.Duration
}

// Search runs a paged search with failover. An absolute false filter yields
// an empty result without touching the upstream.
func (u *Upstream) Search(ctx context.Context, req SearchRequest) (*Result, error) {
	filter, err := SerializeFilter(req.Filter)
	if errors.Is(err, ErrAbsoluteFalse) {
		return &Result{}, nil
	}
	if err != nil {
		return nil, err
	}
	var res *Result
	err = u.do(ctx, "search", true, func(ctx context.Context, s *server) error {
		start := u.now()
		r, err := u.searchOn(ctx, s, req, filter)
		if err != nil {
			return err
		}
		if req.OfBind {
			s.times.searched(u.now().Sub(start))
		}
		res = r
		return nil
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

func (u *Upstream) searchOn(ctx context.Context, s *server, req SearchRequest, filter string) (*Result, error) {
	c, err := s.svc.get(ctx)
	if err != nil {
		return nil, err
	}
	healthy := true
	defer func() { s.svc.put(c, healthy) }()
	res := &Result{Server: s.url.String()}
	pageSize := uint32(500)
	if n := u.cfg.PageSize; n > 0 && n <= math.MaxUint32 {
		pageSize = uint32(n)
	}
	paging := ldap.NewControlPaging(pageSize)
	timeLimit := int(req.TimeLimit / time.Second)
	var size int64
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		lr := ldap.NewSearchRequest(req.Base, req.Scope.ldap(), ldap.NeverDerefAliases, req.SizeLimit, timeLimit, false, filter, req.Attrs, []ldap.Control{paging})
		sr, err := c.Search(lr)
		if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
			if ldap.IsErrorWithCode(err, ldap.LDAPResultReferral) {
				return nil, fmt.Errorf("%w: %w", ErrReferral, err)
			}
			healthy = !isConnError(err)
			return nil, err
		}
		res.Truncated = err != nil
		res.Pages++
		if sr != nil {
			res.Referrals += len(sr.Referrals)
			size += res.add(sr.Entries, req.NameOnly)
			if req.MaxBytes > 0 && size > req.MaxBytes {
				u.abandonPaging(c, lr, sr)
				return nil, ErrTooLarge
			}
		}
		if req.SizeLimit > 0 && len(res.Entries) >= req.SizeLimit {
			res.Truncated = res.Truncated || len(res.Entries) > req.SizeLimit
			res.Entries = res.Entries[:req.SizeLimit]
			u.abandonPaging(c, lr, sr)
			return res, nil
		}
		if res.Truncated || sr == nil {
			return res, nil
		}
		ctl := pagingControl(sr.Controls)
		if ctl == nil || len(ctl.Cookie) == 0 {
			return res, nil
		}
		paging.SetCookie(ctl.Cookie)
	}
}

// add appends the entries of one answer without the values of nameOnly and
// returns their bytes.
func (r *Result) add(entries []*ldap.Entry, nameOnly []string) int64 {
	var size int64
	for _, e := range entries {
		entry := convertEntry(e)
		for _, n := range nameOnly {
			if _, ok := entry.Attrs[n]; ok {
				entry.Attrs[n] = []string{""}
			}
		}
		r.Entries = append(r.Entries, entry)
		size += entry.size()
	}
	return size
}

// size is the number of bytes of the DN and the values of e.
func (e Entry) size() int64 {
	n := int64(len(e.DN))
	for _, vals := range e.Attrs {
		for _, v := range vals {
			n += int64(len(v))
		}
	}
	return n
}

// abandonPaging tells the server to drop the paging cursor (page size 0).
func (u *Upstream) abandonPaging(c ldapConn, lr *ldap.SearchRequest, sr *ldap.SearchResult) {
	if sr == nil {
		return
	}
	ctl := pagingControl(sr.Controls)
	if ctl == nil || len(ctl.Cookie) == 0 {
		return
	}
	stop := ldap.NewControlPaging(0)
	stop.SetCookie(ctl.Cookie)
	lr.Controls = []ldap.Control{stop}
	if _, err := c.Search(lr); err != nil {
		u.log.Debug("abandon paging", "err", err)
	}
}

// pagingControl extracts the paged results control, if any.
func pagingControl(controls []ldap.Control) *ldap.ControlPaging {
	ctl, ok := ldap.FindControl(controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
	if !ok {
		return nil
	}
	return ctl
}

func convertEntry(e *ldap.Entry) Entry {
	out := Entry{DN: e.DN, Attrs: make(map[string][]string, len(e.Attributes))}
	for _, a := range e.Attributes {
		out.Attrs[strings.ToLower(a.Name)] = append(out.Attrs[strings.ToLower(a.Name)], a.Values...)
	}
	return out
}

// RootDSE reads the root DSE of the first available server.
func (u *Upstream) RootDSE(ctx context.Context, attrs ...string) (*Entry, error) {
	res, err := u.Search(ctx, SearchRequest{Base: "", Scope: ScopeBase, Attrs: attrs})
	if err != nil {
		return nil, err
	}
	if len(res.Entries) == 0 {
		return nil, errors.New("rootdse: empty response")
	}
	e := res.Entries[0]
	return &e, nil
}

// UserBind authenticates a user on a bind-only connection (SPEC §4.3). A
// credential failure returns *BindError (never retried on another server);
// so does any other refusal of the server, with the reason upstream_error
// (BindError.DirectoryFault tells which of them are the directory's own).
// The password goes to one server: a connection failure before it was sent
// is retried on the next up server; after that the bind ends with
// ErrUnavailable, and with ErrNoAnswer as well when no answer came. An empty
// password is refused locally.
func (u *Upstream) UserBind(ctx context.Context, dn, password string) error {
	if password == "" {
		return &BindError{Reason: ReasonAnonymous, Err: ErrEmptyPassword}
	}
	if dn == "" {
		return &BindError{Reason: ReasonUnknownAccount, Err: errors.New("empty bind name")}
	}
	return u.do(ctx, "bind", true, func(ctx context.Context, s *server) error { return u.bindOn(ctx, s, dn, password) })
}

// bindOn sends the password to one server.
func (u *Upstream) bindOn(ctx context.Context, s *server, dn, password string) error {
	start := u.now()
	c, err := s.bind.get(ctx)
	if err != nil {
		return err
	}
	err = c.Bind(dn, password)
	if !isConnError(err) {
		s.times.asked(u.now().Sub(start))
	}
	switch {
	case err == nil:
		s.bind.put(c, true)
		return nil
	case ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials):
		s.bind.put(c, true)
		reason, data := ClassifyBindError(err)
		return &BindError{Reason: reason, Data: data, Err: err}
	case isConnError(err) || c.IsClosing():
		s.bind.put(c, false)
		return fmt.Errorf("%w: %w", ErrConnect, sentPassword(err))
	default:
		s.bind.put(c, true)
		return &BindError{Reason: ReasonUpstreamError, Err: err}
	}
}
