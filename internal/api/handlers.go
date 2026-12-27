package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"aldap/internal/events"
	"aldap/internal/listener"
	"aldap/internal/ratelimit"
	"aldap/internal/upstream"
	"aldap/internal/vdir"
)

// Request limits.
const (
	maxJSONBody   = 64 << 10
	maxConfigBody = 4 << 20
	// DefaultLockDuration applies when POST /v1/locks has no duration.
	DefaultLockDuration = 15 * time.Minute
	// MaxLockDuration bounds manual locks.
	MaxLockDuration = 365 * 24 * time.Hour
	// DefaultLearn applies when POST /v1/baseline/{profile}/learn has no duration.
	DefaultLearn = 24 * time.Hour
	// MaxLearn bounds a learning period.
	MaxLearn          = 30 * 24 * time.Hour
	defaultEventLimit = 1000
	maxEventLimit     = 10000
)

// decodeJSON reads a bounded JSON body and rejects unknown fields; an empty
// body is accepted when optional.
func decodeJSON(w http.ResponseWriter, r *http.Request, v any, optional bool) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxJSONBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		if optional && errors.Is(err, io.EOF) {
			return true
		}
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body: "+err.Error())
		return false
	}
	return true
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request, _ *call) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleReadyz(w http.ResponseWriter, _ *http.Request, _ *call) {
	if !s.o.Backend.Ready() {
		writeError(w, http.StatusServiceUnavailable, "not_ready", "a proxy profile has no upstream server up")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request, _ *call) {
	if s.o.Metrics == nil {
		writeError(w, http.StatusNotFound, "not_found", "metrics are disabled")
		return
	}
	s.o.Metrics.Handler().ServeHTTP(w, r)
}

// upstreamServer is the Status view of one server (docs/openapi.yaml UpstreamServer).
type upstreamServer struct {
	URL                 string  `json:"url"`
	State               string  `json:"state"`
	ConsecutiveFailures int     `json:"consecutive_failures"`
	LastError           string  `json:"last_error,omitempty"`
	LatencyP50MS        float64 `json:"latency_p50_ms"`
	LatencyP95MS        float64 `json:"latency_p95_ms"`
	// Cause and Suspended tell why the server cannot be used (SPEC §32.4).
	Cause     *upstream.Cause `json:"cause,omitempty"`
	Suspended bool            `json:"suspended,omitempty"`
}

// WebContainer is one web container that called the core since its start.
type WebContainer struct {
	// Name is that of [[web.client]], App its role: portal or admin.
	Name string `json:"name"`
	App  string `json:"app"`
	// Egress tells which new outgoing connections of the container go to
	// the port of the core only: tcp_udp, tcp, or none when the kernel of
	// its host cannot limit them.
	Egress string `json:"egress"`
}

type status struct {
	Version       string                      `json:"version"`
	GoVersion     string                      `json:"go_version"`
	UptimeS       int64                       `json:"uptime_s"`
	Lockdown      bool                        `json:"lockdown"`
	Learning      bool                        `json:"learning"`
	Profiles      []string                    `json:"profiles"`
	Upstreams     map[string][]upstreamServer `json:"upstreams"`
	LocksActive   int                         `json:"locks_active"`
	AttacksActive int                         `json:"attacks_active"`
	EventsSeq     uint64                      `json:"events_seq"`
	// Mode is server.mode and Store the state of the store (SPEC §23.2).
	Mode  string `json:"mode,omitempty"`
	Store string `json:"store,omitempty"`
	// Replicas lists the copies of the replica profiles (SPEC §23.2).
	Replicas []ReplicaStatus `json:"replicas"`
	// Alerts are the states in which the server cannot work as it should
	// or is under attack (SPEC §42.2).
	Alerts []Alert `json:"alerts"`
	// WebContainers lists the web containers that called.
	WebContainers []WebContainer `json:"web_containers,omitempty"`
}

func ms(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request, c *call) {
	st := s.statusView()
	if !c.admin {
		st.Alerts = AlertsBelowAdmin(st.Alerts)
	}
	writeJSON(w, http.StatusOK, st)
}

// statusView is the answer of GET /v1/status.
func (s *Server) statusView() status {
	st := status{Version: s.o.Version, GoVersion: runtime.Version(), UptimeS: int64(s.o.Now().Sub(s.started) / time.Second), Profiles: []string{}, Upstreams: map[string][]upstreamServer{}}
	for _, p := range s.o.Backend.Profiles() {
		st.Profiles = append(st.Profiles, p.Name)
	}
	for name, servers := range s.o.Backend.Upstreams() {
		list := make([]upstreamServer, 0, len(servers))
		for _, ss := range servers {
			list = append(list, upstreamServer{URL: ss.URL, State: ss.State.String(), ConsecutiveFailures: ss.ConsecutiveFail, LastError: ss.LastError,
				LatencyP50MS: ms(ss.P50), LatencyP95MS: ms(ss.P95), Cause: ss.Cause, Suspended: ss.Suspended})
		}
		st.Upstreams[name] = list
	}
	if s.o.Limiter != nil {
		st.Lockdown, _ = s.o.Limiter.Lockdown()
		st.LocksActive = len(s.o.Limiter.Locks())
	}
	if s.o.IDs != nil {
		st.AttacksActive = len(s.o.IDs.Attacks())
		st.Learning = s.o.IDs.Learning()
	}
	if s.o.Bus != nil {
		st.EventsSeq = s.o.Bus.Seq()
	}
	if s.o.Vault != nil {
		vs := s.o.Vault.StoreStatus()
		st.Mode, st.Store = vs.Mode, vs.State
	}
	st.WebContainers = s.o.Backend.WebContainers()
	if st.Replicas = s.o.Backend.Replicas(); st.Replicas == nil {
		st.Replicas = []ReplicaStatus{}
	}
	if st.Alerts = s.o.Backend.Alerts(); st.Alerts == nil {
		st.Alerts = []Alert{}
	}
	return st
}

func (s *Server) handleUpstreams(w http.ResponseWriter, _ *http.Request, _ *call) {
	out := s.o.Backend.Upstreams()
	if out == nil {
		out = map[string][]upstream.ServerStatus{}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleProfiles(w http.ResponseWriter, _ *http.Request, _ *call) {
	out := s.o.Backend.Profiles()
	if out == nil {
		out = []ProfileInfo{}
	}
	writeJSON(w, http.StatusOK, out)
}

// lock is the API view of a lock (docs/openapi.yaml Lock).
type lock struct {
	Target   string    `json:"target"`
	Key      string    `json:"key"`
	Scope    string    `json:"scope"`
	Until    time.Time `json:"until"`
	Failures int       `json:"failures"`
	Source   string    `json:"source"`
	Reason   string    `json:"reason,omitempty"`
	Profile  string    `json:"profile,omitempty"`
	// AdminOnly: an administrator set it by hand, so only one lifts it.
	AdminOnly bool `json:"admin_only,omitempty"`
}

func lockOf(l ratelimit.LockInfo) lock {
	return lock{Target: l.Target, Key: l.Key, Scope: l.Scope, Until: l.Until.UTC(), Failures: l.Failures, Source: l.Source, Reason: l.Reason, Profile: l.Profile, AdminOnly: l.Admin}
}

func (s *Server) handleLocks(w http.ResponseWriter, _ *http.Request, _ *call) {
	locks := s.o.Limiter.Locks()
	out := make([]lock, 0, len(locks))
	for _, l := range locks {
		out = append(out, lockOf(l))
	}
	writeJSON(w, http.StatusOK, out)
}

// lockKey validates a target and normalizes the key (IP addresses in
// canonical form, accounts as the limiter stores them).
func lockKey(target, key string) (string, error) {
	key = strings.TrimSpace(key)
	switch target {
	case ratelimit.TargetIP:
		a, err := netip.ParseAddr(key)
		if err != nil {
			return "", fmt.Errorf("key %q is not an IP address", key)
		}
		return a.Unmap().String(), nil
	case ratelimit.TargetAccount:
		if key == "" || len(key) > 512 {
			return "", errors.New("key must be 1–512 characters")
		}
		// The key the bind path counts the account under: any form of the
		// name (UPN, DOMAIN\user, bare) reaches the same lock.
		if key = ratelimit.AccountKey(key); key == "" {
			return "", errors.New("key does not name an account")
		}
		return key, nil
	}
	return "", fmt.Errorf("target %q: use ip or account", target)
}

type lockRequest struct {
	Target   string `json:"target"`
	Key      string `json:"key"`
	Duration string `json:"duration"`
	Reason   string `json:"reason"`
}

func (s *Server) handleLockCreate(w http.ResponseWriter, r *http.Request, c *call) {
	var req lockRequest
	if !decodeJSON(w, r, &req, false) {
		return
	}
	key, err := lockKey(req.Target, req.Key)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	d := DefaultLockDuration
	if req.Duration != "" {
		if d, err = time.ParseDuration(req.Duration); err != nil || d <= 0 || d > MaxLockDuration {
			writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("duration %q: a positive Go duration up to %s", req.Duration, MaxLockDuration))
			return
		}
	}
	if len(req.Reason) > 512 {
		writeError(w, http.StatusBadRequest, "bad_request", "reason is longer than 512 bytes")
		return
	}
	if req.Target == ratelimit.TargetAccount && s.o.LockGuard != nil {
		if err := s.o.LockGuard.LockAllowed(key, c.role()); err != nil {
			s.roleError(w, r, c, "lock", req.Target+":"+key, err)
			return
		}
	}
	s.o.Limiter.Lock(req.Target, key, s.o.Now().Add(d), ratelimit.SourceAPI, req.Reason, c.admin)
	for _, l := range s.o.Limiter.Locks() {
		if l.Target == req.Target && l.Key == key {
			writeJSON(w, http.StatusCreated, lockOf(l))
			return
		}
	}
	// The lock table is full (the limiter logged it).
	writeError(w, http.StatusServiceUnavailable, "lock_table_full", "the lock could not be recorded")
}

func (s *Server) handleLockDelete(w http.ResponseWriter, r *http.Request, c *call) {
	target := r.PathValue("target")
	key, err := lockKey(target, r.PathValue("key"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	q := r.URL.Query()
	ok, err := s.o.Limiter.UnlockScope(target, key, q.Get("scope"), q.Get("profile"), ratelimit.SourceAPI, c.admin)
	if errors.Is(err, ratelimit.ErrAdminLock) {
		s.roleError(w, r, c, "unlock", target+":"+key, fmt.Errorf("%w: %w", ErrAdminOnly, err))
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "no active lock for "+target+" "+key)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleLockdown(w http.ResponseWriter, r *http.Request, _ *call) {
	var req struct {
		State string `json:"state"`
	}
	if !decodeJSON(w, r, &req, false) {
		return
	}
	if req.State != "on" && req.State != "off" {
		writeError(w, http.StatusBadRequest, "bad_request", "state must be on or off")
		return
	}
	s.o.Limiter.SetLockdown(req.State == "on", ratelimit.SourceAPI)
	on, src := s.o.Limiter.Lockdown()
	writeJSON(w, http.StatusOK, map[string]any{"lockdown": on, "source": src})
}

// eventFilter parses types=a,b (empty = all kinds).
func eventFilter(r *http.Request) map[string]bool {
	v := strings.TrimSpace(r.URL.Query().Get("types"))
	if v == "" {
		return nil
	}
	m := map[string]bool{}
	for _, t := range strings.Split(v, ",") {
		if t = strings.TrimSpace(t); t != "" {
			m[t] = true
		}
	}
	return m
}

func keep(types map[string]bool, r events.Record) bool { return types == nil || types[r.Event] }

// handleEvents serves GET /v1/events: the records of the buffer after
// the sequence number after, or a selection of sign-ins (SPEC §38.5).
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request, _ *call) {
	q, msg := parseEventQuery(r, s.o.Now())
	if msg != "" {
		writeError(w, http.StatusBadRequest, "bad_request", msg)
		return
	}
	if q.signin != nil {
		s.handleSignins(w, r, q.signin)
		return
	}
	out, kept, err := s.newestEvents(&q)
	if err != nil {
		vaultError(w, err)
		return
	}
	if kept {
		w.Header().Set(EventsSourceHeader, EventsFromHistory)
		writeJSON(w, http.StatusOK, out)
		return
	}
	out = []events.Record{}
	// Walk the ring in place: only the records answered are copied.
	s.o.Bus.Each(q.after, func(rec events.Record) bool {
		if keep(q.types, rec) {
			out = append(out, rec)
		}
		return len(out) < q.limit
	})
	if q.bundle && s.o.Vault != nil {
		// As in the bundle of the console: whom the events name is recorded
		// before they are handed out (SPEC §27.6).
		if err := s.o.Vault.DiagnosticsPeople(r.Context(), out); err != nil {
			vaultError(w, err)
			return
		}
	}
	w.Header().Set(EventsSourceHeader, EventsFromBuffer)
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleConfigGet(w http.ResponseWriter, _ *http.Request, _ *call) {
	b, err := s.o.Backend.ConfigTOML()
	if err != nil {
		backendError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/toml")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b) //nolint:errcheck // the client may be gone
}

func (s *Server) handleConfigPut(w http.ResponseWriter, r *http.Request, _ *call) {
	dry, err := boolParam(r, "dry_run")
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxConfigBody))
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "too_large", fmt.Sprintf("the configuration exceeds %d bytes", maxConfigBody))
		return
	}
	if dry {
		if err := s.o.Backend.ValidateConfig(r.Context(), body); err != nil {
			backendError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, ApplyResult{OK: true, DryRun: true})
		return
	}
	res, err := s.o.Backend.ApplyConfig(r.Context(), body)
	if err != nil {
		backendError(w, err)
		return
	}
	res.OK = true
	writeJSON(w, http.StatusOK, res)
}

// boolParam reads an optional boolean query parameter.
func boolParam(r *http.Request, name string) (bool, error) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return false, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s must be true or false", name)
	}
	return b, nil
}

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request, _ *call) {
	if err := s.o.Backend.Reload(r.Context()); err != nil {
		backendError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleSync(w http.ResponseWriter, r *http.Request, _ *call) {
	if err := s.o.Backend.Sync(r.Context(), r.PathValue("name")); err != nil {
		backendError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "sync started"})
}

// handleUpstreamCheck checks the servers of a directory again at once
// (SPEC §32.4, «Check now»).
func (s *Server) handleUpstreamCheck(w http.ResponseWriter, r *http.Request, _ *call) {
	c, ok := s.o.Backend.(UpstreamChecker)
	if !ok {
		backendError(w, ErrNotImplemented)
		return
	}
	if err := c.CheckUpstream(r.PathValue("name")); err != nil {
		backendError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "check started"})
}

func (s *Server) handleRecord(w http.ResponseWriter, r *http.Request, _ *call) {
	var req struct {
		State string `json:"state"`
	}
	if !decodeJSON(w, r, &req, false) {
		return
	}
	if req.State != "on" && req.State != "off" {
		writeError(w, http.StatusBadRequest, "bad_request", "state must be on or off")
		return
	}
	if err := s.o.Backend.Record(r.Context(), r.PathValue("name"), req.State == "on"); err != nil {
		backendError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"record": req.State})
}

// TestRequest is the body of POST /v1/profiles/{name}/test: a search as
// a client of the profile would send it.
type TestRequest struct {
	Base      string   `json:"base"`
	Scope     string   `json:"scope"`
	Filter    string   `json:"filter"`
	Attrs     []string `json:"attrs"`
	SizeLimit int      `json:"size_limit"`
}

// TestEntry is one entry a client would get.
type TestEntry struct {
	DN    string              `json:"dn"`
	Attrs map[string][]string `json:"attrs"`
}

// TestResponse is what a client of the profile would see, with the
// diagnostics.
type TestResponse struct {
	ResultCode      int         `json:"result_code"`
	Entries         []TestEntry `json:"entries"`
	DeniedAttrs     []string    `json:"denied_attrs"`
	DeniedTerms     []string    `json:"denied_terms"`
	UpstreamQueries int         `json:"upstream_queries"`
	EffectiveFilter string      `json:"effective_filter"`
	// UpstreamRequests lists the search of every source (base, filter).
	UpstreamRequests []TestUpstreamRequest `json:"upstream_requests,omitempty"`
	PostFilter       string                `json:"post_filter,omitempty"`
	Honeytoken       string                `json:"honeytoken,omitempty"`
	// Closed: the application gets no data of people, so the search finds
	// nobody (SPEC §47.5).
	Closed     bool    `json:"closed,omitempty"`
	DurationMS float64 `json:"duration_ms"`
}

// TestUpstreamRequest is one search sent to the directory.
type TestUpstreamRequest struct {
	Base   string `json:"base"`
	Filter string `json:"filter"`
}

func parseScope(s string) (listener.Scope, bool) {
	switch strings.ToLower(s) {
	case "base":
		return listener.ScopeBase, true
	case "one", "onelevel":
		return listener.ScopeOne, true
	case "", "sub", "subtree":
		return listener.ScopeSub, true
	}
	return 0, false
}

// ParseTest checks a TestRequest; false for a request without a filter,
// with an unknown scope or a negative size limit.
func ParseTest(req *TestRequest) (vdir.TestRequest, bool) {
	scope, ok := parseScope(req.Scope)
	if !ok || req.Filter == "" || req.SizeLimit < 0 {
		return vdir.TestRequest{}, false
	}
	return vdir.TestRequest{Base: req.Base, Scope: scope, Filter: req.Filter, Attrs: req.Attrs, SizeLimit: req.SizeLimit}, true
}

// TestResponseOf renders the result of a test.
func TestResponseOf(res *vdir.TestResult) TestResponse {
	out := TestResponse{ResultCode: res.Result.Code, Entries: []TestEntry{}, DeniedAttrs: nonNil(res.DeniedAttrs), DeniedTerms: nonNil(res.DeniedTerms),
		UpstreamQueries: res.UpstreamQueries, EffectiveFilter: res.UpstreamFilter, PostFilter: res.PostFilter, Honeytoken: res.Honeytoken, Closed: res.Closed, DurationMS: ms(res.Duration)}
	for _, rq := range res.UpstreamRequests {
		out.UpstreamRequests = append(out.UpstreamRequests, TestUpstreamRequest{Base: rq.Base, Filter: rq.Filter})
	}
	for _, e := range res.Entries {
		te := TestEntry{DN: e.DN, Attrs: map[string][]string{}}
		for _, a := range e.Attrs {
			te.Attrs[a.Name] = append(te.Attrs[a.Name], a.Values...)
		}
		out.Entries = append(out.Entries, te)
	}
	return out
}

func (s *Server) handleTest(w http.ResponseWriter, r *http.Request, _ *call) {
	var req TestRequest
	if !decodeJSON(w, r, &req, false) {
		return
	}
	tr, ok := ParseTest(&req)
	if !ok {
		writeError(w, http.StatusBadRequest, "bad_request", "filter is required, scope is base, one or sub, size_limit is not negative")
		return
	}
	res, err := s.o.Backend.Test(r.Context(), r.PathValue("name"), tr)
	if err != nil {
		backendError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, TestResponseOf(&res))
}

// nonNil makes an empty list encode as [] rather than null.
func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func (s *Server) hasProfile(name string) bool {
	for _, p := range s.o.Backend.Profiles() {
		if p.Name == name {
			return true
		}
	}
	return false
}

func (s *Server) handleLearn(w http.ResponseWriter, r *http.Request, _ *call) {
	var req struct {
		Duration string `json:"duration"`
	}
	if !decodeJSON(w, r, &req, true) {
		return
	}
	name := r.PathValue("profile")
	if !s.hasProfile(name) {
		writeError(w, http.StatusNotFound, "not_found", "unknown profile "+name)
		return
	}
	d := DefaultLearn
	if req.Duration != "" {
		var err error
		if d, err = time.ParseDuration(req.Duration); err != nil || d <= 0 || d > MaxLearn {
			writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("duration %q: a positive Go duration up to %s", req.Duration, MaxLearn))
			return
		}
	}
	s.o.IDs.Learn(d)
	writeJSON(w, http.StatusAccepted, map[string]any{"learning": true, "until": s.o.Now().Add(d).UTC(), "scope": "process"})
}

// sortedReasons lists the hit kinds of an indicator.
func sortedReasons(hits map[string]int) []string {
	out := make([]string, 0, len(hits))
	for k := range hits {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
