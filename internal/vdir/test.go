package vdir

import (
	"context"
	"fmt"
	"net"
	"time"

	"aldap/internal/listener"
	"aldap/internal/term"
)

// TestRequest describes a search run on behalf of a client for
// diagnostics (`aldap check --as-client`, POST /v1/profiles/{name}/test).
type TestRequest struct {
	Base   string
	Scope  listener.Scope
	Filter string
	Attrs  []string
	// SizeLimit caps the entries (0 = profile limit).
	SizeLimit int
	// By names the administrator of the admin console who runs the test:
	// a trap the test hits raises the alarm with that name. Quiet, set
	// with the permission of the server, raises none (SPEC §33.3).
	By    string
	Quiet bool
}

// UpstreamRequest is one directory search of a test: the subtree and the
// filter sent for it.
type UpstreamRequest struct {
	Base   string `json:"base"`
	Filter string `json:"filter"`
}

// TestResult is what the client would see plus the pipeline diagnostics.
type TestResult struct {
	Result  listener.Result
	Entries []listener.Entry
	// DeniedAttrs are requested attributes outside the allowlist;
	// DeniedTerms are filter attributes that were replaced by false.
	DeniedAttrs []string
	DeniedTerms []string
	// UpstreamFilter is the filter sent to the directory for the first
	// source ("" when none); UpstreamRequests lists the request of every
	// source; PostFilter is the part evaluated locally ("" when none).
	UpstreamFilter   string
	UpstreamRequests []UpstreamRequest
	PostFilter       string
	// UpstreamQueries counts the directory searches run.
	UpstreamQueries int
	// Honeytoken names the trap the search targeted ("" when none).
	Honeytoken string
	// Closed: the application gets no data of people (Options.Closed), so
	// the search finds nobody.
	Closed   bool
	Duration time.Duration
}

// Test runs the search pipeline without a client connection and without
// paging; events are emitted like for a real search from 127.0.0.1.
func (d *Directory) Test(ctx context.Context, req TestRequest) TestResult {
	c := listener.NewConn("c-test", d.rules.Name, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	c.SetBound(listener.Bound{Kind: listener.BindClient}) // simulates the application's bound session
	sc := &searchCtx{conn: c, start: d.now(), req: &listener.SearchRequest{Base: req.Base, Scope: req.Scope, Filter: req.Filter, Attrs: req.Attrs, SizeLimit: req.SizeLimit},
		by: req.By, quiet: req.Quiet}
	res, entries := d.search(ctx, sc)
	d.emitSearch(sc, res, len(entries))
	out := TestResult{Result: res, Entries: entries, DeniedAttrs: sc.denied, DeniedTerms: sc.terms, UpstreamQueries: sc.queries,
		Honeytoken: sc.trap, Closed: d.o.Closed, Duration: d.now().Sub(sc.start)}
	if sc.upstream != nil && !sc.upstream.IsFalse() {
		for _, rq := range sc.reqs {
			out.UpstreamRequests = append(out.UpstreamRequests, UpstreamRequest{Base: rq.base, Filter: rq.filter.String()})
		}
		if len(out.UpstreamRequests) > 0 {
			out.UpstreamFilter = out.UpstreamRequests[0].Filter
		}
	}
	if sc.post != nil {
		out.PostFilter = sc.post.String()
	}
	return out
}

// Evaluate runs the search pipeline like Test without the search event
// and the metrics (shadow rules, internal/record). Whatever else the
// pipeline reports goes to the directory's own Options, so a shadow
// directory is built without events, guard and observer.
func (d *Directory) Evaluate(ctx context.Context, req TestRequest) (listener.Result, []listener.Entry) {
	c := listener.NewConn("c-shadow", d.rules.Name, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	c.SetBound(listener.Bound{Kind: listener.BindClient})
	sc := &searchCtx{conn: c, start: d.now(), req: &listener.SearchRequest{Base: req.Base, Scope: req.Scope, Filter: req.Filter, Attrs: req.Attrs, SizeLimit: req.SizeLimit}}
	return d.search(ctx, sc)
}

// String renders the result as LDIF-like text with the diagnostics, for a
// terminal: a value with characters that are not printed is quoted, so no
// entry of the directory erases or forges a line.
func (r TestResult) String() string {
	s := ""
	for _, e := range r.Entries {
		s += "dn: " + term.Quoted(e.DN) + "\n"
		for _, a := range e.Attrs {
			for _, v := range a.Values {
				s += term.Quoted(a.Name) + ": " + term.Quoted(v) + "\n"
			}
		}
		s += "\n"
	}
	s += fmt.Sprintf("# result: %d, entries: %d, upstream_queries: %d, duration: %s\n", r.Result.Code, len(r.Entries), r.UpstreamQueries, r.Duration.Round(time.Millisecond))
	if r.UpstreamFilter != "" {
		s += "# upstream_filter: " + term.Quoted(r.UpstreamFilter) + "\n"
	}
	if len(r.UpstreamRequests) > 1 {
		for _, rq := range r.UpstreamRequests {
			s += "# upstream_request: " + term.Quoted(rq.Base) + " " + term.Quoted(rq.Filter) + "\n"
		}
	}
	if r.PostFilter != "" {
		s += "# post_filter: " + term.Quoted(r.PostFilter) + "\n"
	}
	if len(r.DeniedAttrs) > 0 {
		s += "# denied_attrs: " + term.Quoted(fmt.Sprint(r.DeniedAttrs)) + "\n"
	}
	if len(r.DeniedTerms) > 0 {
		s += "# denied_terms: " + term.Quoted(fmt.Sprint(r.DeniedTerms)) + "\n"
	}
	if r.Closed {
		s += "# closed: the application gets no data of people: its settings do not say where it keeps them (data_location, transfer_basis)\n"
	}
	if r.Honeytoken != "" {
		s += "# honeytoken: " + term.Quoted(r.Honeytoken) + "\n"
	}
	return s
}
