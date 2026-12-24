package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"runtime"

	"aldap/internal/diag"
	"aldap/internal/events"
	"aldap/internal/upstream"
)

// Parts of a bundle the process does not have.
var (
	errNoEvents  = errors.New("the events are not kept")
	errNoMetrics = errors.New("metrics are disabled")
)

// Bundle is the diagnostic bundle the core collects for the admin
// console (SPEC §33.3): the parts aldapctl bundle reads through the API,
// read in the process, with the same masking. Errors name the parts left
// out; Names are the account names the events of the bundle hold.
type Bundle struct {
	Files  []diag.File
	Errors map[string]string
	Names  []string
}

// Bundle collects the diagnostic bundle with the last n events (1 to
// diag.MaxEvents).
func (s *Server) Bundle(ctx context.Context, n int) Bundle {
	n = min(max(n, 1), diag.MaxEvents)
	out := Bundle{Errors: map[string]string{}}
	add := func(name string, data []byte) { out.Files = append(out.Files, diag.File{Name: name, Data: data}) }
	jsonFile := func(name string, v any) {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			out.Errors[name] = err.Error()
			return
		}
		add(name, append(b, '\n'))
	}
	jsonFile("status.json", s.statusView())
	jsonFile("version.json", map[string]string{"aldap": s.o.Version, "aldap_go": runtime.Version()})
	ready := map[string]any{"status": http.StatusOK, "body": map[string]string{"status": "ready"}}
	if !s.o.Backend.Ready() {
		ready = map[string]any{"status": http.StatusServiceUnavailable, "body": apiError{Error: "a proxy profile has no upstream server up", Code: "not_ready"}}
	}
	jsonFile("health.json", map[string]any{"healthz": map[string]any{"status": http.StatusOK, "body": map[string]string{"status": "ok"}}, "readyz": ready})
	ups := s.o.Backend.Upstreams()
	if ups == nil {
		ups = map[string][]upstream.ServerStatus{}
	}
	jsonFile("upstreams.json", ups)
	ps := s.o.Backend.Profiles()
	if ps == nil {
		ps = []ProfileInfo{}
	}
	jsonFile("profiles.json", ps)
	if text, err := s.o.Backend.ConfigTOML(); err != nil {
		out.Errors["config.toml"] = err.Error()
	} else if red, err := diag.RedactTOML(string(text)); err != nil {
		out.Errors["config.toml"] = err.Error()
	} else {
		add("config.toml", red)
	}
	if ev, names, err := s.bundleEvents(n); err != nil {
		out.Errors["events.jsonl"] = err.Error()
	} else {
		add("events.jsonl", ev)
		out.Names = names
	}
	if m, err := s.metricsText(ctx); err != nil {
		out.Errors["metrics.txt"] = err.Error()
	} else {
		add("metrics.txt", m)
	}
	return out
}

// bundleEvents returns the last n buffered events as JSON lines with
// secret keys masked, and the account names they hold.
func (s *Server) bundleEvents(n int) ([]byte, []string, error) {
	if s.o.Bus == nil {
		return nil, nil, errNoEvents
	}
	var since uint64
	if seq := s.o.Bus.Seq(); seq > uint64(n) { //nolint:gosec // n is 1..diag.MaxEvents
		since = seq - uint64(n) //nolint:gosec // see above
	}
	var recs []events.Record
	s.o.Bus.Each(since, func(r events.Record) bool {
		recs = append(recs, r)
		return len(recs) < n
	})
	var b bytes.Buffer
	for i := range recs {
		raw, err := json.Marshal(recs[i])
		if err != nil {
			return nil, nil, err
		}
		red, err := diag.RedactJSON(raw)
		if err != nil {
			return nil, nil, err
		}
		b.Write(red)
		b.WriteByte('\n')
	}
	return b.Bytes(), eventNames(recs), nil
}

// eventNames are the names of accounts the events hold.
func eventNames(recs []events.Record) []string {
	data := make([]map[string]any, 0, 2*len(recs))
	for i := range recs {
		data = append(data, map[string]any{"account": recs[i].Account}, recs[i].Data)
	}
	return diag.Names(data)
}

// metricsText is the answer of GET /metrics.
func (s *Server) metricsText(ctx context.Context) ([]byte, error) {
	if s.o.Metrics == nil {
		return nil, errNoMetrics
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "/metrics", nil)
	if err != nil {
		return nil, err
	}
	w := &memWriter{h: http.Header{}}
	s.o.Metrics.Handler().ServeHTTP(w, req)
	if w.code != 0 && w.code != http.StatusOK {
		return nil, errNoMetrics
	}
	return w.b.Bytes(), nil
}

// memWriter keeps an answer in memory.
type memWriter struct {
	h    http.Header
	b    bytes.Buffer
	code int
}

func (w *memWriter) Header() http.Header         { return w.h }
func (w *memWriter) Write(p []byte) (int, error) { return w.b.Write(p) }
func (w *memWriter) WriteHeader(code int)        { w.code = code }
