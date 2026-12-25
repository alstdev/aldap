package api

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
)

// TestStage38d_DeniedEveryRoute is scenario 480 (SPEC §43.9): a call of any
// route without a token, with an unknown one, without the right and from an
// address the token is not for is the event api_denied with its reason, and
// no part of an unknown token is in the event nor in the log.
func TestStage38d_DeniedEveryRoute(t *testing.T) {
	const unknown = "S3CR3T-unknown-9f1b7c2d4e6a8b0c1d3e5f7a"
	e := newEnv(t, func(a *config.API) { a.Metrics.Public = false })
	var logs strings.Builder
	e.s.denials.log = slog.New(slog.NewTextHandler(&logs, nil))
	for _, rt := range Routes() {
		if rt.Scope == ScopePublic {
			continue
		}
		path, body := routeCall(rt)
		type refused struct {
			token, name, reason string
			status              int
		}
		tries := []refused{
			{"", "", DeniedUnauthorized, http.StatusUnauthorized},
			{unknown, "", DeniedUnauthorized, http.StatusUnauthorized},
			{tokNetOnly, "netonly", DeniedSource, http.StatusForbidden},
		}
		switch rt.Scope {
		case ScopeIPC:
			tries = append(tries, refused{tokAdmin, "t-admin", DeniedIPCOnly, http.StatusForbidden})
		case ScopeEventsRead:
			tries = append(tries, refused{tokLocksR, "t-" + ScopeLocksRead, DeniedScope, http.StatusForbidden})
		default:
			tries = append(tries, refused{tokEvents, "t-" + ScopeEventsRead, DeniedScope, http.StatusForbidden})
		}
		for _, c := range tries {
			seen := len(e.records(events.APIDenied))
			if w := e.do(rt.Method, path, c.token, body); w.Code != c.status {
				t.Errorf("%s %s, %s: status %d, want %d", rt.Method, rt.Path, c.reason, w.Code, c.status)
			}
			e.s.denials.Flush()
			evs := e.records(events.APIDenied)[seen:]
			if len(evs) != 1 {
				t.Errorf("%s %s, %s: %d events", rt.Method, rt.Path, c.reason, len(evs))
				continue
			}
			ev, d := evs[0], evs[0].Data
			named, _ := d["token_name"].(string)
			if d["reason"] != c.reason || d["method"] != rt.Method || d["path"] != rt.Path || named != c.name || toFloat(d["count"]) != 1 || ev.ClientIP != "192.0.2.10" || ev.Level != events.LevelMedium {
				t.Errorf("%s %s, %s: %+v", rt.Method, rt.Path, c.reason, ev)
			}
			schematest.Check(t, ev)
			for i := range len(unknown) - 7 {
				if part := unknown[i : i+8]; strings.Contains(fmt.Sprint(ev), part) {
					t.Errorf("%s %s: the event has the part %q of the unknown token: %+v", rt.Method, rt.Path, part, ev)
				}
			}
		}
	}
	if strings.Contains(logs.String(), unknown[:12]) || strings.Contains(logs.String(), unknown[len(unknown)-6:]) {
		t.Error("the log has a part of the unknown token")
	}
}

// TestStage38d_DeniedFlood: the refusals of one kind from one address within
// a minute are one event with their number, sent when the minute ends; the
// first is in the log at once.
func TestStage38d_DeniedFlood(t *testing.T) {
	e := newEnv(t, nil)
	var logs strings.Builder
	e.s.denials.log, e.s.denials.every = slog.New(slog.NewTextHandler(&logs, nil)), 300*time.Millisecond
	from := func(addr string) {
		r := request("GET", "/v1/status", "", "")
		r.RemoteAddr = addr
		e.api.ServeHTTP(httptest.NewRecorder(), r)
	}
	for range 1000 {
		from("192.0.2.77:4000")
	}
	if n := len(e.records(events.APIDenied)); n != 0 {
		t.Errorf("%d events before the end of the minute", n)
	}
	if n := strings.Count(logs.String(), "api call refused"); n != 1 {
		t.Errorf("%d lines of the log for one kind of refusals, want 1", n)
	}
	for end := time.Now().Add(10 * time.Second); len(e.records(events.APIDenied)) == 0 && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
	}
	evs := e.records(events.APIDenied)
	if len(evs) != 1 || toFloat(evs[0].Data["count"]) != 1000 || evs[0].Data["since"] == "" {
		t.Fatalf("the flood: %+v", evs)
	}
}

// countSink sums the refusals of the events by address.
type countSink struct {
	n     map[string]int
	total int
}

func (s *countSink) Emit(ev events.Event) {
	n, _ := ev.Data["count"].(int)
	s.n[ev.ClientIP] += n
	s.total += n
}

// TestStage38d_DeniedBound: a flood from many addresses does not grow the
// table without end, and its refusals past the bound are still counted; the
// addresses of one IPv6 network are one source.
func TestStage38d_DeniedBound(t *testing.T) {
	sink := &countSink{n: map[string]int{}}
	d := NewDenials(sink, slog.New(slog.DiscardHandler), time.Now)
	add := func(ip string) { d.Add(Denial{Reason: DeniedUnauthorized, Method: "GET", Path: "/v1/status", IP: ip}) }
	add("2001:db8:0:1::1")
	add("2001:db8:0:1::2")
	const flood = 3 * maxDenials
	for i := range flood {
		add(fmt.Sprintf("198.51.%d.%d", i/250, i%250+1))
	}
	if n := len(d.m); n > maxDenials+1 {
		t.Errorf("%d kinds are counted, the bound is %d", n, maxDenials)
	}
	d.Flush()
	if sink.n["2001:db8:0:1::1"] != 2 {
		t.Errorf("one network of IPv6: %d refusals, want 2", sink.n["2001:db8:0:1::1"])
	}
	if sink.total != flood+2 {
		t.Errorf("%d refusals are in the events, want %d", sink.total, flood+2)
	}
}
