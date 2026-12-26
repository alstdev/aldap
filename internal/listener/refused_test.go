package listener

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/events"
)

// countingHandler is a handler that counts the refusals of the listener and
// limits them after the first allowed ones.
type countingHandler struct {
	fakeHandler
	allowed atomic.Int64
	binds   atomic.Int64
	search  atomic.Int64
}

func (h *countingHandler) Refused(_ context.Context, _ *Conn, op string) (Result, bool) {
	if op == "bind" {
		h.binds.Add(1)
	} else {
		h.search.Add(1)
	}
	if h.allowed.Add(-1) < 0 {
		return Result{Code: ldap.LDAPResultBusy}, false
	}
	return Result{}, true
}

// TestStage38d_ControlTypeInLog (N35): the type of a critical control and the
// name of an extended operation are texts of the client: what goes into the
// log and the events is bounded, and the refusals count towards the limits
// of the address.
func TestStage38d_ControlTypeInLog(t *testing.T) {
	t.Parallel()
	yes := true
	var logs bytes.Buffer
	h := &countingHandler{}
	h.allowed.Store(4)
	ts := start(t, Config{Profile: "p", MaxRequestBytes: 1 << 20, Handler: h, Logger: slog.New(slog.NewJSONHandler(&logs, nil))})
	nc, r := rawConn(t, ts.addr)
	w := &wire{nc: nc, r: r}
	long := strings.Repeat("\x01", 1000000)
	for i := range 6 {
		op, want := simpleBind("nobody"), ldap.LDAPResultUnavailableCriticalExtension
		if i%2 == 1 {
			op = searchAll(t)
		}
		if i >= 4 {
			want = ldap.LDAPResultBusy
		}
		if _, code := w.send(t, op, true, control(long, &yes, nil)); code != want {
			t.Errorf("request %d: code %d, want %d", i, code, want)
		}
	}
	if h.binds.Load() != 3 || h.search.Load() != 3 {
		t.Errorf("counted %d binds and %d searches, want 3 and 3", h.binds.Load(), h.search.Load())
	}
	if _, code := w.send(t, extended(strings.Repeat("9", 1000000)), true); code != ldap.LDAPResultUnwillingToPerform {
		t.Errorf("an extended operation: %d", code)
	}
	_ = nc.Close()
	denied := ts.ev.find(events.OpDenied)
	if len(denied) != 1 || denied[0].Data["oid"] != strings.Repeat("9", maxOID) {
		t.Errorf("op_denied: %d events", len(denied))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := ts.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if logs.Len() > 10000 {
		t.Errorf("the log took %d bytes", logs.Len())
	}
	if n := strings.Count(logs.String(), "unsupported critical control"); n != 4 {
		t.Errorf("%d lines of refusals, want 4", n)
	}
}

func TestClipOID(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"": "", "1.2.840.113556.1.4.319": "1.2.840.113556.1.4.319", strings.Repeat("1", 128): strings.Repeat("1", 128),
		strings.Repeat("1", 129): strings.Repeat("1", 128), strings.Repeat("1", 127) + "é": strings.Repeat("1", 127), "1\xff2": "12",
	} {
		if got := clipOID(in); got != want || !utf8.ValidString(got) {
			t.Errorf("%q: %q", in, got)
		}
	}
}
