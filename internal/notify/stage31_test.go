package notify

import (
	"strings"
	"testing"

	"aldap/internal/events"
)

// TestUpstreamDownTemplate_Cause: the message of upstream_down names the
// state and the cause, so a refusal of the service account reads apart from
// a server that cannot be reached (SPEC §32.4).
func TestUpstreamDownTemplate_Cause(t *testing.T) {
	e := newEnv(t, nil)
	ch, err := e.n.build(ntfyChannel("https://127.0.0.1:1"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		data map[string]any
		want []string
		not  []string
	}{
		{"refused", map[string]any{"server": "ldaps://dc1.example.org:636", "reason": "invalid credentials", "consecutive": 1,
			"state": "refused", "class": "service_bind", "reason_code": 49, "ad_data": "52e"},
			[]string{"upstream refused — ad ldaps://dc1.example.org:636", "Cause: service_bind (AD 52e)"}, nil},
		{"down", map[string]any{"server": "ldaps://dc1.example.org:636", "reason": "dial tcp: timeout", "consecutive": 3,
			"state": "down", "class": "timeout"},
			[]string{"upstream down — ad", "Cause: timeout"}, []string{"(AD"}},
		{"no cause", map[string]any{"server": "ldaps://dc1.example.org:636", "reason": "x", "consecutive": 3},
			[]string{"upstream down — ad"}, []string{"Cause:", "<no value>"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := events.Event{Event: events.UpstreamDown, Level: events.LevelHigh, Upstream: "ad", Data: tc.data}
			m, err := ch.render(e.n.data(e.record(ev), nil))
			if err != nil {
				t.Fatal(err)
			}
			out := m.text + m.subject + string(m.body)
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("missing %q in %q", w, out)
				}
			}
			for _, w := range tc.not {
				if strings.Contains(out, w) {
					t.Errorf("unexpected %q in %q", w, out)
				}
			}
		})
	}
}
