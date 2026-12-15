package listener

import (
	"crypto/tls"
	"testing"

	"github.com/go-ldap/ldap/v3"
	dto "github.com/prometheus/client_model/go"

	"aldap/internal/events"
	"aldap/internal/metrics"
)

// TestKeyExchange_Negotiated covers TESTING.md 192: a client that offers
// X25519MLKEM768 gets it, a classic client still connects, and the group of
// each connection shows in the metric and in session_summary.
func TestKeyExchange_Negotiated(t *testing.T) {
	for _, tc := range []struct {
		name      string
		transport string
		curves    []tls.CurveID // client side only; nil = Go's default list
		want      string
	}{
		{"ldaps-default", TransportLDAPS, nil, "X25519MLKEM768"},
		{"ldaps-classic", TransportLDAPS, []tls.CurveID{tls.X25519}, "X25519"},
		{"ldaps-p256", TransportLDAPS, []tls.CurveID{tls.CurveP256}, "CurveP256"},
		{"starttls-default", TransportLDAPStartTLS, nil, "X25519MLKEM768"},
		{"starttls-classic", TransportLDAPStartTLS, []tls.CurveID{tls.X25519}, "X25519"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := metrics.New("test", "", "")
			ts := start(t, Config{Profile: "p", Transport: tc.transport, Metrics: m})
			client := ts.clientTLS()
			client.CurvePreferences = tc.curves
			var c *ldap.Conn
			var err error
			if tc.transport == TransportLDAPS {
				c, err = ldap.DialURL("ldaps://"+ts.addr, ldap.DialWithTLSConfig(client))
			} else {
				c, err = ldap.DialURL("ldap://" + ts.addr)
				if err == nil {
					err = c.StartTLS(client)
				}
			}
			if err != nil {
				t.Fatalf("connect: %v", err)
			}
			if st, ok := c.TLSConnectionState(); !ok || st.CurveID.String() != tc.want {
				t.Errorf("client side: %v %v, want %s", st.CurveID, ok, tc.want)
			}
			if err := c.Bind("ok", "pw"); err != nil {
				t.Errorf("bind: %v", err)
			}
			if err := c.Bind("ok", "pw"); err != nil {
				t.Errorf("second bind: %v", err)
			}
			_ = c.Close()
			waitFor(t, func() bool { return len(ts.ev.find(events.SessionSummary)) == 1 })
			ev := ts.ev.find(events.SessionSummary)[0]
			if got := ev.Data["key_exchange"]; got != tc.want {
				t.Errorf("session_summary key_exchange = %v, want %s", got, tc.want)
			}
			if got := counterValue(t, m, "p", tc.want); got != 1 {
				t.Errorf("tls_key_exchange_total{group=%s} = %v, want 1 (once per connection)", tc.want, got)
			}
		})
	}
}

// TestKeyExchange_ClearText: a connection without TLS has no group.
func TestKeyExchange_ClearText(t *testing.T) {
	m := metrics.New("test", "", "")
	ts := start(t, Config{Profile: "p", Transport: TransportLDAP, Metrics: m})
	c := ts.dial(t)
	if err := c.Bind("ok", "pw"); err != nil {
		t.Fatalf("bind: %v", err)
	}
	_ = c.Close()
	waitFor(t, func() bool { return len(ts.ev.find(events.SessionSummary)) == 1 })
	if _, ok := ts.ev.find(events.SessionSummary)[0].Data["key_exchange"]; ok {
		t.Error("clear-text session_summary must not name a key exchange")
	}
	fams, err := m.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fams {
		if f.GetName() == "aldap_tls_key_exchange_total" && len(f.GetMetric()) != 0 {
			t.Errorf("clear text counted: %v", f.GetMetric())
		}
	}
}

func counterValue(t *testing.T, m *metrics.Metrics, profile, group string) float64 {
	t.Helper()
	var out dto.Metric
	if err := m.KeyExchange.WithLabelValues(profile, group).Write(&out); err != nil {
		t.Fatal(err)
	}
	return out.GetCounter().GetValue()
}
