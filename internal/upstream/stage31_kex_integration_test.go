//go:build integration

package upstream_test

import (
	"context"
	"log/slog"
	"testing"

	dto "github.com/prometheus/client_model/go"

	"aldap/internal/metrics"
	"aldap/internal/testdir"
	"aldap/internal/upstream"
)

// TestIntegration_KeyExchange covers TESTING.md 192 for the upstream side:
// LDAPS and StartTLS to a directory with Go's default groups negotiate
// X25519MLKEM768, and the metric names the server and the group.
func TestIntegration_KeyExchange(t *testing.T) {
	plain := testdir.StartFixture(t)
	secure := testdir.Start(t, testdir.WithDirectory(plain.Dir), testdir.WithTLS())
	for _, tc := range []struct {
		name     string
		srv      *testdir.Server
		startTLS bool
	}{{"ldaps", secure, false}, {"starttls", plain, true}} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := cfgFor(tc.srv)
			cfg.StartTLS, cfg.StartTLSRequired = tc.startTLS, tc.startTLS
			cfg.TLSCAFile = tc.srv.CAFile(t)
			cfg.TLSServerName = "localhost"
			m := metrics.New("test", "", "")
			u, err := upstream.New("ad-test", cfg, svcPW, upstream.Options{Events: &sink{}, Logger: slog.New(slog.DiscardHandler), Metrics: m})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(u.Close)
			res, err := u.Search(context.Background(), upstream.SearchRequest{Base: baseDN, Scope: upstream.ScopeBase})
			if err != nil || len(res.Entries) != 1 {
				t.Fatalf("search: %+v %v", res, err)
			}
			var out dto.Metric
			if err := m.UpstreamKeyExchange.WithLabelValues("ad-test", res.Server, "X25519MLKEM768").Write(&out); err != nil {
				t.Fatal(err)
			}
			if out.GetCounter().GetValue() < 1 {
				fams, _ := m.Gather()
				for _, f := range fams {
					if f.GetName() == "aldap_upstream_tls_key_exchange_total" {
						t.Logf("recorded: %v", f.GetMetric())
					}
				}
				t.Fatalf("upstream_tls_key_exchange_total{server=%s,group=X25519MLKEM768} not counted", res.Server)
			}
		})
	}
}
