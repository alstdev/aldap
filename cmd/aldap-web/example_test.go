package main

import (
	"path/filepath"
	"slices"
	"testing"

	"aldap/internal/web"
)

// TestComposeExample_WebConfig: the configurations of the web containers
// in the examples (deploy/compose) are valid as they are: each serves
// HTTPS with its own certificate on the port the Compose file publishes,
// trusts no reverse proxy and answers to the host of its address only.
func TestComposeExample_WebConfig(t *testing.T) {
	for _, tc := range []struct{ dir, port string }{
		{filepath.Join("proxy-admin", "admin"), "8443"},
		{filepath.Join("vault", "admin"), "8443"},
		{filepath.Join("vault", "portal"), "8444"},
		{filepath.Join("standalone", "admin"), "8443"},
		{filepath.Join("standalone", "portal"), "8444"},
	} {
		t.Run(tc.dir, func(t *testing.T) {
			cfg, err := web.Load(filepath.Join("..", "..", "deploy", "compose", tc.dir, "web.toml"), nil)
			if err != nil {
				t.Fatal(err)
			}
			if !cfg.OwnTLS() || len(cfg.TrustedProxies) != 0 || cfg.ProxyProtocol {
				t.Errorf("own TLS %v, trusted_proxies %v, proxy_protocol %v", cfg.OwnTLS(), cfg.TrustedProxies, cfg.ProxyProtocol)
			}
			if cfg.Listen != ":"+tc.port {
				t.Errorf("listen %q, want :%s", cfg.Listen, tc.port)
			}
			host := "localhost:" + tc.port
			if cfg.Origin() != "https://"+host || !slices.Equal(cfg.AllowedHosts, []string{host}) {
				t.Errorf("base_url %q, allowed_hosts %v", cfg.BaseURL, cfg.AllowedHosts)
			}
		})
	}
}
