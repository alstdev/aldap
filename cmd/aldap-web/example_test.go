package main

import (
	"path/filepath"
	"slices"
	"testing"

	"aldap/internal/web"
)

// TestComposeExample_WebConfig: the configuration of the panel in the
// proxy-admin example (deploy/compose) is valid as it is: the panel serves
// HTTPS with its own certificate on the port the Compose file publishes,
// trusts no reverse proxy and answers to the host of its address only.
func TestComposeExample_WebConfig(t *testing.T) {
	cfg, err := web.Load(filepath.Join("..", "..", "deploy", "compose", "proxy-admin", "admin", "web.toml"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.OwnTLS() || len(cfg.TrustedProxies) != 0 || cfg.ProxyProtocol {
		t.Errorf("own TLS %v, trusted_proxies %v, proxy_protocol %v", cfg.OwnTLS(), cfg.TrustedProxies, cfg.ProxyProtocol)
	}
	if cfg.Listen != ":8443" {
		t.Errorf("listen %q, want :8443", cfg.Listen)
	}
	if cfg.Origin() != "https://localhost:8443" || !slices.Equal(cfg.AllowedHosts, []string{"localhost:8443"}) {
		t.Errorf("base_url %q, allowed_hosts %v", cfg.BaseURL, cfg.AllowedHosts)
	}
}
