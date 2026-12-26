package api

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"aldap/internal/events"
)

// TestBundle_Parts: the bundle of the core holds the parts aldapctl
// bundle reads through the API, the configuration masked, the last n
// events, and the account names of those events.
func TestBundle_Parts(t *testing.T) {
	e := newEnv(t, nil)
	e.be.cfgTOML = "[api]\nenabled = true\n[[upstream]]\nname = \"ad\"\nbind_password = \"S3CR3T-bundle-9911\"\n"
	e.bus.Emit(events.Event{Event: events.BindFail, Reason: "invalid_password", Account: "old.one", ClientIP: "192.0.2.1"})
	e.bus.Emit(events.Event{Event: events.BindFail, Reason: "invalid_password", Account: "alice.adams", ClientIP: "192.0.2.2"})
	e.bus.Emit(events.Event{Event: events.AdminAction, Data: map[string]any{"action": "block", "target": "bob", "by": "admin.one", "password": "S3CR3T-event-7720"}})
	b := e.s.Bundle(context.Background(), 2)
	parts := map[string]string{}
	names := make([]string, 0, len(b.Files))
	for _, f := range b.Files {
		names = append(names, f.Name)
		parts[f.Name] = string(f.Data)
	}
	slices.Sort(names)
	if want := []string{"config.toml", "events.jsonl", "health.json", "metrics.txt", "profiles.json", "status.json", "upstreams.json", "version.json"}; !slices.Equal(names, want) || len(b.Errors) != 0 {
		t.Fatalf("parts %v, errors %v", names, b.Errors)
	}
	for name, part := range parts {
		if strings.Contains(part, "S3CR3T") {
			t.Errorf("%s holds a secret:\n%s", name, part)
		}
	}
	if lines := strings.Split(strings.TrimSpace(parts["events.jsonl"]), "\n"); len(lines) != 2 || !strings.Contains(lines[0], "alice.adams") {
		t.Fatalf("the last two events: %q", parts["events.jsonl"])
	}
	if len(b.Records) != 2 || b.Records[0].Account != "alice.adams" || b.Records[1].Data["target"] != "bob" {
		t.Errorf("records %+v", b.Records)
	}
	var v map[string]string
	if err := json.Unmarshal([]byte(parts["version.json"]), &v); err != nil || v["aldap"] != "v1.2.3" || v["aldap_go"] == "" {
		t.Errorf("version %v %v", v, err)
	}
	if !strings.Contains(parts["health.json"], `"readyz"`) || !strings.Contains(parts["metrics.txt"], "# TYPE") || !strings.Contains(parts["status.json"], `"events_seq": 3`) {
		t.Errorf("health, metrics or status:\n%s\n%s", parts["health.json"], parts["status.json"])
	}

	// A configuration that does not parse and no metrics: the parts are
	// left out and the reasons named.
	e.be.cfgTOML = "[api"
	none := New(Options{Backend: e.be, Logger: e.s.o.Logger, Version: "v"})
	b = none.Bundle(context.Background(), 0)
	if b.Errors["config.toml"] == "" || b.Errors["metrics.txt"] == "" || b.Errors["events.jsonl"] == "" || len(b.Records) != 0 {
		t.Errorf("errors %v", b.Errors)
	}
}

// TestNoSecretsInOutput_ConsoleBundle: no secret of the configuration or
// of an event leaves through the bundle of the console, whatever the key
// that holds it.
func TestNoSecretsInOutput_ConsoleBundle(t *testing.T) {
	e := newEnv(t, nil)
	e.be.cfgTOML = `[[upstream]]
name = "ad"
bind_password = "S3CR3T-bind-4410"

[web.admin]
emergency_password_hash = "S3CR3T-hash-0212"

[[notify.webhook]]
url = "https://hooks.example.org/x"
headers = { Authorization = "Bearer S3CR3T-header-8830" }

[[notify.telegram]]
bot_token = "S3CR3T-token-5521"
`
	e.bus.Emit(events.Event{Event: events.AdminAction, Data: map[string]any{"action": "block", "target": "bob", "by": "admin.one",
		"password": "S3CR3T-event-1180", "api_token": "S3CR3T-event-2290", "totp_secret": "S3CR3T-event-3390"}})
	b := e.s.Bundle(context.Background(), 10)
	if b.Errors["config.toml"] != "" {
		t.Fatalf("the configuration was left out: %v", b.Errors)
	}
	for _, f := range b.Files {
		if strings.Contains(string(f.Data), "S3CR3T") {
			t.Errorf("%s holds a secret:\n%s", f.Name, f.Data)
		}
	}
}
