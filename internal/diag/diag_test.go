package diag

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"
)

const testToken = "S3CR3T-diag-token-3f9b2c7e1d4a8b6c"

func TestRedact(t *testing.T) {
	for _, k := range []string{"bind_password", "password", "token", "bot_token", "hmac_secret", "password_hash", "Authorization_token"} {
		if !IsSecretKey(k) {
			t.Errorf("%s not secret", k)
		}
	}
	for _, k := range []string{"bind_password_file", "token_env", "token_name", "account_hash", "same_password_hash_file", "key"} {
		if IsSecretKey(k) {
			t.Errorf("%s secret", k)
		}
	}
	if _, err := RedactTOML("[server"); err == nil {
		t.Error("broken TOML accepted")
	}
	// The Keyholder slot key is secret in its table; a lock key is not.
	kh, err := RedactTOML("[store.key.keyholder]\nkey = \"slot-key-material\"\n[x]\nkey = \"192.0.2.1\"\n")
	if err != nil || strings.Contains(string(kh), "slot-key-material") || !strings.Contains(string(kh), "192.0.2.1") {
		t.Errorf("keyholder key: %s %v", kh, err)
	}
	got, err := RedactJSON([]byte(`{"data":{"password":"x","list":[{"token":"y"}],"n":1}}`))
	if err != nil || strings.Contains(string(got), `"x"`) || strings.Contains(string(got), `"y"`) {
		t.Errorf("%s %v", got, err)
	}
	sinks, err := RedactTOML("[[events.webhook]]\nurl = \"https://collector.example.org/in?token=made-up-collector-token\"\n")
	if err != nil || strings.Contains(string(sinks), "made-up-collector-token") || !strings.Contains(string(sinks), "collector.example.org") {
		t.Errorf("the address of a webhook of the events: %s, %v", sinks, err)
	}
	hooks, err := RedactTOML("[[notify.webhook]]\nurl = \"https://hooks.example.org/x\"\n[notify.webhook.headers]\nAuthorization = \"Bearer abc\"\n")
	if err != nil || strings.Contains(string(hooks), "Bearer abc") {
		t.Errorf("headers: %s %v", hooks, err)
	}
	if string(Scrub([]byte("a "+testToken), testToken)) != "a ***" {
		t.Error("scrub")
	}
}

// TestWrite: the archive holds the manifest first and the files sorted,
// each 0600 under aldap-bundle/, with the token removed from every part.
func TestWrite(t *testing.T) {
	now := time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC)
	files := []File{{"status.json", []byte(`{"a":1}`)}, {"events.jsonl", []byte("x " + testToken + "\n")}}
	data, err := Write(files, Manifest{Format: Format, Created: now.Format(time.RFC3339), Aldap: "v1", Transport: TransportConsole}, testToken, now)
	if err != nil {
		t.Fatal(err)
	}
	if files[0].Name != "status.json" {
		t.Error("Write sorted the files of the caller")
	}
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var names []string
	parts := map[string]string{}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Mode != 0o600 || !h.ModTime.Equal(now) {
			t.Errorf("%s: mode %o, time %v", h.Name, h.Mode, h.ModTime)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
		parts[h.Name] = string(b)
	}
	if !slices.Equal(names, []string{"aldap-bundle/manifest.json", "aldap-bundle/events.jsonl", "aldap-bundle/status.json"}) {
		t.Fatalf("members %v", names)
	}
	if strings.Contains(parts["aldap-bundle/events.jsonl"], testToken) {
		t.Error("the token is in the bundle")
	}
	var man Manifest
	if err := json.Unmarshal([]byte(parts["aldap-bundle/manifest.json"]), &man); err != nil {
		t.Fatal(err)
	}
	if man.Transport != TransportConsole || man.Aldap != "v1" || man.Aldapctl != "" || !slices.Equal(man.Files, []string{"events.jsonl", "status.json"}) {
		t.Errorf("manifest %+v", man)
	}
	if strings.Contains(parts["aldap-bundle/manifest.json"], `"aldapctl"`) {
		t.Error("a bundle of the core names a version of aldapctl")
	}
}

// TestNames: every value of a field that names an account, once, lists
// included; other fields name no one.
func TestNames(t *testing.T) {
	data := []map[string]any{
		{"account": "alice.adams", "ip": "192.0.2.7", "reason": "bad"},
		{"target": "alice.adams", "by": "admin.one"},
		{"accounts": []any{"bob", " ", 7, "carol"}, "user": "dan@example.org"},
		{"other_account": "erin", "unknown_account": "frank", "service_account": "svc", "profile": "chat"},
		{"accounts": []string{"grace"}},
	}
	want := []string{"alice.adams", "admin.one", "dan@example.org", "bob", "carol", "erin", "frank", "grace"}
	if got := Names(data); !slices.Equal(got, want) {
		t.Errorf("names %v, want %v", got, want)
	}
}
