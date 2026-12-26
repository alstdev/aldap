//go:build integration

package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"syscall"
	"testing"

	"aldap/internal/events"
)

// lastReload reads the last event config_reload: whether the configuration
// was taken, and why not.
func lastReload(t *testing.T, list []events.Record) (bool, string) {
	t.Helper()
	if len(list) == 0 {
		t.Fatal("no event config_reload")
	}
	last := list[len(list)-1]
	return last.Data["ok"] == true, fmt.Sprint(last.Data["errors"])
}

// reloads are the events config_reload in the log of a bench.
func reloads(b *webBench) []events.Record {
	var out []events.Record
	for _, line := range strings.Split(b.logs.String(), "\n") {
		var rec events.Record
		if json.Unmarshal([]byte(line), &rec) == nil && rec.Event == events.ConfigReload {
			out = append(out, rec)
		}
	}
	return out
}

// settingOf reads a string setting of a configuration file.
func settingOf(t *testing.T, path, key string) string {
	t.Helper()
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(src), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), key+" = "); ok {
			return strings.Trim(v, `"`)
		}
	}
	t.Fatalf("no %s in %s", key, path)
	return ""
}

// TestStage38f_ReloadRefusesAPIToken: a configuration with a token of the
// API that cannot be used is refused with the name of the key, by a reload
// and by PUT /v1/config alike, and nothing of it is in force: not the
// tokens it takes away either. Corrected, it is taken.
func TestStage38f_ReloadRefusesAPIToken(t *testing.T) {
	short := t.TempDir() + "/short"
	if err := os.WriteFile(short, []byte("too-short\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const ops = "token = \"" + tAdminToken + "\""
	for name, tt := range map[string]struct{ old, new, key string }{
		"variable not set": {ops, `token_env = "ALDAP_TEST_TOKEN_NOT_SET"`, "api.token[0].token"},
		"file too short":   {ops, `token_file = "` + short + `"`, "api.token[0].token"},
		"equal token":      {ops, `token_env = "ALDAP_TEST_API_EVENTS"`, "api.token[1].token"},
		"another slip":     {`token_env = "ALDAP_TEST_API_EVENTS"`, `token_env = "ALDAP_TEST_API_EVENTS_NEW"`, "api.token[1].token"},
	} {
		for _, way := range []string{"reload", "put"} {
			t.Run(name+"/"+way, func(t *testing.T) {
				s := startServed(t, "")
				src, err := os.ReadFile(s.path)
				if err != nil {
					t.Fatal(err)
				}
				body := strings.Replace(string(src), tt.old, tt.new, 1)
				if body == string(src) {
					t.Fatal("the token is not replaced")
				}
				apply := func(body string) (int, string) {
					method, path := http.MethodPut, "/v1/config"
					if way == "reload" {
						if err := os.WriteFile(s.path, []byte(body), 0o600); err != nil {
							t.Fatal(err)
						}
						method, path, body = http.MethodPost, "/v1/reload", ""
					}
					code, answer := s.do(t, method, path, tAdminToken, body)
					return code, string(answer)
				}
				code, answer := apply(body)
				if code != http.StatusBadRequest || !strings.Contains(answer, "invalid_config") || !strings.Contains(answer, tt.key) {
					t.Errorf("the change: %d %s, want it refused with %s", code, answer, tt.key)
				}
				if way == "put" {
					// The check finds it before the file is touched.
					if now, _ := os.ReadFile(s.path); string(now) != string(src) || len(backups(t, s.path)) != 0 {
						t.Error("the file was touched")
					}
					if code, answer := s.do(t, http.MethodPut, "/v1/config?dry_run=true", tAdminToken, body); code != http.StatusBadRequest || !strings.Contains(string(answer), tt.key) {
						t.Errorf("the check: %d %s", code, answer)
					}
				} else if ok, why := lastReload(t, s.events(t, events.ConfigReload)); ok || !strings.Contains(why, tt.key) {
					t.Errorf("config_reload: ok %v, %s", ok, why)
				}
				for _, tok := range []string{tAdminToken, tEventsToken} {
					if code, _ := s.do(t, http.MethodGet, "/v1/events", tok, ""); code != http.StatusOK {
						t.Errorf("a token of the configuration in force: %d", code)
					}
				}
				if code, answer := apply(strings.Replace(string(src), "\""+tAdminToken+"\"", "\""+strings.Repeat("n", 40)+"\"", 1)); code != http.StatusOK {
					t.Fatalf("corrected: %d %s", code, answer)
				}
				if code, _ := s.do(t, http.MethodGet, "/v1/config", tAdminToken, ""); code != http.StatusUnauthorized {
					t.Errorf("the replaced token after a reload that was taken: %d", code)
				}
			})
		}
	}
}

// TestStage38f_ReloadRefusesWebSecrets: the same for the token of a web
// container and the values of the emergency administrator.
func TestStage38f_ReloadRefusesWebSecrets(t *testing.T) {
	for name, tt := range map[string]struct{ value, key string }{
		"token": {"short\n", "web.client[0].token"},
		"hash":  {"new-password-in-clear\n", "web.admin.emergency_password_hash"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newWebBench(t, "")
			r := b.start(t)
			file := b.tokenFile
			if name == "hash" {
				file = settingOf(t, b.path, "emergency_password_hash_file")
			}
			good, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			reload := func(value string) (bool, string) {
				t.Helper()
				if err := os.WriteFile(file, []byte(value), 0o600); err != nil {
					t.Fatal(err)
				}
				before := len(reloads(b))
				r.sigs <- syscall.SIGHUP
				waitFor(t, func() bool { return len(reloads(b)) > before })
				return lastReload(t, reloads(b))
			}
			if ok, why := reload(tt.value); ok || !strings.Contains(why, tt.key) || strings.Contains(why, strings.TrimSpace(tt.value)) {
				t.Errorf("config_reload: ok %v, %s", ok, why)
			}
			if code, _ := r.login(t, tRescuePass, ""); code != http.StatusOK {
				t.Errorf("under the configuration in force: %d", code)
			}
			if name == "hash" {
				if ok, why := reload(string(good)); !ok {
					t.Errorf("corrected: %s", why)
				}
				return
			}
			if ok, why := reload(strings.Repeat("n", 40) + "\n"); !ok {
				t.Errorf("corrected: %s", why)
			}
			if code, _ := r.login(t, tRescuePass, ""); code != http.StatusUnauthorized {
				t.Errorf("the replaced token after a reload that was taken: %d", code)
			}
		})
	}
}
