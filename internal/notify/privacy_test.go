package notify

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aldap/internal/config"
	"aldap/internal/events"
)

// Values a notification must never carry (SPEC §3.4 «[notify]»): an account
// name, its hash, a client address, a connection id, a DN, the name of an
// administrator, free text typed by a person.
const (
	pdAccount = "pd-account-name"
	pdHash    = "pd-account-hash"
	pdIP      = "192.0.2.77"
	pdConn    = "pd-conn-id"
	pdDN      = "cn=pd-person,ou=people,dc=example,dc=org"
	pdAdmin   = "pd-admin-name"
	pdText    = "pd free text typed by a person"
	pdMail    = "pd-person@example.org"
)

var pdMarkers = []string{pdAccount, pdHash, pdIP, "192\\.0\\.2\\.77", pdConn, "pd-person", pdAdmin, "pd free text", "pd\\-account", "pd\\-admin"}

// pdEvent is an event of the given type with personal data in every place an
// event of any type may carry it.
func pdEvent(kind string) events.Event {
	target := pdAccount // admin_action, web_blocked: the account acted upon
	if kind == events.Lock || kind == events.Unlock {
		target = "account"
	}
	// data.reason is free text of a person in local_block_set and others;
	// the server's error (upstream_*) or a code (store_*, breached_*) where it is kept.
	reason := pdText
	switch kind {
	case events.UpstreamDown, events.UpstreamUp:
		reason = "dial tcp 198.51.100.10:636: connection refused"
	case events.StoreLocked, events.StoreUnlocked:
		reason = "wrong_key"
	case events.PrivacySealFailed, events.EndedAccessFailed:
		reason = "unavailable"
	case events.PrivacyLogMismatch, events.LogMismatch:
		reason = "changed"
	case events.StoreBackupFailed:
		reason = "write"
	case events.BreachedListFailed:
		reason = "timeout"
	case events.RecipientBlocked:
		reason = "no_place"
	case events.AccountHeld:
		reason = events.HeldName
	}
	return events.Event{Event: kind, Level: events.LevelHigh, Profile: "app", ConnID: pdConn, ClientIP: pdIP, ClientPort: 40123,
		Account: pdAccount, Reason: pdText, Upstream: "ad",
		Data: map[string]any{
			"account": pdAccount, "key": pdAccount, "target": target, "by": pdAdmin, "dn": pdDN, "mail": pdMail,
			"ips": []string{pdIP, "192.0.2.78"}, "reason": reason, "source": "ratelimit", "kind": "spray", "attack_id": "a1",
			"accounts": []string{pdAccount}, "names": map[string]any{"x": pdAccount}, "op": "bind", "until": "2026-10-23T10:15:00Z",
			"subject": "CN=" + pdAccount + ",emailAddress=" + pdMail, "server": "ldaps://dc1.example.org:636", "state": "on",
			"base": pdDN, "filter_norm": "(uid=" + pdAccount + ")", "added": []string{pdDN}, "errors": []string{pdText},
		}}
}

func leaks(out string) string {
	for _, m := range pdMarkers {
		if strings.Contains(out, m) {
			return m
		}
	}
	if strings.Contains(out, "client_port") || strings.Contains(out, "40123") {
		return "client_port"
	}
	return ""
}

// TestNotify_NoPersonalData: no event type, on no channel type, with the
// built-in templates, a template_dir that prints the whole record, a subject
// and a body template that print the whole record, or the default webhook
// body, carries personal data; a digest neither.
func TestNotify_NoPersonalData(t *testing.T) {
	dir := t.TempDir()
	// The number of sources stands first: a message is cut at the limit of
	// its channel, and the digest names every type of event.
	whole := `{{with .Digest}}Sources={{.Sources}} {{end}}{{json .}} {{.Account}} {{.AccountHash}} {{.ClientIP}} {{.ConnID}} {{range $k, $v := .Data}}{{$k}}={{json $v}} {{end}}`
	for _, name := range []string{"default", "digest", "lock", "honeytoken", "attack_start"} {
		if err := os.WriteFile(filepath.Join(dir, name+".tmpl"), []byte(whole), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	e := newEnv(t, nil)
	builtIn := []config.Channel{tgChannel("https://127.0.0.1:1"), virolaChannel("https://127.0.0.1:1"), ntfyChannel("https://127.0.0.1:1"),
		emailChannel(25, "tls"), webhookChannel("https://127.0.0.1:1")}
	custom := tgChannel("https://127.0.0.1:1")
	custom.Name, custom.TemplateDir, custom.ParseMode = "custom", dir, "none"
	mail := emailChannel(25, "tls")
	mail.Name, mail.SubjectTemplate = "mail-whole", whole
	body := webhookChannel("https://127.0.0.1:1")
	body.Name, body.BodyTemplate = "hook-whole", `{"all": {{json .}}, "digest": {{json .Digest}}}`
	for _, c := range append(builtIn, custom, mail, body) {
		ch, err := e.n.build(c)
		if err != nil {
			t.Fatal(err)
		}
		g := newDigest()
		for _, kind := range append([]string{events.Lock, events.Unlock}, config.EventKinds...) {
			r := e.record(pdEvent(kind))
			r.AccountHash = pdHash
			g.add(r, e.clk.now())
			m, err := ch.render(e.n.data(r, nil))
			if err != nil {
				t.Fatalf("%s/%s: %v", c.Name, kind, err)
			}
			if bad := leaks(m.text + m.subject + string(m.body)); bad != "" {
				t.Errorf("%s/%s carries %q:\n%s%s%s", c.Name, kind, bad, m.subject, m.text, m.body)
			}
		}
		dg, level := g.take(e.clk.now())
		m, err := ch.render(e.n.data(events.Record{Event: tmplDigest, Level: level}, dg))
		if err != nil {
			t.Fatalf("%s digest: %v", c.Name, err)
		}
		out := m.text + m.subject + string(m.body)
		if bad := leaks(out); bad != "" {
			t.Errorf("%s digest carries %q:\n%s", c.Name, bad, out)
		}
		if c.Name == "custom" && !strings.Contains(out, "Sources=2 ") {
			t.Errorf("digest without the number of sources:\n%s", out)
		}
	}
}

// TestScrub keeps what tells what happened: the type, level, profile, codes
// and numbers, the server of the directory; the number of attack sources
// replaces their list.
func TestScrub(t *testing.T) {
	e := newEnv(t, nil)
	a := scrub(e.record(pdEvent(events.AttackStart)))
	if a.Data["sources_count"] != 2 || a.Data["kind"] != "spray" || a.Data["attack_id"] != "a1" || a.Profile != "app" || a.Level != events.LevelHigh {
		t.Errorf("attack: %+v", a)
	}
	if _, ok := a.Data["ips"]; ok {
		t.Errorf("attack keeps ips: %v", a.Data)
	}
	// «This was not me» keeps the application and the answer; the
	// identifier would open the request on the user page (SPEC §36.3).
	d := scrub(e.record(events.Event{Event: events.ApprovalDecided, Level: events.LevelHigh, Profile: "app", Account: pdAccount, ClientIP: pdIP,
		Data: map[string]any{"id": "0123456789abcdef0123456789abcdef", "decision": "not_me", "by": "portal"}}))
	if d.Data["decision"] != "not_me" || len(d.Data) != 1 || d.Profile != "app" || d.Account != "" || d.ClientIP != "" {
		t.Errorf("approval_decided: %+v", d)
	}
	// A refused answer tells why, never the person or the request (TESTING
	// 321); the system is in the console and the log.
	d = scrub(e.record(events.Event{Event: events.ApprovalRefused, Level: events.LevelMedium, Profile: "app", Account: pdAccount, ClientIP: pdIP,
		Data: map[string]any{"id": "0123456789abcdef0123456789abcdef", "by": "api:chat", "cause": "person"}}))
	if d.Data["cause"] != "person" || len(d.Data) != 1 || d.Profile != "app" || d.Account != "" || d.ClientIP != "" {
		t.Errorf("approval_refused: %+v", d)
	}
	l := scrub(e.record(pdEvent(events.Lock)))
	if l.Data["target"] != "account" || l.Data["until"] == nil || l.Data["source"] != "ratelimit" || l.Data["key"] != nil {
		t.Errorf("lock: %v", l.Data)
	}
	r := e.record(bindFail(pdIP, pdAccount))
	if s := scrub(r); s.Reason != "invalid_password" || s.Account != "" || s.ClientIP != "" {
		t.Errorf("bind_fail: %+v", s)
	}
	if r.Account != pdAccount || r.ClientIP != pdIP {
		t.Errorf("scrub changed the original record: %+v", r)
	}
	u := e.record(events.Event{Event: events.UpstreamDown, Level: events.LevelHigh, Upstream: "ad",
		Data: map[string]any{"server": "ldaps://dc1.example.org:636", "reason": "timeout", "consecutive": 3}})
	if s := scrub(u); s.Data["server"] != "ldaps://dc1.example.org:636" || s.Data["reason"] != "timeout" || s.Upstream != "ad" {
		t.Errorf("upstream_down: %+v", s)
	}
	c := e.record(events.Event{Event: events.ConfigChanged, Level: events.LevelMedium, Account: pdAccount, ClientIP: pdIP,
		Data: map[string]any{"origin": "console", "keys": []string{"ratelimit.ip.window", "server.trusted_proxies"}, "by": pdAccount}})
	if s := scrub(c); s.Data["origin"] != "console" || fmt.Sprint(s.Data["keys"]) != "[ratelimit.ip.window server.trusted_proxies]" ||
		s.Data["by"] != nil || s.Account != "" || s.ClientIP != "" {
		t.Errorf("config_changed: %+v", s)
	}
	// A string that is not the name of a key is dropped; the list is
	// bounded.
	many := make([]string, 0, 42)
	many = append(many, pdAccount+" "+pdIP, `"debug"`)
	for i := range 40 {
		many = append(many, fmt.Sprintf("profile.p%d.cache.ttl", i))
	}
	c.Data = map[string]any{"origin": "file", "keys": many}
	if keys, _ := scrub(c).Data["keys"].([]string); len(keys) != maxNotifyKeys || keys[0] != "profile.p0.cache.ttl" {
		t.Errorf("config_changed keys: %v", keys)
	}
	// An unlisted type keeps no data at all.
	if s := scrub(e.record(pdEvent(events.AdminAction))); len(s.Data) != 0 {
		t.Errorf("admin_action keeps %v", s.Data)
	}
}
