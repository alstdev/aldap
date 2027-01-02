package schematest

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/events"
)

func TestSchema_EveryKindValidates(t *testing.T) {
	s, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	kinds := s.EventKinds()
	if len(kinds) < 25 {
		t.Fatalf("enum too short: %v", kinds)
	}
	// Minimal valid data per kind with constraints.
	data := map[string]map[string]any{
		events.BindFail:                     {"reason": "invalid_password"},
		events.BindBlocked:                  {"reason": "ip_locked"},
		events.Lock:                         {"target": "ip", "key": "10.0.0.1", "scope": "app", "profile": "p", "until": "2026-10-19T10:00:00Z", "source": "ratelimit", "failures": 3},
		events.Unlock:                       {"target": "account", "key": "alice", "scope": "all", "source": "expiry"},
		events.AttackStart:                  {"kind": "spray", "attack_id": "a1", "ips": []string{"10.0.0.1"}, "accounts_count": 6, "failures": 6, "rate_per_min": 1.5, "first_seen": "2026-10-19T10:00:00Z", "last_seen": "2026-10-19T10:01:00Z"},
		events.AttackSummary:                {"kind": "enumeration", "attack_id": "a1"},
		events.AttackEnd:                    {"kind": "slow_brute", "attack_id": "a1"},
		events.Search:                       {"base": "ou=users,dc=x", "scope": "sub", "filter_norm": "(uid=a)", "results": 1, "attrs_requested": []string{"uid"}, "attrs_denied": []string{}, "denied_terms": []string{}, "upstream_queries": 1, "cache_hit": false},
		events.OpDenied:                     {"op": "add"},
		events.StaleServed:                  {"age_s": 75, "entries": 3},
		events.ReplicaSynced:                {"age_s": 0, "entries": 19},
		events.ReplicaSyncFailed:            {"age_s": 300, "entries": 19},
		events.StoreLocked:                  {"reason": "keyholder_refused"},
		events.StoreUnlocked:                {"reason": "unlocked"},
		events.LocalBlockSet:                {"by": "admin", "reason": "left the company", "until": nil, "source": "cli"},
		events.LocalBlockRemoved:            {"by": "", "reason": "left the company", "until": "2026-10-19T10:00:00Z", "source": "expiry"},
		events.SyncHeld:                     {"profile": "p", "before": 40, "lost": 10, "percent": 25.0},
		events.AccountHeld:                  {"upstream": "ad", "reason": events.HeldName},
		events.AccountAdmitted:              {"upstream": "ad", "as": events.AdmittedSame, "by": "dana.dixon"},
		events.SyncApproved:                 {"profile": "p", "before": 40, "lost": 10, "percent": 25.0, "by": "admin"},
		events.SyncRejected:                 {"profile": "p", "before": 40, "lost": 10, "percent": 25.0, "by": "admin"},
		events.SyncExpiryWarning:            {"profile": "p", "before": 40, "changed": 10, "percent": 25.0, "earliest": "2027-03-01T00:00:00Z"},
		events.StoreKeysMigrated:            {"upstream": "ldap", "moved": 120, "left": 2},
		events.BindOK:                       {"bind_kind": "user", "via": "local"},
		events.PasswordSet:                  {"via": "link"},
		events.PasswordChanged:              {"via": "change"},
		events.PasswordLinkCreated:          {"purpose": "password", "by": "admin", "expires": "2026-10-19T10:30:00Z"},
		events.PasswordLinkUsed:             {"purpose": "console", "by": "admin", "expires": "2026-10-19T10:30:00Z"},
		events.PasswordLinkRevoked:          {"purpose": "password", "by": "", "expires": "2026-10-19T10:30:00Z", "reason": "attempts"},
		events.TOTPEnrolled:                 {"by": "alice", "origin": "self"},
		events.TOTPReset:                    {"by": "admin"},
		events.TOTPMerged:                   {"kept": "link", "both": true},
		events.ConsolePasswordSet:           {"by": "admin"},
		events.PasswordRemoved:              {"by": "admin"},
		events.ConsolePasswordRemoved:       {"reason": "role"},
		events.SelfEnrolled:                 {"profile": "p"},
		events.TOTPSelfEnrolled:             {"profile": "p"},
		events.WebLoginOK:                   {"app": "admin", "kind": "emergency"},
		events.WebLoginFail:                 {"app": "portal", "kind": "user"},
		events.WebSessionEnded:              {"app": "admin", "kind": "directory"},
		events.BrowserLearned:               {"place": "portal"},
		events.BrowserRemoved:               {"place": "console"},
		events.ApprovalRequested:            {"id": "0123456789abcdef0123456789abcdef"},
		events.ApprovalDecided:              {"id": "0123456789abcdef0123456789abcdef", "decision": "not_me", "by": "portal"},
		events.ApprovalPaused:               {"until": "2026-10-19T10:15:00Z", "cause": "unanswered"},
		events.ApprovalWindowOpened:         {"until": "2026-12-22T10:00:00Z", "by": "portal"},
		events.ApprovalWindowClosed:         {"reason": "expired"},
		events.ApprovalRefused:              {"id": "0123456789abcdef0123456789abcdef", "by": "api:messenger", "cause": "person"},
		events.SystemConnected:              {"system": "messenger"},
		events.SystemDisconnected:           {"system": "messenger", "reason": "person"},
		events.ServerRequest:                {"action": "approved", "kind": "session", "by": "ipc"},
		events.RecipientBlocked:             {"kind": "app", "name": "mail", "reason": "no_place", "key": "profile.mail.data_location", "refused": 12},
		events.RecipientChanged:             {"kind": "events", "name": "siem", "by": "a.admin"},
		events.ConfigChanged:                {"origin": "console", "keys": []string{"ratelimit.ip.window", "upstream.ad.bind_password"}, "by": "a.admin"},
		events.WebBlocked:                   {"app": "admin", "target": "account", "key": "alice", "until": "2026-10-19T10:15:00Z"},
		events.AdminAction:                  {"action": "block", "target": "dan", "by": "alice", "role": "operator"},
		events.APIDenied:                    {"reason": "insufficient_scope", "method": "GET", "path": "/v1/locks", "token_name": "mon", "count": 3, "since": "2026-07-20T10:00:00Z"},
		events.AdminDenied:                  {"action": "console_role", "target": "cn=ops,ou=groups,dc=example,dc=org", "by": "alice", "role": "operator"},
		events.SettingsChanged:              {"keys": []string{"vault.link.ttl"}, "by": "alice"},
		events.DirChanged:                   {"kind": "user", "action": "update", "target": "uid=dan,ou=people,dc=example,dc=org", "fields": []string{"mail"}, "by": "alice"},
		events.PasswordCaptured:             {"via": "ldap"},
		events.DirImport:                    {"format": "ldif", "by": "alice", "created": 3, "updated": 1, "unchanged": 0, "skipped": 2, "passwords": 1},
		events.NoticePublished:              {"version": 4, "by": "alice"},
		events.NoticeAcknowledged:           {"account": "dan", "version": 4},
		events.DataRequestCreated:           {"type": "copy", "source": "page"},
		events.DataRequestReminder:          {"type": "erase", "term": "fulfill", "date": "2027-01-06"},
		events.DataRequestClosed:            {"type": "rectify", "outcome": "done", "by": "alice"},
		events.DataCopyPrepared:             {"account": "dan", "by": "alice"},
		events.DataCopyDownloaded:           {"account": "dan", "by": "dan"},
		events.DataDeleted:                  {"kind": "copy", "count": 1, "rule": "downloaded"},
		events.DataAnonymised:               {"kind": "account", "count": 2, "rule": "anonymise_after_days"},
		events.DeletionPostponed:            {"account": "dan", "by": "alice", "until": "2027-01-06T03:00:00Z"},
		events.DeletionHeld:                 {"count": 27},
		events.DeletionPlanned:              {"count": 3, "at": "2027-01-06T03:00:00Z"},
		events.BreachCreated:                {"id": "0123456789abcdef", "by": "anna.admin"},
		events.BreachUpdated:                {"id": "0123456789abcdef", "by": "anna.admin"},
		events.BreachClosed:                 {"id": "0123456789abcdef", "by": "token-ops"},
		events.BreachReminder:               {"id": "0123456789abcdef", "ends": "2026-12-16T10:30:00Z"},
		events.StoreBackupDownloaded:        {"by": "backup", "bytes": 65536, "complete": true},
		events.PrivacySealFailed:            {"reason": "unavailable"},
		events.EndedAccessRepeated:          {"deleted": 2, "disabled": 0, "expired": 1, "blocked": 1},
		events.EndedAccessFailed:            {"reason": "missing"},
		events.PrivacyLogMismatch:           {"log": "actions", "reason": "changed", "number": 17, "seal": "2026-12-23"},
		events.LogMismatch:                  {"log": "signin_history", "reason": "missing", "number": 17, "seal": "2026-12-26T14:00:05Z"},
		events.LogRecordsLost:               {"log": "events", "count": 3},
		events.LogUnchecked:                 {"log": "values"},
		events.StoreBackupDone:              {"file": "aldap-store-20261215T103000Z.tar", "bytes": 65536},
		events.StoreBackupFailed:            {"reason": "write"},
		events.DiskLow:                      {"volume": "store", "free_percent": 7},
		events.DiskOK:                       {"volume": "store", "free_percent": 21},
		events.BreachedListUpdated:          {"source_host": "lists.example.org", "entries": 99840},
		events.BreachedListMissing:          {"sources": 1},
		events.TechnicalLoginFailed:         {"profile": "crm", "count": 3},
		events.BreachedListFailed:           {"source_host": "lists.example.org", "reason": "timeout"},
		events.AppPasswordSet:               {"kind": "generated"},
		events.AppPasswordRevoked:           {"by": "anna.admin"},
		events.PasswordBreached:             {"kind": "app"},
		events.PasswordMustChange:           {"kind": "main", "cause": "admin", "by": "anna.admin"},
		events.BreachedPasswordsFound:       {"count": 3},
		events.AccountInactiveLocked:        {"after": "2160h"},
		events.AppAccessInactive:            {"after": "720h"},
		events.AccountInactiveRestored:      {"by": "anna.admin", "source": "panel"},
		events.AppAccessRestored:            {"by": "alice", "source": "portal"},
		events.UpstreamDown:                 {"server": "ldaps://dc1:636", "reason": "service bind", "consecutive": 1, "state": "refused", "class": "service_bind", "reason_code": 49, "ad_data": "52e"},
		events.UpstreamServiceBindSuspended: {"server": "ldaps://dc1:636", "reason_code": 49, "ad_data": "52e"},
		events.ShadowDiff: {"base": "ou=users,dc=x", "scope": "sub", "filter_norm": "(uid=a)", "added": []string{"cn=b,ou=users,dc=x"}, "removed": []string{},
			"added_count": 1, "removed_count": 0, "results": 1, "shadow_results": 2, "result_code": 0, "shadow_result_code": 0},
	}
	for _, kind := range kinds {
		e := events.Event{Event: kind, Level: events.LevelMedium, Profile: "p", ConnID: "c-1", ClientIP: "10.0.0.1", ClientPort: 1234,
			TLS: events.Bool(true), Account: "alice", Upstream: "ad", UpstreamServer: "ldaps://dc:636", Duration: time.Millisecond, Data: data[kind]}
		if kind == events.BindFail {
			e.Reason = "invalid_password"
			e.Failures = 2
		}
		if kind == events.BindBlocked {
			e.Reason = "lockdown"
		}
		if kind == events.WebLoginFail {
			e.Reason = "invalid_credentials"
		}
		if kind == events.WebSessionEnded {
			e.Level, e.Reason = events.LevelHigh, "address_changed"
		}
		if kind == events.BrowserLearned || kind == events.BrowserRemoved {
			e.Level = events.LevelLow
		}
		if kind == events.BrowserRemoved {
			e.Reason = "idle"
		}
		if slices.Contains([]string{events.ApprovalRequested, events.ApprovalWindowOpened, events.ApprovalWindowUsed, events.ApprovalWindowClosed,
			events.SystemConnected, events.SystemDisconnected}, kind) {
			e.Level = events.LevelLow
		}
		if kind == events.ApprovalPaused || kind == events.RecipientBlocked {
			e.Level = events.LevelHigh
		}
		if kind == events.BreachedPasswordsFound {
			e.Account = "" // names nobody
		}
		CheckEvents(t, e)
	}
}

// TestSchema_SessionsEndedByUser: the end of the own sessions says how many
// ended and is of level low; no other end of a session has a count.
func TestSchema_SessionsEndedByUser(t *testing.T) {
	s, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, level, reason, data string
		ok                        bool
	}{
		{"ended", "low", "ended_by_user", `{"app":"portal","kind":"user","count":2}`, true},
		{"ended in the admin panel", "low", "ended_by_user", `{"app":"admin","kind":"emergency","count":1}`, true},
		{"other reason", "high", "old_cookie", `{"app":"portal","kind":"user"}`, true},
		{"no count", "low", "ended_by_user", `{"app":"portal","kind":"user"}`, false},
		{"nothing ended", "low", "ended_by_user", `{"app":"portal","kind":"user","count":0}`, false},
		{"level", "high", "ended_by_user", `{"app":"portal","kind":"user","count":1}`, false},
		{"count of another reason", "high", "old_cookie", `{"app":"portal","kind":"user","count":1}`, false},
		{"unknown reason", "low", "bored", `{"app":"portal","kind":"user"}`, false},
		{"more than the count", "low", "ended_by_user", `{"app":"portal","kind":"user","count":1,"session":"x"}`, false},
	} {
		raw := `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"web_session_ended","host":"h","account":"a","client_ip":"192.0.2.7","level":"` +
			tc.level + `","reason":"` + tc.reason + `","data":` + tc.data + `}`
		var doc any
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if errs := s.Validate(doc); (len(errs) == 0) != tc.ok {
			t.Errorf("%s: %v", tc.name, errs)
		}
	}
}

func TestSchema_RejectsInvalid(t *testing.T) {
	s, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"missing host":        `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"startup","level":"low","data":{}}`,
		"bad schema":          `{"schema":"x","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"startup","level":"low","host":"h","data":{}}`,
		"unknown kind":        `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"nope","level":"low","host":"h","data":{}}`,
		"bad ulid":            `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"not-a-ulid","seq":1,"event":"startup","level":"low","host":"h","data":{}}`,
		"bad ts":              `{"schema":"aldap.event.v1","ts":"yesterday","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"startup","level":"low","host":"h","data":{}}`,
		"negative seq":        `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":-1,"event":"startup","level":"low","host":"h","data":{}}`,
		"float seq":           `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1.5,"event":"startup","level":"low","host":"h","data":{}}`,
		"extra field":         `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"startup","level":"low","host":"h","data":{},"extra":1}`,
		"bind_ok via":         `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"bind_ok","level":"low","host":"h","data":{"via":"cache"}}`,
		"password_set extra":  `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"password_set","level":"low","host":"h","account":"a","data":{"via":"link","password":"x"}}`,
		"password_set via":    `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"password_set","level":"low","host":"h","account":"a","data":{"via":"directory"}}`,
		"link code":           `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"password_link_created","level":"medium","host":"h","account":"a","data":{"purpose":"password","by":"x","expires":"2026-10-19T10:30:00Z","code":"0000-0000-0000"}}`,
		"link purpose":        `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"password_link_used","level":"low","host":"h","account":"a","data":{"purpose":"other","by":"x","expires":"2026-10-19T10:30:00Z"}}`,
		"totp secret":         `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"totp_reset","level":"medium","host":"h","account":"a","data":{"by":"x","secret":"s"}}`,
		"bind_fail reason":    `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"bind_fail","level":"low","host":"h","reason":"meh","data":{}}`,
		"bind_fail no reason": `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"bind_fail","level":"low","host":"h","data":{}}`,
		"lock data":           `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"lock","level":"medium","host":"h","data":{"target":"ip","key":"x","until":"soon","source":"ratelimit"}}`,
		"lock scope":          `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"lock","level":"medium","host":"h","data":{"target":"ip","key":"x","until":"2026-10-19T10:15:00Z","source":"ratelimit"}}`,
		"lock scope value":    `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"lock","level":"medium","host":"h","data":{"target":"ip","key":"x","scope":"somewhere","until":"2026-10-19T10:15:00Z","source":"ratelimit"}}`,
		"unlock data":         `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"unlock","level":"low","host":"h","data":{"scope":"all"}}`,
		"search scope":        `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"search","level":"low","host":"h","data":{"base":"","scope":"all","filter_norm":"","results":0}}`,
		"attrs items":         `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"search","level":"low","host":"h","data":{"base":"","scope":"sub","filter_norm":"","results":0,"attrs_requested":[1]}}`,
		"tls type":            `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"startup","level":"low","host":"h","tls":"yes","data":{}}`,
		"shadow_diff data":    `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"shadow_diff","level":"low","host":"h","data":{"base":"","scope":"sub","filter_norm":"","added":[],"removed":[]}}`,
		"shadow_diff samples": `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"shadow_diff","level":"low","host":"h","data":{"base":"","scope":"sub","filter_norm":"","added":["1","2","3","4","5","6","7","8","9","10","11","12","13","14","15","16","17","18","19","20","21"],"removed":[],"added_count":21,"removed_count":0}}`,
		"store_locked reason": `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"store_locked","level":"high","host":"h","data":{"reason":"bored"}}`,
		"local_block source":  `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"local_block_set","level":"medium","host":"h","account":"a","data":{"by":"x","reason":"r","until":null,"source":"web"}}`,
		"local_block account": `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"local_block_set","level":"medium","host":"h","data":{"by":"x","reason":"r","until":null,"source":"cli"}}`,
		"sync_held lost":      `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"sync_held","level":"high","host":"h","profile":"p","data":{"profile":"p","before":40,"percent":25}}`,
		"data not object":     `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"startup","level":"low","host":"h","data":[]}`,
		// The count of breached passwords names nobody (SPEC §31.9).
		"found account": `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"breached_passwords_found","level":"medium","host":"h","account":"a","data":{"count":1}}`,
		"found count":   `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"breached_passwords_found","level":"medium","host":"h","data":{"count":0}}`,
		"breached kind": `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"password_breached","level":"medium","host":"h","account":"a","data":{"kind":"other"}}`,
		"must cause":    `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"password_must_change","level":"medium","host":"h","account":"a","data":{"kind":"main","cause":"policy"}}`,
	}
	for name, raw := range cases {
		var doc any
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if errs := s.Validate(doc); len(errs) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
	valid := `{"schema":"aldap.event.v1","ts":"2026-10-19T10:00:00.000Z","id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","seq":1,"event":"startup","level":"low","host":"h","profile":null,"tls":null,"data":{}}`
	var doc any
	_ = json.Unmarshal([]byte(valid), &doc)
	if errs := s.Validate(doc); len(errs) != 0 {
		t.Errorf("valid document rejected: %v", errs)
	}
	if errs := s.ValidateRecord(events.Record{Schema: "x"}); len(errs) == 0 || !strings.Contains(errs[0].Error(), "$") {
		t.Errorf("record validation: %v", errs)
	}
	if typeOf(int64(1)) != "int64" || typeOf(nil) != "null" {
		t.Error("typeOf")
	}
}
