package events

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// personActions are the actions of admin_action whose target may name a
// person; the others are in plainTargets.
var personActions = []string{"block", "unblock", "link_create", "link_revoke", "totp_reset", "password_remove", "totp_link_create", "totp_link_revoke",
	"lock", "unlock", "approval_cancel", "admin_link_create", "admin_link_revoke", "dir_create", "dir_update", "dir_delete", "dir_restore",
	"acks_export", "signin_export", "deletion_postpone", "app_password_revoke", "require_change", "draft_delete", "restore_access", "name_same", "name_other", "role_loss_confirm"}

// fieldsOfData are the free texts of data in docs/events.schema.json: true
// when hideNames looks at the field, false when it never names a person.
var fieldsOfData = map[string]bool{
	"account": true, "key": true, "target": true, "by": true, "base": true, "filter_norm": true, "added": true, "removed": true, "denied_terms": true,

	"action": false, "ad_data": false, "after": false, "at": false, "attack_id": false, "attrs_denied": false, "attrs_requested": false,
	"date": false, "earliest": false, "ends": false, "expires": false, "fields": false, "file": false, "first_seen": false, "id": false,
	"ips": false, "keys": false, "last_seen": false, "oid": false, "profile": false, "seal": false, "server": false, "source": false, "source_host": false,
	"system": false, "until": false, "upstream": false,
	// An application, a receiver of events or a token.
	"name": false,
	// The path of a route, not of the call: that one may name a person.
	"method": false, "path": false, "since": false, "token_name": false,
	// The code of a refusal, or what an administrator wrote about a block.
	"reason": false,
}

// dataSchemas reads the properties of data of every kind in the schema.
func dataSchemas(t *testing.T) map[string]map[string]json.RawMessage {
	t.Helper()
	raw, err := os.ReadFile("../../docs/events.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	type properties struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	var doc struct {
		AllOf []struct {
			If   properties `json:"if"`
			Then struct {
				Properties struct {
					Data properties `json:"data"`
				} `json:"properties"`
			} `json:"then"`
		} `json:"allOf"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]json.RawMessage{}
	for _, c := range doc.AllOf {
		out[string(c.If.Properties["event"])] = c.Then.Properties.Data.Properties
	}
	return out
}

// TestHideNames_EveryField: every free text of data and every action of
// the console is classified: may it name a person?
func TestHideNames_EveryField(t *testing.T) {
	t.Parallel()
	seen, actions := map[string]bool{}, 0
	for kind, props := range dataSchemas(t) {
		for name, raw := range props {
			var p struct {
				Type any      `json:"type"`
				Enum []string `json:"enum"`
			}
			_ = json.Unmarshal(raw, &p) // a property of another form is a text
			if name == "action" && strings.Contains(kind, `"`+AdminAction+`"`) {
				for _, a := range p.Enum {
					actions++
					if slices.Contains(personActions, a) == slices.Contains(plainTargets, a) {
						t.Errorf("admin_action %s: does its target name a person? Put it into personActions or into plainTargets", a)
					}
				}
			}
			if p.Type == "integer" || p.Type == "number" || p.Type == "boolean" || strings.Contains(string(raw), `"enum"`) {
				continue
			}
			seen[name] = true
			if _, ok := fieldsOfData[name]; !ok {
				t.Errorf("data.%s: may it name a person? Put it into fieldsOfData and, if so, into hideNames", name)
			}
		}
	}
	if want := len(personActions) + len(plainTargets); actions != want {
		t.Errorf("%d actions in the schema, %d on the two lists", actions, want)
	}
	for name := range fieldsOfData {
		if !seen[name] {
			t.Errorf("data.%s is not in the schema any more", name)
		}
	}
}

// TestHideNames: with events.hash_accounts a record names a person by the
// hash only, wherever the name stands; what names nobody stays.
func TestHideNames(t *testing.T) {
	t.Parallel()
	b := closedBus(t, Options{HashAccounts: true, Salt: []byte("salt")})
	h := func(name string) string { return HashAccount([]byte("salt"), name) }
	const jane, dn, up = "jane.roe", "uid=jane.roe,ou=people,dc=example,dc=org", "CN=Jane Roe,OU=Staff,DC=example,DC=org"
	const masked = "uid=?,ou=people,dc=example,dc=org"
	const named, hidden = "CN=Jane Roe (Sales),OU=Staff (EU),DC=example,DC=org", "cn=?,ou=Staff (EU),dc=example,dc=org"
	for _, tc := range []struct {
		name string
		e    Event
		want map[string]any
	}{
		{"bind", Event{Event: BindOK, Account: jane, Key: "k1", Data: map[string]any{"bind_kind": "user", "upstream_dn": up}}, map[string]any{"bind_kind": "user"}},
		{"lock of an account", Event{Event: Lock, Account: jane, Data: map[string]any{"target": "account", "key": jane, "scope": "all"}},
			map[string]any{"target": "account", "key": h(jane), "scope": "all"}},
		{"lock of an address", Event{Event: Lock, ClientIP: "192.0.2.1", Data: map[string]any{"target": "ip", "key": "192.0.2.1"}}, map[string]any{"target": "ip", "key": "192.0.2.1"}},
		{"copy of data", Event{Event: DataCopyDownloaded, Data: map[string]any{"account": jane, "by": "Jane.Roe"}}, map[string]any{"account": h(jane), "by": h("Jane.Roe")}},
		{"administrator", Event{Event: DataCopyPrepared, Data: map[string]any{"account": jane, "by": "a.admin"}}, map[string]any{"account": h(jane), "by": "a.admin"}},
		{"block", Event{Event: AdminAction, Data: map[string]any{"action": "block", "target": jane, "by": "a.admin", "role": "admin"}},
			map[string]any{"action": "block", "target": h(jane), "by": "a.admin", "role": "admin"}},
		{"lock by hand", Event{Event: AdminAction, Data: map[string]any{"action": "lock", "target": "account:" + jane}}, map[string]any{"action": "lock", "target": "account:" + h(jane)}},
		{"lock of an address by hand", Event{Event: AdminAction, Data: map[string]any{"action": "lock", "target": "ip:192.0.2.1"}}, map[string]any{"action": "lock", "target": "ip:192.0.2.1"}},
		{"export of a version", Event{Event: AdminAction, Data: map[string]any{"action": "acks_export", "target": "version 3"}}, map[string]any{"action": "acks_export", "target": "version 3"}},
		{"entry", Event{Event: AdminAction, Data: map[string]any{"action": "dir_update", "target": dn}}, map[string]any{"action": "dir_update", "target": masked}},
		{"field", Event{Event: AdminAction, Data: map[string]any{"action": "dir_update", "target": "costCenter"}}, map[string]any{"action": "dir_update", "target": "costCenter"}},
		{"application", Event{Event: AdminAction, Data: map[string]any{"action": "app_edit", "target": "wiki"}}, map[string]any{"action": "app_edit", "target": "wiki"}},
		{"unknown action", Event{Event: AdminAction, Data: map[string]any{"action": "later", "target": jane}}, map[string]any{"action": "later", "target": h(jane)}},
		{"no target", Event{Event: AdminAction, Data: map[string]any{"action": "signin_export", "target": ""}}, map[string]any{"action": "signin_export", "target": ""}},
		{"refused", Event{Event: AdminDenied, Data: map[string]any{"action": "GET users/{account}", "target": jane}}, map[string]any{"action": "GET users/{account}", "target": h(jane)}},
		{"user changed", Event{Event: DirChanged, Data: map[string]any{"kind": "user", "target": jane}}, map[string]any{"kind": "user", "target": h(jane)}},
		{"group changed", Event{Event: DirChanged, Data: map[string]any{"kind": "group", "target": "staff"}}, map[string]any{"kind": "group", "target": "staff"}},
		{"API", Event{Event: APICall, Data: map[string]any{"path": "/v1/users/jane%2Eroe/link"}}, map[string]any{"path": "/v1/users/" + h(jane) + "/link"}},
		{"API of a profile", Event{Event: APICall, Data: map[string]any{"path": "/v1/profiles/wiki/sync"}}, map[string]any{"path": "/v1/profiles/wiki/sync"}},
		{"search", Event{Event: Search, Data: map[string]any{"base": dn, "filter_norm": "(&(objectClass=person)(uid=jane.roe)(mail=*)(cn=ja*e))", "denied_terms": []string{"(telephonenumber=+15550101)", "mobile"}}},
			map[string]any{"base": masked, "filter_norm": "(&(objectClass=person)(uid=?)(mail=*)(cn=?))", "denied_terms": []string{"(telephonenumber=?)", "mobile"}}},
		{"shadow", Event{Event: ShadowDiff, Data: map[string]any{"base": "dc=example,dc=org", "added": []string{dn}, "removed": []string{"not = a DN,"}}},
			map[string]any{"base": "dc=example,dc=org", "added": []string{masked}, "removed": []string{"?"}}},
		{"search with a cut filter", Event{Event: Search, Data: map[string]any{"base": "jane.roe", "filter_norm": "(&(objectClass=person)(cn=jane r\u2026"}},
			map[string]any{"base": "?", "filter_norm": "?"}},
		{"search with a filter that does not parse", Event{Event: Search, Data: map[string]any{"base": "", "filter_norm": "(invalid)"}}, map[string]any{"base": "", "filter_norm": "(invalid)"}},
		{"escaped filter", Event{Event: Search, Data: map[string]any{"base": "dc=example", "filter_norm": `(!(|(cn=jane \28roe\29)(cn:dn:2.5.13.5:=jane)(uid~=roe)(userPassword=***)))`}},
			map[string]any{"base": "dc=example", "filter_norm": "(!(|(cn=?)(cn:dn:2.5.13.5:=?)(uid~=?)(userPassword=?)))"}},
		{"parentheses in a base", Event{Event: Search, Data: map[string]any{"base": named}}, map[string]any{"base": hidden}},
		{"parentheses in entries", Event{Event: ShadowDiff, Data: map[string]any{"added": []string{named}, "removed": []string{"(jane=x)", named}}},
			map[string]any{"added": []string{hidden}, "removed": []string{"?", hidden}}},
		{"parentheses in a user", Event{Event: DirChanged, Data: map[string]any{"kind": "user", "action": "update", "target": named, "by": "a.admin"}},
			map[string]any{"action": "update", "by": "a.admin", "kind": "user", "target": hidden}},
		{"parentheses in the target of an administrator", Event{Event: AdminAction, Data: map[string]any{"action": "dir_update", "target": named}}, map[string]any{"action": "dir_update", "target": hidden}},
		{"a unit with parentheses", Event{Event: AdminAction, Data: map[string]any{"action": "dir_update", "target": "uid=jane.roe,ou=Sales (EU),dc=example"}},
			map[string]any{"action": "dir_update", "target": "uid=?,ou=Sales (EU),dc=example"}},
		{"anomaly of a base", Event{Event: Anomaly, Data: map[string]any{"reason": "new_base", "observed": strings.ToLower(named)}}, map[string]any{"reason": "new_base", "observed": "cn=?,ou=staff (eu),dc=example,dc=org"}},
		{"anomaly of a filter", Event{Event: Anomaly, Data: map[string]any{"reason": "new_filter", "observed": "(uid=?)"}}, map[string]any{"reason": "new_filter", "observed": "(uid=?)"}},
		{"anomaly of attributes", Event{Event: Anomaly, Data: map[string]any{"reason": "new_attrs", "observed": "cn,mail"}}, map[string]any{"reason": "new_attrs", "observed": "cn,mail"}},
	} {
		r := b.Wrap(tc.e)
		got, want := r.JSON(), ""
		if raw, err := json.Marshal(tc.want); err == nil {
			want = string(raw)
		}
		data, err := json.Marshal(r.Data)
		if err != nil || string(data) != want {
			t.Errorf("%s: data %s, want %s", tc.name, data, want)
		}
		if low := strings.ToLower(string(got)); strings.Contains(low, "jane") || strings.Contains(low, "roe") || strings.Contains(low, `"k1"`) {
			t.Errorf("%s: the record names the person: %s", tc.name, got)
		}
		if tc.e.Account != "" && (r.Account != "" || r.AccountHash != h(tc.e.Account)) {
			t.Errorf("%s: account %q, hash %q", tc.name, r.Account, r.AccountHash)
		}
	}
	// Without the setting nothing changes, and the key of the account goes
	// nowhere either.
	r := closedBus(t, Options{}).Wrap(Event{Event: BindOK, Account: jane, Key: "k1", Data: map[string]any{"upstream_dn": up}})
	if r.Account != jane || r.Data["upstream_dn"] != up || r.Key != "k1" || strings.Contains(string(r.JSON()), "k1") {
		t.Errorf("without hash_accounts: %s", r.JSON())
	}
}

// closedBus is a bus that ends with the test.
func closedBus(t *testing.T, o Options) *Bus {
	t.Helper()
	b := NewBus(o)
	t.Cleanup(func() { b.Close() })
	return b
}
