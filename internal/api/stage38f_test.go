package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/directory"
	"aldap/internal/migrate"
	"aldap/internal/secret"
)

// TestStage38f_StreamFollowsTheToken: a stream of events ends once a reload
// takes its token away, narrows it or closes it to the address, and gives no
// event after that; a reload that leaves the token as it is does not end it.
func TestStage38f_StreamFollowsTheToken(t *testing.T) {
	const name = "t-" + ScopeEventsRead
	change := func(fn func(*config.APIToken)) config.API {
		a := apiConfig()
		for i := range a.Tokens {
			if a.Tokens[i].Name == name {
				fn(&a.Tokens[i])
			}
		}
		return a
	}
	removed := apiConfig()
	removed.Tokens = slices.DeleteFunc(removed.Tokens, func(x config.APIToken) bool { return x.Name == name })
	for _, tt := range []struct {
		name string
		next config.API
		ends bool
	}{
		{"removed", removed, true},
		{"another value", change(func(x *config.APIToken) { x.Token = secret.Inline(strings.Repeat("n", 40)) }), true},
		{"another scope", change(func(x *config.APIToken) { x.Scopes = []string{ScopeStatusRead} }), true},
		{"another address", change(func(x *config.APIToken) { x.AllowCIDRs = []string{"192.0.2.0/24"} }), true},
		{"the same", apiConfig(), false},
		{"another name", change(func(x *config.APIToken) { x.Name = "siem" }), false},
		{"this address", change(func(x *config.APIToken) { x.AllowCIDRs = []string{"127.0.0.0/8", "::1/128"} }), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t, nil)
			base := serveTCP(t, e)
			c := openStream(t, base+"/v1/events/stream", tokenOf[ScopeEventsRead], nil)
			defer c.close()
			if c.resp.StatusCode != http.StatusOK {
				t.Fatalf("stream: %d", c.resp.StatusCode)
			}
			emitN(e.bus, 1)
			c.next(t)
			if err := e.s.Configure(tt.next, secret.Default); err != nil {
				t.Fatal(err)
			}
			if !tt.ends { // a stream that is to end does it without an event
				emitN(e.bus, 3)
			}
			got := 0
			for deadline := time.After(10 * time.Second); ; {
				select {
				case _, ok := <-c.ids:
					if !ok {
						if !tt.ends || got > 0 {
							t.Errorf("the stream ended after %d events", got)
						}
						return
					}
					if got++; got == 3 && !tt.ends {
						return
					}
				case <-deadline:
					t.Fatalf("the stream is open after %d events, ends: %v", got, tt.ends)
				}
			}
		})
	}
}

// TestStage38f_StreamGivesNothingAfter: a record that waits when the token
// is taken away is not sent; the IPC socket has no token to lose.
func TestStage38f_StreamGivesNothingAfter(t *testing.T) {
	e := newEnv(t, nil)
	emitN(e.bus, 2)
	recs := e.bus.Since(0, 2)
	if len(recs) != 2 {
		t.Fatalf("%d records", len(recs))
	}
	w := httptest.NewRecorder()
	in := true
	st := &streamer{w: w, admitted: func() bool { return in }}
	if !st.send(recs[0]) || w.Body.Len() == 0 {
		t.Fatal("the record is not sent")
	}
	in, w.Body = false, new(bytes.Buffer)
	if st.send(recs[1]) || w.Body.Len() > 0 {
		t.Errorf("sent after the token was taken away: %s", w.Body)
	}
	auth := e.s.auth.Load()
	if !auth.admits(&call{kind: kindIPC}) || auth.admits(&call{}) {
		t.Error("a caller without a token: only the one of the IPC socket stays")
	}
}

// TestStage38f_PreparePutsNothingInForce: settings that cannot be used name
// the key and leave the ones in force alone, tokens and limits alike.
func TestStage38f_PreparePutsNothingInForce(t *testing.T) {
	e := newEnv(t, nil)
	bad := apiConfig()
	bad.MaxStreams = 1
	bad.Tokens[1].Token = secret.Inline("short")
	if set, err := Prepare(bad, secret.Default, nil); err == nil || set != nil || !strings.HasPrefix(err.Error(), "api.token[1].token: ") {
		t.Fatalf("prepared: %v, %v", set, err)
	}
	good := apiConfig()
	good.MaxStreams = 1
	good.Tokens = good.Tokens[:1]
	set, err := Prepare(good, secret.Default, nil)
	if err != nil {
		t.Fatal(err)
	}
	const scope = ScopeEventsRead
	if n := e.s.maxStreams.Load(); n == 1 {
		t.Error("the limit of a configuration not in force applies")
	}
	if e.s.auth.Load().match(tokenOf[scope]) == nil {
		t.Error("a token of the configuration in force is refused")
	}
	e.s.Apply(set)
	if e.s.auth.Load().match(tokenOf[scope]) != nil || e.s.maxStreams.Load() != 1 {
		t.Error("the prepared settings are not in force")
	}
}

// secretCard is the card of the tests of a change: each value is a mark no
// answer to a token without dir:read may hold.
const secretCard = `"givenName":"MARK given","sn":"MARK surname","displayName":"MARK shown","mail":"mark@example.org","telephoneNumber":["+15550100"],"title":"MARK title","description":"MARK text","employeeNumber":"MARK-7","fields":{"plate":["MARK plate"]}`

// TestStage38f_WriterReadsNothing: every change of the own directory a
// token with dir:write alone makes answers which entry it is and its
// version, never the entry; a token that may read as well gets the entry,
// and the view of a card is recorded.
func TestStage38f_WriterReadsNothing(t *testing.T) {
	type step struct {
		route, path, body string
		// ref marks an answer that names entries only: a mass action, an
		// import.
		ref bool
	}
	run := func(t *testing.T, tok string, check func(s step, status int, body string)) *fakeVault {
		t.Helper()
		e, d := newDirEnv(t)
		v := &fakeVault{}
		e.s.o.Vault = v
		e.s.o.Importer = &migrate.Importer{Dir: d, Now: e.clk.now}
		people := e.ouID(t, "ou=people,dc=example,dc=org")
		covered := map[string]bool{}
		var last struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		do := func(s step) string {
			t.Helper()
			method, _, _ := strings.Cut(s.route, " ")
			w := e.do(method, s.path, tok, s.body)
			if w.Code >= http.StatusBadRequest {
				t.Fatalf("%s: %d %s", s.route, w.Code, w.Body.String())
			}
			covered[s.route] = true
			check(s, w.Code, w.Body.String())
			last.ID, last.Name = "", ""
			if w.Body.Len() > 0 {
				if err := json.Unmarshal(w.Body.Bytes(), &last); err != nil {
					t.Fatal(err)
				}
			}
			return last.ID
		}
		do(step{route: "POST /v1/dir/fields", path: "/v1/dir/fields", body: `{"name":"plate","kind":"user","type":"string","labels":{"en":"Plate","uk":"Номер"}}`})
		if last.Name != "plate" {
			t.Error("the answer does not name the field")
		}
		do(step{route: "PATCH /v1/dir/fields/{name}", path: "/v1/dir/fields/plate", body: `{"max_length":40}`})
		ou := do(step{route: "POST /v1/dir/ous", path: "/v1/dir/ous", body: `{"ou":"sales","parent":"` + people + `"}`})
		do(step{route: "PATCH /v1/dir/ous/{id}", path: "/v1/dir/ous/" + ou, body: `{"ou":"trade"}`})
		user := do(step{route: "POST /v1/dir/users", path: "/v1/dir/users", body: `{"uid":"ann","parent":"` + people + `",` + secretCard + `}`})
		if user == "" {
			t.Fatal("the answer does not name the user")
		}
		at := "/v1/dir/users/" + user
		do(step{route: "PATCH /v1/dir/users/{id}", path: at, body: `{"title":"MARK other"}`})
		do(step{route: "PATCH /v1/dir/users/{id}", path: at, body: `{"title":"MARK other"}`}) // nothing changes
		do(step{route: "DELETE /v1/dir/users/{id}", path: at})
		do(step{route: "POST /v1/dir/users/{id}/restore", path: at + "/restore"})
		do(step{route: "POST /v1/dir/users/bulk", path: "/v1/dir/users/bulk", body: `{"action":"disable","ids":["` + user + `"]}`, ref: true})
		group := do(step{route: "POST /v1/dir/groups", path: "/v1/dir/groups", body: `{"cn":"staff","description":"MARK group","parent":"` + people + `","members":["` + user + `"]}`})
		at = "/v1/dir/groups/" + group
		do(step{route: "PATCH /v1/dir/groups/{id}", path: at, body: `{"description":"MARK again"}`})
		do(step{route: "DELETE /v1/dir/groups/{id}", path: at})
		do(step{route: "POST /v1/dir/groups/{id}/restore", path: at + "/restore"})
		do(step{route: "DELETE /v1/dir/ous/{id}", path: "/v1/dir/ous/" + ou})
		do(step{route: "DELETE /v1/dir/fields/{name}", path: "/v1/dir/fields/plate?confirm=1"})
		do(step{route: "POST /v1/dir/fields/{name}/restore", path: "/v1/dir/fields/plate/restore"})
		do(step{route: "POST /v1/dir/import", path: "/v1/dir/import?format=ldif&update=true", ref: true,
			body: "dn: uid=ann,ou=people,dc=example,dc=org\nobjectClass: inetOrgPerson\nuid: ann\ncn: Ann\nsn: Other\n"})
		for _, rt := range Routes() {
			if rt.Scope == ScopeDirWrite && !covered[rt.Method+" "+rt.Path] {
				t.Errorf("no test of %s %s", rt.Method, rt.Path)
			}
		}
		return v
	}

	t.Run("dir:write", func(t *testing.T) {
		v := run(t, tokDirW, func(s step, status int, body string) {
			if strings.Contains(strings.ToLower(body), "mark") || strings.Contains(body, "+15550100") {
				t.Errorf("%s reads the entry: %s", s.route, body)
			}
			if s.ref || status == http.StatusNoContent {
				return
			}
			var m map[string]any
			if err := json.Unmarshal([]byte(body), &m); err != nil {
				t.Fatal(err)
			}
			for k := range m {
				if k != "id" && k != "dn" && k != "name" && k != "version" {
					t.Errorf("%s answers %q", s.route, k)
				}
			}
			if v, ok := m["version"].(float64); !ok || v < 1 {
				t.Errorf("%s: version %v", s.route, m["version"])
			}
		})
		if len(v.viewed) != 0 {
			t.Errorf("views nobody had: %v", v.viewed)
		}
	})
	for name, tok := range map[string]string{"dir:read too": tokDirRW, "admin": tokAdmin} {
		t.Run(name, func(t *testing.T) {
			v := run(t, tok, func(s step, _ int, body string) {
				if strings.Contains(s.route, "/users") && !s.ref && !strings.Contains(body, "MARK surname") {
					t.Errorf("%s: %s", s.route, body)
				}
				if strings.Contains(s.route, "/groups") && !strings.Contains(body, `"members"`) {
					t.Errorf("%s: %s", s.route, body)
				}
			})
			// One view for each answer with the card: a creation, two
			// changes, a mark and a restore.
			if len(v.viewed) != 5 {
				t.Errorf("%d views recorded: %v", len(v.viewed), v.viewed)
			}
		})
	}
}

// TestStage38f_ChangeViewNotRecorded: a card whose view cannot be recorded
// is not in the answer; the change itself is done and answered.
func TestStage38f_ChangeViewNotRecorded(t *testing.T) {
	e, _ := newDirEnv(t)
	e.s.o.Vault = &fakeVault{userErr: ErrUnavailable}
	w := e.do("POST", "/v1/dir/users", tokDirRW, `{"uid":"ann","parent":"",`+strings.Replace(secretCard, `,"fields":{"plate":["MARK plate"]}`, "", 1)+`}`)
	if w.Code != http.StatusCreated || strings.Contains(w.Body.String(), "MARK") || !strings.Contains(w.Body.String(), `"version":1`) {
		t.Errorf("%d %s", w.Code, w.Body.String())
	}
}

// TestStage38f_EmptyChange: a PATCH that names no field is refused, the
// version alone is none, and nothing of the entry is in the answer.
func TestStage38f_EmptyChange(t *testing.T) {
	e, _ := newDirEnv(t)
	id := decode[directory.User](t, e.do("POST", "/v1/dir/users", tokDirRW, `{"uid":"ann","sn":"MARK","parent":""}`)).ID
	group := decode[directory.Group](t, e.do("POST", "/v1/dir/groups", tokDirRW, `{"cn":"staff","parent":""}`)).ID
	ou := e.ouID(t, "ou=people,dc=example,dc=org")
	e.do("POST", "/v1/dir/fields", tokDirRW, `{"name":"plate","kind":"user","type":"string","labels":{"en":"Plate","uk":"Номер"}}`)
	for path, bodies := range map[string][]string{
		"/v1/dir/users/" + id:     {`{}`, `{"version":1}`, `{"fields":{}}`},
		"/v1/dir/groups/" + group: {`{}`, `{"version":1}`, `{"fields":{},"add_members":[],"remove_members":[]}`},
		"/v1/dir/ous/" + ou:       {`{}`, `{"version":1}`},
		"/v1/dir/fields/plate":    {`{}`, `{"version":1}`, `{"confirm":3}`},
	} {
		for _, body := range bodies {
			for _, tok := range []string{tokDirW, tokAdmin} {
				w := e.do("PATCH", path, tok, body)
				if w.Code != http.StatusBadRequest || decode[apiError](t, w).Code != "bad_request" || strings.Contains(w.Body.String(), "MARK") {
					t.Errorf("PATCH %s %s: %d %s", path, body, w.Code, w.Body.String())
				}
			}
		}
	}
	// Emptying a list is a change.
	if w := e.do("PATCH", "/v1/dir/groups/"+group, tokDirW, `{"members":[]}`); w.Code != http.StatusOK {
		t.Errorf("no members: %d %s", w.Code, w.Body.String())
	}
}
