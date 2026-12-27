//go:build integration

package main

// Integration tests of trusted systems (SPEC.md §36.3, §36.7, TESTING.md
// 313, 314, 321, 323, 350, 364, 365) on a running core: a system of the
// organization sees the requests of the people it knows over the API and
// passes their answers on.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/approve"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/privacy"
	"aldap/internal/upstream"
	"aldap/internal/webapi"
)

// trustedToken is an [[api.token]] of a system, more its further keys. The
// token itself is the name with tokenTail.
const tokenTail = "-S3CR3T-api-token-0123456789abcdef0123456"

func trustedToken(t *testing.T, name, scopes, more string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(file, []byte(name+tokenTail+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("[[api.token]]\nname = %q\ndata_location = \"own\"\ntoken_file = %q\nscopes = [%s]\nallow_cidrs = [\"127.0.0.1/32\"]\n%s", name, file, scopes, more)
}

// Scopes of the tokens of the tests.
const (
	scopesDecide = `"approvals:read", "approvals:decide"`
	scopesNotify = `"approvals:read"`
)

// systemsRun is a daemon with the API, whose application asks people to
// confirm sign-ins.
type systemsRun struct {
	*pageRun
	base   string
	client *http.Client
}

// systemsAPI is [api] with the tokens.
func systemsAPI(port int, tokens ...string) string {
	return fmt.Sprintf("[api]\nenabled = true\nlisten = \"127.0.0.1:%d\"\nrate_limit_rps = 0\n", port) + strings.Join(tokens, "")
}

// systemsWeb is [web] with the user page only.
func systemsWeb(t *testing.T) string {
	t.Helper()
	return fmt.Sprintf("[web]\nlisten = \"127.0.0.1:%d\"\n[web.tls]\nbuiltin = true\n", freePort(t)) + pageClient(t) + "base_url = \"https://portal.example.org\"\n"
}

// startSystems starts it with the keys app of the application and the
// tokens.
func startSystems(t *testing.T, mode, app string, tokens ...string) *systemsRun {
	t.Helper()
	port := freePort(t)
	extra := pageClient(t) + "base_url = \"https://portal.example.org\"\n" +
		systemsAPI(port, tokens...)
	s := &systemsRun{pageRun: &pageRun{panelRun: startPanelProfile(t, mode, pageGroups, extra, replicaApp+app)}}
	s.serveAPI(t, port)
	return s
}

// serveAPI opens the listener of [api] of the running daemon.
func (s *systemsRun) serveAPI(t *testing.T, port int) {
	t.Helper()
	s.base, s.client = fmt.Sprintf("http://127.0.0.1:%d", port), &http.Client{Timeout: 40 * time.Second}
	rt, err := startAPI(context.Background(), s.r.d, s.ctl, &webRuntime{})
	if err != nil {
		t.Fatalf("api: %v\n%s", err, s.r.logs.String())
	}
	t.Cleanup(rt.stop)
}

// as calls the API with the token of a system and decodes a 2xx answer.
func (s *systemsRun) as(t *testing.T, system, method, path string, body, out any) (int, string) {
	t.Helper()
	var in io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		in = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, s.base+"/v1/"+path, in)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+system+tokenTail)
	resp, err := s.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if out != nil && resp.StatusCode/100 == 2 {
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("%s %s: %v: %s", method, path, err, raw)
		}
	}
	return resp.StatusCode, string(raw)
}

// seen reads the list of a system until it has n requests.
func (s *systemsRun) seen(t *testing.T, system string, n int) []api.SystemApproval {
	t.Helper()
	var out []api.SystemApproval
	eventually(t, "the requests "+system+" sees", func() bool {
		out = nil
		status, body := s.as(t, system, http.MethodGet, "approvals", nil, &out)
		want(t, "requests of "+system, status, body, http.StatusOK, "")
		return len(out) == n
	})
	if len(out) != n {
		t.FailNow()
	}
	return out
}

// says passes an answer of a person on.
func (s *systemsRun) says(t *testing.T, system, id, word string, answer api.SystemAnswerRequest) (int, string) {
	t.Helper()
	return s.as(t, system, http.MethodPost, "approvals/"+id+"/"+word, answer, nil)
}

// refusal waits for the event of an answer that was not taken.
func (s *systemsRun) refusal(t *testing.T, account, system, cause string) events.Record {
	t.Helper()
	e := s.wantEvent(t, events.ApprovalRefused, account, func(e events.Record) bool {
		return e.Data["by"] == approve.ByAPI+system && e.Data["cause"] == cause
	})
	if e.Level != events.LevelMedium || e.Profile != "app" {
		t.Errorf("event %+v", e)
	}
	return e
}

// clean checks the events against the schema and the output for secrets.
func (s *systemsRun) clean(t *testing.T, secrets ...string) {
	t.Helper()
	schematest.Check(t, s.events("", nil)...)
	for _, x := range append(secrets, tokenTail) {
		if strings.Contains(s.r.logs.String(), x) {
			t.Errorf("the output holds %q", x)
		}
	}
}

// guidText is the constant identifier of an account of the directory.
func (s *systemsRun) guidText(t *testing.T, name string) string {
	t.Helper()
	ca, err := s.r.d.findCopyAccount(name)
	if err != nil || ca.acct.GUID == "" {
		t.Fatalf("%s: no objectGUID: %v", name, err)
	}
	return dirstate.GUIDString([]byte(ca.acct.GUID))
}

// TestStage37e_Answer is TESTING.md 313, 314, 321 and 364 in both modes: a
// system sees the requests of the people it can name, with the fields of
// its token only, and answers them only for the application that names it
// and only with the person of the request.
func TestStage37e_Answer(t *testing.T) {
	for _, mode := range []string{"proxy", "vault"} {
		t.Run(mode, func(t *testing.T) {
			s := startSystems(t, mode, "second_factor = \"approve\"\napprove_timeout = \"5m\"\napprove_by = [\"portal\", \"api:chat\"]\n",
				trustedToken(t, "chat", scopesDecide, ""), trustedToken(t, "desk", scopesDecide, ""),
				trustedToken(t, "notify", scopesNotify, "identify_by = \"login\"\nfields = [\"name\", \"mail\"]\n"),
				trustedToken(t, "ops", `"admin"`, ""))
			const upn, danPass = "bob.brown@test.aldap", "dan.davis-pass"
			bobID, danID := s.guidText(t, "bob.brown"), s.guidText(t, "dan.davis")

			// A person without 2FA answers in the system: it knows them by
			// the directory, not by a code of the user page.
			h := s.hold(t, upn, bobPass)
			r := s.seen(t, "chat", 1)[0]
			if r.Person != bobID || r.Login+r.Name+r.Mail != "" || r.Profile != "app" || r.Title == "" || r.ClientIP != "127.0.0.1" ||
				!r.Decide || !r.Expires.Equal(r.Requested.Add(5*time.Minute)) {
				t.Errorf("the request in the chat: %+v", r)
			}
			n := s.seen(t, "notify", 1)[0]
			if n.ID != r.ID || n.Person != "bob.brown" || n.Login != "" || n.Name != "Bob Brown" || n.Mail != upn || n.Decide {
				t.Errorf("the request in the notifications: %+v", n)
			}

			// Whoever may not answer: the scope, the application, the
			// person, an administrator, an unknown request.
			for _, tc := range []struct {
				what, system, id string
				answer           api.SystemAnswerRequest
				status           int
				code             string
			}{
				{"only notifications", "notify", r.ID, api.SystemAnswerRequest{Person: "bob.brown"}, http.StatusForbidden, "insufficient_scope"},
				{"a system the application does not name", "desk", r.ID, api.SystemAnswerRequest{Person: bobID}, http.StatusForbidden, "application_refuses"},
				{"another person", "chat", r.ID, api.SystemAnswerRequest{Person: danID}, http.StatusForbidden, "wrong_person"},
				{"the name in place of the identifier", "chat", r.ID, api.SystemAnswerRequest{Person: "bob.brown"}, http.StatusForbidden, "wrong_person"},
				{"nobody", "chat", r.ID, api.SystemAnswerRequest{}, http.StatusBadRequest, "bad_request"},
				{"an administrator", "ops", r.ID, api.SystemAnswerRequest{Person: bobID}, http.StatusForbidden, "insufficient_scope"},
				{"an unknown request", "chat", strings.Repeat("0", 32), api.SystemAnswerRequest{Person: bobID}, http.StatusNotFound, "not_found"},
			} {
				for _, word := range []string{"approve", "deny"} {
					status, body := s.says(t, tc.system, tc.id, word, tc.answer)
					want(t, tc.what+", "+word, status, body, tc.status, tc.code)
				}
			}
			select {
			case err := <-h.done:
				t.Fatalf("answered by nobody: %v", err)
			default:
			}
			for system, cause := range map[string]string{"desk": "application", "chat": "person"} {
				if e := s.refusal(t, "bob.brown", system, cause); e.Data["id"] != r.ID {
					t.Errorf("event %+v", e)
				}
			}

			before := s.r.dc.Calls().UserBinds()
			status, body := s.says(t, "chat", r.ID, "approve", api.SystemAnswerRequest{Person: strings.ToUpper(bobID)})
			want(t, "approve", status, body, http.StatusNoContent, "")
			if err := h.answer(t); err != nil {
				t.Fatalf("a confirmed sign-in: %v", err)
			}
			if n := s.r.dc.Calls().UserBinds() - before; n != 0 {
				t.Errorf("the answer cost %d more binds", n)
			}
			s.wantEvent(t, events.ApprovalDecided, "bob.brown", func(e events.Record) bool {
				return e.Data["decision"] == "approved" && e.Data["by"] == "api:chat" && e.Data["id"] == r.ID
			})
			status, body = s.says(t, "chat", r.ID, "deny", api.SystemAnswerRequest{Person: bobID})
			want(t, "the second answer", status, body, http.StatusNotFound, "not_found")

			// A denial, and «This was not me» with its alarm.
			s.b.clk.add(approve.RepeatFor)
			for i, notMe := range []bool{false, true} {
				h = s.hold(t, upn, bobPass)
				r = s.seen(t, "chat", 1)[0]
				status, body = s.says(t, "chat", r.ID, "deny", api.SystemAnswerRequest{Person: bobID, NotMe: notMe})
				want(t, "deny", status, body, http.StatusNoContent, "")
				s.refusedAs(t, "declined", h.answer(t), "bob.brown", upstream.ReasonApproveDenied, i+1)
			}
			if e := s.wantEvent(t, events.ApprovalDecided, "bob.brown", func(e events.Record) bool { return e.Data["decision"] == "not_me" }); e.Level != events.LevelHigh || e.Data["by"] != "api:chat" {
				t.Errorf("event %+v", e)
			}

			// A wrong password asks nobody.
			s.refusedAs(t, "wrong password", s.hold(t, "dan.davis@test.aldap", "not-the-password").answer(t), "dan.davis", upstream.ReasonInvalidPassword, 1)
			s.seen(t, "chat", 0)
			s.clean(t, bobPass, danPass, "not-the-password")
		})
	}
}

// TestStage37e_Wait is TESTING.md 314: a system waits for the next request
// with one call, and an unchanged list is no answer until the time ends.
func TestStage37e_Wait(t *testing.T) {
	s := startSystems(t, "proxy", "second_factor = \"approve\"\napprove_by = [\"api:chat\"]\n", trustedToken(t, "chat", scopesDecide, ""))
	call := func(wait, known string) (int, string, []api.SystemApproval) {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, s.base+"/v1/approvals?wait="+wait, nil)
		if err != nil {
			t.Error(err)
			return 0, "", nil
		}
		req.Header.Set("Authorization", "Bearer chat"+tokenTail)
		if known != "" {
			req.Header.Set("If-None-Match", known)
		}
		resp, err := s.client.Do(req)
		if err != nil {
			t.Error(err)
			return 0, "", nil
		}
		defer func() { _ = resp.Body.Close() }()
		var list []api.SystemApproval
		if resp.StatusCode == http.StatusOK {
			if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
				t.Error(err)
			}
		}
		return resp.StatusCode, resp.Header.Get("ETag"), list
	}
	status, empty, list := call("0", "")
	if status != http.StatusOK || empty == "" || len(list) != 0 {
		t.Fatalf("the empty list: %d %q %+v", status, empty, list)
	}
	if status, tag, _ := call("1", empty); status != http.StatusNotModified || tag != empty {
		t.Errorf("nothing new: %d %q", status, tag)
	}
	type got struct {
		status int
		tag    string
		list   []api.SystemApproval
	}
	next := make(chan got, 1)
	go func() {
		status, tag, list := call("30", empty)
		next <- got{status, tag, list}
	}()
	start := time.Now()
	h := s.hold(t, "bob.brown@test.aldap", bobPass)
	var g got
	select {
	case g = <-next:
	case <-time.After(20 * time.Second):
		t.Fatalf("no answer after %s", time.Since(start))
	}
	if g.status != http.StatusOK || len(g.list) != 1 || g.tag == empty {
		t.Fatalf("the request: %+v", g)
	}
	status, body := s.says(t, "chat", g.list[0].ID, "deny", api.SystemAnswerRequest{Person: g.list[0].Person})
	want(t, "deny", status, body, http.StatusNoContent, "")
	_ = h.answer(t)
	// The end of the request is a change as well.
	if status, tag, list := call("30", g.tag); status != http.StatusOK || tag != empty || len(list) != 0 {
		t.Errorf("after the answer: %d %q %+v", status, tag, list)
	}
	if status, _, _ := call("31", ""); status != http.StatusBadRequest {
		t.Errorf("a longer wait: %d", status)
	}
}

// code asks the page for the code that connects a system.
func (s *systemsRun) code(t *testing.T, l webapi.PortalLogin, k browserKey, secret []byte, system string) (int, string, webapi.PairingCode) {
	t.Helper()
	s.b.clk.add(time.Minute) // the last 2FA code is used up
	var out webapi.PairingCode
	status, body := s.page(t, http.MethodPost, "systems/code", l, webapi.PortalSystemCodeRequest{System: system, Code: s.stepCode(secret, 0),
		ActionProof: s.signed(t, l, k, webapi.SignSystem, system)}, &out)
	return status, body, out
}

// systems are the systems the home page shows.
func (s *systemsRun) systems(t *testing.T, l webapi.PortalLogin) []webapi.PortalSystem {
	t.Helper()
	var acc webapi.PortalAccount
	status, body := s.page(t, http.MethodGet, "account", l, nil, &acc)
	want(t, "home page", status, body, http.StatusOK, "")
	return acc.Systems
}

// pair passes a code on for a system.
func (s *systemsRun) pair(t *testing.T, system, code string) (int, string, api.SystemPerson) {
	t.Helper()
	var out api.SystemPerson
	status, body := s.as(t, system, http.MethodPost, "pairings", api.PairingRequest{Code: code}, &out)
	return status, body, out
}

// TestStage37e_Pairing is TESTING.md 313, 323 and 365 in both modes: the
// code of the page connects one system to one person once and for a short
// time; until then, and after the person ended the connection or the 2FA
// was reset, the system knows nothing of the person and answers nothing.
func TestStage37e_Pairing(t *testing.T) {
	for _, mode := range []string{"proxy", "vault"} {
		t.Run(mode, func(t *testing.T) {
			s := startSystems(t, mode, "second_factor = \"approve\"\napprove_timeout = \"5m\"\napprove_by = [\"api:chat\"]\n",
				trustedToken(t, "chat", scopesDecide, "identify_by = \"pairing\"\nfields = [\"login\"]\n"),
				trustedToken(t, "wall", scopesNotify, "identify_by = \"pairing\"\n"), trustedToken(t, "mail", scopesNotify, ""))
			const upn = "bob.brown@test.aldap"
			key := makeBrowserKey()
			secret := s.connect(t, "bob.brown", bobPass)
			bob := s.person(t, "bob.brown", bobPass, secret, key)

			// Not connected: nowhere to answer, and the page says what can
			// be connected.
			s.refusedAs(t, "not connected", s.hold(t, upn, bobPass).answer(t), "bob.brown", upstream.ReasonApproveNotEnrolled, 1)
			list := s.systems(t, bob)
			if len(list) != 3 || !slices.EqualFunc(list, []webapi.PortalSystem{{Name: "chat", Decides: true, Pairs: true, Fields: []string{"login"}}, {Name: "wall", Pairs: true}, {Name: "mail"}},
				func(a, b webapi.PortalSystem) bool {
					return a.Name == b.Name && a.Decides == b.Decides && a.Pairs == b.Pairs && a.Since == nil && slices.Equal(a.Fields, b.Fields)
				}) {
				t.Errorf("the systems of the page: %+v", list)
			}

			// Every code that does not work is refused alike.
			status, unknown, _ := s.pair(t, "chat", "2222-2222")
			want(t, "an unknown code", status, unknown, http.StatusForbidden, "invalid_code")
			status, body, _ := s.pair(t, "mail", "2222-2222")
			want(t, "a system that connects nobody", status, body, http.StatusConflict, "no_pairing")
			status, body, _ = s.code(t, bob, key, secret, "mail")
			want(t, "a code for a system of the administrator", status, body, http.StatusNotFound, "not_found")
			status, body, c := s.code(t, bob, key, secret, "chat")
			want(t, "the code", status, body, http.StatusOK, "")
			status, body, _ = s.pair(t, "wall", c.Code)
			if want(t, "the code of another system", status, body, http.StatusForbidden, "invalid_code"); body != unknown {
				t.Errorf("the refusals differ:\n%s\n%s", body, unknown)
			}
			s.b.clk.add(10 * time.Minute)
			if status, body, _ = s.pair(t, "chat", c.Code); body != unknown {
				t.Errorf("a code after its term: %d %s", status, body)
			}
			bob = s.person(t, "bob.brown", bobPass, secret, key)
			_, _, c = s.code(t, bob, key, secret, "chat")
			status, body, who := s.pair(t, "chat", strings.ToLower(strings.ReplaceAll(c.Code, "-", " ")))
			want(t, "the connection", status, body, http.StatusOK, "")
			if who.Person != s.guidText(t, "bob.brown") || who.Login != "bob.brown" || who.Name+who.Mail != "" {
				t.Errorf("the person of the code: %+v", who)
			}
			if status, body, _ = s.pair(t, "chat", c.Code); body != unknown {
				t.Errorf("a used code: %d %s", status, body)
			}
			s.wantEvent(t, events.SystemConnected, "bob.brown", func(e events.Record) bool { return e.Data["system"] == "chat" })
			if list := s.systems(t, bob); list[0].Since == nil || list[1].Since != nil {
				t.Errorf("the systems of the page: %+v", list)
			}

			// The person answers there, not on the page.
			h := s.hold(t, upn, bobPass)
			r := s.seen(t, "chat", 1)[0]
			if r.Person != who.Person || r.Login != "bob.brown" {
				t.Errorf("the request: %+v", r)
			}
			s.seen(t, "wall", 0)
			s.seen(t, "mail", 1)
			page := s.requests(t, bob, 1).Requests[0]
			if !page.Elsewhere || !slices.Equal(page.Systems, []string{"chat"}) {
				t.Errorf("the request on the page: %+v", page)
			}
			status, body = s.answerWith(t, bob, key, r.ID, webapi.AnswerApprove)
			want(t, "an answer of the page", status, body, http.StatusConflict, "approval_gone")
			status, body = s.says(t, "chat", r.ID, "approve", api.SystemAnswerRequest{Person: who.Person})
			want(t, "approve", status, body, http.StatusNoContent, "")
			if err := h.answer(t); err != nil {
				t.Fatalf("a confirmed sign-in: %v", err)
			}

			// The person ends the connection while a request waits.
			s.b.clk.add(approve.RepeatFor)
			h = s.hold(t, upn, bobPass)
			r = s.seen(t, "chat", 1)[0]
			for i, code := range []int{http.StatusNoContent, http.StatusNotFound} {
				status, body = s.page(t, http.MethodPost, "systems/disconnect", bob, webapi.PortalSystemRequest{System: "chat"}, nil)
				if status != code {
					t.Errorf("disconnect, %d: %d %s", i, status, body)
				}
			}
			s.seen(t, "chat", 0)
			status, body = s.says(t, "chat", r.ID, "approve", api.SystemAnswerRequest{Person: who.Person})
			want(t, "after the end of the connection", status, body, http.StatusForbidden, "wrong_person")
			s.refusal(t, "bob.brown", "chat", "person")
			s.wantEvent(t, events.SystemDisconnected, "bob.brown", func(e events.Record) bool { return e.Data["system"] == "chat" && e.Data["reason"] == "person" })
			_ = h.conn.Close()
			s.refusedAs(t, "after the end of the connection", s.hold(t, upn, bobPass).answer(t), "bob.brown", upstream.ReasonApproveNotEnrolled, 2)

			// Connected again; a reset of the 2FA ends it, and a code made
			// before the reset connects nobody.
			_, _, c = s.code(t, bob, key, secret, "chat")
			status, body, _ = s.pair(t, "chat", c.Code)
			want(t, "again", status, body, http.StatusOK, "")
			_, _, early := s.code(t, bob, key, secret, "wall")
			if err := s.r.d.state.vault.twofa.ResetTOTP(s.r.ownAccount(t, "bob.brown"), "a.admin"); err != nil {
				t.Fatal(err)
			}
			if status, body, _ = s.pair(t, "wall", early.Code); body != unknown {
				t.Errorf("a code from before the reset: %d %s", status, body)
			}
			s.refusedAs(t, "after the reset", s.hold(t, upn, bobPass).answer(t), "bob.brown", upstream.ReasonApproveNotEnrolled, 3)
			s.wantEvent(t, events.SystemDisconnected, "bob.brown", func(e events.Record) bool { return e.Data["reason"] == "totp" })
			s.clean(t, bobPass, c.Code, strings.ReplaceAll(c.Code, "-", ""))
		})
	}
}

// TestStage37e_Ahead is TESTING.md 350: a system named by the application
// opens the sign-in for the person it knows, and nobody else does; the
// page closes it.
func TestStage37e_Ahead(t *testing.T) {
	s := startSystems(t, "proxy", "second_factor = \"approve\"\napprove_mode = \"ahead\"\napprove_ahead = \"1m\"\napprove_by = [\"api:chat\"]\n",
		trustedToken(t, "chat", scopesDecide, "identify_by = \"mail\"\n"), trustedToken(t, "desk", scopesDecide, ""), trustedToken(t, "notify", scopesNotify, ""))
	const upn = "bob.brown@test.aldap"
	key := makeBrowserKey()
	bob := s.person(t, "bob.brown", bobPass, s.connect(t, "bob.brown", bobPass), key)
	set := func(system, profile, person string, open bool, out any) (int, string) {
		return s.as(t, system, http.MethodPost, "approval-windows", api.SystemWindowRequest{Profile: profile, Person: person, Open: open}, out)
	}
	for _, tc := range []struct {
		what, system, profile, person string
		status                        int
		code                          string
	}{
		{"only notifications", "notify", "app", s.guidText(t, "bob.brown"), http.StatusForbidden, "insufficient_scope"},
		{"a system the application does not name", "desk", "app", s.guidText(t, "bob.brown"), http.StatusForbidden, "application_refuses"},
		{"an unknown person", "chat", "app", "nobody@test.aldap", http.StatusForbidden, "wrong_person"},
		{"another application", "chat", "plain", upn, http.StatusNotFound, "not_found"},
	} {
		status, body := set(tc.system, tc.profile, tc.person, true, nil)
		want(t, tc.what, status, body, tc.status, tc.code)
	}
	s.refusal(t, "", "desk", "application")
	s.refusal(t, "", "chat", "person")
	status, body := s.window(t, bob, key, true)
	want(t, "the page opens it", status, body, http.StatusNotFound, "not_found")
	if w := s.requests(t, bob, 0).Windows; len(w) != 1 || !w[0].Elsewhere || !slices.Equal(w[0].Systems, []string{"chat"}) {
		t.Errorf("the application on the page: %+v", w)
	}
	s.refusedAs(t, "not open", s.hold(t, upn, bobPass).answer(t), "bob.brown", upstream.ReasonApproveWindowClosed, 1)

	var w api.SystemWindow
	status, body = set("chat", "app", strings.ToUpper(upn), true, &w)
	want(t, "open", status, body, http.StatusOK, "")
	if w.Profile != "app" || w.Title == "" || !w.Until.Equal(s.b.clk.now().Add(time.Minute)) {
		t.Errorf("the window: %+v", w)
	}
	if err := s.hold(t, upn, bobPass).answer(t); err != nil {
		t.Fatalf("while open: %v", err)
	}
	s.refusedAs(t, "another person", s.hold(t, "dan.davis@test.aldap", "dan.davis-pass").answer(t), "dan.davis", upstream.ReasonApproveWindowClosed, 1)
	s.wantEvent(t, events.ApprovalWindowOpened, "bob.brown", func(e events.Record) bool { return e.Data["by"] == "api:chat" })
	status, body = s.window(t, bob, key, false)
	want(t, "the page closes it", status, body, http.StatusNoContent, "")
	s.refusedAs(t, "closed", s.hold(t, upn, bobPass).answer(t), "bob.brown", upstream.ReasonApproveWindowClosed, 2)
	status, body = set("chat", "app", upn, false, nil)
	want(t, "closed twice", status, body, http.StatusNotFound, "not_found")
	s.clean(t, bobPass, "dan.davis-pass")
}

// TestStage37e_Names is TESTING.md 364: a system that names people by the
// address or the account name sees and answers only for the one account
// that has it, and the constant identifier of a generic directory is the
// value of id_attribute, compared exactly.
func TestStage37e_Names(t *testing.T) {
	t.Setenv("ALDAP_UPSTREAM_AD_ID_ATTRIBUTE", "employeeNumber")
	t.Setenv("ALDAP_UPSTREAM_AD_KIND", "generic")
	t.Setenv("ALDAP_PROFILE_APP_FILTER", "(objectClass=user)")
	t.Setenv("ALDAP_PROFILE_PLAIN_FILTER", "(objectClass=user)")
	vaultMode(t)
	port := freePort(t)
	r := startDaemonApp(t, newStoreKeys(t).fileTOML()+systemsWeb(t)+systemsAPI(port,
		trustedToken(t, "chat", scopesDecide, ""), trustedToken(t, "post", scopesDecide, "identify_by = \"mail\"\n"),
		trustedToken(t, "desk", scopesDecide, "identify_by = \"login\"\n")),
		replicaApp+"second_factor = \"approve\"\napprove_timeout = \"5m\"\napprove_by = [\"portal\", \"api:chat\", \"api:post\", \"api:desk\"]\n")
	s := &systemsRun{pageRun: &pageRun{panelRun: &panelRun{r: r, ctl: r.controller()}}}
	s.serveAPI(t, port)
	r.genericUsers(t, nil)
	r.syncCopy(t)
	waitFor(t, func() bool { return !r.d.state.vault.keys.moving("ad") })
	const upn = "bob.brown@test.aldap"
	named := map[string]string{"chat": "E-bob.brown", "post": upn, "desk": "bob.brown"}
	h := s.hold(t, upn, bobPass)
	var id string
	for system, person := range named {
		r := s.seen(t, system, 1)[0]
		if id = r.ID; r.Person != person || !r.Decide {
			t.Errorf("%s: %+v", system, r)
		}
	}
	status, body := s.says(t, "chat", id, "approve", api.SystemAnswerRequest{Person: "e-bob.brown"})
	want(t, "the identifier in other letters", status, body, http.StatusForbidden, "wrong_person")

	// The address of two accounts names neither.
	s.r.setDirAttr(t, danDN, "mail", upn)
	s.r.syncCopy(t)
	s.seen(t, "post", 0)
	s.seen(t, "chat", 1)
	status, body = s.says(t, "post", id, "approve", api.SystemAnswerRequest{Person: upn})
	want(t, "an address of two people", status, body, http.StatusForbidden, "wrong_person")
	status, body = s.says(t, "desk", id, "approve", api.SystemAnswerRequest{Person: "BOB.Brown"})
	want(t, "the account name", status, body, http.StatusNoContent, "")
	if err := h.answer(t); err != nil {
		t.Errorf("a confirmed sign-in: %v", err)
	}
	s.clean(t, bobPass)
}

// TestStage37e_Standalone is TESTING.md 364 for the own directory: the
// identifier is entryUUID, and the name and the address are those of the
// record.
func TestStage37e_Standalone(t *testing.T) {
	port, appPort := freePort(t), freePort(t)
	r := startOwnAppWith(t, []string{"uid", "cn", "mail", "objectClass"}, fmt.Sprintf(`[profile.sys]
data_location = "own"
listen = ["127.0.0.1:%d"]
transport = "ldaps"
virtual_base = "ou=sys,dc=aldap"
bases = ["ou=people,dc=example,dc=org"]
second_factor = "approve"
approve_by = ["api:chat"]
[profile.sys.user_bind]
[profile.sys.attrs]
allow = ["uid", "objectClass"]
`, appPort)+systemsWeb(t)+systemsAPI(port, trustedToken(t, "chat", scopesDecide, "fields = [\"login\", \"name\", \"mail\"]\n"),
		trustedToken(t, "post", scopesNotify, "identify_by = \"mail\"\n")))
	ids := ownTree(t, r, time.Now().Add(time.Hour))
	r.setOwnPassword(t, "ann", annOwn)
	s := &systemsRun{pageRun: &pageRun{panelRun: &panelRun{r: r, ctl: r.controller()}}}
	s.serveAPI(t, port)
	r.ldapsAddr = fmt.Sprintf("127.0.0.1:%d", appPort)
	h := s.hold(t, "ann", annOwn)
	got := s.seen(t, "chat", 1)[0]
	if got.Person != ids["ann"] || got.Login != "ann" || got.Name == "" || got.Mail != "ann@example.org" || got.Profile != "sys" {
		t.Errorf("the request: %+v", got)
	}
	if p := s.seen(t, "post", 1)[0]; p.Person != "ann@example.org" || p.Decide {
		t.Errorf("the request by the address: %+v", p)
	}
	status, body := s.says(t, "chat", got.ID, "approve", api.SystemAnswerRequest{Person: ids["bob"]})
	want(t, "another person", status, body, http.StatusForbidden, "wrong_person")
	status, body = s.says(t, "chat", got.ID, "approve", api.SystemAnswerRequest{Person: got.Person})
	want(t, "approve", status, body, http.StatusNoContent, "")
	if err := h.answer(t); err != nil {
		t.Errorf("a confirmed sign-in: %v", err)
	}
	s.clean(t, annOwn)
}

// TestStage37e_Reload is TESTING.md 323 and 365: the connections end with
// the system, also when a system of the same name comes back, and the copy
// of data names the systems that see the requests of the person.
func TestStage37e_Reload(t *testing.T) {
	const paired = "identify_by = \"pairing\"\n"
	s := startSystems(t, "vault", "second_factor = \"approve\"\napprove_by = [\"portal\", \"api:chat\"]\n",
		trustedToken(t, "chat", scopesDecide, paired), trustedToken(t, "notify", scopesNotify, "fields = [\"name\"]\n"))
	s.serveReloads(t)
	key := makeBrowserKey()
	secret := s.connect(t, "bob.brown", bobPass)
	bob := s.person(t, "bob.brown", bobPass, secret, key)
	v := s.r.d.state.vault
	acct := s.r.ownAccount(t, "bob.brown").Key
	listed := func() []string {
		t.Helper()
		var out privacy.CopyData
		if err := s.ctl.daemon().copySystems(v, acct, &out); err != nil {
			t.Fatal(err)
		}
		names := make([]string, 0, len(out.Systems))
		for _, x := range out.Systems {
			names = append(names, x.Name+" "+strings.Join(x.Fields, " "))
			if (x.Since != nil) != (x.Name == "chat") {
				t.Errorf("connected since: %+v", x)
			}
		}
		return names
	}
	if got := listed(); !slices.Equal(got, []string{"notify id name"}) {
		t.Errorf("the copy without a connection: %q", got)
	}
	_, _, c := s.code(t, bob, key, secret, "chat")
	status, body, _ := s.pair(t, "chat", c.Code)
	want(t, "connect", status, body, http.StatusOK, "")
	if got := listed(); !slices.Equal(got, []string{"chat id", "notify id name"}) {
		t.Errorf("the copy with a connection: %q", got)
	}
	s.reloadFile(t, func(text string) string { return strings.Replace(text, paired, "", 1) })
	s.wantEvent(t, events.SystemDisconnected, "bob.brown", func(e events.Record) bool { return e.Data["system"] == "chat" && e.Data["reason"] == "removed" })
	s.reloadFile(t, func(text string) string {
		return strings.Replace(text, "name = \"chat\"\n", "name = \"chat\"\n"+paired, 1)
	})
	if got := listed(); !slices.Equal(got, []string{"notify id name"}) {
		t.Errorf("the copy after the system came back: %q", got)
	}
	s.clean(t, bobPass)
}
