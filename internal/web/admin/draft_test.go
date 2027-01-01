package admin

import (
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
)

// draftEnv is a signed-in administrator with the keys of the draft and,
// with permit, the permission of the server.
func draftEnv(t *testing.T, permit bool) *env {
	t.Helper()
	e := newEnv(t)
	e.core.drafts.keys = sampleDraftKeys()
	e.core.permit.config = samplePermitConfig()
	if permit {
		e.core.permit = fakePermit{state: core.PermitActive, until: testNow.Add(30 * time.Minute), config: samplePermitConfig()}
	}
	e.signIn()
	return e
}

// TestValueJSON_Kinds: what is typed into a field becomes the JSON text
// the core keeps, and the JSON text of a value becomes the text of its
// field again.
func TestValueJSON_Kinds(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, typ, text, value, back string
	}{
		{"duration", "duration", " 15m ", `"15m"`, "15m"},
		{"text with quotes", "string", `cn="a\b"`, `"cn=\"a\\b\""`, `cn="a\b"`},
		{"bool", "bool", "true", "true", "true"},
		{"bool other", "bool", "yes", `"yes"`, "yes"},
		{"number", "int", " 42 ", "42", "42"},
		{"not a number", "int", "4x", `"4x"`, "4x"},
		{"lines", "[]string", "192.0.2.1/32\n\n 198.51.100.0/24 \n", `["192.0.2.1/32","198.51.100.0/24"]`, "192.0.2.1/32\n198.51.100.0/24"},
		{"no lines", "[]string", "\n", `[]`, ""},
		{"pairs", "table of string", "mail = email\n cn=name ", `{"cn":"name","mail":"email"}`, "cn = name\nmail = email"},
		{"json", "array of tables", ` [{"dn":"cn=a"}] `, `[{"dn":"cn=a"}]`, `[{"dn":"cn=a"}]`},
		{"bad json", "array of tables", `[{`, `"[{"`, `[{`},
		{"list of numbers", "[]int", `[1, 2]`, `[1, 2]`, `[1, 2]`},
		{"secret keeps spaces", "secret", " s3 ", `" s3 "`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			kind := fieldKind(tc.typ, tc.typ == "secret")
			if got := valueJSON(kind, tc.text); got != tc.value {
				t.Errorf("valueJSON(%s, %q) = %q, want %q", kind, tc.text, got, tc.value)
			}
			if kind == kindSecret {
				return
			}
			if got := valueText(kind, tc.value); got != tc.back {
				t.Errorf("valueText(%s, %q) = %q, want %q", kind, tc.value, got, tc.back)
			}
		})
	}
}

// TestDraft_EditLocked is TESTING.md 270: without the permission of the
// server the page of a key shows its name and how to get the permission,
// and reads nothing of the key or the draft.
func TestDraft_EditLocked(t *testing.T) {
	t.Parallel()
	e := draftEnv(t, false)
	r := e.get(editHref("ratelimit.ip.window"))
	if r.Code != http.StatusOK {
		t.Fatalf("edit page: %d", r.Code)
	}
	e.has(r, "draft.edit.title", "permit.need.title", "permit.need.ask")
	e.hasNot(r, "draft.edit.save", "draft.edit.current_part")
	if !strings.Contains(r.body, "ratelimit.ip.window") || strings.Contains(r.body, `name="value"`) {
		t.Error("the locked page does not show the key alone")
	}
	if !strings.Contains(r.body, `name="back" value="/settings/config/edit?key=ratelimit.ip.window"`) {
		t.Error("the request does not return to the page of the key")
	}
	if n := e.core.called("config-key") + e.core.called("draft"); n != 0 {
		t.Errorf("%d calls of the key or the draft without the permission", n)
	}
}

// TestDraft_EditForm: the field of a key follows its type; a secret is
// never shown, and a key the console cannot set is refused.
func TestDraft_EditForm(t *testing.T) {
	t.Parallel()
	e := draftEnv(t, true)
	cases := []struct {
		key  string
		want []string
		keys []string
	}{
		{"ratelimit.ip.window", []string{`name="value" type="text"`, `value="1m"`, `name="kind" value="text"`, "data-autosave"}, []string{"draft.edit.hint.text"}},
		{"server.trusted_proxies", []string{`<textarea`, ">192.0.2.10/32</textarea>", `action="/settings/config/reset"`}, []string{"draft.edit.hint.lines", "draft.edit.console_value", "draft.edit.reset"}},
		{"api.enabled", []string{`<select class="input" id="v" name="value"`, `<option value="true" selected>`}, []string{"draft.edit.critical", "draft.restart"}},
		{"upstream.corp.bind_password", []string{`type="password"`, `name="kind" value="secret"`}, []string{"draft.edit.hint.secret", "draft.edit.secret_hidden"}},
		{"intrusion.spray.min_accounts", []string{`inputmode="decimal"`, `value="5"`}, []string{"draft.edit.hint.number"}},
		{"profile.chat.honeytokens", []string{`name="kind" value="json"`, html.EscapeString(`[{"dn":"cn=trap,dc=example,dc=org"}]`)}, []string{"draft.edit.hint.json"}},
		{"profile.chat.attribute_rename", []string{`name="kind" value="pairs"`, ">mail = email</textarea>"}, []string{"draft.edit.hint.pairs"}},
	}
	for _, tc := range cases {
		r := e.get(editHref(tc.key))
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", tc.key, r.Code)
		}
		for _, want := range tc.want {
			if !strings.Contains(r.body, want) {
				t.Errorf("%s: the page lacks %s", tc.key, want)
			}
		}
		e.has(r, tc.keys...)
		if strings.Contains(r.body, testSecretValue) {
			t.Errorf("%s: the page shows the secret", tc.key)
		}
	}
	r := e.get(editHref("server.mode"))
	e.has(r, "draft.edit.refused_title", "draft.edit.refused")
	if strings.Contains(r.body, `name="value"`) {
		t.Error("a key the admin panel cannot set has a field")
	}
	if r := e.get(pathConfigEdit); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathConfig {
		t.Errorf("no key: %d %q", r.Code, r.Header().Get("Location"))
	}
}

// TestDraft_SaveWithoutPermit is TESTING.md 271: a value saved when the
// permission of the server ended goes into the draft; the page says so,
// keeps what was typed in the field and offers the request.
func TestDraft_SaveWithoutPermit(t *testing.T) {
	t.Parallel()
	e := draftEnv(t, false)
	// The value has a character no random token of a form has: a shorter
	// one is found in a token now and then.
	r := e.act(pathDraftSave, url.Values{"key": {"ratelimit.ip.window"}, "kind": {kindText}, "value": {"1.5m"}})
	if r.Code != http.StatusOK {
		t.Fatalf("save: %d", r.Code)
	}
	e.has(r, "draft.edit.saved_permit", "permit.need.ask")
	if !strings.Contains(r.body, `value="1.5m"`) {
		t.Error("the typed value is not in the field")
	}
	if !slicesHas(e.core.calls, `draft-save ratelimit.ip.window "1.5m" false`) {
		t.Errorf("calls: %v", e.core.calls)
	}
	if strings.Contains(r.body, `"1m"`) || strings.Contains(r.body, ">1m<") {
		t.Error("the page without the permission shows the value in force")
	}
	// The draft page without the permission says only that the draft
	// exists, how many changes it has and when it changed.
	r = e.get(pathDraft)
	if !strings.Contains(r.body, e.text("draft.summary.title")) || !strings.Contains(r.body, html.EscapeString(e.h.Renderer().Bundle().Catalog("en").N("draft.summary.changes", 1))) {
		t.Errorf("summary missing:\n%s", r.body)
	}
	if strings.Contains(r.body, "1.5m") || strings.Contains(r.body, "ratelimit.ip.window") {
		t.Error("the summary shows the draft")
	}
	e.has(r, "permit.need.ask", "draft.delete.button")
}

// TestDraft_Autosave: the script sends the form while the administrator
// types and gets the status only.
func TestDraft_Autosave(t *testing.T) {
	t.Parallel()
	e := draftEnv(t, true)
	r := e.act(pathDraftSave, url.Values{"key": {"server.trusted_proxies"}, "kind": {kindLines}, "value": {"192.0.2.1/32\n198.51.100.7/32"}, "autosave": {"1"}})
	if r.Code != http.StatusNoContent || r.body != "" {
		t.Fatalf("autosave: %d %q", r.Code, r.body)
	}
	if !slicesHas(e.core.calls, `draft-save server.trusted_proxies ["192.0.2.1/32","198.51.100.7/32"] false`) {
		t.Errorf("calls: %v", e.core.calls)
	}
	if r := e.act(pathDraftSave, url.Values{"key": {"server.mode"}, "kind": {kindText}, "value": {"proxy"}, "autosave": {"1"}}); r.Code != http.StatusConflict {
		t.Errorf("refused key: %d", r.Code)
	}
	if r := e.act(pathDraftSave, url.Values{"csrf": {"wrong"}, "key": {"server.trusted_proxies"}, "value": {"x"}, "autosave": {"1"}}); r.Code != http.StatusForbidden {
		t.Errorf("no token: %d", r.Code)
	}
	// The page of the key shows the value of the draft, not the one in
	// force.
	if r := e.get(editHref("server.trusted_proxies")); !strings.Contains(r.body, ">192.0.2.1/32\n198.51.100.7/32</textarea>") {
		t.Error("the field does not show the draft")
	}
	// The button takes the key out of the draft.
	r = e.act(pathDraftSave, url.Values{"key": {"server.trusted_proxies"}, "kind": {kindLines}, "value": {"x"}, "drop": {"1"}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathDraft {
		t.Errorf("drop: %d %q", r.Code, r.Header().Get("Location"))
	}
	if len(e.core.drafts.values) != 0 {
		t.Errorf("draft after drop: %v", e.core.drafts.values)
	}
}

// TestDraft_Apply is TESTING.md 272: with the permission the draft page
// shows the changes and applies them with the signature of the browser
// over the digest of the draft it showed.
func TestDraft_Apply(t *testing.T) {
	t.Parallel()
	e := draftEnv(t, true)
	e.act(pathDraftSave, url.Values{"key": {"ratelimit.ip.window"}, "kind": {kindText}, "value": {"5m"}})
	r := e.get(pathDraft)
	digest := e.core.drafts.digest()
	for _, want := range []string{`action="/settings/draft/apply" data-sign="apply" data-sign-digest="` + digest + `"`, `name="digest" value="` + digest + `"`,
		"ratelimit.ip.window", ">5m<", ">1m<"} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the draft page lacks %s", want)
		}
	}
	e.has(r, "draft.apply", "draft.col.new", "draft.col.current")
	r = e.act(pathDraftApply, url.Values{"digest": {digest}, "challenge": {"challenge-1"}, "signature": {testActionSignature}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathDraft+"?notice=applied" {
		t.Fatalf("apply: %d %q", r.Code, r.Header().Get("Location"))
	}
	if e.core.drafts.applied["ratelimit.ip.window"] != `"5m"` {
		t.Errorf("applied: %v", e.core.drafts.applied)
	}
	r = e.get(pathDraft + "?notice=applied")
	e.has(r, "draft.done.applied", "draft.empty")
}

// TestDraft_ApplyRefused: the core refuses a draft that changed since the
// page, a draft whose keys changed in the file, one with keys confirmed
// on the server, an invalid one, one without the signature and one the
// file does not allow; the page says why and keeps the draft.
//
// The subtests are not parallel: each holds an environment, and
// parallel ones hold them all at once under -race.
func TestDraft_ApplyRefused(t *testing.T) {
	cases := []struct {
		name   string
		key    string
		set    func(*fakeCore)
		form   func(digest string) url.Values
		notice string
	}{
		{name: "changed", key: "ratelimit.ip.window", form: func(string) url.Values {
			return url.Values{"digest": {"digest-0"}, "challenge": {"challenge-1"}, "signature": {testActionSignature}}
		}, notice: "draft-changed"},
		{name: "diverged", key: "ratelimit.ip.window", set: func(f *fakeCore) { f.drafts.diverged = true }, notice: "diverged"},
		{name: "critical", key: "api.enabled", notice: "critical"},
		{name: "invalid", key: "ratelimit.ip.window", set: func(f *fakeCore) {
			f.drafts.invalid = []core.ConfigIssue{{Path: "ratelimit.ip.window", Msg: "must be at least 1s"}}
		}, notice: "invalid"},
		{name: "unsigned", key: "ratelimit.ip.window", form: func(d string) url.Values {
			return url.Values{"digest": {d}, "challenge": {"challenge-1"}, "signature": {"forged"}}
		}, notice: "unsigned"},
		{name: "read only", key: "ratelimit.ip.window", set: func(f *fakeCore) { f.drafts.readOnly = true }, notice: "read-only"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := draftEnv(t, true)
			e.act(pathDraftSave, url.Values{"key": {tc.key}, "kind": {kindText}, "value": {"5m"}})
			if tc.set != nil {
				e.core.set(tc.set)
			}
			digest := e.core.drafts.digest()
			form := url.Values{"digest": {digest}, "challenge": {"challenge-1"}, "signature": {testActionSignature}}
			if tc.form != nil {
				form = tc.form(digest)
			}
			r := e.act(pathDraftApply, form)
			if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathDraft+"?notice="+tc.notice {
				t.Fatalf("apply: %d %q", r.Code, r.Header().Get("Location"))
			}
			if len(e.core.drafts.values) != 1 || e.core.drafts.applied != nil {
				t.Errorf("the draft did not stay: %v %v", e.core.drafts.values, e.core.drafts.applied)
			}
			e.has(e.get(r.Header().Get("Location")), draftNotices[tc.notice])
		})
	}
}

// TestDraft_Problems: the page shows the keys that diverged with a way to
// keep the draft, the errors of the check and keys confirmed on the
// server, and offers no apply.
func TestDraft_Problems(t *testing.T) {
	t.Parallel()
	e := draftEnv(t, true)
	e.act(pathDraftSave, url.Values{"key": {"api.enabled"}, "kind": {kindBool}, "value": {"false"}})
	e.core.set(func(f *fakeCore) {
		f.drafts.diverged = true
		f.drafts.invalid = []core.ConfigIssue{{Path: "api.listen", Msg: "is required"}}
	})
	r := e.get(pathDraft)
	e.has(r, "draft.diverged.title", "draft.diverged.review", "draft.errors", "draft.critical", "draft.row.critical", "draft.restart", "draft.cannot_apply")
	if strings.Contains(r.body, pathDraftApply) {
		t.Error("the page offers to apply a draft with problems")
	}
	if !strings.Contains(r.body, "api.listen: is required") {
		t.Error("the error of the check is not shown")
	}
	r = e.act(pathDraftReview, nil)
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathDraft+"?notice=reviewed" {
		t.Fatalf("review: %d %q", r.Code, r.Header().Get("Location"))
	}
	r = e.get(r.Header().Get("Location"))
	e.has(r, "draft.done.reviewed")
	e.hasNot(r, "draft.diverged.title")
}

// TestDraft_StepUp: applying and deleting ask for a fresh 2FA code; the
// page of the code signs a new challenge for the apply instead of
// sending the old one.
func TestDraft_StepUp(t *testing.T) {
	t.Parallel()
	e := draftEnv(t, true)
	e.act(pathDraftSave, url.Values{"key": {"ratelimit.ip.window"}, "kind": {kindText}, "value": {"5m"}})
	digest := e.core.drafts.digest()
	e.core.set(func(f *fakeCore) { f.stale = true })
	r := e.act(pathDraftApply, url.Values{"digest": {digest}, "challenge": {"challenge-old"}, "signature": {"signature-old"}})
	if r.Code != http.StatusOK {
		t.Fatalf("step-up page: %d", r.Code)
	}
	for _, want := range []string{`action="/settings/draft/apply" data-sign="apply" data-sign-digest="` + digest + `"`,
		`name="challenge" value=""`, `name="signature" value=""`, `name="digest" value="` + digest + `"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page of the code lacks %s", want)
		}
	}
	if strings.Contains(r.body, "challenge-old") || strings.Contains(r.body, "signature-old") {
		t.Error("the page of the code sends the old challenge")
	}
	r = e.act(pathDraftApply, url.Values{"digest": {digest}, "challenge": {"challenge-1"}, "signature": {testActionSignature}, "otp": {testCode}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathDraft+"?notice=applied" {
		t.Fatalf("apply after the code: %d %q", r.Code, r.Header().Get("Location"))
	}

	// Deleting asks for the code as well.
	e.act(pathDraftSave, url.Values{"key": {"ratelimit.ip.window"}, "kind": {kindText}, "value": {"2m"}})
	e.core.set(func(f *fakeCore) { f.stale = true })
	r = e.act(pathDraftDelete, nil)
	if r.Code != http.StatusOK || !strings.Contains(r.body, `name="otp"`) {
		t.Fatalf("delete without a code: %d", r.Code)
	}
	if len(e.core.drafts.values) != 1 {
		t.Error("the draft was deleted without a code")
	}
	r = e.act(pathDraftDelete, url.Values{"otp": {testCode}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathDraft+"?notice=deleted" || len(e.core.drafts.values) != 0 {
		t.Fatalf("delete: %d %q %v", r.Code, r.Header().Get("Location"), e.core.drafts.values)
	}
}

// TestDraft_ConfigPage: the page of the configuration leads to the page
// of every key the console can change, to the draft and to a key by its
// name; a value of the console returns to the value of the file.
func TestDraft_ConfigPage(t *testing.T) {
	t.Parallel()
	e := draftEnv(t, true)
	e.core.set(func(f *fakeCore) {
		f.permit.config.Keys[1].Origin, f.permit.config.Keys[1].Edit = core.OriginConsole, "server.trusted_proxies"
		f.permit.config.Keys[4].Edit = "profile.chat.honeytokens"
	})
	r := e.get(pathConfig)
	for _, want := range []string{`href="/settings/config/edit?key=server.trusted_proxies"`, `href="/settings/config/edit?key=profile.chat.honeytokens"`,
		`href="/settings/draft"`, `action="/settings/config/edit"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	if strings.Contains(r.body, "key=server.mode") {
		t.Error("a key the admin panel cannot change has a link")
	}
	r = e.act(pathConfigReset, url.Values{"key": {"server.trusted_proxies"}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathConfig+"?notice=reset" {
		t.Fatalf("reset: %d %q", r.Code, r.Header().Get("Location"))
	}
	if len(e.core.drafts.reset) != 1 {
		t.Errorf("reset: %v", e.core.drafts.reset)
	}
	e.has(e.get(pathConfig+"?notice=reset"), "draft.done.reset")
	// The return of a critical key goes into the draft.
	e.core.set(func(f *fakeCore) {
		k := f.drafts.keys["server.trusted_proxies"]
		k.Critical = true
		f.drafts.keys["server.trusted_proxies"] = k
	})
	r = e.act(pathConfigReset, url.Values{"key": {"server.trusted_proxies"}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathDraft+"?notice=return" || len(e.core.drafts.returned) != 1 || len(e.core.drafts.reset) != 1 {
		t.Fatalf("reset of a critical key: %d %q %v", r.Code, r.Header().Get("Location"), e.core.drafts.returned)
	}
	e.has(e.get(pathDraft+"?notice=return"), "draft.done.return")
}

// TestDraft_Roles: the pages of the draft belong to the role admin; a
// panel without the store says where the configuration is changed.
func TestDraft_Roles(t *testing.T) {
	t.Parallel()
	e := draftEnv(t, true)
	e.core.set(func(f *fakeCore) { f.role = core.RoleOperator })
	for _, p := range []string{pathDraft, editHref("ratelimit.ip.window")} {
		if r := e.get(p); r.Code != http.StatusForbidden {
			t.Errorf("GET %s as operator: %d", p, r.Code)
		}
	}
	if r := e.act(pathDraftSave, url.Values{"key": {"ratelimit.ip.window"}, "value": {"5m"}}); r.Code == http.StatusOK && strings.Contains(r.body, e.text("draft.edit.saved")) {
		t.Error("an operator saved a draft")
	}
	if len(e.core.drafts.values) != 0 {
		t.Error("the draft of an operator was kept")
	}

	e2 := draftEnv(t, true)
	e2.core.set(func(f *fakeCore) { f.noStore = true })
	e2.has(e2.get(pathDraft), "draft.edit.no_store")
	e2.has(e2.get(editHref("ratelimit.ip.window")), "draft.edit.no_store")
}

// TestDraft_Change: a draft with a key confirmed on the server is asked
// for on the server with the signature of the browser over its digest;
// without the permission any draft is. A pending request shows its code
// and the command, and no second form.
func TestDraft_Change(t *testing.T) {
	for _, tc := range []struct {
		name   string
		permit bool
		key    string
		kind   string
		value  string
	}{
		{name: "critical", permit: true, key: "api.enabled", kind: kindBool, value: "false"},
		{name: "summary", key: "ratelimit.ip.window", kind: kindText, value: "5m"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := draftEnv(t, true)
			e.act(pathDraftSave, url.Values{"key": {tc.key}, "kind": {tc.kind}, "value": {tc.value}})
			if !tc.permit {
				e.core.set(func(f *fakeCore) { f.permit.state = core.PermitNone })
			}
			digest := e.core.drafts.digest()
			r := e.get(pathDraft)
			for _, want := range []string{`action="/settings/draft/change" data-sign="change" data-sign-digest="` + digest + `"`, `name="digest" value="` + digest + `"`} {
				if !strings.Contains(r.body, want) {
					t.Errorf("the draft page lacks %s", want)
				}
			}
			e.has(r, "draft.change.title", "draft.change.text", "draft.change.ask")
			e.hasNot(r, "draft.cannot_apply")
			if strings.Contains(r.body, pathDraftApply) {
				t.Error("the page offers to apply the draft in the admin panel")
			}
			r = e.act(pathDraftChange, url.Values{"digest": {digest}, "challenge": {"challenge-1"}, "signature": {testActionSignature}})
			if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathDraft {
				t.Fatalf("ask: %d %q", r.Code, r.Header().Get("Location"))
			}
			r = e.get(pathDraft)
			e.has(r, "draft.change.pending_title", "draft.change.pending_text", "permit.pending.copy", "permit.pending.check")
			for _, want := range []string{"WXYZ-6789", "aldapctl request approve " + testChangeCode} {
				if !strings.Contains(r.body, want) {
					t.Errorf("the pending request lacks %s", want)
				}
			}
			if strings.Contains(r.body, pathDraftChange) {
				t.Error("the page offers a second request")
			}
			e.hasNot(r, "draft.cannot_apply")
			if len(e.core.drafts.values) != 1 {
				t.Error("asking changed the draft")
			}
		})
	}
}

// TestDraft_ChangeAnswered: the page says how the server answered; an
// answered request lets the draft be asked for again.
func TestDraft_ChangeAnswered(t *testing.T) {
	for _, tc := range []struct {
		state string
		key   string
		form  bool
	}{
		{state: core.ChangeApproved, key: "draft.change.approved"},
		{state: core.ChangeRejected, key: "draft.change.rejected", form: true},
		{state: core.ChangeInvalid, key: "draft.change.invalid", form: true},
	} {
		t.Run(tc.state, func(t *testing.T) {
			e := draftEnv(t, true)
			e.act(pathDraftSave, url.Values{"key": {"api.enabled"}, "kind": {kindBool}, "value": {"false"}})
			e.core.set(func(f *fakeCore) {
				f.drafts.change = &core.ChangeRequest{State: tc.state}
				if !tc.form {
					f.drafts.values = nil
				}
			})
			r := e.get(pathDraft)
			e.has(r, tc.key)
			e.hasNot(r, "draft.change.pending_title")
			if got := strings.Contains(r.body, pathDraftChange); got != tc.form {
				t.Errorf("the form to ask: %t, want %t", got, tc.form)
			}
			if !tc.form {
				e.has(r, "draft.empty")
			}
		})
	}
}

// TestDraft_ChangeRefused: the core refuses a request without the
// signature, for a draft that changed since the page, one whose keys
// changed in the file, an invalid one, one the file does not allow and
// one past the limit of requests; the page says why and keeps the draft.
func TestDraft_ChangeRefused(t *testing.T) {
	cases := []struct {
		name   string
		set    func(*fakeCore)
		form   func(digest string) url.Values
		notice string
	}{
		{name: "unsigned", form: func(d string) url.Values {
			return url.Values{"digest": {d}, "challenge": {"challenge-1"}, "signature": {"forged"}}
		}, notice: "unsigned"},
		{name: "changed", form: func(string) url.Values {
			return url.Values{"digest": {"digest-0"}, "challenge": {"challenge-1"}, "signature": {testActionSignature}}
		}, notice: "draft-changed"},
		{name: "diverged", set: func(f *fakeCore) { f.drafts.diverged = true }, notice: "diverged"},
		{name: "invalid", set: func(f *fakeCore) {
			f.drafts.invalid = []core.ConfigIssue{{Path: "api.listen", Msg: "is required"}}
		}, notice: "invalid"},
		{name: "read only", set: func(f *fakeCore) { f.drafts.readOnly = true }, notice: "read-only"},
		{name: "many", set: func(f *fakeCore) {
			f.fail = map[string]error{"draft-change": coreError(http.StatusTooManyRequests, "too_many_requests")}
		}, notice: "many"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := draftEnv(t, true)
			e.act(pathDraftSave, url.Values{"key": {"api.enabled"}, "kind": {kindBool}, "value": {"false"}})
			if tc.set != nil {
				e.core.set(tc.set)
			}
			digest := e.core.drafts.digest()
			form := url.Values{"digest": {digest}, "challenge": {"challenge-1"}, "signature": {testActionSignature}}
			if tc.form != nil {
				form = tc.form(digest)
			}
			r := e.act(pathDraftChange, form)
			if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathDraft+"?notice="+tc.notice {
				t.Fatalf("ask: %d %q", r.Code, r.Header().Get("Location"))
			}
			if e.core.drafts.change != nil || len(e.core.drafts.values) != 1 {
				t.Errorf("the request was made or the draft was lost: %v %v", e.core.drafts.change, e.core.drafts.values)
			}
			e.has(e.get(r.Header().Get("Location")), draftNotices[tc.notice])
		})
	}
	e := draftEnv(t, true)
	if r := e.act(pathDraftChange, url.Values{"challenge": {"challenge-1"}}); r.Code != http.StatusBadRequest {
		t.Errorf("a request without the digest: %d", r.Code)
	}
}
