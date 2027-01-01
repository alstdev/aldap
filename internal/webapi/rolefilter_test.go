package webapi

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"aldap/internal/events"
)

// TestRoleViews_EveryCall: every call a role below admin makes names the
// fields of its answer, and no other call has such a list (SPEC §42.1).
func TestRoleViews_EveryCall(t *testing.T) {
	t.Parallel()
	open := map[string]bool{callLogin: true}
	for i := range routeTable {
		rt := &routeTable[i]
		if rt.App == AppAdmin && rt.Session && roleRank[rt.MinRole] < roleRank[admin] {
			open[callOf(rt)] = true
		}
	}
	for name := range open {
		if _, ok := roleViews[name]; !ok {
			t.Errorf("%s is open below the role admin without a list of fields", name)
		}
	}
	for name := range roleViews {
		if !open[name] {
			t.Errorf("%s has a list of fields and is not open below the role admin", name)
		}
	}
	calls := map[string]bool{}
	for i := range routeTable {
		calls[callOf(&routeTable[i])] = true
	}
	for name := range withoutPermit {
		if !calls[name] {
			t.Errorf("%s is no call", name)
		}
	}
}

// TestFields_Keep: only listed fields pass, however deep; a value with
// fields below it does not pass under a plain name.
func TestFields_Keep(t *testing.T) {
	t.Parallel()
	f := fieldsOf("a", "b.c", "b.d.e list.name map.*")
	for _, tc := range []struct{ name, in, want string }{
		{"plain", `{"a":1,"x":2}`, `{"a":1}`},
		{"below", `{"b":{"c":"1","d":{"e":true,"f":1},"g":2}}`, `{"b":{"c":"1","d":{"e":true}}}`},
		{"list", `{"list":[{"name":"n","secret":"s"},{"secret":"s"}]}`, `{"list":[{"name":"n"},{}]}`},
		{"map", `{"map":{"k":["v"],"m":{"n":1}}}`, `{"map":{"k":["v"]}}`},
		{"object under a plain name", `{"a":{"secret":1}}`, `{}`},
		{"objects under a plain name", `{"a":["v",{"secret":1}]}`, `{"a":["v"]}`},
		{"plain under a name with fields", `{"b":"text","list":["text"]}`, `{"list":[]}`},
		{"null", `{"a":null,"b":null,"x":null}`, `{"a":null,"b":null}`},
		{"list of objects", `[{"a":1,"x":1}]`, `[{"a":1}]`},
		{"no fields", `"text"`, `null`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var in, want any
			if err := json.Unmarshal([]byte(tc.in), &in); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(tc.want), &want); err != nil {
				t.Fatal(err)
			}
			got, _ := f.keep(in)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("got %v, want %v", got, want)
			}
		})
	}
}

// TestPersonRecord_Shown: the roles below admin see the events about
// people only, the weak points of people from the role operator, and
// nothing about the console or a technical login (SPEC §42.1).
func TestPersonRecord_Shown(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name             string
		rec              events.Record
		viewer, operator bool
	}{
		{"sign-in", events.Record{Event: events.BindOK}, true, true},
		{"sign-in to the user page", events.Record{Event: events.WebLoginOK, Data: map[string]any{"app": AppPortal}}, true, true},
		{"sign-in to the admin panel", events.Record{Event: events.WebLoginOK, Data: map[string]any{"app": AppAdmin}}, false, false},
		{"technical login", events.Record{Event: events.BindOK, Data: map[string]any{"bind_kind": "client"}}, false, false},
		{"no role in the admin panel", events.Record{Event: events.BindFail, Reason: ReasonConsoleRole}, false, false},
		{"password in the list", events.Record{Event: events.PasswordBreached}, false, true},
		{"change of the settings", events.Record{Event: events.ConfigChanged}, false, false},
		{"trap account", events.Record{Event: events.Honeytoken}, false, false},
		{"unknown type", events.Record{Event: "made_up"}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := (&Server{}).personEvent(false)(&tc.rec); got != tc.viewer {
				t.Errorf("viewer: %v, want %v", got, tc.viewer)
			}
			if got := (&Server{}).personEvent(true)(&tc.rec); got != tc.operator {
				t.Errorf("operator: %v, want %v", got, tc.operator)
			}
		})
	}
}

// TestRefusal_LowerRole: a refusal keeps its code and the field, a failure
// of the server names no cause.
func TestRefusal_LowerRole(t *testing.T) {
	t.Parallel()
	doc := func() any {
		return map[string]any{"error": "open /var/lib/aldap/file", "code": "internal", "field": "uid", "profiles": []any{"app"}}
	}
	got, _ := json.Marshal(refusal(doc(), http.StatusInternalServerError))
	if strings.Contains(string(got), "/var/lib") || !strings.Contains(string(got), `"code":"internal"`) {
		t.Errorf("a failure of the server: %s", got)
	}
	got, _ = json.Marshal(refusal(doc(), http.StatusBadRequest))
	if !strings.Contains(string(got), `"field":"uid"`) || strings.Contains(string(got), "profiles") {
		t.Errorf("a refusal: %s", got)
	}
}
