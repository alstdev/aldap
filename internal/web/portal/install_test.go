package portal

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// installPages are pages of a person before and after the sign-in.
func installPages(e *env) map[string]resp {
	out := map[string]resp{"sign-in": e.get(pathSignIn), "link": e.get(pathLink), "not found": e.get("/no-such-page")}
	e.signIn()
	out["account"], out["password"] = e.get(pathHome), e.get(pathChange)
	return out
}

// TestInstall_Off is TESTING.md 437: without the setting nothing tells
// about an application, and the policy is the one of every other answer.
func TestInstall_Off(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for name, r := range installPages(e) {
		if strings.Contains(r.body, "manifest") || strings.Contains(r.body, "data-install") {
			t.Errorf("%s: the page tells about the application", name)
		}
		if got := r.Header().Get("Content-Security-Policy"); got != web.ContentSecurityPolicy {
			t.Errorf("%s: the policy is %q", name, got)
		}
	}
	if r := e.get(pathManifest); r.Code != http.StatusNotFound || r.body != "" {
		t.Errorf("the description: %d %q", r.Code, r.body)
	}
	// While the core does not answer there is no description either.
	e.setInfo(func(i *core.PortalInfo) { i.Install = true })
	e.core.failWith("info", coreError(http.StatusServiceUnavailable, "unavailable"))
	if r := e.get(pathManifest); r.Code != http.StatusNotFound || r.body != "" {
		t.Errorf("the description without the core: %d %q", r.Code, r.body)
	}
}

// TestInstall_On is TESTING.md 438: the description is served without a
// sign-in and holds only the name, the addresses, the look, the background
// and the icons; the policy gets one directive, and only the account page
// has the row.
func TestInstall_On(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.setInfo(func(i *core.PortalInfo) { i.Install = true })

	r := e.get(pathManifest)
	if r.Code != http.StatusOK || r.Header().Get("Content-Type") != "application/manifest+json" || r.Header().Get("Cache-Control") != "no-store" || len(r.Result().Cookies()) != 0 {
		t.Fatalf("the description: %d %v", r.Code, r.Header())
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(r.body), &got); err != nil {
		t.Fatal(err)
	}
	icon := func(name, sizes string) map[string]any {
		return map[string]any{"src": e.h.render.Asset(name), "sizes": sizes, "type": "image/png"}
	}
	maskable := icon("icon-maskable-512.png", "512x512")
	maskable["purpose"] = "maskable"
	want := map[string]any{"id": "/", "name": "Insigno", "short_name": "Insigno", "start_url": "/", "scope": "/", "display": "standalone", "background_color": "#ffffff",
		"icons": []any{icon("icon-192.png", "192x192"), icon("icon-512.png", "512x512"), maskable}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the description:\ngot  %v\nwant %v", got, want)
	}
	for _, i := range want["icons"].([]any) { //nolint:forcetypeassert // made above
		src := i.(map[string]any)["src"].(string) //nolint:forcetypeassert // made above
		if r := e.get(src); r.Code != http.StatusOK || r.Header().Get("Content-Type") != "image/png" {
			t.Errorf("%s: %d %s", src, r.Code, r.Header().Get("Content-Type"))
		}
	}

	script := string(e.script())
	for name, r := range installPages(e) {
		if strings.Count(r.body, `<link rel="manifest" href="/manifest.webmanifest">`) != 1 {
			t.Errorf("%s: no link to the description", name)
		}
		if got := r.Header().Get("Content-Security-Policy"); got != web.ContentSecurityPolicy+"; manifest-src 'self'" {
			t.Errorf("%s: the policy is %q", name, got)
		}
		if got := r.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s: Cache-Control is %q", name, got)
		}
		if got := strings.Contains(r.body, "data-install"); got != (name == "account") {
			t.Errorf("%s: the row of the installation: %v", name, got)
		}
		webtest.CheckNoInline(t, name, r.body)
	}
	if strings.Contains(script, "serviceWorker") {
		t.Error("the script registers a program of the browser")
	}
}

// TestScript_Install is the part of TESTING.md 439 that needs no real
// browser: the row waits until the installation is possible, the button
// asks the browser once per readiness, and the browser never asks on its
// own.
func TestScript_Install(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.setInfo(func(i *core.PortalInfo) { i.Install = true })
	script, signIn := e.script(), e.get(pathSignIn).body
	run := func(c webtest.ScriptCase) []any { return webtest.RunScript(t, script, []webtest.ScriptCase{c})[0] }
	e.signIn()
	page := e.get(pathHome).body
	const row, button, share = "[data-install]", "[data-install-now]", "[data-install-share]"
	state := []webtest.Step{{"get", row, "shown"}, {"get", button, "shown"}, {"get", share, "shown"}}
	ready, installed := webtest.Step{"window", "beforeinstallprompt"}, webtest.Step{"window", "appinstalled"}
	steps := func(groups ...[]webtest.Step) (out []webtest.Step) {
		for _, g := range groups {
			out = append(out, g...)
		}
		return out
	}

	same(t, run(webtest.ScriptCase{HTML: page, URL: pathHome, Steps: steps(state, []webtest.Step{ready}, state,
		[]webtest.Step{{"click", button}, {"prompts"}}, state, []webtest.Step{ready}, state, []webtest.Step{installed}, state)}),
		[]any{false, false, false, true, true, true, false, []any{1.0}, false, false, false, true, true, true, false, false, false, false, false})

	// The sign-in offers nothing and keeps the browser quiet.
	same(t, run(webtest.ScriptCase{HTML: signIn, URL: pathSignIn, Steps: []webtest.Step{ready, {"prompts"}, {"all", row, "shown"}}}), []any{true, []any{0.0}, []any{}})

	phone := map[string]any{"userAgent": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)", "platform": "iPhone", "maxTouchPoints": 5}
	tablet := map[string]any{"userAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)", "platform": "MacIntel", "maxTouchPoints": 5}
	mac := map[string]any{"userAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)", "platform": "MacIntel", "maxTouchPoints": 0}
	for name, tc := range map[string]struct {
		browser map[string]any
		display string
		want    []any
	}{
		"iPhone":             {phone, "browser", []any{true, false, true}},
		"iPad":               {tablet, "browser", []any{true, false, true}},
		"Mac":                {mac, "browser", []any{false, false, false}},
		"iPhone application": {phone, "standalone", []any{false, false, false}},
		"older iPhone application": {map[string]any{"userAgent": phone["userAgent"], "platform": "iPhone", "maxTouchPoints": 5, "standalone": true}, "",
			[]any{false, false, false}},
	} {
		if got := run(webtest.ScriptCase{HTML: page, URL: pathHome, Navigator: tc.browser, Display: tc.display, Steps: state}); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
	// In the window of the application a readiness changes nothing.
	same(t, run(webtest.ScriptCase{HTML: page, URL: pathHome, Display: "standalone", Steps: steps([]webtest.Step{ready}, state)}), []any{true, false, false, false})
}
