//go:build browser

package webtest

// This file: what a page of either role may do in a real browser, and what
// a page of another site may do with it (SPEC §49.3; TESTING 653, 654).

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// complaints are the warnings and errors among what the console says, but
// for the status of an answer: a page of a refusal has one of those.
func complaints(said []string) []string {
	var out []string
	for _, line := range said {
		level, _, _ := strings.Cut(line, ":")
		if level != "verbose" && level != "info" && !strings.HasPrefix(line, "error: Failed to load resource: the server responded with a status of ") {
			out = append(out, line)
		}
	}
	return out
}

// CheckSilent opens every page of routes in the browser and fails the test
// when its console has a warning or an error about one. An address of skip
// is no page: the script of a page asks for it. It returns the number of
// the pages.
func CheckSilent(t *testing.T, b *Browser, base string, routes []Route, skip ...string) int {
	t.Helper()
	n := 0
	for _, route := range routes {
		if route.Method != http.MethodGet || slices.Contains(skip, route.Path) {
			continue
		}
		n++
		b.Open(base + route.Path)
		for _, line := range complaints(b.Said()) {
			t.Errorf("%s: the console of the browser: %s", route.Path, line)
		}
	}
	return n
}

// Complaints returns the warnings and errors of the console since the last
// look at it.
func (b *Browser) Complaints() []string {
	b.t.Helper()
	return complaints(b.Said())
}

// askFunctions asks the page that is open for the functions of names and
// tells the answers by name.
const askFunctions = `(async function (names) {
  var out = {};
  async function ask(name, f) { if (names.indexOf(name) < 0) { return; } try { await f(); out[name] = 'served'; } catch (e) { out[name] = e.name + ': ' + e.message; } }
  await ask('camera', function () { return navigator.mediaDevices.getUserMedia({ video: true }); });
  await ask('microphone', function () { return navigator.mediaDevices.getUserMedia({ audio: true }); });
  await ask('geolocation', function () { return new Promise(function (ok, no) {
    navigator.geolocation.getCurrentPosition(ok, function (e) { no({ name: 'code ' + e.code, message: e.message }); }); }); });
  await ask('payment', function () { new PaymentRequest([{ supportedMethods: 'https://pay.example.org' }], { total: { label: 'x', amount: { currency: 'EUR', value: '1' } } }); });
  await ask('midi', function () { return navigator.requestMIDIAccess(); });
  await ask('usb', function () { return navigator.usb.getDevices(); });
  await ask('serial', function () { return navigator.serial.getPorts(); });
  await ask('hid', function () { return navigator.hid.getDevices(); });
  await ask('display-capture', function () { return navigator.mediaDevices.getDisplayMedia({ video: true }); });
  return JSON.stringify(out);
})`

// policyNames are the functions of the header.
func policyNames() []string {
	var names []string
	for part := range strings.SplitSeq(forbidden["Permissions-Policy"], ", ") {
		names = append(names, strings.TrimSuffix(part, "=()"))
	}
	return names
}

// functions asks the page at origin for the functions of names, with every
// permission a person can give it, and returns the answers and what the
// console says.
func functions(t *testing.T, b *Browser, origin string, names ...string) (answers map[string]string, said string) {
	t.Helper()
	b.Call("", "Browser.grantPermissions", map[string]any{"origin": origin, "permissions": []string{"geolocation", "videoCapture", "audioCapture", "midi"}}, nil)
	b.Call(b.session, "Emulation.setGeolocationOverride", map[string]any{"latitude": 1, "longitude": 2, "accuracy": 1}, nil)
	b.Said()
	list, err := json.Marshal(names)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(b.Eval(askFunctions+`(`+string(list)+`)`)), &answers); err != nil {
		t.Fatal(err)
	}
	return answers, strings.ToLower(strings.Join(b.Said(), "\n"))
}

// CheckFunctions fails the test unless the browser knows every function the
// header names and refuses it to the page that is open, for the reason of
// the header, although a person allowed it.
func CheckFunctions(t *testing.T, b *Browser, origin string) {
	t.Helper()
	answers, said := functions(t, b, origin, policyNames()...)
	for _, name := range policyNames() {
		known := b.Eval(`String(document.featurePolicy.features().indexOf('` + name + `') >= 0 && !document.featurePolicy.allowsFeature('` + name + `'))`)
		if known != "true" {
			t.Errorf("%s: the browser does not know the function or allows it", name)
		}
		// The browser names the policy in the answer, or in its console: a
		// camera that is absent is no proof.
		refused := strings.Contains(answers[name], "permissions policy") || strings.Contains(said, "permissions policy violation: "+name+" ")
		if name == "payment" {
			refused = strings.HasPrefix(answers[name], "SecurityError: ")
		}
		if !refused {
			t.Errorf("%s is not refused by the policy: %q\n%s", name, answers[name], said)
		}
	}
}

// Foreign is a site of another origin, with an address below the domain of
// the pages under test and one elsewhere.
type Foreign struct {
	port string
	// SPKI is the key of the site for StartBrowser.
	SPKI string
}

// foreignHosts are the two names: the first shares the domain with the
// pages, so only «same-origin» keeps it out, the second does not.
var foreignHosts = []string{"evil.example.org", "evil.example.net"}

// ServeForeign serves the site. It has copies of the files without the
// headers of the pages, so what is refused there is refused by them.
func ServeForeign(t *testing.T, style, script, image []byte) *Foreign {
	t.Helper()
	ln, port := Listen(t)
	mux := http.NewServeMux()
	answer := func(kind string, body []byte) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", kind)
			if r.URL.Path == "/planted" {
				w.Header().Set("Permissions-Policy", "camera=(), bluetooth=()")
			}
			if _, err := w.Write(body); err != nil {
				return // the browser went away
			}
		}
	}
	page := answer("text/html; charset=utf-8", []byte("<!DOCTYPE html><title>foreign</title><link rel=\"icon\" href=\"data:,\"><p>foreign</p>"))
	mux.HandleFunc("GET /{$}", page)
	mux.HandleFunc("GET /planted", page)
	mux.HandleFunc("GET /copy/style", answer("text/css; charset=utf-8", style))
	mux.HandleFunc("GET /copy/script", answer("text/javascript; charset=utf-8", script))
	mux.HandleFunc("GET /copy/image", answer("image/svg+xml", image))
	return &Foreign{port: port, SPKI: ServeTLS(t, ln, foreignHosts[0], mux)}
}

// loadFrom adds an element of a kind with an address to the page, or asks
// for it with a script, and tells what came of it.
const loadFrom = `(function (kind, address) {
  if (kind === 'fetch' || kind === 'read') {
    return fetch(address, { mode: kind === 'read' ? 'cors' : 'no-cors', credentials: 'include' }).then(function () { return 'loaded'; }, function () { return 'refused'; });
  }
  return new Promise(function (resolve) {
    var e = document.createElement(kind);
    e.onload = function () { resolve('loaded'); };
    e.onerror = function () { resolve('refused'); };
    if (kind === 'link') { e.rel = 'stylesheet'; e.href = address; } else { e.src = address; }
    document.body.appendChild(e);
  });
})`

// CheckForeign fails the test when a page of another site loads one of the
// files, reads an answer or shows a page of base in a frame.
func (f *Foreign) CheckForeign(t *testing.T, b *Browser, base, style, script, image, page string) {
	t.Helper()
	load := func(kind, address string) string {
		t.Helper()
		return b.Eval(loadFrom + `('` + kind + `','` + address + `')`)
	}
	framed := func(address string) bool {
		t.Helper()
		b.Said()
		load("iframe", address)
		return !strings.Contains(strings.Join(b.Said(), "\n"), "frame-ancestors 'none'")
	}
	for i, host := range foreignHosts {
		site, other := "https://"+host+":"+f.port, "https://"+foreignHosts[1-i]+":"+f.port
		b.Open(site + "/")
		for _, c := range []struct{ kind, address, copied string }{
			{"link", style, "/copy/style"}, {"script", script, "/copy/script"}, {"img", image, "/copy/image"},
			{"fetch", style, "/copy/style"}, {"fetch", page, "/"},
		} {
			if got := load(c.kind, base+c.address); got != "refused" {
				t.Errorf("%s: %s %s: %s", host, c.kind, c.address, got)
			}
			if got := load(c.kind, other+c.copied); got != "loaded" {
				t.Errorf("%s: %s without the headers of the pages: %s: the check proves nothing", host, c.kind, got)
			}
		}
		for _, address := range []string{style, page} {
			if got := load("read", base+address); got != "refused" {
				t.Errorf("%s: reads %s: %s", host, address, got)
			}
		}
		if framed(base + page) {
			t.Errorf("%s: %s is shown in a frame", host, page)
		}
		if !framed(other + "/") {
			t.Errorf("%s: a page without the headers is not framed: the check proves nothing", host)
		}
	}

	// The same browser serves the functions to a page without the header
	// (the others wait for a person or a device), and it does say when it does
	// not know a name.
	site := "https://" + foreignHosts[0] + ":" + f.port
	b.Open(site + "/")
	answers, said := functions(t, b, site, "geolocation", "usb", "serial", "hid")
	if answers["geolocation"] != "served" || answers["usb"] != "served" || answers["serial"] != "served" || answers["hid"] != "served" || strings.Contains(said, "permissions policy violation") {
		t.Errorf("a page without the header: %v\n%s", answers, said)
	}
	b.Open(site + "/planted")
	if said := strings.Join(b.Said(), "\n"); !strings.Contains(said, "Unrecognized feature: 'bluetooth'") {
		t.Errorf("the admin panel does not report an unknown name: %q", said)
	}
}
