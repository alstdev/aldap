//go:build browser

package portal

// This file: the link to «Change password» with the name after # in a
// real browser (SPEC §31.10, TESTING.md 255). The test drives Chromium
// over the DevTools protocol on a pipe (--remote-debugging-pipe), with no
// library: one JSON message per command, ended by a zero byte. Run it
// with `make browser`; ALDAP_CHROMIUM names the browser when it is not
// on PATH as chromium, chromium-browser or google-chrome.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/web"
	"aldap/internal/web/webtest"
)

// browserTimeout bounds each wait for the browser.
const browserTimeout = 20 * time.Second

// chromiumPath finds the browser of the test.
func chromiumPath(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("ALDAP_CHROMIUM"); p != "" {
		return p
	}
	for _, name := range []string{"chromium", "chromium-browser", "google-chrome", "google-chrome-stable"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	t.Fatal("Chromium is needed: set ALDAP_CHROMIUM or put chromium on PATH")
	return ""
}

// requestLog keeps every request the server received: the address as
// sent and the Referer.
type requestLog struct {
	mu   sync.Mutex
	seen []string
}

func (l *requestLog) wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		l.seen = append(l.seen, r.Method+" "+r.RequestURI+" referer="+r.Referer())
		l.mu.Unlock()
		h.ServeHTTP(w, r)
	})
}

func (l *requestLog) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.seen...)
}

// browserSite serves the user page of the fake core over TLS at
// https://password.example.org:<port>; the browser resolves that name to
// the loopback address and trusts only the key of this server.
func browserSite(t *testing.T) (e *env, base string, log *requestLog, spki string) {
	t.Helper()
	e = newEnv(t)
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	cfg := testConfig()
	cfg.AllowedHosts, cfg.BaseURL = []string{testHost + ":" + port}, testOrigin+":"+port
	srv, err := web.NewServer(web.Options{Config: cfg, App: e.h, Fail: e.h.Fail})
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := webtest.Certificate(t, testHost)
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	log = &requestLog{}
	ts := httptest.NewUnstartedServer(log.wrap(srv.Handler()))
	ts.Listener.Close()
	ts.Listener = ln
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return e, cfg.BaseURL, log, base64.StdEncoding.EncodeToString(sum[:])
}

// browser is a page of Chromium driven over the DevTools protocol.
type browser struct {
	t       *testing.T
	in      *os.File
	out     *bufio.Reader
	id      int
	session string
	events  []string
	msgs    chan []byte
}

// startBrowser starts Chromium with an empty profile and opens one page.
func startBrowser(t *testing.T, spki string) *browser {
	t.Helper()
	cmdR, cmdW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"--headless", "--remote-debugging-pipe", "--user-data-dir=" + t.TempDir(),
		"--no-first-run", "--no-default-browser-check", "--disable-extensions", "--no-proxy-server",
		"--host-resolver-rules=MAP " + testHost + " 127.0.0.1",
		"--ignore-certificate-errors-spki-list=" + spki, "about:blank"}
	if os.Geteuid() == 0 {
		// Chromium refuses to start its sandbox as root (a container).
		args = append(args, "--no-sandbox")
	}
	cmd := exec.CommandContext(t.Context(), chromiumPath(t), args...)
	cmd.ExtraFiles = []*os.File{cmdR, outW} // descriptors 3 and 4
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = cmdR.Close()
	_ = outW.Close()
	b := &browser{t: t, in: cmdW, out: bufio.NewReader(outR), msgs: make(chan []byte, 256)}
	go func() {
		for {
			m, err := b.out.ReadBytes(0)
			if err != nil {
				close(b.msgs)
				return
			}
			b.msgs <- m[:len(m)-1]
		}
	}()
	t.Cleanup(func() {
		_ = cmdW.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("browser output:\n%s", stderr.String())
		}
	})
	var target struct {
		TargetID string `json:"targetId"`
	}
	b.call("", "Target.createTarget", map[string]any{"url": "about:blank"}, &target)
	var attached struct {
		SessionID string `json:"sessionId"`
	}
	b.call("", "Target.attachToTarget", map[string]any{"targetId": target.TargetID, "flatten": true}, &attached)
	b.session = attached.SessionID
	b.call(b.session, "Page.enable", nil, nil)
	b.call(b.session, "Runtime.enable", nil, nil)
	return b
}

// call sends one command and waits for its answer; events that arrive
// meanwhile are kept for wait.
func (b *browser) call(session, method string, params any, result any) {
	b.t.Helper()
	b.id++
	msg := map[string]any{"id": b.id, "method": method}
	if params != nil {
		msg["params"] = params
	}
	if session != "" {
		msg["sessionId"] = session
	}
	data, err := json.Marshal(msg)
	if err != nil {
		b.t.Fatal(err)
	}
	if _, err := b.in.Write(append(data, 0)); err != nil {
		b.t.Fatalf("%s: %v", method, err)
	}
	deadline := time.After(browserTimeout)
	for {
		select {
		case m, ok := <-b.msgs:
			if !ok {
				b.t.Fatalf("%s: the browser closed the pipe", method)
			}
			var answer struct {
				ID     int             `json:"id"`
				Method string          `json:"method"`
				Result json.RawMessage `json:"result"`
				Error  *struct {
					Message string `json:"message"`
				} `json:"error"`
			}
			if err := json.Unmarshal(m, &answer); err != nil {
				b.t.Fatalf("%s: %v", method, err)
			}
			if answer.Method != "" {
				b.events = append(b.events, answer.Method)
				continue
			}
			if answer.ID != b.id {
				continue
			}
			if answer.Error != nil {
				b.t.Fatalf("%s: %s", method, answer.Error.Message)
			}
			if result != nil {
				if err := json.Unmarshal(answer.Result, result); err != nil {
					b.t.Fatalf("%s: %v", method, err)
				}
			}
			return
		case <-deadline:
			b.t.Fatalf("%s: no answer from the browser", method)
		}
	}
}

// loaded waits until the page has loaded after an action, then gives the
// browser a moment for the script of the page.
func (b *browser) loaded(action func()) {
	b.t.Helper()
	b.events = nil
	action()
	deadline := time.After(browserTimeout)
	for {
		for _, ev := range b.events {
			if ev == "Page.loadEventFired" {
				b.eval("document.readyState")
				return
			}
		}
		select {
		case m, ok := <-b.msgs:
			if !ok {
				b.t.Fatal("the browser closed the pipe")
			}
			var ev struct {
				Method string `json:"method"`
			}
			if json.Unmarshal(m, &ev) == nil && ev.Method != "" {
				b.events = append(b.events, ev.Method)
			}
		case <-deadline:
			b.t.Fatal("the page did not load")
		}
	}
}

// open loads an address in the page as a new tab would: from an empty
// page, so that an address that differs only after # loads anew and runs
// the script.
func (b *browser) open(address string) {
	b.t.Helper()
	for _, to := range []string{"about:blank", address} {
		b.loaded(func() { b.call(b.session, "Page.navigate", map[string]any{"url": to}, nil) })
	}
}

// eval returns the value of an expression in the page as a string.
func (b *browser) eval(expr string) string {
	b.t.Helper()
	var r struct {
		Result struct {
			Value any `json:"value"`
		} `json:"result"`
		ExceptionDetails *struct {
			Text string `json:"text"`
		} `json:"exceptionDetails"`
	}
	b.call(b.session, "Runtime.evaluate", map[string]any{"expression": expr, "returnByValue": true}, &r)
	if r.ExceptionDetails != nil {
		b.t.Fatalf("%s: %s", expr, r.ExceptionDetails.Text)
	}
	return fmt.Sprint(r.Result.Value)
}

// field is the value of the field named name.
func (b *browser) field(name string) string {
	b.t.Helper()
	return b.eval(`(function(){var f=document.querySelector('[name="` + name + `"]');return f?f.value:'<none>'})()`)
}

// fill types a value into the field named name, as the browser reports
// typing.
func (b *browser) fill(name, value string) {
	b.t.Helper()
	v, err := json.Marshal(value)
	if err != nil {
		b.t.Fatal(err)
	}
	b.eval(`(function(){var f=document.querySelector('[name="` + name + `"]');f.value=` + string(v) + `;f.dispatchEvent(new Event('input',{bubbles:true}));return ''})()`)
}

// submit presses the button of the first form that has a field named
// name and waits for the next page.
func (b *browser) submit(name string) {
	b.t.Helper()
	b.loaded(func() {
		b.eval(`(function(){document.querySelector('[name="` + name + `"]').form.querySelector('button[type="submit"]').click();return ''})()`)
	})
}

// TestBrowser_LoginLink: the link to «Change password» with the name of
// the account after #login= in Chromium (TESTING.md 255).
func TestBrowser_LoginLink(t *testing.T) {
	e, base, log, spki := browserSite(t)
	e.set(func() { e.core.account.TOTP = true })
	b := startBrowser(t, spki)
	href := `location.href`

	// Without a session: the sign-in with the name in its field, the
	// address without what followed #; after the password and the code,
	// «Change password».
	b.open(base + "/password#login=" + url.PathEscape(testUser))
	if got := b.eval(href); got != base+"/sign-in?next=password" {
		t.Fatalf("address after the link: %q", got)
	}
	if got := b.field("username"); got != testUser {
		t.Fatalf("name field: %q", got)
	}
	if got := b.eval(`document.activeElement ? document.activeElement.name : ''`); got != "password" {
		t.Errorf("focus: %q, want the password field", got)
	}
	b.fill("password", testPassword)
	b.submit("password")
	if got := b.eval(href); got != base+"/sign-in/code?next=password" {
		t.Fatalf("after the password: %q", got)
	}
	b.fill("otp", testCode)
	b.submit("otp")
	if got := b.eval(href); got != base+"/password" {
		t.Fatalf("after the code: %q", got)
	}
	if got := b.eval(`document.querySelector('h1').textContent`); got != e.text("portal.change.title") {
		t.Errorf("page: %q", got)
	}
	if got := b.eval(`document.querySelector('[name="current"]').autocomplete + ' ' + document.querySelector('[name="new-password"]').autocomplete`); got != "current-password new-password" {
		t.Errorf("autocomplete of «Change password»: %q", got)
	}

	// A signed-in person: the page itself; the name leaves the address.
	b.open(base + "/password#login=" + url.PathEscape(testUser))
	if got := b.eval(href); got != base+"/password" {
		t.Errorf("signed in: %q", got)
	}
	// Sign out on the account page.
	b.open(base + "/")
	b.loaded(func() {
		b.eval(`(function(){document.querySelector('form[action="/sign-out"] button').click();return ''})()`)
	})

	// The name in other forms the sign-in accepts, encoded for the
	// address; markup stays text; nothing but the name is taken.
	for _, c := range []struct{ hash, name string }{
		{"login=" + url.QueryEscape("j.smith@example.org"), "j.smith@example.org"},
		{"login=" + url.QueryEscape(`EXAMPLE\j.smith`), `EXAMPLE\j.smith`},
		{"login=%D0%BE.%D0%BA%D0%BE%D0%B2%D0%B0%D0%BB%D1%8C", "о.коваль"},
		{"login=" + url.PathEscape(`<img src=x id=injected>`), `<img src=x id=injected>`},
		{"password=S3CR3T-from-link&login=" + testUser + "&otp=123456&code=123456", testUser},
		{"login=" + strings.Repeat("a", 257), ""},
		{"login=a%0Ab", ""},
		{"login=a%00b", ""},
	} {
		b.open(base + "/password#" + c.hash)
		if got := b.field("username"); got != c.name {
			t.Errorf("%q: name field %q, want %q", c.hash, got, c.name)
		}
		if got := b.field("password"); got != "" {
			t.Errorf("%q: the password field was filled", c.hash)
		}
		if got := b.eval(href); got != base+"/sign-in?next=password" {
			t.Errorf("%q: address %q", c.hash, got)
		}
		if got := b.eval(`String(document.getElementById('injected') !== null)`); got != "false" {
			t.Errorf("%q: markup of the name became an element", c.hash)
		}
	}
	if got := b.eval(`document.querySelector('[name="username"]').autocomplete + ' ' + document.querySelector('[name="password"]').autocomplete`); got != "username current-password" {
		t.Errorf("autocomplete of the sign-in: %q", got)
	}

	// The password link page takes no name.
	b.open(base + "/set-password#login=" + testUser)
	if got := b.field("username"); got != "" {
		t.Errorf("password link page: name field %q", got)
	}

	// Without scripts the field stays empty and the name is typed.
	b.call(b.session, "Emulation.setScriptExecutionDisabled", map[string]any{"value": true}, nil)
	b.open(base + "/password#login=" + testUser)
	if got := b.field("username"); got != "" {
		t.Errorf("without scripts: name field %q", got)
	}
	b.call(b.session, "Emulation.setScriptExecutionDisabled", map[string]any{"value": false}, nil)

	// What followed # never reached the server: neither in an address
	// nor in a Referer.
	for _, r := range log.all() {
		if strings.Contains(r, "login") || strings.Contains(r, "j.smith") || strings.Contains(r, "S3CR3T") || strings.Contains(r, "%D0%BE") {
			t.Errorf("the server saw the link: %s", r)
		}
	}
	if len(log.all()) == 0 {
		t.Fatal("the server saw no request")
	}
}
