//go:build browser

package webtest

// This file: a real browser for the tests of the web containers. The
// tests drive Chromium over the DevTools protocol on a pipe
// (--remote-debugging-pipe), with no library: one JSON message per
// command, ended by a zero byte. Run them with `make browser`;
// ALDAP_CHROMIUM names the browser when it is not on PATH as chromium,
// chromium-browser or google-chrome.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"testing"
	"time"
)

// BrowserTimeout bounds each wait for the browser.
const BrowserTimeout = 20 * time.Second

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

// RequestLog keeps every request a server received: the method, the
// address as sent and the Referer.
type RequestLog struct {
	mu   sync.Mutex
	seen []string
}

// Wrap logs the requests h serves.
func (l *RequestLog) Wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		l.seen = append(l.seen, r.Method+" "+r.RequestURI+" referer="+r.Referer())
		l.mu.Unlock()
		h.ServeHTTP(w, r)
	})
}

// All returns the requests seen so far.
func (l *RequestLog) All() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.seen...)
}

// Listen opens a loopback port for a site of the test and returns it
// with its number.
func Listen(t *testing.T) (net.Listener, string) {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("listener address %v is not TCP", ln.Addr())
	}
	return ln, strconv.Itoa(addr.Port)
}

// ServeTLS serves h on ln over TLS with a certificate for host and
// returns the SHA-256 of its public key in base64: the browser trusts
// that key only.
func ServeTLS(t *testing.T, ln net.Listener, host string, h http.Handler) string {
	t.Helper()
	certFile, keyFile := Certificate(t, host)
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	ts := httptest.NewUnstartedServer(h)
	if err := ts.Listener.Close(); err != nil {
		t.Fatal(err)
	}
	ts.Listener = ln
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return base64.StdEncoding.EncodeToString(sum[:])
}

// Browser is a page of Chromium driven over the DevTools protocol.
type Browser struct {
	t   *testing.T
	in  *os.File
	out *bufio.Reader
	// id is the number of the last command, shared by the pages of one
	// browser.
	id      *int
	session string
	// context is the browser context of the page; empty is the default.
	context string
	events  []string
	// said is what the console of the browser says about the page.
	said []string
	msgs chan []byte
}

// StartBrowser starts Chromium with an empty profile and opens one page.
// The browser resolves host to the loopback address and trusts only the
// key spki.
func StartBrowser(t *testing.T, host, spki string) *Browser {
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
		"--host-resolver-rules=MAP " + host + " 127.0.0.1",
		"--ignore-certificate-errors-spki-list=" + spki, "about:blank"}
	if os.Geteuid() == 0 {
		// Chromium refuses to start its sandbox as root (a container).
		args = append(args, "--no-sandbox")
	}
	cmd := exec.CommandContext(t.Context(), chromiumPath(t), args...) //nolint:gosec // G204: the program named by ALDAP_CHROMIUM of the person who runs make browser; fixed arguments.
	// Descriptors 3 and 4 of the browser.
	cmd.ExtraFiles = []*os.File{cmdR, outW}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	for _, f := range []*os.File{cmdR, outW} {
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	b := &Browser{t: t, in: cmdW, out: bufio.NewReader(outR), id: new(int), msgs: make(chan []byte, 256)}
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
		if err := cmdW.Close(); err != nil {
			t.Logf("browser input: %v", err)
		}
		if err := cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			t.Logf("browser not stopped: %v", err)
		}
		// Wait reports the kill above; only a failed test shows it.
		if err := cmd.Wait(); err != nil && t.Failed() {
			t.Logf("browser: %v", err)
		}
		if t.Failed() {
			t.Logf("browser output:\n%s", stderr.String())
		}
	})
	b.session = b.newPage("")
	return b
}

// newPage opens a page in the browser context (empty: the default one)
// and returns the session of the protocol that drives it.
func (b *Browser) newPage(context string) string {
	b.t.Helper()
	var target struct {
		TargetID string `json:"targetId"`
	}
	params := map[string]any{"url": "about:blank"}
	if context != "" {
		params["browserContextId"] = context
	}
	b.Call("", "Target.createTarget", params, &target)
	var attached struct {
		SessionID string `json:"sessionId"`
	}
	b.Call("", "Target.attachToTarget", map[string]any{"targetId": target.TargetID, "flatten": true}, &attached)
	b.Call(attached.SessionID, "Page.enable", nil, nil)
	b.Call(attached.SessionID, "Runtime.enable", nil, nil)
	b.Call(attached.SessionID, "Log.enable", nil, nil)
	return attached.SessionID
}

// Other returns a page of the same browser in a context of its own, as
// another profile: no cookies, no storage of the first one.
func (b *Browser) Other() *Browser {
	b.t.Helper()
	var ctx struct {
		BrowserContextID string `json:"browserContextId"`
	}
	b.Call("", "Target.createBrowserContext", map[string]any{"disposeOnDetach": true}, &ctx)
	o := &Browser{t: b.t, in: b.in, out: b.out, id: b.id, msgs: b.msgs, context: ctx.BrowserContextID}
	o.session = o.newPage(ctx.BrowserContextID)
	return o
}

// Cookie is a cookie of the browser.
type Cookie struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Domain   string `json:"domain"`
	Path     string `json:"path"`
	Secure   bool   `json:"secure"`
	HTTPOnly bool   `json:"httpOnly"`
	SameSite string `json:"sameSite,omitempty"`
}

// Cookies returns the cookies of the context of the page.
func (b *Browser) Cookies() []Cookie {
	b.t.Helper()
	var r struct {
		Cookies []Cookie `json:"cookies"`
	}
	params := map[string]any{}
	if b.context != "" {
		params["browserContextId"] = b.context
	}
	b.Call("", "Storage.getCookies", params, &r)
	return r.Cookies
}

// SetCookies puts cookies of the site at origin into the context of the
// page, as if they were carried over from another browser. A cookie is
// set for the host of origin only, as a __Host- cookie must be.
func (b *Browser) SetCookies(origin string, cookies []Cookie) {
	b.t.Helper()
	params := make([]map[string]any, 0, len(cookies))
	for _, c := range cookies {
		p := map[string]any{"name": c.Name, "value": c.Value, "url": origin + c.Path, "path": c.Path, "secure": c.Secure, "httpOnly": c.HTTPOnly}
		if c.SameSite != "" {
			p["sameSite"] = c.SameSite
		}
		params = append(params, p)
	}
	args := map[string]any{"cookies": params}
	if b.context != "" {
		args["browserContextId"] = b.context
	}
	b.Call("", "Storage.setCookies", args, nil)
}

// Session is the session of the protocol that drives the page.
func (b *Browser) Session() string { return b.session }

// Call sends one command and waits for its answer; events that arrive
// meanwhile are kept for Loaded. An empty session sends it to the
// browser itself.
func (b *Browser) Call(session, method string, params any, result any) {
	b.t.Helper()
	*b.id++
	id := *b.id
	msg := map[string]any{"id": id, "method": method}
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
	deadline := time.After(BrowserTimeout)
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
				b.event(m)
				continue
			}
			if answer.ID != id {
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

// event keeps an event of the page: its name for Loaded, and what the
// console of the browser says for Said.
func (b *Browser) event(m []byte) {
	var ev struct {
		Method    string `json:"method"`
		SessionID string `json:"sessionId"`
		Params    struct {
			Type  string `json:"type"`
			Entry struct {
				Level string `json:"level"`
				Text  string `json:"text"`
			} `json:"entry"`
			Args             []json.RawMessage `json:"args"`
			ExceptionDetails json.RawMessage   `json:"exceptionDetails"`
		} `json:"params"`
	}
	if json.Unmarshal(m, &ev) != nil || ev.Method == "" || (ev.SessionID != b.session && ev.SessionID != "") {
		return
	}
	b.events = append(b.events, ev.Method)
	switch ev.Method {
	case "Log.entryAdded":
		b.said = append(b.said, ev.Params.Entry.Level+": "+ev.Params.Entry.Text)
	case "Runtime.consoleAPICalled":
		b.said = append(b.said, fmt.Sprintf("%s: %s", ev.Params.Type, ev.Params.Args))
	case "Runtime.exceptionThrown":
		b.said = append(b.said, "exception: "+string(ev.Params.ExceptionDetails))
	}
}

// Said returns what the console of the browser has said about the page
// since the last call: its own warnings and errors, and those of the script.
func (b *Browser) Said() []string {
	b.t.Helper()
	// What the browser said before this answer has arrived.
	b.Eval("''")
	said := b.said
	b.said = nil
	return said
}

// Loaded waits until the page has loaded after an action, then gives the
// browser a moment for the script of the page.
func (b *Browser) Loaded(action func()) {
	b.t.Helper()
	b.events = nil
	action()
	deadline := time.After(BrowserTimeout)
	for {
		for _, ev := range b.events {
			if ev == "Page.loadEventFired" {
				b.Eval("document.readyState")
				return
			}
		}
		select {
		case m, ok := <-b.msgs:
			if !ok {
				b.t.Fatal("the browser closed the pipe")
			}
			b.event(m)
		case <-deadline:
			b.t.Fatal("the page did not load")
		}
	}
}

// Open loads an address in the page as a new tab would: from an empty
// page, so that an address that differs only after # loads anew and runs
// the script.
func (b *Browser) Open(address string) {
	b.t.Helper()
	for _, to := range []string{"about:blank", address} {
		b.Loaded(func() { b.Call(b.session, "Page.navigate", map[string]any{"url": to}, nil) })
	}
}

// Eval returns the value of an expression in the page as a string; a
// promise is awaited.
func (b *Browser) Eval(expr string) string {
	b.t.Helper()
	var r struct {
		Result struct {
			Value any `json:"value"`
		} `json:"result"`
		ExceptionDetails *struct {
			Text      string `json:"text"`
			Exception *struct {
				Description string `json:"description"`
			} `json:"exception"`
		} `json:"exceptionDetails"`
	}
	b.Call(b.session, "Runtime.evaluate", map[string]any{"expression": expr, "returnByValue": true, "awaitPromise": true}, &r)
	if r.ExceptionDetails != nil {
		text := r.ExceptionDetails.Text
		if r.ExceptionDetails.Exception != nil {
			text += " " + r.ExceptionDetails.Exception.Description
		}
		b.t.Fatalf("%s: %s", expr, text)
	}
	return fmt.Sprint(r.Result.Value)
}

// Field is the value of the field named name.
func (b *Browser) Field(name string) string {
	b.t.Helper()
	return b.Eval(`(function(){var f=document.querySelector('[name="` + name + `"]');return f?f.value:'<none>'})()`)
}

// Fill types a value into the field named name, as the browser reports
// typing.
func (b *Browser) Fill(name, value string) {
	b.t.Helper()
	v, err := json.Marshal(value)
	if err != nil {
		b.t.Fatal(err)
	}
	b.Eval(`(function(){var f=document.querySelector('[name="` + name + `"]');f.value=` + string(v) + `;f.dispatchEvent(new Event('input',{bubbles:true}));return ''})()`)
}

// Submit presses the button of the first form that has a field named
// name and waits for the next page.
func (b *Browser) Submit(name string) {
	b.t.Helper()
	b.Loaded(func() {
		b.Eval(`(function(){document.querySelector('[name="` + name + `"]').form.querySelector('button[type="submit"]').click();return ''})()`)
	})
}

// Scripts turns the scripts of the page on or off.
func (b *Browser) Scripts(on bool) {
	b.t.Helper()
	b.Call(b.session, "Emulation.setScriptExecutionDisabled", map[string]any{"value": !on}, nil)
}

// Wait waits until the expression in the page is "true".
func (b *Browser) Wait(what, expr string) {
	b.t.Helper()
	deadline := time.Now().Add(BrowserTimeout)
	for b.Eval(expr) != "true" {
		if time.Now().After(deadline) {
			b.t.Fatalf("%s: not in time", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
