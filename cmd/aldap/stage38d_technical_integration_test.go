//go:build integration

package main

// Stage 38d: the technical login of an application (SPEC §43.7) on a
// running core.

import (
	"fmt"
	"net"
	"net/http"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/ratelimit"
	"aldap/internal/webapi"
)

// longClientPassword has 20 characters or more, unlike clientPassword.
const longClientPassword = "S3CR3T-client-7f3a-of-the-application"

// bobOwnPass is an Insigno password of bob.brown.
const bobOwnPass = "Quiet-River-Lantern-42"

// fast keeps the delays of refused binds and the rate of binds out of the
// tests.
const fast = atOnce + "[ratelimit.ip]\nbind_rps = 1000\nbind_burst = 1000\n"

// clientFrom binds as the technical login of the application from an
// address of this machine.
func (r *running) clientFrom(t *testing.T, local, password string) error {
	t.Helper()
	c, err := ldap.DialURL("ldaps://"+r.ldapsAddr, ldap.DialWithDialer(&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(local)}}), ldap.DialWithTLSConfig(r.tlsConfig(t)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	return c.Bind(tClientDN, password)
}

// TestStage38d_TechnicalElsewhere is TESTING.md 476: wrong passwords for the
// name of a technical login in another application, on the user page and in
// the console, however many, keep the application signing in; the answers are
// those to an unknown name.
func TestStage38d_TechnicalElsewhere(t *testing.T) {
	p := &pageRun{panelRun: startPanelGroups(t, "vault", pageGroups, pageClient(t)+fast, "")}
	const stranger = "cn=nobody,ou=services,dc=aldap"
	answers := map[string][]string{}
	for _, name := range []string{tClientDN, stranger} {
		for i := range moreThanTheLimit {
			pw := fmt.Sprintf("Guess-%d-for-this-name", i)
			status, page, _ := p.pageLogin(t, name, pw)
			answers[name] = append(answers[name], fmt.Sprint("page ", status, page))
			cs, console := p.call(t, http.MethodPost, "/v1/web/admin/login", webCall{
				body: webapi.LoginRequest{Kind: webapi.KindDirectory, Username: name, Password: pw, Code: "123456", Key: consoleKey.text}})
			answers[name] = append(answers[name], fmt.Sprint("console ", cs, string(console)))
			err := p.r.plainBind(t, name, pw)
			answers[name] = append(answers[name], fmt.Sprint("application ", ldapCode(err)))
			if name == tClientDN {
				if err := p.r.clientFrom(t, "127.0.0.1", clientPassword); err != nil {
					t.Fatalf("after %d wrong passwords elsewhere the application cannot sign in: %v", i+1, err)
				}
			}
		}
	}
	for i, got := range answers[tClientDN] {
		if want := answers[stranger][i]; got != want {
			t.Fatalf("answer %d: %q, to an unknown name %q", i, got, want)
		}
	}
	if evs := p.events(events.Lock, func(e events.Record) bool { return e.Data["target"] == ratelimit.TargetIP }); len(evs) != 0 {
		t.Errorf("addresses closed: %+v", evs)
	}
}

// TestStage38d_TechnicalKnownAddress is TESTING.md 477 and 478: after one
// right sign-in a hundred wrong passwords from that address are refused and
// close nothing, people sign in through the application, there is one alert;
// the address stays known over a restart, and a new password forgets it.
// Another address is closed all the same.
func TestStage38d_TechnicalKnownAddress(t *testing.T) {
	r, _ := startLocal(t, fast, "")
	same := func(s string) string { return s }
	t.Setenv("ALDAP_TEST_CLIENT_PW", longClientPassword)
	r.reloadWith(t, same)
	ctl := r.controller()
	waitFor(t, func() bool { return copySynced(ctl, "app") })
	r.setOwnPassword(t, "bob.brown", bobOwnPass)
	limit := r.d.cfg.Ratelimit.Account.MaxFailures

	if err := r.clientFrom(t, "127.0.0.1", longClientPassword); err != nil {
		t.Fatal(err)
	}
	guess := 0
	wrong := func(r *running, local string, n int) {
		t.Helper()
		for i := range n {
			guess++ // the negative cache answers a repeated one
			if err := r.clientFrom(t, local, fmt.Sprintf("Guess-%d-of-twenty-characters", guess)); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
				t.Fatalf("wrong password %d from %s: %v", i, local, err)
			}
		}
	}
	wrong(r, "127.0.0.1", 100)
	if err := r.clientFrom(t, "127.0.0.1", longClientPassword); err != nil {
		t.Errorf("the application is closed: %v", err)
	}
	if err := r.userBind(t, "bob.brown", bobOwnPass); err != nil {
		t.Errorf("people cannot sign in through the application: %v", err)
	}
	if locks := r.d.state.limiter.Locks(); len(locks) != 0 {
		t.Errorf("locks: %+v", locks)
	}
	var found []api.Alert
	for _, a := range ctl.Alerts() {
		if a.Cause == api.AlertTechnical {
			found = append(found, a)
		}
	}
	if len(found) != 1 || found[0].Object != "app" || found[0].Address != "127.0.0.1" || found[0].Failures != 100 {
		t.Errorf("alerts: %+v", found)
	}
	p := &panelRun{r: r}
	eventually(t, "the event of the wrong passwords", func() bool { return len(p.events(events.TechnicalLoginFailed, nil)) > 0 })
	if evs := p.events(events.TechnicalLoginFailed, nil); len(evs) != 1 || evs[0].Data["count"] != float64(limit) || evs[0].ClientIP != "127.0.0.1" {
		t.Errorf("events: %+v", evs)
	}
	schematest.Check(t, p.events(events.TechnicalLoginFailed, nil)...)

	// An address the login never signed in from.
	wrong(r, "127.0.0.2", limit)
	if err := r.clientFrom(t, "127.0.0.2", longClientPassword); err == nil {
		t.Error("another address stays open")
	}
	if err := r.clientFrom(t, "127.0.0.1", longClientPassword); err != nil {
		t.Errorf("the application is closed with another address: %v", err)
	}

	r.d.stop()
	r.d.state.close()
	r2 := restart(t, r)
	waitFor(t, func() bool { return !r2.d.state.vault.Locked() && r2.d.state.tech.known("app", "127.0.0.1") })
	wrong(r2, "127.0.0.1", 2*limit)
	if err := r2.clientFrom(t, "127.0.0.1", longClientPassword); err != nil {
		t.Errorf("after a restart the address is not known: %v", err)
	}
	t.Setenv("ALDAP_TEST_CLIENT_PW", longClientPassword+"-new")
	r2.reloadWith(t, same)
	wrong(r2, "127.0.0.1", limit)
	if err := r2.clientFrom(t, "127.0.0.1", longClientPassword+"-new"); err == nil {
		t.Error("the address stays known after a change of the password")
	}
}

// TestStage38d_TechnicalShortPassword is TESTING.md 478: with a password
// shorter than 20 characters the address is closed, known or not; another
// address of the application works on.
func TestStage38d_TechnicalShortPassword(t *testing.T) {
	r := startDaemon(t, fast)
	for _, local := range []string{"127.0.0.1", "127.0.0.2"} {
		if err := r.clientFrom(t, local, clientPassword); err != nil {
			t.Fatal(err)
		}
	}
	for i := range config.Default().Ratelimit.Account.MaxFailures {
		if err := r.clientFrom(t, "127.0.0.2", fmt.Sprintf("Guess-%d-of-twenty-characters", i)); err == nil {
			t.Fatal("a wrong password signs in")
		}
	}
	if err := r.clientFrom(t, "127.0.0.2", clientPassword); err == nil {
		t.Error("the address is not closed")
	}
	if err := r.clientFrom(t, "127.0.0.1", clientPassword); err != nil {
		t.Errorf("the other address is closed too: %v", err)
	}
}
