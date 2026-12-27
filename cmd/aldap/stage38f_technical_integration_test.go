//go:build integration

package main

import (
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
)

// peopleOver counts the people a connection reads below base.
func peopleOver(c *ldap.Conn, base string) (int, error) {
	res, err := c.Search(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, 0, 0, 0, false, "(uid=*)", []string{"uid"}, nil))
	if err != nil {
		return 0, err
	}
	return len(res.Entries), nil
}

// TestStage38f_ClientPasswordOfTheFile: the password of a technical login is
// replaced and the configuration loaded again: what was opened with the
// former one reads nothing more, a person signed in stays.
func TestStage38f_ClientPasswordOfTheFile(t *testing.T) {
	s := startServed(t, "")
	src, err := os.ReadFile(s.path)
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(src), "[profile.app]\n")
	_, rest, _ = strings.Cut(rest, "listen = [\"")
	addr, _, _ := strings.Cut(rest, `"`)
	r := &running{ldapsAddr: addr, caDir: s.ca}
	const base = "ou=app,dc=aldap"
	app, person := r.ldaps(t), r.ldaps(t)
	if err := app.Bind(tClientDN, clientPassword); err != nil {
		t.Fatal(err)
	}
	if err := person.Bind("alice.adams@test.aldap", "alice.adams-pass"); err != nil {
		t.Fatal(err)
	}
	reload := func() {
		t.Helper()
		if code, a := s.do(t, http.MethodPost, "/v1/reload", tAdminToken, ""); code != http.StatusOK {
			t.Fatalf("%d %s", code, a)
		}
	}
	reload()
	before, err := peopleOver(app, base)
	if err != nil || before == 0 {
		t.Fatalf("after a reload that changes nothing: %d people, %v", before, err)
	}
	const next = "another-long-client-password-0123"
	t.Setenv("ALDAP_TEST_CLIENT_PW", next)
	reload()
	if n, err := peopleOver(app, base); err == nil {
		t.Errorf("the connection opened with the former password reads %d people", n)
	}
	if _, err := peopleOver(person, base); err != nil {
		t.Errorf("the connection of a person: %v", err)
	}
	again := r.ldaps(t)
	if err := again.Bind(tClientDN, clientPassword); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Errorf("the former password: %v", err)
	}
	if err := again.Bind(tClientDN, next); err != nil {
		t.Fatal(err)
	}
	if n, err := peopleOver(again, base); err != nil || n != before {
		t.Errorf("the new password reads %d people of %d, %v", n, before, err)
	}
}

// TestStage38f_ClientPasswordOfTheConsole: the same for an application of
// the console whose technical password is reissued.
func TestStage38f_ClientPasswordOfTheConsole(t *testing.T) {
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	p := startPanel(t, "vault", fmt.Sprintf("console_apps = true\nconsole_listen = [%q]\n", addr))
	p.serveReloads(t)
	p.rescue(t)
	core := coreIPC(t, p)
	req := helpdeskRequest(addr)
	var created api.AppPassword
	status, body := ipcCall(t, core, http.MethodPost, "/v1/profiles", req, &created)
	want(t, "create", status, body, http.StatusCreated, "")
	c, err := ldap.DialURL("ldaps://"+addr, ldap.DialWithTLSConfig(p.r.tlsConfig(t)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	c.SetTimeout(5 * time.Second)
	if err := c.Bind(req.BindDN, created.Password); err != nil {
		t.Fatal(err)
	}
	base := p.ctl.daemon().cfg.Profiles["helpdesk"].VirtualBase
	if _, err := peopleOver(c, base); err != nil {
		t.Fatal(err)
	}
	status, body = ipcCall(t, core, http.MethodPost, "/v1/profiles/helpdesk/password", nil, &api.AppPassword{})
	want(t, "reissue", status, body, http.StatusOK, "")
	if n, err := peopleOver(c, base); err == nil {
		t.Errorf("the connection opened with the former password reads %d people", n)
	}
}
