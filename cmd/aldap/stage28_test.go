package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/directory"
	"aldap/internal/identity"
	"aldap/internal/migrate"
)

const (
	// importPW is the password behind the imported hashes below.
	importPW   = "S3CR3T-imported-Pw-4471"
	importSSHA = "{SSHA}/R+gog3gbmVZVDKwNPS6RReZ1UcJCAcGBQQDAg=="
	importS512 = "{SSHA512}chsC7M9vbczAR+Z93nIlG2CS4oRfGBYkUH4xtxehAz3MUny53uPD5IaWUYUyqfVZiQjEA9lWIqksEJR7Jhjh9wkIBwYFBAMC"
)

// importFile has a user per accepted scheme, one with a weak hash, and
// the group that lets them into the profile.
const importFile = `version: 1

dn: uid=ira,ou=people,dc=example,dc=org
objectClass: inetOrgPerson
uid: ira
cn: Ira Example
sn: Example
mail: ira@example.org
userPassword: ` + importSSHA + `

dn: uid=max,ou=people,dc=example,dc=org
objectClass: inetOrgPerson
uid: max
cn: Max Example
sn: Example
userPassword: ` + importS512 + `

dn: uid=lev,ou=people,dc=example,dc=org
objectClass: inetOrgPerson
uid: lev
cn: Lev Example
sn: Example
userPassword: {SHA}soSa3t5XIPelfspylYutnYPT9Io=

dn: cn=staff,ou=groups,dc=example,dc=org
objectClass: groupOfNames
cn: staff
member: uid=ira,ou=people,dc=example,dc=org
member: uid=max,ou=people,dc=example,dc=org
member: uid=lev,ou=people,dc=example,dc=org
`

type importReply struct {
	Code    string          `json:"code"`
	Report  *migrate.Report `json:"report"`
	Applied bool            `json:"applied"`
	Confirm string          `json:"confirm"`
}

// ipcImport posts a file to /v1/dir/import over the IPC socket.
func ipcImport(t *testing.T, r *running, q url.Values, body string) (int, importReply, string) {
	t.Helper()
	sock := r.d.cfg.Server.IPCSocket
	c := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://aldap/v1/dir/import?"+q.Encode(), strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var rep importReply
	if err := json.Unmarshal(b, &rep); err != nil {
		t.Fatalf("decode %s: %v", b, err)
	}
	return resp.StatusCode, rep, string(b)
}

// TestNoSecretsInOutput_Import is TESTING.md 41, 118 and 127 through the
// core: a check changes nothing, the import creates the entries, the
// imported hashes sign in over LDAP and are replaced with argon2id, a
// weak hash is not moved, a repeat changes nothing; no output holds a
// hash or the password.
func TestNoSecretsInOutput_Import(t *testing.T) {
	r := startOwnApp(t)
	ctl := r.controller()
	web, err := startWeb(context.Background(), r.d, ctl)
	if err != nil {
		t.Fatalf("web: %v", err)
	}
	t.Cleanup(web.stop)
	api, err := startAPI(context.Background(), r.d, ctl, web)
	if err != nil {
		t.Fatalf("api: %v", err)
	}
	t.Cleanup(api.stop)
	v := r.d.state.vault
	q := url.Values{"format": {"ldif"}}
	code, check, body := ipcImport(t, r, q, importFile)
	if code != http.StatusOK || check.Confirm == "" || check.Report.Users.Create != 3 || check.Report.Passwords.Moved != 2 {
		t.Fatalf("check: %d %s", code, body)
	}
	if len(check.Report.Passwords.Unsafe) != 1 || check.Report.Passwords.Unsafe[0].Reason != migrate.ReasonWeak || check.Report.Passwords.Unsafe[0].Accounts[0] != "lev" {
		t.Fatalf("weak hash: %s", body)
	}
	if _, n, _ := v.dir.Users(directory.Query{}); n != 0 {
		t.Fatalf("a check created %d users", n)
	}
	q.Set("apply", "true")
	if code, a, body := ipcImport(t, r, q, importFile); code != http.StatusConflict || a.Code != "confirm" {
		t.Fatalf("apply without confirm: %d %s", code, body)
	}
	q.Set("confirm", check.Confirm)
	code, applied, body := ipcImport(t, r, q, importFile)
	if code != http.StatusOK || !applied.Applied || applied.Report.Passwords.Stored != 2 {
		t.Fatalf("apply: %d %s", code, body)
	}
	for _, name := range []string{"ira", "max"} {
		users, _, err := v.dir.Users(directory.Query{Name: name})
		if err != nil || len(users) != 1 {
			t.Fatalf("%s: %v %v", name, users, err)
		}
		key := identity.UUIDKey(users[0].ID)
		if own, err := v.pw.HasOwn(key); err != nil || own {
			t.Fatalf("%s before sign-in: own %v %v", name, own, err)
		}
		if err := r.userBind(t, name, "S3CR3T-wrong-Pw-0000"); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
			t.Fatalf("%s wrong password: %v", name, err)
		}
		if err := r.userBind(t, name, importPW); err != nil {
			t.Fatalf("%s bind with the imported hash: %v", name, err)
		}
		// The sign-in replaced the hash: it is an own password now.
		if own, err := v.pw.HasOwn(key); err != nil || !own {
			t.Fatalf("%s after sign-in: own %v %v", name, own, err)
		}
		if err := r.userBind(t, name, importPW); err != nil {
			t.Fatalf("%s bind after the replacement: %v", name, err)
		}
	}
	if err := r.userBind(t, "lev", importPW); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("weak hash moved: %v", err)
	}
	// A repeat changes nothing; the own passwords stay.
	q.Del("apply")
	q.Del("confirm")
	code, again, body := ipcImport(t, r, q, importFile)
	if code != http.StatusOK || again.Report.Users.Unchanged != 3 || again.Report.Users.Create+again.Report.Users.Update != 0 || again.Report.Passwords.Kept != 2 {
		t.Fatalf("repeat: %d %s", code, body)
	}
	var backup bytes.Buffer
	if err := ctl.StoreBackup(context.Background(), &backup); err != nil {
		t.Fatal(err)
	}
	stopStandalone(r)
	logs := r.logs.String()
	if !strings.Contains(logs, `"event":"dir_import"`) {
		t.Fatalf("no dir_import in the log:\n%s", logs)
	}
	for _, s := range []string{importPW, importSSHA[6:30], importS512[9:40], "soSa3t5XIPel"} {
		if strings.Contains(logs, s) || strings.Contains(body, s) {
			t.Errorf("the output holds %q", s)
		}
		if bytes.Contains(backup.Bytes(), []byte(s)) {
			t.Errorf("the backup holds %q in clear", s)
		}
	}
}
