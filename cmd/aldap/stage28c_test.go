package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/go-ldap/ldap/v3"
	"golang.org/x/crypto/md4" //nolint:staticcheck // The NT hash is MD4 by definition (MS-NLMP, NTOWFv1).

	"aldap/internal/directory"
	"aldap/internal/events"
	"aldap/internal/privacy"
	"aldap/internal/store"
	"aldap/internal/vault"
)

const (
	// annLDAP1 and annLDAP2 are own passwords ann sets over LDAP.
	annLDAP1 = "Changed-0ver-LDAP-28c!"
	annLDAP2 = "Changed-Again-0ver-LDAP-28c!"
	bobOwn28 = "Second-0wn-Passw0rd-28c!"
)

// changeCore starts a standalone core with the change of the own
// password over LDAP on, the user page and three profiles: app (LDAPS),
// plain (StartTLS, plain binds accepted) and otp (2FA).
func changeCore(t *testing.T) *ownPanel {
	t.Helper()
	tokenFile := filepath.Join(t.TempDir(), "page-token")
	if err := os.WriteFile(tokenFile, []byte(tPageToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ALDAP_TEST_CLIENT_PW", clientPassword)
	app, plain, otp := freePort(t), freePort(t), freePort(t)
	prof := func(name string, port int, keys string) string {
		return fmt.Sprintf(`
[profile.%[1]s]
data_location = "own"
listen = ["127.0.0.1:%[2]d"]
virtual_base = "ou=%[1]s,dc=aldap"
bases = ["ou=people,dc=example,dc=org"]
%[3]s
[profile.%[1]s.client_bind]
dn = %[4]q
password_env = "ALDAP_TEST_CLIENT_PW"
[profile.%[1]s.user_bind]
[profile.%[1]s.attrs]
allow = ["uid", "cn", "mail", "objectClass"]
`, name, port, keys, tClientDN)
	}
	p := startOwnPanelLocal(t, "ldap_password_change = true", fmt.Sprintf(`
[[web.client]]
name = "page"
role = "portal"
token_file = %q
`, tokenFile)+prof("app", app, `transport = "ldaps"`)+
		prof("plain", plain, "transport = \"ldap+starttls\"\nstarttls_required = false")+
		prof("otp", otp, "transport = \"ldaps\"\nsecond_factor = \"totp\""))
	p.r.ldapsAddr, p.r.plainAddr = fmt.Sprintf("127.0.0.1:%d", app), fmt.Sprintf("127.0.0.1:%d", plain)
	ownTree(t, p.r, time.Now().Add(time.Hour))
	p.r.setOwnPassword(t, "ann", annOwn)
	p.r.setOwnPassword(t, "bob", bobOwn28)
	return p
}

// boundLDAPS returns an LDAPS connection of addr bound as name.
func boundLDAPS(t *testing.T, r *running, addr, name, pw string) *ldap.Conn {
	t.Helper()
	c, err := ldap.DialURL("ldaps://"+addr, ldap.DialWithTLSConfig(r.tlsConfig(t)))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	c.SetTimeout(5 * time.Second)
	t.Cleanup(func() { _ = c.Close() })
	if err := c.Bind(name, pw); err != nil {
		t.Fatalf("bind %s: %v", name, err)
	}
	return c
}

// replacePassword replaces userPassword in the own entry.
func replacePassword(c *ldap.Conn, dn, pw string) error {
	m := ldap.NewModifyRequest(dn, nil)
	m.Replace("userPassword", []string{pw})
	return c.Modify(m)
}

// passwordModify sends Password Modify (RFC 3062).
func passwordModify(c *ldap.Conn, identity, old, pw string) error {
	_, err := c.PasswordModify(ldap.NewPasswordModifyRequest(identity, old, pw))
	return err
}

// TestStage28c_PasswordChangeOverLDAP is TESTING 128 on a real core: with
// directory.local.ldap_password_change on, the bound account changes its
// own password over TLS by Password Modify and by a replace of
// userPassword, with the policy and the history; its web sessions end;
// password_changed{via: ldap}. Without TLS, for another account, as the
// service account and in a profile with 2FA the change is refused, as is
// every other write.
func TestStage28c_PasswordChangeOverLDAP(t *testing.T) {
	p := changeCore(t)
	r := p.r
	ctx := context.Background()
	annDN := "cn=ann," + ownVirtualUsers

	// ann is signed in on the user page.
	u := openUserPage(t, r, p.core, tPageToken)
	if in := u.submit(u.get("/sign-in"), url.Values{"username": {"ann"}, "password": {annOwn}}); in.status != http.StatusSeeOther || in.location != "/" {
		t.Fatalf("sign-in: %d %q\n%s", in.status, in.location, in.body)
	}
	if home := u.get("/"); home.status != http.StatusOK {
		t.Fatalf("the account page: %d", home.status)
	}

	// Password Modify with the old password.
	c := boundLDAPS(t, r, r.ldapsAddr, "ann", annOwn)
	if err := passwordModify(c, "", "not-the-password", annLDAP1); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("a wrong old password: %v", err)
	}
	if err := passwordModify(c, "", annOwn, annLDAP1); err != nil {
		t.Fatalf("password modify: %v", err)
	}
	if out, err := r.d.state.vault.pw.Check(ctx, ownKey(t, r, "ann"), []byte(annLDAP1)); err != nil || out != vault.OK {
		t.Fatalf("the new password: %v %v", out, err)
	}
	if err := r.userBind(t, "ann", annOwn); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Fatalf("the old password still binds: %v", err)
	}
	// The web sessions of the account ended.
	if home := u.get("/"); home.status == http.StatusOK {
		t.Fatal("the user page session outlived the change")
	}

	// A replace of userPassword: the policy and the history apply.
	c = boundLDAPS(t, r, r.ldapsAddr, "ann", annLDAP1)
	for pw, why := range map[string]string{"short": "the policy", annOwn: "the history", annLDAP1: "the password in force"} {
		err := replacePassword(c, annDN, pw)
		if ldapCode(err) != ldap.LDAPResultConstraintViolation {
			t.Errorf("%s: %v", why, err)
		}
	}
	if err := replacePassword(c, annDN, annLDAP2); err != nil {
		t.Fatalf("replace: %v", err)
	}
	if err := r.userBind(t, "ann", annLDAP2); err != nil {
		t.Fatalf("bind with the changed password: %v", err)
	}

	// Refusals.
	c = boundLDAPS(t, r, r.ldapsAddr, "ann", annLDAP2)
	if err := passwordModify(c, "bob", "", "Taken-0ver-28c!"); ldapCode(err) != ldap.LDAPResultInsufficientAccessRights {
		t.Errorf("another account: %v", err)
	}
	if err := replacePassword(c, "cn=bob,"+ownVirtualUsers, "Taken-0ver-28c!"); ldapCode(err) != ldap.LDAPResultInsufficientAccessRights {
		t.Errorf("another entry: %v", err)
	}
	mail := ldap.NewModifyRequest(annDN, nil)
	mail.Replace("mail", []string{"other@example.org"})
	if err := c.Modify(mail); ldapCode(err) != ldap.LDAPResultUnwillingToPerform {
		t.Errorf("another attribute: %v", err)
	}
	two := ldap.NewModifyRequest(annDN, nil)
	two.Replace("userPassword", []string{"Taken-0ver-28c!", "Taken-0ver-28c?"})
	if err := c.Modify(two); ldapCode(err) != ldap.LDAPResultUnwillingToPerform {
		t.Errorf("two values: %v", err)
	}
	svc := boundLDAPS(t, r, r.ldapsAddr, tClientDN, clientPassword)
	if err := passwordModify(svc, "ann", "", "Taken-0ver-28c!"); ldapCode(err) != ldap.LDAPResultInsufficientAccessRights {
		t.Errorf("the service account: %v", err)
	}
	plain := r.plain(t)
	if err := plain.Bind("bob", bobOwn28); err != nil {
		t.Fatalf("plain bind: %v", err)
	}
	if err := passwordModify(plain, "", bobOwn28, "Taken-0ver-28c!"); ldapCode(err) != ldap.LDAPResultConfidentialityRequired {
		t.Errorf("without TLS: %v", err)
	}
	otp := boundLDAPS(t, r, otpAddr(t, r), tClientDN, clientPassword)
	if err := passwordModify(otp, "bob", bobOwn28, "Taken-0ver-28c!"); ldapCode(err) != ldap.LDAPResultUnwillingToPerform {
		t.Errorf("a profile with 2FA: %v", err)
	}
	// After StartTLS the same connection changes the own password.
	tlsc := r.plain(t)
	if err := tlsc.StartTLS(r.tlsConfig(t)); err != nil {
		t.Fatal(err)
	}
	if err := tlsc.Bind("bob", bobOwn28); err != nil {
		t.Fatal(err)
	}
	if err := passwordModify(tlsc, "bob", bobOwn28, "Changed-After-StartTLS-28c!"); err != nil {
		t.Fatalf("after StartTLS: %v", err)
	}
	if err := r.userBind(t, "bob", "Changed-After-StartTLS-28c!"); err != nil {
		t.Fatalf("bob after the change: %v", err)
	}

	r.d.state.bus.Flush()
	logs := r.logs.String()
	if n := strings.Count(logs, `"event":"`+events.PasswordChanged+`"`); n != 3 || !strings.Contains(logs, `"via":"ldap"`) {
		t.Errorf("password_changed{via: ldap}: %d", n)
	}
	for _, reason := range []string{"wrong_password", "policy", "other_account", "service_account", "no_tls", "totp"} {
		if !strings.Contains(logs, `"reason":"`+reason+`"`) {
			t.Errorf("no op_denied with reason %s", reason)
		}
	}
	for _, secret := range []string{annOwn, annLDAP1, annLDAP2, bobOwn28, "Changed-After-StartTLS-28c!", "Taken-0ver-28c!", clientPassword} {
		if strings.Contains(logs, secret) || strings.Contains(p.logs.String(), secret) {
			t.Errorf("a log holds a password: %q", secret)
		}
	}
	if validateEvents(t, logs) == 0 {
		t.Error("no events")
	}
}

// otpAddr returns the address of the profile with 2FA.
func otpAddr(t *testing.T, r *running) string {
	t.Helper()
	for _, l := range r.d.cfg.Profiles["otp"].Listen {
		return l
	}
	t.Fatal("no profile otp")
	return ""
}

// TestStage28c_PasswordChangeOff: without the setting a change of the own
// password over LDAP is a write like any other: refused, nothing changes.
func TestStage28c_PasswordChangeOff(t *testing.T) {
	r := startOwnAppWith(t, []string{"uid", "cn", "mail", "objectClass"}, "")
	ownTree(t, r, time.Now().Add(time.Hour))
	r.setOwnPassword(t, "ann", annOwn)
	c := boundLDAPS(t, r, r.ldapsAddr, "ann", annOwn)
	if err := passwordModify(c, "", annOwn, annLDAP1); ldapCode(err) != ldap.LDAPResultUnwillingToPerform {
		t.Errorf("password modify: %v", err)
	}
	if err := replacePassword(c, "cn=ann,"+ownVirtualUsers, annLDAP1); ldapCode(err) != ldap.LDAPResultUnwillingToPerform {
		t.Errorf("replace: %v", err)
	}
	if err := r.userBind(t, "ann", annOwn); err != nil {
		t.Fatalf("the password changed: %v", err)
	}
	r.d.state.bus.Flush()
	if logs := r.logs.String(); strings.Count(logs, `"event":"op_denied"`) != 2 || strings.Contains(logs, `"event":"password_changed"`) {
		t.Errorf("events: op_denied %d", strings.Count(logs, `"event":"op_denied"`))
	}
}

// ntOf is the NT hash of a password (MD4 over UTF-16LE), hex.
func ntOf(password string) string {
	h := md4.New()
	for _, u := range utf16.Encode([]rune(password)) {
		_, _ = h.Write(binary.LittleEndian.AppendUint16(nil, u))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ntKept returns the NT hash in the password record of an account.
func ntKept(t *testing.T, r *running, name string) string {
	t.Helper()
	raw, err := r.d.state.vault.st.Get(store.BucketPasswords, ownKey(t, r, name))
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		NT string `json:"nt"`
	}
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	return rec.NT
}

// ntCount is the number of accounts with an NT hash.
func ntCount(t *testing.T, r *running) int {
	t.Helper()
	n, err := r.d.state.vault.pw.NTCount()
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// TestStage28c_NTHash is TESTING 129 on a real core: with [vault.nt_hash]
// on, an NT hash is kept for a member of the group only; an account that
// leaves the group loses it once the membership is read again; turned
// off, every NT hash goes; no output holds one.
func TestStage28c_NTHash(t *testing.T) {
	const team = "cn=team,ou=groups,dc=example,dc=org"
	const bobNT1, bobNT2 = "Radius-0ne-Pass-28c!", "Radius-Two-Pass-28c!"
	r := startOwnAppWith(t, []string{"uid", "cn", "mail", "objectClass"}, fmt.Sprintf("\n[vault.nt_hash]\nenabled = true\ngroup = %q\n", team))
	ids := ownTree(t, r, time.Now().Add(time.Hour))
	ctx := context.Background()
	v := r.d.state.vault
	// The membership is read after the changes above, at once.
	read, ok := r.d.ntReader(team)
	if !ok {
		t.Fatal("no member read")
	}
	if _, done := v.syncNT(ctx, team, read); done {
		t.Fatal("the loop ends while on")
	}

	r.setOwnPassword(t, "bob", bobNT1)
	r.setOwnPassword(t, "ann", annOwn)
	if got := ntKept(t, r, "bob"); got != ntOf(bobNT1) {
		t.Fatalf("NT hash of bob = %q, want the hash of the password", got)
	}
	if ntKept(t, r, "ann") != "" || ntCount(t, r) != 1 {
		t.Fatalf("an NT hash outside the group: %d", ntCount(t, r))
	}
	if err := r.userBind(t, "bob", bobNT1); err != nil {
		t.Fatalf("bind: %v", err)
	}

	// No output holds the NT hash.
	ctl := r.controller()
	var out bytes.Buffer
	users, err := ctl.Users(ctx)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(users)
	out.Write(raw)
	one, _ := ctl.User(ctx, "bob")
	raw, _ = json.Marshal(one)
	out.Write(raw)
	// The settings of the panel show the state, never a hash.
	settings, err := ctl.Settings()
	if err != nil || settings.NTHash == nil || !settings.NTHash.Enabled || settings.NTHash.Group != team || settings.NTHash.Accounts != 1 {
		t.Fatalf("settings: %+v %v", settings.NTHash, err)
	}
	raw, _ = json.Marshal(settings)
	out.Write(raw)
	card, err := ctl.UserCard(ctx, "bob")
	if err != nil || card.Password == nil || card.Password.Via == "" {
		t.Fatalf("card: %+v %v", card.Password, err)
	}
	raw, _ = json.Marshal(card)
	out.Write(raw)
	var backup bytes.Buffer
	if err := ctl.StoreBackup(ctx, &backup); err != nil {
		t.Fatal(err)
	}
	r.d.state.bus.Flush()
	out.WriteString(r.logs.String())
	for _, m := range []string{ntOf(bobNT1), strings.ToUpper(ntOf(bobNT1)), bobNT1} {
		if bytes.Contains(out.Bytes(), []byte(m)) || bytes.Contains(backup.Bytes(), []byte(m)) {
			t.Errorf("an output holds the NT hash or the password")
		}
	}

	// bob leaves the group: the change of the directory reads the
	// membership again.
	members := make([]string, 0, 2)
	members = append(members, ids["cid"])
	if _, err := v.dir.UpdateGroup(ids["team"], directory.GroupInput{Members: &members}, "test"); err != nil {
		t.Fatal(err)
	}
	eventually(t, "bob loses the NT hash", func() bool { return ntCount(t, r) == 0 })
	if err := r.userBind(t, "bob", bobNT1); err != nil {
		t.Fatalf("the password went with the NT hash: %v", err)
	}
	// Back in the group, bob gets one with the next password.
	members = append(members, ids["bob"])
	if _, err := v.dir.UpdateGroup(ids["team"], directory.GroupInput{Members: &members}, "test"); err != nil {
		t.Fatal(err)
	}
	v.syncNT(ctx, team, read)
	r.setOwnPassword(t, "bob", bobNT2)
	if got := ntKept(t, r, "bob"); got != ntOf(bobNT2) {
		t.Fatalf("NT hash of bob after the return = %q", got)
	}

	// Off: every NT hash goes at the start.
	stopStandalone(r)
	body, err := os.ReadFile(r.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.path, bytes.Replace(body, []byte("enabled = true\ngroup"), []byte("enabled = false\ngroup"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	r = runOwn(t, r.path, r.ldapsAddr, r.caDir)
	ctl = r.controller()
	waitFor(t, func() bool { return copySynced(ctl, "app") }) // binds get «unavailable» until then
	eventually(t, "every NT hash goes", func() bool { return ntCount(t, r) == 0 })
	if err := r.userBind(t, "bob", bobNT2); err != nil {
		t.Fatalf("the password went with the NT hash: %v", err)
	}
	r.d.state.bus.Flush()
	if !strings.Contains(r.logs.String(), "NT hashes removed") {
		t.Error("the removal is not logged")
	}
	// The removal is a deletion of data of people (TESTING 148).
	if !hasDeleted(r.logs.String(), privacy.DeletedNTHash, privacy.RuleNTHash) {
		t.Error("no data_deleted of the NT hashes")
	}
}

// TestStage28c_NTHashVault: in vault mode the members of the group are
// read in the directory, nested groups included.
func TestStage28c_NTHashVault(t *testing.T) {
	const managers = "CN=Managers,CN=Users,DC=test,DC=aldap"
	r, _ := startLocal(t, fmt.Sprintf("\n[vault.nt_hash]\nenabled = true\ngroup = %q\n", managers), "")
	read, ok := r.d.ntReader(managers)
	if !ok {
		t.Fatal("no member read")
	}
	if _, done := r.d.state.vault.syncNT(context.Background(), managers, read); done {
		t.Fatal("the loop ends while on")
	}
	r.setOwnPassword(t, "alice.adams", aliceOwn)
	r.setOwnPassword(t, "bob.brown", bobOwn)
	r.setOwnPassword(t, "grace.green", "S3CR3T-own-Passw0rd-g73")
	if got := ntKept(t, r, "alice.adams"); got != ntOf(aliceOwn) {
		t.Errorf("alice.adams (a member through Directors): %q", got)
	}
	if got := ntKept(t, r, "bob.brown"); got != ntOf(bobOwn) {
		t.Errorf("bob.brown: %q", got)
	}
	if ntKept(t, r, "grace.green") != "" || ntCount(t, r) != 2 {
		t.Errorf("an NT hash outside the group: %d", ntCount(t, r))
	}
}
