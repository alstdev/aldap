//go:build integration_linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"aldap/internal/directory"
)

// The Linux server bench (deploy/linux-client, docs/standalone.md
// "Connecting a Linux server"). `make integration-linux` builds the image
// and sets ALDAP_TEST_LINUX_IMAGE; without it every test is skipped. The
// server runs in the host network: SSSD reads the profile of the daemon
// started here on 127.0.0.1, sshd listens on a free port of 127.0.0.1.
const (
	lxUsersGID = 10000 // the group "users" of a new directory (gid_min)
	lxBobOwn   = "S3CR3T-own-Passw0rd-b91"
	lxCarlOwn  = "S3CR3T-own-Passw0rd-c92"
	lxDaveOwn  = "S3CR3T-own-Passw0rd-d93"
	lxEveOwn   = "S3CR3T-own-Passw0rd-e95"
	lxLocalPW  = "S3CR3T-local-Passw0rd-l94"
)

type linuxBench struct {
	r       *running
	ids     map[string]string
	name    string // the container
	sshAddr string
	hostKey ssh.PublicKey
	signer  ssh.Signer // the SSH key of ann
	bobKey  ssh.Signer // the SSH key of bob
}

// replaceOnce replaces the one occurrence of old in s.
func replaceOnce(t *testing.T, s, old, repl string) string {
	t.Helper()
	if strings.Count(s, old) != 1 {
		t.Fatalf("%q must occur once in:\n%s", old, s)
	}
	return strings.Replace(s, old, repl, 1)
}

func docker(ctx context.Context, stdin string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stdin = strings.NewReader(stdin)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

// startLinuxBench starts the daemon with the profile of
// deploy/linux-client/profile.toml, fills the directory and starts the
// Linux server.
func startLinuxBench(t *testing.T) *linuxBench {
	t.Helper()
	image := os.Getenv("ALDAP_TEST_LINUX_IMAGE")
	if image == "" {
		t.Skip("ALDAP_TEST_LINUX_IMAGE not set (make integration-linux)")
	}
	ctx := context.Background()
	k := newStoreKeys(t)
	ldapPort, sshPort := freePort(t), freePort(t)
	caDir := filepath.Join(t.TempDir(), "ca")
	t.Setenv("ALDAP_TEST_CLIENT_PW", clientPassword)

	prof := repoFile(t, "deploy/linux-client/profile.toml")
	prof = replaceOnce(t, prof, `listen       = [":637"]`, fmt.Sprintf(`listen       = ["127.0.0.1:%d"]`, ldapPort))
	prof = replaceOnce(t, prof, `password_file = "/run/secrets/linux_bind"`, `password_env  = "ALDAP_TEST_CLIENT_PW"`)
	body := fmt.Sprintf(`
[server]
mode = "standalone"
log_level = "debug"
log_format = "json"
shutdown_timeout = "2s"
ipc_socket = %q

[tls]
ca_dir = %q
auto_init = true
san = ["localhost", "127.0.0.1"]

[vault.policy]
breached_check = "off"

[directory.local]
base_dn = "dc=example,dc=org"

%s
%s`, ipcPath(t), caDir, prof, k.fileTOML())
	path := filepath.Join(t.TempDir(), "aldap.toml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	b := &linuxBench{r: runOwn(t, path, fmt.Sprintf("127.0.0.1:%d", ldapPort), caDir)}
	b.fill(t)

	conf := repoFile(t, "deploy/linux-client/sssd.conf")
	conf = replaceOnce(t, conf, "ldap_uri = ldaps://aldap.example.org:1637", fmt.Sprintf("ldap_uri = ldaps://127.0.0.1:%d", ldapPort))
	conf = replaceOnce(t, conf, "ldap_default_authtok = THE-PASSWORD-OF-THE-PROFILE", "ldap_default_authtok = "+clientPassword)
	dir := t.TempDir()
	ca, err := os.ReadFile(filepath.Join(caDir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"sssd.conf": []byte(conf), "aldap-ca.crt": ca} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	b.name = fmt.Sprintf("aldap-linux-test-%d", time.Now().UnixNano())
	if out, err := docker(ctx, "", "run", "-d", "--name", b.name, "--network", "host",
		"-e", "SSHD_PORT="+strconv.Itoa(sshPort), "-v", dir+":/run/bench:ro", image); err != nil {
		t.Fatalf("docker run: %v\n%s", err, out)
	}
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := docker(ctx, "", "logs", "--tail", "200", b.name)
			t.Logf("logs of the Linux server:\n%s", out)
		}
		_, _ = docker(ctx, "", "rm", "-f", b.name)
	})
	deadline := time.Now().Add(2 * time.Minute)
	for {
		out, err := docker(ctx, "", "inspect", "-f", "{{.State.Health.Status}}", b.name)
		if err == nil && strings.TrimSpace(out) == "healthy" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the Linux server is not healthy: %q %v", out, err)
		}
		time.Sleep(time.Second)
	}
	hk, err := docker(ctx, "", "exec", b.name, "cat", "/etc/ssh/ssh_host_ed25519_key.pub")
	if err != nil {
		t.Fatalf("host key: %v\n%s", err, hk)
	}
	if b.hostKey, _, _, _, err = ssh.ParseAuthorizedKey([]byte(hk)); err != nil {
		t.Fatal(err)
	}
	b.sshAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(sshPort))
	return b
}

// fill creates ann and bob (SSH key and password), eve (password) and
// dave (disabled) in linux-users, carl outside it.
func (b *linuxBench) fill(t *testing.T) {
	t.Helper()
	d := b.r.d.state.vault.dir
	ous, err := d.OUs()
	if err != nil {
		t.Fatal(err)
	}
	b.ids = map[string]string{}
	for _, o := range ous {
		b.ids[o.Name] = o.ID
	}
	users, _, err := d.Groups(directory.Query{Name: "users"})
	if err != nil || len(users) != 1 || users[0].GIDNumber != lxUsersGID {
		t.Fatalf("group users of a new directory: %+v %v", users, err)
	}
	b.signer, b.bobKey = newSigner(t), newSigner(t)
	for _, u := range []directory.UserInput{
		{UID: sptr("ann"), GivenName: sptr("Ann"), SSHPublicKey: &[]string{keyLine(b.signer, "ann@example.org")}},
		{UID: sptr("bob"), GivenName: sptr("Bob"), SSHPublicKey: &[]string{keyLine(b.bobKey, "bob@example.org")}},
		{UID: sptr("carl"), GivenName: sptr("Carl")},
		{UID: sptr("dave"), GivenName: sptr("Dave")},
		{UID: sptr("eve"), GivenName: sptr("Eve")},
	} {
		u.SN, u.Parent = sptr("Example"), sptr(b.ids["people"])
		got, err := d.CreateUser(u, "test")
		if err != nil {
			t.Fatalf("user %s: %v", *u.UID, err)
		}
		b.ids[*u.UID] = got.ID
	}
	members := []string{b.ids["ann"], b.ids["bob"], b.ids["dave"], b.ids["eve"]}
	g, err := d.CreateGroup(directory.GroupInput{CN: sptr("linux-users"), Parent: sptr(b.ids["groups"]), Members: &members}, "test")
	if err != nil {
		t.Fatal(err)
	}
	b.ids["linux-users"] = g.ID
	b.r.setOwnPassword(t, "ann", annOwn)
	b.r.setOwnPassword(t, "bob", lxBobOwn)
	b.r.setOwnPassword(t, "carl", lxCarlOwn)
	b.r.setOwnPassword(t, "dave", lxDaveOwn)
	b.r.setOwnPassword(t, "eve", lxEveOwn)
	b.disable(t, "dave")
}

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// keyLine is the authorized_keys line of the key of s.
func keyLine(s ssh.Signer, comment string) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey()))) + " " + comment
}

func (b *linuxBench) disable(t *testing.T, uid string) {
	t.Helper()
	yes := true
	if _, err := b.r.d.state.vault.dir.UpdateUser(b.ids[uid], directory.UserInput{Disabled: &yes}, "test"); err != nil {
		t.Fatalf("disable %s: %v", uid, err)
	}
}

func (b *linuxBench) uidNumber(t *testing.T, uid string) int64 {
	t.Helper()
	u, err := b.r.d.state.vault.dir.User(b.ids[uid])
	if err != nil {
		t.Fatal(err)
	}
	return u.UIDNumber
}

func (b *linuxBench) gidNumber(t *testing.T, cn string) int64 {
	t.Helper()
	g, err := b.r.d.state.vault.dir.Group(b.ids[cn])
	if err != nil {
		t.Fatal(err)
	}
	return g.GIDNumber
}

// exec runs a command on the Linux server.
func (b *linuxBench) exec(t *testing.T, args ...string) (string, error) {
	t.Helper()
	return docker(context.Background(), "", append([]string{"exec", b.name}, args...)...)
}

// homeOf is the home directory of a user by the template of
// [directory.posix] and of useradd.
func homeOf(uid string) string { return "/home/" + uid }

// signedIn is the output of `id -un; pwd` of a user in its home directory.
func signedIn(uid string) string { return uid + "\n" + homeOf(uid) + "\n" }

// login signs in over SSH and returns the output of `id -un; pwd`.
func (b *linuxBench) login(user string, auth ssh.AuthMethod) (string, error) {
	c, err := ssh.Dial("tcp", b.sshAddr, &ssh.ClientConfig{
		User:              user,
		Auth:              []ssh.AuthMethod{auth},
		HostKeyCallback:   ssh.FixedHostKey(b.hostKey),
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
		Timeout:           20 * time.Second,
	})
	if err != nil {
		return "", err
	}
	defer func() { _ = c.Close() }()
	s, err := c.NewSession()
	if err != nil {
		return "", err
	}
	defer func() { _ = s.Close() }()
	out, err := s.CombinedOutput("id -un; pwd")
	return string(out), err
}

// TestLinux_Server is TESTING.md scenario 133: the Linux server gets the
// users, the groups and the SSH keys from the own directory; an account
// outside the group, a disabled account and a wrong password do not sign
// in; an account disabled after it signed in does not sign in again,
// also when its key is still in the cache of SSSD.
func TestLinux_Server(t *testing.T) {
	b := startLinuxBench(t)

	t.Run("passwd", func(t *testing.T) {
		out, err := b.exec(t, "getent", "passwd", "ann")
		f := strings.Split(strings.TrimSpace(out), ":")
		if err != nil || len(f) != 7 {
			t.Fatalf("getent passwd ann: %v\n%s", err, out)
		}
		want := []string{"ann", "*", strconv.FormatInt(b.uidNumber(t, "ann"), 10), strconv.Itoa(lxUsersGID), "Ann Example", homeOf("ann"), "/bin/bash"}
		got := f
		if !slices.Equal(got, want) {
			t.Errorf("getent passwd ann = %q, want %q", got, want)
		}
		for _, uid := range []string{"carl", "dave", "nobody-here"} {
			if out, err := b.exec(t, "getent", "passwd", uid); err == nil {
				t.Errorf("getent passwd %s found: %s", uid, out)
			}
		}
	})
	t.Run("groups", func(t *testing.T) {
		// Each virtual posixGroup takes the gidNumber of its group of the
		// own directory (TESTING.md 209): aldap-users the primary group
		// "users", linux-users the group of the people of the servers.
		out, err := b.exec(t, "getent", "group", "aldap-users")
		f := strings.Split(strings.TrimSpace(out), ":")
		if err != nil || len(f) != 4 || f[2] != strconv.Itoa(lxUsersGID) {
			t.Fatalf("getent group aldap-users: %v\n%s", err, out)
		}
		out, err = b.exec(t, "getent", "group", "linux-users")
		f = strings.Split(strings.TrimSpace(out), ":")
		if err != nil || len(f) != 4 || f[2] != strconv.FormatInt(b.gidNumber(t, "linux-users"), 10) {
			t.Fatalf("getent group linux-users: %v\n%s", err, out)
		}
		members := strings.Split(f[3], ",")
		slices.Sort(members)
		if !slices.Equal(members, []string{"ann", "bob", "eve"}) {
			t.Errorf("members of linux-users = %q, want ann, bob and eve", members)
		}
		if out, err := b.exec(t, "id", "-gn", "bob"); err != nil || strings.TrimSpace(out) != "aldap-users" {
			t.Errorf("id -gn bob = %q %v", out, err)
		}
	})
	t.Run("keys", func(t *testing.T) {
		out, err := b.exec(t, "sss_ssh_authorizedkeys", "ann")
		want := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(b.signer.PublicKey())))
		if err != nil || !strings.Contains(out, want) {
			t.Errorf("sss_ssh_authorizedkeys ann: %v\n%s", err, out)
		}
		if out, _ := b.exec(t, "sss_ssh_authorizedkeys", "eve"); strings.TrimSpace(out) != "" {
			t.Errorf("eve has no keys, got %q", out)
		}
	})
	t.Run("sign_in", func(t *testing.T) {
		if out, err := b.login("ann", ssh.PublicKeys(b.signer)); err != nil || out != signedIn("ann") {
			t.Errorf("ann by key: %q %v", out, err)
		}
		if out, err := b.login("bob", ssh.Password(lxBobOwn)); err != nil || out != signedIn("bob") {
			t.Errorf("bob by password: %q %v", out, err)
		}
		for _, c := range []struct{ user, pw string }{{"bob", "S3CR3T-wrong-Passw0rd"}, {"carl", lxCarlOwn}, {"dave", lxDaveOwn}} {
			if _, err := b.login(c.user, ssh.Password(c.pw)); err == nil {
				t.Errorf("%s signed in", c.user)
			}
		}
		if _, err := b.login("eve", ssh.PublicKeys(b.signer)); err == nil {
			t.Error("eve signed in with the key of ann")
		}
	})
	t.Run("local_user", func(t *testing.T) {
		if out, err := b.exec(t, "useradd", "-m", "-s", "/bin/bash", "localadmin"); err != nil {
			t.Fatalf("useradd: %v\n%s", err, out)
		}
		if out, err := docker(context.Background(), "localadmin:"+lxLocalPW+"\n", "exec", "-i", b.name, "chpasswd"); err != nil {
			t.Fatalf("chpasswd: %v\n%s", err, out)
		}
		if out, err := b.login("localadmin", ssh.Password(lxLocalPW)); err != nil || out != signedIn("localadmin") {
			t.Errorf("a user of /etc/passwd: %q %v", out, err)
		}
	})
	t.Run("disabled_now", func(t *testing.T) {
		if _, err := b.login("bob", ssh.PublicKeys(b.bobKey)); err != nil {
			t.Fatalf("bob before: %v", err)
		}
		b.disable(t, "bob")
		if _, err := b.login("bob", ssh.PublicKeys(b.bobKey)); err == nil {
			t.Error("bob signed in by key right after it was disabled")
		}
		if _, err := b.login("bob", ssh.Password(lxBobOwn)); err == nil {
			t.Error("bob signed in by password right after it was disabled")
		}
	})
	t.Run("removed_from_group", func(t *testing.T) {
		if _, err := b.login("eve", ssh.Password(lxEveOwn)); err != nil {
			t.Fatalf("eve before: %v", err)
		}
		in := directory.GroupInput{RemoveMembers: []string{b.ids["eve"]}}
		if _, err := b.r.d.state.vault.dir.UpdateGroup(b.ids["linux-users"], in, "test"); err != nil {
			t.Fatal(err)
		}
		if _, err := b.login("eve", ssh.Password(lxEveOwn)); err == nil {
			t.Error("eve signed in after it left linux-users")
		}
	})
	t.Run("disabled_key_cached", func(t *testing.T) {
		if _, err := b.login("ann", ssh.PublicKeys(b.signer)); err != nil {
			t.Fatalf("ann before: %v", err)
		}
		const accepted = "Accepted publickey for ann "
		before, _ := docker(context.Background(), "", "logs", b.name)
		b.disable(t, "ann")
		// Past pam_id_timeout (5 s): SSSD looks the user up again at the
		// account check, finds nobody and drops the entry with its key.
		time.Sleep(6 * time.Second)
		if _, err := b.login("ann", ssh.PublicKeys(b.signer)); err == nil {
			t.Fatal("ann signed in by key after it was disabled")
		}
		// The key still comes from the cache; the account check of PAM
		// (the lines of pam_sshd) refuses before the key is accepted.
		logs, _ := docker(context.Background(), "", "logs", b.name)
		if !strings.Contains(logs, "Access denied for user ann by PAM account configuration") {
			t.Errorf("no refusal by the account check of PAM in the log of sshd:\n%s", logs)
		}
		if strings.Count(logs, accepted) != strings.Count(before, accepted) {
			t.Errorf("sshd accepted the key of ann after it was disabled:\n%s", logs)
		}
	})
}
