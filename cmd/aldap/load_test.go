//go:build integration_load

package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/directory"
	"aldap/internal/secret"
)

// TESTING.md scenario 134 (`make integration-load`, docs/standalone.md
// «Load»): an own directory of 10,000 users and 1,000 groups, the default
// password hash (vault.hash), one profile. The test records the times of
// filling, restart, search and bind and the peak memory of the process,
// which must stay inside the memory limit of the core container of
// deploy/compose/standalone.yml (1 GiB). Limits by address are lifted for
// 127.0.0.1: the test measures the speed of the service, not the limits.
// limits.max_result_size (5,000 by default, paged searches included) is
// raised so that the whole directory can be listed.
const (
	loadUsers    = 10000
	loadGroups   = 1000
	loadSigners  = 200 // accounts with an own password
	loadSearches = 2000
	loadParallel = 8 // binds at the same time (vault.hash.max_parallel = 4)
	loadVirtual  = "ou=users,ou=app,dc=aldap"
	loadVGroupDN = "ou=groups,ou=app,dc=aldap"
	loadVGroups  = 20
)

// loadVirtualGroups are 20 virtual groups of the profile, each with the
// members of one group of the directory (every tenth group also holds two
// others); "everyone" holds every user of the profile.
func loadVirtualGroups() string {
	var b strings.Builder
	for v := range loadVGroups {
		fmt.Fprintf(&b, "[profile.app.groups.vg%02d]\nmembers.ad_groups = [\"cn=group%04d,ou=groups,dc=example,dc=org\"]\n", v, v*50+9)
	}
	return b.String()
}

func loadPW(i int) string { return fmt.Sprintf("S3CR3T-load-Passw0rd-%05d", i*7+3) }

// startLoadDaemon starts the daemon of path with the log and the events
// dropped: 11,000 events of the fill would otherwise stay in memory.
func startLoadDaemon(t *testing.T, path, addr, caDir string) *running {
	t.Helper()
	d, err := loadDaemon(path, true, daemonOptions{LogOut: io.Discard, EventsOut: io.Discard, Secrets: secret.Default, Argon2: fastArgon, Hostname: "aldap-load"})
	if err != nil {
		t.Fatalf("loadDaemon: %v", err)
	}
	if err := d.start(context.Background()); err != nil {
		d.state.close()
		t.Fatalf("start: %v", err)
	}
	r := &running{d: d, logs: &safeBuffer{}, path: path, ldapsAddr: addr, caDir: caDir}
	t.Cleanup(func() { stopStandalone(r) })
	return r
}

// peakRSS returns the current and the peak resident memory of the process
// (VmRSS, VmHWM of /proc/self/status) in bytes.
func peakRSS(t *testing.T) (cur, peak int64) {
	t.Helper()
	f, err := os.Open("/proc/self/status")
	if err != nil {
		t.Skipf("no /proc/self/status: %v", err)
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok || (k != "VmRSS" && k != "VmHWM") {
			continue
		}
		kb, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimSpace(v), " kB"), 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		if k == "VmRSS" {
			cur = kb << 10
		} else {
			peak = kb << 10
		}
	}
	return cur, peak
}

// pct returns the p-th percentile of the durations.
func pct(d []time.Duration, p int) time.Duration {
	s := slices.Clone(d)
	slices.Sort(s)
	return s[(len(s)-1)*p/100]
}

func mib(b int64) string { return fmt.Sprintf("%d MiB", b>>20) }

func TestLoad_TenThousand(t *testing.T) {
	// The memory limits of the standalone example: the Go runtime as
	// GOMEMLIMIT sets it, the container as mem_limit bounds it.
	memLimit, goLimit := composeMemory(t, "standalone.yml")
	prev := debug.SetMemoryLimit(goLimit)
	t.Cleanup(func() { debug.SetMemoryLimit(prev) })
	k := newStoreKeys(t)
	port := freePort(t)
	caDir := filepath.Join(t.TempDir(), "ca")
	t.Setenv("ALDAP_TEST_CLIENT_PW", clientPassword)
	body := fmt.Sprintf(`
[server]
mode = "standalone"
log_level = "info"
log_format = "json"
shutdown_timeout = "5s"
ipc_socket = %q

[tls]
ca_dir = %q
auto_init = true
san = ["aldap.test"]

[ratelimit]
allow_cidrs = ["127.0.0.1/32"]

[vault.policy]
breached_check = "off"

[directory.local]
base_dn = "dc=example,dc=org"
member_of = "nested"

[profile.app]
data_location = "own"
listen = ["127.0.0.1:%d"]
transport = "ldaps"
virtual_base = "ou=app,dc=aldap"
bases = ["ou=people,dc=example,dc=org"]
nested_groups = true
[profile.app.client_bind]
dn = %q
password_env = "ALDAP_TEST_CLIENT_PW"
[profile.app.user_bind]
[profile.app.limits]
max_result_size = 20000
[profile.app.attrs]
allow = ["uid", "cn", "sn", "givenName", "mail", "memberOf", "objectClass", "uidNumber"]
[profile.app.groups.everyone]
%s
%s`, ipcPath(t), caDir, port, tClientDN, loadVirtualGroups(), k.fileTOML())
	path := filepath.Join(t.TempDir(), "aldap.toml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	r := startLoadDaemon(t, path, addr, caDir)
	d := r.d.state.vault.dir
	ous, err := d.OUs()
	if err != nil {
		t.Fatal(err)
	}
	parent := map[string]string{}
	for _, o := range ous {
		parent[o.Name] = o.ID
	}
	report := []string{}
	note := func(format string, args ...any) {
		line := fmt.Sprintf(format, args...)
		report = append(report, line)
		t.Log(line)
	}
	note("Go %s, %d CPUs, GOMAXPROCS %d, GOMEMLIMIT %s", runtime.Version(), runtime.NumCPU(), runtime.GOMAXPROCS(0), mib(goLimit))

	// Fill: 10,000 users in ten units, 1,000 groups of 10 to 40 users;
	// every tenth group also holds two other groups.
	rng := rand.New(rand.NewPCG(29, 134))
	start := time.Now()
	userIDs := make([]string, loadUsers)
	err = d.Batch("load", func(tx *directory.Tx) error {
		units := make([]string, 10)
		for i := range units {
			o, _, err := tx.CreateOU(directory.OUInput{Name: sptr(fmt.Sprintf("dept%02d", i)), Parent: sptr(parent["people"])}, "")
			if err != nil {
				return err
			}
			units[i] = o.ID
		}
		for i := range loadUsers {
			uid := fmt.Sprintf("user%05d", i)
			u, _, err := tx.CreateUser(directory.UserInput{
				UID: &uid, GivenName: sptr("Given"), SN: sptr(fmt.Sprintf("Surname%05d", i)), Mail: sptr(uid + "@example.org"),
				Title: sptr("Engineer"), TelephoneNumber: &[]string{"+380000000000"}, Parent: &units[i%10],
			}, "")
			if err != nil {
				return err
			}
			userIDs[i] = u.ID
		}
		groupIDs := make([]string, 0, loadGroups)
		for g := range loadGroups {
			n := 10 + rng.IntN(31)
			m := make([]string, 0, n+2)
			for range n {
				m = append(m, userIDs[rng.IntN(loadUsers)])
			}
			slices.Sort(m)
			m = slices.Compact(m)
			if g%10 == 9 {
				m = append(m, groupIDs[g-1], groupIDs[g-2])
			}
			grp, _, err := tx.CreateGroup(directory.GroupInput{CN: sptr(fmt.Sprintf("group%04d", g)), Parent: sptr(parent["groups"]), Members: &m}, "")
			if err != nil {
				return err
			}
			groupIDs = append(groupIDs, grp.ID)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("fill: %v", err)
	}
	note("fill (one transaction, %d users, %d groups): %v", loadUsers, loadGroups, time.Since(start).Round(time.Millisecond))

	// One change in the full directory reaches the copy of the profile
	// before the call returns.
	single := make([]time.Duration, 0, 20)
	for i := range 20 {
		uid := fmt.Sprintf("extra%02d", i)
		s := time.Now()
		if _, err := d.CreateUser(directory.UserInput{UID: &uid, SN: sptr("Extra"), Parent: sptr(parent["people"])}, "load"); err != nil {
			t.Fatal(err)
		}
		single = append(single, time.Since(s))
	}
	note("one change (create a user, the copy of the profile included): p50 %v, p95 %v", pct(single, 50).Round(time.Millisecond), pct(single, 95).Round(time.Millisecond))

	// Own passwords of 200 accounts (link codes, the default hash).
	start = time.Now()
	for i := range loadSigners {
		r.setOwnPassword(t, fmt.Sprintf("user%05d", i*50), loadPW(i))
	}
	note("own passwords of %d accounts: %v", loadSigners, time.Since(start).Round(time.Millisecond))

	// Restart: the directory and the copy are built again from the store.
	stopStandalone(r)
	start = time.Now()
	r = startLoadDaemon(t, path, addr, caDir)
	ctl := r.controller()
	waitFor(t, func() bool { return copySynced(ctl, "app") })
	note("restart until the copy of the profile is in force: %v", time.Since(start).Round(time.Millisecond))

	c := r.ldaps(t)
	if err := c.Bind(tClientDN, clientPassword); err != nil {
		t.Fatal(err)
	}
	// Search by login, as an application does before a bind.
	byUID := make([]time.Duration, 0, loadSearches)
	for i := range loadSearches {
		uid := fmt.Sprintf("user%05d", rng.IntN(loadUsers))
		s := time.Now()
		res := search(t, c, loadVirtual, "(uid="+uid+")", "uid", "cn", "mail", "memberOf")
		byUID = append(byUID, time.Since(s))
		if len(res.Entries) != 1 {
			t.Fatalf("search %d: %s: %d entries", i, uid, len(res.Entries))
		}
	}
	note("search by uid (%d, one connection): p50 %v, p95 %v, max %v", loadSearches, pct(byUID, 50).Round(10*time.Microsecond), pct(byUID, 95).Round(10*time.Microsecond), slices.Max(byUID).Round(10*time.Microsecond))

	// All users, paged by 500.
	start = time.Now()
	all, err := c.SearchWithPaging(ldap.NewSearchRequest(loadVirtual, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		"(objectClass=inetOrgPerson)", []string{"uid", "mail", "memberOf"}, nil), 500)
	if err != nil || len(all.Entries) != loadUsers+20 {
		t.Fatalf("all users: %d, %v", len(all.Entries), err)
	}
	note("all %d users with memberOf, pages of 500: %v", len(all.Entries), time.Since(start).Round(time.Millisecond))
	// The users of one group, as an application finds them: by memberOf
	// (direct and nested members, member_of = "nested").
	// The users of a virtual group, as an application finds them: by
	// memberOf; and the entry of a group with its members.
	byGroup := make([]time.Duration, 0, loadVGroups)
	found := 0
	for v := range loadVGroups {
		dn := fmt.Sprintf("cn=vg%02d,%s", v, loadVGroupDN)
		s := time.Now()
		res := search(t, c, loadVirtual, "(memberOf="+ldap.EscapeFilter(dn)+")", "uid")
		byGroup = append(byGroup, time.Since(s))
		found += len(res.Entries)
	}
	if found == 0 {
		t.Fatal("no user found by memberOf")
	}
	note("users of one virtual group by memberOf (%d groups, %d users found): p50 %v, p95 %v", loadVGroups, found, pct(byGroup, 50).Round(10*time.Microsecond), pct(byGroup, 95).Round(10*time.Microsecond))
	start = time.Now()
	res := search(t, c, "cn=everyone,"+loadVGroupDN, "(objectClass=*)", "member")
	if len(res.Entries) != 1 || len(res.Entries[0].GetAttributeValues("member")) != loadUsers+20 {
		t.Fatalf("everyone: %d entries", len(res.Entries))
	}
	note("the group of all users with its %d members: %v", loadUsers+20, time.Since(start).Round(time.Millisecond))

	// Binds with the own password: one after another, then 8 at once.
	binds := make([]time.Duration, 0, loadSigners)
	for i := range loadSigners {
		s := time.Now()
		if err := r.userBind(t, fmt.Sprintf("user%05d", i*50), loadPW(i)); err != nil {
			t.Fatalf("bind %d: %v", i, err)
		}
		binds = append(binds, time.Since(s))
	}
	note("bind with an own password (%d, a new connection each): p50 %v, p95 %v", loadSigners, pct(binds, 50).Round(time.Millisecond), pct(binds, 95).Round(time.Millisecond))

	var mu sync.Mutex
	var par []time.Duration
	var failed int
	var wg sync.WaitGroup
	start = time.Now()
	for w := range loadParallel {
		conn := r.ldaps(t)
		wg.Go(func() {
			for i := w; i < loadSigners; i += loadParallel {
				s := time.Now()
				err := conn.Bind(fmt.Sprintf("user%05d", i*50), loadPW(i))
				mu.Lock()
				par = append(par, time.Since(s))
				if err != nil {
					failed++
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	wall := time.Since(start)
	if failed > 0 {
		t.Errorf("%d of %d parallel binds failed", failed, loadSigners)
	}
	note("binds %d at once (%d): %.1f per second, p50 %v, p95 %v", loadParallel, loadSigners, float64(loadSigners)/wall.Seconds(), pct(par, 50).Round(time.Millisecond), pct(par, 95).Round(time.Millisecond))

	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	cur, peak := peakRSS(t)
	note("memory of the process (daemon and test client): resident %s now, %s at the peak; Go heap in use %s", mib(cur), mib(peak), mib(int64(ms.HeapInuse)))
	if peak >= memLimit {
		t.Errorf("peak resident memory %s is not inside the limit of the container (%s, GOMEMLIMIT %s)", mib(peak), mib(memLimit), mib(goLimit))
	}
	if out := os.Getenv("ALDAP_TEST_LOAD_REPORT"); out != "" {
		if err := os.WriteFile(out, []byte(strings.Join(report, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
