package webapi

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"aldap/internal/totp"
)

// Addresses of the tests of places: a stranger, and the person in another
// network.
const (
	strangerIP = "203.0.113.99"
	roamingIP  = "198.51.100.40"
)

// guess types a wrong password under a name from addr.
func (e *env) guess(name, addr string, k browserKey) resp {
	e.t.Helper()
	return e.do(req{method: "POST", path: portalPrefix + "login", token: portalToken, addr: addr,
		body: PortalLoginRequest{Username: name, Password: "Not-The-Password-7", Key: k.text}})
}

// opens reports whether the right password signs name in from addr.
func (e *env) opens(name, password, addr string, k browserKey) bool {
	e.t.Helper()
	return e.do(req{method: "POST", path: portalPrefix + "login", token: portalToken, addr: addr,
		body: PortalLoginRequest{Username: name, Password: password, Key: k.text}}).status == http.StatusOK
}

// TestPlaces_Network: wrong passwords typed under the name of a person
// elsewhere close the page there and not for the network the person
// signed in from; that network has the same limit of its own.
func TestPlaces_Network(t *testing.T) {
	t.Parallel()
	e, _ := pageEnv(t, withLimits(3, 100))
	if !e.opens("uma", umaPass, browserIP, browserKey{}) {
		t.Fatal("the first sign-in")
	}
	for range 3 {
		e.guess("uma", strangerIP, browserKey{})
	}
	if e.opens("uma", umaPass, strangerIP, browserKey{}) || e.opens("uma", umaPass, roamingIP, browserKey{}) {
		t.Error("after three wrong passwords the name opens in a network the person never signed in from")
	}
	if !e.opens("uma", umaPass, browserIP, browserKey{}) {
		t.Fatal("strangers closed the page for the person")
	}
	for range 3 {
		e.guess("uma", browserIP, browserKey{})
	}
	if e.opens("uma", umaPass, browserIP, browserKey{}) {
		t.Error("the network of the person has no limit")
	}
	// The other person of that network is not affected.
	if !e.opens("victor", victorPass, browserIP, browserKey{}) {
		t.Error("the lock of one name closed another")
	}
}

// TestPlaces_OnlyComplete: the password alone does not make a network
// known where a code is still missing.
func TestPlaces_OnlyComplete(t *testing.T) {
	t.Parallel()
	e, _ := pageEnv(t, withLimits(3, 100))
	l := e.keySignIn("victor", victorPass, browserKey{}, strangerIP)
	if l.Step != StepTOTP {
		t.Fatalf("step %q", l.Step)
	}
	if e.s.networks.has("k-victor", strangerIP, e.clk.now()) {
		t.Fatal("a sign-in without its code made the network known")
	}
	if r := e.pageFrom(l, strangerIP, "POST", "login/code", CodeRequest{Code: e.codeOf(victorSecret)}); r.status != http.StatusOK {
		t.Fatalf("the code: %d %s", r.status, r.body)
	}
	if !e.s.networks.has("k-victor", strangerIP, e.clk.now()) {
		t.Error("the complete sign-in did not make the network known")
	}
}

// TestPlaces_Browser: a trusted browser of the person is told by its key
// in any network, and only as theirs.
func TestPlaces_Browser(t *testing.T) {
	t.Parallel()
	f := newFakeBrowsers()
	e, _ := pageEnv(t, withLimits(3, 100), withPrivacy(informed(90, "k-victor", "k-uma")), withBrowsers(f))
	e.userCode(e.keySignIn("victor", victorPass, testKey, browserIP))
	if f.count() != 1 {
		t.Fatalf("%d browsers", f.count())
	}
	e.clk.add(totp.Period)
	for range 3 {
		e.guess("victor", strangerIP, browserKey{})
		e.guess("uma", strangerIP, browserKey{})
	}
	if e.opens("victor", victorPass, roamingIP, browserKey{}) {
		t.Error("the name opens elsewhere without the browser")
	}
	if !e.opens("victor", victorPass, roamingIP, testKey) {
		t.Error("strangers closed the page for the trusted browser")
	}
	if e.opens("uma", umaPass, roamingIP, testKey) {
		t.Error("the browser of one person counts for another")
	}
}

// TestPlaces_Forget: with the account its networks and the counters of
// every place go.
func TestPlaces_Forget(t *testing.T) {
	t.Parallel()
	e, _ := pageEnv(t, withLimits(3, 100))
	if !e.opens("uma", umaPass, browserIP, browserKey{}) {
		t.Fatal("the first sign-in")
	}
	for range 3 {
		e.guess("uma", browserIP, browserKey{})
		e.guess("uma", strangerIP, browserKey{})
	}
	e.s.ForgetAccount("k-uma", "uma")
	if e.s.networks.has("k-uma", browserIP, e.clk.now()) {
		t.Error("the network of a forgotten account stays")
	}
	for _, addr := range []string{browserIP, strangerIP} {
		if !e.opens("uma", umaPass, addr, browserKey{}) {
			t.Errorf("a counter of the forgotten account holds for %s", addr)
		}
	}
}

func TestNetworks(t *testing.T) {
	t.Parallel()
	n, now := newNetworks(), time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	n.add("", browserIP, now)
	n.add("k", "", now)
	if len(n.m) != 0 {
		t.Fatal("nothing is noted without an account or an address")
	}
	for i := range maxNetworks + 1 {
		n.add("k", fmt.Sprintf("192.0.2.%d", i+1), now.Add(time.Duration(i)*time.Minute))
	}
	if len(n.m["k"]) != maxNetworks || n.has("k", "192.0.2.1", now) || !n.has("k", "192.0.2.2", now) {
		t.Errorf("the address not used longest goes first: %v", n.m["k"])
	}
	// IPv6 counts by /64, as in the limits.
	n.add("six", "2001:db8:1:2::10", now)
	if !n.has("six", "2001:db8:1:2:ffff::1", now) || n.has("six", "2001:db8:1:3::10", now) {
		t.Error("IPv6 addresses")
	}
	if !n.has("six", "2001:db8:1:2::10", now.Add(networkTerm-time.Second)) || n.has("six", "2001:db8:1:2::10", now.Add(networkTerm)) {
		t.Error("the term of an address")
	}
	n.sweep(now.Add(networkTerm + time.Minute))
	if _, ok := n.m["six"]; ok || len(n.m["k"]) != maxNetworks-1 {
		t.Errorf("after the sweep: %v", n.m)
	}
	n.forget("k")
	if len(n.m) != 0 {
		t.Errorf("after forgetting: %v", n.m)
	}
}
