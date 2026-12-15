package upstream

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
)

// adRefusal is the answer of Active Directory to a bind refused with the
// data code.
func adRefusal(code string) error {
	return ldap.NewError(ldap.LDAPResultInvalidCredentials,
		fmt.Errorf("80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data %s, v4563", code))
}

// TestCause_Classes covers the classes of TESTING.md 227: every cause of
// unavailability gets its class, codes and text, and only the
// credential codes stop the binds of the service account.
func TestCause_Classes(t *testing.T) {
	dns := &net.DNSError{Err: "no such host", Name: "dc1.example.org", IsNotFound: true}
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
	for _, tc := range []struct {
		name       string
		err        error
		bind       bool // the result of the bind of the service account
		class      string
		code       int
		data       string
		refusal    bool
		credential bool
		text       string
	}{
		{name: "dns", err: fmt.Errorf("connect ldaps://dc1: %w", dns), class: CauseDNS, text: "does not resolve"},
		{name: "refused", err: fmt.Errorf("connect ldaps://dc1: %w", refused), class: CauseConnectRefused, text: "refused the connection"},
		{name: "timeout", err: fmt.Errorf("connect ldaps://dc1: %w", context.DeadlineExceeded), class: CauseTimeout, text: "in time"},
		{name: "dns timeout", err: &net.DNSError{Err: "i/o timeout", Name: "dc1.example.org", IsTimeout: true}, class: CauseDNS},
		{name: "tls", err: fmt.Errorf("tls ldaps://dc1: %w", tlsFailure{x509.UnknownAuthorityError{}}), class: CauseTLS, text: "TLS"},
		{name: "network", err: errNet, class: CauseConnect},
		{name: "rootdse", err: errors.New("rootdse: empty response"), class: CauseError},
		{name: "bind network", err: errNet, bind: true, class: CauseConnect},
		{name: "bind timeout", err: ldap.NewError(ldap.LDAPResultTimeout, errors.New("timed out")), bind: true, class: CauseTimeout},
		{name: "52e", err: adRefusal("52e"), bind: true, class: CauseServiceBind, code: 49, data: "52e", refusal: true, credential: true, text: "invalid password (AD 52e)"},
		{name: "525", err: adRefusal("525"), bind: true, class: CauseServiceBind, code: 49, data: "525", refusal: true, credential: true, text: "no such account"},
		{name: "530", err: adRefusal("530"), bind: true, class: CauseServiceBind, code: 49, data: "530", refusal: true, text: "at this time"},
		{name: "531", err: adRefusal("531"), bind: true, class: CauseServiceBind, code: 49, data: "531", refusal: true, text: "workstation"},
		{name: "532", err: adRefusal("532"), bind: true, class: CauseServiceBind, code: 49, data: "532", refusal: true, credential: true, text: "password expired"},
		{name: "533", err: adRefusal("533"), bind: true, class: CauseServiceBind, code: 49, data: "533", refusal: true, credential: true, text: "account disabled"},
		{name: "701", err: adRefusal("701"), bind: true, class: CauseServiceBind, code: 49, data: "701", refusal: true, credential: true, text: "account expired"},
		{name: "773", err: adRefusal("773"), bind: true, class: CauseServiceBind, code: 49, data: "773", refusal: true, credential: true, text: "must be changed"},
		{name: "775", err: adRefusal("775"), bind: true, class: CauseServiceBind, code: 49, data: "775", refusal: true, credential: true, text: "locked out"},
		{name: "other AD code", err: adRefusal("568"), bind: true, class: CauseServiceBind, code: 49, data: "568", refusal: true, text: "(AD 568)"},
		{name: "49 without a code", err: ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("invalid credentials")), bind: true, class: CauseServiceBind, code: 49, refusal: true, credential: true},
		{name: "stronger auth", err: ldap.NewError(ldap.LDAPResultStrongAuthRequired, errors.New("signing required")), bind: true, class: CauseStrongerAuth, code: 8, refusal: true, text: "LDAP signing"},
		{name: "confidentiality", err: ldap.NewError(ldap.LDAPResultConfidentialityRequired, errors.New("tls required")), bind: true, class: CauseStrongerAuth, code: 13, refusal: true},
		{name: "busy", err: ldap.NewError(ldap.LDAPResultBusy, errors.New("busy")), bind: true, class: CauseServiceBind, code: 51, refusal: true, text: "Busy"},
		{name: "unwilling", err: ldap.NewError(ldap.LDAPResultUnwillingToPerform, errors.New("no")), bind: true, class: CauseServiceBind, code: 53, refusal: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, answered := classify(tc.err), false
			if tc.bind {
				c, answered = serviceBindCause(tc.err)
			}
			if c.Class != tc.class || c.ResultCode != tc.code || c.ADData != tc.data || answered != tc.refusal ||
				c.Refusal() != tc.refusal || c.Credential() != tc.credential || !strings.Contains(c.Text(), tc.text) {
				t.Errorf("cause = %+v answered=%v refusal=%v credential=%v text %q", c, answered, c.Refusal(), c.Credential(), c.Text())
			}
		})
	}
}

// serviceBinds counts the binds of the service account the fake servers
// received.
func serviceBinds(fss []*fakeServer) []int {
	out := make([]int, len(fss))
	for i, fs := range fss {
		_, out[i], _ = fs.counts()
	}
	return out
}

// TestServiceRefusal_CredentialsSuspend covers TESTING.md 227: after the
// directory refused the credentials of the service account, no path binds
// it again for N health intervals (health check, pool, synchronization,
// the search before a bind, user binds); the upstream is refused as a
// whole, and a check after the refusal binds once again.
func TestServiceRefusal_CredentialsSuspend(t *testing.T) {
	cfg := testConfig("ldap://a", "ldap://b")
	u, fss, ev := newFake(t, cfg, 2, 2)
	for _, fs := range fss {
		fs.passwords["cn=svc,dc=x"] = "rotated"
	}
	ctx := context.Background()
	_, err := u.Search(ctx, SearchRequest{Base: "dc=x"})
	var rf *RefusalError
	if !errors.As(err, &rf) || !rf.Suspended || rf.Cause.ADData != "52e" || errors.Is(err, ErrUnavailable) {
		t.Fatalf("first search: %v", err)
	}
	if strings.Contains(err.Error(), "cn=svc") || strings.Contains(err.Error(), "svc-pw") {
		t.Fatalf("the refusal names the account or its password: %v", err)
	}
	before := serviceBinds(fss)
	if !slices.Equal(before, []int{1, 0}) {
		t.Fatalf("binds after the refusal = %v", before)
	}
	const intervals = 10
	for range intervals {
		for _, s := range u.servers {
			u.healthCheck(ctx, s)
		}
		for name, op := range map[string]func() error{
			"search":      func() error { _, err := u.Search(ctx, SearchRequest{Base: "dc=x"}); return err },
			"user bind":   func() error { return u.UserBind(ctx, "cn=user,dc=x", "user-pw") },
			"root DSE":    func() error { _, err := u.RootDSE(ctx); return err },
			"audit":       func() error { _, err := u.AuditServiceAccount(ctx); return err },
			"pool dialer": func() error { _, err := u.serviceDialer(u.servers[1])(ctx); return err },
		} {
			if err := op(); !errors.Is(err, ErrServiceRefused) {
				t.Fatalf("%s while suspended: %v", name, err)
			}
		}
	}
	if got := serviceBinds(fss); !slices.Equal(got, before) {
		t.Fatalf("binds during %d intervals = %v, want %v", intervals, got, before)
	}
	if !u.Refused() || u.Healthy() {
		t.Fatal("the upstream is not refused as a whole")
	}
	st := u.Status()
	if st[0].State != StateRefused || st[0].Cause == nil || st[0].Cause.ADData != "52e" || !st[0].Suspended || !st[1].Suspended || st[1].State != StateUnknown {
		t.Fatalf("status = %+v", st)
	}
	if ev.count(EventServiceBindSuspended) != 1 || ev.count(EventUpstreamDown) != 1 {
		t.Fatalf("events = %v", ev.kinds())
	}
	ev.mu.Lock()
	for _, e := range ev.events {
		if e.Kind == EventServiceBindSuspended && (e.Data["ad_data"] != "52e" || e.Server != "ldap://a:389" || e.Level != "high") {
			t.Errorf("suspended event = %+v", e)
		}
		if e.Kind == EventUpstreamDown && (e.Data["state"] != "refused" || e.Data["class"] != CauseServiceBind || e.Data["reason_code"] != 49) {
			t.Errorf("down event = %+v", e)
		}
	}
	ev.mu.Unlock()

	// Checked again with the secret still wrong: one bind, suspended again.
	u.Resume()
	if _, err := u.Search(ctx, SearchRequest{Base: "dc=x"}); !errors.Is(err, ErrServiceRefused) {
		t.Fatalf("search after the check: %v", err)
	}
	if got := serviceBinds(fss); got[0]+got[1] != before[0]+before[1]+1 {
		t.Fatalf("binds after one check = %v", got)
	}
	// The directory accepts the account again: access returns.
	for _, fs := range fss {
		fs.mu.Lock()
		fs.passwords["cn=svc,dc=x"] = "svc-pw"
		fs.mu.Unlock()
	}
	u.Resume()
	if _, err := u.Search(ctx, SearchRequest{Base: "dc=x"}); err != nil {
		t.Fatalf("search after the secret was fixed: %v", err)
	}
	if u.Refused() || u.Status()[0].Suspended {
		t.Fatalf("still refused: %+v", u.Status())
	}
}

// TestServiceRefusal_OtherCauses: a refusal without a credential code
// (530 or signing required) refuses the upstream but keeps checking it;
// the first successful bind of the health check lifts it. A one-time
// failure of DNS is not a refusal and does not stop the binds.
func TestServiceRefusal_OtherCauses(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		err   error
		class string
	}{
		{"530", adRefusal("530"), CauseServiceBind},
		{"signing required", ldap.NewError(ldap.LDAPResultStrongAuthRequired, errors.New("00002028: LdapErr: DSID-0C090259, comment: The server requires binds to turn on integrity checking")), CauseStrongerAuth},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, fss, ev := newFake(t, testConfig("ldap://a", "ldap://b"), 1, 1)
			fss[1].bindErr = tc.err
			u.healthCheck(ctx, u.servers[1])
			if !u.Refused() || u.Status()[1].State != StateRefused || u.Status()[1].Suspended || u.Status()[1].Cause.Class != tc.class {
				t.Fatalf("status = %+v", u.Status())
			}
			// A refusal by one server refuses the whole upstream, though
			// the other one accepts the account.
			if err := u.UserBind(ctx, "user@example.org", "user-pw"); !errors.Is(err, ErrServiceRefused) {
				t.Fatalf("user bind: %v", err)
			}
			_, before, _ := fss[1].counts()
			for range 3 {
				u.healthCheck(ctx, u.servers[1])
			}
			if _, after, _ := fss[1].counts(); after != before+3 {
				t.Fatalf("health checks bound %d times, want 3", after-before)
			}
			fss[1].mu.Lock()
			fss[1].bindErr = nil
			fss[1].mu.Unlock()
			u.healthCheck(ctx, u.servers[1])
			if u.Refused() || u.Status()[1].State != StateUp {
				t.Fatalf("after a successful bind: %+v", u.Status())
			}
			if ev.count(EventUpstreamUp) != 1 || ev.count(EventServiceBindSuspended) != 0 {
				t.Fatalf("events = %v", ev.kinds())
			}
		})
	}
	t.Run("dns", func(t *testing.T) {
		cfg := testConfig("ldap://a")
		cfg.Failover.FailThreshold = 1
		u, fss, _ := newFake(t, cfg, 1)
		fss[0].dialErr = fmt.Errorf("connect ldap://a: %w", &net.DNSError{Err: "i/o timeout", Name: "a", IsTimeout: true})
		u.healthCheck(ctx, u.servers[0])
		st := u.Status()[0]
		if u.Refused() || st.State != StateDown || st.Cause == nil || st.Cause.Class != CauseDNS {
			t.Fatalf("status = %+v", st)
		}
		if _, err := u.Search(ctx, SearchRequest{Base: "dc=x"}); !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrServiceRefused) {
			t.Fatalf("search while the name does not resolve: %v", err)
		}
		fss[0].dialErr = nil
		u.healthCheck(ctx, u.servers[0])
		u.healthCheck(ctx, u.servers[0])
		if _, binds, _ := fss[0].counts(); binds != 2 || u.Status()[0].State != StateUp {
			t.Fatalf("binds %d, status %+v", binds, u.Status()[0])
		}
	})
}

// TestServiceRefusal_Check covers the rows of aldap check (TESTING.md
// 227): connect, bind and rootdse for every server with the cause, at
// most one bind per server and none after a refusal of the credentials.
func TestServiceRefusal_Check(t *testing.T) {
	cfg := testConfig("ldap://a", "ldap://b", "ldap://c")
	cfg.AuditServiceAccount = true
	u, fss, _ := newFake(t, cfg, 1, 1, 1)
	fss[0].dialErr = fmt.Errorf("connect ldap://a: %w", &net.DNSError{Err: "no such host", Name: "a", IsNotFound: true})
	fss[1].passwords["cn=svc,dc=x"] = "rotated"
	got := map[string]Finding{}
	findings := u.Check(context.Background(), []string{"dc=x"})
	order := make([]string, 0, len(findings))
	for _, f := range findings {
		key := strings.TrimSuffix(strings.TrimPrefix(f.Server, "ldap://"), ":389") + " " + f.Check
		got[key] = f
		order = append(order, key)
	}
	want := []string{"a connect", "b connect", "b bind", "b rootdse", "c connect", "c bind", "c rootdse"}
	if !slices.Equal(order, want) {
		t.Fatalf("rows %v, want %v", order, want)
	}
	if f := got["a connect"]; f.OK || !strings.Contains(f.Msg, "does not resolve") {
		t.Errorf("a connect: %+v", f)
	}
	if f := got["b bind"]; f.OK || !strings.Contains(f.Msg, "invalid password (AD 52e)") {
		t.Errorf("b bind: %+v", f)
	}
	if f := got["c bind"]; f.OK || !strings.Contains(f.Msg, "not tried") || !got["c rootdse"].OK || !got["b rootdse"].OK {
		t.Errorf("c bind %+v, rootdse %+v %+v", f, got["c rootdse"], got["b rootdse"])
	}
	if b := serviceBinds(fss); !slices.Equal(b, []int{0, 1, 0}) {
		t.Fatalf("binds = %v, want one on b", b)
	}
}

// TestServiceRefusal_Timeout: a bind that gets no answer in time is a
// failure of the server, not a refusal.
func TestServiceRefusal_Timeout(t *testing.T) {
	cfg := testConfig("ldap://a")
	cfg.Failover.FailThreshold = 1
	u, fss, _ := newFake(t, cfg, 1)
	fss[0].bindErr = ldap.NewError(ldap.ErrorNetwork, fmt.Errorf("read: %w", context.DeadlineExceeded))
	u.healthCheck(context.Background(), u.servers[0])
	st := u.Status()[0]
	if u.Refused() || st.State != StateDown || st.Cause == nil || st.Cause.Class != CauseTimeout {
		t.Fatalf("status = %+v", st)
	}
}

// TestCause_RealDialer: the dialer marks a failed TLS handshake, so the
// status says "TLS failed" and not "the connection failed"; a closed
// port is a refused connection (TESTING.md 227).
func TestCause_RealDialer(t *testing.T) {
	ts := httptest.NewUnstartedServer(nil)
	ts.StartTLS()
	t.Cleanup(ts.Close)
	closed, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closed.Addr().String()
	_ = closed.Close()

	cfg := config.DefaultUpstream()
	tc, err := buildTLSConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tc.RootCAs = x509.NewCertPool() // the test server's certificate is not trusted
	d := &dialer{cfg: cfg, tls: tc}
	for _, tt := range []struct {
		url, class string
	}{
		{"ldaps://" + ts.Listener.Addr().String(), CauseTLS},
		{"ldap://" + closedAddr, CauseConnectRefused},
	} {
		su, err := ParseServerURL(tt.url)
		if err != nil {
			t.Fatal(err)
		}
		c, err := d.dial(context.Background(), su)
		if err == nil {
			_ = c.Close()
			t.Fatalf("%s: dial succeeded", tt.url)
		}
		if got := classify(err); got.Class != tt.class || got.Refusal() {
			t.Errorf("%s: %v → %+v, want class %s", tt.url, err, got, tt.class)
		}
	}
}
