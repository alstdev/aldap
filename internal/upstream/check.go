package upstream

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/ciphers"
	"aldap/internal/identity"
)

// Finding is one result of Check (`aldap check --online`).
type Finding struct {
	// Server is the server URL ("" for upstream-wide findings).
	Server string `json:"server,omitempty"`
	// Check names the probe: connect, bind, rootdse, base, identifier, audit.
	Check string `json:"check"`
	// OK is false for an error; Warn marks a non-fatal finding.
	OK   bool   `json:"ok"`
	Warn bool   `json:"warn,omitempty"`
	Msg  string `json:"msg,omitempty"`
}

// String renders the finding for a report.
func (f Finding) String() string {
	where := f.Check
	if f.Server != "" {
		where = f.Server + " " + f.Check
	}
	return where + ": " + f.Msg
}

// Check connects to every server, binds the service account, reads the root
// DSE, verifies each base with a base-scope search and audits the service
// account (SPEC §3.5 --online). It uses fresh connections and never starts
// the health loops. The service account binds at most once per server;
// after the directory refused its credentials it binds no more (SPEC
// §32.4): another bind would only count towards a lockout of the account.
//
// people are subtrees with the people of the applications: of each the
// identifiers are read by which the records of the people are kept (SPEC
// §50.2, rule 2).
func (u *Upstream) Check(ctx context.Context, bases []string, people ...People) []Finding {
	var out []Finding
	refused := ""
	for _, s := range u.servers {
		f, credential := u.checkServer(ctx, s.url, bases, people, refused)
		out = append(out, f...)
		if credential && refused == "" {
			refused = s.url.String()
		}
	}
	if refused != "" {
		return out
	}
	if u.cfg.AuditServiceAccount && u.cfg.BindDN != "" {
		groups, err := u.AuditServiceAccount(ctx)
		switch {
		case errors.Is(err, errGenericGroups):
			out = append(out, Finding{Check: "audit", OK: true, Msg: err.Error()})
		case errors.Is(err, ErrNotAudited):
			out = append(out, Finding{Check: "audit", Warn: true, Msg: err.Error() + "; check its groups by hand"})
		case err != nil:
			out = append(out, Finding{Check: "audit", Warn: true, Msg: fmt.Sprintf("service account audit failed: %v", err)})
		case len(groups) > 0:
			out = append(out, Finding{Check: "audit", Warn: true, Msg: "service account is a member of " + strings.Join(groups, "; ")})
		default:
			out = append(out, Finding{Check: "audit", OK: true, Msg: "service account is not in an administrative group"})
		}
	}
	return out
}

// checkServer checks one server: the rows connect, bind and rootdse,
// each with its result and cause, then the bases and the people. refused names the
// server that already refused the credentials of the service account:
// this one is then not bound. It reports a refusal of the credentials.
func (u *Upstream) checkServer(ctx context.Context, srv ServerURL, bases []string, people []People, refused string) ([]Finding, bool) {
	url := srv.String()
	budget := time.Duration(u.cfg.Timeouts.Connect + u.cfg.Timeouts.Bind + u.cfg.Timeouts.Search)
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	c, err := u.dial(ctx, srv)
	if err != nil {
		return []Finding{{Server: url, Check: "connect", Msg: fmt.Sprintf("%s: %v", classify(err).Text(), err)}}, false
	}
	defer closeQuietly(c, u.log)
	out := []Finding{{Server: url, Check: "connect", OK: true, Msg: connectedAs(c)}}
	switch {
	case u.cfg.BindDN == "":
	case refused != "":
		out = append(out, Finding{Server: url, Check: "bind", Msg: "not tried: " + refused + " refused the credentials of the service account"})
	default:
		c.SetTimeout(time.Duration(u.cfg.Timeouts.Bind))
		if err := c.Bind(u.cfg.BindDN, u.password); err != nil {
			cause, answered := serviceBindCause(err)
			out = append(out, Finding{Server: url, Check: "bind", Msg: fmt.Sprintf("service bind failed: %s: %v", cause.Text(), err)})
			if !answered {
				return out, false
			}
			// The server answered: its root DSE is still read anonymously,
			// to tell what it is; the bases are not.
			c.SetTimeout(time.Duration(u.cfg.Timeouts.Search))
			return append(out, u.checkRootDSE(c, url)...), cause.Credential()
		}
		out = append(out, Finding{Server: url, Check: "bind", OK: true, Msg: "service bind ok"})
	}
	c.SetTimeout(time.Duration(u.cfg.Timeouts.Search))
	out = append(out, u.checkRootDSE(c, url)...)
	if refused != "" {
		return out, false
	}
	for _, b := range bases {
		_, err := c.Search(ldap.NewSearchRequest(b, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false, PresentAll, []string{"1.1"}, nil))
		if err != nil {
			out = append(out, Finding{Server: url, Check: "base", Msg: fmt.Sprintf("%s: %v", b, err)})
			continue
		}
		out = append(out, Finding{Server: url, Check: "base", OK: true, Msg: b + " ok"})
	}
	for _, p := range people {
		out = append(out, u.checkPeople(c, url, p))
	}
	return out, false
}

// People is a subtree with the people of an application.
type People struct {
	Base, Filter string
}

// checkedPeople is how many people of a subtree Check reads at most.
const checkedPeople = 200

// checkPeople is the identifier row of a server: whether the service account
// sees the identifiers of the people of a subtree. Without one a person does
// not sign in where Insigno keeps records.
func (u *Upstream) checkPeople(c ldapConn, url string, p People) Finding {
	out := Finding{Server: url, Check: "identifier"}
	scheme := identity.Of(u.cfg.Kind)
	res, err := c.Search(ldap.NewSearchRequest(p.Base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, checkedPeople, 0, false, p.Filter, []string{scheme.Attr()}, nil))
	if err != nil && (res == nil || !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded)) {
		out.Msg = fmt.Sprintf("%s: %v", p.Base, err)
		return out
	}
	with := 0
	for _, e := range res.Entries {
		if _, ok := scheme.Read(convertEntry(e).Get(scheme.Attr())); ok {
			with++
		}
	}
	const advice = "a person without it does not sign in; give the service account the right to read it, and where it has the right, let the directory create it (docs/upstream.md)"
	switch n := len(res.Entries); {
	case n == 0:
		out.OK, out.Msg = true, fmt.Sprintf("%s: no people found, so their %s is not checked", p.Base, scheme.Attr())
	case with == n:
		out.OK, out.Msg = true, fmt.Sprintf("%s: %s of the %d people read", p.Base, scheme.Attr(), n)
	case with == 0:
		out.Msg = fmt.Sprintf("%s: the service account sees %s of none of the %d people read: %s", p.Base, scheme.Attr(), n, advice)
	default:
		out.OK, out.Warn, out.Msg = true, true, fmt.Sprintf("%s: the service account sees no %s of %d of the %d people read: %s", p.Base, scheme.Attr(), n-with, n, advice)
	}
	return out
}

// connectedAs is the text of a connection that stands: the version of TLS
// and the cipher suite agreed with the server (SPEC §43.3).
func connectedAs(c ldapConn) string {
	st, ok := c.TLSConnectionState()
	if !ok {
		return "connected without TLS"
	}
	s := "connected, " + tls.VersionName(st.Version) + ", " + tls.CipherSuiteName(st.CipherSuite)
	if ciphers.CBC(st.CipherSuite) {
		s += " (an old suite, AES-CBC, chosen by the server)"
	}
	return s
}

// checkRootDSE is the rootdse row of a server.
func (u *Upstream) checkRootDSE(c ldapConn, url string) []Finding {
	var out []Finding
	root, err := c.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false, PresentAll, []string{"defaultNamingContext", "namingContexts", "supportedControl"}, nil))
	switch {
	case err != nil:
		out = append(out, Finding{Server: url, Check: "rootdse", Msg: err.Error()})
	case len(root.Entries) == 0:
		out = append(out, Finding{Server: url, Check: "rootdse", Msg: "empty root DSE"})
	default:
		e := convertEntry(root.Entries[0])
		nc := e.First("defaultNamingContext")
		out = append(out, Finding{Server: url, Check: "rootdse", OK: true, Msg: "defaultNamingContext=" + nc})
		if u.cfg.BaseDN != "" && nc != "" && !strings.EqualFold(nc, u.cfg.BaseDN) {
			out = append(out, Finding{Server: url, Check: "rootdse", OK: true, Warn: true, Msg: fmt.Sprintf("base_dn %q differs from defaultNamingContext %q", u.cfg.BaseDN, nc)})
		}
		if u.cfg.Kind == "ad" && !contains(e.Get("supportedControl"), ldap.ControlTypePaging) {
			out = append(out, Finding{Server: url, Check: "rootdse", OK: true, Warn: true, Msg: "paged results control not advertised"})
		}
	}
	return out
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
