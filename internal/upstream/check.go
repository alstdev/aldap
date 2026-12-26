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
)

// Finding is one result of Check (`aldap check --online`).
type Finding struct {
	// Server is the server URL ("" for upstream-wide findings).
	Server string `json:"server,omitempty"`
	// Check names the probe: connect, bind, rootdse, base, audit.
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
func (u *Upstream) Check(ctx context.Context, bases []string) []Finding {
	var out []Finding
	refused := ""
	for _, s := range u.servers {
		f, credential := u.checkServer(ctx, s.url, bases, refused)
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
// each with its result and cause, then the bases. refused names the
// server that already refused the credentials of the service account:
// this one is then not bound. It reports a refusal of the credentials.
func (u *Upstream) checkServer(ctx context.Context, srv ServerURL, bases []string, refused string) ([]Finding, bool) {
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
	return out, false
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
