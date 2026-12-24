package upstream

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
)

// TestStage38b_AuditNotChecked: a service account the directory cannot tell
// about is said to be not checked, never to have passed: in the log and in
// the rows of aldap check.
func TestStage38b_AuditNotChecked(t *testing.T) {
	noSID := func(fs *fakeServer) {
		adDirectory(fs)
		full := fs.answer
		fs.answer = func(req *ldap.SearchRequest) []*ldap.Entry {
			if req.BaseDN == "cn=svc,dc=x" {
				return []*ldap.Entry{ldap.NewEntry(req.BaseDN, map[string][]string{"primaryGroupID": {"513"}})}
			}
			return full(req)
		}
	}
	hidden := func(name string) func(fs *fakeServer) {
		return func(fs *fakeServer) {
			adDirectory(fs)
			full := fs.answer
			fs.answer = func(req *ldap.SearchRequest) []*ldap.Entry {
				if name == "account" && req.BaseDN == "cn=svc,dc=x" || name == "group" && strings.HasPrefix(req.Filter, "(objectSid=") {
					return nil
				}
				return full(req)
			}
		}
	}
	for name, tc := range map[string]struct {
		kind  string
		setup func(fs *fakeServer)
		msg   string
		warn  bool
	}{
		"generic":              {"generic", func(*fakeServer) {}, `the administrative groups of a kind = "generic" directory are not known`, false},
		"entry_unreadable":     {"ad", hidden("account"), "cannot read its own entry", true},
		"sid_unreadable":       {"ad", noSID, "cannot read its own objectSid and primaryGroupID", true},
		"primary_group_hidden": {"ad", hidden("group"), "cannot read its primary group", true},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			cfg := testConfig("ldap://a")
			cfg.Kind, cfg.AuditServiceAccount = tc.kind, true
			u, fss, _ := newFake(t, cfg, 0)
			tc.setup(fss[0])
			if g, err := u.AuditServiceAccount(ctx); !errors.Is(err, ErrNotAudited) || len(g) != 0 {
				t.Fatalf("audit: %v, %v", g, err)
			}
			found := false
			for _, f := range u.Check(ctx, nil) {
				if f.Check == "audit" {
					found = true
					if f.Warn != tc.warn || !strings.Contains(f.Msg, "service account not checked") || !strings.Contains(f.Msg, tc.msg) {
						t.Errorf("row of the check: %+v", f)
					}
				}
			}
			if !found {
				t.Error("no row of the check")
			}
			logs := &logCapture{}
			u.log = logs.logger()
			u.runAudit(ctx)
			if !logs.contains("service account not checked") || logs.contains("passed") {
				t.Error("the log does not say that the account was not checked")
			}
		})
	}
	// The group of a hidden primary group still counts when it is an
	// administrative one.
	u, fss, _ := newFake(t, testConfig("ldap://a"), 0)
	adDirectory(fss[0], "CN=Administrators,CN=Builtin,dc=x")
	full := fss[0].answer
	fss[0].answer = func(req *ldap.SearchRequest) []*ldap.Entry {
		if strings.HasPrefix(req.Filter, "(objectSid=") {
			return nil
		}
		return full(req)
	}
	if g, err := u.AuditServiceAccount(context.Background()); err != nil || len(g) != 1 {
		t.Errorf("audit with a hidden primary group: %v, %v", g, err)
	}
}

// TestStage38b_AuditGivesUp: a directory that never answered the check
// leaves a warning in the log.
func TestStage38b_AuditGivesUp(t *testing.T) {
	cfg := testConfig("ldap://a")
	cfg.HealthInterval = config.Duration(time.Millisecond)
	u, fss, _ := newFake(t, cfg, 0)
	fss[0].setAlive(false)
	logs := &logCapture{}
	u.log = logs.logger()
	u.runAudit(context.Background())
	if !logs.contains("service account not checked: the directory did not answer") {
		t.Fatal("the check ended without a word")
	}
}

// TestDomainOf_Cases reads the domain of a binary SID.
func TestDomainOf_Cases(t *testing.T) {
	domain := "\x01\x04\x00\x00\x00\x00\x00\x05" + strings.Repeat("\x15\x00\x00\x00", 4)
	if d, ok := domainOf(sidIn(domain, 1105)); !ok || d != domain {
		t.Errorf("domain %q, %v", d, ok)
	}
	for name, sid := range map[string]string{
		"empty": "", "text": "S-1-5-21-1-2-3-1105", "no domain": "\x01\x01\x00\x00\x00\x00\x00\x05\x12\x00\x00\x00",
		"cut": sidIn(domain, 1105)[:20], "revision": "\x02" + sidIn(domain, 1105)[1:],
	} {
		if _, ok := domainOf(sid); ok {
			t.Errorf("%s: taken as an account of a domain", name)
		}
	}
}
