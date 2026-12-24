package upstream

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/ldapfilter"
)

// This file: whether the service account of a kind = "ad" directory is in
// an administrative group (SPEC §3.4 audit_service_account). The groups are
// known by their well-known SIDs, which are the same in every domain and in
// every language, not by their names.

// Relative identifiers of the groups a read-only service account must not
// be in ([MS-DTYP] §2.4.2.4).
const (
	ridDomainAdmins     = 512
	ridEnterpriseAdmins = 519
	ridAdministrators   = 544 // S-1-5-32-544
	ridAccountOperators = 548 // S-1-5-32-548
)

// RuleInChain is LDAP_MATCHING_RULE_IN_CHAIN (transitive membership).
const RuleInChain = "1.2.840.113556.1.4.1941"

// auditAttempts is how many times the check of the service account asks a
// directory that does not answer.
const auditAttempts = 30

// ErrNotAudited reports that the directory cannot tell whether the service
// account is in an administrative group.
var ErrNotAudited = errors.New("service account not checked")

// errGenericGroups is ErrNotAudited for a kind = "generic" directory.
var errGenericGroups = fmt.Errorf(`%w: the administrative groups of a kind = "generic" directory are not known`, ErrNotAudited)

// builtinDomain is S-1-5-32, the domain of the built-in groups.
const builtinDomain = "\x01\x01\x00\x00\x00\x00\x00\x05\x20\x00\x00\x00"

// domainOf is the binary SID of the domain of an account; false for a value
// that is no SID of an account in a domain.
func domainOf(sid string) (string, bool) {
	const head = 8 // revision, count of sub-authorities, authority
	if len(sid) < head+8 || sid[0] != 1 || len(sid) != head+4*int(sid[1]) {
		return "", false
	}
	d := []byte(sid[:len(sid)-4])
	d[1]--
	return string(d), true
}

// sidIn is the binary SID with the relative identifier rid in a domain.
func sidIn(domain string, rid uint32) string {
	sid := binary.LittleEndian.AppendUint32([]byte(domain), rid)
	sid[1]++
	return string(sid)
}

// auditFilter finds the administrative groups the service account is in,
// directly or through other groups. The directory names the primary group
// of an account in primaryGroupID alone, not in member, so that group
// (primary, its SID; primaryDN, "" when it was not found) is asked for
// apart.
func (u *Upstream) auditFilter(domain, primary, primaryDN string) *ldapfilter.Filter {
	equal := func(attr, value string) *ldapfilter.Filter {
		return &ldapfilter.Filter{Kind: ldapfilter.Equality, Attr: attr, Value: value}
	}
	inChain := func(dn string) *ldapfilter.Filter {
		return &ldapfilter.Filter{Kind: ldapfilter.Extensible, Attr: "member", MatchingRule: RuleInChain, Value: dn}
	}
	member := []*ldapfilter.Filter{inChain(u.cfg.BindDN), equal("objectSid", primary)}
	if primaryDN != "" {
		member = append(member, inChain(primaryDN))
	}
	return &ldapfilter.Filter{Kind: ldapfilter.And, Children: []*ldapfilter.Filter{
		equal("objectClass", "group"),
		{Kind: ldapfilter.Or, Children: []*ldapfilter.Filter{
			equal("objectSid", sidIn(domain, ridDomainAdmins)),
			equal("objectSid", sidIn(domain, ridEnterpriseAdmins)),
			equal("objectSid", sidIn(builtinDomain, ridAdministrators)),
			equal("objectSid", sidIn(builtinDomain, ridAccountOperators)),
		}},
		{Kind: ldapfilter.Or, Children: member},
	}}
}

// AuditServiceAccount returns the administrative groups the service account
// belongs to (SPEC §3.4 audit_service_account). An empty bind_dn yields nil;
// ErrNotAudited says that the directory cannot tell.
func (u *Upstream) AuditServiceAccount(ctx context.Context) ([]string, error) {
	switch {
	case u.cfg.BindDN == "":
		return nil, nil
	case u.cfg.Kind != "ad":
		return nil, errGenericGroups
	}
	// The groups stand anywhere in the domain, base_dn may be a part of it.
	root, err := u.RootDSE(ctx, "defaultNamingContext")
	if err != nil {
		return nil, err
	}
	base := root.First("defaultNamingContext")
	if base == "" {
		base = u.cfg.BaseDN
	}
	domain, primary, err := u.serviceSIDs(ctx)
	if err != nil {
		return nil, err
	}
	group, err := u.Search(ctx, SearchRequest{Base: base, Scope: ScopeSub, Attrs: []string{"cn"}, Filter: &ldapfilter.Filter{
		Kind: ldapfilter.Equality, Attr: "objectSid", Value: primary}})
	if err != nil {
		return nil, err
	}
	primaryDN := ""
	if len(group.Entries) == 1 {
		primaryDN = group.Entries[0].DN
	}
	res, err := u.Search(ctx, SearchRequest{Base: base, Scope: ScopeSub, Filter: u.auditFilter(domain, primary, primaryDN), Attrs: []string{"cn"}})
	if err != nil {
		return nil, err
	}
	groups := make([]string, 0, len(res.Entries))
	for _, e := range res.Entries {
		groups = append(groups, e.DN)
	}
	if len(groups) == 0 && primaryDN == "" {
		return nil, fmt.Errorf("%w: it cannot read its primary group", ErrNotAudited)
	}
	return groups, nil
}

// serviceSIDs reads the domain of the service account and the SID of its
// primary group.
func (u *Upstream) serviceSIDs(ctx context.Context) (domain, primary string, err error) {
	res, err := u.Search(ctx, SearchRequest{Base: u.cfg.BindDN, Scope: ScopeBase, Attrs: []string{"objectSid", "primaryGroupID"}})
	switch {
	case ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject), err == nil && len(res.Entries) == 0:
		return "", "", fmt.Errorf("%w: it cannot read its own entry", ErrNotAudited)
	case err != nil:
		return "", "", err
	}
	domain, ok := domainOf(res.Entries[0].First("objectSid"))
	rid, err := strconv.ParseUint(res.Entries[0].First("primaryGroupID"), 10, 32)
	if !ok || err != nil {
		return "", "", fmt.Errorf("%w: it cannot read its own objectSid and primaryGroupID", ErrNotAudited)
	}
	return domain, sidIn(domain, uint32(rid)), nil
}

// runAudit retries the audit until it succeeds (the upstream may still be
// coming up), then warns and emits insecure_config when the account is
// privileged. An account that was not checked is never said to have passed.
func (u *Upstream) runAudit(ctx context.Context) {
	interval := time.Duration(u.cfg.HealthInterval)
	if interval <= 0 {
		interval = 10 * time.Second
	}
	var err error
	for range auditAttempts {
		var groups []string
		groups, err = u.AuditServiceAccount(ctx)
		switch {
		case err == nil && len(groups) > 0:
			u.log.Warn("service account is a member of an administrative group; use a read-only account",
				"bind_dn", u.cfg.BindDN, "groups", strings.Join(groups, "; "))
			u.emit(Event{Kind: EventInsecureConfig, Level: "medium", Upstream: u.name,
				Data: map[string]any{"what": "service_account_admin", "bind_dn": u.cfg.BindDN, "groups": groups}})
			return
		case err == nil:
			u.log.Info("service account audit passed", "bind_dn", u.cfg.BindDN)
			return
		case errors.Is(err, errGenericGroups):
			u.log.Info(err.Error(), "bind_dn", u.cfg.BindDN)
			return
		case errors.Is(err, ErrNotAudited):
			u.log.Warn(err.Error()+"; check its groups by hand", "bind_dn", u.cfg.BindDN)
			return
		case ctx.Err() != nil:
			return
		}
		u.log.Debug("service account audit postponed", "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
	u.log.Warn("service account not checked: the directory did not answer", "bind_dn", u.cfg.BindDN, "attempts", auditAttempts, "err", err)
}
