package main

import (
	"context"
	"errors"
	"strings"

	"aldap/internal/api"
	"aldap/internal/dirstate"
	"aldap/internal/ldapfilter"
	"aldap/internal/privacy"
	"aldap/internal/store"
	"aldap/internal/webapi"
)

// Diagnostics collects the diagnostic bundle of the console from the API
// server: the parts aldapctl bundle reads through the API (SPEC §33.3).
func (c *controller) Diagnostics(ctx context.Context, n int) (api.Bundle, error) {
	srv := c.apiSrv.Load()
	if srv == nil {
		return api.Bundle{}, api.ErrUnavailable
	}
	return srv.Bundle(ctx, n), nil
}

// DiagnosticsPeople writes an export of a diagnostic bundle into the log
// of actions with personal data for every account the names of its events
// may denote.
func (c *controller) DiagnosticsPeople(ctx context.Context, names []string) error {
	d := c.daemon()
	return d.recordRead(ctx, privacy.LogEntry{Action: privacy.ActExport, What: []string{webapi.WhatDiagnostics}}, d.nameKeys(names)...)
}

// namedAccounts are the accounts a name in an event may denote: those of
// the copies and those that left them (SPEC §32.3).
func (d *daemon) namedAccounts() []dirstate.Account {
	var out []dirstate.Account
	for _, ca := range d.copyAccounts() {
		if !ca.acct.NoID {
			out = append(out, ca.acct)
		}
	}
	if v := d.state.vault; v != nil {
		records, err := v.lostRecords()
		if err != nil && !errors.Is(err, store.ErrLocked) {
			v.logger().Error("the records of lost access are not read", "err", err)
		}
		for _, r := range records {
			out = append(out, r.Account)
		}
	}
	return out
}

// nameKeys returns the keys of the accounts of namedAccounts the names
// denote, as accountMatcher takes a name (account key, account name,
// DOMAIN\user, UPN or upstream DN), each once. A name that denotes several
// accounts gives all of them: the bundle may show any of them.
func (d *daemon) nameKeys(names []string) []string {
	if len(names) == 0 || d.state == nil {
		return nil
	}
	index := map[string][]string{}
	put := func(k, key string) { index[k] = append(index[k], key) }
	accts := d.namedAccounts()
	for i := range accts {
		a := &accts[i]
		key := a.Key()
		put("key:"+key, key)
		if a.SAM != "" {
			put("sam:"+strings.ToLower(a.SAM), key)
		}
		if a.UPN != "" {
			put("upn:"+strings.ToLower(a.UPN), key)
		}
		if dn, err := ldapfilter.ParseDN(a.DN); err == nil {
			put("dn:"+dn.Canonical(), key)
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		looks := []string{"key:" + name, "upn:" + strings.ToLower(name)}
		bare := name
		if strings.Contains(name, "=") {
			if dn, err := ldapfilter.ParseDN(name); err == nil {
				looks = append(looks, "dn:"+dn.Canonical())
				bare = ""
			}
		}
		if i := strings.LastIndex(bare, `\`); i >= 0 {
			bare = bare[i+1:]
		}
		if bare != "" {
			looks = append(looks, "sam:"+strings.ToLower(bare))
		}
		for _, k := range looks {
			for _, key := range index[k] {
				if !seen[key] {
					seen[key] = true
					out = append(out, key)
				}
			}
		}
	}
	return out
}
