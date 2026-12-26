package main

import (
	"cmp"
	"context"
	"errors"
	"strings"

	"aldap/internal/api"
	"aldap/internal/diag"
	"aldap/internal/dirstate"
	"aldap/internal/events"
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
// of actions with personal data for everybody the events recs are about or
// name.
func (c *controller) DiagnosticsPeople(ctx context.Context, recs []events.Record) error {
	d := c.daemon()
	keys, err := d.recordKeys(recs)
	if err != nil {
		return vaultAPIError(err)
	}
	return d.recordRead(ctx, privacy.LogEntry{Action: privacy.ActExport, What: []string{webapi.WhatDiagnostics}}, keys...)
}

// recordKeys are the keys of the log for the people of recs: the account a
// record is about, the accounts its names or the hashes of its names may
// denote, and for a name of no account the key of that name. The names of
// those who acted (by) count only when they denote an account.
func (d *daemon) recordKeys(recs []events.Record) ([]string, error) {
	v := d.state.vault
	if v == nil || v.plog == nil {
		return nil, nil
	}
	seen, people := map[string]bool{}, map[string]bool{}
	data := make([]map[string]any, 0, len(recs))
	for i := range recs {
		r := &recs[i]
		data = append(data, r.Data)
		switch name := strings.TrimSpace(cmp.Or(r.Account, r.AccountHash)); {
		case r.OfEmergency(): // no person
		case r.Key != "":
			seen[r.Key] = true
		case name != "":
			people[name] = true
		}
		for _, n := range events.People(r) {
			people[strings.TrimSpace(n)] = true
		}
	}
	index := d.nameIndex()
	hashes, err := d.hashedNames(v)
	if err != nil {
		return nil, err
	}
	for _, n := range diag.Names(data) {
		for _, key := range index.keys(n) {
			seen[key] = true
		}
	}
	for n := range people {
		keys := index.keys(n)
		if key := hashes[n]; key != "" {
			keys = append(keys, key)
		}
		if len(keys) == 0 {
			key, err := v.logNameKey(n)
			if err != nil {
				return nil, err
			}
			keys = []string{key}
		}
		for _, key := range keys {
			seen[key] = true
		}
	}
	return sortedKeys(seen), nil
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

// nameIndex finds the accounts of namedAccounts by their names.
type nameIndex map[string][]string

func (d *daemon) nameIndex() nameIndex {
	index := nameIndex{}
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
	return index
}

// keys returns the keys of the accounts name may denote, as accountMatcher
// takes a name (account key, account name, DOMAIN\user, UPN or upstream
// DN). A name of several accounts gives all of them: the bundle may show
// any of them.
func (x nameIndex) keys(name string) []string {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil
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
	var out []string
	for _, k := range looks {
		out = append(out, x[k]...)
	}
	return out
}
