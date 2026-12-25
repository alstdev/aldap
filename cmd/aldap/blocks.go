package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/ldapfilter"
	"aldap/internal/privacy"
	"aldap/internal/store"
	"aldap/internal/upstream"
)

// vault returns the store of the running configuration.
func (c *controller) vault() (*vaultState, error) {
	if v := c.daemon().state.vault; v != nil {
		return v, nil
	}
	return nil, api.ErrNoStore
}

// StoreStatus implements api.Vault.
func (c *controller) StoreStatus() api.StoreStatus {
	d := c.daemon()
	if d.state.vault == nil {
		return api.StoreStatus{Mode: d.cfg.Server.Mode, State: api.StoreNone}
	}
	return d.state.vault.status()
}

// StoreUnlock implements api.Vault.
func (c *controller) StoreUnlock(ctx context.Context) (api.StoreStatus, error) {
	v, err := c.vault()
	if err != nil {
		return api.StoreStatus{}, err
	}
	if err := v.unlockNow(ctx); err != nil {
		return v.status(), err
	}
	return v.status(), nil
}

// countingWriter counts what w took.
type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// StoreBackup implements api.Vault. Whatever part of the store left the
// server is an event with who took it.
func (c *controller) StoreBackup(ctx context.Context, w io.Writer) error {
	v, err := c.vault()
	if err != nil {
		return err
	}
	out := &countingWriter{w: w}
	err = v.backup(ctx, out)
	if out.n > 0 {
		a := privacy.ActorOf(ctx)
		c.daemon().state.Emit(events.Event{Event: events.StoreBackupDownloaded, Level: events.LevelMedium, ClientIP: a.IP,
			Data: map[string]any{"by": cmp.Or(a.By, "local"), "bytes": out.n, "complete": err == nil}})
	}
	return err
}

// BackupNow implements api.Vault.
func (c *controller) BackupNow(ctx context.Context) (api.BackupCopy, error) {
	v, err := c.vault()
	if err != nil {
		return api.BackupCopy{}, err
	}
	return v.backupNow(ctx)
}

// Blocks implements api.Vault.
func (c *controller) Blocks() ([]api.Block, error) {
	v, err := c.vault()
	if err != nil {
		return nil, err
	}
	list, err := v.blocks.List()
	if err != nil {
		return nil, blockError(err)
	}
	out := make([]api.Block, 0, len(list))
	for _, b := range list {
		out = append(out, blockView(b))
	}
	return out, nil
}

// BlockSet implements api.Vault: the name must resolve to exactly one
// account of the directories the profiles serve.
func (c *controller) BlockSet(ctx context.Context, req api.BlockRequest, by, source, role string) (api.Block, error) {
	v, err := c.vault()
	if err != nil {
		return api.Block{}, err
	}
	if v.Locked() {
		return api.Block{}, api.ErrStoreLocked
	}
	acct, err := c.daemon().resolveAccount(ctx, req.Account)
	if err != nil {
		return api.Block{}, err
	}
	if err := c.daemon().adminOnlyKey(acct.key, acct.account, role, "blocks it"); err != nil {
		return api.Block{}, err
	}
	b := dirstate.Block{Key: acct.key, Account: acct.account, DN: acct.dn, Upstream: acct.upstream, Reason: req.Reason, By: by, Source: source, Role: role}
	if req.Until != nil {
		b.Until = *req.Until
	}
	if err := v.blocks.Set(b); err != nil {
		return api.Block{}, blockError(err)
	}
	c.daemon().recordData(ctx, b.Key, privacy.LogEntry{Action: privacy.ActRestrict, What: []string{whatBlock}})
	stored, _ := v.blocks.Find(acct.key)
	return blockView(stored), nil
}

// BlockRemove implements api.Vault: account is the account name, the
// block key or the upstream DN.
func (c *controller) BlockRemove(ctx context.Context, account, by, source, role string) error {
	v, err := c.vault()
	if err != nil {
		return err
	}
	b, ok := v.blocks.Find(strings.TrimSpace(account))
	if !ok {
		if v.Locked() {
			return api.ErrStoreLocked
		}
		return fmt.Errorf("block %q: %w", account, api.ErrNotFound)
	}
	if v.Locked() {
		return api.ErrStoreLocked
	}
	if err := c.daemon().blockLiftable(&b, role); err != nil {
		return err
	}
	if err := v.blocks.Remove(b.Key, by, source); err != nil {
		return blockError(err)
	}
	c.daemon().recordData(ctx, b.Key, privacy.LogEntry{Action: privacy.ActChange, What: []string{whatBlock}})
	return nil
}

func blockError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrLocked):
		return api.ErrStoreLocked
	case errors.Is(err, dirstate.ErrBlocked):
		return fmt.Errorf("block: %w", api.ErrExists)
	case errors.Is(err, dirstate.ErrNotBlocked):
		return fmt.Errorf("block: %w", api.ErrNotFound)
	case errors.Is(err, dirstate.ErrReason), errors.Is(err, dirstate.ErrUntil):
		return fmt.Errorf("%w: %v", api.ErrBadRequest, err) //nolint:errorlint // one sentinel, the cause as text
	}
	return err
}

func blockView(b dirstate.Block) api.Block {
	out := api.Block{Account: b.Account, Key: b.Key, DN: b.DN, Upstream: b.Upstream, Reason: b.Reason, By: b.By, Source: b.Source, Created: b.Created, AdminOnly: b.Role != config.RoleOperator}
	if !b.Until.IsZero() {
		u := b.Until
		out.Until = &u
	}
	return out
}

// resolvedAccount is a directory account found for a block.
type resolvedAccount struct {
	key, account, dn, upstream string
}

// accountLookupTimeout bounds the directory lookups of one block request.
const accountLookupTimeout = 15 * time.Second

// resolveAccount finds the one account a name denotes, in every upstream
// under the subtrees its profiles serve (bases and account bases): by
// sAMAccountName or userPrincipalName (AD), uid or mail (generic), or as
// an upstream DN. DOMAIN\user is taken as user. In server.mode =
// standalone it looks in the whole own directory.
func (d *daemon) resolveAccount(ctx context.Context, name string) (resolvedAccount, error) {
	ctx, cancel := context.WithTimeout(ctx, accountLookupTimeout)
	defer cancel()
	name, dn, err := parseAccountName(name)
	if err != nil {
		return resolvedAccount{}, err
	}
	if x := d.state.vault.ownIndex(); x != nil {
		return x.resolve(name, dn)
	}
	found := map[string]resolvedAccount{}
	for _, uname := range sortedKeys(d.upstreams) {
		if err := d.findAccount(ctx, uname, name, dn, found); err != nil {
			return resolvedAccount{}, err
		}
	}
	switch len(found) {
	case 0:
		return resolvedAccount{}, fmt.Errorf("account %q: %w", name, api.ErrNotFound)
	case 1:
		for _, a := range found {
			return a, nil
		}
	}
	return resolvedAccount{}, fmt.Errorf("account %q: %w", name, api.ErrAmbiguous)
}

// parseAccountName splits a block name into an account name or an
// upstream DN; DOMAIN\user is taken as user.
func parseAccountName(name string) (string, *ldapfilter.DN, error) {
	name = strings.TrimSpace(name)
	if strings.Contains(name, "=") {
		p, err := ldapfilter.ParseDN(name)
		if err != nil || p.Depth() == 0 {
			return "", nil, fmt.Errorf("%w: account %q is not a valid DN", api.ErrBadRequest, name)
		}
		return name, p, nil
	}
	if i := strings.LastIndex(name, `\`); i >= 0 {
		name = name[i+1:]
	}
	if name == "" {
		return "", nil, fmt.Errorf("%w: account is required", api.ErrBadRequest)
	}
	return name, nil, nil
}

// findAccount adds the accounts of one upstream that name (or dn)
// denotes to found.
func (d *daemon) findAccount(ctx context.Context, uname, name string, dn *ldapfilter.DN, found map[string]resolvedAccount) error {
	u, ucfg := d.upstreams[uname], d.cfg.Upstreams[uname]
	ad := ucfg.Kind != "generic"
	id, alt := "sAMAccountName", "userPrincipalName"
	attrs := []string{id, "objectGUID"}
	var keys dirstate.KeyScheme
	if !ad {
		id, alt = "uid", "mail"
		if v := d.state.vault; v != nil {
			keys = v.keys.scheme(uname)
		}
		attrs = append([]string{id}, keys.Attrs()...)
	}
	f := &ldapfilter.Filter{Kind: ldapfilter.Or, Children: []*ldapfilter.Filter{
		{Kind: ldapfilter.Equality, Attr: id, Value: name}, {Kind: ldapfilter.Equality, Attr: alt, Value: name}}}
	for _, base := range d.accountSubtrees(uname) {
		req := upstream.SearchRequest{Base: base.String(), Scope: upstream.ScopeSub, Filter: f, Attrs: attrs, SizeLimit: 2}
		if dn != nil {
			if !dn.IsUnder(base) {
				continue
			}
			req = upstream.SearchRequest{Base: dn.String(), Scope: upstream.ScopeBase, Filter: ldapfilter.True(), Attrs: attrs, SizeLimit: 1}
		}
		r, err := u.Search(ctx, req)
		if err != nil {
			if dn != nil && ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
				return nil
			}
			return fmt.Errorf("%w: directory %s: %v", api.ErrUnavailable, uname, err) //nolint:errorlint // one sentinel, the cause as text
		}
		if len(r.Entries) > 0 && keys.Moving {
			return errKeysMoving
		}
		for _, e := range r.Entries {
			guid := ""
			if ad {
				guid = e.First("objectGUID")
			}
			acct := e.First(id)
			if acct == "" {
				acct = name
			}
			key := dirstate.AccountKey(guid, e.DN)
			if keys.Attr != "" {
				// Records are keyed by id_attribute (SPEC §16.1): an
				// account without one value of it has none, and a block
				// under its DN would pass to the next holder of the DN.
				a := dirstate.Account{DN: e.DN}
				keys.Apply(&a, e.Get)
				if a.NoID {
					return fmt.Errorf("%w: account %q has no single value of %s, so Insigno keeps no records for it; block it in the directory", api.ErrBadRequest, acct, keys.Attr)
				}
				key = a.Key()
			}
			found[key] = resolvedAccount{key: key, account: acct, dn: e.DN, upstream: uname}
		}
		if dn != nil {
			return nil
		}
	}
	return nil
}

// accountSubtrees lists the distinct subtrees the profiles of an upstream
// serve: their bases and account bases.
func (d *daemon) accountSubtrees(uname string) []*ldapfilter.DN {
	var out []*ldapfilter.DN
	seen := map[string]bool{}
	for _, sp := range d.profiles {
		if sp.cfg.Upstream != uname || sp.cfg.Mode != "proxy" {
			continue
		}
		r := sp.dir.Rules()
		for _, b := range append(append([]string(nil), r.Bases()...), r.AccountBases()...) {
			p, err := ldapfilter.ParseDN(b)
			if err != nil || seen[p.Canonical()] {
				continue
			}
			seen[p.Canonical()] = true
			out = append(out, p)
		}
	}
	return out
}
