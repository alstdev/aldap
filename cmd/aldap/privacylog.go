package main

// This file: the log of actions with personal data (SPEC §27.6), the
// block «Changes of your data» (SPEC §27.11) and the data requests of
// people (SPEC §27.4).

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/directory"
	"aldap/internal/dirstate"
	"aldap/internal/privacy"
	"aldap/internal/store"
	"aldap/internal/webapi"
)

// requestTicker is how often the reminders of the data requests are
// checked.
const requestTicker = time.Hour

// recordData writes an entry of the log of the account key, with the
// actor of ctx when the entry names none. The action took place either
// way: a failure is logged, and nothing is written while the store is
// locked. A reading of data is recorded with recordRead.
func (d *daemon) recordData(ctx context.Context, key string, e privacy.LogEntry) {
	if key == "" {
		return
	}
	err := d.record(ctx, []string{key}, e)
	if err == nil {
		return
	}
	d.state.vault.plog.Missed(1)
	if errors.Is(err, store.ErrLocked) {
		d.state.vault.logger().Debug("log of actions with personal data: store locked, entry not written", "action", e.Action)
		return
	}
	d.state.vault.logger().Error("log of actions with personal data: entry not written", "action", e.Action, "err", err)
}

// recordRead writes an entry of the reading of data for every account key
// before the data is shown or handed out: with an error it must not be
// (SPEC §27.6). Without a store there is no log and no error.
func (d *daemon) recordRead(ctx context.Context, e privacy.LogEntry, keys ...string) error {
	keys = slices.DeleteFunc(slices.Clone(keys), func(k string) bool { return k == "" })
	err := d.record(ctx, keys, e)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrLocked):
		return api.ErrStoreLocked
	}
	d.state.vault.logger().Error("log of actions with personal data: entry not written, the data is not shown", "action", e.Action, "err", err)
	return fmt.Errorf("%w: the log of actions with personal data cannot be written, so the data is not shown", api.ErrUnavailable)
}

func (d *daemon) record(ctx context.Context, keys []string, e privacy.LogEntry) error {
	v := d.state.vault
	if v == nil || v.plog == nil || len(keys) == 0 {
		return nil
	}
	if e.By == "" {
		a := privacy.ActorOf(ctx)
		e.By, e.Role = a.By, a.Role
	}
	if e.Purpose == "" {
		e.Purpose = privacy.PurposeAccount
	}
	return v.plog.RecordAll(keys, e)
}

// collectCopy records the first appearance of the accounts of a copy of
// the directory.
func (v *vaultState) collectCopy(accts []dirstate.Account) {
	if v.plog == nil {
		return
	}
	keys := make([]string, 0, len(accts))
	for i := range accts {
		if !accts[i].NoID {
			keys = append(keys, accts[i].Key())
		}
	}
	n, err := v.plog.Collect(keys, privacy.CollectCopy)
	switch {
	case errors.Is(err, store.ErrLocked):
	case err != nil:
		v.logger().Warn("log of actions with personal data: collection not written", "err", err)
	case n > 0:
		v.logger().Debug("log of actions with personal data: accounts collected", "count", n)
	}
}

// CardViewed implements api.Vault and webapi.Panel.
func (c *controller) CardViewed(ctx context.Context, dirID string) error {
	if dirID == "" {
		return nil
	}
	return c.daemon().recordRead(ctx, privacy.LogEntry{Action: privacy.ActView}, dirstate.IDKey(dirID))
}

// person is an account a request or the log names.
type person struct {
	key, account, name, dirID string
}

// personOf resolves a name: an account of the copies (or of the own
// directory) first, then the directories, so an account without access is
// found too.
func (d *daemon) personOf(ctx context.Context, name string) (person, error) {
	ca, err := d.findCopyAccount(name)
	if err == nil {
		return d.personOfAccount(&ca.acct), nil
	}
	if !errors.Is(err, api.ErrNotFound) {
		return person{}, err
	}
	ra, err := d.resolveAccount(ctx, name)
	if err != nil {
		return person{}, err
	}
	if ra.key == "" {
		return person{}, fmt.Errorf("account %q: %w", name, api.ErrNotFound)
	}
	if v := d.state.vault; v != nil && v.shared.holds(ra.key) {
		return person{}, fmt.Errorf("%w: a person of another directory has the same record key as account %q, so the records may be of either", api.ErrBadRequest, name)
	}
	return person{key: ra.key, account: ra.account}, nil
}

func (d *daemon) personOfAccount(a *dirstate.Account) person {
	p := person{key: a.Key(), account: a.Name()}
	if v := d.state.vault; v != nil && v.dir != nil && a.ID != "" {
		p.dirID = a.ID
		if u, err := v.dir.User(a.ID); err == nil {
			p.name = u.DisplayName
			if p.name == "" {
				p.name = u.CN
			}
		}
	}
	return p
}

// personOfKey finds the account of a key in the copies; the zero person
// when the account is in none.
func (d *daemon) personOfKey(key string) person {
	if ca, ok := d.copyOfKey(key); ok {
		return d.personOfAccount(&ca.acct)
	}
	return person{}
}

// copyOfKey finds the account of a key in the own directory or in the
// copies.
func (d *daemon) copyOfKey(key string) (copyAccount, bool) {
	if x := d.state.vault.ownIndex(); x != nil {
		a, ok := x.byKeyOf(key)
		return copyAccount{acct: a}, ok
	}
	for _, ca := range d.copyAccounts() {
		if ca.acct.Key() == key {
			return ca, true
		}
	}
	return copyAccount{}, false
}

// accountOfKey is copyOfKey as a block names its account.
func (d *daemon) accountOfKey(key string) resolvedAccount {
	ca, ok := d.copyOfKey(key)
	if !ok {
		return resolvedAccount{}
	}
	return resolvedAccount{key: key, account: ca.acct.Name(), dn: ca.acct.DN, upstream: ca.upstream}
}

// What of the entries made from the history of the own directory and of
// the vault records.
const (
	whatRecord   = "record"
	whatDisabled = "disabled"
	whatDeletion = "deletion"
	whatBlock    = "block"
	whatTOTP     = "totp"
)

// historyEntries turns the history of a user of the own directory into
// entries of the log; the actions of the person itself are left out.
func (d *daemon) historyEntries(v *vaultState, hist []directory.Change, self string) []privacy.LogEntry {
	roles := map[string]string{}
	out := make([]privacy.LogEntry, 0, len(hist))
	for _, h := range hist {
		if h.By != "" && strings.EqualFold(h.By, self) {
			continue
		}
		e := privacy.LogEntry{Time: h.At, Action: privacy.ActChange, What: h.Fields, By: h.By, Purpose: privacy.PurposeRecords}
		switch h.Action {
		case directory.ActionCreate:
			e.Action, e.What = privacy.ActCollect, []string{whatRecord}
		case directory.ActionDisable:
			e.Action, e.What = privacy.ActRestrict, []string{whatDisabled}
		case directory.ActionEnable:
			e.What = []string{whatDisabled}
		case directory.ActionDelete:
			e.Action, e.What = privacy.ActRestrict, []string{whatDeletion}
		case directory.ActionRestore:
			e.What = []string{whatDeletion}
		}
		role, ok := roles[h.By]
		if !ok {
			role = d.roleOf(v, h.By)
			roles[h.By] = role
		}
		e.Role = role
		out = append(out, e)
	}
	return out
}

// roleOf returns the role of the one who made a change of the own
// directory, as it is now: the history keeps the name only. A token of
// the API is RoleAPI.
func (d *daemon) roleOf(v *vaultState, by string) string {
	if by == "" {
		return ""
	}
	if by == "ipc" {
		return privacy.RoleAPI
	}
	for _, t := range d.cfg.API.Tokens {
		if t.Name == by {
			return privacy.RoleAPI
		}
	}
	// The emergency administrator has the role admin (SPEC §21.1).
	if e := d.cfg.Web.Admin.EmergencyUser; e != "" && strings.EqualFold(strings.TrimSpace(e), by) {
		return config.RoleAdmin
	}
	if a, ok, err := v.findAdmin(by); err == nil && ok {
		return a.Role
	}
	return ""
}

// requestTypeOf is the type of request an action answers.
func requestTypeOf(action string) string {
	switch action {
	case privacy.ActChange:
		return privacy.ReqRectify
	case privacy.ActDelete, privacy.ActRestrict:
		return privacy.ReqErase
	}
	return ""
}

// attribute names the request of the person an action answers: a change
// made while a request to correct data was open, a deletion or a
// restriction made while a request to delete data was open.
func attribute(p *privacy.Service, key string, entries []privacy.LogEntry) error {
	if p == nil {
		return nil
	}
	for i := range entries {
		e := &entries[i]
		typ := requestTypeOf(e.Action)
		if typ == "" || e.Request != nil || e.By == "" {
			continue
		}
		r, err := p.RequestAt(key, typ, e.Time)
		if err != nil {
			return err
		}
		if r != nil {
			e.Purpose, e.Request = privacy.PurposeRequest, r.Ref()
		}
	}
	return nil
}

// dataEntries returns every entry of the log of a person, the newest
// first: the records of the store and, in standalone, the history of the
// own directory.
func (d *daemon) dataEntries(v *vaultState, p person) ([]privacy.LogEntry, error) {
	entries, err := v.plog.Entries(p.key)
	if err != nil {
		return nil, privacyAPIError(err)
	}
	if v.dir != nil && p.dirID != "" {
		hist, err := v.dir.History(p.dirID)
		if err != nil && !errors.Is(err, directory.ErrNotFound) {
			return nil, privacyAPIError(err)
		}
		entries = append(entries, d.historyEntries(v, hist, p.account)...)
		sort.SliceStable(entries, func(i, j int) bool { return entries[i].Time.After(entries[j].Time) })
	}
	if err := attribute(v.section(), p.key, entries); err != nil {
		return nil, privacyAPIError(err)
	}
	return entries, nil
}

// UserLog implements api.Vault and webapi.Panel.
func (c *controller) UserLog(ctx context.Context, account string, offset, limit int) (api.PrivacyLog, error) {
	v, err := c.vault()
	if err != nil {
		return api.PrivacyLog{}, err
	}
	if v.Locked() {
		return api.PrivacyLog{}, api.ErrStoreLocked
	}
	d := c.daemon()
	p, err := d.loggedPerson(ctx, account)
	if err != nil {
		return api.PrivacyLog{}, err
	}
	// Before the entries are read: the pages of one reading keep their
	// places.
	if err := d.recordRead(ctx, privacy.LogEntry{Action: privacy.ActView, What: []string{privacy.ViewLog}}, p.key); err != nil {
		return api.PrivacyLog{}, err
	}
	entries, err := d.dataEntries(v, p)
	if err != nil {
		return api.PrivacyLog{}, err
	}
	total := len(entries)
	page := entries[min(offset, total):min(offset+limit, total)]
	if page == nil {
		page = []privacy.LogEntry{}
	}
	return api.PrivacyLog{Account: p.account, Total: total, Entries: page}, nil
}

// requestView is a request as an administrator sees it.
func (d *daemon) requestView(r *privacy.Request) api.DataRequest {
	out := api.DataRequest{Request: *r}
	out.Key = ""
	if p := d.personOfKey(r.Key); p.key != "" {
		out.Name, out.DirID = p.name, p.dirID
	}
	return out
}

// DataRequests implements api.Privacy and webapi.Privacy: the open
// requests by the term of consideration, the closed ones newest first. A
// list is no entry of the log (SPEC §27.6), so it has none of the texts of a
// request: they are read one request at a time, by DataRequest.
func (c *controller) DataRequests(_ context.Context, state string) (api.DataRequests, error) {
	p, err := c.privacyService()
	if err != nil {
		return api.DataRequests{}, err
	}
	all, err := p.Requests()
	if err != nil {
		return api.DataRequests{}, privacyAPIError(err)
	}
	d := c.daemon()
	out := api.DataRequests{Items: []api.DataRequest{}}
	for i := range all {
		r := &all[i]
		if r.Open() {
			out.Open++
		} else {
			out.Closed++
		}
		if r.Open() == (state == api.RequestsOpen) {
			item := d.requestView(r)
			item.Comment, item.Note, item.Answer = "", "", ""
			out.Items = append(out.Items, item)
		}
	}
	if state == api.RequestsOpen {
		sort.SliceStable(out.Items, func(i, j int) bool {
			a, b := out.Items[i], out.Items[j]
			if a.Consider != b.Consider {
				return a.Consider < b.Consider
			}
			return a.Created.Before(b.Created)
		})
	} else {
		sort.SliceStable(out.Items, func(i, j int) bool { return out.Items[i].Closed.After(*out.Items[j].Closed) })
	}
	return out, nil
}

// DataRequest implements api.Privacy and webapi.Privacy.
func (c *controller) DataRequest(ctx context.Context, id string) (api.DataRequest, error) {
	p, err := c.privacyService()
	if err != nil {
		return api.DataRequest{}, err
	}
	r, err := p.Request(id)
	if err != nil {
		return api.DataRequest{}, privacyAPIError(err)
	}
	d := c.daemon()
	if err := d.recordRead(ctx, requestEntry(&r, privacy.ActView, privacy.ViewRequest), r.Key); err != nil {
		return api.DataRequest{}, err
	}
	return d.requestView(&r), nil
}

// requestEntry is an entry of an action with the request r.
func requestEntry(r *privacy.Request, act, what string) privacy.LogEntry {
	return privacy.LogEntry{Action: act, What: []string{what}, Purpose: privacy.PurposeRequest, Request: r.Ref()}
}

// RegisterRequest implements api.Privacy and webapi.Privacy: a written
// request of any account, one without access included.
func (c *controller) RegisterRequest(ctx context.Context, in api.DataRequestNew, by string) (api.DataRequest, error) {
	p, err := c.privacyService()
	if err != nil {
		return api.DataRequest{}, err
	}
	if strings.TrimSpace(in.Account) == "" {
		return api.DataRequest{}, fmt.Errorf("%w: name the person", privacy.ErrInvalid)
	}
	d := c.daemon()
	who, err := d.personOf(ctx, in.Account)
	if err != nil {
		return api.DataRequest{}, err
	}
	r, err := p.CreateRequest(privacy.NewRequest{Key: who.key, Account: who.account, Type: in.Type, Source: privacy.SourceLetter,
		Comment: in.Comment, Note: in.Note, Received: in.Received, By: by})
	if err != nil {
		return api.DataRequest{}, privacyAPIError(err)
	}
	d.recordData(ctx, r.Key, requestEntry(&r, privacy.ActRequest, privacy.RequestRegistered))
	return d.requestView(&r), nil
}

// CloseRequest implements api.Privacy and webapi.Privacy.
func (c *controller) CloseRequest(ctx context.Context, id string, in api.DataRequestClose, by string) (api.DataRequest, error) {
	p, err := c.privacyService()
	if err != nil {
		return api.DataRequest{}, err
	}
	r, err := p.CloseRequest(id, privacy.Decision{Outcome: in.Outcome, Answer: in.Answer, By: by})
	if err != nil {
		return api.DataRequest{}, privacyAPIError(err)
	}
	d := c.daemon()
	d.recordData(ctx, r.Key, requestEntry(&r, privacy.ActRequest, privacy.RequestClosed))
	return d.requestView(&r), nil
}

// portalRequest is a request as the person sees it: no note, no name of
// an employee, and the comment only when the person wrote it.
func portalRequest(r *privacy.Request) webapi.PortalRequest {
	out := webapi.PortalRequest{ID: r.ID, Type: r.Type, Source: r.Source, Created: r.Created, Due: r.Due,
		Closed: r.Closed, Outcome: r.Outcome, Answer: r.Answer, Seen: r.Seen}
	if r.Source == privacy.SourcePage {
		out.Comment = r.Comment
		out.Copy, out.CopyUntil = r.Copy, r.CopyUntil
	}
	return out
}

// PortalPrivacy implements webapi.Privacy: the requests of the person,
// whether an answer waits, and the changes of the data in the last
// change_notice_days days.
func (c *controller) PortalPrivacy(_ context.Context, key string) (webapi.PortalPrivacy, error) {
	v, section, err := c.privacyStore()
	if err != nil {
		return webapi.PortalPrivacy{}, err
	}
	list, err := section.AccountRequests(key)
	if err != nil {
		return webapi.PortalPrivacy{}, privacyAPIError(err)
	}
	d := c.daemon()
	days := v.privacyTerms(d.cfg).ChangeNoticeDays
	out := webapi.PortalPrivacy{Requests: make([]webapi.PortalRequest, 0, len(list)), ChangeDays: days, Changes: []webapi.DataChange{}}
	for i := range list {
		out.Requests = append(out.Requests, portalRequest(&list[i]))
		if !list[i].Open() && !list[i].Seen {
			out.Answered = true
		}
	}
	p := d.personOfKey(key)
	if p.key == "" {
		p = person{key: key}
	}
	entries, err := d.dataEntries(v, p)
	if err != nil {
		return webapi.PortalPrivacy{}, err
	}
	out.Changes = dataChanges(entries, vaultClock().AddDate(0, 0, -days))
	return out, nil
}

// dataChanges are the rows of «Changes of your data»: one per day and
// kind, the newest first. The actions of the person are not in entries.
func dataChanges(entries []privacy.LogEntry, since time.Time) []webapi.DataChange {
	out := []webapi.DataChange{}
	seen := map[string]bool{}
	for _, e := range entries {
		if e.Time.Before(since) || !slices.Contains([]string{privacy.ActChange, privacy.ActDelete, privacy.ActRestrict}, e.Action) {
			continue
		}
		k := e.Time.Local().Format(time.DateOnly) + "/" + e.Action
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, webapi.DataChange{At: e.Time, Kind: e.Action})
	}
	return out
}

// PortalRequest implements webapi.Privacy: a request of the person; an
// answer it opens is marked as seen.
func (c *controller) PortalRequest(_ context.Context, key, id string) (webapi.PortalRequest, error) {
	p, err := c.privacyService()
	if err != nil {
		return webapi.PortalRequest{}, err
	}
	r, err := p.AccountRequest(key, id)
	if err != nil {
		return webapi.PortalRequest{}, privacyAPIError(err)
	}
	if !r.Open() && !r.Seen {
		if err := p.MarkSeen(key, id); err != nil {
			return webapi.PortalRequest{}, privacyAPIError(err)
		}
		r.Seen = true
	}
	out := portalRequest(&r)
	terms, err := p.Terms()
	if err != nil {
		return webapi.PortalRequest{}, privacyAPIError(err)
	}
	out.Contact = terms.Contact
	return out, nil
}

// PortalRequestCreate implements webapi.Privacy.
func (c *controller) PortalRequestCreate(_ context.Context, key, account string, in webapi.PortalRequestNew) (webapi.PortalRequest, error) {
	p, err := c.privacyService()
	if err != nil {
		return webapi.PortalRequest{}, err
	}
	r, err := p.CreateRequest(privacy.NewRequest{Key: key, Account: account, Type: in.Type, Source: privacy.SourcePage,
		Comment: in.Comment, Lang: in.Lang})
	if err != nil {
		return webapi.PortalRequest{}, privacyAPIError(err)
	}
	return portalRequest(&r), nil
}

// remindLoop sends the reminders of the data requests and of the data
// breaches and deletes the copies of data whose term passed, every hour.
func (v *vaultState) remindLoop(ctx context.Context) {
	t := time.NewTicker(requestTicker)
	defer t.Stop()
	for {
		v.remindRequests()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (v *vaultState) remindRequests() {
	p := v.section()
	if p == nil || v.st.Locked() {
		return
	}
	if err := p.RemindRequests(); err != nil {
		v.logger().Warn("reminders of data requests not sent", "err", err)
	}
	v.remindBreaches(p)
	n, err := p.PruneCopies()
	if err != nil {
		v.logger().Warn("expired copies of data not deleted", "err", err)
	}
	if n > 0 {
		v.compact()
	}
}
