package main

// This file: the log of values (SPEC §42.3). With [store] the core keeps
// the value of a setting before and after a change of the console, its
// API or aldapctl, for privacy.change_values_days days: the applied
// drafts, the values returned to the file, the groups of settings, the
// applications, the ends of the transition periods and of keeping
// passwords at sign-in. In standalone the own directory keeps the values of
// the cards of people the same way (directory/values.go). The events name
// the keys only. The pass of deletion (planned.go, signinhistory.go)
// deletes the records past the term.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"aldap/internal/api"
	"aldap/internal/changes"
	"aldap/internal/config"
	"aldap/internal/directory"
	"aldap/internal/dirstate"
	"aldap/internal/privacy"
	"aldap/internal/vault"
)

// The controller answers the log of values of the API.
var _ api.ValueLog = (*controller)(nil)

// whatChangeValues names the values before and after the changes of a
// person in the log of actions with personal data.
const whatChangeValues = "change_values"

// valuesState is the log of values of a store.
type valuesState struct {
	log *changes.Log
	// days is privacy.change_values_days in force; -1 before the
	// configuration is known.
	days atomic.Int64
}

// openValues opens the log of values of the store.
func (v *vaultState) openValues() {
	v.values = &valuesState{log: changes.New(v.st, v.now)}
	v.values.days.Store(-1)
}

// valueDays is privacy.change_values_days in force; -1 before the
// configuration is known.
func (v *vaultState) valueDays() int {
	if v.values == nil {
		return -1
	}
	return int(v.values.days.Load())
}

// logValues writes the changes by made from ip into the log of values.
// The changes are in force already: a log that cannot be written is
// reported and does not undo them.
func (v *vaultState) logValues(by, ip string, list []changes.Change) {
	if v == nil || v.values == nil || v.values.days.Load() == 0 || len(list) == 0 {
		return
	}
	if err := v.values.log.Add(by, ip, list); err != nil {
		keys := make([]string, 0, len(list))
		for _, c := range list {
			keys = append(keys, c.Field)
		}
		v.logger().Error("a change of settings is in force, but its values are not in the log of values", "keys", strings.Join(keys, ", "), "by", by, "err", err)
	}
}

// noteSecret writes that a secret of a user of the own directory was set
// or removed by by, "" for the system. The change is in force already: a
// record that cannot be written is reported and does not undo it.
func (v *vaultState) noteSecret(a vault.Account, secret, by string) {
	if v.dir == nil || !v.dir.Loaded() {
		return
	}
	key := strings.TrimPrefix(a.Key, adminKeyPrefix)
	var id string
	if x := v.ownIndex(); x != nil {
		if i, ok := x.byKey[key]; ok {
			id = x.accts[i].ID
		}
	}
	if id == "" { // a user marked for deletion is not in the index
		id = v.dir.UserID(func(id string) bool { return dirstate.IDKey(id) == key })
	}
	if id == "" {
		return
	}
	if by == "" {
		by = directory.By
	}
	if err := v.dir.NoteSecret(id, secret, by); err != nil && !errors.Is(err, directory.ErrNotFound) {
		v.logger().Error("a secret of a user changed, but the change is not in the log of values", "secret", secret, "by", by, "err", err)
	}
}

// pruneValues deletes the records of the log of values past the term;
// with 0 days every record (a task of the pass of deletion).
func (v *vaultState) pruneValues(now time.Time) (int, error) {
	if v.values == nil {
		return 0, nil
	}
	days := v.values.days.Load()
	if days < 0 {
		return 0, nil
	}
	n, err := v.values.log.Prune(now, int(days))
	if err != nil || v.dir == nil {
		return n, err
	}
	cards, err := v.dir.PruneValues(now.AddDate(0, 0, -int(days)), days == 0)
	return n + cards, err
}

// CardChanges implements api.ValueLog: the reading is a view of the
// person's data in the log of actions with personal data.
func (c *controller) CardChanges(ctx context.Context, id string, q changes.Query) (api.CardChanges, error) {
	d := c.daemon()
	v := d.state.vault
	if v == nil || v.dir == nil || v.values == nil {
		return api.CardChanges{}, api.ErrNoStore
	}
	if v.Locked() {
		return api.CardChanges{}, api.ErrStoreLocked
	}
	u, err := v.dir.User(id)
	if err != nil {
		return api.CardChanges{}, err
	}
	list, more, err := v.dir.Values(id, q.Before, q.Limit)
	if err != nil {
		return api.CardChanges{}, err
	}
	if err := d.recordRead(ctx, privacy.LogEntry{Action: privacy.ActView, What: []string{whatChangeValues}}, dirstate.IDKey(id)); err != nil {
		return api.CardChanges{}, err
	}
	return api.CardChanges{Days: int(max(v.values.days.Load(), 0)), UID: u.UID, Entries: list, More: more}, nil
}

// ValueChanges implements api.ValueLog.
func (c *controller) ValueChanges(q changes.Query) (api.ValueChanges, error) {
	v := c.daemon().state.vault
	if v == nil || v.values == nil {
		return api.ValueChanges{}, api.ErrNoStore
	}
	if v.Locked() {
		return api.ValueChanges{}, api.ErrStoreLocked
	}
	list, more, err := v.values.log.List(q)
	if errors.Is(err, changes.ErrInvalid) {
		return api.ValueChanges{}, fmt.Errorf("%w: before is not the id of a record", api.ErrBadRequest)
	}
	if err != nil {
		return api.ValueChanges{}, err
	}
	out := api.ValueChanges{Days: int(max(v.values.days.Load(), 0)), Entries: make([]api.ValueChange, 0, len(list)), More: more}
	for _, r := range list {
		out.Entries = append(out.Entries, api.ValueChange{ID: r.ID, Time: r.Time.UTC(), Key: r.Field, From: r.From, To: r.To,
			Secret: r.Secret, Origin: r.Origin, By: r.By, IP: r.IP})
	}
	return out, nil
}

// valueChange is the change of a key from one value in force to another,
// as JSON text; a link in it is shown by its host.
func valueChange(key, from, to, origin string) changes.Change {
	return changes.Change{Field: key, From: config.ShownLinks(key, from), To: config.ShownLinks(key, to), Origin: origin}
}

// storedSettings are the values the store keeps over the groups of
// console_edit: the JSON text of each by the key of the configuration.
type storedSettings map[string]string

// add keeps the fields v sends in JSON as keys: key names the key of a
// field, "" for a field that is none. A field in seconds is a duration.
func (s storedSettings) add(v any, key func(field string) string) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(b, &m) != nil {
		return
	}
	for f, raw := range m {
		k := key(f)
		if k == "" {
			continue
		}
		text := string(raw)
		var secs int64
		if strings.HasSuffix(f, "_s") && json.Unmarshal(raw, &secs) == nil {
			text = durationText(time.Duration(secs) * time.Second)
		}
		s[k] = text
	}
}

func durationText(d time.Duration) string { return `"` + config.Duration(d).String() + `"` }

// storedOf lists the values of the store: the lifetime of links (nil:
// none), the password policy, the user page and the personal data.
func storedOf(link *time.Duration, policy vault.PolicyOverride, page vault.PageOverride, terms privacy.TermsOverride) storedSettings {
	out := storedSettings{}
	if link != nil {
		out[keyLinkTTL] = durationText(*link)
	}
	out.add(policy, func(f string) string { return keyPolicyPrefix + strings.TrimSuffix(f, "_s") })
	out.add(page.Generator, func(f string) string { return keyGeneratorPrefix + f })
	out.add(page, func(f string) string {
		switch f {
		case "generator":
			return ""
		case "subtitle_uk", "subtitle_en":
			return "web.portal.subtitle." + strings.TrimPrefix(f, "subtitle_")
		case "username_hint_uk", "username_hint_en":
			return config.KeyUsernameHintText + "." + strings.TrimPrefix(f, "username_hint_")
		}
		return "web.portal." + f
	})
	out.add(terms, func(f string) string {
		if f == "days" {
			return ""
		}
		return keyPrivacyPrefix + f
	})
	out.add(terms.Days, func(f string) string { return keyPrivacyPrefix + f })
	return out
}

// readStored reads the values the store keeps over the groups.
func (v *vaultState) readStored() (storedSettings, error) {
	var link *time.Duration
	if ttl, ok, err := v.twofa.LinkTTLOverride(); err != nil {
		return nil, vaultAPIError(err)
	} else if ok {
		link = &ttl
	}
	var policy vault.PolicyOverride
	var err error
	if v.pw != nil {
		if policy, err = v.pw.PolicyOverride(); err != nil {
			return nil, vaultAPIError(err)
		}
	}
	page, err := v.twofa.PageOverride()
	if err != nil {
		return nil, vaultAPIError(err)
	}
	var terms privacy.TermsOverride
	if p := v.section(); p != nil {
		if terms, err = p.TermsOverride(); err != nil {
			return nil, privacyAPIError(err)
		}
	}
	return storedOf(link, policy, page, terms), nil
}

// logStored writes the changes of keys whose value in the store was
// before into the log of values.
func (v *vaultState) logStored(cfg *config.Config, before storedSettings, keys []string, by, ip string) {
	if len(keys) == 0 {
		return
	}
	after, err := v.readStored()
	if err != nil {
		v.logger().Error("a change of settings is in force, but its values are not in the log of values", "keys", strings.Join(keys, ", "), "by", by, "err", err)
		return
	}
	inForce := func(s storedSettings, key string) (string, string) {
		if text, ok := s[key]; ok {
			return text, changes.OriginConsole
		}
		text, err := cfg.KeyValue(key)
		if err != nil {
			text = ""
		}
		return text, changes.OriginFile
	}
	list := make([]changes.Change, 0, len(keys))
	for _, k := range keys {
		from, _ := inForce(before, k)
		to, origin := inForce(after, k)
		list = append(list, valueChange(k, from, to, origin))
	}
	v.logValues(by, ip, list)
}

// profileChanges are the changes of the values the console set over the
// application name between two configurations: before a change and after
// it. A secret only says that it was set or removed.
func profileChanges(name string, before, after *config.Config) []changes.Change {
	prefix := "profile." + name + "."
	values := func(cfg *config.Config) (map[string]config.KeyView, []string) {
		m := map[string]config.KeyView{}
		var order []string
		if cfg.Profiles[name] == nil {
			return m, nil
		}
		for _, k := range cfg.ViewAll() {
			if strings.HasPrefix(k.Key, prefix) {
				m[k.Key] = k
				order = append(order, k.Key)
			}
		}
		return m, order
	}
	was, order := values(before)
	is, now := values(after)
	for _, k := range now {
		if _, ok := was[k]; !ok {
			order = append(order, k)
		}
	}
	var out []changes.Change
	for _, k := range order {
		a, b := was[k], is[k]
		if a.Origin != config.OriginConsole && b.Origin != config.OriginConsole {
			continue
		}
		c := changes.Change{Field: k, From: a.Value, To: b.Value, Origin: changes.OriginConsole}
		if b.Origin != config.OriginConsole && after.Profiles[name] != nil {
			c.Origin = changes.OriginFile
		}
		if a.Secret || b.Secret {
			if hadSecret(a) == hadSecret(b) {
				continue
			}
			c.Secret = true
		} else if a.Value == b.Value {
			continue
		}
		out = append(out, c)
	}
	return out
}

// hadSecret reports a secret that is set.
func hadSecret(k config.KeyView) bool { return k.Secret && !k.Empty }
