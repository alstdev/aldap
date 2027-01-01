package main

// This file: the drafts of the console and its values over keys of the
// configuration file (SPEC §33.6, §33.9). A draft is kept in the store
// whatever it holds; applying it checks the configuration with the draft
// on top the way aldap check does, stores the values that differ from
// the file and reloads. A critical change applies only with a confirmed
// request of the kind change (SPEC §33.5): the core makes the difference
// of the draft, the request keeps its print, and approving it applies the
// draft only while the difference is still the same.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"aldap/internal/api"
	"aldap/internal/cfgstore"
	"aldap/internal/changes"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/record"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// Origins of the event config_changed.
const (
	changedByConsole = "console"
	changedToFile    = "file"
)

// draftVault returns the store of the drafts: there is none without
// [store] and while the store is locked.
func (c *controller) draftVault(d *daemon) (*vaultState, error) {
	v := d.state.vault
	switch {
	case v == nil || v.cfgs == nil:
		return nil, fmt.Errorf("%w: the drafts and the values of the admin panel are kept in the store", api.ErrNoStore)
	case v.Locked():
		return nil, api.ErrStoreLocked
	}
	return v, nil
}

// configVersion names the configuration in force: the keys and values
// of its view.
func configVersion(cfg *config.Config) string {
	raw, err := json.Marshal(cfg.View())
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

// originInForce says where the value of valueInForce comes from.
func originInForce(cfg *config.Config, v *vaultState, key string) string {
	if v == nil || v.Locked() || !cfg.ConsoleDecides(key) {
		return cfg.KeyOrigin(key)
	}
	if other, err := v.otherValues(cfg); err == nil {
		if _, ok := other[key]; ok {
			return config.OriginConsole
		}
	}
	return cfg.KeyOrigin(key)
}

// keyDigest is the digest of the value of key in force and of where it
// comes from, as a draft keeps it.
func keyDigest(cfg *config.Config, v *vaultState, key string) string {
	text, err := valueInForce(cfg, v, key)
	if err != nil {
		text = "!" + err.Error()
	}
	return cfgstore.ValueDigest(cfg.KeyOrigin(key) + "\x00" + text)
}

// keptApart reports a key whose value in force is kept in the store apart
// from the values of the console.
func keptApart(cfg *config.Config, v *vaultState, key string) bool {
	if v == nil || v.pw == nil {
		return false
	}
	if name, ok := transitionOf(cfg, key); ok {
		_, ok, err := v.pw.TransitionOverride(name)
		return ok && err == nil
	}
	if key != keyCapture {
		return false
	}
	_, ok, err := v.pw.CaptureOverride()
	return ok && err == nil
}

// transitionOf names the profile whose end of the transition period is key.
func transitionOf(cfg *config.Config, key string) (profile string, ok bool) {
	for name := range cfg.Profiles {
		if key == vault.TransitionKey(name) {
			return name, true
		}
	}
	return "", false
}

// valueInForce is the value of key in force as JSON text: the end of
// keeping passwords (SPEC §26.3) and that of a transition period may be
// kept apart from the configuration.
func valueInForce(cfg *config.Config, v *vaultState, key string) (string, error) {
	if v == nil || v.pw == nil {
		return cfg.KeyValue(key)
	}
	if name, ok := transitionOf(cfg, key); ok {
		return transitionText(cfg, v, name)
	}
	if config.GroupOf(key) != "" && cfg.ConsoleDecides(key) {
		stored, err := v.readStored()
		if err != nil {
			return "", err
		}
		if text, ok := stored[key]; ok {
			return text, nil
		}
	}
	if key != keyCapture {
		return cfg.KeyValue(key)
	}
	until, ok, err := v.pw.CaptureOverride()
	if err != nil {
		return "", err
	}
	if !ok {
		return cfg.KeyValue(key)
	}
	b, err := json.Marshal(until.UTC().Format(time.RFC3339))
	return string(b), err
}

// storedValues returns the values of the console by key as JSON text.
func storedValues(v *vaultState) (map[string]string, error) {
	vals, err := v.cfgs.Values()
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(vals))
	for k, val := range vals {
		out[k] = val.Value
	}
	return out, nil
}

// draftView renders a draft against the configuration in force: every
// key with its value in force, whether it changed since it entered the
// draft, and the findings of the checks over the configuration with the
// draft on top.
func (c *controller) draftView(d *daemon, v *vaultState, dr cfgstore.Draft) (api.DraftView, error) {
	started, changed := dr.Started.UTC(), dr.Changed.UTC()
	out := api.DraftView{Exists: true, Account: dr.Account, Name: dr.Name, Changes: len(dr.Values), Started: &started, Changed: &changed,
		Digest: dr.Digest(), Stale: dr.Version != configVersion(d.cfg)}
	file := d.fileConfig()
	values, err := storedValues(v)
	if err != nil {
		return api.DraftView{}, err
	}
	var issues []config.Issue
	for _, key := range dr.Keys() {
		text := dr.Values[key]
		// A secret inside a value shows as ***; a value of a key the file
		// no longer has shows nothing.
		// A link shows without the path, which may hold a token (SPEC §31.8).
		shown, _ := file.ShownValue(key, text)
		e := api.DraftEntry{Key: key, Value: config.ShownLinks(key, shown), Remove: text == "", Origin: d.cfg.KeyOrigin(key)}
		if cur, err := valueInForce(d.cfg, v, key); err == nil {
			// A table the file no longer has shows no value in force.
			e.Current = config.ShownLinks(key, cur)
		}
		k, err := file.ConsoleKey(key)
		if err != nil {
			issues = append(issues, config.Issue{Path: key, Msg: err.Error()})
		} else {
			e.Type, e.Secret, e.Critical, e.Restart = k.Type, k.Secret, k.Critical, k.Restart
		}
		if e.Secret {
			e.Value, e.Current = "", ""
		}
		e.Diverged = dr.Base[key] != keyDigest(d.cfg, v, key)
		out.Critical = out.Critical || e.Critical
		out.Entries = append(out.Entries, e)
		if text == "" {
			delete(values, key)
			continue
		}
		if err == nil {
			if derr := file.DecodeConsoleValue(key, text); derr != nil {
				issues = append(issues, config.Issue{Path: key, Msg: derr.Error()})
			}
		}
		values[key] = text
	}
	if len(issues) == 0 {
		issues = c.checkWithValues(d, v, values, dr.Keys())
	}
	out.Errors = issues
	return out, nil
}

// checkWithValues runs the checks of aldap check over the file with
// values and with the applications and values of §32.11 on top, and reads
// the files the keys of changed name.
func (c *controller) checkWithValues(d *daemon, v *vaultState, values map[string]string, changed []string) []config.Issue {
	file := d.fileConfig()
	merged, err := file.WithConsoleValues(values)
	if err != nil {
		return []config.Issue{{Msg: err.Error()}}
	}
	if set, ok, err := consoleValues(v); err != nil {
		return []config.Issue{{Msg: "the values of the admin panel cannot be read from the store"}}
	} else if ok {
		if merged, err = mergeConsole(merged, set); err != nil {
			return []config.Issue{{Msg: err.Error()}}
		}
	}
	issues := slices.Concat(config.Validator{StrictFiles: true, Secrets: c.o.Secrets}.Validate(merged).Errors, newlyUnplaced(d.cfg, merged))
	if len(issues) == 0 {
		issues = slices.Concat(foreignFiles(merged, values), unreadableFiles(merged, changed), c.checkAddresses(d, merged, values))
	}
	return issues
}

// foreignFiles finds the output files values name that exist and hold
// something else: the console gives ALDAP only files of its own.
func foreignFiles(merged *config.Config, values map[string]string) []config.Issue {
	var out []config.Issue
	for _, key := range sortedKeys(values) {
		check := record.CheckFile
		switch name, isRecord := strings.CutSuffix(key, ".record.file"); {
		case key == "events.file.path":
			check = events.CheckFile
		case !isRecord || !strings.HasPrefix(name, "profile."):
			continue
		}
		var file string
		if text, err := merged.KeyValue(key); err != nil || json.Unmarshal([]byte(text), &file) != nil || file == "" {
			continue
		}
		if err := check(file); err != nil {
			out = append(out, config.Issue{Path: key, Msg: err.Error()})
		}
	}
	return out
}

// checkAddresses tries the addresses of the API of the merged
// configuration when values change them: they open at the next start only,
// which one that cannot be opened would stop.
func (c *controller) checkAddresses(d *daemon, merged *config.Config, values map[string]string) []config.Issue {
	if !slices.ContainsFunc(sortedKeys(values), apiStartKey) {
		return nil
	}
	var open []apiAddress
	if cur := c.apiOpen.Load(); cur != nil {
		open = apiAddresses(cur)
	}
	if err := probeAPI(d, merged, open); err != nil {
		return []config.Issue{{Msg: err.Error()}}
	}
	return nil
}

// ConfigKey implements webapi.Drafts.
func (c *controller) ConfigKey(key string) (api.KeyInfo, error) {
	d := c.daemon()
	key = strings.TrimSpace(key)
	k, err := d.fileConfig().ConsoleKey(key)
	if err != nil {
		return api.KeyInfo{}, &webapi.FieldError{Field: "key", Err: fmt.Errorf("%w: %s: %v", api.ErrBadRequest, key, err)} //nolint:errorlint // one sentinel, the cause as text
	}
	out := api.KeyInfo{Key: key, Type: k.Type, Origin: d.cfg.KeyOrigin(key), Secret: k.Secret, Critical: k.Critical, Restart: k.Restart}
	if text, err := valueInForce(d.cfg, d.state.vault, key); err == nil && !k.Secret {
		out.Value = config.ShownLinks(key, text)
	}
	return out, nil
}

// Draft implements webapi.Drafts.
func (c *controller) Draft(account string) (api.DraftView, error) {
	d := c.daemon()
	v, err := c.draftVault(d)
	if err != nil {
		return api.DraftView{}, err
	}
	dr, ok, err := v.cfgs.Draft(account)
	if err != nil || !ok {
		return api.DraftView{}, err
	}
	if dr.Salt == "" {
		if dr, err = c.saltDraft(v, account); err != nil {
			return api.DraftView{}, err
		}
	}
	return c.draftView(d, v, dr)
}

// Guides implements webapi.Drafts.
func (c *controller) Guides(account string) ([]string, error) {
	v, err := c.draftVault(c.daemon())
	if err != nil {
		return nil, err
	}
	seen, err := v.cfgs.Seen(account)
	if err != nil {
		return nil, vaultAPIError(err)
	}
	return seen, nil
}

// GuideSeen implements webapi.Drafts.
func (c *controller) GuideSeen(account, name string) error {
	v, err := c.draftVault(c.daemon())
	if err != nil {
		return err
	}
	c.draftMu.Lock()
	defer c.draftMu.Unlock()
	if err := v.cfgs.MarkSeen(account, name); err != nil {
		return vaultAPIError(err)
	}
	return nil
}

// saltDraft gives a draft kept without a salt its salt.
func (c *controller) saltDraft(v *vaultState, account string) (cfgstore.Draft, error) {
	c.draftMu.Lock()
	defer c.draftMu.Unlock()
	dr, ok, err := v.cfgs.Draft(account)
	switch {
	case err != nil:
		return cfgstore.Draft{}, err
	case !ok:
		return cfgstore.Draft{}, fmt.Errorf("%w: no draft", api.ErrNotFound)
	}
	if added, err := dr.EnsureSalt(); err != nil || !added {
		return dr, err
	}
	return dr, v.cfgs.PutDraft(dr)
}

// SaveDraft implements webapi.Drafts: the key enters the draft whatever
// its value; a key of the start or of a group of console_edit, a table
// and a table the file does not have are refused.
func (c *controller) SaveDraft(account, name string, dv api.DraftValue) (api.DraftView, error) {
	d := c.daemon()
	v, err := c.draftVault(d)
	if err != nil {
		return api.DraftView{}, err
	}
	dr, err := c.saveDraft(d, v, account, name, dv)
	if err != nil || len(dr.Values) == 0 {
		return api.DraftView{}, err
	}
	// The checks read files: the lock of the drafts is not held for them.
	return c.draftView(d, v, dr)
}

// saveDraft keeps the draft with one key changed; a draft left without
// keys is removed and returned empty.
func (c *controller) saveDraft(d *daemon, v *vaultState, account, name string, dv api.DraftValue) (cfgstore.Draft, error) {
	c.draftMu.Lock()
	defer c.draftMu.Unlock()
	key := strings.TrimSpace(dv.Key)
	if _, err := d.fileConfig().ConsoleKey(key); err != nil {
		return cfgstore.Draft{}, &webapi.FieldError{Field: "key", Err: fmt.Errorf("%w: %s: %v", api.ErrBadRequest, key, err)} //nolint:errorlint // one sentinel, the cause as text
	}
	switch {
	case dv.Drop || dv.Remove:
	case len(dv.Value) > config.MaxConsoleValue || !json.Valid([]byte(dv.Value)):
		return cfgstore.Draft{}, &webapi.FieldError{Field: "value", Err: fmt.Errorf("%w: the value is not JSON text of at most %d bytes", api.ErrBadRequest, config.MaxConsoleValue)}
	}
	now := vaultClock().UTC()
	dr, err := openDraft(d, v, account, now)
	if err != nil {
		return cfgstore.Draft{}, err
	}
	switch {
	case dv.Drop:
		delete(dr.Values, key)
		delete(dr.Base, key)
	case dv.Remove:
		values, err := storedValues(v)
		if err != nil {
			return cfgstore.Draft{}, err
		}
		if _, had := values[key]; !had && !keptApart(d.cfg, v, key) {
			return cfgstore.Draft{}, &webapi.FieldError{Field: "key", Err: fmt.Errorf("%w: %s has no value of the admin panel", api.ErrBadRequest, key)}
		}
		dr.Values[key] = ""
	default:
		dr.Values[key] = keepLinks(d, v, key, dv.Value, dr.Values[key])
	}
	if _, had := dr.Base[key]; !had && !dv.Drop {
		dr.Base[key] = keyDigest(d.cfg, v, key)
	}
	dr.Name, dr.Changed = name, now
	if len(dr.Values) == 0 {
		if err := v.cfgs.DeleteDraft(account); err != nil && !errors.Is(err, cfgstore.ErrNotFound) {
			return cfgstore.Draft{}, err
		}
		return cfgstore.Draft{}, nil
	}
	if err := v.cfgs.PutDraft(dr); err != nil {
		if errors.Is(err, cfgstore.ErrTooMany) {
			return cfgstore.Draft{}, fmt.Errorf("%w: %v", api.ErrBadRequest, err) //nolint:errorlint // one sentinel, the cause as text
		}
		return cfgstore.Draft{}, err
	}
	return dr, nil
}

// keepLinks puts back the links the console showed shortened and the
// administrator left as they were: of the draft before this change, else of
// the value in force.
func keepLinks(d *daemon, v *vaultState, key, text, draft string) string {
	cur, err := valueInForce(d.cfg, v, key)
	if err != nil {
		cur = ""
	}
	return config.KeepLinks(key, text, draft, cur)
}

// openDraft returns the draft of the account with its salt, or a new
// one started at now.
func openDraft(d *daemon, v *vaultState, account string, now time.Time) (cfgstore.Draft, error) {
	dr, ok, err := v.cfgs.Draft(account)
	if err != nil {
		return cfgstore.Draft{}, err
	}
	if !ok {
		dr = cfgstore.Draft{Account: account, Started: now, Version: configVersion(d.cfg), Values: map[string]string{}, Base: map[string]string{}}
	}
	_, err = dr.EnsureSalt()
	return dr, err
}

// DeleteDraft implements webapi.Drafts.
func (c *controller) DeleteDraft(account string) error {
	c.draftMu.Lock()
	defer c.draftMu.Unlock()
	v, err := c.draftVault(c.daemon())
	if err != nil {
		return err
	}
	if err := v.cfgs.DeleteDraft(account); errors.Is(err, cfgstore.ErrNotFound) {
		return fmt.Errorf("%w: no draft", api.ErrNotFound)
	} else if err != nil {
		return err
	}
	return nil
}

// ReviewDraft implements webapi.Drafts.
func (c *controller) ReviewDraft(account string) (api.DraftView, error) {
	d := c.daemon()
	v, err := c.draftVault(d)
	if err != nil {
		return api.DraftView{}, err
	}
	dr, err := c.rebaseDraft(d, v, account)
	if err != nil {
		return api.DraftView{}, err
	}
	return c.draftView(d, v, dr)
}

// rebaseDraft takes the values in force as the base of the draft.
func (c *controller) rebaseDraft(d *daemon, v *vaultState, account string) (cfgstore.Draft, error) {
	c.draftMu.Lock()
	defer c.draftMu.Unlock()
	dr, ok, err := v.cfgs.Draft(account)
	if err != nil {
		return cfgstore.Draft{}, err
	}
	if !ok {
		return cfgstore.Draft{}, fmt.Errorf("%w: no draft", api.ErrNotFound)
	}
	for _, key := range dr.Keys() {
		dr.Base[key] = keyDigest(d.cfg, v, key)
	}
	dr.Version = configVersion(d.cfg)
	if _, err := dr.EnsureSalt(); err != nil {
		return cfgstore.Draft{}, err
	}
	return dr, v.cfgs.PutDraft(dr)
}

// ApplyDraft implements webapi.Drafts: the draft the page showed, no key
// changed in force since it entered the draft, no critical change, the
// checks pass; the values that differ from the file are stored, the ones
// equal to it removed, and the configuration reloads. When the reload
// fails, the values and the draft are put back.
func (c *controller) ApplyDraft(ctx context.Context, account, digest, by, ip string) (webapi.DraftApplied, error) {
	return c.applyDraft(ctx, account, by, ip, func(_ *daemon, _ *vaultState, dr cfgstore.Draft, view api.DraftView) error {
		switch {
		case dr.Digest() != digest:
			return api.ErrDraftChanged
		case view.Critical:
			return api.ErrChangeRequired
		}
		return nil
	})
}

// ApplyChange implements webapi.Drafts: the draft of a request of the
// kind change, critical changes included, while its difference is the
// one the request was made for (SPEC §33.5).
func (c *controller) ApplyChange(ctx context.Context, account, diffSum, by, ip string) (webapi.DraftApplied, error) {
	out, err := c.applyDraft(ctx, account, by, ip, func(d *daemon, v *vaultState, dr cfgstore.Draft, view api.DraftView) error {
		if _, p := changeOf(d, v, dr, view); p != diffSum {
			return api.ErrDraftChanged
		}
		return nil
	})
	if errors.Is(err, api.ErrNotFound) {
		// The draft was applied or deleted since the request.
		return out, fmt.Errorf("%w: the draft is gone", api.ErrDraftChanged)
	}
	return out, err
}

// applyDraft applies the draft of account once check accepts it; see
// ApplyDraft.
func (c *controller) applyDraft(ctx context.Context, account, by, ip string, check func(*daemon, *vaultState, cfgstore.Draft, api.DraftView) error) (webapi.DraftApplied, error) {
	c.cfgMu.Lock()
	defer c.cfgMu.Unlock()
	c.draftMu.Lock()
	defer c.draftMu.Unlock()
	d := c.daemon()
	file := d.fileConfig()
	if file.Web.Admin.ConsoleReadOnly {
		return webapi.DraftApplied{}, notAllowed(file, "")
	}
	v, err := c.draftVault(d)
	if err != nil {
		return webapi.DraftApplied{}, err
	}
	dr, ok, err := v.cfgs.Draft(account)
	if err != nil {
		return webapi.DraftApplied{}, err
	}
	if !ok {
		return webapi.DraftApplied{}, fmt.Errorf("%w: no draft", api.ErrNotFound)
	}
	view, err := c.draftView(d, v, dr)
	if err != nil {
		return webapi.DraftApplied{}, err
	}
	if err := check(d, v, dr, view); err != nil {
		return webapi.DraftApplied{}, err
	}
	if err := applicable(view); err != nil {
		return webapi.DraftApplied{}, err
	}
	old, err := v.cfgs.Values()
	if err != nil {
		return webapi.DraftApplied{}, err
	}
	before, secret := valuesBefore(d.cfg, v, view.Entries)
	now := vaultClock().UTC()
	var set []cfgstore.Value
	var drop, restart []string
	for _, e := range view.Entries {
		text := dr.Values[e.Key]
		if text == "" || file.SameConsoleValue(e.Key, text) {
			drop = append(drop, e.Key)
		} else {
			set = append(set, cfgstore.Value{Key: e.Key, Value: text, Changed: now, By: by})
		}
		if e.Restart {
			restart = append(restart, e.Key)
		}
	}
	if err := v.cfgs.Apply(account, set, drop); err != nil {
		return webapi.DraftApplied{}, err
	}
	if err := c.reloadAs(ctx, by, ip); err != nil {
		c.restoreValues(v, old, dr)
		return webapi.DraftApplied{}, fmt.Errorf("%w: the draft could not be applied: %v", api.ErrUnavailable, err) //nolint:errorlint // one sentinel, the cause as text
	}
	if err := confirmEnds(d.cfg, v, dr); err != nil {
		return webapi.DraftApplied{}, err
	}
	keys := dr.Keys()
	c.configChanged(v, changedByConsole, keys, before, secret, true, by, ip)
	return webapi.DraftApplied{Keys: keys, Restart: restart}, nil
}

// confirmEnds lets the ends confirmed with a draft, of a transition period
// and of keeping passwords, take the place of those set on the pages.
func confirmEnds(cfg *config.Config, v *vaultState, dr cfgstore.Draft) error {
	if v.pw == nil {
		return nil
	}
	for key := range dr.Values {
		if name, ok := transitionOf(cfg, key); ok {
			if err := v.pw.ResetTransition(name); err != nil {
				return fmt.Errorf("%w: the earlier end of the transition period stays in force: %v", api.ErrUnavailable, err) //nolint:errorlint // one sentinel, the cause as text
			}
		}
	}
	if _, ok := dr.Values[keyCapture]; ok {
		if err := v.pw.ResetCaptureUntil(); err != nil {
			return fmt.Errorf("%w: the earlier end of keeping passwords stays in force: %v", api.ErrUnavailable, err) //nolint:errorlint // one sentinel, the cause as text
		}
	}
	return nil
}

// valuesBefore are the values in force of the keys of a draft, but for the
// secrets, and which keys are secrets. The draft shows its links shortened,
// so they are read again, before the change applies.
func valuesBefore(cfg *config.Config, v *vaultState, entries []api.DraftEntry) (before map[string]string, secret map[string]bool) {
	before, secret = make(map[string]string, len(entries)), make(map[string]bool, len(entries))
	for _, e := range entries {
		if text, err := valueInForce(cfg, v, e.Key); err == nil && !e.Secret {
			before[e.Key] = text
		}
		secret[e.Key] = e.Secret
	}
	return before, secret
}

// applicable refuses a draft that cannot apply as it is: a key that
// changed in force since it entered the draft, a check that fails.
func applicable(view api.DraftView) error {
	var diverged []string
	for _, e := range view.Entries {
		if e.Diverged {
			diverged = append(diverged, e.Key)
		}
	}
	if len(diverged) > 0 {
		return fmt.Errorf("%w: %s", api.ErrDraftDiverged, strings.Join(diverged, ", "))
	}
	if len(view.Errors) > 0 {
		return fmt.Errorf("%w: %s", api.ErrDraftInvalid, view.Errors[0])
	}
	return nil
}

// changeOf makes the difference of a draft as a request of the kind
// change shows it, and its print: the digest of the draft, the value in
// force of each key with where it comes from, and the value of the file
// a removed key returns to. The same print means the same difference.
func changeOf(d *daemon, v *vaultState, dr cfgstore.Draft, view api.DraftView) ([]api.ChangeEntry, string) {
	file := d.fileConfig()
	h := sha256.New()
	fmt.Fprintf(h, "%s\n", dr.Digest())
	out := make([]api.ChangeEntry, 0, len(view.Entries))
	for _, e := range view.Entries {
		ce := api.ChangeEntry{Key: e.Key, Origin: e.Origin, Remove: e.Remove, Critical: e.Critical, Restart: e.Restart}
		cur, err := valueInForce(d.cfg, v, e.Key)
		if err != nil {
			cur = ""
		}
		to, holds := file.ShownValue(e.Key, dr.Values[e.Key])
		if e.Remove {
			if to, err = file.KeyValue(e.Key); err != nil {
				to = ""
			}
		}
		// The print covers the value typed, secrets included, and the
		// value of the file a removed key returns to.
		fmt.Fprintf(h, "%d:%s%s:%s\n", len(e.Key), e.Key, keyDigest(d.cfg, v, e.Key), cfgstore.ValueDigest(dr.Values[e.Key]+"\x00"+to))
		ce.Secrets = holds && !e.Secret
		if e.Secret {
			ce.Secret = api.SecretSet
			if d.cfg.SecretSet(e.Key) {
				ce.Secret = api.SecretReplaced
			}
		} else {
			ce.From, ce.To = cur, to
			if items, _, err := d.cfg.ListDiff(e.Key, dr.Values[e.Key], file); err == nil {
				ce.Items = items
			}
		}
		out = append(out, ce)
	}
	return out, hex.EncodeToString(h.Sum(nil))
}

// PrepareChange implements webapi.Drafts: the draft the browser signed,
// no key changed in force since it entered the draft, the checks pass.
// Any draft may apply this way; a draft with a critical change only this
// way.
func (c *controller) PrepareChange(account, digest string) (string, error) {
	d := c.daemon()
	file := d.fileConfig()
	if file.Web.Admin.ConsoleReadOnly {
		return "", notAllowed(file, "")
	}
	v, err := c.draftVault(d)
	if err != nil {
		return "", err
	}
	dr, ok, err := v.cfgs.Draft(account)
	switch {
	case err != nil:
		return "", err
	case !ok:
		return "", fmt.Errorf("%w: no draft", api.ErrNotFound)
	case dr.Digest() != digest:
		return "", api.ErrDraftChanged
	}
	view, err := c.draftView(d, v, dr)
	if err != nil {
		return "", err
	}
	if err := applicable(view); err != nil {
		return "", err
	}
	_, diffSum := changeOf(d, v, dr, view)
	return diffSum, nil
}

// ChangeDiff implements webapi.Drafts. A difference that is no longer
// the one of the request is not shown: the person on the server sees
// only a difference that approving it would apply.
func (c *controller) ChangeDiff(account, diffSum string) (api.ChangeDiff, error) {
	d := c.daemon()
	v, err := c.draftVault(d)
	if err != nil {
		return api.ChangeDiff{Problem: api.ProblemNoStore}, nil //nolint:nilerr // the store is closed: the answer says so
	}
	dr, ok, err := v.cfgs.Draft(account)
	if err != nil {
		return api.ChangeDiff{}, err
	}
	if !ok {
		return api.ChangeDiff{Problem: api.ProblemDraftChanged}, nil
	}
	view, err := c.draftView(d, v, dr)
	if err != nil {
		return api.ChangeDiff{}, err
	}
	changes, p := changeOf(d, v, dr, view)
	diverged := slices.ContainsFunc(view.Entries, func(e api.DraftEntry) bool { return e.Diverged })
	if p != diffSum || diverged {
		return api.ChangeDiff{Problem: api.ProblemDraftChanged}, nil
	}
	out := api.ChangeDiff{Changes: changes}
	for _, ch := range changes {
		if ch.Critical {
			out.Critical++
		}
	}
	switch {
	case d.fileConfig().Web.Admin.ConsoleReadOnly:
		out.Problem = api.ProblemReadOnly
	case len(view.Errors) > 0:
		out.Problem = api.ProblemDraftInvalid
		for _, is := range view.Errors {
			out.Errors = append(out.Errors, is.String())
		}
	}
	return out, nil
}

// restoreValues puts back the values of the console and the draft after a
// reload that failed.
func (c *controller) restoreValues(v *vaultState, old map[string]cfgstore.Value, dr cfgstore.Draft) {
	var set []cfgstore.Value
	var drop []string
	for _, key := range dr.Keys() {
		if val, ok := old[key]; ok {
			set = append(set, val)
		} else {
			drop = append(drop, key)
		}
	}
	err := v.cfgs.Apply("", set, drop)
	if err == nil {
		err = v.cfgs.PutDraft(dr)
	}
	if err != nil {
		c.daemon().log.Error("a draft of the admin panel could not be put back", "err", err)
	}
}

// ResetValue implements webapi.Drafts: «Return the value of the file». The
// return of a critical key is a critical change (SPEC §33.5): a draft that
// removes the value carries it.
func (c *controller) ResetValue(ctx context.Context, key, by, ip string) error {
	file := c.daemon().fileConfig()
	if file.Web.Admin.ConsoleReadOnly {
		return notAllowed(file, "")
	}
	key = strings.TrimSpace(key)
	if k, err := file.LookupKey(key); err != nil || k.Critical {
		if v, verr := c.draftVault(c.daemon()); verr != nil {
			return verr
		} else if vals, verr := storedValues(v); verr != nil {
			return verr
		} else if _, had := vals[key]; !had {
			return fmt.Errorf("%w: no value of the admin panel for %s", api.ErrNotFound, key)
		}
		if err == nil {
			return api.ErrChangeRequired
		}
	}
	_, err := c.resetValues(ctx, api.ResetRequest{Keys: []string{key}}, by, ip)
	return err
}

// checkReset tells what a reset would do: the keys it returns to the file
// and the recipients of data that are closed after it and are not now.
func (c *controller) checkReset(d *daemon, v *vaultState, req api.ResetRequest) (api.ResetResult, error) {
	vals, err := storedValues(v)
	if err != nil {
		return api.ResetResult{}, err
	}
	other, err := v.otherValues(c.daemon().cfg)
	if err != nil {
		return api.ResetResult{}, err
	}
	for key, o := range other {
		vals[key] = o.text
	}
	keys := sortedKeys(vals)
	if !req.All {
		keys = slices.DeleteFunc(keys, func(k string) bool { return !slices.Contains(req.Keys, k) })
		if len(keys) == 0 {
			return api.ResetResult{}, fmt.Errorf("%w: no value of the admin panel for %s", api.ErrNotFound, strings.Join(req.Keys, ", "))
		}
	}
	out := api.ResetResult{Keys: keys}
	// The reload after the reset reads the file again. One that does not load
	// changes nothing then: the configuration in force stays.
	file, err := config.LoadFile(c.path, true)
	if err != nil {
		file = d.fileConfig()
	}
	after, _ := applyConsole(file, v, c.o.Secrets, slog.New(slog.DiscardHandler), []leftOut{{keys: func(k string) bool { return slices.Contains(keys, k) }}})
	was := d.cfg.ClosedRecipients()
	sum := sha256.New()
	fmt.Fprintf(sum, "%q\n", keys)
	for _, r := range after.ClosedRecipients() {
		if slices.ContainsFunc(was, func(o config.Recipient) bool { return r.Same(&o) }) {
			continue
		}
		x := api.ResetCloses{Kind: r.Kind, Name: r.Name, Problem: r.Problem, Key: r.ProblemKey()}
		out.Closes = append(out.Closes, x)
		fmt.Fprintf(sum, "%q\n", []string{x.Kind, x.Name, x.Problem, x.Key})
	}
	out.Confirm = hex.EncodeToString(sum.Sum(nil))
	return out, nil
}

// resetValues removes values of the console, reloads and reports them. A
// reset that closes recipients of data is refused without the confirmation
// of exactly these.
func (c *controller) resetValues(ctx context.Context, req api.ResetRequest, by, ip string) (api.ResetResult, error) {
	c.cfgMu.Lock()
	defer c.cfgMu.Unlock()
	v, err := c.draftVault(c.daemon())
	if err != nil {
		return api.ResetResult{}, err
	}
	check, err := c.checkReset(c.daemon(), v, req)
	if err != nil || req.Check || len(check.Keys) == 0 {
		return check, err
	}
	if len(check.Closes) > 0 && req.Confirm != check.Confirm {
		return api.ResetResult{}, &api.ResetConfirmError{Check: check}
	}
	d := c.daemon()
	had := check.Keys
	before := make(map[string]string, len(had))
	secret := map[string]bool{}
	for _, k := range had {
		if text, err := valueInForce(d.cfg, v, k); err == nil {
			before[k] = text
		}
		if ck, err := d.fileConfig().LookupKey(k); err == nil {
			secret[k] = ck.Secret
		}
	}
	other, err := v.otherValues(d.cfg)
	if err != nil {
		return api.ResetResult{}, err
	}
	level3, err := storedValues(v)
	if err != nil {
		return api.ResetResult{}, err
	}
	// A key may have a value of level 3 and one kept apart: both go.
	if keys := keysIn(had, level3); len(keys) > 0 {
		if _, err := v.cfgs.Reset(keys); err != nil {
			return api.ResetResult{}, err
		}
	}
	if err := v.dropOthers(keysIn(had, other), by); err != nil {
		return api.ResetResult{}, err
	}
	out := api.ResetResult{Keys: had}
	err = c.reloadAs(ctx, by, ip)
	c.configChanged(v, changedToFile, had, before, secret, err == nil, by, ip)
	if err != nil {
		return out, fmt.Errorf("%w: the values were removed, the configuration did not reload: %v", api.ErrUnavailable, err) //nolint:errorlint // one sentinel, the cause as text
	}
	return out, nil
}

// configChanged reports keys the console changed or returned to the file
// (SPEC §33.4): the event names them, and the log of values has the value
// in force before and after each. Without a reload the value of the file
// is the one that follows.
func (c *controller) configChanged(v *vaultState, origin string, keys []string, before map[string]string, secret map[string]bool, reloaded bool, by, ip string) {
	d := c.daemon()
	list := make([]changes.Change, 0, len(keys))
	for _, k := range keys {
		ch := changes.Change{Field: k, Secret: secret[k], Origin: changes.OriginFile}
		if reloaded && originInForce(d.cfg, v, k) == config.OriginConsole {
			ch.Origin = changes.OriginConsole
		}
		if !secret[k] {
			to, err := valueInForce(d.cfg, v, k)
			if !reloaded {
				to, err = d.fileConfig().KeyValue(k)
			}
			if err != nil {
				to = ""
			}
			ch = valueChange(k, before[k], to, ch.Origin)
		}
		list = append(list, ch)
	}
	v.logValues(by, ip, list)
	d.events.Emit(events.Event{Event: events.ConfigChanged, Level: events.LevelMedium, ClientIP: ip, Account: by,
		Data: map[string]any{"origin": origin, "keys": keys, "by": by}})
}

// findDraft returns the draft of the account named by its key or by the
// name it was saved with.
func findDraft(v *vaultState, account string) (cfgstore.Draft, error) {
	if dr, ok, err := v.cfgs.Draft(account); err != nil || ok {
		return dr, err
	}
	all, err := v.cfgs.Drafts()
	if err != nil {
		return cfgstore.Draft{}, err
	}
	var found []cfgstore.Draft
	for _, dr := range all {
		if strings.EqualFold(dr.Name, account) {
			found = append(found, dr)
		}
	}
	switch len(found) {
	case 0:
		return cfgstore.Draft{}, fmt.Errorf("%w: no draft of %q", api.ErrNotFound, account)
	case 1:
		return found[0], nil
	}
	return cfgstore.Draft{}, fmt.Errorf("%w: give the key of the account", api.ErrAmbiguous)
}

// DraftList implements api.Drafts.
func (c *controller) DraftList() ([]api.DraftView, error) {
	v, err := c.draftVault(c.daemon())
	if err != nil {
		return nil, err
	}
	all, err := v.cfgs.Drafts()
	if err != nil {
		return nil, err
	}
	out := make([]api.DraftView, 0, len(all))
	for _, dr := range all {
		started, changed := dr.Started.UTC(), dr.Changed.UTC()
		out = append(out, api.DraftView{Exists: true, Account: dr.Account, Name: dr.Name, Changes: len(dr.Values), Started: &started, Changed: &changed})
	}
	return out, nil
}

// DraftShow implements api.Drafts.
func (c *controller) DraftShow(account string) (api.DraftView, error) {
	d := c.daemon()
	v, err := c.draftVault(d)
	if err != nil {
		return api.DraftView{}, err
	}
	dr, err := findDraft(v, account)
	if err != nil {
		return api.DraftView{}, err
	}
	return c.draftView(d, v, dr)
}

// DraftDelete implements api.Drafts.
func (c *controller) DraftDelete(account, by string) error {
	c.draftMu.Lock()
	defer c.draftMu.Unlock()
	d := c.daemon()
	v, err := c.draftVault(d)
	if err != nil {
		return err
	}
	dr, err := findDraft(v, account)
	if err != nil {
		return err
	}
	if err := v.cfgs.DeleteDraft(dr.Account); err != nil {
		return err
	}
	d.events.Emit(events.Event{Event: events.AdminAction, Level: events.LevelMedium,
		Data: map[string]any{"action": webapi.ActionDraftDelete, "target": dr.Name, "by": by, "role": config.RoleAdmin}})
	return nil
}

// ConsoleValues implements api.Drafts: the values of level 3, of the
// groups of settings and of the applications of the file.
func (c *controller) ConsoleValues() ([]api.ConsoleValue, error) {
	d := c.daemon()
	v, err := c.draftVault(d)
	if err != nil {
		return nil, err
	}
	vals, err := v.cfgs.Values()
	if err != nil {
		return nil, err
	}
	file := d.fileConfig()
	out := make([]api.ConsoleValue, 0, len(vals))
	for _, key := range sortedKeys(vals) {
		val := vals[key]
		shown, _ := file.ShownValue(key, val.Value)
		cv := api.ConsoleValue{Key: key, Value: config.ShownLinks(key, shown), Changed: val.Changed.UTC(), By: val.By, Level3: true, Given: file.GivenBy(key)}
		k, err := file.ConsoleKey(key)
		cv.Applies = err == nil && !file.Web.Admin.ConsoleReadOnly && d.console.applies(key)
		if err == nil && k.Secret {
			cv.Value, cv.Secret = "", true
		}
		out = append(out, cv)
	}
	other, err := v.otherValues(d.cfg)
	if err != nil {
		return nil, err
	}
	for _, key := range sortedKeys(other) {
		o := other[key]
		out = append(out, api.ConsoleValue{Key: key, Value: config.ShownLinks(key, o.text), Changed: o.changed.UTC(), By: o.by,
			Applies: d.cfg.ConsoleDecides(key) && (!o.edit || d.console.invalid == ""), Given: d.cfg.GivenBy(key)})
	}
	slices.SortStableFunc(out, func(a, b api.ConsoleValue) int { return strings.Compare(a.Key, b.Key) })
	return out, nil
}

// keysIn are the keys that in has.
func keysIn[V any](keys []string, in map[string]V) []string {
	return slices.DeleteFunc(slices.Clone(keys), func(k string) bool { _, ok := in[k]; return !ok })
}

// otherValue is a value of the console kept apart from those of level 3.
type otherValue struct {
	text    string
	changed time.Time
	by      string
	// edit: a value over an application of the file, in force as part of the
	// merged configuration.
	edit bool
}

// otherValues are the values of the console kept apart from those of level
// 3: of the groups of settings, over the applications of the file and the
// ends of transition periods.
func (v *vaultState) otherValues(cfg *config.Config) (map[string]otherValue, error) {
	stored, err := v.readStored()
	if err != nil {
		return nil, err
	}
	out := make(map[string]otherValue, len(stored))
	for key, text := range stored {
		out[key] = otherValue{text: text}
	}
	if v.apps != nil {
		edits, err := v.apps.Edits()
		if err != nil {
			return nil, err
		}
		for name, e := range edits {
			for _, f := range editFields(name, e, cfg.Profiles[name]) {
				if f.text != "" {
					out[f.key] = otherValue{text: f.text, changed: e.Changed, by: e.ChangedBy, edit: true}
				}
			}
		}
	}
	ends, err := v.twofa.TransitionOverrides()
	if err != nil {
		return nil, vaultAPIError(err)
	}
	for name, t := range ends {
		out[vault.TransitionKey(name)] = otherValue{text: `"` + t.UTC().Format(time.RFC3339) + `"`}
	}
	return out, nil
}

// dropOthers removes the values of keys that otherValues lists.
func (v *vaultState) dropOthers(keys []string, by string) error {
	keep := func(key string) bool { return !slices.Contains(keys, key) }
	var groups []string
	edits := map[string]bool{}
	for _, key := range keys {
		switch {
		case config.GroupOf(key) != "":
			groups = append(groups, config.GroupOf(key))
		case strings.HasSuffix(key, ".transition_until"):
			if err := v.twofa.ResetTransition(strings.TrimSuffix(strings.TrimPrefix(key, "profile."), ".transition_until")); err != nil {
				return vaultAPIError(err)
			}
		default:
			edits[strings.TrimPrefix(key[:strings.LastIndexByte(key, '.')], "profile.")] = true
		}
	}
	if err := v.dropGroupValues(groups, keep); err != nil {
		return err
	}
	if len(edits) == 0 {
		return nil
	}
	stored, err := v.apps.Edits()
	if err != nil {
		return err
	}
	for _, name := range sortedKeys(edits) {
		if err := v.apps.SetEdit(name, editOnly(name, stored[name], keep), by); err != nil {
			return appstoreError(err)
		}
	}
	return nil
}

// dropGroupValues keeps of the values of groups only those keep names.
func (v *vaultState) dropGroupValues(groups []string, keep func(key string) bool) error {
	if slices.Contains(groups, config.GroupLink) {
		if err := v.twofa.ResetLinkTTL(); err != nil {
			return vaultAPIError(err)
		}
	}
	if slices.Contains(groups, config.GroupPolicy) && v.pw != nil {
		o, err := v.pw.PolicyOverride()
		if err == nil {
			err = v.pw.SetPolicyOverride(o.Only(keep))
		}
		if err != nil {
			return vaultAPIError(err)
		}
	}
	if slices.Contains(groups, config.GroupPortal) || slices.Contains(groups, config.GroupGenerator) {
		o, err := v.twofa.PageOverride()
		if err == nil {
			err = v.twofa.SetPageOverride(o.Only(keep))
		}
		if err != nil {
			return vaultAPIError(err)
		}
	}
	if p := v.section(); p != nil && slices.Contains(groups, config.GroupPrivacy) {
		o, err := p.TermsOverride()
		if err == nil {
			err = p.SetTermsOverride(o.Only(keep))
		}
		if err != nil {
			return privacyAPIError(err)
		}
	}
	return nil
}

// ResetConsoleValues implements api.Drafts: on the server even
// console_read_only does not keep a value.
func (c *controller) ResetConsoleValues(req api.ResetRequest, by string) (api.ResetResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), reloadTimeout)
	defer cancel()
	return c.resetValues(ctx, req, by, "")
}
