package config

// This file: the values the console gives keys of the configuration at
// level 3 (SPEC §33.3, §33.5, §33.6, §33.9). Every key has a class: a key
// of the start only the file sets, a key of a group of §32.11 the console
// changes at level 2, every other key at level 3 with the permission of
// the server. A key is critical or not; the critical keys are listed once,
// here. A value of the console is the text of the key in JSON; it is read
// as the file reads the key, and the configuration with the values of the
// console on top is a copy that shares with the file only what it does not
// change.

import (
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/BurntSushi/toml"

	"aldap/internal/secret"
)

// Classes of a key for the console.
const (
	// KeyStart is a key of the start (SPEC §33.9): the core reads it
	// before the store opens, or it is a permission of the console
	// itself. Only the file sets it.
	KeyStart = "start"
	// KeyGroup is a key of a group of settings of console_edit (SPEC
	// §32.11): the console changes it at level 2, not in a draft.
	KeyGroup = "group"
	// KeyLevel3 is every other key: the console changes it with the
	// permission of the server.
	KeyLevel3 = "level3"
)

// Errors of a key the console names.
var (
	// ErrNotConsoleKey reports a key the console cannot give a value: a
	// key of the start or of a group of console_edit.
	ErrNotConsoleKey = errors.New("the console cannot set this key")
	// ErrNotValue reports a table: the console sets its keys one by one.
	ErrNotValue = errors.New("a table, not a value")
	// ErrNoTable reports a key of a named table the configuration of the
	// file does not have: the console does not create or remove tables.
	ErrNoTable = errors.New("no such table in the configuration file")
	// ErrValue reports a value that is not the text of a value of the
	// key.
	ErrValue = errors.New("invalid value")
)

// MaxConsoleValue bounds the JSON text of one value of the console.
const MaxConsoleValue = 64 << 10

// ConsoleKey is a key the console names: the key itself, the key as
// docs/config.md names it and what the console may do with it.
type ConsoleKey struct {
	// Key is the dotted key, with the names of its tables.
	Key string `json:"key"`
	// Pattern is the key as docs/config.md names it:
	// profile.<name>.cache.ttl, events.webhook[].
	Pattern string `json:"pattern"`
	// Type is the type of the key as docs/config.md names it.
	Type string `json:"type"`
	// Class is KeyStart, KeyGroup or KeyLevel3.
	Class string `json:"class"`
	// Critical marks a change that only a confirmed request of the kind
	// change applies (SPEC §33.5).
	Critical bool `json:"critical,omitempty"`
	// Restart marks a key the core reads at the start of the process: a
	// new value applies after a restart.
	Restart bool `json:"restart,omitempty"`
	// Secret marks a secret: its value is never shown.
	Secret bool `json:"secret,omitempty"`
}

// startKeys are the keys of the start (SPEC §33.9): the store, the IPC
// socket, the files the configuration includes, the mode, the link of the
// web container with the core, the files of the emergency administrator
// and the permissions of the console itself. A rule ending in ".*" covers
// the keys under it.
var startKeys = []string{
	"store", "store.*",
	"server.mode", "server.ipc_socket", "server.include",
	"web.listen", "web.tls", "web.tls.*", "web.client[]", "web.client[].*",
	"web.admin.emergency_user", "web.admin.emergency_password_hash", "web.admin.emergency_password_hash_file",
	"web.admin.emergency_totp_secret", "web.admin.emergency_totp_secret_file",
	"web.admin.console_read_only", "web.admin.permit_max", "web.admin.session_proof",
}

// groupKeys are the keys of the groups of console_edit (SPEC §32.11).
var groupKeys = []string{
	"vault.policy.min_length", "vault.policy.max_length", "vault.policy.require_upper", "vault.policy.require_lower",
	"vault.policy.require_digit", "vault.policy.require_symbol", "vault.policy.ascii_only", "vault.policy.deny_username",
	"vault.policy.history", "vault.policy.breached_urls", "vault.policy.breached_refresh", "vault.policy.breached_max_entries",
	"vault.policy.max_age", "vault.policy.console_max_age", "vault.policy.expire_warning", "vault.policy.breached_on_sign_in",
	"vault.policy.inactive_lock_after", "vault.policy.app_inactive_after", "vault.policy.inactive_warning",
	"vault.link.ttl",
	"vault.generator.kind", "vault.generator.words", "vault.generator.length",
	"web.portal.password", "web.portal.style", "web.portal.color", "web.portal.background", "web.portal.directory_password_name", "web.portal.username_hint", "web.portal.username_hint_text.uk", "web.portal.username_hint_text.en", "web.portal.org_name", "web.portal.support_contacts", "web.portal.terms_url", "web.portal.subtitle.uk", "web.portal.subtitle.en", "web.portal.install",
	"privacy.controller_name", "privacy.contact", "privacy.grace_days", "privacy.anonymise_after_days", "privacy.copy_available_days",
	"privacy.breach_log_days", "privacy.postpone_max_days", "privacy.mass_guard", "privacy.change_notice_days", "privacy.signin_history_days",
}

// criticalKeys are the critical keys (SPEC §33.5), besides every secret
// and the files and variables a secret is read from: a change after which
// an attacker stays in the system or gets data after the session ends.
var criticalKeys = []string{
	// The connection to the directory and to the source of a migration.
	"upstream.<name>.*", "migration.*",
	// The certificates and keys of TLS, TLS of the listeners and of the
	// outgoing connections.
	"tls.*", "profile.<name>.tls.*", "profile.<name>.transport", "profile.<name>.starttls_required",
	"vault.policy.breached_ca_file", "vault.policy.breached_allow_private",
	// The roles and permissions of the console, its sessions and the
	// addresses of its applications.
	"web.admin.upstream", "web.admin.admin_group", "web.admin.operator_group", "web.admin.viewer_group",
	"web.admin.console_apps", "web.admin.console_edit", "web.admin.console_listen",
	"web.admin.session_idle", "web.admin.session_max", "web.admin.step_up_after", "profile.<name>.console",
	// The API: its tokens, their rights and networks, its listeners.
	"api.*",
	// The trusted proxies and networks the address of a client depends
	// on, the listeners of the applications and what they give without a
	// password.
	"profile.<name>.proxy_protocol.*", "profile.<name>.listen", "profile.<name>.anonymous_bind",
	"profile.<name>.client_bind.*",
	// The addresses and accounts taken out of the limits, the lockdown
	// and the reports of the detector: each lets an attacker work on
	// after the session.
	"ratelimit.allow_cidrs", "ratelimit.allow_accounts", "ratelimit.lockdown.allow_cidrs", "ratelimit.lockdown.allow_accounts",
	"profile.<name>.ratelimit.allow_cidrs", "profile.<name>.ratelimit.allow_accounts",
	"profile.<name>.ratelimit.lockdown.allow_cidrs", "profile.<name>.ratelimit.lockdown.allow_accounts",
	"ids.client_ip_masked.ignore_cidrs",
	// What an application gives: the directory and the entries it reads,
	// the attributes and how they are named, masked and made, and the
	// members of its groups, by which applications grant access.
	"profile.<name>.upstream", "profile.<name>.mock.file", "profile.<name>.bases", "profile.<name>.sources[]",
	"profile.<name>.sources[].*", "profile.<name>.filter", "profile.<name>.exclude_filter", "profile.<name>.attrs.*",
	"profile.<name>.groups.<name>.members.*",
	// How a person signs in to an application: the mode, the passwords
	// it takes, the second factor and who may bind.
	"profile.<name>.mode", "profile.<name>.auth", "profile.<name>.password", "profile.<name>.app_password",
	"profile.<name>.second_factor", "profile.<name>.approve_mode", "profile.<name>.approve_by", "profile.<name>.approve_ahead", "profile.<name>.approve_timeout", "profile.<name>.totp_reuse_window", "profile.<name>.transition_until",
	"profile.<name>.user_bind.*",
	// Where ALDAP sends data: channels of notifications, receivers of
	// events, the address in the links it sends to people.
	"notify.channel[]", "notify.channel[].*", "events.webhook[]", "events.webhook[].*", "events.syslog.*",
	"events.salt_file", "web.portal.base_url",
	// The browsers a sign-in may come from.
	"trusted_browsers.*",
	// The sign-ins people confirm.
	"approve.*",
}

// restartKeys are the keys the core reads at the start of the process
// only (besides the keys of the start).
var restartKeys = []string{
	"api.enabled", "api.listen", "api.metrics.listen", "api.tls.*", "api.client_auth", "api.client_ca",
	"server.log_level", "server.log_format",
}

// matchKey reports whether the pattern is one of rules.
func matchKey(pattern string, rules []string) bool {
	for _, r := range rules {
		if r == pattern {
			return true
		}
		if p, ok := strings.CutSuffix(r, "*"); ok && strings.HasPrefix(pattern, p) {
			return true
		}
	}
	return false
}

// classify fills the class and the marks of k from its pattern; secrets
// names the patterns of the secrets.
func classify(k *ConsoleKey, secrets map[string]bool) {
	k.Secret = k.Type == "secret" || k.Type == "table of secret"
	switch {
	case matchKey(k.Pattern, startKeys):
		k.Class = KeyStart
	case matchKey(k.Pattern, groupKeys):
		k.Class = KeyGroup
	default:
		k.Class = KeyLevel3
	}
	k.Restart = k.Class == KeyStart || matchKey(k.Pattern, restartKeys)
	k.Critical = k.Secret || matchKey(k.Pattern, criticalKeys)
	for _, suffix := range []string{"_file", "_env"} {
		if base, ok := strings.CutSuffix(k.Pattern, suffix); ok && secrets[base] {
			k.Critical = true
		}
	}
}

// secretPatterns names the patterns of the keys of the type secret; the
// model does not change while the process runs.
var secretPatterns = sync.OnceValue(func() map[string]bool {
	out := map[string]bool{}
	for _, k := range Keys() {
		if k.Type == "secret" || k.Type == "table of secret" {
			out[k.Path] = true
		}
	}
	return out
})

// ConsoleKeys lists every key of the configuration as docs/config.md
// names it, with its class and marks; the tables are left out, the arrays
// of tables are in as a whole and by key.
func ConsoleKeys() []ConsoleKey {
	secrets := secretPatterns()
	var out []ConsoleKey
	for _, d := range Keys() {
		if d.Type == "table" {
			continue
		}
		k := ConsoleKey{Key: d.Path, Pattern: d.Path, Type: d.Type}
		classify(&k, secrets)
		out = append(out, k)
	}
	return out
}

// keyWalk is one walk to a key of a configuration.
type keyWalk struct {
	// clone makes the walk copy every table on its way, so that the leaf
	// can be set without changing what the file shares.
	clone bool
	// pattern is the key as docs/config.md names it.
	pattern string
	// profile and rest name the profile of the key and the key in it.
	profile *Profile
	rest    string
}

// LookupKey resolves key in c: the console can name a key of a value in
// a table c has. A key of an array of tables is named by the array as a
// whole.
func (c *Config) LookupKey(key string) (ConsoleKey, error) {
	var w keyWalk
	var leaf reflect.Value
	err := w.walk(reflect.ValueOf(c).Elem(), key, "", func(v reflect.Value) error {
		leaf = v
		return nil
	})
	if err != nil {
		return ConsoleKey{}, err
	}
	k := ConsoleKey{Key: key, Pattern: w.pattern, Type: typeName(leaf.Type())}
	if leaf.Kind() == reflect.Slice && leaf.Type().Elem().Kind() == reflect.Struct {
		k.Type = "array of tables"
	}
	classify(&k, secretPatterns())
	return k, nil
}

// ConsoleKey resolves key like LookupKey and refuses a key the console
// cannot set: a key of the start or of a group of console_edit.
func (c *Config) ConsoleKey(key string) (ConsoleKey, error) {
	k, err := c.LookupKey(key)
	if err != nil {
		return k, err
	}
	switch k.Class {
	case KeyStart:
		return k, fmt.Errorf("%w: only the configuration file sets it", ErrNotConsoleKey)
	case KeyGroup:
		return k, fmt.Errorf("%w: it belongs to a group of settings of the console", ErrNotConsoleKey)
	}
	return k, nil
}

// walk goes along key from the struct v; at the value of the key it
// calls leaf with it. prefix is the key walked so far.
func (w *keyWalk) walk(v reflect.Value, key, prefix string, leaf func(reflect.Value) error) error {
	seg, tail, _ := strings.Cut(key, ".")
	f, ok := fieldByKey(v, seg)
	if !ok || seg == "" {
		return fmt.Errorf("%w: %s", ErrUnknownKey, prefix+seg)
	}
	w.pattern += seg
	here := prefix + seg
	t := f.Type()
	switch {
	case isNamedTable(t) || t.Kind() == reflect.Map && t.Key().Kind() == reflect.String && t.Elem().Kind() == reflect.Struct:
		return w.walkNamed(f, tail, here, leaf)
	case t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.Struct:
		w.pattern += "[]"
		if tail != "" {
			return fmt.Errorf("%w: %s is an array of tables: the console sets it as a whole", ErrNotValue, here)
		}
		return leaf(f)
	case t.Kind() == reflect.Pointer && t.Elem().Kind() == reflect.Struct && !envSettable(t.Elem()):
		if tail == "" {
			return fmt.Errorf("%w: %s", ErrNotValue, here)
		}
		e := reflect.New(t.Elem())
		if !f.IsNil() {
			e.Elem().Set(f.Elem())
		}
		if w.clone {
			f.Set(e)
		}
		w.pattern += "."
		return w.walk(e.Elem(), tail, here+".", leaf)
	case t.Kind() == reflect.Struct && !envSettable(t):
		if tail == "" {
			return fmt.Errorf("%w: %s", ErrNotValue, here)
		}
		w.pattern += "."
		return w.walk(f, tail, here+".", leaf)
	}
	if tail != "" {
		return fmt.Errorf("%w: %s", ErrUnknownKey, prefix+key)
	}
	return leaf(f)
}

// walkNamed goes into the table of a map of named tables whose name
// starts key; the longest name of a table that exists wins, so a name
// with a dot is found too.
func (w *keyWalk) walkNamed(m reflect.Value, key, here string, leaf func(reflect.Value) error) error {
	w.pattern += ".<name>"
	var name string
	for _, k := range m.MapKeys() {
		n := k.String()
		if key == n {
			return fmt.Errorf("%w: %s.%s", ErrNotValue, here, n)
		}
		if strings.HasPrefix(key, n+".") && len(n) > len(name) {
			name = n
		}
	}
	if name == "" {
		if key == "" {
			return fmt.Errorf("%w: %s", ErrNotValue, here)
		}
		return fmt.Errorf("%w: %s.%s", ErrNoTable, here, strings.SplitN(key, ".", 2)[0])
	}
	tail := strings.TrimPrefix(key, name+".")
	nv := reflect.ValueOf(name).Convert(m.Type().Key())
	e := m.MapIndex(nv)
	w.pattern += "."
	if e.Kind() == reflect.Pointer {
		ne := reflect.New(e.Type().Elem())
		ne.Elem().Set(e.Elem())
		if p, ok := ne.Interface().(*Profile); ok {
			p.forConsole()
			if w.clone {
				w.profile, w.rest = p, tail
			}
		}
		if w.clone {
			cp := reflect.MakeMapWithSize(m.Type(), m.Len())
			iter := m.MapRange()
			for iter.Next() {
				cp.SetMapIndex(iter.Key(), iter.Value())
			}
			cp.SetMapIndex(nv, ne)
			m.Set(cp)
		}
		return w.walk(ne.Elem(), tail, here+"."+name+".", leaf)
	}
	ne := reflect.New(e.Type()).Elem()
	ne.Set(e)
	if err := w.walk(ne, tail, here+"."+name+".", leaf); err != nil {
		return err
	}
	if w.clone {
		cp := reflect.MakeMapWithSize(m.Type(), m.Len())
		iter := m.MapRange()
		for iter.Next() {
			cp.SetMapIndex(iter.Key(), iter.Value())
		}
		cp.SetMapIndex(nv, ne)
		m.Set(cp)
	}
	return nil
}

// forConsole gives a copy of a profile its own maps of origins, of keys
// set and of groups, so that a value of the console changes the copy
// only.
func (p *Profile) forConsole() {
	p.origin = maps.Clone(p.origin)
	p.set = maps.Clone(p.set)
	p.Groups = maps.Clone(p.Groups)
}

// KeyValue returns the value of key in c as JSON text; a secret has no
// text.
func (c *Config) KeyValue(key string) (string, error) {
	k, err := c.LookupKey(key)
	if err != nil {
		return "", err
	}
	if k.Secret {
		return "", nil
	}
	var w keyWalk
	var out []byte
	err = w.walk(reflect.ValueOf(c).Elem(), key, "", func(v reflect.Value) error {
		var err error
		out, err = valueJSON(v)
		return err
	})
	return string(out), err
}

// valueJSON is the JSON text of a value with the names of the file: a
// table has the keys of TOML, without the ones left at their zero value,
// and every secret is secret.Redacted.
func valueJSON(v reflect.Value) ([]byte, error) {
	tree, err := jsonTree(v, 0)
	if err != nil {
		return nil, err
	}
	return json.Marshal(tree)
}

// textMarshaler is the type of a value that writes itself as text.
var textMarshaler = reflect.TypeFor[encoding.TextMarshaler]()

func jsonTree(v reflect.Value, depth int) (any, error) {
	if depth > 16 {
		return nil, fmt.Errorf("%w: nested too deep", ErrValue)
	}
	if v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return nil, nil
		}
		v = v.Elem()
	}
	if v.Type().Implements(textMarshaler) || v.Type().Implements(reflect.TypeFor[json.Marshaler]()) {
		b, err := json.Marshal(v.Interface())
		return json.RawMessage(b), err
	}
	switch v.Kind() {
	case reflect.Struct:
		return jsonStruct(v, depth)
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice && v.IsNil() {
			return []any{}, nil
		}
		out := make([]any, v.Len())
		for i := range v.Len() {
			e, err := jsonTree(v.Index(i), depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = e
		}
		return out, nil
	case reflect.Map:
		out := make(map[string]any, v.Len())
		for iter := v.MapRange(); iter.Next(); {
			e, err := jsonTree(iter.Value(), depth+1)
			if err != nil {
				return nil, err
			}
			out[fmt.Sprint(iter.Key().Interface())] = e
		}
		return out, nil
	default:
		b, err := json.Marshal(v.Interface())
		return json.RawMessage(b), err
	}
}

// jsonStruct is the tree of a table: its keys by the names of the file,
// without the keys that are not set.
func jsonStruct(v reflect.Value, depth int) (any, error) {
	out := map[string]any{}
	t := v.Type()
	for i := range t.NumField() {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("toml"), ",")
		if !f.IsExported() || name == "" || name == "-" || v.Field(i).IsZero() {
			continue
		}
		e, err := jsonTree(v.Field(i), depth+1)
		if err != nil {
			return nil, err
		}
		out[name] = e
	}
	return out, nil
}

// WithConsoleValues returns a copy of c with the values of the console on
// top: values maps a key to its JSON text. c itself is not changed. Every
// key set has the origin console. Without values c is returned.
func (c *Config) WithConsoleValues(values map[string]string) (*Config, error) {
	if len(values) == 0 {
		return c, nil
	}
	m := *c
	m.origins = maps.Clone(c.origins)
	for _, key := range sortedKeys(values) {
		if err := m.setConsoleValue(key, values[key]); err != nil {
			return nil, err
		}
	}
	return &m, nil
}

// setConsoleValue sets one value of the console on c, a copy of a
// configuration.
func (c *Config) setConsoleValue(key, text string) error {
	k, err := c.ConsoleKey(key)
	if err != nil {
		return fmt.Errorf("%s: %w", key, err)
	}
	w := keyWalk{clone: true}
	err = w.walk(reflect.ValueOf(c).Elem(), key, "", func(v reflect.Value) error {
		nv, err := decodeConsoleValue(v.Type(), text)
		if err != nil {
			return err
		}
		v.Set(nv)
		return nil
	})
	if err != nil {
		return fmt.Errorf("%s: %w", key, err)
	}
	if w.profile != nil {
		w.profile.setOrigin(w.rest, OriginConsole)
		if slices.Contains(profileExplicitKeys, w.rest) {
			w.profile.markSet(w.rest)
		}
		return nil
	}
	c.setOrigin(stripIndexes(k.Key), OriginConsole)
	return nil
}

// DecodeConsoleValue checks that text is a value of key in c: the JSON
// text of a value the file could give the key.
func (c *Config) DecodeConsoleValue(key, text string) error {
	var w keyWalk
	return w.walk(reflect.ValueOf(c).Elem(), key, "", func(v reflect.Value) error {
		_, err := decodeConsoleValue(v.Type(), text)
		return err
	})
}

// holdsSecret reports a type that is a secret or has one inside: a
// table, a list or an array of tables with a key of the type secret.
func holdsSecret(t reflect.Type) bool { return holdsSecretAt(t, 0) }

func holdsSecretAt(t reflect.Type, depth int) bool {
	if t == inlineType {
		return true
	}
	if depth > 8 {
		return false
	}
	switch t.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map:
		return holdsSecretAt(t.Elem(), depth+1)
	case reflect.Struct:
		for i := range t.NumField() {
			if f := t.Field(i); f.IsExported() && holdsSecretAt(f.Type, depth+1) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

// redactedSecret reports a secret in v given as secret.Redacted: the
// text that stands for a hidden secret is never a secret.
func redactedSecret(v reflect.Value, depth int) bool {
	if v.Type() == inlineType {
		return v.String() == secret.Redacted
	}
	if depth > 8 {
		return false
	}
	switch v.Kind() {
	case reflect.Pointer:
		return !v.IsNil() && redactedSecret(v.Elem(), depth+1)
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			if redactedSecret(v.Index(i), depth+1) {
				return true
			}
		}
	case reflect.Map:
		for iter := v.MapRange(); iter.Next(); {
			if redactedSecret(iter.Value(), depth+1) {
				return true
			}
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() && redactedSecret(v.Field(i), depth+1) {
				return true
			}
		}
	default:
	}
	return false
}

// SecretSet reports whether the secret key has a value in c: given
// inline, or by its _file or _env key.
func (c *Config) SecretSet(key string) bool {
	set := false
	var w keyWalk
	if err := w.walk(reflect.ValueOf(c).Elem(), key, "", func(v reflect.Value) error {
		set = !v.IsZero() && (v.Kind() != reflect.Map || v.Len() > 0)
		return nil
	}); err != nil {
		return false
	}
	for _, suffix := range []string{"_file", "_env"} {
		if v, err := c.KeyValue(key + suffix); err == nil && v != "" && v != `""` && v != "null" {
			set = true
		}
	}
	return set
}

// ShownValue is the text of a value of the console of key as the console
// and the server may see it. A value that is a secret or holds secrets
// inside is decoded and written again, every secret as secret.Redacted;
// holds reports it. A value that cannot be decoded, or of a key c does
// not have, shows nothing.
func (c *Config) ShownValue(key, text string) (shown string, holds bool) {
	var w keyWalk
	err := w.walk(reflect.ValueOf(c).Elem(), key, "", func(v reflect.Value) error {
		if holds = holdsSecret(v.Type()); !holds {
			shown = text
			return nil
		}
		nv, err := decodeConsoleValue(v.Type(), text)
		if err != nil {
			return err
		}
		b, err := valueJSON(nv)
		if err != nil {
			return err
		}
		shown = string(b)
		return nil
	})
	if err != nil {
		return "", holds
	}
	return shown, holds
}

// SameConsoleValue reports whether text is the value key has in c: a
// value of the console equal to the value of the file is not kept.
func (c *Config) SameConsoleValue(key, text string) bool {
	var w keyWalk
	same := false
	if err := w.walk(reflect.ValueOf(c).Elem(), key, "", func(v reflect.Value) error {
		nv, err := decodeConsoleValue(v.Type(), text)
		if err == nil {
			same = reflect.DeepEqual(nv.Interface(), v.Interface()) || emptyBoth(nv, v)
		}
		return nil
	}); err != nil {
		return false
	}
	return same
}

// emptyBoth reports two empty lists or tables: nil and empty are the
// same value of a key.
func emptyBoth(a, b reflect.Value) bool {
	if k := a.Kind(); k == reflect.Slice || k == reflect.Map {
		return a.Len() == 0 && b.Len() == 0
	}
	return false
}

// decodeConsoleValue reads the JSON text of a value as the file reads a
// value of the type t: the text becomes the TOML value of a key, decoded
// with every check of the file.
func decodeConsoleValue(t reflect.Type, text string) (reflect.Value, error) {
	if len(text) > MaxConsoleValue {
		return reflect.Value{}, fmt.Errorf("%w: longer than %d bytes", ErrValue, MaxConsoleValue)
	}
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return reflect.Value{}, fmt.Errorf("%w: not JSON", ErrValue)
	}
	if dec.More() {
		return reflect.Value{}, fmt.Errorf("%w: more than one value", ErrValue)
	}
	var b strings.Builder
	b.WriteString("v = ")
	if err := writeTOML(&b, v); err != nil {
		return reflect.Value{}, err
	}
	holder := reflect.New(reflect.StructOf([]reflect.StructField{{Name: "V", Type: t, Tag: `toml:"v"`}}))
	md, err := toml.Decode(b.String(), holder.Interface())
	if err != nil {
		return reflect.Value{}, fmt.Errorf("%w: %w", ErrValue, sanitizeTOMLError(err))
	}
	if und := md.Undecoded(); len(und) > 0 {
		keys := make([]string, 0, len(und))
		for _, k := range und {
			keys = append(keys, strings.TrimPrefix(k.String(), "v."))
		}
		return reflect.Value{}, fmt.Errorf("%w: %s", ErrUnknownKey, strings.Join(keys, ", "))
	}
	if holdsSecret(t) && redactedSecret(holder.Elem().Field(0), 0) {
		return reflect.Value{}, fmt.Errorf("%w: %s stands for a hidden secret: type the secret itself, or give it by its _file or _env key", ErrValue, secret.Redacted)
	}
	return holder.Elem().Field(0), nil
}

// writeTOML writes a JSON value as an inline TOML value.
func writeTOML(b *strings.Builder, v any) error {
	switch x := v.(type) {
	case nil:
		return fmt.Errorf("%w: null", ErrValue)
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case json.Number:
		if _, err := strconv.ParseInt(x.String(), 10, 64); err != nil {
			if _, err := strconv.ParseFloat(x.String(), 64); err != nil {
				return fmt.Errorf("%w: %s is not a number", ErrValue, x)
			}
		}
		b.WriteString(x.String())
	case string:
		writeTOMLString(b, x)
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteString(", ")
			}
			if err := writeTOML(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		b.WriteByte('{')
		for i, k := range sortedKeys(x) {
			if i > 0 {
				b.WriteString(", ")
			}
			writeTOMLString(b, k)
			b.WriteString(" = ")
			if err := writeTOML(b, x[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("%w: %T", ErrValue, v)
	}
	return nil
}

// writeTOMLString writes s as a basic TOML string: the quote, the
// backslash and the control characters escaped.
func writeTOMLString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(b, `\u%04X`, r)
		case r == utf8.RuneError:
			b.WriteString(`\uFFFD`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
}

// KeyOrigin returns where the value of key in force comes from:
// OriginFile, OriginEnvironment, OriginConsole or "" for a default.
func (c *Config) KeyOrigin(key string) string { return c.originOf(key) }
