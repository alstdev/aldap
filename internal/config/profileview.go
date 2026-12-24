package config

import (
	"encoding/json"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// ProfileSetting is one key of a profile, its value and where the value
// comes from (SPEC §32.9).
type ProfileSetting struct {
	// Key is the dotted key under profile.<name>, e.g. "cache.mode".
	Key string
	// Value is the value as JSON text; a secret is "***".
	Value string
	// Origin is OriginFile, OriginEnvironment, or "" for a default.
	Origin string
	// Secret marks a secret: Value is "***".
	Secret bool
	// Decoy marks the trap accounts and their templates: Value is the
	// value itself, which only the permission of the server may show.
	Decoy bool
	// Level3 marks what only the permission of the server shows in the
	// admin console (SPEC §33.3): secrets, the files and variables that
	// hold them, other paths to files and the trap accounts.
	Level3 bool
	// Pattern is the key as docs/config.md names it,
	// profile.<name>.cache.ttl: the key of its hint. Only AllSettings
	// fills it.
	Pattern string
	// Empty marks a key with no value in force (AllSettings only): an
	// empty text or list, a secret that is not set, an empty array of
	// tables or table of names.
	Empty bool
}

// decoySettings are the keys of the trap accounts: whoever reads the
// settings without the permission of the server must not learn them.
var decoySettings = map[string]bool{"honeytokens": true, "honeytoken_template": true}

// trustKeys are the last names of the keys that say whom the server trusts
// or never limits: the networks of the trusted proxies, the addresses and
// the accounts without limits (SPEC §33.3: shown with the permission of
// the server only).
var trustKeys = map[string]bool{"trusted_cidrs": true, "allow_cidrs": true, "allow_accounts": true, "ignore_cidrs": true}

// Settings lists the keys of the profile in the order of the model: every
// key the file or the environment set, and every other key whose value
// is not empty. Secrets render as "***"; the trap accounts are marked
// Decoy and keep their values for the caller to hide.
func (p *Profile) Settings() []ProfileSetting {
	w := settingsWalk{p: p}
	w.structKeys(reflect.ValueOf(p).Elem(), "", "")
	return w.marked()
}

// AllSettings lists every key of the profile in the order of the model
// (SPEC §33.10), each with its pattern: the keys Settings lists, the keys
// with an empty default and the secrets that are not set, and one key
// for an empty array of tables or table of names. A secret has no value.
func (p *Profile) AllSettings() []ProfileSetting {
	w := settingsWalk{p: p, all: true}
	w.structKeys(reflect.ValueOf(p).Elem(), "", profilePattern)
	return w.marked()
}

// profilePattern is the pattern of the keys of a profile.
const profilePattern = "profile.<name>."

// settingsWalk is one walk of Settings or AllSettings.
type settingsWalk struct {
	p   *Profile
	all bool
	out []ProfileSetting
}

// marked sets the marks of level 3 on the keys of the walk.
func (w *settingsWalk) marked() []ProfileSetting {
	for i := range w.out {
		s := &w.out[i]
		s.Level3 = s.Secret || s.Decoy || trustKeys[s.Key[strings.LastIndex(s.Key, ".")+1:]] || isFileKey(s.Key) || isSecretSource(w.p, s.Key)
	}
	return w.out
}

// isFileKey reports a key that names a file or a directory on the server
// (SPEC §33.3: shown with the permission of the server only).
func isFileKey(key string) bool {
	last := key[strings.LastIndex(key, ".")+1:]
	switch {
	case last == "file", strings.HasSuffix(last, "_file"), strings.HasSuffix(last, "_dir"):
		return true
	case strings.HasPrefix(key, "tls."):
		return last == "cert" || last == "key" || last == "client_ca"
	}
	return false
}

// isSecretSource reports the variable that holds a secret: the _env
// sibling of a secret.Inline key.
func isSecretSource(p *Profile, key string) bool {
	base, ok := strings.CutSuffix(key, "_env")
	if !ok {
		return false
	}
	v, ok := settingValue(reflect.ValueOf(p).Elem(), stripIndexes(base))
	return ok && v.Type() == inlineType
}

// settingValue finds the field of a dotted key without indexes.
func settingValue(v reflect.Value, key string) (reflect.Value, bool) {
	for _, seg := range strings.Split(key, ".") {
		if v.Kind() != reflect.Struct {
			return reflect.Value{}, false
		}
		f, ok := fieldByKey(v, seg)
		if !ok {
			return reflect.Value{}, false
		}
		v = f
		if v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Struct {
			v = reflect.New(v.Type().Elem()).Elem()
		}
	}
	return v, true
}

func (w *settingsWalk) structKeys(v reflect.Value, prefix, pattern string) {
	t := v.Type()
	for i := range t.NumField() {
		f := t.Field(i)
		key := f.Tag.Get("toml")
		if !f.IsExported() || key == "" || key == "-" {
			continue
		}
		path := prefix + key
		fv := v.Field(i)
		switch {
		case decoySettings[path]:
			w.decoy(fv, path, pattern+key)
		case fv.Kind() == reflect.Map && fv.Type().Key().Kind() == reflect.String:
			w.mapKeys(fv, path, pattern+key)
		case fv.Kind() == reflect.Slice && fv.Type().Elem().Kind() == reflect.Struct:
			for j := range fv.Len() {
				w.structKeys(fv.Index(j), path+"["+strconv.Itoa(j)+"].", pattern+key+"[].")
			}
			if fv.Len() == 0 && w.all {
				w.add(ProfileSetting{Key: path, Pattern: pattern + key + "[]", Origin: w.p.originOf(path), Empty: true})
			}
		case fv.Kind() == reflect.Struct && !envSettable(fv.Type()):
			w.structKeys(fv, path+".", pattern+key+".")
		default:
			w.leaf(fv, path, pattern+key)
		}
	}
}

func (w *settingsWalk) add(s ProfileSetting) {
	if !w.all {
		s.Pattern = ""
	}
	w.out = append(w.out, s)
}

// decoy adds a key of the trap accounts with its value, which only the
// permission of the server may show.
func (w *settingsWalk) decoy(v reflect.Value, path, pattern string) {
	if v.IsZero() || w.all && (v.Kind() == reflect.Slice || v.Kind() == reflect.Map) && v.Len() == 0 {
		if w.all {
			w.add(ProfileSetting{Key: path, Pattern: pattern, Origin: w.p.originOf(path), Decoy: true, Empty: true})
		}
		return
	}
	b, err := json.Marshal(v.Interface())
	if err == nil {
		w.add(ProfileSetting{Key: path, Pattern: pattern, Value: string(b), Origin: w.p.originOf(path), Decoy: true})
	}
}

// mapKeys lists a table by its sorted names. An entry of a table of
// values has the pattern of the table.
func (w *settingsWalk) mapKeys(m reflect.Value, path, pattern string) {
	if m.Len() == 0 && w.all {
		et := m.Type().Elem()
		if et.Kind() == reflect.Pointer {
			et = et.Elem()
		}
		s := ProfileSetting{Key: path, Pattern: pattern, Origin: w.p.originOf(path), Empty: true}
		if et.Kind() == reflect.Struct && !envSettable(et) {
			s.Pattern += ".<name>"
		}
		w.add(s)
		return
	}
	names := make([]string, 0, m.Len())
	for _, k := range m.MapKeys() {
		names = append(names, k.String())
	}
	slices.Sort(names)
	for _, n := range names {
		e := m.MapIndex(reflect.ValueOf(n).Convert(m.Type().Key()))
		if e.Kind() == reflect.Pointer {
			e = e.Elem()
		}
		if e.Kind() == reflect.Struct && !envSettable(e.Type()) {
			w.structKeys(e, path+"."+n+".", pattern+".<name>.")
			continue
		}
		w.leaf(e, path+"."+n, pattern)
	}
}

// leaf adds one key; Settings leaves out a key with an empty default.
func (w *settingsWalk) leaf(v reflect.Value, path, pattern string) {
	origin := w.p.originOf(path)
	secret := v.Type() == inlineType
	empty := emptyValue(v)
	if w.all && (empty || secret) {
		w.add(ProfileSetting{Key: path, Pattern: pattern, Origin: origin, Secret: secret, Empty: empty})
		return
	}
	if !w.all && origin == "" && (v.IsZero() || (v.Kind() == reflect.Slice || v.Kind() == reflect.Map) && v.Len() == 0) {
		return
	}
	if v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return
		}
		v = v.Elem()
	}
	b, err := json.Marshal(v.Interface())
	if err != nil {
		return
	}
	w.add(ProfileSetting{Key: path, Pattern: pattern, Value: string(b), Origin: origin, Secret: secret})
}

// originOf is the origin of a key; the file names the keys of an array
// of tables without their indexes.
func (p *Profile) originOf(path string) string {
	return p.origin[stripIndexes(path)]
}

// stripIndexes removes the [i] of arrays of tables: the file names their
// keys without them.
func stripIndexes(path string) string {
	var b strings.Builder
	depth := 0
	for _, r := range path {
		switch {
		case r == '[':
			depth++
		case r == ']':
			depth--
		case depth == 0:
			b.WriteRune(r)
		}
	}
	return b.String()
}
