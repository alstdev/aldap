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
}

// decoySettings are the keys of the trap accounts: whoever reads the
// settings without the permission of the server must not learn them.
var decoySettings = map[string]bool{"honeytokens": true, "honeytoken_template": true}

// Settings lists the keys of the profile in the order of the model: every
// key the file or the environment set, and every other key whose value
// is not empty. Secrets render as "***"; the trap accounts are marked
// Decoy and keep their values for the caller to hide.
func (p *Profile) Settings() []ProfileSetting {
	var out []ProfileSetting
	p.walkSettings(reflect.ValueOf(p).Elem(), "", &out)
	for i := range out {
		s := &out[i]
		s.Level3 = s.Secret || s.Decoy || isFileKey(s.Key) || isSecretSource(p, s.Key)
	}
	return out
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

func (p *Profile) walkSettings(v reflect.Value, prefix string, out *[]ProfileSetting) {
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
			if !fv.IsZero() {
				b, err := json.Marshal(fv.Interface())
				if err == nil {
					*out = append(*out, ProfileSetting{Key: path, Value: string(b), Origin: p.originOf(path), Decoy: true})
				}
			}
		case fv.Kind() == reflect.Map && fv.Type().Key().Kind() == reflect.String:
			p.walkMap(fv, path, out)
		case fv.Kind() == reflect.Slice && fv.Type().Elem().Kind() == reflect.Struct:
			for j := range fv.Len() {
				p.walkSettings(fv.Index(j), path+"["+strconv.Itoa(j)+"].", out)
			}
		case fv.Kind() == reflect.Struct && !envSettable(fv.Type()):
			p.walkSettings(fv, path+".", out)
		default:
			p.leaf(fv, path, out)
		}
	}
}

// walkMap lists a table by its sorted names.
func (p *Profile) walkMap(m reflect.Value, path string, out *[]ProfileSetting) {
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
			p.walkSettings(e, path+"."+n+".", out)
			continue
		}
		p.leaf(e, path+"."+n, out)
	}
}

// leaf adds one key unless it has an empty default.
func (p *Profile) leaf(v reflect.Value, path string, out *[]ProfileSetting) {
	origin := p.originOf(path)
	if origin == "" && (v.IsZero() || (v.Kind() == reflect.Slice || v.Kind() == reflect.Map) && v.Len() == 0) {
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
	*out = append(*out, ProfileSetting{Key: path, Value: string(b), Origin: origin, Secret: v.Type() == inlineType})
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
