package config

import (
	"encoding/json"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// KeyView is one key of the configuration in force as the permission of
// the server shows it (SPEC §33.3): its value, where it comes from and
// whether it is a secret. The value of a secret is never in it.
type KeyView struct {
	// Key is the dotted key; an array of tables names its elements
	// key[i].
	Key string `json:"key"`
	// Pattern is the key as docs/config.md names it
	// (profile.<name>.cache.ttl, events.webhook[].url): the key of its
	// hint. Only ViewAll fills it.
	Pattern string `json:"pattern,omitempty"`
	// Value is the value as JSON text; empty for a secret.
	Value string `json:"value,omitempty"`
	// Origin is OriginFile, OriginEnvironment, OriginConsole, or "" for a
	// default.
	Origin string `json:"origin,omitempty"`
	// Secret marks a secret given in the file or the environment: only
	// that it is set is shown. In ViewAll it marks every key of the type
	// secret, and Empty a secret that is not set.
	Secret bool `json:"secret,omitempty"`
	// Empty marks a key with no value in force (ViewAll only): an empty
	// text or list, a key of a table the configuration does not have, an
	// empty array of tables or table of names.
	Empty bool `json:"empty,omitempty"`
	// Edit is the key the console gives a value to change this one (SPEC
	// §33.6): the key itself, or the whole array of tables of an element;
	// empty when the console cannot change it. The view itself leaves it
	// empty.
	Edit string `json:"edit,omitempty"`
}

// View lists the keys of the configuration in the order of the model:
// every key the file, the environment or the console set and every other
// key whose value is not empty. A secret shows only that it is set; the
// names of secret files and variables, the trap accounts and the
// networks are shown as they are, for the permission of the server only.
func (c *Config) View() []KeyView {
	w := viewWalk{c: c}
	w.structKeys(reflect.ValueOf(c).Elem(), "", "", false)
	return w.out
}

// ViewAll lists every key of the configuration in the order of the model
// (SPEC §33.10), each with its pattern: View's keys and the keys with an
// empty default, the secrets that are not set, the keys of the tables the
// configuration does not have, and one key for an empty array of tables
// or table of names.
func (c *Config) ViewAll() []KeyView {
	w := viewWalk{c: c, all: true}
	w.structKeys(reflect.ValueOf(c).Elem(), "", "", false)
	return w.out
}

// viewWalk is one walk of View or ViewAll.
type viewWalk struct {
	c   *Config
	all bool
	out []KeyView
}

func (w *viewWalk) add(k KeyView) {
	k.Value = ShownLinks(k.Key, k.Value)
	if !w.all {
		k.Pattern = ""
	}
	w.out = append(w.out, k)
}

// structKeys lists the keys of the struct v; path and pattern are the
// key and its pattern so far. absent marks a table the configuration
// does not have: every key of it is empty.
func (w *viewWalk) structKeys(v reflect.Value, path, pattern string, absent bool) {
	t := v.Type()
	for i := range t.NumField() {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		key := f.Tag.Get("toml")
		if key == "-" {
			// The named tables: [upstream.<name>] and [profile.<name>].
			key = f.Tag.Get("env")
		}
		if key == "" || key == "-" {
			continue
		}
		w.value(v.Field(i), path+key, pattern+key, absent)
	}
}

func (w *viewWalk) value(v reflect.Value, path, pattern string, absent bool) {
	switch {
	case v.Type() == inlineType:
		origin := w.origin(path, absent)
		switch {
		case v.String() != "" || origin != "":
			w.add(KeyView{Key: path, Pattern: pattern, Origin: origin, Secret: true})
		case w.all:
			w.add(KeyView{Key: path, Pattern: pattern, Secret: true, Empty: true})
		}
	case v.Kind() == reflect.Pointer && v.Type().Elem().Kind() == reflect.Struct && !envSettable(v.Type().Elem()):
		switch {
		case !v.IsNil():
			w.structKeys(v.Elem(), path+".", pattern+".", absent)
		case w.all:
			w.structKeys(reflect.Zero(v.Type().Elem()), path+".", pattern+".", true)
		}
	case v.Kind() == reflect.Map && v.Type().Key().Kind() == reflect.String:
		w.mapKeys(v, path, pattern, absent)
	case v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Struct && !envSettable(v.Type().Elem()):
		for j := range v.Len() {
			w.structKeys(v.Index(j), path+"["+strconv.Itoa(j)+"].", pattern+"[].", absent)
		}
		if v.Len() == 0 && w.all {
			w.add(KeyView{Key: path, Pattern: pattern + "[]", Origin: w.origin(path, absent), Empty: true})
		}
	case v.Kind() == reflect.Struct && !envSettable(v.Type()):
		w.structKeys(v, path+".", pattern+".", absent)
	default:
		w.leaf(v, path, pattern, absent)
	}
}

// mapKeys lists a map of named tables or values in the order of the
// names. An entry of a table of values has the pattern of the table.
func (w *viewWalk) mapKeys(v reflect.Value, path, pattern string, absent bool) {
	et := v.Type().Elem()
	named := et.Kind() == reflect.Pointer && et.Elem().Kind() == reflect.Struct && !envSettable(et.Elem()) ||
		et.Kind() == reflect.Struct && !envSettable(et)
	if v.Len() == 0 {
		switch {
		case named && w.all:
			w.add(KeyView{Key: path, Pattern: pattern + ".<name>", Empty: true})
		case !named && w.all:
			w.leaf(v, path, pattern, absent)
		}
		return
	}
	names := make([]string, 0, v.Len())
	for _, k := range v.MapKeys() {
		names = append(names, k.String())
	}
	slices.Sort(names)
	for _, n := range names {
		e := v.MapIndex(reflect.ValueOf(n).Convert(v.Type().Key()))
		switch {
		case e.Kind() == reflect.Pointer && e.Type().Elem().Kind() == reflect.Struct && !envSettable(e.Type().Elem()):
			if !e.IsNil() {
				w.structKeys(e.Elem(), path+"."+n+".", pattern+".<name>.", absent)
			}
		case e.Kind() == reflect.Struct && !envSettable(e.Type()):
			w.structKeys(e, path+"."+n+".", pattern+".<name>.", absent)
		case e.Type() == inlineType && w.all:
			w.value(e, path+"."+n, pattern, absent)
		default:
			w.leaf(e, path+"."+n, pattern, absent)
		}
	}
}

// leaf adds one key; View leaves out a key with an empty default.
func (w *viewWalk) leaf(v reflect.Value, path, pattern string, absent bool) {
	origin := w.origin(path, absent)
	if w.all {
		w.leafAll(v, path, pattern, origin, absent)
		return
	}
	if origin == "" && (v.IsZero() || (v.Kind() == reflect.Slice || v.Kind() == reflect.Map) && v.Len() == 0) {
		return
	}
	if v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return
		}
		v = v.Elem()
	}
	if text := jsonText(v); text != "" {
		w.add(KeyView{Key: path, Value: text, Origin: origin})
	}
}

// leafAll adds one key of ViewAll: a key with no value in force is
// empty.
func (w *viewWalk) leafAll(v reflect.Value, path, pattern, origin string, absent bool) {
	if absent || emptyValue(v) {
		w.add(KeyView{Key: path, Pattern: pattern, Origin: origin, Empty: true})
		return
	}
	if v.Kind() == reflect.Pointer {
		v = v.Elem()
	}
	if text := jsonText(v); text != "" {
		w.add(KeyView{Key: path, Pattern: pattern, Value: text, Origin: origin})
	}
}

// emptyValue reports a value that holds nothing: a nil pointer, an empty
// text, list or table.
func emptyValue(v reflect.Value) bool {
	if k := v.Kind(); k == reflect.Pointer {
		return v.IsNil()
	} else if k == reflect.String || k == reflect.Slice || k == reflect.Map {
		return v.Len() == 0
	}
	return false
}

// jsonText is v as JSON text; empty when it does not encode.
func jsonText(v reflect.Value) string {
	b, err := json.Marshal(v.Interface())
	if err != nil {
		return ""
	}
	return string(b)
}

// origin is the origin of a key of the walk; a key of a table the
// configuration does not have has none.
func (w *viewWalk) origin(path string, absent bool) string {
	if absent {
		return ""
	}
	return w.c.originOf(path)
}

// originOf is the origin of a key of the view: a profile knows the keys
// the console set; the file and the environment name the keys of an
// array of tables without indexes.
func (c *Config) originOf(path string) string {
	key := stripIndexes(path)
	if rest, ok := strings.CutPrefix(key, "profile."); ok {
		for name, p := range c.Profiles {
			if k, ok := strings.CutPrefix(rest, name+"."); ok && p != nil {
				if o := p.Origin(k); o != "" {
					return o
				}
			}
		}
	}
	return c.origins[key]
}
