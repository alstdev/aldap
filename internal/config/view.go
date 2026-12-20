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
	// Value is the value as JSON text; empty for a secret.
	Value string `json:"value,omitempty"`
	// Origin is OriginFile, OriginEnvironment, OriginConsole, or "" for a
	// default.
	Origin string `json:"origin,omitempty"`
	// Secret marks a secret given in the file or the environment: only
	// that it is set is shown.
	Secret bool `json:"secret,omitempty"`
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
	var out []KeyView
	c.viewStruct(reflect.ValueOf(c).Elem(), "", &out)
	return out
}

func (c *Config) viewStruct(v reflect.Value, prefix string, out *[]KeyView) {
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
		c.viewValue(v.Field(i), prefix+key, out)
	}
}

func (c *Config) viewValue(v reflect.Value, path string, out *[]KeyView) {
	switch {
	case v.Type() == inlineType:
		if v.String() != "" || c.originOf(path) != "" {
			*out = append(*out, KeyView{Key: path, Origin: c.originOf(path), Secret: true})
		}
	case v.Kind() == reflect.Pointer && v.Type().Elem().Kind() == reflect.Struct && !envSettable(v.Type().Elem()):
		if !v.IsNil() {
			c.viewStruct(v.Elem(), path+".", out)
		}
	case v.Kind() == reflect.Map && v.Type().Key().Kind() == reflect.String:
		c.viewMap(v, path, out)
	case v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Struct && !envSettable(v.Type().Elem()):
		for j := range v.Len() {
			c.viewStruct(v.Index(j), path+"["+strconv.Itoa(j)+"].", out)
		}
	case v.Kind() == reflect.Struct && !envSettable(v.Type()):
		c.viewStruct(v, path+".", out)
	default:
		c.viewLeaf(v, path, out)
	}
}

// viewMap lists a map of named tables or values in the order of the
// names.
func (c *Config) viewMap(v reflect.Value, path string, out *[]KeyView) {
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
				c.viewStruct(e.Elem(), path+"."+n+".", out)
			}
		case e.Kind() == reflect.Struct && !envSettable(e.Type()):
			c.viewStruct(e, path+"."+n+".", out)
		default:
			c.viewLeaf(e, path+"."+n, out)
		}
	}
}

// viewLeaf adds one key unless it has an empty default.
func (c *Config) viewLeaf(v reflect.Value, path string, out *[]KeyView) {
	origin := c.originOf(path)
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
	*out = append(*out, KeyView{Key: path, Value: string(b), Origin: origin})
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
