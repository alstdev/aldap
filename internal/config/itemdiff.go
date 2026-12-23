package config

// This file: the difference of a list key between two configurations, item
// by item, as the person who approves a change on the server sees it (SPEC
// §33.4). A secret never shows its value, only that it is set, replaced or
// removed.

import (
	"fmt"
	"reflect"
	"slices"
	"strings"

	"aldap/internal/secret"
)

// States of an item of a list or of a key of an item, in a difference.
const (
	DiffAdded    = "added"
	DiffRemoved  = "removed"
	DiffChanged  = "changed"
	DiffSet      = "set"
	DiffReplaced = "replaced"
)

// ItemDiff is an item of a list that differs.
type ItemDiff struct {
	// Item names the item: the value itself in a list of values, the name
	// of a table or its number from 1 in an array of tables.
	Item string `json:"item"`
	// State is DiffAdded, DiffRemoved or DiffChanged.
	State string `json:"state"`
	// Keys are the keys of a table that differ; of an added or removed one
	// all that are set.
	Keys []ItemKeyDiff `json:"keys,omitempty"`
}

// ItemKeyDiff is a key of a table of an array that differs.
type ItemKeyDiff struct {
	Key string `json:"key"`
	// From and To are the JSON texts; both are empty for a secret.
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
	// Secret is DiffSet, DiffReplaced or DiffRemoved for a secret.
	Secret string `json:"secret,omitempty"`
}

// leafValue is the value of one key of a table of an array.
type leafValue struct {
	text   string
	secret string
	hidden bool
}

// ListDiff compares the list key in c with the value text of the console,
// or with the value key has in file when text is empty. ok is false for a
// key that is not a list; a list whose order alone differs has no items.
func (c *Config) ListDiff(key, text string, file *Config) (items []ItemDiff, ok bool, err error) {
	from, err := c.keyLeaf(key)
	if err != nil {
		// The table of the key exists in the file only.
		if from, err = file.keyLeaf(key); err != nil {
			return nil, false, err
		}
		from = reflect.Zero(from.Type())
	}
	if from.Kind() != reflect.Slice {
		return nil, false, nil
	}
	to, err := file.keyLeaf(key)
	if err != nil {
		return nil, true, err
	}
	if text != "" {
		if to, err = decodeConsoleValue(from.Type(), text); err != nil {
			return nil, true, err
		}
	}
	if from.Type().Elem().Kind() != reflect.Struct {
		items, err = valueItems(from, to)
		return items, true, err
	}
	items, err = tableItems(from, to)
	return items, true, err
}

// keyLeaf returns the value of key in c.
func (c *Config) keyLeaf(key string) (reflect.Value, error) {
	var w keyWalk
	var out reflect.Value
	err := w.walk(reflect.ValueOf(c).Elem(), key, "", func(v reflect.Value) error {
		out = v
		return nil
	})
	return out, err
}

// valueItems compares two lists of values: what only one of them has.
func valueItems(from, to reflect.Value) ([]ItemDiff, error) {
	texts := func(v reflect.Value) ([]string, error) {
		out := make([]string, v.Len())
		for i := range out {
			b, err := valueJSON(v.Index(i))
			if err != nil {
				return nil, err
			}
			out[i] = string(b)
		}
		return out, nil
	}
	a, err := texts(from)
	if err != nil {
		return nil, err
	}
	b, err := texts(to)
	if err != nil {
		return nil, err
	}
	var out []ItemDiff
	for _, t := range a {
		if i := slices.Index(b, t); i >= 0 {
			b = slices.Delete(b, i, i+1)
		} else {
			out = append(out, ItemDiff{Item: t, State: DiffRemoved})
		}
	}
	for _, t := range b {
		out = append(out, ItemDiff{Item: t, State: DiffAdded})
	}
	return out, nil
}

// tableItems compares two arrays of tables. Tables are matched by their
// name; without names, or with a name twice, by their place.
func tableItems(from, to reflect.Value) ([]ItemDiff, error) {
	a, named := tableNames(from)
	b, namedB := tableNames(to)
	if !named || !namedB {
		a, b = placeNames(from.Len()), placeNames(to.Len())
	}
	var out []ItemDiff
	for i, name := range a {
		j := slices.Index(b, name)
		old, err := leaves(from.Index(i))
		if err != nil {
			return nil, err
		}
		next, state := map[string]leafValue{}, DiffRemoved
		if j >= 0 {
			state = DiffChanged
			if next, err = leaves(to.Index(j)); err != nil {
				return nil, err
			}
		}
		if keys := leafDiff(old, next); len(keys) > 0 || state == DiffRemoved {
			out = append(out, ItemDiff{Item: name, State: state, Keys: keys})
		}
	}
	for j, name := range b {
		if slices.Contains(a, name) {
			continue
		}
		next, err := leaves(to.Index(j))
		if err != nil {
			return nil, err
		}
		out = append(out, ItemDiff{Item: name, State: DiffAdded, Keys: leafDiff(nil, next)})
	}
	return out, nil
}

// tableNames returns the names of the tables; ok is false when one has
// none or two share it.
func tableNames(v reflect.Value) (names []string, ok bool) {
	names = make([]string, v.Len())
	for i := range names {
		f, found := fieldByKey(v.Index(i), "name")
		if !found || f.Kind() != reflect.String || f.String() == "" || slices.Contains(names[:i], f.String()) {
			return nil, false
		}
		names[i] = f.String()
	}
	return names, true
}

func placeNames(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("#%d", i+1)
	}
	return out
}

// leaves lists the keys of a table that are set, the ones of its tables
// with their dotted names.
func leaves(v reflect.Value) (map[string]leafValue, error) {
	out := map[string]leafValue{}
	return out, addLeaves(out, v, "", 0)
}

func addLeaves(out map[string]leafValue, v reflect.Value, prefix string, depth int) error {
	if depth > 8 {
		return fmt.Errorf("%w: nested too deep", ErrValue)
	}
	for v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return nil
		}
		v = v.Elem()
	}
	key := strings.TrimSuffix(prefix, ".")
	switch {
	case v.Type() == inlineType:
		if in, ok := v.Interface().(secret.Inline); ok && in.IsSet() {
			out[key] = leafValue{secret: in.Reveal(), hidden: true}
		}
		return nil
	case v.Kind() == reflect.Map && holdsSecret(v.Type()):
		for iter := v.MapRange(); iter.Next(); {
			if err := addLeaves(out, iter.Value(), prefix+fmt.Sprint(iter.Key().Interface())+".", depth+1); err != nil {
				return err
			}
		}
		return nil
	case v.Kind() == reflect.Struct && !envSettable(v.Type()):
		for i := range v.NumField() {
			f := v.Type().Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("toml"), ",")
			if !f.IsExported() || name == "" || name == "-" || v.Field(i).IsZero() {
				continue
			}
			if err := addLeaves(out, v.Field(i), prefix+name+".", depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	b, err := valueJSON(v)
	if err != nil {
		return err
	}
	out[key] = leafValue{text: string(b)}
	return nil
}

// leafDiff compares the keys of two tables.
func leafDiff(from, to map[string]leafValue) []ItemKeyDiff {
	var out []ItemKeyDiff
	names := sortedKeys(from)
	for _, k := range sortedKeys(to) {
		if _, had := from[k]; !had {
			names = append(names, k)
		}
	}
	slices.Sort(names)
	for _, k := range names {
		a, had := from[k]
		b, has := to[k]
		if had && has && a == b {
			continue
		}
		d := ItemKeyDiff{Key: k, From: a.text, To: b.text}
		if a.hidden || b.hidden {
			switch {
			case !had:
				d.Secret = DiffSet
			case !has:
				d.Secret = DiffRemoved
			default:
				d.Secret = DiffReplaced
			}
		}
		out = append(out, d)
	}
	return out
}
