package directory

// This file: moving a custom field into a built-in field of the same name
// added later (SPEC §25.3): `aldapctl dir field adopt dateOfBirth`, run
// while aldap is stopped. Valid values move into the built-in field; the
// others stay in the custom field under a new name; no value is lost.

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"aldap/internal/events"
)

// ErrAdopt reports a custom field with the name of a built-in field: the
// directory is not read until the field is adopted.
var ErrAdopt = errors.New("a custom field has the name of a built-in field")

// adoptable are the built-in fields added after custom fields existed, by
// folded name: a custom field of the same name is moved into them.
var adoptable = map[string]string{fold("dateOfBirth"): "dateOfBirth"}

// Why a value stays in the custom field.
const (
	KeptSeveral = "several values"
	KeptNotDate = "not a date"
	KeptRange   = "a date before 1900 or after today"
	KeptGroup   = "a field of groups"
)

// AdoptReport tells what AdoptField did.
type AdoptReport struct {
	// Field is the built-in field.
	Field string `json:"field"`
	// Found: a custom field had its name. Without one nothing changed.
	Found bool `json:"found"`
	// Kind is the kind of the custom field: user or group.
	Kind string `json:"kind,omitempty"`
	// Moved counts the users whose value moved into the built-in field.
	Moved int `json:"moved"`
	// Renamed is the new name of the custom field that keeps the values
	// that did not move; empty when none is left and the definition is
	// removed.
	Renamed string `json:"renamed,omitempty"`
	// Kept lists the values that did not move.
	Kept []AdoptKept `json:"kept,omitempty"`
}

// AdoptKept is one entry whose values stay in the renamed custom field.
type AdoptKept struct {
	Entry  string   `json:"entry"`
	DN     string   `json:"dn"`
	Values []string `json:"values"`
	Reason string   `json:"reason"`
}

// AdoptField moves the custom field with the name of the built-in field
// name into it. It reads the directory itself, so it runs on a directory
// that Load refuses with ErrAdopt; run again, it finds nothing to do. Each
// changed entry gets a history record by by.
func (d *Directory) AdoptField(name, by string) (AdoptReport, error) {
	d.mu.Lock()
	r, evs, err := d.adoptField(name, by)
	d.mu.Unlock()
	d.emit(evs)
	return r, err
}

func (d *Directory) adoptField(name, by string) (AdoptReport, []events.Event, error) {
	builtIn, ok := adoptable[fold(strings.TrimSpace(name))]
	if !ok {
		return AdoptReport{}, nil, invalid("name", "only dateOfBirth takes the values of a custom field of the same name")
	}
	if !d.loaded {
		if _, err := d.read(true); err != nil {
			return AdoptReport{}, nil, err
		}
	}
	r := AdoptReport{Field: builtIn}
	f := d.fields[fold(builtIn)]
	if f == nil {
		return r, nil, nil
	}
	r.Found, r.Kind = true, f.Kind
	now := d.o.Now()
	kept := d.freeFieldName(builtIn + "-old")
	var c change
	for _, e := range d.withValues(f.Name) {
		vals := e.Fields[f.Name]
		n := e.clone()
		delete(n.Fields, f.Name)
		reason := KeptGroup
		if e.Kind == KindUser {
			reason = KeptSeveral
			if len(vals) == 1 {
				var v string
				v, reason = birthValue(vals[0], now)
				if reason == "" {
					n.User.DateOfBirth = v
				}
			}
		}
		fields := []string{builtIn}
		if reason == "" {
			r.Moved++
		} else {
			if n.Fields == nil {
				n.Fields = map[string][]string{}
			}
			n.Fields[kept] = slices.Clone(vals)
			fields = []string{kept}
			r.Kept = append(r.Kept, AdoptKept{Entry: e.Name, DN: d.dnOf(e), Values: slices.Clone(vals), Reason: reason})
		}
		if len(n.Fields) == 0 {
			n.Fields = nil
		}
		d.touch(n)
		c.put = append(c.put, n)
		c.record(n, ActionUpdate, fields, by)
	}
	c.defs = d.withoutDef(f)
	if len(r.Kept) > 0 || f.Kind != KindUser {
		nf := *f
		nf.Name, nf.Version, nf.Modified = kept, f.Version+1, now.UTC()
		c.defs[fold(kept)] = &nf
		r.Renamed = kept
		c.fieldEvent(&nf, ActionRename, []string{"name"}, by)
	} else {
		c.fieldEvent(f, ActionDelete, []string{}, by)
	}
	evs, err := d.commit(c)
	if err != nil {
		return AdoptReport{}, nil, err
	}
	return r, evs, nil
}

// withValues lists the entries with a value of the custom field name, by
// DN. The caller holds mu.
func (d *Directory) withValues(name string) []*entry {
	var out []*entry
	for _, e := range d.entries {
		if len(e.Fields[name]) > 0 {
			out = append(out, e)
		}
	}
	slices.SortFunc(out, func(a, b *entry) int { return strings.Compare(d.dnOf(a), d.dnOf(b)) })
	return out
}

// freeFieldName is base, or base with the first number that makes it a
// name no field has. The caller holds mu.
func (d *Directory) freeFieldName(base string) string {
	name := base
	for i := 2; d.fields[fold(name)] != nil; i++ {
		name = base + "-" + strconv.Itoa(i)
	}
	return name
}

// birthValue reads one value of a custom field as a date of birth:
// YYYY-MM-DD, YYYYMMDD or a generalized time. It returns the date as
// YYYY-MM-DD, or why the value stays where it is.
func birthValue(v string, now time.Time) (string, string) {
	v = strings.TrimSpace(v)
	if len(v) > 8 && strings.HasSuffix(v, "Z") && strings.Trim(v[:len(v)-1], "0123456789.") == "" {
		v = v[:8]
	}
	if _, ok := birthDay(v); !ok {
		return "", KeptNotDate
	}
	out, err := parseBirth(v, now)
	if err != nil {
		return "", KeptRange
	}
	return out, ""
}
