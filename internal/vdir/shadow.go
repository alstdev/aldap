package vdir

// This file: the attributes of the age of the password of an auth =
// "local" profile (SPEC §31.9): shadowLastChange, shadowMax and
// shadowWarning, as shadow(5) has them, for the password the profile
// accepts. They are read from the store only when the search needs them.

import (
	"strconv"
	"strings"

	"aldap/internal/listener"
	"aldap/internal/profile"
)

// shadowWanted reports a search that returns or filters on an attribute
// of the age of the password.
func (d *Directory) shadowWanted(sc *searchCtx) bool {
	if d.o.Local == nil || d.o.Local.Shadow == nil {
		return false
	}
	for _, a := range profile.ShadowAttrs {
		if !d.rules.IsShadowAttr(a) {
			continue
		}
		if sc.all || sc.want[strings.ToLower(a)] {
			return true
		}
	}
	if sc.filter == nil {
		return false
	}
	for _, a := range sc.filter.Attrs() {
		if d.rules.IsShadowAttr(a) {
			return true
		}
	}
	return false
}

// withShadow is a copy of full with the attributes of the age of the
// password of u that the profile allows; full itself when the account
// has no password.
func (d *Directory) withShadow(full *entry, u *replicaUser) *entry {
	key := u.acct.Key()
	if key == "" {
		return full
	}
	age, ok := d.o.Local.Shadow(key)
	if !ok {
		return full
	}
	e := &entry{dn: full.dn, attrs: append([]listener.Attribute(nil), full.attrs...)}
	set := func(name string, v int64, on bool) {
		if on && d.rules.IsShadowAttr(name) {
			e.set(name, strconv.FormatInt(v, 10))
		}
	}
	set(profile.AttrShadowLastChange, age.LastChange, true)
	set(profile.AttrShadowMax, age.Max, age.Max > 0)
	set(profile.AttrShadowWarning, age.Warning, age.Max > 0)
	return e
}
