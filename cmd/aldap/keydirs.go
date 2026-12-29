package main

// This file: which generic directory of the configuration is which one of
// the former configuration (SPEC §16.1). The name in [[upstream]] does not
// tell it: a directory may get another name, and another directory the name
// it had. So the core keeps, next to the notes of keyowners.go, a list of
// the directories with their servers and base_dn, and every note has the
// number of its directory in that list. The configurations are compared
// once, when the first look at a new one is noted, with all directories of
// both; whoever cannot be told from another directory is another one.

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"aldap/internal/config"
	"aldap/internal/ldapfilter"
	"aldap/internal/store"
)

// dirsKey names the list of the directories in the settings.
const dirsKey = "keydirs"

// dirPlace is where a directory is: its servers and its root there.
type dirPlace struct {
	Servers []string `json:"servers,omitempty"`
	Base    string   `json:"base,omitempty"`
}

// keyDir is a generic directory that is or was in the configuration.
type keyDir struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
	dirPlace
	// Gone: it is not in the configuration in force.
	Gone bool `json:"gone,omitempty"`
}

func placeOf(u *config.Upstream) dirPlace {
	p := dirPlace{Servers: u.ServerHosts(), Base: strings.ToLower(strings.TrimSpace(u.BaseDN))}
	if dn, err := ldapfilter.ParseDN(u.BaseDN); err == nil {
		p.Base = strings.ToLower(dn.Canonical())
	}
	return p
}

func (p *dirPlace) equal(o *dirPlace) bool {
	return p.Base == o.Base && slices.Equal(p.Servers, o.Servers)
}

func (d *keyDir) equal(o *keyDir) bool {
	return d.ID == o.ID && d.Name == o.Name && d.Gone == o.Gone && d.dirPlace.equal(&o.dirPlace)
}

// near reports that both name a server in common: one DN is one entry there.
func (p *dirPlace) near(o *dirPlace) bool {
	return slices.ContainsFunc(p.Servers, func(s string) bool { return slices.Contains(o.Servers, s) })
}

// same reports one directory: a server in common and one root.
func (p *dirPlace) same(o *dirPlace) bool { return p.Base == o.Base && p.near(o) }

// overlaps reports that both have entries in common: a server in common, and
// one root is inside the other or the same.
func (p *dirPlace) overlaps(o *dirPlace) bool {
	if !p.near(o) {
		return false
	}
	a, errA := ldapfilter.ParseDN(p.Base)
	b, errB := ldapfilter.ParseDN(o.Base)
	return errA != nil || errB != nil || a.IsUnder(b) || b.IsUnder(a)
}

// follower is one run of followDirs: was and now are what it gets, next is
// the list it makes, taken are the entries of was that have a directory of
// now, and found the names of now that have an entry.
type follower struct {
	was, next []keyDir
	now       map[string]dirPlace
	taken     []bool
	found     map[string]bool
}

// followDirs brings the list was up to date with the generic directories of
// a configuration by their names. A directory is the one of the list with
// the same place, whatever its name. With another place it is the one of its
// name only when that one was in the configuration until now, no other
// directory left the configuration in the same step, and none of the others
// is or was at that place; otherwise it is a new one.
func followDirs(was []keyDir, now map[string]dirPlace) []keyDir {
	f := &follower{was: was, next: append([]keyDir{}, was...), now: now, taken: make([]bool, len(was)), found: map[string]bool{}}
	// The same place: under the same name first, then of those in the
	// configuration until now, then of those that left it, the latest first.
	f.byPlace(func(d *keyDir, name string) bool { return d.Name == name })
	f.byPlace(func(d *keyDir, _ string) bool { return !d.Gone })
	f.byPlace(func(*keyDir, string) bool { return true })
	if !f.left() {
		f.byName()
	}
	last := 0
	for i := range was {
		f.next[i].Gone = !f.taken[i]
		last = max(last, was[i].ID)
	}
	for _, name := range sortedKeys(now) {
		if !f.found[name] {
			last++
			f.next = append(f.next, keyDir{ID: last, Name: name, dirPlace: now[name]})
		}
	}
	return f.next
}

// take says that the directory name of now is the entry i.
func (f *follower) take(name string, i int) {
	f.next[i].Name, f.next[i].dirPlace = name, f.now[name]
	f.found[name], f.taken[i] = true, true
}

// byPlace gives the directories of now the entries with their place that
// fit.
func (f *follower) byPlace(fits func(d *keyDir, name string) bool) {
	for _, name := range sortedKeys(f.now) {
		place := f.now[name]
		for i := len(f.was) - 1; i >= 0 && !f.found[name]; i-- {
			if d := &f.was[i]; !f.taken[i] && fits(d, name) && d.same(&place) {
				f.take(name, i)
			}
		}
	}
}

// left reports that a directory left the configuration: nothing of now has
// its place, and its name is not there or belongs to another one.
func (f *follower) left() bool {
	for i := range f.was {
		d := &f.was[i]
		if _, named := f.now[d.Name]; !f.taken[i] && !d.Gone && (!named || f.found[d.Name]) {
			return true
		}
	}
	return false
}

// byName gives the directories of now that have a new place the entries of
// their names, unless the place belongs to another entry.
func (f *follower) byName() {
	for _, name := range sortedKeys(f.now) {
		place := f.now[name]
		i := slices.IndexFunc(f.was, func(d keyDir) bool { return d.Name == name && !d.Gone })
		if f.found[name] || i < 0 || f.taken[i] {
			continue
		}
		if !slices.ContainsFunc(f.was, func(d keyDir) bool { return d.ID != f.was[i].ID && d.overlaps(&place) }) {
			f.take(name, i)
		}
	}
}

// dirID is the number of the directory up of the configuration; 0 when it is
// not known.
func (st *sharedState) dirID(up string) int {
	for i := range st.dirs {
		if d := &st.dirs[i]; d.Name == up && !d.Gone {
			return d.ID
		}
	}
	return 0
}

// dirOf is the directory of an owner; nil when it is not known.
func (st *sharedState) dirOf(o *keyOwner) *keyDir {
	if i := slices.IndexFunc(st.dirs, func(d keyDir) bool { return d.ID == o.Dir }); o.Dir != 0 && i >= 0 {
		return &st.dirs[i]
	}
	return nil
}

// ownerName is the name the directory of an owner has in the configuration;
// "" when it is not there.
func (st *sharedState) ownerName(o *keyOwner) string {
	if d := st.dirOf(o); d != nil && !d.Gone {
		return d.Name
	}
	return ""
}

// owner is ownerOf with the number of the directory.
func (st *sharedState) owner(p *ownedKey) keyOwner {
	o := ownerOf(p)
	o.Dir = st.dirID(p.upstream)
	return o
}

// ownerLabel names the directory of an owner beside the directory up: with
// the server too when up has that name now.
func (st *sharedState) ownerLabel(o *keyOwner, up string) string {
	if d := st.dirOf(o); o.Upstream == up && d != nil && d.ID != st.dirID(up) && len(d.Servers) > 0 {
		return o.Upstream + ", " + d.Servers[0]
	}
	return o.Upstream
}

// adopt gives the notes of a version before 0.119.3, which have the name of
// the directory only, its number. While the directories that stood beside it
// are in the configuration, the name tells it. When one of them is not, it
// may have that name now, and the directory of the note stays unknown until
// its person is seen (strangerTo). A version before 0.118.1 did not note
// what stood beside; the directories that all notes name tell it then.
func (st *sharedState) adopt(owners map[string]keyOwner) map[string]keyOwner {
	gone := func(up string) bool { return !st.generic[up] }
	left := false
	for _, o := range owners {
		left = left || o.known() && gone(o.Upstream) || slices.ContainsFunc(o.others(), gone)
	}
	out := make(map[string]keyOwner, len(owners))
	for key, o := range owners {
		if o.known() && !slices.ContainsFunc(o.others(), gone) && (len(o.Beside) > 0 || !left) {
			o.Dir = st.dirID(o.Upstream)
		}
		o.Beside = nil
		out[key] = o
	}
	return out
}

// inUse are the directories of the configuration and those that a note names.
func inUse(dirs []keyDir, owners map[string]keyOwner) []keyDir {
	noted := map[int]bool{}
	for _, o := range owners {
		noted[o.Dir] = true
	}
	return slices.DeleteFunc(slices.Clone(dirs), func(d keyDir) bool { return d.Gone && !noted[d.ID] })
}

// loadDirs reads the list; nil when no version has written it yet.
func (s *sharedKeys) loadDirs() ([]keyDir, error) {
	raw, err := s.v.st.Get(store.BucketSettings, dirsKey)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	dirs := []keyDir{}
	if err := json.Unmarshal(raw, &dirs); err != nil {
		return nil, store.ErrCorrupted
	}
	return dirs, nil
}
