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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"aldap/internal/config"
	"aldap/internal/dirstate"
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
	// Maybe are the directories that one known by its name only may be
	// (adopt).
	Maybe []int `json:"maybe,omitempty"`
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
	return d.ID == o.ID && d.Name == o.Name && d.Gone == o.Gone && d.dirPlace.equal(&o.dirPlace) && slices.Equal(d.Maybe, o.Maybe)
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
// is or was at that place; otherwise it is a new one. last says that was is
// of the last configuration the core ran with; without that no name counts.
func followDirs(was []keyDir, now map[string]dirPlace, last bool) []keyDir {
	f := &follower{was: was, next: append([]keyDir{}, was...), now: now, taken: make([]bool, len(was)), found: map[string]bool{}}
	// The same place: under the same name first, then of those in the
	// configuration until now, then of those that left it, the latest first.
	f.byPlace(func(d *keyDir, name string) bool { return d.Name == name })
	f.byPlace(func(d *keyDir, _ string) bool { return !d.Gone })
	f.byPlace(func(*keyDir, string) bool { return true })
	if last && !f.left() {
		f.byName()
	}
	id := 0
	for i := range was {
		f.next[i].Gone = !f.taken[i]
		id = max(id, was[i].ID)
	}
	for _, name := range sortedKeys(now) {
		if !f.found[name] {
			id++
			f.next = append(f.next, keyDir{ID: id, Name: name, dirPlace: now[name]})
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

// copySection is an application with a copy: its section and those of the
// generic directories are what the copy on disk was made for.
type copySection struct {
	name string
	p    *config.Profile
}

// formerly tells which directories of the configuration had which names in
// the last one, by the copies on disk that a former version left: a copy is
// made for the text of the section of its application and of that of the
// directory. The names are the former ones to try.
func (st *sharedState) formerly(rs dirstate.ReplicaStore, names map[string]bool) map[string]string {
	out := map[string]string{}
	for _, c := range st.sections {
		rec, err := dirstate.LastReplica(rs, c.name)
		if err != nil || rec.Fingerprint == "" {
			continue
		}
		for _, name := range sortedKeys(names) {
			p := *c.p
			p.Upstream = name
			for _, up := range sortedKeys(st.upstreams) {
				if cacheFingerprint(&p, st.upstreams[up]) == rec.Fingerprint && out[name] != name {
					out[name] = up
				}
			}
		}
	}
	return out
}

// formerNote reports a note of a version before 0.119.3: it has the name of
// the directory only.
func formerNote(o *keyOwner) bool { return o.known() && o.Dir == 0 }

// adoption is one run of adopt: was is the list before the configuration of
// st, now what formerly tells, named the names in the former notes, and
// taken those that another directory has now.
type adoption struct {
	st           *sharedState
	was          []keyDir
	now          map[string]string
	named, taken map[string]bool
	made         map[string]int
}

// adopt gives the former notes among owners the number of their directory.
// What formerly tells is certain. Without it the name counts while all
// directories that stood beside are there. Otherwise the directory is one
// that left the configuration and may be one that is there: a person with
// the same DN and login is taken for the same (strangerTo), nobody else. A
// version before 0.118.1 did not note what stood beside; known are the names
// that the store has besides the notes.
func (st *sharedState) adopt(was []keyDir, owners map[string]keyOwner, known []string, formerly func(names map[string]bool) map[string]string) map[string]keyOwner {
	r := &adoption{st: st, was: was, named: map[string]bool{}, taken: map[string]bool{}, made: map[string]int{}}
	for _, o := range owners {
		if formerNote(&o) {
			for _, name := range append(o.others(), o.Upstream) {
				r.named[name] = true
			}
		}
	}
	tried := maps.Clone(r.named)
	for _, name := range known {
		tried[name] = true
	}
	for name := range st.generic {
		tried[name] = true
	}
	r.now = formerly(tried)
	for name, up := range r.now {
		r.taken[up] = r.taken[up] || name != up
	}
	out := make(map[string]keyOwner, len(owners))
	for _, key := range sortedKeys(owners) {
		o := owners[key]
		if formerNote(&o) {
			beside := o.others()
			o.Dir = r.dirOf(o.Upstream, len(beside) > 0 && !slices.ContainsFunc(beside, func(name string) bool { return !r.here(name) }))
		}
		o.Beside = nil
		out[key] = o
	}
	return out
}

// here reports that the directory of a former name is in the configuration.
func (r *adoption) here(name string) bool {
	return r.now[name] != "" || r.st.generic[name] && !r.taken[name]
}

// dirOf is the number of the directory of a former name; sure says that the
// name tells it.
func (r *adoption) dirOf(name string, sure bool) int {
	i := slices.IndexFunc(r.was, func(d keyDir) bool { return d.Name == name && !d.Gone })
	switch id := r.st.dirID(name); {
	case i >= 0 && id == r.was[i].ID:
		return id
	case i >= 0:
		return r.leave(name, nil)
	case r.now[name] != "":
		return r.st.dirID(r.now[name])
	case sure && r.here(name):
		return id
	}
	var maybe []int
	for _, up := range sortedKeys(r.st.generic) {
		if !r.taken[up] && (up == name || !r.named[up]) {
			maybe = append(maybe, r.st.dirID(up))
		}
	}
	return r.leave(name, maybe)
}

// leave adds a directory of a former name that is not in the configuration.
func (r *adoption) leave(name string, maybe []int) int {
	if id := r.made[name]; id != 0 {
		return id
	}
	id := 1
	for i := range r.st.dirs {
		id = max(id, r.st.dirs[i].ID+1)
	}
	r.st.dirs = append(r.st.dirs, keyDir{ID: id, Name: name, Gone: true, Maybe: maybe})
	r.made[name] = id
	return id
}

// dirsMark names the marks of the store for the directories the core ran
// with while the store was locked.
const dirsMark = "dirs/"

// markOf is the mark for directories by their names.
func (s *sharedKeys) markOf(places map[string]dirPlace) string {
	h := sha256.New()
	fmt.Fprintf(h, "%q", s.v.st.ID())
	for _, name := range sortedKeys(places) {
		fmt.Fprintf(h, "%q%q%q", name, places[name].Servers, places[name].Base)
	}
	return dirsMark + hex.EncodeToString(h.Sum(nil))
}

// ranLocked marks that the core runs with the directories of st while the
// store is locked: the list does not get to know them.
func (s *sharedKeys) ranLocked(st *sharedState) {
	if s.marked == st {
		return
	}
	if err := s.v.st.Mark(s.markOf(st.places)); err != nil {
		s.v.logger().Warn("the directories in the configuration are not noted while the store is locked", "err", err)
		return
	}
	s.marked = st
}

// lastRun reports that the list is of the last configuration the core ran
// with before the one of st: the marks tell no other one.
func (s *sharedKeys) lastRun(st *sharedState) bool {
	noted := map[string]dirPlace{}
	for i := range s.dirs {
		if d := &s.dirs[i]; !d.Gone {
			noted[d.Name] = d.dirPlace
		}
	}
	known := []string{s.markOf(noted), s.markOf(st.places)}
	return !slices.ContainsFunc(s.ran, func(mark string) bool { return !slices.Contains(known, mark) })
}

// noted removes the marks once the list is written.
func (s *sharedKeys) noted() {
	if len(s.ran) == 0 {
		return
	}
	if err := s.v.st.Unmark(s.ran); err != nil {
		s.v.logger().Warn("the marks of the directories stay in the store", "err", err)
		return
	}
	s.ran = nil
}

// schemeNames are the directories that have a stored scheme of the record
// keys.
func (s *sharedKeys) schemeNames() []string {
	keys, err := s.v.st.Keys(store.BucketSettings)
	if err != nil {
		s.v.logger().Warn("the former names of the directories not read", "err", err)
	}
	var out []string
	for _, key := range keys {
		if name, _, ok := parseKeyAttr(key); ok {
			out = append(out, name)
		}
	}
	return out
}

// follow brings the view w up to date with the directories of its
// configuration. The records without a note are of a version before 0.115.0
// when there is no list yet: what the store tells of their people is noted
// as long as the copies on disk tell the directories.
func (s *sharedKeys) follow(w *keyView) {
	st := *w.st
	owners := w.owners
	if s.dirs == nil {
		owners = maps.Clone(owners)
		left := s.leavers(&sharedState{})
		for key := range w.recorded {
			if _, noted := owners[key]; !noted {
				if o, ok := left(key); ok {
					owners[key] = o
				}
			}
		}
	}
	former := false
	for _, o := range owners {
		former = former || formerNote(&o)
	}
	st.dirs = followDirs(s.dirs, st.places, !former && s.lastRun(&st))
	if former {
		owners = st.adopt(s.dirs, owners, s.schemeNames(), func(names map[string]bool) map[string]string { return st.formerly(s.v.st, names) })
	}
	w.st, w.owners = &st, owners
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
