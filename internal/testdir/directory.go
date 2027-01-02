package testdir

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"aldap/internal/ldapfilter"
)

// Directory is the in-memory entry store shared by one or more servers.
// It is safe for concurrent use.
type Directory struct {
	mu      sync.RWMutex
	entries []*Entry
	byDN    map[string]*Entry // canonical DN → entry
	baseDN  string
	// number tells this directory from the others of the process, created
	// counts the entries it gave an entryUUID.
	number, created int64
}

// directories counts the directories of the process.
var directories atomic.Int64

// NewDirectory builds a store from entries; DNs must parse (RFC 4514).
func NewDirectory(entries ...*Entry) (*Directory, error) {
	d := &Directory{byDN: map[string]*Entry{}, number: directories.Add(1)}
	for _, e := range entries {
		if err := d.add(e); err != nil {
			return nil, err
		}
	}
	return d, nil
}

func (d *Directory) add(e *Entry) error {
	dn, err := e.parsedDN()
	if err != nil {
		return err
	}
	key := dn.Canonical()
	if _, dup := d.byDN[key]; dup {
		return fmt.Errorf("duplicate entry %q", e.DN)
	}
	if !e.Has("distinguishedName") {
		e.Add("distinguishedName", e.DN)
	}
	if !e.named(AttrUUID) {
		d.created++
		e.Set(AttrUUID, UUID(fmt.Sprintf("%d/%d", d.number, d.created)))
	}
	d.byDN[key] = e
	d.entries = append(d.entries, e)
	if d.baseDN == "" || dn.Depth() < mustDepth(d.baseDN) {
		d.baseDN = e.DN
	}
	return nil
}

func mustDepth(s string) int {
	dn, err := ldapfilter.ParseDN(s)
	if err != nil {
		return 0
	}
	return dn.Depth()
}

// AttrUUID identifies an entry (RFC 4530). Like a directory server, a
// Directory gives one to every entry it creates, never the same twice, and
// returns it only when a request names it. An entry keeps its own when Upsert
// replaces it; one with the attribute set to no value has none. Entries with
// an objectGUID have one too: the same data serves as Active Directory and as
// another directory.
const AttrUUID = "entryUUID"

// UUID is an entryUUID made of name.
func UUID(name string) string {
	sum := sha256.Sum256([]byte(name))
	h := hex.EncodeToString(sum[:16])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// Upsert adds or replaces an entry.
func (d *Directory) Upsert(e *Entry) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	dn, err := e.parsedDN()
	if err != nil {
		return err
	}
	if old := d.byDN[dn.Canonical()]; old != nil && !e.named(AttrUUID) {
		e.Set(AttrUUID, old.Get(AttrUUID)...)
	}
	d.drop(dn.Canonical())
	return d.add(e)
}

// Remove deletes the entry with the DN, if there is one.
func (d *Directory) Remove(dn string) error {
	p, err := ldapfilter.ParseDN(dn)
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.drop(p.Canonical())
	return nil
}

// drop deletes the entry with this canonical DN.
func (d *Directory) drop(key string) {
	old, ok := d.byDN[key]
	if !ok {
		return
	}
	d.entries = slices.DeleteFunc(d.entries, func(e *Entry) bool { return e == old })
	delete(d.byDN, key)
}

// Lookup returns the entry with the DN (case-insensitive), or nil.
func (d *Directory) Lookup(dn string) *Entry {
	p, err := ldapfilter.ParseDN(dn)
	if err != nil {
		return nil
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.byDN[p.Canonical()]
}

// BaseDN is the shallowest DN in the store (the naming context).
func (d *Directory) BaseDN() string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.baseDN
}

// Len returns the number of entries.
func (d *Directory) Len() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return len(d.entries)
}

// FindByAttr returns entries whose attribute equals value (case-insensitive).
func (d *Directory) FindByAttr(attr, value string) []*Entry {
	d.mu.RLock()
	defer d.mu.RUnlock()
	var out []*Entry
	for _, e := range d.entries {
		for _, v := range e.Get(attr) {
			if strings.EqualFold(v, value) {
				out = append(out, e)
				break
			}
		}
	}
	return out
}

// Scope of a search.
type Scope int

// Search scopes (RFC 4511 §4.5.1.2).
const (
	ScopeBase Scope = iota
	ScopeOne
	ScopeSub
)

// Search evaluates a filter under base with scope and returns matching
// entries in stable DN order. ErrNoSuchObject is returned when base does
// not exist.
func (d *Directory) Search(base string, scope Scope, f *ldapfilter.Filter) ([]*Entry, error) {
	if g, ok := guidBase(base); ok {
		// AD names an object by its GUID as a base DN (MS-ADTS
		// 3.1.1.3.1.2.4): <GUID=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx>.
		var found *Entry
		for _, e := range d.FindByAttr("objectGUID", string(g)) {
			if e.First("objectGUID") == string(g) {
				found = e
			}
		}
		if found == nil {
			return nil, ErrNoSuchObject
		}
		base = found.DN
	}
	bdn, err := ldapfilter.ParseDN(base)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoSuchObject, err)
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	if _, ok := d.byDN[bdn.Canonical()]; !ok {
		return nil, ErrNoSuchObject
	}
	m := &matcher{dir: d}
	var out []*Entry
	for _, e := range d.entries {
		edn, _ := e.parsedDN()
		switch scope {
		case ScopeBase:
			if !edn.Equal(bdn) {
				continue
			}
		case ScopeOne:
			p := edn.Parent()
			if p == nil || !p.Equal(bdn) {
				continue
			}
		case ScopeSub:
			if !edn.IsUnder(bdn) {
				continue
			}
		}
		if m.match(f, e) {
			out = append(out, e)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].DN < out[j].DN })
	return out, nil
}

// transitiveMembers returns the canonical DNs of every entry that is a
// member of group transitively (member attribute walk).
func (d *Directory) transitiveMembers(group *Entry) map[string]bool {
	seen := map[string]bool{}
	var walk func(g *Entry)
	walk = func(g *Entry) {
		for _, m := range g.Get("member") {
			mdn, err := ldapfilter.ParseDN(m)
			if err != nil {
				continue
			}
			key := mdn.Canonical()
			if seen[key] {
				continue
			}
			seen[key] = true
			if child, ok := d.byDN[key]; ok {
				walk(child)
			}
		}
	}
	walk(group)
	return seen
}

// transitiveGroups returns the canonical DNs of every group the entry is in
// transitively (memberOf attribute walk).
func (d *Directory) transitiveGroups(e *Entry) map[string]bool {
	seen := map[string]bool{}
	var walk func(x *Entry)
	walk = func(x *Entry) {
		for _, g := range x.Get("memberOf") {
			gdn, err := ldapfilter.ParseDN(g)
			if err != nil {
				continue
			}
			key := gdn.Canonical()
			if seen[key] {
				continue
			}
			seen[key] = true
			if grp, ok := d.byDN[key]; ok {
				walk(grp)
			}
		}
	}
	walk(e)
	return seen
}

// guidBase parses a base DN of the form <GUID=…> into the bytes of the
// objectGUID: the first three parts of the UUID are little-endian.
func guidBase(base string) ([]byte, bool) {
	v, ok := strings.CutPrefix(base, "<GUID=")
	if !ok || !strings.HasSuffix(v, ">") {
		return nil, false
	}
	h, err := hex.DecodeString(strings.ReplaceAll(strings.TrimSuffix(v, ">"), "-", ""))
	if err != nil || len(h) != 16 {
		return nil, false
	}
	return []byte{h[3], h[2], h[1], h[0], h[5], h[4], h[7], h[6], h[8], h[9], h[10], h[11], h[12], h[13], h[14], h[15]}, true
}
