package directory

import (
	"fmt"
	"slices"
	"strings"

	"aldap/internal/events"
	"aldap/internal/ldapfilter"
)

// sibling returns an organizational unit named name (case ignored) under
// parent, other than except. The caller holds mu.
func (d *Directory) sibling(parent, name, except string) bool {
	id, ok := d.ous[ouKey(parent, name)]
	return ok && id != except
}

// ouKey is the key of an organizational unit in the index: one parent has
// no two units of one name, case ignored.
func ouKey(parent, name string) string { return parent + "/" + fold(name) }

// under reports whether id is ou or lies below it. The caller holds mu.
func (d *Directory) under(id, ou string) bool {
	for p, n := id, 0; p != "" && n <= len(d.entries); n++ {
		if p == ou {
			return true
		}
		e := d.entries[p]
		if e == nil {
			return false
		}
		p = e.Parent
	}
	return false
}

// CreateOU creates an organizational unit (SPEC §25.2).
func (d *Directory) CreateOU(in OUInput, by string) (OU, error) {
	d.mu.Lock()
	ou, evs, err := d.createOU(in, by)
	d.mu.Unlock()
	d.emit(evs)
	return ou, err
}

func (d *Directory) createOU(in OUInput, by string) (OU, []events.Event, error) {
	if !d.loaded {
		return OU{}, nil, ErrUnavailable
	}
	name := trim(in.Name)
	if err := checkRDNName("ou", name); err != nil {
		return OU{}, nil, err
	}
	parent, err := requireParent(in.Parent)
	if err != nil {
		return OU{}, nil, err
	}
	if err := d.checkParent(parent); err != nil {
		return OU{}, nil, err
	}
	if d.sibling(parent, name, "") {
		return OU{}, nil, &FieldError{Field: "ou", Msg: "another organizational unit here has this name", Err: ErrExists}
	}
	id, err := d.newID()
	if err != nil {
		return OU{}, nil, err
	}
	now := d.o.Now().UTC()
	e := &entry{ID: id, Kind: KindOU, Name: name, Parent: parent, Created: now, Modified: now, Version: 1, Source: in.source}
	c := change{}
	c.create(e, by)
	evs, err := d.commit(c)
	if err != nil {
		return OU{}, nil, err
	}
	return d.ouView(d.entries[id]), evs, nil
}

// UpdateOU renames or moves an organizational unit; the entries below it
// move with it and keep their entryUUIDs (SPEC §25.2).
func (d *Directory) UpdateOU(id string, in OUInput, by string) (OU, error) {
	d.mu.Lock()
	ou, evs, err := d.updateOU(id, in, by)
	d.mu.Unlock()
	d.emit(evs)
	return ou, err
}

func (d *Directory) updateOU(id string, in OUInput, by string) (OU, []events.Event, error) {
	e, err := d.get(id, KindOU)
	if err != nil {
		return OU{}, nil, err
	}
	if err := checkVersion(e, in.Version); err != nil {
		return OU{}, nil, err
	}
	n := e.clone()
	if in.Name != nil {
		n.Name = strings.TrimSpace(*in.Name)
		if err := checkRDNName("ou", n.Name); err != nil {
			return OU{}, nil, err
		}
	}
	if in.Parent != nil {
		n.Parent = strings.TrimSpace(*in.Parent)
		if err := d.checkParent(n.Parent); err != nil {
			return OU{}, nil, err
		}
		if d.under(n.Parent, id) {
			return OU{}, nil, &FieldError{Field: "parent", Msg: "an organizational unit cannot move into itself or below itself", Err: ErrCycle}
		}
	}
	renamed, moved := n.Name != e.Name, n.Parent != e.Parent
	bound := bindSource(n, in.source)
	if !renamed && !moved {
		if bound {
			return bindOnly(d, n, d.ouView)
		}
		return d.ouView(e), nil, nil
	}
	if (fold(n.Name) != fold(e.Name) || moved) && d.sibling(n.Parent, n.Name, id) {
		return OU{}, nil, &FieldError{Field: "ou", Msg: "another organizational unit there has this name", Err: ErrExists}
	}
	if err := d.inUse(e); err != nil {
		return OU{}, nil, err
	}
	d.touch(n)
	c := change{put: []*entry{n}}
	if renamed {
		c.record(n, ActionRename, []string{"ou"}, by)
	}
	if moved {
		c.record(n, ActionMove, []string{"parent"}, by)
	}
	evs, err := d.commit(c)
	if err != nil {
		return OU{}, nil, err
	}
	return d.ouView(d.entries[id]), evs, nil
}

// DeleteOU deletes an empty organizational unit (SPEC §25.2). It holds no
// data of people, so it goes at once, with its history.
func (d *Directory) DeleteOU(id string, version *int64, by string) error {
	d.mu.Lock()
	evs, err := d.deleteOU(id, version, by)
	d.mu.Unlock()
	d.emit(evs)
	return err
}

func (d *Directory) deleteOU(id string, version *int64, by string) ([]events.Event, error) {
	e, err := d.get(id, KindOU)
	if err != nil {
		return nil, err
	}
	if err := checkVersion(e, version); err != nil {
		return nil, err
	}
	marked := false
	for _, x := range d.entries {
		if x.Parent == id && x.marked() {
			marked = true
			continue
		}
		if x.Parent == id {
			return nil, ErrNotEmpty
		}
	}
	if marked {
		return nil, fmt.Errorf("%w: it holds entries marked for deletion, which are kept until they are restored", ErrNotEmpty)
	}
	if err := d.inUse(e); err != nil {
		return nil, err
	}
	c := change{del: []string{id}}
	c.evs = append(c.evs, pendingEvent{id: id, kind: KindOU, action: ActionDelete, fields: []string{}, by: by})
	return d.commit(c)
}

// OUs lists the organizational units sorted by DN.
func (d *Directory) OUs() ([]OU, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if !d.loaded {
		return nil, ErrUnavailable
	}
	var out []OU
	for _, e := range d.entries {
		if e.Kind == KindOU {
			out = append(out, d.ouView(e))
		}
	}
	slices.SortFunc(out, func(a, b OU) int { return compareDN(a.DN, b.DN) })
	return out, nil
}

// OU returns one organizational unit with its history.
func (d *Directory) OU(id string) (OU, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	e, err := d.get(id, KindOU)
	if err != nil {
		return OU{}, err
	}
	v := d.ouView(e)
	if v.History, err = d.history(id); err != nil {
		return OU{}, err
	}
	return v, nil
}

// ouView is the API form of e. The caller holds mu.
func (d *Directory) ouView(e *entry) OU {
	return OU{ID: e.ID, DN: d.dnOf(e), Name: e.Name, Parent: e.Parent, Created: e.Created, Modified: e.Modified, Version: e.Version, Entries: d.kids[e.ID]}
}

// compareDN orders DNs from the root down, so a unit comes before what
// lies below it.
func compareDN(a, b string) int {
	ra, rb := reversedRDNs(a), reversedRDNs(b)
	for i := 0; i < len(ra) && i < len(rb); i++ {
		if c := strings.Compare(fold(ra[i]), fold(rb[i])); c != 0 {
			return c
		}
	}
	return len(ra) - len(rb)
}

func reversedRDNs(dn string) []string {
	parts := strings.Split(dn, ",")
	slices.Reverse(parts)
	return parts
}

// inUse refuses a change of the DN of the organizational unit e when a
// profile searches in it: its search base is the unit or lies below it.
// A base that does not parse is left to the profile. The caller holds mu.
func (d *Directory) inUse(e *entry) error {
	if len(d.o.Bases) == 0 {
		return nil
	}
	unit, err := ldapfilter.ParseDN(d.dnOf(e))
	if err != nil {
		return fmt.Errorf("the DN of the organizational unit: %w", err)
	}
	var names []string
	for _, b := range d.o.Bases {
		base, err := ldapfilter.ParseDN(b.DN)
		if err != nil || !base.IsUnder(unit) || slices.Contains(names, b.Profile) {
			continue
		}
		names = append(names, b.Profile)
	}
	if len(names) == 0 {
		return nil
	}
	slices.Sort(names)
	return &InUseError{Profiles: names}
}
