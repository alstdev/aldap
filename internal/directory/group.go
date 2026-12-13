package directory

import (
	"slices"
	"strings"

	"aldap/internal/events"
)

// members works out the members of a group from in: Members replaces the
// list, then AddMembers and RemoveMembers change it. Every member must be
// a user or another group, not the group itself, and no member group may
// hold the group, directly or below (SPEC §25.4). The caller holds mu.
func (d *Directory) members(id string, cur []string, in GroupInput) ([]string, error) {
	out := slices.Clone(cur)
	if in.Members != nil {
		out = trimList(in.Members)
	}
	for _, m := range in.AddMembers {
		if m = strings.TrimSpace(m); m != "" && !slices.Contains(out, m) {
			out = append(out, m)
		}
	}
	for _, m := range in.RemoveMembers {
		out = slices.DeleteFunc(out, func(x string) bool { return x == strings.TrimSpace(m) })
	}
	seen := map[string]bool{}
	dedup := out[:0]
	for _, m := range out {
		if !seen[m] {
			seen[m] = true
			dedup = append(dedup, m)
		}
	}
	out = dedup
	if len(out) > maxMembers {
		return nil, invalid("member", "at most %d direct members", maxMembers)
	}
	for _, m := range out {
		me := d.entries[m]
		if me == nil || me.Kind == KindOU {
			return nil, invalid("member", "must be ids of users and groups")
		}
		if me.marked() && !slices.Contains(cur, m) {
			return nil, &FieldError{Field: "member", Msg: "an entry marked for deletion cannot become a member: restore it first", Err: ErrDeleted}
		}
		if m == id || (me.Kind == KindGroup && id != "" && d.holds(m, id)) {
			return nil, &FieldError{Field: "member", Msg: "a group cannot be its own member, directly or through other groups", Err: ErrCycle}
		}
	}
	slices.Sort(out)
	return out, nil
}

// holds reports whether group g holds target among its members, directly
// or through member groups. The caller holds mu.
func (d *Directory) holds(g, target string) bool {
	seen := map[string]bool{}
	stack := []string{g}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[cur] {
			continue
		}
		seen[cur] = true
		e := d.entries[cur]
		if e == nil || e.Group == nil {
			continue
		}
		for _, m := range e.Group.Members {
			if m == target {
				return true
			}
			stack = append(stack, m)
		}
	}
	return false
}

// checkGroupName refuses a group name another group has (case ignored).
// The caller holds mu.
func (d *Directory) checkGroupName(id, cn string) error {
	if err := checkRDNName("cn", cn); err != nil {
		return err
	}
	if other, ok := d.groups[fold(cn)]; ok && other != id {
		return &FieldError{Field: "cn", Msg: "another group has this name", Err: ErrExists}
	}
	return nil
}

// CreateGroup creates a group (SPEC §25.4). An empty group is allowed.
func (d *Directory) CreateGroup(in GroupInput, by string) (Group, error) {
	d.mu.Lock()
	g, evs, err := d.createGroup(in, by)
	d.mu.Unlock()
	d.emit(evs)
	return g, err
}

func (d *Directory) createGroup(in GroupInput, by string) (Group, []events.Event, error) {
	if !d.loaded {
		return Group{}, nil, ErrUnavailable
	}
	cn := trim(in.CN)
	if err := d.checkGroupName("", cn); err != nil {
		return Group{}, nil, err
	}
	parent, err := requireParent(in.Parent)
	if err != nil {
		return Group{}, nil, err
	}
	if err := d.checkParent(parent); err != nil {
		return Group{}, nil, err
	}
	desc := trim(in.Description)
	if err := checkText("description", desc, maxDescription, false); err != nil {
		return Group{}, nil, err
	}
	members, err := d.members("", nil, in)
	if err != nil {
		return Group{}, nil, err
	}
	id, err := d.newID()
	if err != nil {
		return Group{}, nil, err
	}
	now := d.o.Now().UTC()
	e := &entry{ID: id, Kind: KindGroup, Name: cn, Parent: parent, Created: now, Modified: now, Version: 1,
		Group: &groupData{Description: desc, Members: members}, Source: in.source}
	_, nums, err := d.extras(e, in.Fields, in.GIDNumber)
	if err != nil {
		return Group{}, nil, err
	}
	c := change{nums: nums}
	c.create(e, by)
	evs, err := d.commit(c)
	if err != nil {
		return Group{}, nil, err
	}
	return d.groupView(d.entries[id]), evs, nil
}

// UpdateGroup renames, moves or changes a group and its members.
func (d *Directory) UpdateGroup(id string, in GroupInput, by string) (Group, error) {
	d.mu.Lock()
	g, evs, err := d.updateGroup(id, in, by)
	d.mu.Unlock()
	d.emit(evs)
	return g, err
}

func (d *Directory) updateGroup(id string, in GroupInput, by string) (Group, []events.Event, error) {
	e, err := d.live(id, KindGroup)
	if err != nil {
		return Group{}, nil, err
	}
	if err := checkVersion(e, in.Version); err != nil {
		return Group{}, nil, err
	}
	n := e.clone()
	if in.CN != nil {
		n.Name = strings.TrimSpace(*in.CN)
		if err := d.checkGroupName(id, n.Name); err != nil {
			return Group{}, nil, err
		}
		if err := d.checkPrimaryRename(e.Name, n.Name); err != nil {
			return Group{}, nil, err
		}
	}
	if in.Parent != nil {
		n.Parent = strings.TrimSpace(*in.Parent)
		if err := d.checkParent(n.Parent); err != nil {
			return Group{}, nil, err
		}
	}
	var updated []string
	if in.Description != nil {
		desc := strings.TrimSpace(*in.Description)
		if err := checkText("description", desc, maxDescription, false); err != nil {
			return Group{}, nil, err
		}
		if desc != n.Group.Description {
			n.Group.Description = desc
			updated = append(updated, "description")
		}
	}
	if n.Group.Members, err = d.members(id, e.Group.Members, in); err != nil {
		return Group{}, nil, err
	}
	if !slices.Equal(n.Group.Members, e.Group.Members) {
		updated = append(updated, "member")
	}
	extra, nums, err := d.extras(n, in.Fields, in.GIDNumber)
	if err != nil {
		return Group{}, nil, err
	}
	updated = append(updated, extra...)
	c := change{put: []*entry{n}, nums: nums}
	c.placeChanges(e, n, by)
	if len(updated) > 0 {
		c.record(n, ActionUpdate, updated, by)
	}
	if len(c.hist) == 0 {
		if bindSource(n, in.source) {
			return bindOnly(d, n, d.groupView)
		}
		return d.groupView(e), nil, nil
	}
	bindSource(n, in.source)
	d.touch(n)
	evs, err := d.commit(c)
	if err != nil {
		return Group{}, nil, err
	}
	return d.groupView(d.entries[id]), evs, nil
}

// Group returns one group with the history.
func (d *Directory) Group(id string) (Group, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	e, err := d.get(id, KindGroup)
	if err != nil {
		return Group{}, err
	}
	v := d.groupView(e)
	if v.History, err = d.history(id); err != nil {
		return Group{}, err
	}
	return v, nil
}

// groupView is the API form of e. The caller holds mu.
func (d *Directory) groupView(e *entry) Group {
	v := Group{ID: e.ID, DN: d.dnOf(e), CN: e.Name, Description: e.Group.Description, Parent: e.Parent,
		GIDNumber: e.Group.GIDNumber, Fields: d.fieldValues(e),
		Members: d.refs(e.Group.Members), Groups: d.refs(d.memberOf[e.ID]),
		Created: e.Created, Modified: e.Modified, Version: e.Version}
	if e.marked() {
		t := *e.Deleted
		v.Deleted = &t
	}
	return v
}

// liveGroupsOf lists the entryUUIDs of the groups that hold the entry id:
// the direct ones, and with nested also the groups that hold those,
// through any depth (SPEC §25.4). A group marked for deletion is left
// out, and so are the groups that hold the entry only through it. Each
// group is visited once. The caller holds mu.
func (d *Directory) liveGroupsOf(id string, nested bool) []string {
	var out []string
	seen := map[string]bool{}
	queue := slices.Clone(d.memberOf[id])
	for len(queue) > 0 {
		g := queue[0]
		queue = queue[1:]
		ge := d.entries[g]
		if seen[g] || ge == nil || ge.marked() {
			continue
		}
		seen[g] = true
		out = append(out, g)
		if nested {
			queue = append(queue, d.memberOf[g]...)
		}
	}
	return out
}
