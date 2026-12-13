package migrate

import (
	"slices"
	"strings"

	"aldap/internal/directory"
)

// memberDN drops the unique identifier «#'…'B» of a uniqueMember value.
func memberDN(v string) string {
	if i := strings.LastIndex(v, "#'"); i > 0 && strings.HasSuffix(v, "'B") {
		return v[:i]
	}
	return v
}

// groupEdges lists, for every group of the file, the groups of the file
// it names as members.
func groupEdges(groups []*Record) [][]int {
	idx := map[string]int{}
	for i, g := range groups {
		if k := canon(g.DN); k != "" {
			idx[k] = i
		}
	}
	edges := make([][]int, len(groups))
	for i, g := range groups {
		for _, a := range []string{"member", "uniqueMember"} {
			for _, m := range g.Values(a) {
				if j, ok := idx[canon(memberDN(m))]; ok {
					edges[i] = append(edges[i], j)
				}
			}
		}
	}
	return edges
}

// cycles returns the canonical DNs of the groups of the file that hold
// each other, directly or through other groups of the file.
func cycles(groups []*Record) map[string]bool {
	edges := groupEdges(groups)
	// Tarjan's strongly connected components, without recursion.
	const none = -1
	index, low := make([]int, len(groups)), make([]int, len(groups))
	on := make([]bool, len(groups))
	for i := range index {
		index[i] = none
	}
	var stack []int
	next := 0
	out := map[string]bool{}
	type frame struct{ v, e int }
	for root := range groups {
		if index[root] != none {
			continue
		}
		call := []frame{{root, 0}}
		index[root], low[root] = next, next
		next++
		stack = append(stack, root)
		on[root] = true
		for len(call) > 0 {
			f := &call[len(call)-1]
			if f.e < len(edges[f.v]) {
				w := edges[f.v][f.e]
				f.e++
				switch {
				case index[w] == none:
					index[w], low[w] = next, next
					next++
					stack = append(stack, w)
					on[w] = true
					call = append(call, frame{w, 0})
				case on[w]:
					low[f.v] = min(low[f.v], index[w])
				}
				continue
			}
			v := f.v
			call = call[:len(call)-1]
			if len(call) > 0 {
				u := call[len(call)-1].v
				low[u] = min(low[u], low[v])
			}
			if low[v] != index[v] {
				continue
			}
			var comp []int
			for {
				w := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				on[w] = false
				comp = append(comp, w)
				if w == v {
					break
				}
			}
			if len(comp) > 1 || slices.Contains(edges[v], v) {
				for _, w := range comp {
					out[canon(groups[w].DN)] = true
				}
			}
		}
	}
	return out
}

func (p *planner) importGroups(recs []*Record) error {
	cyclic := cycles(recs)
	for _, r := range recs {
		in, cn := p.groupInput(r)
		p.cur = &in
		it := Item{Kind: KindGroup, Name: cn, DN: r.DN, Line: r.Line}
		key := canon(r.DN)
		skip := func(reason, field string) {
			it.Reason, it.Field = reason, field
			p.rep.skip(it)
			p.skipped[key] = true
		}
		switch {
		case cn == "":
			skip(ReasonRequired, "cn")
			continue
		case !p.once("cn/" + strings.ToLower(cn)):
			skip(ReasonDuplicate, "cn")
			continue
		case cyclic[key]:
			skip(ReasonCycle, "member")
			continue
		}
		src, ok := p.source(r, it)
		if !ok {
			p.skipped[key] = true
			continue
		}
		parent, ok := p.parentOf(r, "", "")
		if !ok {
			skip(ReasonUnit, "")
			continue
		}
		id := ""
		if f, found := p.tx.BySource(src); found {
			switch {
			case f.Kind != directory.KindGroup:
				skip(ReasonKind, "")
				continue
			case f.Deleted:
				skip(ReasonMarked, "")
				continue
			}
			id = f.ID
		} else if g, found := p.tx.GroupByCN(cn); found {
			switch {
			case g.Deleted != nil:
				skip(ReasonMarked, "cn")
				continue
			case src != "" && p.tx.SourceOf(g.ID) != "" && p.tx.SourceOf(g.ID) != src:
				skip(ReasonExists, "cn")
				continue
			}
			id = g.ID
		}
		job := &groupJob{rec: r, id: id, name: cn, src: src}
		if id != "" {
			in.CN = &cn
			if p.o.Unit == "" {
				in.Parent = &parent
			}
			job.in = in
			p.jobs = append(p.jobs, job)
			p.byDN[key] = id
			continue
		}
		in.CN, in.Parent = &cn, &parent
		g, _, err := withRetry(p, KindGroup, p.groupOptional(&in), func() (directory.Group, directory.Applied, error) {
			return p.tx.CreateGroup(in, src)
		})
		if err != nil {
			p.skipped[key] = true
			if err := p.skipErr(it, err); err != nil {
				return err
			}
			continue
		}
		it.DN = g.DN
		p.rep.created(it)
		job.id, job.isNew = g.ID, true
		p.jobs = append(p.jobs, job)
		p.byDN[key] = g.ID
	}
	return nil
}

// members resolves the members of a group of the file to entries here.
// A member that is skipped or missing becomes a note.
func (p *planner) members(job *groupJob) []string {
	var ids []string
	note := func(reason, member string) {
		p.rep.Notes = append(p.rep.Notes, Item{Kind: KindGroup, Name: job.name, DN: member, Line: job.rec.Line, Reason: reason})
	}
	for _, a := range []string{"member", "uniqueMember"} {
		for _, m := range job.rec.Values(a) {
			dn := memberDN(m)
			k := canon(dn)
			switch {
			case k != "" && p.byDN[k] != "":
				ids = append(ids, p.byDN[k])
			case k != "" && p.skipped[k]:
				note(ReasonMemberSkipped, dn)
			default:
				note(ReasonMemberMissing, dn)
			}
		}
	}
	for _, m := range job.rec.Values("memberUid") {
		uid := strings.ToLower(strings.TrimSpace(m))
		if id := p.uidIDs[uid]; id != "" {
			ids = append(ids, id)
			continue
		}
		if u, ok := p.tx.UserByUID(uid); ok && u.Deleted == nil {
			ids = append(ids, u.ID)
			continue
		}
		note(ReasonMemberMissing, "uid="+uid)
	}
	slices.Sort(ids)
	return slices.Compact(ids)
}

// groupMembers sets the members of the groups of the file once every
// entry of the file is here; a group that is already here is changed
// here, with its attributes.
func (p *planner) groupMembers([]*Record) error {
	for _, job := range p.jobs {
		ids := p.members(job)
		it := Item{Kind: KindGroup, Name: job.name, DN: job.rec.DN, Line: job.rec.Line}
		if job.isNew {
			if err := p.addMembers(job.id, job.name, job.rec.Line, ids); err != nil {
				return err
			}
			continue
		}
		in := job.in
		in.AddMembers = ids
		p.cur = &in
		if _, err := p.update(it, func() (string, directory.Applied, error) {
			return groupResult(withRetry(p, KindGroup, p.groupOptional(&in), func() (directory.Group, directory.Applied, error) {
				return p.tx.UpdateGroup(job.id, in, job.src)
			}))
		}); err != nil {
			return err
		}
	}
	return nil
}

func groupResult(g directory.Group, a directory.Applied, err error) (string, directory.Applied, error) {
	return g.DN, a, err
}

// addMembers adds members to a group made by the import. When the
// directory refuses them together, each is tried alone and every refusal
// becomes a note.
func (p *planner) addMembers(id, name string, line int, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	sp := p.tx.Savepoint()
	_, _, err := p.tx.UpdateGroup(id, directory.GroupInput{AddMembers: ids}, "")
	if err == nil {
		return nil
	}
	if fatal(err) {
		return errAbort{err}
	}
	p.tx.RollbackTo(sp)
	for _, m := range ids {
		if _, _, err := p.tx.UpdateGroup(id, directory.GroupInput{AddMembers: []string{m}}, ""); err != nil {
			if fatal(err) {
				return errAbort{err}
			}
			_, _, msg := refusal(err)
			p.rep.Notes = append(p.rep.Notes, Item{Kind: KindGroup, Name: name, Line: line, Reason: ReasonMembers, Message: msg})
		}
	}
	return nil
}

// tableGroupMembers makes the groups of the column «groups» of a table
// and adds their users: a group that is already here gets them only with
// Options.Update.
func (p *planner) tableGroupMembers([]*Record) error {
	if len(p.tableGroups) == 0 {
		return nil
	}
	parent := p.o.Unit
	if parent == "" {
		parent = p.topUnit(defaultGroupUnit)
	}
	for _, name := range p.tableGroups {
		p.cur = nil
		ids := p.tableUsers[strings.ToLower(name)]
		it := Item{Kind: KindGroup, Name: name}
		if g, ok := p.tx.GroupByCN(name); ok {
			if g.Deleted != nil {
				it.Reason, it.Field = ReasonMarked, "cn"
				p.rep.skip(it)
				continue
			}
			if _, err := p.update(it, func() (string, directory.Applied, error) {
				return groupResult(p.tx.UpdateGroup(g.ID, directory.GroupInput{AddMembers: ids}, ""))
			}); err != nil {
				return err
			}
			continue
		}
		cn := name
		members := slices.Clone(ids)
		g, _, err := p.tx.CreateGroup(directory.GroupInput{CN: &cn, Parent: &parent, Members: &members}, "")
		if err != nil {
			if err := p.skipErr(it, err); err != nil {
				return err
			}
			continue
		}
		it.DN = g.DN
		p.rep.created(it)
	}
	return nil
}
