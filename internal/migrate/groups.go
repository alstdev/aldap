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
		if err := p.ctx.Err(); err != nil {
			return err
		}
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
		parent, ok, err := p.parentOf(r, "", "")
		if err != nil {
			return err
		}
		if !ok {
			skip(ReasonUnit, "")
			continue
		}
		id, bind, reason, field := p.matchGroup(src, cn)
		if reason != "" {
			skip(reason, field)
			continue
		}
		job := &groupJob{rec: r, id: id, name: cn, src: bind}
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
		job.id, job.isNew, job.item = g.ID, true, len(p.rep.Created)-1
		p.jobs = append(p.jobs, job)
		p.byDN[key] = g.ID
	}
	return nil
}

// matchGroup finds the group here that a group of the file is: by its
// source identifier, else by the name. bind is the identifier the group
// gets: none when only the name says that they are one group and
// Options.Update is not given.
func (p *planner) matchGroup(src, cn string) (id, bind, reason, field string) {
	if f, found := p.tx.BySource(src); found {
		switch {
		case f.Kind != directory.KindGroup:
			return "", "", ReasonKind, ""
		case f.Deleted:
			return "", "", ReasonMarked, ""
		}
		return f.ID, src, "", ""
	}
	g, found := p.tx.GroupByCN(cn)
	if !found {
		return "", src, "", ""
	}
	switch {
	case g.Deleted != nil:
		return "", "", ReasonMarked, "cn"
	case src != "" && p.tx.SourceOf(g.ID) != "" && p.tx.SourceOf(g.ID) != src:
		return "", "", ReasonExists, "cn"
	case !p.o.Update:
		return g.ID, "", "", ""
	}
	return g.ID, src, "", ""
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

// innermostFirst puts a group of the file after the groups it has as
// members, so that a group gets its members before anything of the file
// holds it: the check for circles then costs the same for a long chain of
// groups as for a short one. The groups that hold each other are not here
// (cycles).
func innermostFirst(jobs []*groupJob) []*groupJob {
	recs := make([]*Record, len(jobs))
	for i, j := range jobs {
		recs[i] = j.rec
	}
	edges := groupEdges(recs)
	out := make([]*groupJob, 0, len(jobs))
	seen := make([]bool, len(jobs))
	type frame struct{ v, e int }
	for root := range jobs {
		if seen[root] {
			continue
		}
		seen[root] = true
		call := []frame{{root, 0}}
		for len(call) > 0 {
			f := &call[len(call)-1]
			if f.e == len(edges[f.v]) {
				out = append(out, jobs[f.v])
				call = call[:len(call)-1]
				continue
			}
			w := edges[f.v][f.e]
			f.e++
			if !seen[w] {
				seen[w] = true
				call = append(call, frame{w, 0})
			}
		}
	}
	return out
}

// groupMembers sets the members of the groups of the file once every
// entry of the file is here; a group that is already here is changed
// here, with its attributes. The report names them in the order of the file.
func (p *planner) groupMembers([]*Record) error {
	updated, skipped, notes := len(p.rep.Updated), len(p.rep.Skipped), len(p.rep.Notes)
	defer func() {
		for _, items := range [][]Item{p.rep.Updated[updated:], p.rep.Skipped[skipped:], p.rep.Notes[notes:]} {
			slices.SortStableFunc(items, func(a, b Item) int { return a.Line - b.Line })
		}
	}()
	for _, job := range innermostFirst(p.jobs) {
		if err := p.ctx.Err(); err != nil {
			return err
		}
		ids := p.members(job)
		it := Item{Kind: KindGroup, Name: job.name, DN: job.rec.DN, Line: job.rec.Line}
		if job.isNew {
			added, err := p.addMembers(job.id, job.name, job.rec.Line, ids)
			if err != nil {
				return err
			}
			p.rep.Created[job.item].Added = p.names(added)
			continue
		}
		in := job.in
		in.AddMembers = ids
		p.cur = &in
		had := p.tx.Members(job.id)
		if _, err := p.update(&it, func() (string, directory.Applied, error) {
			g, a, err := withRetry(p, KindGroup, p.groupOptional(&in), func() (directory.Group, directory.Applied, error) {
				return p.tx.UpdateGroup(job.id, in, job.src)
			})
			it.Added = p.names(without(ids, had))
			return g.DN, a, err
		}); err != nil {
			return err
		}
	}
	return nil
}

// without returns the ids that are not in had.
func without(ids []string, had map[string]bool) []string {
	var out []string
	for _, id := range ids {
		if !had[id] {
			out = append(out, id)
		}
	}
	return out
}

// names are the logins of the users and the names of the groups ids, in
// order.
func (p *planner) names(ids []string) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if n := p.tx.Name(id); n != "" {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

// addMembers adds members to a group made by the import and returns those
// added. When the directory refuses them together, each is tried alone:
// every refusal becomes a note, and the others are added.
func (p *planner) addMembers(id, name string, line int, ids []string) ([]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	try := func(m []string) (string, error) {
		_, _, err := p.tx.UpdateGroup(id, directory.GroupInput{AddMembers: m}, "")
		if err == nil {
			return "", nil
		}
		if fatal(err) {
			return "", errAbort{err}
		}
		_, _, msg := refusal(err)
		return msg, nil
	}
	note := func(msg string) {
		p.rep.Notes = append(p.rep.Notes, Item{Kind: KindGroup, Name: name, Line: line, Reason: ReasonMembers, Message: msg})
	}
	msg, err := try(ids)
	if err != nil || msg == "" {
		return ids, err
	}
	var fit []string
	for _, m := range ids {
		if err := p.ctx.Err(); err != nil {
			return nil, err
		}
		sp := p.tx.Savepoint()
		msg, err := try([]string{m})
		if err != nil {
			return nil, err
		}
		p.tx.RollbackTo(sp)
		if msg != "" {
			note(msg)
			continue
		}
		fit = append(fit, m)
	}
	if len(fit) == 0 {
		return nil, nil
	}
	if msg, err = try(fit); err != nil {
		return nil, err
	}
	if msg != "" {
		note(msg)
		return nil, nil
	}
	return fit, nil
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
		if err := p.ctx.Err(); err != nil {
			return err
		}
		p.cur = nil
		ids := p.tableUsers[strings.ToLower(name)]
		it := Item{Kind: KindGroup, Name: name}
		if g, ok := p.tx.GroupByCN(name); ok {
			if g.Deleted != nil {
				it.Reason, it.Field = ReasonMarked, "cn"
				p.rep.skip(it)
				continue
			}
			it.Added = p.names(without(ids, p.tx.Members(g.ID)))
			in := directory.GroupInput{AddMembers: ids}
			if strings.ToLower(g.CN) != strings.ToLower(name) { //nolint:staticcheck // EqualFold takes a long s for s
				in.CN = &name // written with other letters: the directory tells whether it takes them
			}
			if _, err := p.update(&it, func() (string, directory.Applied, error) {
				g, a, err := p.tx.UpdateGroup(g.ID, in, "")
				return g.DN, a, err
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
		it.DN, it.Added = g.DN, p.names(ids)
		p.rep.created(it)
	}
	return nil
}
