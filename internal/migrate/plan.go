package migrate

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"aldap/internal/directory"
	"aldap/internal/ldapfilter"
	"aldap/internal/vault"
)

// Options of an import.
type Options struct {
	// Format is FormatLDIF or FormatCSV.
	Format string `json:"format"`
	// Update changes the entries that are already here and differ; without
	// it they are skipped and listed.
	Update bool `json:"update"`
	// Unit, when set, is the entryUUID of the unit every user and group
	// goes into; else the tree of the file is kept.
	Unit string `json:"unit,omitempty"`
	// BaseDN, when set, is the part of the DNs of the file that is not
	// repeated as units; else the trailing dc, o, c, l and st components.
	BaseDN string `json:"base_dn,omitempty"`
	// Guarded refuses an import that changes who has a role of the
	// console, or an entry that has one: the caller is below the role
	// admin.
	Guarded bool `json:"-"`
	// Caller is who a refusal of a guarded import is reported with.
	Caller directory.Caller `json:"-"`
}

// Default units of a table: users without «unit» and new groups go into
// the top-level unit of this name when there is one, else into the root.
const (
	defaultUserUnit  = "people"
	defaultGroupUnit = "groups"
)

// suffixTypes are the RDN types of the root of a tree.
var suffixTypes = []string{"dc", "o", "c", "l", "st"}

// hashTask is a password hash to keep once the entries are stored.
type hashTask struct {
	user  directory.User
	value string
	// made: the import creates the user.
	made bool
}

// groupJob is a group of the file whose members are set after every
// entry of the file is here.
type groupJob struct {
	rec   *Record
	id    string
	name  string
	isNew bool
	in    directory.GroupInput
	src   string
	// item is the place of a new group in Report.Created.
	item int
}

// planner runs the records of a file through a Tx and fills the report.
type planner struct {
	ctx     context.Context //nolint:containedctx // lives as long as one plan
	tx      *directory.Tx
	o       Options
	csv     bool
	rep     *Report
	pw      Vault
	account func(directory.User) vault.Account
	fields  map[string]directory.Field
	base    *ldapfilter.DN
	// byDN maps the canonical DN of an entry of the file to its entry
	// here; skipped marks the entries of the file that are skipped.
	byDN    map[string]string
	skipped map[string]bool
	// seen holds the logins, group names and source identifiers of the
	// file, by kind.
	seen map[string]bool
	// uidIDs maps the logins of the file to their entries here.
	uidIDs map[string]string
	// units caches the units by folded path; unitFail the paths that
	// could not be made.
	units    map[string]string
	unitFail map[string]bool
	// made counts the units the import makes.
	made   int
	hashes []hashTask
	jobs   []*groupJob
	// tableGroups are the groups of the column «groups», in order.
	tableGroups []string
	tableUsers  map[string][]string
	// cur is the input of the user or group planned now, for the value
	// of a refused field: *directory.UserInput or *directory.GroupInput.
	cur any
}

// errAbort wraps an error of the directory that is not a refusal of one
// entry: the store is locked or failed.
type errAbort struct{ err error }

func (e errAbort) Error() string { return e.err.Error() }
func (e errAbort) Unwrap() error { return e.err }

// plan imports recs through tx and returns the report and the hashes to
// keep.
func plan(ctx context.Context, tx *directory.Tx, recs []*Record, o Options, pw Vault, account func(directory.User) vault.Account) (*Report, []hashTask, error) {
	p := &planner{ctx: ctx, tx: tx, o: o, csv: o.Format == FormatCSV, rep: newReport(o.Format), pw: pw, account: account,
		fields: map[string]directory.Field{}, byDN: map[string]string{}, skipped: map[string]bool{}, seen: map[string]bool{},
		uidIDs: map[string]string{}, units: map[string]string{}, unitFail: map[string]bool{}, tableUsers: map[string][]string{}}
	for _, f := range tx.Fields() {
		p.fields[f.Kind+"/"+strings.ToLower(f.Name)] = f
	}
	if o.BaseDN != "" {
		b, err := ldapfilter.ParseDN(o.BaseDN)
		if err != nil {
			return nil, nil, fmt.Errorf("migrate: base DN: %w", err)
		}
		p.base = b
	}
	if o.Unit != "" {
		if _, ok := tx.OU(o.Unit); !ok {
			return nil, nil, fmt.Errorf("migrate: the unit to import into: %w", directory.ErrNotFound)
		}
	}
	var units, users, groups []*Record
	for _, r := range recs {
		if p.csv {
			users = append(users, r)
			continue
		}
		if systemEntry(r) {
			p.rep.Ignored++
			continue
		}
		switch kindOf(r) {
		case KindUnit:
			if o.Unit != "" {
				p.rep.Ignored++
				continue
			}
			units = append(units, r)
		case KindUser:
			users = append(users, r)
		case KindGroup:
			groups = append(groups, r)
		case ReasonComputer:
			p.rep.skip(Item{Kind: KindUser, Name: r.First("cn"), DN: r.DN, Line: r.Line, Reason: ReasonComputer})
		default:
			p.rep.Ignored++
		}
	}
	depths := make(map[*Record]int, len(units))
	for _, r := range units {
		depths[r] = depth(r.DN)
	}
	slices.SortStableFunc(units, func(a, b *Record) int { return depths[a] - depths[b] })
	roles := tx.RoleHolders()
	steps := []func([]*Record) error{p.importUnits, p.importUsers, p.importGroups, p.groupMembers, p.tableGroupMembers}
	lists := [][]*Record{units, users, groups, nil, nil}
	for i, step := range steps {
		if err := step(lists[i]); err != nil {
			return nil, nil, err
		}
	}
	p.roles(roles)
	p.rep.sort()
	return p.rep, p.hashes, nil
}

// roles lists the users who get or lose a role of the console by the
// import; before are the holders of the roles without it.
func (p *planner) roles(before map[string][]string) {
	after := p.tx.RoleHolders()
	add := func(group, reason string, from, to []string) {
		had := make(map[string]bool, len(from))
		for _, id := range from {
			had[id] = true
		}
		for _, id := range to {
			if had[id] {
				continue
			}
			if name, dn, ok := p.tx.UserName(id); ok {
				p.rep.Roles = append(p.rep.Roles, Item{Kind: KindUser, Name: name, DN: dn, Reason: reason, Field: group})
			}
		}
	}
	for _, group := range slices.Sorted(maps.Keys(after)) {
		add(group, ReasonRoleGained, before[group], after[group])
	}
	for _, group := range slices.Sorted(maps.Keys(before)) {
		add(group, ReasonRoleLost, after[group], before[group])
	}
	slices.SortStableFunc(p.rep.Roles, func(a, b Item) int {
		return cmp.Or(cmp.Compare(a.Field, b.Field), cmp.Compare(a.Reason, b.Reason), cmp.Compare(a.Name, b.Name))
	})
}

func depth(dn string) int {
	d, err := ldapfilter.ParseDN(dn)
	if err != nil {
		return 0
	}
	return d.Depth()
}

// canon is the canonical form of a DN of the file, "" when it does not
// parse.
func canon(dn string) string {
	d, err := ldapfilter.ParseDN(dn)
	if err != nil || dn == "" {
		return ""
	}
	return d.Canonical()
}

// treePath is the path of units of a DN of the file: the values of its
// RDNs from the top, without the root of the tree; with self the RDN of
// the entry itself is the last element.
func (p *planner) treePath(dn string, self bool) []string {
	d, err := ldapfilter.ParseDN(dn)
	if err != nil {
		return nil
	}
	rdns := d.RDNs
	end := len(rdns)
	if p.base != nil && d.IsUnder(p.base) {
		end -= p.base.Depth()
	} else {
		for end > 0 && len(rdns[end-1].AVAs) > 0 && slices.Contains(suffixTypes, strings.ToLower(rdns[end-1].AVAs[0].Type)) {
			end--
		}
	}
	first := 1
	if self {
		first = 0
	}
	var out []string
	for i := end - 1; i >= first; i-- {
		if len(rdns[i].AVAs) > 0 {
			out = append(out, rdns[i].AVAs[0].Value)
		}
	}
	return out
}

func pathKey(path []string) string { return strings.ToLower(strings.Join(path, "/")) }

// ensureUnit finds or makes the units of path and returns the last; the
// root for an empty path.
func (p *planner) ensureUnit(path []string) (string, bool, error) {
	if len(path) > maxDepth {
		if key := pathKey(path); !p.unitFail[key] {
			p.unitFail[key] = true
			p.rep.skip(tooDeep(Item{Kind: KindUnit, Name: clip(strings.Join(path, "/"))}))
		}
		return "", false, nil
	}
	parent := ""
	for i := range path {
		key := pathKey(path[:i+1])
		if p.unitFail[key] {
			return "", false, nil
		}
		if id, ok := p.units[key]; ok {
			parent = id
			continue
		}
		if ou, ok := p.tx.ChildOU(parent, path[i]); ok {
			p.units[key] = ou.ID
			parent = ou.ID
			continue
		}
		name := path[i]
		ou, _, err := p.tx.CreateOU(directory.OUInput{Name: &name, Parent: &parent}, "")
		if err != nil {
			p.unitFail[key] = true
			reason, field, msg := refusal(err)
			p.rep.skip(Item{Kind: KindUnit, Name: strings.Join(path[:i+1], "/"), Reason: reason, Field: field, Message: msg})
			return "", false, nil
		}
		if err := p.unitMade(); err != nil {
			return "", false, err
		}
		p.rep.created(Item{Kind: KindUnit, Name: strings.Join(path[:i+1], "/"), DN: ou.DN})
		p.units[key] = ou.ID
		parent = ou.ID
	}
	return parent, true, nil
}

// tooDeep refuses a unit below maxDepth levels.
func tooDeep(it Item) Item {
	it.Reason, it.Message = ReasonDepth, fmt.Sprintf("more than %d levels of units", maxDepth)
	return it
}

// unitMade counts a unit of the import and stops one that makes too many.
func (p *planner) unitMade() error {
	if p.made++; p.made > maxUnits {
		return fmt.Errorf("%w: more than %d organizational units", ErrTooMuch, maxUnits)
	}
	return nil
}

// topUnit returns the top-level unit named name, else the root.
func (p *planner) topUnit(name string) string {
	if ou, ok := p.tx.ChildOU("", name); ok {
		return ou.ID
	}
	return ""
}

// refusal names the reason, field and message of a refusal of the
// directory.
func refusal(err error) (reason, field, msg string) {
	var fe *directory.FieldError
	if errors.As(err, &fe) {
		field, msg = fe.Field, fe.Msg
	}
	switch {
	case errors.Is(err, directory.ErrExists):
		reason = ReasonExists
	case errors.Is(err, directory.ErrCycle):
		reason = ReasonCycle
	case errors.Is(err, directory.ErrDeleted):
		reason = ReasonMarked
	case errors.Is(err, directory.ErrInUse):
		reason = ReasonInUse
	case errors.Is(err, directory.ErrInvalid) && fe != nil && fe.Msg == "is required":
		reason = ReasonRequired
	case errors.Is(err, directory.ErrInvalid):
		reason = ReasonInvalid
	default:
		reason = ReasonRefused
		if fe == nil {
			msg = err.Error()
		}
	}
	return reason, field, msg
}

// fatal reports an error of the directory that stops the whole import.
func fatal(err error) bool {
	if errors.Is(err, directory.ErrUnavailable) || errors.Is(err, directory.ErrBatchDone) {
		return true
	}
	var fe *directory.FieldError
	var iu *directory.InUseError
	return !errors.As(err, &fe) && !errors.As(err, &iu) && !errors.Is(err, directory.ErrDeleted) &&
		!errors.Is(err, directory.ErrNotFound) && !errors.Is(err, directory.ErrChanged) && !errors.Is(err, directory.ErrCycle)
}

// skipErr records the refusal of an entry, or returns the error when it
// stops the import.
func (p *planner) skipErr(it Item, err error) error {
	if fatal(err) {
		return errAbort{err}
	}
	it.Reason, it.Field, it.Message = refusal(err)
	if valued(it.Reason) {
		it.Value = clip(inputValue(p.cur, it.Field))
	}
	p.rep.skip(it)
	return nil
}

// once marks a key of the file and reports whether it was new.
func (p *planner) once(key string) bool {
	if p.seen[key] {
		return false
	}
	p.seen[key] = true
	return true
}

// source returns the source identifier of r, or skips r when another
// entry of the file has it.
func (p *planner) source(r *Record, it Item) (string, bool) {
	src := sourceID(r)
	if src != "" && !p.once("src/"+src) {
		it.Reason, it.Field = ReasonDuplicate, "entryUUID"
		p.rep.skip(it)
		return "", false
	}
	return src, true
}

func (p *planner) importUnits(recs []*Record) error {
	p.cur = nil
	for _, r := range recs {
		if err := p.ctx.Err(); err != nil {
			return err
		}
		path := p.treePath(r.DN, true)
		it := Item{Kind: KindUnit, Name: strings.Join(path, "/"), DN: r.DN, Line: r.Line}
		key := canon(r.DN)
		if len(path) == 0 {
			p.rep.Ignored++
			continue
		}
		if len(path) > maxDepth {
			it.Name = clip(it.Name)
			p.rep.skip(tooDeep(it))
			p.skipped[key] = true
			p.unitFail[pathKey(path)] = true
			continue
		}
		if !p.once("unit/" + pathKey(path)) {
			it.Reason = ReasonDuplicate
			p.rep.skip(it)
			p.skipped[key] = true
			continue
		}
		src, ok := p.source(r, it)
		if !ok {
			p.skipped[key] = true
			continue
		}
		p.unitAttrs(r)
		parent, ok, err := p.ensureUnit(path[:len(path)-1])
		if err != nil {
			return err
		}
		if !ok {
			it.Reason = ReasonUnit
			p.rep.skip(it)
			p.skipped[key] = true
			p.unitFail[pathKey(path)] = true
			continue
		}
		name := path[len(path)-1]
		id, bind := "", src
		if f, found := p.tx.BySource(src); found {
			if f.Kind != directory.KindOU {
				it.Reason = ReasonKind
				p.rep.skip(it)
				p.skipped[key] = true
				p.unitFail[pathKey(path)] = true
				continue
			}
			id = f.ID
		} else if ou, found := p.tx.ChildOU(parent, name); found {
			id = ou.ID
			if !p.o.Update {
				bind = ""
			}
		}
		if id == "" {
			ou, _, err := p.tx.CreateOU(directory.OUInput{Name: &name, Parent: &parent}, src)
			if err != nil {
				p.skipped[key] = true
				p.unitFail[pathKey(path)] = true
				if err := p.skipErr(it, err); err != nil {
					return err
				}
				continue
			}
			if err := p.unitMade(); err != nil {
				return err
			}
			it.DN = ou.DN
			p.rep.created(it)
			p.units[pathKey(path)], p.byDN[key] = ou.ID, ou.ID
			continue
		}
		in := directory.OUInput{Parent: &parent}
		if cur, _ := p.tx.OU(id); !strings.EqualFold(cur.Name, name) {
			in.Name = &name
		}
		done, err := p.update(&it, func() (string, directory.Applied, error) {
			ou, a, err := p.tx.UpdateOU(id, in, bind)
			return ou.DN, a, err
		})
		if err != nil {
			return err
		}
		if !done {
			p.skipped[key] = true
			p.unitFail[pathKey(path)] = true
			continue
		}
		p.units[pathKey(path)], p.byDN[key] = id, id
	}
	return nil
}

// update runs a change of an entry that is already here: a change is
// kept only with Options.Update, else undone and listed as differing.
// It reports whether the entry is here as the file has it or stays as
// it is here (differs): false when the change was refused.
func (p *planner) update(it *Item, fn func() (string, directory.Applied, error)) (bool, error) {
	sp := p.tx.Savepoint()
	dn, a, err := fn()
	if err != nil {
		return false, p.skipErr(*it, err)
	}
	switch {
	case !a.Changed():
		p.rep.unchanged(it.Kind)
	case !p.o.Update:
		p.tx.RollbackTo(sp)
		it.Reason, it.Fields, it.Added, it.State = ReasonDiffers, a.Fields, nil, ""
		p.rep.skip(*it)
	default:
		it.DN, it.Fields = dn, a.Fields
		p.rep.updated(*it)
	}
	return true, nil
}

// withRetry runs fn again without each optional field the directory
// refuses a value of, counting the field as not moved.
func withRetry[T any](p *planner, kind string, optional map[string]func(), fn func() (T, directory.Applied, error)) (T, directory.Applied, error) {
	for {
		v, a, err := fn()
		var fe *directory.FieldError
		if err == nil || !errors.As(err, &fe) || !errors.Is(err, directory.ErrInvalid) {
			return v, a, err
		}
		drop, ok := optional[fe.Field]
		if !ok {
			return v, a, err
		}
		delete(optional, fe.Field)
		drop()
		p.rep.notMoved(kind, fe.Field, ReasonBadValue)
	}
}

// userOptional lists the optional fields of in, custom fields included.
func (p *planner) userOptional(in *directory.UserInput) map[string]func() {
	out := map[string]func(){}
	for name, drop := range optionalUserFields {
		out[name] = func() { drop(in) }
	}
	for name := range in.Fields {
		if f, ok := p.fields[directory.KindUser+"/"+strings.ToLower(name)]; ok && !f.Required {
			out[f.Name] = func() { delete(in.Fields, name) }
		}
	}
	return out
}

func (p *planner) groupOptional(in *directory.GroupInput) map[string]func() {
	out := map[string]func(){
		"description": func() { in.Description = nil },
		"gidNumber":   func() { in.GIDNumber = nil },
	}
	for name := range in.Fields {
		if f, ok := p.fields[directory.KindGroup+"/"+strings.ToLower(name)]; ok && !f.Required {
			out[f.Name] = func() { delete(in.Fields, name) }
		}
	}
	return out
}

func (p *planner) importUsers(recs []*Record) error {
	defUnit := ""
	if p.csv && p.o.Unit == "" {
		defUnit = p.topUnit(defaultUserUnit)
	}
	for _, r := range recs {
		if err := p.ctx.Err(); err != nil {
			return err
		}
		p.cur = nil
		u := p.userInput(r)
		it := Item{Kind: KindUser, Name: u.uid, DN: r.DN, Line: r.Line}
		key := canon(r.DN)
		skip := func(reason, field string) {
			it.Reason, it.Field = reason, field
			p.rep.skip(it)
			p.skipped[key] = true
		}
		if u.uid == "" {
			skip(ReasonRequired, "uid")
			continue
		}
		if !p.once("uid/" + u.uid) {
			skip(ReasonDuplicate, "uid")
			continue
		}
		src, ok := p.source(r, it)
		if !ok {
			p.skipped[key] = true
			continue
		}
		parent, ok, err := p.parentOf(r, u.unit, defUnit)
		if err != nil {
			return err
		}
		if !ok {
			skip(ReasonUnit, "")
			continue
		}
		id, byLogin, reason := p.matchUser(src, u.uid)
		if reason != "" {
			skip(reason, "uid")
			continue
		}
		if id == "" {
			err = p.newUser(it, key, src, parent, u)
		} else {
			err = p.oldUser(it, key, id, src, parent, u, byLogin)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// newUser makes a user of the file.
func (p *planner) newUser(it Item, key, src, parent string, u userInput) error {
	in := u.in
	in.UID, in.Parent = &u.uid, &parent
	p.cur = &in
	user, _, err := withRetry(p, KindUser, p.userOptional(&in), func() (directory.User, directory.Applied, error) {
		return p.tx.CreateUser(in, src)
	})
	if err != nil {
		p.skipped[key] = true
		return p.skipErr(it, err)
	}
	it.DN, it.State = user.DN, p.state(user)
	p.rep.created(it)
	if err := p.entryDone(key, u, user); err != nil {
		return err
	}
	p.password(u, user, true)
	return nil
}

// oldUser changes the user id, which is here already, to what the file
// has; byLogin: only the login says that it is the user of the file.
func (p *planner) oldUser(it Item, key, id, src, parent string, u userInput, byLogin bool) error {
	in := u.in
	in.UID = &u.uid
	p.cur = &in
	if p.o.Unit == "" {
		in.Parent = &parent
	}
	bind := src
	if byLogin && !p.o.Update {
		bind = ""
	}
	var user directory.User
	done, err := p.update(&it, func() (string, directory.Applied, error) {
		v, a, err := withRetry(p, KindUser, p.userOptional(&in), func() (directory.User, directory.Applied, error) {
			return p.tx.UpdateUser(id, in, bind)
		})
		user = v
		if slices.Contains(a.Fields, "disabled") || slices.Contains(a.Fields, "expires") {
			it.State = p.state(v)
		}
		return v.DN, a, err
	})
	if err != nil {
		return err
	}
	if !done {
		p.skipped[key] = true
		return nil
	}
	if p.differs(KindUser, u.uid) {
		p.byDN[key], p.uidIDs[u.uid] = id, id
		return nil
	}
	if err := p.entryDone(key, u, user); err != nil {
		return err
	}
	if byLogin {
		p.sameLogin(it, src, u, user)
		return nil
	}
	p.linkedPassword(it, u, user)
	return nil
}

// linkedPassword settles the hash the file has for an account that was
// linked to its entry before. Whoever wrote the file could sign in as that
// person with it: only Options.Update moves it, and the report names the
// account either way.
func (p *planner) linkedPassword(it Item, u userInput, user directory.User) {
	it.DN, it.Fields, it.State, it.Reason = user.DN, nil, "", ReasonPasswordMoved
	if !p.o.Update && u.hash != "" && !p.keeps(user, u.hash) {
		it.Reason = ReasonPasswordLeft
		p.rep.Matched = append(p.rep.Matched, it)
		return
	}
	moved := p.rep.Passwords.Moved
	p.password(u, user, false)
	if p.rep.Passwords.Moved > moved {
		p.rep.Matched = append(p.rep.Matched, it)
	}
}

// state names the state of a user.
func (p *planner) state(u directory.User) string {
	switch {
	case u.Disabled:
		return StateDisabled
	case u.Expires != nil && !p.tx.Now().Before(*u.Expires):
		return StateExpired
	}
	return StateActive
}

// sameLogin settles an account that was here before and that the file
// names by the login alone. The login does not tell that they are one
// person: without Options.Update the account is neither linked to the entry
// nor given its password. The report names it when that matters.
func (p *planner) sameLogin(it Item, src string, u userInput, user directory.User) {
	it.DN, it.Fields, it.State, it.Reason = user.DN, nil, "", ReasonLinked
	if !p.o.Update {
		it.Reason = ReasonSameLogin
		withheld := u.hash != "" && !p.keeps(user, u.hash)
		if !withheld {
			p.password(u, user, false)
		}
		if src != "" || withheld {
			p.rep.Matched = append(p.rep.Matched, it)
		}
		return
	}
	moved := p.rep.Passwords.Moved
	p.password(u, user, false)
	if src != "" || p.rep.Passwords.Moved > moved {
		p.rep.Matched = append(p.rep.Matched, it)
	}
}

// differs reports whether the last item skipped is the entry name, left
// as it is here because it differs.
func (p *planner) differs(kind, name string) bool {
	n := len(p.rep.Skipped)
	return n > 0 && p.rep.Skipped[n-1].Reason == ReasonDiffers && p.rep.Skipped[n-1].Kind == kind && p.rep.Skipped[n-1].Name == name
}

// parentOf is the unit a user or group of the file goes into.
func (p *planner) parentOf(r *Record, unit, def string) (string, bool, error) {
	switch {
	case p.o.Unit != "":
		return p.o.Unit, true, nil
	case p.csv && strings.TrimSpace(unit) != "":
		var path []string
		for _, s := range strings.Split(unit, "/") {
			if s = strings.TrimSpace(s); s != "" {
				path = append(path, s)
			}
		}
		return p.ensureUnit(path)
	case p.csv:
		return def, true, nil
	}
	return p.ensureUnit(p.treePath(r.DN, false))
}

// matchUser finds the user here that a user of the file is: by its
// source identifier, else by the login (byLogin). A login here bound to
// another source is another person.
func (p *planner) matchUser(src, uid string) (id string, byLogin bool, reason string) {
	if f, ok := p.tx.BySource(src); ok {
		switch {
		case f.Kind != directory.KindUser:
			return "", false, ReasonKind
		case f.Deleted:
			return "", false, ReasonMarked
		}
		return f.ID, false, ""
	}
	u, ok := p.tx.UserByUID(uid)
	if !ok {
		return "", false, ""
	}
	switch {
	case u.Deleted != nil:
		return "", false, ReasonMarked
	case src != "" && p.tx.SourceOf(u.ID) != "" && p.tx.SourceOf(u.ID) != src:
		return "", false, ReasonExists
	}
	return u.ID, true, ""
}

// entryDone records a user that is here as the file has it: its DN for
// the members of groups and its groups of a table.
func (p *planner) entryDone(key string, u userInput, user directory.User) error {
	if key != "" {
		p.byDN[key] = user.ID
	}
	p.uidIDs[u.uid] = user.ID
	for _, g := range u.groups {
		k := strings.ToLower(g)
		if _, ok := p.tableUsers[k]; !ok {
			if len(p.tableGroups) >= maxUnits {
				return fmt.Errorf("%w: more than %d groups in the column «%s»", ErrTooMuch, maxUnits, ColGroups)
			}
			p.tableGroups = append(p.tableGroups, g)
		}
		p.tableUsers[k] = append(p.tableUsers[k], user.ID)
	}
	return nil
}

// own reports whether a user already has a password here.
func (p *planner) own(user directory.User) bool {
	if p.pw == nil || p.account == nil {
		return false
	}
	own, err := p.pw.HasOwn(p.account(user).Key)
	return err == nil && own
}

// keeps reports whether the hash of the file changes nothing for the user:
// there is an own password here, or an import kept the same hash before.
func (p *planner) keeps(user directory.User, hash string) bool {
	if p.own(user) {
		return true
	}
	if hash == "" || p.pw == nil || p.account == nil {
		return false
	}
	same, err := p.pw.HasImported(p.account(user).Key, hash)
	return err == nil && same
}

// password counts the hash of a user and keeps it for after the import.
// A user who already has an own password here, or the same hash of an import
// before, keeps it: the hash of the file, safe or not, is not moved. made
// tells a user the import creates.
func (p *planner) password(u userInput, user directory.User, made bool) {
	if p.keeps(user, u.hash) {
		p.rep.Passwords.Kept++
		return
	}
	if u.hash == "" {
		p.rep.Passwords.Without++
		return
	}
	schemeOf := vault.ImportedScheme
	if p.pw != nil {
		schemeOf = p.pw.ImportedScheme
	}
	scheme, err := schemeOf(u.hash)
	if err != nil {
		reason := ReasonUnknown
		switch {
		case errors.Is(err, vault.ErrWeakHash):
			reason = ReasonWeak
		case errors.Is(err, vault.ErrHashCost):
			reason = ReasonCost
		}
		p.rep.unsafe(scheme, reason, u.uid)
		return
	}
	if p.tx.CheckRole(user.ID) != nil {
		// The whole import is refused at its end.
		return
	}
	p.rep.Passwords.Moved++
	p.hashes = append(p.hashes, hashTask{user: user, value: u.hash, made: made})
}
