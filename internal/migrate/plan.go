package migrate

import (
	"errors"
	"fmt"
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
}

// planner runs the records of a file through a Tx and fills the report.
type planner struct {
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
	hashes   []hashTask
	jobs     []*groupJob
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
func plan(tx *directory.Tx, recs []*Record, o Options, pw Vault, account func(directory.User) vault.Account) (*Report, []hashTask, error) {
	p := &planner{tx: tx, o: o, csv: o.Format == FormatCSV, rep: newReport(o.Format), pw: pw, account: account,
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
	slices.SortStableFunc(units, func(a, b *Record) int { return depth(a.DN) - depth(b.DN) })
	steps := []func([]*Record) error{p.importUnits, p.importUsers, p.importGroups, p.groupMembers, p.tableGroupMembers}
	lists := [][]*Record{units, users, groups, nil, nil}
	for i, step := range steps {
		if err := step(lists[i]); err != nil {
			return nil, nil, err
		}
	}
	p.rep.sort()
	return p.rep, p.hashes, nil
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
func (p *planner) ensureUnit(path []string) (string, bool) {
	parent := ""
	for i := range path {
		key := pathKey(path[:i+1])
		if p.unitFail[key] {
			return "", false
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
			return "", false
		}
		p.rep.created(Item{Kind: KindUnit, Name: strings.Join(path[:i+1], "/"), DN: ou.DN})
		p.units[key] = ou.ID
		parent = ou.ID
	}
	return parent, true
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
		path := p.treePath(r.DN, true)
		it := Item{Kind: KindUnit, Name: strings.Join(path, "/"), DN: r.DN, Line: r.Line}
		key := canon(r.DN)
		if len(path) == 0 {
			p.rep.Ignored++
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
		parent, ok := p.ensureUnit(path[:len(path)-1])
		if !ok {
			it.Reason = ReasonUnit
			p.rep.skip(it)
			p.skipped[key] = true
			p.unitFail[pathKey(path)] = true
			continue
		}
		name := path[len(path)-1]
		id := ""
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
			it.DN = ou.DN
			p.rep.created(it)
			p.units[pathKey(path)], p.byDN[key] = ou.ID, ou.ID
			continue
		}
		in := directory.OUInput{Parent: &parent}
		if cur, _ := p.tx.OU(id); !strings.EqualFold(cur.Name, name) {
			in.Name = &name
		}
		done, err := p.update(it, func() (string, directory.Applied, error) {
			ou, a, err := p.tx.UpdateOU(id, in, src)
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
func (p *planner) update(it Item, fn func() (string, directory.Applied, error)) (bool, error) {
	sp := p.tx.Savepoint()
	dn, a, err := fn()
	if err != nil {
		return false, p.skipErr(it, err)
	}
	switch {
	case !a.Changed():
		p.rep.unchanged(it.Kind)
	case !p.o.Update:
		p.tx.RollbackTo(sp)
		it.Reason, it.Fields = ReasonDiffers, a.Fields
		p.rep.skip(it)
	default:
		it.DN, it.Fields = dn, a.Fields
		p.rep.updated(it)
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
		parent, ok := p.parentOf(r, u.unit, defUnit)
		if !ok {
			skip(ReasonUnit, "")
			continue
		}
		id, reason := p.matchUser(src, u.uid)
		if reason != "" {
			skip(reason, "uid")
			continue
		}
		in := u.in
		in.UID = &u.uid
		p.cur = &in
		if id == "" {
			in.Parent = &parent
			user, _, err := withRetry(p, KindUser, p.userOptional(&in), func() (directory.User, directory.Applied, error) {
				return p.tx.CreateUser(in, src)
			})
			if err != nil {
				p.skipped[key] = true
				if err := p.skipErr(it, err); err != nil {
					return err
				}
				continue
			}
			it.DN = user.DN
			p.rep.created(it)
			p.entryDone(key, u, user)
			continue
		}
		if p.o.Unit == "" {
			in.Parent = &parent
		}
		var user directory.User
		done, err := p.update(it, func() (string, directory.Applied, error) {
			v, a, err := withRetry(p, KindUser, p.userOptional(&in), func() (directory.User, directory.Applied, error) {
				return p.tx.UpdateUser(id, in, src)
			})
			user = v
			return v.DN, a, err
		})
		if err != nil {
			return err
		}
		if !done {
			p.skipped[key] = true
			continue
		}
		if p.differs(KindUser, u.uid) {
			p.byDN[key], p.uidIDs[u.uid] = id, id
			continue
		}
		p.entryDone(key, u, user)
	}
	return nil
}

// differs reports whether the last item skipped is the entry name, left
// as it is here because it differs.
func (p *planner) differs(kind, name string) bool {
	n := len(p.rep.Skipped)
	return n > 0 && p.rep.Skipped[n-1].Reason == ReasonDiffers && p.rep.Skipped[n-1].Kind == kind && p.rep.Skipped[n-1].Name == name
}

// parentOf is the unit a user or group of the file goes into.
func (p *planner) parentOf(r *Record, unit, def string) (string, bool) {
	switch {
	case p.o.Unit != "":
		return p.o.Unit, true
	case p.csv && strings.TrimSpace(unit) != "":
		var path []string
		for _, s := range strings.Split(unit, "/") {
			if s = strings.TrimSpace(s); s != "" {
				path = append(path, s)
			}
		}
		return p.ensureUnit(path)
	case p.csv:
		return def, true
	}
	return p.ensureUnit(p.treePath(r.DN, false))
}

// matchUser finds the user here that a user of the file is: by its
// source identifier, else by the login. A login here bound to another
// source is another person.
func (p *planner) matchUser(src, uid string) (string, string) {
	if f, ok := p.tx.BySource(src); ok {
		switch {
		case f.Kind != directory.KindUser:
			return "", ReasonKind
		case f.Deleted:
			return "", ReasonMarked
		}
		return f.ID, ""
	}
	u, ok := p.tx.UserByUID(uid)
	if !ok {
		return "", ""
	}
	switch {
	case u.Deleted != nil:
		return "", ReasonMarked
	case src != "" && p.tx.SourceOf(u.ID) != "" && p.tx.SourceOf(u.ID) != src:
		return "", ReasonExists
	}
	return u.ID, ""
}

// entryDone records a user that is here as the file has it: its DN for
// the members of groups, its groups of a table and its password hash.
func (p *planner) entryDone(key string, u userInput, user directory.User) {
	if key != "" {
		p.byDN[key] = user.ID
	}
	p.uidIDs[u.uid] = user.ID
	for _, g := range u.groups {
		k := strings.ToLower(g)
		if _, ok := p.tableUsers[k]; !ok {
			p.tableGroups = append(p.tableGroups, g)
		}
		p.tableUsers[k] = append(p.tableUsers[k], user.ID)
	}
	p.password(u, user)
}

// password counts the hash of a user and keeps it for after the import.
// A user who already has an own password here keeps it: the hash of the
// file, safe or not, is not moved.
func (p *planner) password(u userInput, user directory.User) {
	if p.pw != nil && p.account != nil {
		if own, err := p.pw.HasOwn(p.account(user).Key); err == nil && own {
			p.rep.Passwords.Kept++
			return
		}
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
	p.hashes = append(p.hashes, hashTask{user: user, value: u.hash})
}
