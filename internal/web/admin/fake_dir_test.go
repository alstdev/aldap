package admin

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"aldap/internal/web/core"
)

// dirNow is the clock of the pages of the own directory in the tests:
// their mockups show 13 Dec.
var dirNow = time.Date(2026, 12, 13, 11, 10, 0, 0, time.UTC)

// Identifiers of the sample entries of the own directory.
const (
	ouGroups      = "ou-groups"
	ouPeople      = "ou-people"
	ouContractors = "ou-contractors"
	ouService     = "ou-service"
	ouStaff       = "ou-staff"
	idKoval       = "id-o.koval"
	idNew         = "id-new"
	testBaseDN    = "dc=example,dc=org"
)

// fakeDir is the own directory of the fake core: the data of the
// mockups of the directory.
type fakeDir struct {
	info    core.DirInfo
	ous     []core.DirOU
	entries map[string]core.DirEntries
	cards   map[string]core.DirUserCard
	groups  []core.DirGroup
	fields  []core.DirField
	// check is the answer of a check of a mass action.
	check core.DirBulkCheck
	// confirmUntil is until when a deletion needs no 2FA code.
	confirmUntil *time.Time
	// now is the clock of the fake core.
	now time.Time
	// The last inputs of the changes.
	ouIn    core.DirOUInput
	userIn  core.DirUserInput
	entryQ  core.DirEntryQuery
	bulkIDs []string
}

// standalone makes the fake core a core with the own directory.
func (f *fakeCore) standalone() {
	f.set(func(f *fakeCore) {
		f.mode = core.ModeStandalone
		f.dir = sampleDir()
		f.users = standaloneUsers()
	})
}

// standaloneUsers is the list of docs/ui/mockups/*/admin-users-standalone.html.
func standaloneUsers() core.UserPage {
	page := sampleUsers()
	byName := map[string]core.User{}
	for _, u := range page.Users {
		byName[u.Account] = u
	}
	koval := byName["o.koval"]
	koval.Locked, koval.LockedUntil, koval.LastFailure, koval.LastLogin = false, nil, nil, ptr(day(12, 10, 8, 55))
	lysenko := byName["m.bondar"]
	lysenko.Account, lysenko.Key, lysenko.UPN = "n.lysenko", "key-n.lysenko", "n.lysenko@example.org"
	lysenko.DN = "uid=n.lysenko,ou=contractors,ou=people," + testBaseDN
	page.Users = []core.User{byName["j.smith"], koval, lysenko, byName["s.lee"], byName["i.shevchenko"]}
	for i := range page.Users {
		u := &page.Users[i]
		u.ID = "id-" + u.Account
		u.DN = "uid=" + u.Account + ",ou=people," + testBaseDN
	}
	return page
}

func dirDay(month time.Month, d, h, m int) time.Time {
	return time.Date(2026, month, d, h, m, 0, 0, time.UTC)
}

func groupDN(cn string) string { return "cn=" + cn + ",ou=groups," + testBaseDN }

func groupRef(cn string) core.DirRef {
	return core.DirRef{ID: "g-" + cn, Kind: core.DirKindGroup, DN: groupDN(cn)}
}

// sampleDir is the directory of docs/ui/mockups/*/admin-directory*.html
// and admin-user-standalone*.html.
func sampleDir() *fakeDir {
	ou := func(id, name, parent, dn string, entries int) core.DirOU {
		return core.DirOU{ID: id, DN: dn, Name: name, Parent: parent, Version: 3, Entries: entries,
			Created: dirDay(1, 10, 9, 0), Modified: dirDay(3, 2, 9, 0)}
	}
	user := func(id, uid, title string, modified time.Time) core.DirEntry {
		return core.DirEntry{Kind: core.DirKindUser, ID: id, Name: uid, Title: title, Modified: modified}
	}
	kovalUntil := dirDay(12, 31, 23, 59).Add(59 * time.Second)
	people := []core.DirEntry{
		user("id-j.smith", "j.smith", "Jane Smith", dirDay(12, 13, 9, 12)),
		user(idKoval, "o.koval", "Olena Koval", dirDay(12, 12, 14, 2)),
		user("id-s.lee", "s.lee", "Sam Lee", dirDay(11, 14, 16, 0)),
		user("id-m.bondar", "m.bondar", "Maria Bondar", dirDay(12, 10, 10, 5)),
		user("id-p.ivanenko", "p.ivanenko", "Petro Ivanenko", dirDay(11, 30, 12, 0)),
		{Kind: core.DirKindGroup, ID: "g-team-leads", Name: "team-leads", Title: "Heads of teams", Modified: dirDay(12, 2, 15, 0)},
	}
	people[1].Expires = &kovalUntil
	people[2].Disabled = true
	people[4].Expires = ptr(dirDay(11, 30, 23, 59))
	nadiaUntil := time.Date(2027, 2, 28, 23, 59, 59, 0, time.UTC)
	contractors := []core.DirEntry{
		user("id-n.lysenko", "n.lysenko", "Nadia Lysenko", dirDay(12, 1, 10, 0)),
		user("id-t.melnyk", "t.melnyk", "Taras Melnyk", dirDay(11, 28, 10, 0)),
		user("id-d.holub", "d.holub", "Denys Holub", dirDay(11, 20, 10, 0)),
		user("id-a.bilyk", "a.bilyk", "Anna Bilyk", dirDay(11, 18, 10, 0)),
	}
	contractors[0].Expires = &nadiaUntil
	contractors[2].Disabled = true
	d := &fakeDir{now: dirNow,
		info: core.DirInfo{BaseDN: testBaseDN, GraceDays: 30, MassGuard: 20,
			Posix: core.DirPosix{Enabled: true, PrimaryGroup: "users", Home: "/home/{uid}", Shell: "/bin/bash"}},
		ous: []core.DirOU{
			ou(ouPeople, "people", "", "ou=people,"+testBaseDN, 186),
			ou(ouService, "service", "", "ou=service,"+testBaseDN, 3),
			ou(ouGroups, "groups", "", "ou=groups,"+testBaseDN, 14),
			ou(ouContractors, "contractors", ouPeople, "ou=contractors,ou=people,"+testBaseDN, 4),
		},
		entries: map[string]core.DirEntries{
			"":            {Items: []core.DirEntry{}, Counts: core.DirCounts{}},
			ouPeople:      {Items: people, Counts: core.DirCounts{All: 186, Users: 184, Groups: 2, Marked: 2}, Total: 186},
			ouContractors: {Items: contractors, Counts: core.DirCounts{All: 4, Users: 4}, Total: 4},
		},
		cards: map[string]core.DirUserCard{idKoval: sampleDirCard()},
		groups: []core.DirGroup{
			{ID: "g-accountants", DN: groupDN("accountants"), CN: "accountants", GIDNumber: 10010, Parent: ouGroups},
			{ID: "g-developers", DN: groupDN("developers"), CN: "developers", Description: "Software developers", GIDNumber: 10011, Parent: ouGroups},
			{ID: "g-staff", DN: groupDN("staff"), CN: "staff", GIDNumber: 10012, Parent: ouGroups},
			{ID: "g-team-leads", DN: "cn=team-leads,ou=people," + testBaseDN, CN: "team-leads", Description: "Heads of teams", GIDNumber: 10013, Parent: ouPeople},
			{ID: "g-vpn-users", DN: groupDN("vpn-users"), CN: "vpn-users", Description: "Remote access", GIDNumber: 10014, Parent: ouGroups},
		},
		fields: []core.DirField{
			{Name: "room", Kind: core.DirKindUser, Labels: core.DirLabels{EN: "Room", UK: "Кабінет"}, Type: core.FieldString, MaxLength: 16},
			{Name: "start", Kind: core.DirKindUser, Labels: core.DirLabels{EN: "Start date", UK: "Дата початку роботи"}, Type: core.FieldDate},
			{Name: "skills", Kind: core.DirKindUser, Labels: core.DirLabels{EN: "Skills", UK: "Навички"}, Type: core.FieldString, Multi: true},
			{Name: "mentor", Kind: core.DirKindUser, Labels: core.DirLabels{EN: "Mentor for newcomers", UK: "Наставник новачків"}, Type: core.FieldBoolean},
		},
		check: sampleBulk(),
	}
	return d
}

// ukData gives the sample entries the values of the Ukrainian mockups:
// values of the directory are not translated, the people who enter them
// write them in their language.
func (d *fakeDir) ukData() {
	notes := map[string]string{"g-developers": "Розробники програм", "g-vpn-users": "Віддалений доступ", "g-team-leads": "Керівники команд"}
	for i := range d.groups {
		if n, ok := notes[d.groups[i].ID]; ok {
			d.groups[i].Description = n
		}
	}
	for parent, list := range d.entries {
		for i := range list.Items {
			if n, ok := notes[list.Items[i].ID]; ok {
				list.Items[i].Title = n
			}
		}
		d.entries[parent] = list
	}
	c := d.cards[idKoval]
	c.Title = "Бухгалтер"
	d.cards[idKoval] = c
}

// sampleDirCard is the user of docs/ui/mockups/*/admin-user-standalone.html.
func sampleDirCard() core.DirUserCard {
	until := dirDay(12, 31, 23, 59).Add(59 * time.Second)
	u := core.DirUser{ID: idKoval, DN: "uid=o.koval,ou=people," + testBaseDN, UID: "o.koval", GivenName: "Olena", SN: "Koval",
		CN: "Olena Koval", Mail: "o.koval@example.org", TelephoneNumber: []string{"+1 555 0100"}, Mobile: []string{"+1 555 0101"},
		Title: "Accountant", DepartmentNumber: "Finance", O: "Example Org", EmployeeNumber: "1047", PreferredLanguage: "uk",
		Expires: &until, UIDNumber: 10042, HomeDirectory: "/data/koval",
		SSHKeys: []core.DirSSHKey{
			{Type: "ssh-ed25519", Comment: "olena@laptop", Fingerprint: "SHA256:Zk3uF0qL7c1m9yXo2bT4hVwR8sN6pDaE5gJiK0lMnQe", Added: ptr(dirDay(12, 2, 10, 15))},
			{Type: ssh.KeyAlgoSKECDSA256, Comment: "olena@yubikey", Fingerprint: "SHA256:p8Q2rT5vX1zB4nC7mK0jH3gF6dS9aL2wE5yU8iO1tRs", Added: ptr(dirDay(11, 14, 9, 0))},
		},
		SSHPublicKey: []string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyOne olena@laptop",
			ssh.KeyAlgoSKECDSA256 + " AAAAInNrLWVjZHNhExampleKeyTwo olena@yubikey"},
		Fields: map[string][]string{"room": {"214"}, "start": {"2023-03-01"}, "skills": {"Excel", "SAP"}, "mentor": {"FALSE"}},
		Parent: ouPeople, Groups: []core.DirRef{groupRef("developers"), groupRef("vpn-users")},
		Created: time.Date(2023, 3, 1, 8, 40, 0, 0, time.UTC), Modified: dirDay(12, 13, 9, 20), Version: 7,
		History: []core.DirChange{
			{At: dirDay(12, 13, 9, 20), By: "j.smith", Action: core.ChangeUpdate, Fields: []string{"title", "departmentNumber"}},
			{At: dirDay(12, 12, 14, 2), By: "j.smith", Action: core.ChangeUpdate, Fields: []string{"mail"}},
			{At: dirDay(12, 2, 10, 15), By: "o.koval", Action: core.ChangeUpdate, Fields: []string{"sshPublicKey"}},
			{At: time.Date(2023, 3, 1, 8, 40, 0, 0, time.UTC), By: "j.smith", Action: core.ChangeCreate, Fields: []string{}},
		},
	}
	acct := core.UserCard{User: core.User{Account: "o.koval", Key: "key-o.koval", DN: u.DN, UPN: u.Mail, Profiles: []string{"chat"},
		Access: core.AccessOK, Expires: &until, OwnPassword: true, PasswordSet: ptr(dirNow.Add(-92 * 24 * time.Hour)), ID: idKoval},
		Locks: []core.Lock{}, History: []core.Event{}}
	return core.DirUserCard{DirUser: u, Nested: []core.DirRef{groupRef("staff")}, PrimaryGID: 10000, Account: &acct}
}

// sampleBulk is the list of docs/ui/mockups/*/admin-bulk-confirm.html.
func sampleBulk() core.DirBulkCheck {
	names := []string{"Anna Bilyk", "Bohdan Chornyi", "Daria Fedorenko", "Denys Holub", "Halyna Hrytsenko", "Ihor Kravets",
		"Kateryna Lytvyn", "Lev Moroz", "Marta Oliinyk", "Mykola Pavlenko", "Oksana Rudenko", "Oleh Savchuk", "Pavlo Tkachenko",
		"Roman Usenko", "Sofia Vasylenko", "Stepan Yatsenko", "Tetiana Zaiets", "Vasyl Zhuk", "Viktoria Andriienko",
		"Yurii Babenko", "Zoryana Danylko"}
	out := core.DirBulkCheck{Action: core.BulkDelete, Confirm: "confirm-token-of-the-list", Unchanged: []core.DirBulkUser{}}
	for _, n := range names {
		first, last, _ := strings.Cut(n, " ")
		uid := strings.ToLower(first[:1] + "." + last)
		out.Users = append(out.Users, core.DirBulkUser{ID: "id-" + uid, UID: uid, Name: n,
			DN: "uid=" + uid + ",ou=people," + testBaseDN, Parent: ouPeople})
	}
	return out
}

// errDirNotFound is the answer of a call of the own directory outside
// standalone, and of an entry that does not exist.
var errDirNotFound = &core.Error{Status: http.StatusNotFound, Code: "not_found", Message: "no such call"}

// own checks that the core has the own directory.
func (f *fakeCore) own() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.mode != core.ModeStandalone || f.dir == nil {
		return errDirNotFound
	}
	return nil
}

// dirRead notes a reading call of the own directory.
func (f *fakeCore) dirRead(who core.Caller, call string) error {
	if err := f.read(who, call); err != nil {
		return err
	}
	return f.own()
}

// dirAct notes a change of the own directory.
func (f *fakeCore) dirAct(who core.Caller, call, role string, sensitive bool) error {
	if err := f.own(); err != nil {
		return err
	}
	return f.act(who, call, role, sensitive)
}

// confirm checks a deletion or a mass action as the core does: a code
// sent with it is checked; without one the last check must be within the
// confirmation window. The call is noted when it is made.
func (f *fakeCore) confirm(who core.Caller, call, role, code string) error {
	if err := f.dirAct(who, "check "+call, role, false); err != nil {
		return err
	}
	f.mu.Lock()
	switch {
	case code != "" && code != testCode:
		f.mu.Unlock()
		_ = f.note(who, "bad-code "+call)
		return coreError(http.StatusForbidden, "invalid_code")
	case code != "":
		until := f.dir.now.Add(5 * time.Minute)
		f.dir.confirmUntil = &until
	case f.dir.confirmUntil == nil || !f.dir.confirmUntil.After(f.dir.now):
		f.mu.Unlock()
		_ = f.note(who, "no-code "+call)
		return coreError(http.StatusForbidden, "code_required")
	}
	f.mu.Unlock()
	return f.note(who, call)
}

// confirmed makes a deletion need no 2FA code for the next seconds.
func (f *fakeCore) confirmed(left time.Duration) {
	f.set(func(f *fakeCore) {
		until := f.dir.now.Add(left)
		f.dir.confirmUntil = &until
	})
}

func (f *fakeCore) AdminDirInfo(_ context.Context, who core.Caller) (core.DirInfo, error) {
	if err := f.dirRead(who, "dir-info"); err != nil {
		return core.DirInfo{}, err
	}
	return f.dir.info, nil
}

func (f *fakeCore) AdminDirOUs(_ context.Context, who core.Caller) ([]core.DirOU, error) {
	if err := f.dirRead(who, "dir-ous"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.dir.ous), nil
}

func deref(s *string) string {
	if s == nil {
		return "-"
	}
	return *s
}

func (f *fakeCore) AdminDirOUCreate(_ context.Context, who core.Caller, in core.DirOUInput) (core.DirOU, error) {
	if err := f.dirAct(who, "ou-create "+deref(in.Name)+" | "+deref(in.Parent), core.RoleAdmin, true); err != nil {
		return core.DirOU{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dir.ouIn = in
	for _, o := range f.dir.ous {
		if o.Parent == *in.Parent && strings.EqualFold(o.Name, *in.Name) {
			return core.DirOU{}, &core.Error{Status: http.StatusConflict, Code: "exists", Field: "ou", Message: "exists"}
		}
	}
	o := core.DirOU{ID: "ou-" + *in.Name, Name: *in.Name, Parent: *in.Parent, DN: "ou=" + *in.Name + "," + testBaseDN, Version: 1}
	f.dir.ous = append(f.dir.ous, o)
	return o, nil
}

func (f *fakeCore) AdminDirOUUpdate(_ context.Context, who core.Caller, id string, in core.DirOUInput) (core.DirOU, error) {
	if err := f.dirAct(who, "ou-update "+id+" | "+deref(in.Name)+" | "+deref(in.Parent), core.RoleAdmin, true); err != nil {
		return core.DirOU{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dir.ouIn = in
	for i, o := range f.dir.ous {
		if o.ID != id {
			continue
		}
		if in.Version != nil && *in.Version != o.Version {
			return core.DirOU{}, &core.Error{Status: http.StatusConflict, Code: "changed", Message: "changed"}
		}
		f.dir.ous[i].Name, f.dir.ous[i].Parent = *in.Name, *in.Parent
		f.dir.ous[i].Version++
		return f.dir.ous[i], nil
	}
	return core.DirOU{}, errDirNotFound
}

func versionText(v *int64) string {
	if v == nil {
		return "-"
	}
	return fmt.Sprint(*v)
}

func (f *fakeCore) AdminDirOUDelete(_ context.Context, who core.Caller, id string, version *int64, code string) error {
	return f.confirm(who, "ou-delete "+id+" v"+versionText(version), core.RoleAdmin, code)
}

func (f *fakeCore) AdminDirEntries(_ context.Context, who core.Caller, q core.DirEntryQuery) (core.DirEntries, error) {
	if err := f.dirRead(who, "dir-entries "+q.Parent+" "+q.Show); err != nil {
		return core.DirEntries{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dir.entryQ = q
	out, ok := f.dir.entries[q.Parent]
	if !ok {
		out = core.DirEntries{Items: []core.DirEntry{}}
	}
	out.Page, out.PerPage = q.Page, q.PerPage
	return out, nil
}

func (f *fakeCore) AdminDirUser(_ context.Context, who core.Caller, id string) (core.DirUserCard, error) {
	if err := f.dirRead(who, "dir-user "+id); err != nil {
		return core.DirUserCard{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.dir.cards[id]
	if !ok {
		return core.DirUserCard{}, errDirNotFound
	}
	return c, nil
}

func (f *fakeCore) AdminDirUserCreate(_ context.Context, who core.Caller, in core.DirUserInput) (core.DirUser, error) {
	if err := f.dirAct(who, "dir-user-create "+deref(in.UID), core.RoleOperator, true); err != nil {
		return core.DirUser{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dir.userIn = in
	for _, c := range f.dir.cards {
		if c.UID == deref(in.UID) {
			return core.DirUser{}, &core.Error{Status: http.StatusConflict, Code: "exists", Field: "uid", Message: "exists"}
		}
	}
	return core.DirUser{ID: idNew, UID: deref(in.UID)}, nil
}

func (f *fakeCore) AdminDirUserUpdate(_ context.Context, who core.Caller, id string, in core.DirUserInput) (core.DirUser, error) {
	if err := f.dirAct(who, "dir-user-update "+id+" v"+versionText(in.Version), core.RoleOperator, true); err != nil {
		return core.DirUser{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dir.userIn = in
	c, ok := f.dir.cards[id]
	if !ok {
		return core.DirUser{}, errDirNotFound
	}
	if in.Version != nil && *in.Version != c.Version {
		return core.DirUser{}, &core.Error{Status: http.StatusConflict, Code: "changed", Message: "changed"}
	}
	c.Version++
	if in.SSHPublicKey != nil {
		c.SSHPublicKey = *in.SSHPublicKey
	}
	f.dir.cards[id] = c
	return c.DirUser, nil
}

func (f *fakeCore) AdminDirUserDelete(_ context.Context, who core.Caller, id string, version *int64, code string) (core.DirUser, error) {
	if err := f.confirm(who, "dir-user-delete "+id+" v"+versionText(version), core.RoleAdmin, code); err != nil {
		return core.DirUser{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.dir.cards[id]
	c.Deleted, c.Account = ptr(f.dir.now), nil
	f.dir.cards[id] = c
	return c.DirUser, nil
}

func (f *fakeCore) AdminDirUserRestore(_ context.Context, who core.Caller, id string) (core.DirUser, error) {
	if err := f.dirAct(who, "dir-user-restore "+id, core.RoleAdmin, true); err != nil {
		return core.DirUser{}, err
	}
	return core.DirUser{ID: id}, nil
}

func (f *fakeCore) AdminDirUserGroups(_ context.Context, who core.Caller, id, join, leave string) (core.DirUser, error) {
	if err := f.dirAct(who, "dir-user-groups "+id+" +"+join+" -"+leave, core.RoleOperator, true); err != nil {
		return core.DirUser{}, err
	}
	return core.DirUser{ID: id}, nil
}

func (f *fakeCore) AdminDirBulkCheck(_ context.Context, who core.Caller, action string, ids []string) (core.DirBulkCheck, error) {
	if err := f.dirAct(who, fmt.Sprintf("bulk-check %s %d", action, len(ids)), core.RoleOperator, false); err != nil {
		return core.DirBulkCheck{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dir.bulkIDs = ids
	out := f.dir.check
	out.Action = action
	return out, nil
}

func (f *fakeCore) AdminDirBulk(_ context.Context, who core.Caller, action string, ids []string, confirm, code string) (core.DirBulkResult, error) {
	role := core.RoleOperator
	if action == core.BulkDelete {
		role = core.RoleAdmin
	}
	if err := f.confirm(who, fmt.Sprintf("bulk %s %d", action, len(ids)), role, code); err != nil {
		return core.DirBulkResult{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dir.bulkIDs = ids
	if confirm != f.dir.check.Confirm {
		check := f.dir.check
		check.Action = action
		return core.DirBulkResult{}, &core.Error{Status: http.StatusConflict, Code: "confirm", Message: "changed", Check: &check}
	}
	return core.DirBulkResult{Action: action}, nil
}

func (f *fakeCore) AdminDirGroups(_ context.Context, who core.Caller, q, name string) ([]core.DirGroup, error) {
	if err := f.dirRead(who, "dir-groups "+q+" "+name); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []core.DirGroup
	for _, g := range f.dir.groups {
		if (name == "" || g.CN == name) && strings.Contains(g.CN, q) {
			out = append(out, g)
		}
	}
	return out, nil
}

func (f *fakeCore) AdminDirFields(_ context.Context, who core.Caller, kind string) ([]core.DirField, error) {
	if err := f.dirRead(who, "dir-fields "+kind); err != nil {
		return nil, err
	}
	return slices.Clone(f.dir.fields), nil
}
