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
	groups  []core.DirGroupItem
	// groupCounts and groupTotal are the numbers of the list of groups.
	groupCounts core.DirGroupCounts
	groupTotal  int
	// groupCards are the pages of groups by entryUUID.
	groupCards map[string]core.DirGroupCard
	fields     []core.DirField
	// confirmType is the number of values a new type of a field checks.
	confirmType int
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
	groupIn core.DirGroupInput
	// groupErr is the refusal of the next change of a group.
	groupErr *core.Error
	fieldIn  core.DirFieldInput
	// changes is the log of values of every user, the newest first.
	changes core.CardChanges
}

// standalone makes the fake core a core with the own directory.
func (f *fakeCore) standalone() {
	f.set(func(f *fakeCore) {
		f.mode = core.ModeStandalone
		f.dir = sampleDir()
		f.imp = sampleImport()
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
	lysenko.Fields = []core.UserField{{Name: "displayName", Values: []string{"Nadia Lysenko"}}, {Name: "mail", Values: []string{"n.lysenko@example.org"}}}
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

func groupItem(cn, descr, parent string, gid int64, users, groups int) core.DirGroupItem {
	dn := groupDN(cn)
	if parent == ouPeople {
		dn = "cn=" + cn + ",ou=people," + testBaseDN
	}
	return core.DirGroupItem{ID: "g-" + cn, DN: dn, CN: cn, Description: descr, GIDNumber: gid, Parent: parent,
		Modified: dirDay(12, 3, 16, 30), Users: users, Groups: groups}
}

// mockupFields are the fields of docs/ui/mockups/*/admin-fields.html.
func mockupFields() []core.DirField {
	deleted := dirDay(12, 2, 10, 0)
	return []core.DirField{
		{Name: "badgeNumber", Kind: core.DirKindUser, Labels: core.DirLabels{EN: "Badge number", UK: "Номер перепустки"}, Type: core.FieldString,
			Required: true, Unique: true, Personal: true, Entries: 1248, Version: 2},
		{Name: "mentor", Kind: core.DirKindUser, Labels: core.DirLabels{EN: "Mentor for newcomers", UK: "Наставник новачків"}, Type: core.FieldBoolean,
			Personal: true, SelfService: true, Entries: 31, Version: 1},
		{Name: "room", Kind: core.DirKindUser, Labels: core.DirLabels{EN: "Room", UK: "Кабінет"}, Type: core.FieldString,
			Personal: true, SelfService: true, Entries: 412, Version: 3},
		{Name: "skills", Kind: core.DirKindUser, Labels: core.DirLabels{EN: "Skills", UK: "Навички"}, Type: core.FieldString,
			Multi: true, Personal: true, SelfService: true, Entries: 96, Version: 1},
		{Name: "startDate", Kind: core.DirKindUser, Labels: core.DirLabels{EN: "Start date", UK: "Дата початку роботи"}, Type: core.FieldDate,
			Personal: true, Entries: 1180, Version: 1},
		{Name: "shirtSize", Kind: core.DirKindUser, Labels: core.DirLabels{EN: "Shirt size", UK: "Розмір одягу"}, Type: core.FieldString,
			Personal: true, Entries: 57, Deleted: &deleted, Version: 2},
		{Name: "costCentre", Kind: core.DirKindGroup, Labels: core.DirLabels{EN: "Cost center", UK: "Центр витрат"}, Type: core.FieldString,
			Required: true, Entries: 16, Version: 1},
	}
}

// sampleGroup is the group of docs/ui/mockups/*/admin-group.html.
func sampleGroup() core.DirGroupCard {
	member := func(uid, name string) core.DirMember {
		return core.DirMember{Kind: core.DirKindUser, ID: "id-" + uid, Name: uid, Title: name}
	}
	return core.DirGroupCard{ID: "g-developers", DN: groupDN("developers"), CN: "developers", Description: "Software developers",
		GIDNumber: 10003, Fields: map[string][]string{"costCentre": {"CC-042"}}, Parent: ouGroups,
		Created: time.Date(2023, 3, 1, 8, 0, 0, 0, time.UTC), Modified: dirDay(12, 12, 14, 2), Version: 9,
		History: []core.DirChange{
			{At: dirDay(12, 12, 14, 2), By: "j.smith", Action: core.ChangeUpdate, Fields: []string{"member"}},
			{At: dirDay(12, 3, 16, 30), By: "j.smith", Action: core.ChangeUpdate, Fields: []string{"description"}},
			{At: time.Date(2023, 3, 1, 8, 0, 0, 0, time.UTC), By: "j.smith", Action: core.ChangeCreate, Fields: []string{}},
		},
		MemberOf: []core.DirGroupBrief{{ID: "g-staff", CN: "staff", Description: "Everyone on the staff"}},
		Members: []core.DirMember{member("j.smith", "Jane Smith"), member("m.bondar", "Maria Bondar"), member("o.koval", "Olena Koval"),
			member("t.melnyk", "Taras Melnyk"), {Kind: core.DirKindGroup, ID: "g-team-leads", Name: "team-leads", Title: "Heads of teams"}},
		Users: 12, Groups: 1, NestedUsers: 17, Page: 1, PerPage: 5}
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
		groups: []core.DirGroupItem{
			groupItem("accountants", "Finance team", ouGroups, 10005, 6, 0),
			groupItem("developers", "Software developers", ouGroups, 10003, 12, 1),
			groupItem("staff", "Everyone on the staff", ouGroups, 10002, 0, 3),
			groupItem("team-leads", "Heads of teams", ouPeople, 10011, 5, 0),
			groupItem("users", "Every user", ouGroups, 10000, 1241, 0),
			groupItem("vpn-users", "Remote access", ouGroups, 10007, 48, 2),
		},
		groupCounts: core.DirGroupCounts{All: 16, Marked: 1}, groupTotal: 16,
		groupCards: map[string]core.DirGroupCard{"g-developers": sampleGroup()},
		fields: []core.DirField{
			{Name: "room", Kind: core.DirKindUser, Labels: core.DirLabels{EN: "Room", UK: "Кабінет"}, Type: core.FieldString, MaxLength: 16},
			{Name: "start", Kind: core.DirKindUser, Labels: core.DirLabels{EN: "Start date", UK: "Дата початку роботи"}, Type: core.FieldDate},
			{Name: "skills", Kind: core.DirKindUser, Labels: core.DirLabels{EN: "Skills", UK: "Навички"}, Type: core.FieldString, Multi: true},
			{Name: "mentor", Kind: core.DirKindUser, Labels: core.DirLabels{EN: "Mentor for newcomers", UK: "Наставник новачків"}, Type: core.FieldBoolean},
			{Name: "costCentre", Kind: core.DirKindGroup, Labels: core.DirLabels{EN: "Cost center", UK: "Центр витрат"}, Type: core.FieldString, Required: true, Entries: 16},
		},
		confirmType: 412,
		check:       sampleBulk(),
	}
	return d
}

// ukData gives the sample entries the values of the Ukrainian mockups:
// values of the directory are not translated, the people who enter them
// write them in their language.
func (d *fakeDir) ukData() {
	notes := map[string]string{"g-developers": "Розробники програм", "g-vpn-users": "Віддалений доступ", "g-team-leads": "Керівники команд",
		"g-accountants": "Фінансова команда", "g-staff": "Усі працівники", "g-users": "Усі користувачі"}
	for i := range d.groups {
		if n, ok := notes[d.groups[i].ID]; ok {
			d.groups[i].Description = n
		}
	}
	for id, g := range d.groupCards {
		g.Description = notes[g.ID]
		for i := range g.MemberOf {
			g.MemberOf[i].Description = notes[g.MemberOf[i].ID]
		}
		for i := range g.Members {
			if n, ok := notes[g.Members[i].ID]; ok {
				g.Members[i].Title = n
			}
		}
		d.groupCards[id] = g
	}
	for id, c := range d.cards {
		for i := range c.GroupInfo {
			if n, ok := notes[c.GroupInfo[i].ID]; ok {
				c.GroupInfo[i].Description = n
			}
		}
		d.cards[id] = c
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
		Title: "Accountant", DepartmentNumber: "Finance", O: "Example Org", EmployeeNumber: "1047", PreferredLanguage: "uk", DateOfBirth: "1990-04-12",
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
	info := []core.DirGroupBrief{{ID: "g-developers", CN: "developers", Description: "Software developers"},
		{ID: "g-vpn-users", CN: "vpn-users", Description: "Remote access"}}
	return core.DirUserCard{DirUser: u, Nested: []core.DirRef{groupRef("staff")}, GroupInfo: info, PrimaryGID: 10000, Account: &acct}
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
	if c.Account != nil {
		acct := shownTo(f.role, *c.Account)
		c.Account = &acct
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
	if in.DateOfBirth != nil && *in.DateOfBirth != "" {
		if d, err := time.Parse(time.DateOnly, *in.DateOfBirth); err != nil || d.After(dirNow) {
			return core.DirUser{}, &core.Error{Status: http.StatusBadRequest, Code: "invalid", Field: "dateOfBirth", Message: "invalid"}
		}
	}
	for _, c := range f.dir.cards {
		if c.UID == deref(in.UID) {
			return core.DirUser{}, &core.Error{Status: http.StatusConflict, Code: "exists", Field: "uid", Message: "exists"}
		}
	}
	if in.UIDNumber != nil && *in.UIDNumber < 10000 && f.role != core.RoleAdmin {
		return core.DirUser{}, &core.Error{Status: http.StatusBadRequest, Code: codeLowNumber, Field: "uidNumber", Message: "low"}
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

func (f *fakeCore) AdminDirGroups(_ context.Context, who core.Caller, q core.DirGroupQuery) (core.DirGroups, error) {
	if err := f.dirRead(who, fmt.Sprintf("dir-groups %q %q %s %d", q.Q, q.Name, q.Show, q.Page)); err != nil {
		return core.DirGroups{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := core.DirGroups{Items: []core.DirGroupItem{}, Counts: f.dir.groupCounts, Total: f.dir.groupTotal, Page: max(q.Page, 1), PerPage: 6}
	for _, g := range f.dir.groups {
		if (q.Name == "" || g.CN == q.Name) && strings.Contains(g.CN, q.Q) && (g.Deleted != nil) == (q.Show == core.GroupsMarked) {
			out.Items = append(out.Items, g)
		}
	}
	if q.Name != "" || q.Q != "" || q.Show == core.GroupsMarked {
		out.Total = len(out.Items)
	}
	return out, nil
}

func (f *fakeCore) AdminDirGroup(_ context.Context, who core.Caller, id string, page int) (core.DirGroupCard, error) {
	if err := f.dirRead(who, fmt.Sprintf("dir-group %s %d", id, page)); err != nil {
		return core.DirGroupCard{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	g, ok := f.dir.groupCards[id]
	if !ok {
		return core.DirGroupCard{}, errDirNotFound
	}
	g.Page = max(page, 1)
	return g, nil
}

func (f *fakeCore) AdminDirGroupCreate(_ context.Context, who core.Caller, in core.DirGroupInput) (core.DirGroup, error) {
	if err := f.dirAct(who, "group-create "+deref(in.CN)+" | "+deref(in.Parent), core.RoleAdmin, true); err != nil {
		return core.DirGroup{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dir.groupIn = in
	for _, g := range f.dir.groups {
		if strings.EqualFold(g.CN, *in.CN) {
			return core.DirGroup{}, &core.Error{Status: http.StatusConflict, Code: "exists", Field: "cn", Message: "exists"}
		}
	}
	return core.DirGroup{ID: "g-" + *in.CN, CN: *in.CN, Version: 1}, nil
}

func (f *fakeCore) AdminDirGroupUpdate(_ context.Context, who core.Caller, id string, in core.DirGroupInput) (core.DirGroup, error) {
	if err := f.dirAct(who, "group-update "+id+" | "+deref(in.CN)+" | "+deref(in.Parent), core.RoleAdmin, true); err != nil {
		return core.DirGroup{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dir.groupIn = in
	if f.dir.groupErr != nil {
		return core.DirGroup{}, f.dir.groupErr
	}
	if g, ok := f.dir.groupCards[id]; ok && in.Version != nil && *in.Version != g.Version {
		return core.DirGroup{}, &core.Error{Status: http.StatusConflict, Code: "changed", Message: "changed"}
	}
	return core.DirGroup{ID: id}, nil
}

func (f *fakeCore) AdminDirGroupMembers(_ context.Context, who core.Caller, id, add, remove string) (core.DirGroup, error) {
	if err := f.dirAct(who, "group-members "+id+" +"+add+" -"+remove, core.RoleOperator, true); err != nil {
		return core.DirGroup{}, err
	}
	if add == "nobody" {
		return core.DirGroup{}, &core.Error{Status: http.StatusBadRequest, Code: "unknown", Field: "member", Message: "no such member"}
	}
	return core.DirGroup{ID: id}, nil
}

func (f *fakeCore) AdminDirGroupDelete(_ context.Context, who core.Caller, id string, _ *int64, code string) (core.DirGroup, error) {
	if err := f.confirm(who, "group-delete "+id, core.RoleAdmin, code); err != nil {
		return core.DirGroup{}, err
	}
	return core.DirGroup{ID: id}, nil
}

func (f *fakeCore) AdminDirGroupRestore(_ context.Context, who core.Caller, id string) (core.DirGroup, error) {
	if err := f.dirAct(who, "group-restore "+id, core.RoleAdmin, true); err != nil {
		return core.DirGroup{}, err
	}
	return core.DirGroup{ID: id}, nil
}

func (f *fakeCore) AdminDirFields(_ context.Context, who core.Caller, kind string) ([]core.DirField, error) {
	if err := f.dirRead(who, "dir-fields "+kind); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []core.DirField{}
	for _, d := range f.dir.fields {
		if d.Kind == kind {
			out = append(out, d)
		}
	}
	return out, nil
}

func (f *fakeCore) AdminDirField(_ context.Context, who core.Caller, name string) (core.DirField, error) {
	if err := f.dirRead(who, "dir-field "+name); err != nil {
		return core.DirField{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, d := range f.dir.fields {
		if d.Name == name {
			return d, nil
		}
	}
	return core.DirField{}, errDirNotFound
}

func (f *fakeCore) AdminDirFieldCreate(_ context.Context, who core.Caller, in core.DirFieldInput) (core.DirField, error) {
	if err := f.dirAct(who, "field-create "+deref(in.Name)+" | "+deref(in.Kind), core.RoleAdmin, true); err != nil {
		return core.DirField{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dir.fieldIn = in
	for _, d := range f.dir.fields {
		if strings.EqualFold(d.Name, *in.Name) {
			return core.DirField{}, &core.Error{Status: http.StatusConflict, Code: "exists", Field: "name", Message: "another field has this name"}
		}
	}
	return core.DirField{Name: *in.Name}, nil
}

func (f *fakeCore) AdminDirFieldUpdate(_ context.Context, who core.Caller, name string, in core.DirFieldInput) (core.DirField, error) {
	if err := f.dirAct(who, fmt.Sprintf("field-update %s | %s | %v", name, deref(in.Type), in.Confirm != nil), core.RoleAdmin, true); err != nil {
		return core.DirField{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dir.fieldIn = in
	for _, d := range f.dir.fields {
		switch {
		case d.Name != name:
		case in.Version != nil && *in.Version != d.Version:
			return core.DirField{}, &core.Error{Status: http.StatusConflict, Code: "changed", Message: "changed"}
		case in.Required != nil && *in.Required && !d.Required && d.Entries < 1000:
			n := 3
			return core.DirField{}, &core.Error{Status: http.StatusConflict, Code: "conflict", Field: "required", Count: &n, Message: "3 entries have no value"}
		case in.Type != nil && *in.Type != d.Type && (in.Confirm == nil || *in.Confirm != f.dir.confirmType):
			n := f.dir.confirmType
			return core.DirField{}, &core.Error{Status: http.StatusConflict, Code: "confirm", Count: &n, Message: "confirm"}
		}
	}
	return core.DirField{Name: name}, nil
}

func (f *fakeCore) AdminDirFieldDelete(_ context.Context, who core.Caller, name string, confirm *int, code string) (core.DirField, error) {
	n := -1
	if confirm != nil {
		n = *confirm
	}
	if err := f.confirm(who, fmt.Sprintf("field-delete %s %d", name, n), core.RoleAdmin, code); err != nil {
		return core.DirField{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, d := range f.dir.fields {
		if d.Name == name && d.Entries > 0 && n != d.Entries {
			c := d.Entries
			return core.DirField{}, &core.Error{Status: http.StatusConflict, Code: "confirm", Count: &c, Message: "confirm"}
		}
	}
	return core.DirField{Name: name}, nil
}

func (f *fakeCore) AdminDirFieldRestore(_ context.Context, who core.Caller, name string) (core.DirField, error) {
	if err := f.dirAct(who, "field-restore "+name, core.RoleAdmin, true); err != nil {
		return core.DirField{}, err
	}
	if name == "badgeNumber" {
		n := 2
		return core.DirField{}, &core.Error{Status: http.StatusConflict, Code: "conflict", Field: "required", Count: &n, Message: "2 entries have no value"}
	}
	return core.DirField{Name: name}, nil
}

// AdminDirUserChanges answers the log of values of a user: the records
// of dir.changes, a page at a time.
func (f *fakeCore) AdminDirUserChanges(_ context.Context, who core.Caller, id, before string, limit int) (core.CardChanges, error) {
	if err := f.dirRead(who, "dir-user-changes "+id+" "+before); err != nil {
		return core.CardChanges{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.dir.cards[id]
	switch {
	case f.role != core.RoleAdmin:
		return core.CardChanges{}, &core.Error{Status: http.StatusForbidden, Code: "forbidden", Message: "role"}
	case !ok:
		return core.CardChanges{}, errDirNotFound
	}
	out := core.CardChanges{Days: f.dir.changes.Days, UID: c.UID}
	for _, e := range f.dir.changes.Entries {
		if before == "" || e.ID < before {
			out.Entries = append(out.Entries, e)
		}
	}
	if len(out.Entries) > limit {
		out.Entries, out.More = out.Entries[:limit], true
	}
	return out, nil
}
