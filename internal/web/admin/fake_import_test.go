package admin

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"aldap/internal/web/core"
)

// Names of the checks of the fake core.
const (
	testCheckID = "0123456789abcdef0123456789abcdef"
	newCheckID  = "fedcba9876543210fedcba9876543210"
	testConfirm = "confirm-1"
)

// importNow is the clock of the mockups of the Import page.
var importNow = time.Date(2026, 12, 13, 10, 41, 0, 0, time.UTC)

// fakeImport is the import of the fake core: the data of the mockups of
// the Import page.
type fakeImport struct {
	info core.ImportInfo
	// check is the check a check makes and the core keeps.
	check core.ImportCheck
	// kept reports that the core keeps check.
	kept bool
	// in is the last check asked for.
	in core.ImportInput
	// checkErr refuses the next check; runErr the next import.
	checkErr, runErr error
	// done is the answer of an import.
	done core.ImportCheck
	// ran counts the imports.
	ran int
	// configured is the last day of keeping passwords of the
	// configuration file.
	configured *time.Time
	// confirm refuses a day as a later one is refused.
	confirm bool
}

// sampleImport is the Import page of the mockups.
func sampleImport() *fakeImport {
	until := time.Date(2027, 1, 31, 18, 0, 0, 0, time.UTC)
	configured := time.Date(2027, 1, 15, 18, 0, 0, 0, time.UTC)
	expires := importNow.Add(15 * time.Minute)
	dn := func(rdn, ou string) string { return rdn + ",ou=" + ou + ",dc=old,dc=example,dc=org" }
	rep := &core.ImportReport{
		Format: core.ImportLDIF,
		Units:  core.ImportCounts{Create: 6, Unchanged: 2},
		Users:  core.ImportCounts{Create: 371, Update: 3, Unchanged: 9, Skip: 4},
		Groups: core.ImportCounts{Create: 21, Update: 1, Skip: 1},
		Skipped: []core.ImportItem{
			{Kind: core.ImportUser, Name: "o.koval", DN: dn("uid=o.koval", "sales"), Reason: "exists", Field: "uid", Value: "o.koval"},
			{Kind: core.ImportUser, Name: "a.bilyk2", DN: dn("uid=a.bilyk2", "finance"), Reason: "exists", Field: "mail", Value: "a.bilyk@example.org"},
			{Kind: core.ImportUser, Name: "scanner", DN: dn("uid=scanner", "devices"), Reason: "required", Field: "sn"},
			{Kind: core.ImportUser, Name: "Ivan Petrenko", DN: dn("uid=Ivan Petrenko", "people"), Reason: "invalid", Field: "uid", Value: "Ivan Petrenko"},
			{Kind: core.ImportGroup, Name: "it-staff", DN: dn("cn=it-staff", "groups"), Reason: "cycle"},
		},
		NotMoved: []core.ImportNotMoved{
			{Kind: core.ImportUser, Attr: "homePhone", Entries: 212, Reason: "no_field"},
			{Kind: core.ImportUser, Attr: "jpegPhoto", Entries: 40, Reason: "binary"},
		},
		State: &core.ImportState{Users: 387, Known: 387, Disabled: 12, Ends: 3},
		Passwords: core.ImportPasswords{Moved: 30, Without: 341, Unsafe: []core.ImportUnsafe{
			{Scheme: "{MD5}", Reason: "weak", Accounts: []string{"m.oliinyk"}},
			{Scheme: "{SHA}", Reason: "weak", Accounts: []string{"l.moroz"}},
			{Scheme: "{SMD5}", Reason: "weak", Accounts: []string{"r.usenko"}},
			{Scheme: "plain", Reason: "weak", Accounts: []string{"s.vasylenko"}},
		}},
		Updated: []core.ImportItem{
			{Kind: core.ImportUser, Name: "m.pavlenko", DN: dn("uid=m.pavlenko", "sales"), Fields: []string{"title", "telephoneNumber"}},
			{Kind: core.ImportUser, Name: "o.rudenko", DN: dn("uid=o.rudenko", "people"), Fields: []string{"mail"}},
			{Kind: core.ImportUser, Name: "o.savchuk", DN: dn("uid=o.savchuk", "finance"), Fields: []string{"departmentNumber"}},
			{Kind: core.ImportGroup, Name: "network-admins", DN: dn("cn=network-admins", "groups"), Fields: []string{"member"}, Added: []string{"n.melnyk"}},
		},
		Created: []core.ImportItem{
			{Kind: core.ImportUnit, Name: "sales", DN: "ou=sales," + testBaseDN},
			{Kind: core.ImportUser, Name: "n.melnyk", DN: "uid=n.melnyk,ou=sales," + testBaseDN, State: "active"},
		},
		Notes:   []core.ImportItem{},
		Matched: []core.ImportItem{{Kind: core.ImportUser, Name: "t.hrytsenko", DN: "uid=t.hrytsenko,ou=people," + testBaseDN, Reason: "linked"}},
		Roles: []core.ImportItem{{Kind: core.ImportUser, Name: "n.melnyk", DN: "uid=n.melnyk,ou=sales," + testBaseDN, Reason: "role_gained",
			Field: "cn=network-admins,ou=groups," + testBaseDN}},
	}
	return &fakeImport{
		info: core.ImportInfo{MaxBytes: 10 << 20, Source: &core.ImportSource{URL: "ldaps://dc1.corp.example.org", Kind: "ad",
			BaseDN: "dc=corp,dc=example,dc=org", UserFilter: "(&(objectCategory=person)(objectClass=user))", GroupFilter: "(objectClass=group)",
			KeepTree: true, CaptureUntil: &until, CaptureStored: true},
			Passwords: &core.MovedPasswords{Moved: 412, Own: 287, Without: 125, MustChange: 14}},
		configured: &configured,
		check: core.ImportCheck{ID: testCheckID, Name: "people.ldif", Format: core.ImportLDIF, Update: true, Checked: importNow,
			Confirm: testConfirm, Expires: &expires, Report: rep, Omitted: core.ImportOmitted{Created: 396}},
		done: core.ImportCheck{Format: core.ImportLDIF, Applied: true, Report: &core.ImportReport{
			Units: core.ImportCounts{Create: 6}, Users: core.ImportCounts{Create: 371, Update: 3, Skip: 4}, Groups: core.ImportCounts{Create: 21, Skip: 1}}},
	}
}

func (f *fakeCore) AdminImportInfo(_ context.Context, who core.Caller) (core.ImportInfo, error) {
	if err := f.dirRead(who, "import-info"); err != nil {
		return core.ImportInfo{}, err
	}
	if f.lower() {
		return core.ImportInfo{}, coreError(http.StatusForbidden, "forbidden")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.imp.info, nil
}

func (f *fakeCore) AdminImportCapture(_ context.Context, who core.Caller, until *time.Time) (core.ImportInfo, error) {
	call := "import-capture reset"
	if until != nil {
		call = "import-capture " + until.UTC().Format(time.RFC3339)
	}
	if err := f.dirAct(who, call, core.RoleAdmin, true); err != nil {
		return core.ImportInfo{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.imp.info.Source == nil {
		return core.ImportInfo{}, &core.Error{Status: http.StatusConflict, Code: "no_source", Message: "no directory server is set in [migration]"}
	}
	if f.imp.confirm {
		return core.ImportInfo{}, coreError(http.StatusConflict, core.CodeChangeRequired)
	}
	s := *f.imp.info.Source
	s.CaptureUntil, s.CaptureStored = until, until != nil
	if until == nil {
		s.CaptureUntil = f.imp.configured
	}
	f.imp.info.Source = &s
	return f.imp.info, nil
}

func (f *fakeCore) AdminImportCheck(_ context.Context, who core.Caller, in core.ImportInput) (core.ImportCheck, error) {
	if err := f.dirAct(who, fmt.Sprintf("import-check %s %q %t %q %d", in.Format, in.Unit, in.Update, in.Name, len(in.Data)), core.RoleAdmin, false); err != nil {
		return core.ImportCheck{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.imp.in = in
	if err := f.imp.checkErr; err != nil {
		f.imp.checkErr = nil
		return core.ImportCheck{}, err
	}
	f.imp.kept = true
	return f.imp.check, nil
}

func (f *fakeCore) AdminImportKept(_ context.Context, who core.Caller, id string) (core.ImportCheck, error) {
	if err := f.dirAct(who, "import-kept "+id, core.RoleAdmin, false); err != nil {
		return core.ImportCheck{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.imp.kept || id != f.imp.check.ID {
		return core.ImportCheck{}, &core.Error{Status: http.StatusConflict, Code: "expired", Message: "the check is no longer kept"}
	}
	return f.imp.check, nil
}

func (f *fakeCore) AdminImport(_ context.Context, who core.Caller, id, confirm, code string) (core.ImportCheck, error) {
	f.mu.Lock()
	kept := f.imp.kept && id == f.imp.check.ID
	f.mu.Unlock()
	if !kept {
		if err := f.dirAct(who, "import "+id, core.RoleAdmin, false); err != nil {
			return core.ImportCheck{}, err
		}
		return core.ImportCheck{}, &core.Error{Status: http.StatusConflict, Code: "expired", Message: "the check is no longer kept"}
	}
	if err := f.confirm(who, "import "+id, core.RoleAdmin, code); err != nil {
		return core.ImportCheck{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.imp.runErr; err != nil {
		f.imp.runErr = nil
		return core.ImportCheck{}, err
	}
	if confirm != f.imp.check.Confirm {
		check := f.imp.check
		check.ID, check.Confirm = newCheckID, "confirm-2"
		f.imp.check = check
		return core.ImportCheck{}, &core.Error{Status: http.StatusConflict, Code: "changed", Message: "changed", Import: &check}
	}
	f.imp.kept = false
	f.imp.ran++
	return f.imp.done, nil
}
