package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"aldap/internal/secret"
)

// TestStage38b_AccessList: on Windows the store lets in the system, the
// administrators and the account of a service, and refuses a list that
// lets in anybody else or that it cannot read (SPEC §42.10).
func TestStage38b_AccessList(t *testing.T) {
	t.Parallel()
	const account = "S-1-5-80-2387347252-3645287876-2469496166-3824418187-3586569773"
	for name, tc := range map[string]struct{ sddl, refused string }{
		"created":            {privateSDDL, ""},
		"owner_and_group":    {"O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", ""},
		"by_number":          {"D:P(A;;FA;;;S-1-5-18)(A;;FA;;;S-1-5-32-544)", ""},
		"service_account":    {"D:P(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;" + account + ")", ""},
		"creator_template":   {"D:AI(A;OICIIOID;FA;;;CO)(A;OICIID;FA;;;SY)", ""},
		"denies_users":       {"D:P(D;;FA;;;BU)(A;;FA;;;SY)", ""},
		"audit_list_after":   {"D:P(A;;FA;;;SY)S:AI(AU;SAFA;FA;;;WD)", ""},
		"nobody":             {"D:P", ""},
		"users_read":         {"D:AI(A;OICIID;FA;;;SY)(A;OICIID;0x1200a9;;;BU)", "BU"},
		"everyone":           {"D:(A;;FA;;;WD)", "WD"},
		"a_person":           {"D:P(A;;FA;;;SY)(A;;FR;;;S-1-5-21-1-2-3-1001)", "S-1-5-21-1-2-3-1001"},
		"all_services":       {"D:P(A;;FA;;;S-1-5-80-0)", "S-1-5-80-0"},
		"conditional":        {`D:P(XA;;FA;;;BU;(@User.Title == "x"))`, "BU"},
		"object":             {"D:P(OA;;FA;00000000-0000-0000-0000-000000000000;;AU)", "AU"},
		"no_list":            {"O:BAG:SY", "everybody"},
		"null_list":          {"D:NO_ACCESS_CONTROL", "everybody"},
		"empty":              {"", "everybody"},
		"broken_brackets":    {"D:P(A;;FA;;;SY", "cannot be read"},
		"broken_entry":       {"D:P(A;;FA)", "cannot be read"},
		"list_in_a_resource": {"O:BAS:(RA;;;;;WD;(\"D:\",TS,0,\"x\"))", "everybody"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := checkSDDL(tc.sddl)
			if tc.refused == "" && err != nil || tc.refused != "" && (err == nil || !strings.Contains(err.Error(), tc.refused)) {
				t.Errorf("%s: %v, want %q", tc.sddl, err, tc.refused)
			}
		})
	}
}

// TestStage38d_Owner (N45): on Windows a path is accepted only when the
// system, the administrators or the account of a service own it: an owner
// can always change the list. The refusal names the command that repairs it.
func TestStage38d_Owner(t *testing.T) {
	t.Parallel()
	const list = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	const path = `C:\ProgramData\ALDAP\store`
	for name, tc := range map[string]struct{ sddl, want string }{
		"administrators":  {"O:BAG:SY" + list, ""},
		"system":          {"O:SYG:SY" + list, ""},
		"by_number":       {"O:S-1-5-32-544G:S-1-5-18" + list, ""},
		"service_account": {"O:S-1-5-80-1-2-3-4-5G:SY" + list, ""},
		"without_a_group": {"O:BA" + list, ""},
		"a_person":        {"O:S-1-5-21-1-2-3-1001G:SY" + list, "belongs to S-1-5-21-1-2-3-1001;"},
		"users":           {"O:BUG:SY" + list, "belongs to BU;"},
		"everyone":        {"O:WDG:SY" + list, "belongs to WD;"},
		"creator":         {"O:COG:SY" + list, "belongs to CO;"},
		"creator_number":  {"O:S-1-3-0G:SY" + list, "belongs to S-1-3-0;"},
		"all_services":    {"O:S-1-5-80-0G:SY" + list, "belongs to S-1-5-80-0;"},
		"no_owner":        {list, "belongs to nobody known;"},
		"empty_owner":     {"O:G:SY" + list, "belongs to nobody known;"},
		"owner_alone":     {"O:BA", "everybody"},
		"a_wide_list":     {"O:BAG:SYD:(A;;FA;;;BU)", "lets in BU"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			err := checkDescriptor(path, tc.sddl)
			if tc.want == "" {
				if err != nil {
					t.Errorf("%s: %v", tc.sddl, err)
				}
				return
			}
			if !errors.Is(err, ErrPermissions) || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), `icacls "`+path+`" /`) {
				t.Errorf("%s: %v, want %q", tc.sddl, err, tc.want)
			}
			if owner := strings.Contains(err.Error(), "/setowner *S-1-5-32-544"); owner != strings.Contains(tc.want, "belongs") {
				t.Errorf("%s: the command: %v", tc.sddl, err)
			}
		})
	}
}

// TestStage38d_HalfFile (N46): where files have an access control list, a
// half of the key is read only from a file and a directory nobody else can
// reach; elsewhere its mode is a warning.
func TestStage38d_HalfFile(t *testing.T) {
	const private, open = "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", "O:BAG:SYD:AI(A;OICIID;FA;;;SY)(A;OICIID;0x1200a9;;;BU)"
	dir := t.TempDir()
	path := filepath.Join(dir, "half1")
	text, err := NewHalf()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, text, 0o600); err != nil {
		t.Fatal(err)
	}
	want, err := ParseHalf(text)
	if err != nil {
		t.Fatal(err)
	}
	orig := descriptorOf
	t.Cleanup(func() { descriptorOf = orig })
	for name, tc := range map[string]struct {
		lists  map[string]string
		refuse string
	}{
		"private":          {map[string]string{dir: private, path: private}, ""},
		"open_file":        {map[string]string{dir: private, path: open}, path + ": "},
		"open_directory":   {map[string]string{dir: open, path: private}, dir + ": "},
		"directory_of_one": {map[string]string{dir: strings.Replace(private, "O:BA", "O:S-1-5-21-1-2-3-1001", 1), path: private}, dir + ": "},
		"not_readable":     {map[string]string{dir: private}, "cannot be read"},
	} {
		descriptorOf = func(p string) (string, error) {
			if s := tc.lists[p]; s != "" {
				return s, nil
			}
			return "", os.ErrPermission
		}
		h, _, err := ReadHalf(secret.Resolver{}, path)
		if tc.refuse == "" {
			if err != nil || string(h) != string(want) {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if err == nil || h != nil || !strings.Contains(err.Error(), tc.refuse) {
			t.Errorf("%s: %v, want %q", name, err, tc.refuse)
		}
	}

	descriptorOf = nil
	if err := os.Chmod(path, 0o444); err != nil {
		t.Fatal(err)
	}
	if h, warns, err := ReadHalf(secret.Resolver{}, path); err != nil || string(h) != string(want) || len(warns) != 1 {
		t.Errorf("a file with a mode: %v, %v", warns, err)
	}
	if _, _, err := ReadHalf(secret.Resolver{}, ""); err == nil {
		t.Error("a half without a file")
	}
	if err := os.WriteFile(path+"x", []byte("not a half"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadHalf(secret.Resolver{}, path+"x"); err == nil || strings.Contains(err.Error(), "not a half") {
		t.Errorf("a file without a half: %v", err)
	}
}
