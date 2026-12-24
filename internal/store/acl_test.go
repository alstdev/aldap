package store

import (
	"strings"
	"testing"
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
