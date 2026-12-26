package api

import "testing"

// TestStage38f_NamesForAdminsOnly: who has a role and which names look like
// others is for the role admin and the scope admin only.
func TestStage38f_NamesForAdminsOnly(t *testing.T) {
	got := AlertsBelowAdmin([]Alert{{Cause: AlertNames, Reason: NamesNoRoleGroup}, {Cause: AlertDirectory}, {Cause: AlertNames, Reason: NamesLookAlike}})
	if len(got) != 1 || got[0].Cause != AlertDirectory {
		t.Errorf("below admin: %+v", got)
	}
}
