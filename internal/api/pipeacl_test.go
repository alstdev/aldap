package api

import "testing"

// TestStage38b_PipeAccess: the pipe lets in the system, the administrators
// and the account of the service the program runs as, never a person and
// never all services (SPEC §10.5, §42.10).
func TestStage38b_PipeAccess(t *testing.T) {
	t.Parallel()
	const (
		base    = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
		account = "S-1-5-80-2387347252-3645287876-2469496166-3824418187-3586569773"
	)
	for sid, want := range map[string]string{
		account:                base + "(A;;GA;;;" + account + ")",
		"S-1-5-80-0":           base,
		"S-1-5-18":             base,
		"S-1-5-21-1-2-3-1001":  base,
		"S-1-5-80-1-2-3-4-5-6": base,
		"":                     base,
	} {
		if got := pipeSDDL(sid); got != want {
			t.Errorf("%q: %s, want %s", sid, got, want)
		}
	}
}
