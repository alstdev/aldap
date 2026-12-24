package api

import "strings"

// This file: who may open the named pipe of the IPC channel on Windows
// (SPEC §10.5). It is text only, so its test runs everywhere.

// serviceSID is the start of the identifier of the account of a service,
// `NT SERVICE\<name>`; `NT SERVICE\ALL SERVICES` is S-1-5-80-0.
const serviceSID = "S-1-5-80-"

// pipeSDDL is the access control list of the pipe: SYSTEM, the built-in
// Administrators group and, when the program runs as a service under an
// account of its own, that account, without which it cannot open the pipe
// for the next client. "P" keeps out what the list would inherit. sid is
// the identifier of the account the program runs under.
func pipeSDDL(sid string) string {
	list := "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
	if rest, ok := strings.CutPrefix(sid, serviceSID); ok && strings.Count(rest, "-") == 4 {
		list += "(A;;GA;;;" + sid + ")"
	}
	return list
}
