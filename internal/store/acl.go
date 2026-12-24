package store

import (
	"fmt"
	"strings"
)

// This file: who may reach the store on Windows, where files have an
// access control list instead of a mode (SPEC §16.1, §42.10). The check
// reads the text form of the list (SDDL), so its tests run everywhere.

// privateSDDL is the access control list of a directory Insigno creates on
// Windows: the system and the administrators, nobody inherited from the
// parent; the files in it inherit the same.
const privateSDDL = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// serviceSID is the start of the identifiers of service accounts,
// `NT SERVICE\<name>`; serviceSIDParts is the number of numbers after it.
// `NT SERVICE\ALL SERVICES` has one number and is not an account.
const (
	serviceSID      = "S-1-5-80-"
	serviceSIDParts = 5
)

// checkSDDL refuses an access control list that lets in anybody but the
// system, the administrators and the account of a service. It lets in
// nobody it does not understand.
func checkSDDL(sddl string) error {
	aces, err := daclEntries(sddl)
	if err != nil {
		return err
	}
	for _, ace := range aces {
		f := strings.SplitN(ace, ";", 7)
		if len(f) < 6 {
			return fmt.Errorf("the entry (%s) of the access control list cannot be read", ace)
		}
		switch f[0] {
		case "D", "OD", "XD":
			continue // an entry that denies
		}
		if !trustedSID(f[5]) {
			return fmt.Errorf("the access control list lets in %s; only SYSTEM, Administrators and the account of the service may have access", f[5])
		}
	}
	return nil
}

// daclEntries returns the entries of the discretionary list of sddl
// without their brackets. A descriptor without the list lets in everybody
// and is an error.
func daclEntries(sddl string) ([]string, error) {
	at := daclStart(sddl)
	if at < 0 {
		return nil, fmt.Errorf("there is no access control list: everybody has access")
	}
	var out []string
	depth, start := 0, 0
	for i := at; i < len(sddl); i++ {
		switch c := sddl[i]; {
		case c == '(':
			if depth == 0 {
				start = i + 1
			}
			depth++
		case c == ')':
			depth--
			if depth < 0 {
				return nil, fmt.Errorf("the access control list cannot be read")
			}
			if depth == 0 {
				out = append(out, sddl[start:i])
			}
		case depth == 0 && c == ':':
			// The next part of the descriptor, the audit list, has begun.
			return out, nil
		}
	}
	if depth != 0 {
		return nil, fmt.Errorf("the access control list cannot be read")
	}
	if strings.Contains(sddl[at:], "NO_ACCESS_CONTROL") {
		return nil, fmt.Errorf("the access control list is empty of rules: everybody has access")
	}
	return out, nil
}

// daclStart is the index after "D:" outside brackets; -1 without it.
func daclStart(sddl string) int {
	depth := 0
	for i := range len(sddl) {
		switch {
		case sddl[i] == '(':
			depth++
		case sddl[i] == ')':
			depth--
		case depth == 0 && strings.HasPrefix(sddl[i:], "D:"):
			return i + 2
		}
	}
	return -1
}

// trustedSID reports the system, the administrators, the creator of a file
// as a template for new files, and the account of one service.
func trustedSID(sid string) bool {
	switch sid {
	case "SY", "S-1-5-18", "BA", "S-1-5-32-544", "CO", "S-1-3-0":
		return true
	}
	rest, ok := strings.CutPrefix(sid, serviceSID)
	return ok && strings.Count(rest, "-") == serviceSIDParts-1
}
