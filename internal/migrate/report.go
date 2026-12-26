package migrate

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
)

// Kinds of entries in a report.
const (
	KindUnit  = "ou"
	KindUser  = "user"
	KindGroup = "group"
)

// Reasons of a report: why an entry is skipped, why an attribute is not
// moved, why a password is not moved, and what a note says. The panel
// names each in words; Item.Message carries the English text of the
// directory where there is one.
const (
	// An entry is skipped.
	ReasonExists    = "exists"    // Field is used by another entry here
	ReasonInvalid   = "invalid"   // Field has a value the directory does not take
	ReasonRequired  = "required"  // Field is missing
	ReasonCycle     = "cycle"     // groups hold each other
	ReasonDiffers   = "differs"   // the entry is here, differs, and --update is not given
	ReasonMarked    = "marked"    // the entry here is marked for deletion
	ReasonDuplicate = "duplicate" // the file has Field twice
	ReasonComputer  = "computer"  // a computer account
	ReasonUnit      = "unit"      // the unit of the entry could not be made
	ReasonDepth     = "depth"     // the unit lies too deep
	ReasonKind      = "kind"      // the source identifier is of another kind of entry here
	ReasonInUse     = "in_use"    // the unit is the search base of a profile
	ReasonRefused   = "refused"   // another refusal of the directory, in Message
	// An attribute is not moved.
	ReasonNoField    = "no_field"    // the directory has no such field
	ReasonBinary     = "binary"      // pictures and certificates are not kept
	ReasonMoreValues = "more_values" // the field holds one value: the first is moved
	ReasonBadValue   = "bad_value"   // the value is not one the field takes
	ReasonLockout    = "lockout"     // a lock after wrong passwords: the account comes active
	// A password is not moved.
	ReasonWeak    = "weak"    // unsalted, MD5-based or plain
	ReasonUnknown = "unknown" // a scheme that is not imported
	ReasonCost    = "cost"    // costs above the limits
	// A note.
	ReasonMemberMissing = "member_missing" // a member is neither in the file nor here
	ReasonMemberSkipped = "member_skipped" // a member is skipped
	ReasonMembers       = "members"        // the members were refused, Message says why
	// An account that is already here has the login of a user of the file,
	// and nothing else tells that they are one person (Report.Matched).
	ReasonSameLogin = "same_login" // left as it is: Options.Update is not given
	ReasonLinked    = "linked"     // linked to the entry of the file, with its password when it had none
	// An account linked to the entry of the file before (Report.Matched)
	// has no own password here, and the file has a hash.
	ReasonPasswordLeft  = "password_left"  // the hash is not moved: Options.Update is not given
	ReasonPasswordMoved = "password_moved" // the account gets it
	// The change of who has a role of the console (Report.Roles).
	ReasonRoleGained = "role_gained"
	ReasonRoleLost   = "role_lost"
)

// States of an account (Item.State).
const (
	StateActive   = "active"
	StateDisabled = "disabled"
	StateExpired  = "expired"
)

// Counts are the numbers of entries of one kind.
type Counts struct {
	Create    int `json:"create"`
	Update    int `json:"update"`
	Unchanged int `json:"unchanged"`
	Skip      int `json:"skip"`
}

// Item is one entry of a report: Name is the login of a user, the name of
// a group or the path of a unit; DN is its DN in the file (skipped) or
// here (created, updated); Line is its line in the file. Value is the
// value the file gives Field when that value is taken, refused or given
// twice (bounded to MaxValue bytes). Added names the members a group gets;
// State is the state a user has after the import, when the user is new or
// the import changes it.
type Item struct {
	Kind    string   `json:"kind"`
	Name    string   `json:"name"`
	DN      string   `json:"dn,omitempty"`
	Line    int      `json:"line,omitempty"`
	Reason  string   `json:"reason,omitempty"`
	Field   string   `json:"field,omitempty"`
	Value   string   `json:"value,omitempty"`
	Message string   `json:"message,omitempty"`
	Fields  []string `json:"fields,omitempty"`
	Added   []string `json:"added,omitempty"`
	// AddedMore counts the names Added leaves out in the console.
	AddedMore int    `json:"added_more,omitempty"`
	State     string `json:"state,omitempty"`
}

// MaxValue bounds the value of a field a report repeats.
const MaxValue = 256

// valued reports a reason that names the value of its field.
func valued(reason string) bool {
	return reason == ReasonExists || reason == ReasonInvalid || reason == ReasonDuplicate
}

// NotMoved is an attribute of the file that is not moved, with the
// number of entries that have it.
type NotMoved struct {
	Kind    string `json:"kind"`
	Attr    string `json:"attr"`
	Entries int    `json:"entries"`
	Reason  string `json:"reason"`
}

// Unsafe lists the accounts whose password hash is not moved, by scheme.
type Unsafe struct {
	Scheme   string   `json:"scheme"`
	Reason   string   `json:"reason"`
	Accounts []string `json:"accounts"`
}

// Passwords counts the password hashes of the file: moved with their
// users, users who keep the own password they have here whatever the
// file has (kept), other users without a hash, and refused hashes. Stored and Failed count the
// hashes kept by an import that was applied.
type Passwords struct {
	Moved   int      `json:"moved"`
	Kept    int      `json:"kept"`
	Without int      `json:"without"`
	Unsafe  []Unsafe `json:"unsafe"`
	Stored  int      `json:"stored,omitempty"`
	Failed  int      `json:"failed,omitempty"`
}

// State counts what the source says of the access of its users: Users are
// the users read, Known those with an attribute that says whether they are
// disabled, Disabled those that are, and Ends those whose access has an end.
type State struct {
	Users    int `json:"users"`
	Known    int `json:"known"`
	Disabled int `json:"disabled"`
	Ends     int `json:"ends"`
}

// add counts one user; nil counts nothing.
func (s *State) add(known, disabled, ends bool) {
	if s == nil {
		return
	}
	s.Users++
	if known {
		s.Known++
	}
	if disabled {
		s.Disabled++
	}
	if ends {
		s.Ends++
	}
}

// Unread reports users none of whom the source calls disabled or not: it
// has no disabled account, or its state was not read.
func (s *State) Unread() bool { return s != nil && s.Users > 0 && s.Known == 0 }

// Report is the result of an import: what is (or would be) created,
// updated, left as it is and skipped, and why.
type Report struct {
	Format string `json:"format"`
	Units  Counts `json:"units"`
	Users  Counts `json:"users"`
	Groups Counts `json:"groups"`
	// Ignored counts the entries of other kinds: the root of the tree,
	// containers, system entries of AD, units when every entry goes into
	// one unit.
	Ignored   int        `json:"ignored"`
	Skipped   []Item     `json:"skipped"`
	NotMoved  []NotMoved `json:"not_moved"`
	Passwords Passwords  `json:"passwords"`
	// State is nil for a table: its columns are the ones of the person
	// who wrote it.
	State   *State `json:"state,omitempty"`
	Updated []Item `json:"updated"`
	Created []Item `json:"created"`
	Notes   []Item `json:"notes"`
	// Matched are the accounts that are already here and that the file
	// names by the login alone or has a password for; Roles the users who
	// get or lose a role of the console, Field is the DN of its group.
	Matched []Item `json:"matched"`
	Roles   []Item `json:"roles"`

	// at finds the lines of NotMoved and Passwords.Unsafe.
	at map[string]int
}

// Changes reports whether importing the report changes anything: an
// entry to create or update, or a password hash to keep.
func (r *Report) Changes() bool {
	for _, c := range []Counts{r.Units, r.Users, r.Groups} {
		if c.Create+c.Update > 0 {
			return true
		}
	}
	return r.Passwords.Moved > 0
}

// Empty reports whether importing the report changes nothing: no entry
// is created or updated and no password hash is kept.
func (r *Report) Empty() bool {
	for _, c := range []Counts{r.Units, r.Users, r.Groups} {
		if c.Create > 0 || c.Update > 0 {
			return false
		}
	}
	return r.Passwords.Moved == 0
}

// Summary names in English what importing the report does, for a prompt.
func (r *Report) Summary() string {
	var parts []string
	for _, k := range []struct {
		c         Counts
		one, more string
	}{{r.Units, "unit", "units"}, {r.Users, "user", "users"}, {r.Groups, "group", "groups"}} {
		if n := k.c.Create; n > 0 {
			parts = append(parts, "create "+count(n, k.one, k.more))
		}
		if n := k.c.Update; n > 0 {
			parts = append(parts, "update "+count(n, k.one, k.more))
		}
	}
	if n := r.Passwords.Moved; n > 0 {
		parts = append(parts, "keep "+count(n, "password hash", "password hashes"))
	}
	if len(parts) == 0 {
		return "nothing"
	}
	return strings.Join(parts, ", ")
}

func count(n int, one, more string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + more
}

func newReport(format string) *Report {
	var state *State
	if format != FormatCSV {
		state = &State{}
	}
	return &Report{State: state, Format: format, Skipped: []Item{}, NotMoved: []NotMoved{}, Updated: []Item{}, Created: []Item{}, Notes: []Item{},
		Matched: []Item{}, Roles: []Item{}, at: map[string]int{},
		Passwords: Passwords{Unsafe: []Unsafe{}}}
}

func (r *Report) counts(kind string) *Counts {
	switch kind {
	case KindUnit:
		return &r.Units
	case KindGroup:
		return &r.Groups
	}
	return &r.Users
}

func (r *Report) skip(it Item) {
	if it.Value == "" && valued(it.Reason) &&
		((it.Kind == KindUser && it.Field == "uid") || (it.Kind == KindGroup && it.Field == "cn")) {
		it.Value = clip(it.Name)
	}
	r.counts(it.Kind).Skip++
	r.Skipped = append(r.Skipped, it)
}

func (r *Report) created(it Item) {
	r.counts(it.Kind).Create++
	r.Created = append(r.Created, it)
}

func (r *Report) updated(it Item) {
	r.counts(it.Kind).Update++
	r.Updated = append(r.Updated, it)
}

func (r *Report) unchanged(kind string) { r.counts(kind).Unchanged++ }

// notMoved counts an attribute of one entry that is not moved.
func (r *Report) notMoved(kind, attr, reason string) {
	key := "nm/" + kind + "/" + reason + "/" + attr
	if i, ok := r.at[key]; ok {
		r.NotMoved[i].Entries++
		return
	}
	r.at[key] = len(r.NotMoved)
	r.NotMoved = append(r.NotMoved, NotMoved{Kind: kind, Attr: attr, Entries: 1, Reason: reason})
}

// unsafe lists an account whose hash is not moved.
func (r *Report) unsafe(scheme, reason, account string) {
	key := "pw/" + reason + "/" + scheme
	if i, ok := r.at[key]; ok {
		u := &r.Passwords.Unsafe[i]
		u.Accounts = append(u.Accounts, account)
		return
	}
	r.at[key] = len(r.Passwords.Unsafe)
	r.Passwords.Unsafe = append(r.Passwords.Unsafe, Unsafe{Scheme: scheme, Reason: reason, Accounts: []string{account}})
}

// sort orders the lists that are built from maps or by kind.
func (r *Report) sort() {
	slices.SortStableFunc(r.NotMoved, func(a, b NotMoved) int {
		return cmp.Or(cmp.Compare(b.Entries, a.Entries), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Attr, b.Attr), cmp.Compare(a.Reason, b.Reason))
	})
	slices.SortStableFunc(r.Passwords.Unsafe, func(a, b Unsafe) int {
		return cmp.Or(cmp.Compare(len(b.Accounts), len(a.Accounts)), cmp.Compare(a.Scheme, b.Scheme), cmp.Compare(a.Reason, b.Reason))
	})
}
