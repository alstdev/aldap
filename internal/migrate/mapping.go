package migrate

import (
	"encoding/hex"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"aldap/internal/directory"
)

// Object classes that decide the kind of an entry, folded.
var (
	userClasses  = []string{"inetorgperson", "person", "organizationalperson", "posixaccount", "user", "account", "shadowaccount"}
	groupClasses = []string{"groupofnames", "groupofuniquenames", "posixgroup", "group", "groupofmembers"}
	unitClasses  = []string{"organizationalunit"}
)

// kind is the kind of an entry by its object classes: KindUser,
// KindGroup, KindUnit, ReasonComputer, or "" for an entry that is not
// imported (the root of the tree, containers, other entries).
func kindOf(r *Record) string {
	ocs := make([]string, 0, len(r.Values("objectClass")))
	for _, v := range r.Values("objectClass") {
		ocs = append(ocs, strings.ToLower(strings.TrimSpace(v)))
	}
	has := func(set []string) bool {
		return slices.ContainsFunc(ocs, func(c string) bool { return slices.Contains(set, c) })
	}
	switch {
	case slices.Contains(ocs, "computer"):
		return ReasonComputer
	case has(userClasses):
		return KindUser
	case has(groupClasses):
		return KindGroup
	case has(unitClasses):
		return KindUnit
	}
	return ""
}

// systemEntry reports an entry AD marks as part of the system: built-in
// accounts and groups.
func systemEntry(r *Record) bool {
	return strings.EqualFold(r.First("isCriticalSystemObject"), "TRUE")
}

// serviceAttr reports an attribute that is about the other directory
// itself, not about the person or group: it is left out without a word.
func serviceAttr(k string) bool {
	if serviceAttrs[k] {
		return true
	}
	for _, p := range []string{"msds-", "ms-ds-", "msexch", "krb", "pwd", "shadow", "samba", "usn", "ds-"} {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	return false
}

var serviceAttrs = func() map[string]bool {
	m := map[string]bool{}
	for _, n := range strings.Fields(`
		objectclass structuralobjectclass entryuuid entrydn entrycsn nsuniqueid objectguid objectsid objectcategory
		createtimestamp modifytimestamp creatorsname modifiersname hassubordinates subschemasubentry numsubordinates
		contextcsn distinguishedname name instancetype whencreated whenchanged dscorepropagationdata samaccounttype
		primarygroupid lastlogon lastlogontimestamp lastlogoff logoncount badpwdcount badpasswordtime codepage
		countrycode memberof iscriticalsystemobject systemflags showinadvancedviewonly admincount grouptype
		unicodepwd ntpwdhistory lmpwdhistory supplementalcredentials dbcspwd authpassword gecos nsroledn
		nsaccountlock useraccountcontrol accountexpires userpassword samaccountname sidhistory
		objectversion replpropertymetadata wellknownobjects otherwellknownobjects lockouttime logonhours`) {
		m[n] = true
	}
	return m
}()

// binaryNames are pictures and certificates: the directory keeps none, so
// the server of [migration] is read without their values.
var binaryNames = []string{"jpegphoto", "thumbnailphoto", "photo", "usercertificate", "usersmimecertificate", "cacertificate", "audio"}

func binaryAttr(k string) bool { return slices.Contains(binaryNames, k) }

// userInput is a user of the file as an input of the directory.
type userInput struct {
	in   directory.UserInput
	uid  string
	hash string
	// unit and groups are the columns of a table.
	unit   string
	groups []string
}

// optionalUserFields maps the fields of the directory that may be left
// out of a user when their value is refused to a function that leaves
// them out.
var optionalUserFields = map[string]func(*directory.UserInput){
	"givenName":         func(in *directory.UserInput) { in.GivenName = nil },
	"displayName":       func(in *directory.UserInput) { in.DisplayName = nil },
	"mail":              func(in *directory.UserInput) { in.Mail = nil },
	"telephoneNumber":   func(in *directory.UserInput) { in.TelephoneNumber = nil },
	"mobile":            func(in *directory.UserInput) { in.Mobile = nil },
	"title":             func(in *directory.UserInput) { in.Title = nil },
	"departmentNumber":  func(in *directory.UserInput) { in.DepartmentNumber = nil },
	"o":                 func(in *directory.UserInput) { in.O = nil },
	"employeeNumber":    func(in *directory.UserInput) { in.EmployeeNumber = nil },
	"description":       func(in *directory.UserInput) { in.Description = nil },
	"preferredLanguage": func(in *directory.UserInput) { in.PreferredLanguage = nil },
	"dateOfBirth":       func(in *directory.UserInput) { in.DateOfBirth = nil },
	"expires":           func(in *directory.UserInput) { in.Expires = nil },
	"uidNumber":         func(in *directory.UserInput) { in.UIDNumber = nil },
	"homeDirectory":     func(in *directory.UserInput) { in.HomeDirectory = nil },
	"loginShell":        func(in *directory.UserInput) { in.LoginShell = nil },
	"sshPublicKey":      func(in *directory.UserInput) { in.SSHPublicKey = nil },
}

// userAttr maps one attribute of a user of the file; k is its folded
// name and vs its values.
type userAttr func(p *planner, r *Record, k string, vs []string, u *userInput)

// one sets a single-valued field; extra values are counted as not moved.
func one(field func(*directory.UserInput) **string) userAttr {
	return func(p *planner, r *Record, k string, vs []string, u *userInput) {
		v := vs[0]
		*field(&u.in) = &v
		if len(vs) > 1 {
			p.rep.notMoved(KindUser, r.written(k), ReasonMoreValues)
		}
	}
}

// unless maps an attribute only when the entry lacks the attribute
// main, which takes precedence.
func unless(main string, m userAttr) userAttr {
	return func(p *planner, r *Record, k string, vs []string, u *userInput) {
		if !r.Has(main) {
			m(p, r, k, vs, u)
		}
	}
}

// many sets a multi-valued field; a cell of a table holds the values
// separated by «;».
func many(field func(*directory.UserInput) **[]string) userAttr {
	return func(p *planner, _ *Record, _ string, vs []string, u *userInput) {
		v := slices.Clone(vs)
		if p.csv {
			v = splitList(vs[0])
		}
		*field(&u.in) = &v
	}
}

// column maps a column of a table that is not an attribute; in LDIF the
// attribute is not moved.
func column(set func(u *userInput, v string)) userAttr {
	return func(p *planner, r *Record, k string, vs []string, u *userInput) {
		if !p.csv {
			p.rep.notMoved(KindUser, r.written(k), ReasonNoField)
			return
		}
		set(u, vs[0])
	}
}

func login(p *planner, r *Record, k string, vs []string, u *userInput) {
	u.uid = strings.ToLower(strings.TrimSpace(vs[0]))
	if len(vs) > 1 {
		p.rep.notMoved(KindUser, r.written(k), ReasonMoreValues)
	}
}

func handled(*planner, *Record, string, []string, *userInput) {}

// birth maps a date of birth (SPEC §25.3): YYYYMMDD and YYYY-MM-DD as they
// are, a generalized time by its day; the directory refuses a day that
// does not exist and the user is moved without it.
func birth(p *planner, r *Record, k string, vs []string, u *userInput) {
	v := strings.TrimSpace(vs[0])
	if len(v) >= len("2006010215") && strings.Trim(v[:len("2006010215")], "0123456789") == "" {
		v = v[:len("20060102")]
	}
	u.in.DateOfBirth = &v
	if len(vs) > 1 {
		p.rep.notMoved(KindUser, r.written(k), ReasonMoreValues)
	}
}

// userAttrs map the attributes of users by folded name; the rest are
// custom fields, service attributes or not moved (planner.extra).
var userAttrs = map[string]userAttr{
	"uid":               login,
	"samaccountname":    unless("uid", login),
	"givenname":         one(func(in *directory.UserInput) **string { return &in.GivenName }),
	"sn":                one(func(in *directory.UserInput) **string { return &in.SN }),
	"cn":                one(func(in *directory.UserInput) **string { return &in.CN }),
	"displayname":       one(func(in *directory.UserInput) **string { return &in.DisplayName }),
	"mail":              one(func(in *directory.UserInput) **string { return &in.Mail }),
	"telephonenumber":   many(func(in *directory.UserInput) **[]string { return &in.TelephoneNumber }),
	"mobile":            many(func(in *directory.UserInput) **[]string { return &in.Mobile }),
	"title":             one(func(in *directory.UserInput) **string { return &in.Title }),
	"departmentnumber":  one(func(in *directory.UserInput) **string { return &in.DepartmentNumber }),
	"department":        unless("departmentNumber", one(func(in *directory.UserInput) **string { return &in.DepartmentNumber })),
	"o":                 one(func(in *directory.UserInput) **string { return &in.O }),
	"company":           unless("o", one(func(in *directory.UserInput) **string { return &in.O })),
	"employeenumber":    one(func(in *directory.UserInput) **string { return &in.EmployeeNumber }),
	"employeeid":        unless("employeeNumber", one(func(in *directory.UserInput) **string { return &in.EmployeeNumber })),
	"description":       one(func(in *directory.UserInput) **string { return &in.Description }),
	"preferredlanguage": one(func(in *directory.UserInput) **string { return &in.PreferredLanguage }),
	"dateofbirth":       birth,
	"schacdateofbirth":  unless("dateOfBirth", birth),
	"birthdate":         unless("dateOfBirth", unless("schacDateOfBirth", birth)),
	"homedirectory":     one(func(in *directory.UserInput) **string { return &in.HomeDirectory }),
	"loginshell":        one(func(in *directory.UserInput) **string { return &in.LoginShell }),
	"sshpublickey":      many(func(in *directory.UserInput) **[]string { return &in.SSHPublicKey }),
	"uidnumber": func(p *planner, r *Record, k string, vs []string, u *userInput) {
		n, err := strconv.ParseInt(strings.TrimSpace(vs[0]), 10, 64)
		if err != nil {
			p.rep.notMoved(KindUser, r.written(k), ReasonBadValue)
			return
		}
		u.in.UIDNumber = &n
	},
	"userpassword":           func(_ *planner, _ *Record, _ string, vs []string, u *userInput) { u.hash = vs[0] },
	ColUnit:                  column(func(u *userInput, v string) { u.unit = v }),
	ColGroups:                column(func(u *userInput, v string) { u.groups = splitList(v) }),
	"disabled":               column(func(*userInput, string) {}),
	"expires":                column(func(*userInput, string) {}),
	"pwdaccountlockedtime":   handled,
	"shadowexpire":           handled,
	"krbprincipalexpiration": handled,
	"pwdendtime":             handled,
}

// userInput maps a user of the file. Attributes without a field are
// counted in the report; the hash is returned apart.
func (p *planner) userInput(r *Record) userInput {
	var u userInput
	u.in.Fields = map[string][]string{}
	for _, k := range r.names() {
		if m, ok := userAttrs[k]; ok {
			m(p, r, k, r.Values(k), &u)
			continue
		}
		p.extra(KindUser, r, k, u.in.Fields)
	}
	p.userState(r, &u)
	return u
}

// userState maps the attributes that disable a user and end its access.
func (p *planner) userState(r *Record, u *userInput) {
	disabled, known, locked := false, false, false
	if v := r.First("nsAccountLock"); v != "" {
		known, disabled = true, strings.EqualFold(strings.TrimSpace(v), "true")
	}
	if v := r.First("userAccountControl"); v != "" {
		n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 32)
		if err != nil {
			p.rep.notMoved(KindUser, "userAccountControl", ReasonBadValue)
		} else {
			known, disabled = true, disabled || n&2 != 0
		}
	}
	if v := strings.TrimSpace(r.First("pwdAccountLockedTime")); v != "" {
		if strings.HasPrefix(v, "00000101") { // locked by an administrator, for good
			known, disabled = true, true
		} else {
			locked = true
			p.rep.notMoved(KindUser, "pwdAccountLockedTime", ReasonLockout)
		}
	}
	if v := r.First("disabled"); v != "" && p.csv {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "true", "yes", "1":
			known, disabled = true, true
		case "false", "no", "0":
			known = true
		default:
			p.rep.notMoved(KindUser, "disabled", ReasonBadValue)
		}
	}
	if known {
		u.in.Disabled = &disabled
	}
	expires, ends := p.userEnd(r)
	if ends {
		u.in.Expires = &expires
	}
	p.rep.State.add(known || locked, disabled, expires != "")
}

// userEnd maps the end of the access of a user; "" is an access without an
// end. The own date of AD goes first; of the dates of other servers the
// earliest.
func (p *planner) userEnd(r *Record) (end string, ok bool) {
	read := func(attr string, parse func(string) (string, bool)) (string, bool) {
		if !r.Has(attr) {
			return "", false
		}
		v, ok := parse(r.First(attr))
		if !ok {
			p.rep.notMoved(KindUser, attr, ReasonBadValue)
		}
		return v, ok
	}
	if r.Has("accountExpires") {
		return read("accountExpires", fileTime)
	}
	for _, a := range []struct {
		attr  string
		parse func(string) (string, bool)
	}{{"shadowExpire", shadowDays}, {"krbPrincipalExpiration", generalTime}, {"pwdEndTime", generalTime}} {
		v, known := read(a.attr, a.parse)
		if !known {
			continue
		}
		if ok = true; end == "" || (v != "" && v < end) {
			end = v
		}
	}
	if !ok && p.csv {
		return read("expires", dateOrTime)
	}
	return end, ok
}

// generalTime reads a generalized time (RFC 4517 §3.3.13); the start of
// 1970 is how Kerberos and FreeIPA write «never».
func generalTime(v string) (string, bool) {
	v = strings.TrimSpace(v)
	for _, layout := range []string{"20060102150405Z0700", "200601021504Z0700", "2006010215Z0700"} {
		t, err := time.Parse(layout, v)
		switch {
		case err != nil:
		case t.Unix() == 0:
			return "", true
		case t.UTC().Year() < 1971 || t.UTC().Year() > 9999:
			return "", false
		default:
			return t.UTC().Format(time.RFC3339), true
		}
	}
	return "", false
}

// fileTime reads accountExpires of AD: 100-nanosecond intervals since
// 1601; 0 and the largest number mean never.
func fileTime(v string) (string, bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil || n < 0 {
		return "", false
	}
	if n == 0 || n == math.MaxInt64 {
		return "", true
	}
	const epochDiff = 11644473600 // seconds from 1601-01-01 to 1970-01-01
	t := time.Unix(n/10000000-epochDiff, 0).UTC()
	if t.Year() < 1971 || t.Year() > 9999 {
		return "", false
	}
	return t.Format(time.RFC3339), true
}

// shadowDays reads shadowExpire: days since 1970; -1 means never.
func shadowDays(v string) (string, bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 32)
	if err != nil || n < -1 || n > 2932896 {
		return "", false
	}
	if n == -1 {
		return "", true
	}
	return time.Unix(n*86400, 0).UTC().Format(time.RFC3339), true
}

// dateOrTime reads «2027-03-01» or an RFC 3339 time of a table; empty
// cells never reach it.
func dateOrTime(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if t, err := time.Parse(time.DateOnly, v); err == nil {
		return t.UTC().Format(time.RFC3339), true
	}
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t.UTC().Format(time.RFC3339), true
	}
	return "", false
}

// extra maps an attribute that is not a field of the directory itself:
// a custom field of the kind, a service attribute left out without a
// word, or an attribute counted as not moved.
func (p *planner) extra(kind string, r *Record, k string, fields map[string][]string) {
	vs := r.Values(k)
	if binaryAttr(k) && len(vs) == 1 && vs[0] == "" { // read without its values
		p.rep.notMoved(kind, r.written(k), ReasonBinary)
		return
	}
	if f, ok := p.fields[kind+"/"+k]; ok {
		v := slices.Clone(vs)
		if p.csv && f.Multi {
			v = splitList(vs[0])
		}
		if !f.Multi && len(v) > 1 {
			p.rep.notMoved(kind, r.written(k), ReasonMoreValues)
			v = v[:1]
		}
		fields[f.Name] = v
		return
	}
	switch {
	case serviceAttr(k):
	case binaryAttr(k):
		p.rep.notMoved(kind, r.written(k), ReasonBinary)
	default:
		p.rep.notMoved(kind, r.written(k), ReasonNoField)
	}
}

// groupInput maps a group of the file without its members.
func (p *planner) groupInput(r *Record) (directory.GroupInput, string) {
	var in directory.GroupInput
	in.Fields = map[string][]string{}
	cn := strings.TrimSpace(r.First("cn"))
	for _, k := range r.names() {
		vs := r.Values(k)
		switch k {
		case "cn":
			if len(vs) > 1 {
				p.rep.notMoved(KindGroup, r.written(k), ReasonMoreValues)
			}
		case "description":
			v := vs[0]
			in.Description = &v
			if len(vs) > 1 {
				p.rep.notMoved(KindGroup, r.written(k), ReasonMoreValues)
			}
		case "gidnumber":
			n, err := strconv.ParseInt(strings.TrimSpace(vs[0]), 10, 64)
			if err != nil {
				p.rep.notMoved(KindGroup, r.written(k), ReasonBadValue)
				continue
			}
			in.GIDNumber = &n
		case "member", "uniquemember", "memberuid":
		default:
			p.extra(KindGroup, r, k, in.Fields)
		}
	}
	return in, cn
}

// unitAttrs counts the attributes of a unit of the file: a unit here has
// only its name.
func (p *planner) unitAttrs(r *Record) {
	for _, k := range r.names() {
		switch k {
		case "ou":
		default:
			switch {
			case serviceAttr(k):
			case binaryAttr(k):
				p.rep.notMoved(KindUnit, r.written(k), ReasonBinary)
			default:
				p.rep.notMoved(KindUnit, r.written(k), ReasonNoField)
			}
		}
	}
}

// sourceID is the stable identifier of an entry in the other directory
// (SPEC §26.2): entryUUID, objectGUID as a UUID, or nsUniqueId.
func sourceID(r *Record) string {
	if v := strings.ToLower(strings.TrimSpace(r.First("entryUUID"))); printableID(v) {
		return v
	}
	if v := r.First("objectGUID"); len(v) == 16 {
		return guidString([]byte(v))
	}
	if v := strings.ToLower(strings.TrimSpace(r.First("nsUniqueId"))); printableID(v) {
		return v
	}
	return ""
}

func printableID(v string) bool {
	if v == "" || len(v) > 64 {
		return false
	}
	for i := range len(v) {
		if v[i] < 0x21 || v[i] > 0x7e {
			return false
		}
	}
	return true
}

// guidString writes an objectGUID of AD as a UUID: the first three parts
// are stored little-endian.
func guidString(b []byte) string {
	o := []byte{b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]}
	h := hex.EncodeToString(o)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
