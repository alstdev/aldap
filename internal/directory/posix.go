package directory

// This file: the Linux fields of the own directory (SPEC §25.6): the
// numbers uidNumber and gidNumber, homeDirectory, loginShell and the SSH
// keys of a user.

import (
	"bytes"
	"crypto/rsa"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

// Bounds of the numbers. Below 1000 are the accounts of the system itself;
// 65534 is nobody and 65535 is -1 for 16-bit programs.
const (
	minNumber = 1000
	maxNumber = 1<<31 - 1
)

// ErrLowNumber refuses a number below uid_min or gid_min to a caller below
// the role admin: servers give such numbers to their local accounts.
var ErrLowNumber = fmt.Errorf("%w: a number below the first automatic one", ErrInvalid)

func reservedNumber(n int64) bool { return n == 65534 || n == 65535 }

// numbers are the numbers given so far: the next candidates and the
// numbers that an entry had and no longer has. A retired number is never
// given again, automatically or by hand (SPEC §25.6).
type numbers struct {
	UIDNext     int64   `json:"uid_next,omitempty"`
	GIDNext     int64   `json:"gid_next,omitempty"`
	RetiredUIDs []int64 `json:"retired_uids,omitempty"`
	RetiredGIDs []int64 `json:"retired_gids,omitempty"`
}

func (n numbers) clone() numbers {
	n.RetiredUIDs = slices.Clone(n.RetiredUIDs)
	n.RetiredGIDs = slices.Clone(n.RetiredGIDs)
	return n
}

// space is the number space of users (uidNumber) or of groups
// (gidNumber).
type space struct {
	field   string
	first   int64
	next    *int64
	retired *[]int64
	used    map[int64]string
}

// space returns the number space of users or groups over nums. The caller
// holds mu.
func (d *Directory) space(nums *numbers, user bool) space {
	if user {
		return space{"uidNumber", d.o.Posix.UIDMin, &nums.UIDNext, &nums.RetiredUIDs, d.uidNums}
	}
	return space{"gidNumber", d.o.Posix.GIDMin, &nums.GIDNext, &nums.RetiredGIDs, d.gidNums}
}

// allocate gives the next free number: from the first number of the
// configuration or after the last one given, skipping numbers in use,
// retired and reserved.
func (s space) allocate() (int64, error) {
	for n := max(*s.next, s.first, minNumber); n <= maxNumber; n++ {
		if _, taken := s.used[n]; taken || reservedNumber(n) {
			continue
		}
		if _, retired := slices.BinarySearch(*s.retired, n); retired {
			continue
		}
		*s.next = n + 1
		return n, nil
	}
	return 0, invalid(s.field, "no free number is left")
}

// check refuses a number given by hand that is out of bounds, in use by
// another entry or retired.
func (s space) check(n int64, id string) error {
	if n < minNumber || n > maxNumber || reservedNumber(n) {
		return invalid(s.field, "must be a number from %d to %d other than 65534 and 65535", minNumber, maxNumber)
	}
	if other, ok := s.used[n]; ok && other != id {
		return &FieldError{Field: s.field, Msg: "another entry has this number", Err: ErrExists}
	}
	if _, retired := slices.BinarySearch(*s.retired, n); retired {
		return &FieldError{Field: s.field, Msg: "this number belonged to another entry before: numbers are never given twice", Err: ErrExists}
	}
	return nil
}

// retire records that n is no longer used: it is never given again.
func (s space) retire(n int64) {
	if n == 0 {
		return
	}
	if i, found := slices.BinarySearch(*s.retired, n); !found {
		*s.retired = slices.Insert(*s.retired, i, n)
	}
}

// setNumber gives e its number: n when set by hand, the next free one
// when n is nil and e has none. A number replaced by hand is retired. It
// reports whether the number changed. The caller holds mu.
func (d *Directory) setNumber(nums *numbers, e *entry, n *int64) (bool, error) {
	user := e.Kind == KindUser
	var cur *int64
	if user {
		cur = &e.User.UIDNumber
	} else {
		cur = &e.Group.GIDNumber
	}
	s := d.space(nums, user)
	switch {
	case n != nil && *n == *cur:
		return false, nil
	case n != nil:
		if err := s.check(*n, e.ID); err != nil {
			return false, err
		}
		if d.guarded && *n < s.first {
			return false, &FieldError{Field: s.field, Err: ErrLowNumber,
				Msg: fmt.Sprintf("a number below %d can belong to a local account of a server: only an administrator sets it", s.first)}
		}
		s.retire(*cur)
		*cur = *n
		return true, nil
	case *cur == 0:
		v, err := s.allocate()
		if err != nil {
			return false, err
		}
		*cur = v
		return true, nil
	}
	return false, nil
}

// extras sets the custom fields and the number of n from an input and
// checks them. It returns the names of what changed, the number first,
// and the numbers to commit. The caller holds mu.
func (d *Directory) extras(n *entry, fields map[string][]string, num *int64) ([]string, *numbers, error) {
	changed, err := d.applyFields(n, fields)
	if err != nil {
		return nil, nil, err
	}
	if err := d.checkFields(n); err != nil {
		return nil, nil, err
	}
	nums := d.nums.clone()
	numbered, err := d.setNumber(&nums, n, num)
	if err != nil {
		return nil, nil, err
	}
	if numbered {
		changed = append([]string{d.space(&nums, n.Kind == KindUser).field}, changed...)
	}
	return changed, &nums, nil
}

// checkPrimaryRename refuses to rename the group named by
// directory.posix.primary_group: every user would lose its gidNumber.
func (d *Directory) checkPrimaryRename(from, to string) error {
	p := d.o.Posix.PrimaryGroup
	if p != "" && fold(from) == fold(p) && fold(to) != fold(from) {
		return invalid("cn", "this group is directory.posix.primary_group: change the configuration first")
	}
	return nil
}

// maxPath bounds homeDirectory and loginShell.
const maxPath = 255

// checkPath checks homeDirectory or loginShell of one user: an absolute
// path of one line without spaces, colons (the separator of passwd) or
// "..". Empty means the template of [directory.posix].
func checkPath(field, v string) error {
	if v == "" {
		return nil
	}
	bad := !strings.HasPrefix(v, "/") || len(v) > maxPath || !utf8.ValidString(v) ||
		strings.ContainsAny(v, " \t:") || slices.Contains(strings.Split(v, "/"), "..")
	for _, r := range v {
		bad = bad || unicode.IsControl(r)
	}
	if bad {
		return invalid(field, "must be an absolute path of at most %d characters without spaces, colons or ..", maxPath)
	}
	return nil
}

// Bounds of the SSH keys of one user.
const (
	maxSSHKeys    = 32
	maxSSHKey     = 8192
	maxSSHComment = 256
	minRSABits    = 3072
)

// dsaKeyType is the type of DSA keys and, as a prefix, of their
// certificates.
const dsaKeyType = "ssh-dss"

// sshKeyTypes are the accepted key types besides RSA.
var sshKeyTypes = []string{
	ssh.KeyAlgoED25519, ssh.KeyAlgoSKED25519,
	ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoSKECDSA256,
}

// normalizeSSHKeys checks the SSH keys of a user and returns them as
// "type base64 comment". A key appears once, whatever its comment.
func normalizeSSHKeys(vs []string) ([]string, error) {
	if len(vs) > maxSSHKeys {
		return nil, invalid("sshPublicKey", "at most %d keys", maxSSHKeys)
	}
	seen := make(map[string]bool, len(vs))
	out := make([]string, 0, len(vs))
	for _, v := range vs {
		line, blob, err := normalizeSSHKey(v)
		if err != nil {
			return nil, err
		}
		if seen[blob] {
			return nil, invalid("sshPublicKey", "holds the same key twice")
		}
		seen[blob] = true
		out = append(out, line)
	}
	return out, nil
}

// normalizeSSHKey checks one key of the authorized_keys form (SPEC §25.6):
// an accepted type, valid base64 and an optional comment; no options, no
// certificate, no second key; RSA of at least 3072 bits; no DSA (the
// parser no longer reads DSA keys: the type is checked before it).
func normalizeSSHKey(v string) (line, blob string, err error) {
	if len(v) > maxSSHKey || strings.ContainsAny(v, "\r\n") {
		return "", "", invalid("sshPublicKey", "must be one key on one line of at most %d characters", maxSSHKey)
	}
	if f := strings.Fields(v); len(f) > 0 && strings.HasPrefix(f[0], dsaKeyType) {
		return "", "", invalid("sshPublicKey", "DSA keys are not accepted: use ssh-ed25519")
	}
	pk, comment, options, rest, perr := ssh.ParseAuthorizedKey([]byte(v))
	switch {
	case perr != nil:
		return "", "", invalid("sshPublicKey", "must be a public key such as ssh-ed25519 AAAA... name@example.org")
	case len(options) > 0:
		return "", "", invalid("sshPublicKey", "must not start with options: give the key alone")
	case len(bytes.TrimSpace(rest)) > 0:
		return "", "", invalid("sshPublicKey", "must be one key per value")
	}
	if _, cert := pk.(*ssh.Certificate); cert {
		return "", "", invalid("sshPublicKey", "must be a public key, not a certificate")
	}
	switch t := pk.Type(); {
	case t == ssh.KeyAlgoRSA:
		if rsaBits(pk) < minRSABits {
			return "", "", invalid("sshPublicKey", "RSA keys must have at least %d bits: use ssh-ed25519", minRSABits)
		}
	case !slices.Contains(sshKeyTypes, t):
		return "", "", invalid("sshPublicKey", "the key type is not accepted: use ssh-ed25519, ECDSA or RSA of at least %d bits", minRSABits)
	}
	comment = strings.TrimSpace(comment)
	if err := checkText("sshPublicKey", comment, maxSSHComment, false); err != nil {
		return "", "", invalid("sshPublicKey", "the comment must be one line of at most %d characters", maxSSHComment)
	}
	line = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk)))
	blob = line
	if comment != "" {
		line += " " + comment
	}
	return line, blob, nil
}

func rsaBits(pk ssh.PublicKey) int {
	if c, ok := pk.(ssh.CryptoPublicKey); ok {
		if k, ok := c.CryptoPublicKey().(*rsa.PublicKey); ok {
			return k.N.BitLen()
		}
	}
	return 0
}

// posixUser adds posixAccount and ldapPublicKey to the attributes of the
// user e when [directory.posix] is enabled. posixAccount needs the
// gidNumber of the primary group: without that group the user has none.
// gecos is the cn when it is printable ASCII (its syntax is IA5). The
// caller holds mu.
func (d *Directory) posixUser(e *entry, attrs map[string][]string) {
	p, u := d.o.Posix, e.User
	if !p.Enabled {
		return
	}
	if g := d.entries[named(d.groups, fold(p.PrimaryGroup))]; g != nil && g.Kind == KindGroup && u.UIDNumber != 0 && g.Group.GIDNumber != 0 {
		attrs["objectClass"] = append(attrs["objectClass"], "posixAccount")
		attrs["uidNumber"] = []string{itoa(u.UIDNumber)}
		attrs["gidNumber"] = []string{itoa(g.Group.GIDNumber)}
		home, shell := u.HomeDirectory, u.LoginShell
		if home == "" {
			home = strings.ReplaceAll(p.Home, "{uid}", e.Name)
		}
		if shell == "" {
			shell = p.Shell
		}
		put(attrs, "homeDirectory", home)
		put(attrs, "loginShell", shell)
		if printableASCII(u.CN) {
			put(attrs, "gecos", u.CN)
		}
	}
	if len(u.SSHPublicKey) > 0 {
		attrs["objectClass"] = append(attrs["objectClass"], "ldapPublicKey")
		attrs["sshPublicKey"] = slices.Clone(u.SSHPublicKey)
	}
}

// posixGroup adds posixGroup to the attributes of the group e when
// [directory.posix] is enabled: gidNumber and memberUid, the logins of
// the users with access that are members, through nested groups when
// directory.local.member_of = "nested". The caller holds mu.
func (d *Directory) posixGroup(e *entry, attrs map[string][]string, access func(*entry) bool) {
	if !d.o.Posix.Enabled || e.Group.GIDNumber == 0 {
		return
	}
	attrs["objectClass"] = append(attrs["objectClass"], "posixGroup")
	attrs["gidNumber"] = []string{itoa(e.Group.GIDNumber)}
	var uids []string
	for _, id := range d.usersOf(e.ID, d.o.NestedMemberOf) {
		if u := d.entries[id]; access(u) {
			uids = append(uids, u.Name)
		}
	}
	if len(uids) > 0 {
		slices.Sort(uids)
		attrs["memberUid"] = uids
	}
}

// usersOf lists the users that are members of the group g: direct ones,
// and with nested also the users of the groups it holds. The caller holds
// mu.
func (d *Directory) usersOf(g string, nested bool) []string {
	seen := map[string]bool{g: true}
	var out []string
	queue := []string{g}
	for len(queue) > 0 {
		ge := d.entries[queue[0]]
		queue = queue[1:]
		if ge == nil || ge.Kind != KindGroup {
			continue
		}
		for _, m := range ge.Group.Members {
			if seen[m] {
				continue
			}
			seen[m] = true
			switch me := d.entries[m]; {
			case me == nil || me.marked():
			case me.Kind == KindUser:
				out = append(out, m)
			case me.Kind == KindGroup && nested:
				queue = append(queue, m)
			}
		}
	}
	return out
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return s != ""
}

// keyFingerprint returns the SHA256 fingerprint of a key line kept by
// normalizeSSHKey, with its type and comment; ok is false for a line that
// does not parse.
func keyFingerprint(line string) (typ, comment, fp string, ok bool) {
	pk, c, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return "", "", "", false
	}
	return pk.Type(), strings.TrimSpace(c), ssh.FingerprintSHA256(pk), true
}

// stampKeys records when each key of u was added: a key kept from before
// keeps its date, a new one gets now, and the dates of removed keys go.
// before holds the keys of u before the change; one of them stored without
// a date (before dates were kept) stays without one.
func stampKeys(u *userData, before []string, now time.Time) {
	if len(u.SSHPublicKey) == 0 {
		u.SSHKeyAdded = nil
		return
	}
	old := make(map[string]bool, len(before))
	for _, line := range before {
		if _, _, fp, ok := keyFingerprint(line); ok {
			old[fp] = true
		}
	}
	added := make(map[string]time.Time, len(u.SSHPublicKey))
	for _, line := range u.SSHPublicKey {
		_, _, fp, ok := keyFingerprint(line)
		if !ok {
			continue
		}
		if t, had := u.SSHKeyAdded[fp]; had {
			added[fp] = t
		} else if !old[fp] {
			added[fp] = now.UTC()
		}
	}
	if len(added) == 0 {
		added = nil
	}
	u.SSHKeyAdded = added
}

// sshKeys describes the keys of u in their order.
func sshKeys(u *userData) []SSHKey {
	out := make([]SSHKey, 0, len(u.SSHPublicKey))
	for _, line := range u.SSHPublicKey {
		typ, comment, fp, ok := keyFingerprint(line)
		if !ok {
			continue
		}
		k := SSHKey{Type: typ, Comment: comment, Fingerprint: fp}
		if t, had := u.SSHKeyAdded[fp]; had {
			k.Added = &t
		}
		out = append(out, k)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
