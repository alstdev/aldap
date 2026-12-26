package directory

// This file: the custom fields of the own directory (SPEC §25.5). The
// definitions live in the record "fields" of BucketDirMeta; the values in
// the entries, under the name of their definition.

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"aldap/internal/events"
)

// Types of custom fields (SPEC §25.5).
const (
	TypeString  = "string"
	TypeText    = "text"
	TypeInteger = "integer"
	TypeBoolean = "boolean"
	TypeDate    = "date"
	TypeEmail   = "email"
	TypePhone   = "phone"
	TypeURL     = "url"
)

// fieldTypes are the types with their default and greatest length; zero
// for the types without a length.
var fieldTypes = map[string]int{
	TypeString: 1024, TypeText: 8192, TypeInteger: 0, TypeBoolean: 0, TypeDate: 0,
	TypeEmail: maxMail, TypePhone: maxPhone, TypeURL: 2048,
}

// defaultLength is the length of a string field without max_length.
const defaultLength = 256

// Bounds of the custom fields.
const (
	maxFieldsPerKind = 64
	maxFieldValues   = 32
	maxLabel         = 64
)

// ErrConflict reports a change of a field definition that the values in
// the directory do not allow; ErrConfirm a change that needs the number
// of the entries it affects (SPEC §25.5).
var (
	ErrConflict = errors.New("conflicts with the values in the directory")
	ErrConfirm  = errors.New("needs a confirmation with the number of entries it affects")
)

// ConfirmError asks for a confirmation: Count is the number of entries
// with values the change affects.
type ConfirmError struct {
	Count int
	Msg   string
}

func (e *ConfirmError) Error() string { return e.Msg }

// Unwrap returns ErrConfirm.
func (e *ConfirmError) Unwrap() error { return ErrConfirm }

func conflict(field string, n int, what string) error {
	return &FieldError{Field: field, Msg: fmt.Sprintf("%d %s", n, what), Err: ErrConflict, Count: n}
}

// Labels are the captions of a field in the languages of the interface.
type Labels struct {
	EN string `json:"en"`
	UK string `json:"uk"`
}

// Field is the definition of a custom field (SPEC §25.5). Name is the
// LDAP attribute the profiles show when attrs.allow lists it.
type Field struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Labels    Labels `json:"labels"`
	Type      string `json:"type"`
	Multi     bool   `json:"multi"`
	Required  bool   `json:"required"`
	Unique    bool   `json:"unique"`
	MaxLength int    `json:"max_length,omitempty"`
	// Personal marks data of people (SPEC §27.5); true by default.
	Personal bool `json:"personal"`
	// SelfService lets the user change the value on the user page after
	// confirming with the password (SPEC §25.5); fields of users only.
	SelfService bool `json:"self_service"`
	// Deleted is when the field was deleted while entries had values: the
	// values are kept and the field can be restored.
	Deleted  *time.Time `json:"deleted,omitempty"`
	Created  time.Time  `json:"created"`
	Modified time.Time  `json:"modified"`
	Version  int64      `json:"version"`
	// Entries counts the entries with a value; it is not stored.
	Entries int `json:"entries"`
}

// FieldInput creates or changes a field definition. On create Name, Kind,
// Labels and Type are required; Personal defaults to true. Name and Kind
// do not change. Confirm is the number of entries with values that a new
// type converts.
type FieldInput struct {
	Name      *string `json:"name,omitempty"`
	Kind      *string `json:"kind,omitempty"`
	Labels    *Labels `json:"labels,omitempty"`
	Type      *string `json:"type,omitempty"`
	Multi     *bool   `json:"multi,omitempty"`
	Required  *bool   `json:"required,omitempty"`
	Unique    *bool   `json:"unique,omitempty"`
	MaxLength *int    `json:"max_length,omitempty"`
	Personal  *bool   `json:"personal,omitempty"`
	// SelfService is the property «the user changes it» (SPEC §25.5).
	SelfService *bool  `json:"self_service,omitempty"`
	Confirm     *int   `json:"confirm,omitempty"`
	Version     *int64 `json:"version,omitempty"`
}

// Empty reports whether the input names nothing of the field.
func (in FieldInput) Empty() bool {
	in.Version, in.Confirm = nil, nil
	return in == FieldInput{}
}

// metaFields is the record of the field definitions in BucketDirMeta.
const metaFields = "fields"

var fieldNamePattern = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9-]{0,63}$`)

// reservedNames are the attributes the directory or the profiles give
// themselves, their usual aliases, and the names of the API and the
// history; a custom field may not take one, in any case.
var reservedNames = func() map[string]bool {
	m := map[string]bool{}
	for _, n := range strings.Fields(`
		dn distinguishedName objectClass objectCategory entryUUID entryDN nsUniqueId objectGUID objectSid
		createTimestamp modifyTimestamp creatorsName modifiersName subschemaSubentry structuralObjectClass
		hasSubordinates namingContexts defaultNamingContext attributeTypes objectClasses nTSecurityDescriptor
		uid userid cn commonName sn surname givenName gn initials displayName name mail email rfc822Mailbox
		telephoneNumber mobile title departmentNumber department company o organizationName ou
		organizationalUnitName l localityName c countryName st street dc domainComponent manager
		employeeNumber employeeType description preferredLanguage dateOfBirth memberOf member uniqueMember memberUid
		groupType userPassword unicodePwd authPassword pwdLastSet pwdChangedTime lockoutTime accountExpires
		userAccountControl sAMAccountName userPrincipalName nsAccountLock
		uidNumber gidNumber homeDirectory loginShell gecos sshPublicKey
		id kind parent version disabled expires groups members history created modified fields entries`) {
		m[fold(n)] = true
	}
	return m
}()

// checkFieldName refuses a name that is not an attribute name, is built
// in or is in the namespace of the service attributes (aldap…).
func checkFieldName(v string) error {
	if !fieldNamePattern.MatchString(v) {
		return invalid("name", "must be 1-64 characters of a-z, A-Z, digits and -, starting with a letter")
	}
	if reservedNames[fold(v)] || strings.HasPrefix(fold(v), "aldap") {
		return invalid("name", "is a built-in attribute: choose another name")
	}
	return nil
}

// length is the greatest length of a value of f, zero without one.
func (f *Field) length() int {
	switch {
	case fieldTypes[f.Type] == 0:
		return 0
	case f.MaxLength > 0:
		return f.MaxLength
	case f.Type == TypeString:
		return defaultLength
	}
	return fieldTypes[f.Type]
}

// checkDef checks a definition on its own.
func checkDef(f *Field) error {
	if f.Kind != KindUser && f.Kind != KindGroup {
		return invalid("kind", "must be user or group")
	}
	limit, ok := fieldTypes[f.Type]
	if !ok {
		return invalid("type", "must be one of string, text, integer, boolean, date, email, phone, url")
	}
	if f.MaxLength != 0 && (limit == 0 || f.MaxLength < 1 || f.MaxLength > limit) {
		if limit == 0 {
			return invalid("max_length", "applies to the types string, text, email, phone and url only")
		}
		return invalid("max_length", "must be from 1 to %d for the type %s", limit, f.Type)
	}
	if f.Type == TypeBoolean && f.Multi {
		return invalid("multi", "a boolean field has one value")
	}
	if f.SelfService && f.Kind != KindUser {
		return invalid("self_service", "applies to fields of users only")
	}
	if err := checkText("labels.en", f.Labels.EN, maxLabel, true); err != nil {
		return err
	}
	return checkText("labels.uk", f.Labels.UK, maxLabel, true)
}

// normalize checks one value of f and returns it in its stored form:
// integers in decimal, booleans TRUE or FALSE, dates YYYY-MM-DD.
func (f *Field) normalize(v string) (string, error) {
	if n := f.length(); n > 0 && utf8.RuneCountInString(v) > n {
		return "", invalid(f.Name, "must be at most %d characters", n)
	}
	if !utf8.ValidString(v) {
		return "", invalid(f.Name, "must be valid UTF-8 text")
	}
	switch f.Type {
	case TypeText:
		return f.text(v)
	case TypeInteger, TypeBoolean, TypeDate:
		return f.scalar(v)
	case TypeEmail:
		if checkMail(v) != nil {
			return "", invalid(f.Name, "must be an address like name@example.org")
		}
	case TypePhone:
		if err := checkPhones(f.Name, []string{v}); err != nil {
			return "", err
		}
	case TypeURL:
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || strings.ContainsAny(v, " \t") {
			return "", invalid(f.Name, "must be an address that starts with https:// or http://")
		}
	}
	for _, r := range v {
		if unicode.IsControl(r) {
			return "", invalid(f.Name, "must be one line without control characters")
		}
	}
	return v, nil
}

// text checks a value of a text field: lines and tabs, no other control
// characters.
func (f *Field) text(v string) (string, error) {
	v = strings.ReplaceAll(v, "\r\n", "\n")
	for _, r := range v {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return "", invalid(f.Name, "must be text without control characters")
		}
	}
	return v, nil
}

// scalar checks a value of an integer, boolean or date field.
func (f *Field) scalar(v string) (string, error) {
	switch f.Type {
	case TypeInteger:
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return "", invalid(f.Name, "must be a whole number")
		}
		return strconv.FormatInt(n, 10), nil
	case TypeBoolean:
		switch strings.ToUpper(v) {
		case "TRUE":
			return "TRUE", nil
		case "FALSE":
			return "FALSE", nil
		}
		return "", invalid(f.Name, "must be true or false")
	}
	t, err := time.Parse(time.DateOnly, v)
	if err != nil {
		return "", invalid(f.Name, "must be a date such as 2027-03-01")
	}
	return t.Format(time.DateOnly), nil
}

// ldapValue is a stored value as the profiles show it: a date in
// generalized time (SPEC §25.5); the other types as stored.
func (f *Field) ldapValue(v string) string {
	if f.Type == TypeDate {
		return strings.ReplaceAll(v, "-", "") + "000000Z"
	}
	return v
}

// def returns the definition of a custom field that is not deleted. The
// caller holds mu.
func (d *Directory) def(name string) *Field {
	if f := d.fields[fold(name)]; f != nil && f.Deleted == nil {
		return f
	}
	return nil
}

// applyFields sets the values of the custom fields in in on n and returns
// the names of the fields whose values changed. The caller holds mu.
func (d *Directory) applyFields(n *entry, in map[string][]string) ([]string, error) {
	names := make([]string, 0, len(in))
	for name := range in {
		names = append(names, name)
	}
	slices.Sort(names)
	var changed []string
	for _, name := range names {
		f := d.fields[fold(name)]
		switch {
		case f == nil || f.Kind != n.Kind:
			return nil, invalid(name, "no such field for a %s", n.Kind)
		case f.Deleted != nil:
			return nil, invalid(name, "the field is deleted")
		}
		vals := in[name]
		vals = trimList(&vals)
		if len(vals) > 1 && !f.Multi {
			return nil, invalid(f.Name, "has one value")
		}
		if len(vals) > maxFieldValues {
			return nil, invalid(f.Name, "at most %d values", maxFieldValues)
		}
		seen := make(map[string]bool, len(vals))
		for i, v := range vals {
			nv, err := f.normalize(v)
			if err != nil {
				return nil, err
			}
			if seen[foldValue(nv)] {
				return nil, invalid(f.Name, "holds the same value twice")
			}
			seen[foldValue(nv)] = true
			vals[i] = nv
		}
		if slices.Equal(vals, n.Fields[f.Name]) {
			continue
		}
		if len(vals) == 0 {
			delete(n.Fields, f.Name)
		} else {
			if n.Fields == nil {
				n.Fields = map[string][]string{}
			}
			n.Fields[f.Name] = vals
		}
		changed = append(changed, f.Name)
	}
	if len(n.Fields) == 0 {
		n.Fields = nil
	}
	return changed, nil
}

// foldValue is the form the values of a custom field are compared in: case
// is ignored.
func foldValue(v string) string { return strings.ToLower(v) }

// checkFields refuses an entry without a value of a required field or
// with a value of a unique field another entry has. The caller holds mu.
func (d *Directory) checkFields(n *entry) error {
	for _, f := range d.fields {
		if f.Kind != n.Kind || f.Deleted != nil {
			continue
		}
		vals := n.Fields[f.Name]
		if f.Required && len(vals) == 0 {
			return invalid(f.Name, "is required")
		}
		if !f.Unique || len(vals) == 0 {
			continue
		}
		mine := make(map[string]bool, len(vals))
		for _, v := range vals {
			mine[foldValue(v)] = true
		}
		for id, e := range d.entries {
			if id == n.ID || e.Kind != n.Kind {
				continue
			}
			for _, v := range e.Fields[f.Name] {
				if mine[foldValue(v)] {
					return &FieldError{Field: f.Name, Msg: "another entry has this value", Err: ErrExists}
				}
			}
		}
	}
	return nil
}

// fieldAttrs adds the values of the custom fields of e that are not
// deleted. The caller holds mu.
func (d *Directory) fieldAttrs(e *entry, attrs map[string][]string) {
	for name, vals := range e.Fields {
		f := d.def(name)
		if f == nil || len(vals) == 0 {
			continue
		}
		out := make([]string, len(vals))
		for i, v := range vals {
			out[i] = f.ldapValue(v)
		}
		attrs[f.Name] = out
	}
}

// fieldValues is the API form of the values of e: the fields that are not
// deleted. The caller holds mu.
func (d *Directory) fieldValues(e *entry) map[string][]string {
	var out map[string][]string
	for name, vals := range e.Fields {
		if f := d.def(name); f != nil && len(vals) > 0 {
			if out == nil {
				out = map[string][]string{}
			}
			out[f.Name] = slices.Clone(vals)
		}
	}
	return out
}

// stats counts, for the field f, the entries with a value, without a
// value, with more than one value, with a value longer than limit (when
// limit > 0) and the entries whose values another entry also has. The
// caller holds mu.
type fieldStats struct {
	with, without, multi, longer, shared int
}

func (d *Directory) stats(f *Field, limit int) fieldStats {
	var s fieldStats
	owners := map[string]string{}
	sharedBy := map[string]bool{}
	for id, e := range d.entries {
		if e.Kind != f.Kind {
			continue
		}
		vals := e.Fields[f.Name]
		if len(vals) == 0 {
			s.without++
			continue
		}
		s.with++
		if len(vals) > 1 {
			s.multi++
		}
		long := false
		for _, v := range vals {
			long = long || (limit > 0 && utf8.RuneCountInString(v) > limit)
			k := foldValue(v)
			if o, ok := owners[k]; ok && o != id {
				sharedBy[o], sharedBy[id] = true, true
			} else {
				owners[k] = id
			}
		}
		if long {
			s.longer++
		}
	}
	s.shared = len(sharedBy)
	return s
}

// Fields lists the field definitions of kind ("" for both), deleted ones
// included, by kind and name.
func (d *Directory) Fields(kind string) ([]Field, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if !d.loaded {
		return nil, ErrUnavailable
	}
	out := make([]Field, 0, len(d.fields))
	for _, f := range d.fields {
		if kind == "" || f.Kind == kind {
			out = append(out, d.fieldView(f))
		}
	}
	slices.SortFunc(out, func(a, b Field) int {
		if a.Kind != b.Kind {
			return strings.Compare(a.Kind, b.Kind)
		}
		return strings.Compare(fold(a.Name), fold(b.Name))
	})
	return out, nil
}

// Field returns one field definition by name, case ignored.
func (d *Directory) Field(name string) (Field, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	f, err := d.getField(name)
	if err != nil {
		return Field{}, err
	}
	return d.fieldView(f), nil
}

// getField returns the definition name. The caller holds mu.
func (d *Directory) getField(name string) (*Field, error) {
	if !d.loaded {
		return nil, ErrUnavailable
	}
	f := d.fields[fold(strings.TrimSpace(name))]
	if f == nil {
		return nil, fmt.Errorf("field: %w", ErrNotFound)
	}
	return f, nil
}

// fieldView is the API form of f. The caller holds mu.
func (d *Directory) fieldView(f *Field) Field {
	v := *f
	if f.Deleted != nil {
		t := *f.Deleted
		v.Deleted = &t
	}
	v.Entries = d.stats(f, 0).with
	return v
}

// CreateField defines a custom field. A required field cannot be created
// while entries of its kind exist: they would have no value.
func (d *Directory) CreateField(in FieldInput, by string) (Field, error) {
	d.mu.Lock()
	f, evs, err := d.createField(in, by)
	d.mu.Unlock()
	d.emit(evs)
	return f, err
}

func (d *Directory) createField(in FieldInput, by string) (Field, []events.Event, error) {
	if !d.loaded {
		return Field{}, nil, ErrUnavailable
	}
	name := trim(in.Name)
	if err := checkFieldName(name); err != nil {
		return Field{}, nil, err
	}
	if old := d.fields[fold(name)]; old != nil {
		if old.Deleted != nil {
			return Field{}, nil, &FieldError{Field: "name", Msg: "a deleted field has this name: restore it", Err: ErrExists}
		}
		return Field{}, nil, &FieldError{Field: "name", Msg: "another field has this name", Err: ErrExists}
	}
	now := d.o.Now().UTC()
	f := &Field{Name: name, Kind: trim(in.Kind), Type: trim(in.Type), Personal: true, Created: now, Modified: now, Version: 1}
	f.apply(in)
	if err := checkDef(f); err != nil {
		return Field{}, nil, err
	}
	n := 0
	for _, g := range d.fields {
		if g.Kind == f.Kind {
			n++
		}
	}
	if n >= maxFieldsPerKind {
		return Field{}, nil, invalid("name", "at most %d fields for a %s", maxFieldsPerKind, f.Kind)
	}
	if s := d.stats(f, 0); f.Required && s.without > 0 {
		return Field{}, nil, conflict("required", s.without, "entries of this kind exist: create the field optional, fill it, then make it required")
	}
	c := change{defs: d.withDef(f)}
	c.fieldEvent(f, ActionCreate, fieldProps(nil, f), by)
	evs, err := d.commit(c)
	if err != nil {
		return Field{}, nil, err
	}
	return d.fieldView(d.fields[fold(name)]), evs, nil
}

// apply sets the labels, the flags and the length of in on f.
func (f *Field) apply(in FieldInput) {
	if in.Labels != nil {
		f.Labels = Labels{EN: strings.TrimSpace(in.Labels.EN), UK: strings.TrimSpace(in.Labels.UK)}
	}
	for _, b := range []struct {
		p   *bool
		dst *bool
	}{{in.Multi, &f.Multi}, {in.Required, &f.Required}, {in.Unique, &f.Unique}, {in.Personal, &f.Personal},
		{in.SelfService, &f.SelfService}} {
		if b.p != nil {
			*b.dst = *b.p
		}
	}
	if in.MaxLength != nil {
		f.MaxLength = *in.MaxLength
	}
}

// UpdateField changes a field definition. A change the values do not
// allow is refused with the number of entries in the way; a new type of a
// field with values needs Confirm and converts every value (SPEC §25.5).
func (d *Directory) UpdateField(name string, in FieldInput, by string) (Field, error) {
	d.mu.Lock()
	f, evs, err := d.updateField(name, in, by)
	d.mu.Unlock()
	d.emit(evs)
	return f, err
}

func (d *Directory) updateField(name string, in FieldInput, by string) (Field, []events.Event, error) {
	old, err := d.getField(name)
	if err != nil {
		return Field{}, nil, err
	}
	if in.Version != nil && *in.Version != old.Version {
		return Field{}, nil, ErrChanged
	}
	if in.Name != nil && strings.TrimSpace(*in.Name) != old.Name {
		return Field{}, nil, invalid("name", "a field is not renamed: applications read it by its name")
	}
	if in.Kind != nil && strings.TrimSpace(*in.Kind) != old.Kind {
		return Field{}, nil, invalid("kind", "does not change")
	}
	f := *old
	if in.Type != nil {
		f.Type = strings.TrimSpace(*in.Type)
	}
	f.apply(in)
	if f.Type != old.Type && in.MaxLength == nil && fieldTypes[f.Type] == 0 {
		f.MaxLength = 0
	}
	if err := checkDef(&f); err != nil {
		return Field{}, nil, err
	}
	props := fieldProps(old, &f)
	if len(props) == 0 {
		return d.fieldView(old), nil, nil
	}
	puts, err := d.fitValues(old, &f, in.Confirm)
	if err != nil {
		return Field{}, nil, err
	}
	f.Version++
	f.Modified = d.o.Now().UTC()
	c := change{defs: d.withDef(&f), put: puts}
	for _, e := range puts {
		d.touch(e)
		c.record(e, ActionUpdate, []string{f.Name}, by)
	}
	c.fieldEvent(&f, ActionUpdate, props, by)
	evs, err := d.commit(c)
	if err != nil {
		return Field{}, nil, err
	}
	return d.fieldView(d.fields[fold(f.Name)]), evs, nil
}

// fitValues checks that the values of the field old fit its new
// definition f and returns the entries whose values a new type converts.
// The caller holds mu.
func (d *Directory) fitValues(old, f *Field, confirm *int) ([]*entry, error) {
	limit := 0
	if f.length() > 0 && (old.length() == 0 || f.length() < old.length()) {
		limit = f.length()
	}
	s := d.stats(old, limit)
	switch {
	case f.Required && !old.Required && s.without > 0:
		return nil, conflict("required", s.without, "entries have no value: fill them first")
	case f.Unique && !old.Unique && s.shared > 0:
		return nil, conflict("unique", s.shared, "entries share a value with another entry")
	case !f.Multi && old.Multi && s.multi > 0:
		return nil, conflict("multi", s.multi, "entries have more than one value")
	case f.Type == old.Type && limit > 0 && s.longer > 0:
		return nil, conflict("max_length", s.longer, "entries have a longer value")
	case f.Type == old.Type || s.with == 0:
		return nil, nil
	}
	if confirm == nil || *confirm != s.with {
		return nil, &ConfirmError{Count: s.with, Msg: fmt.Sprintf("a new type converts the values of %d entries: confirm with that number", s.with)}
	}
	return d.convert(old.Name, f)
}

// convert returns the entries of kind f.Kind with their values of the
// field name in the form of the definition f. It is refused when a value
// does not convert, or when f is unique and two entries would share a
// value. The caller holds mu.
func (d *Directory) convert(name string, f *Field) ([]*entry, error) {
	var puts []*entry
	failed := 0
	owners, shared := map[string]string{}, map[string]bool{}
	for id, e := range d.entries {
		vals := e.Fields[name]
		if e.Kind != f.Kind || len(vals) == 0 {
			continue
		}
		n := e.clone()
		ok := true
		for i, v := range vals {
			nv, err := f.normalize(v)
			if err != nil {
				ok = false
				break
			}
			n.Fields[name][i] = nv
			if o, dup := owners[foldValue(nv)]; dup && o != id {
				shared[o], shared[id] = true, true
			}
			owners[foldValue(nv)] = id
		}
		switch {
		case !ok:
			failed++
		case !slices.Equal(n.Fields[name], vals):
			puts = append(puts, n)
		}
	}
	if failed > 0 {
		return nil, conflict("type", failed, "entries have values that are not of the new type")
	}
	if f.Unique && len(shared) > 0 {
		return nil, conflict("unique", len(shared), "entries would share a value after the conversion")
	}
	return puts, nil
}

// DeleteField deletes a field definition. Without values the definition
// is removed; with values the field needs confirm, the number of entries
// with values, and is marked deleted: applications and the API no longer
// see it, its values are kept, and RestoreField brings it back.
func (d *Directory) DeleteField(name string, confirm *int, by string) (Field, error) {
	d.mu.Lock()
	f, evs, err := d.deleteField(name, confirm, by)
	d.mu.Unlock()
	d.emit(evs)
	return f, err
}

func (d *Directory) deleteField(name string, confirm *int, by string) (Field, []events.Event, error) {
	old, err := d.getField(name)
	if err != nil {
		return Field{}, nil, err
	}
	if old.Deleted != nil {
		return d.fieldView(old), nil, nil
	}
	n := d.stats(old, 0).with
	f := *old
	c := change{}
	if n == 0 {
		c.defs = d.withoutDef(old)
	} else {
		if confirm == nil || *confirm != n {
			return Field{}, nil, &ConfirmError{Count: n, Msg: fmt.Sprintf("%d entries have values of this field: confirm with that number", n)}
		}
		now := d.o.Now().UTC()
		f.Deleted, f.Modified = &now, now
		f.Version++
		c.defs = d.withDef(&f)
	}
	c.fieldEvent(&f, ActionDelete, []string{}, by)
	evs, err := d.commit(c)
	if err != nil {
		return Field{}, nil, err
	}
	f.Entries = n
	return f, evs, nil
}

// RestoreField brings back a field marked deleted with its values. It is
// refused while the values break a rule of the definition.
func (d *Directory) RestoreField(name, by string) (Field, error) {
	d.mu.Lock()
	f, evs, err := d.restoreField(name, by)
	d.mu.Unlock()
	d.emit(evs)
	return f, err
}

func (d *Directory) restoreField(name, by string) (Field, []events.Event, error) {
	old, err := d.getField(name)
	if err != nil {
		return Field{}, nil, err
	}
	if old.Deleted == nil {
		return d.fieldView(old), nil, nil
	}
	s := d.stats(old, 0)
	switch {
	case old.Required && s.without > 0:
		return Field{}, nil, conflict("required", s.without, "entries have no value: make the field optional first")
	case old.Unique && s.shared > 0:
		return Field{}, nil, conflict("unique", s.shared, "entries share a value with another entry")
	}
	f := *old
	f.Deleted = nil
	f.Version++
	f.Modified = d.o.Now().UTC()
	c := change{defs: d.withDef(&f)}
	c.fieldEvent(&f, ActionRestore, []string{}, by)
	evs, err := d.commit(c)
	if err != nil {
		return Field{}, nil, err
	}
	return d.fieldView(d.fields[fold(f.Name)]), evs, nil
}

// withDef returns the definitions with f put in. The caller holds mu.
func (d *Directory) withDef(f *Field) map[string]*Field {
	m := make(map[string]*Field, len(d.fields)+1)
	for k, v := range d.fields {
		m[k] = v
	}
	c := *f
	c.Entries = 0
	m[fold(f.Name)] = &c
	return m
}

// withoutDef returns the definitions without f. The caller holds mu.
func (d *Directory) withoutDef(f *Field) map[string]*Field {
	m := make(map[string]*Field, len(d.fields))
	for k, v := range d.fields {
		if k != fold(f.Name) {
			m[k] = v
		}
	}
	return m
}

// fieldProps names the properties of a definition that differ between
// old and f; all set ones when old is nil.
func fieldProps(old, f *Field) []string {
	if old == nil {
		old = &Field{}
	}
	var p []string
	for _, c := range []struct {
		name string
		diff bool
	}{
		{"labels", old.Labels != f.Labels}, {"type", old.Type != f.Type}, {"multi", old.Multi != f.Multi},
		{"required", old.Required != f.Required}, {"unique", old.Unique != f.Unique},
		{"max_length", old.MaxLength != f.MaxLength}, {"personal", old.Personal != f.Personal},
		{"self_service", old.SelfService != f.SelfService},
	} {
		if c.diff {
			p = append(p, c.name)
		}
	}
	if p == nil {
		p = []string{}
	}
	return p
}
