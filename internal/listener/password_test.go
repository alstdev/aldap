package listener

import (
	"context"
	"errors"
	"sync"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"aldap/internal/events"
)

// changer is a fakeHandler that offers the change of the password when
// offer is set and records what it was asked.
type changer struct {
	*fakeHandler
	offer bool
	mu    sync.Mutex
	got   []PasswordChange
}

func (h *changer) ChangePassword(_ context.Context, _ *Conn, req *PasswordChange) (Result, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.got = append(h.got, PasswordChange{Op: req.Op, Identity: req.Identity, Old: append([]byte(nil), req.Old...), New: append([]byte(nil), req.New...)})
	if !h.offer {
		return Result{}, false
	}
	if string(req.New) == "weak" {
		return Result{Code: ldap.LDAPResultConstraintViolation, Diagnostic: "the password does not meet the policy"}, true
	}
	return Success, true
}

// pmValue encodes a PasswdModifyRequestValue with the given fields
// (tag → value).
func pmValue(fields ...[2]any) []byte {
	seq := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "PasswdModifyRequestValue")
	for _, f := range fields {
		seq.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, f[0].(ber.Tag), f[1].(string), "field"))
	}
	return seq.Bytes()
}

// pmBody is the body of a Password Modify request with value raw (nil:
// no value).
func pmBody(raw []byte) *ber.Packet {
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationExtendedRequest, nil, "Extended")
	op.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, oidPasswordModify, "requestName"))
	if raw != nil {
		v := ber.Encode(ber.ClassContext, ber.TypePrimitive, 1, nil, "requestValue")
		v.Data.Write(raw)
		op.AppendChild(v)
	}
	return reparse(op)
}

// reparse encodes and decodes p, as the reader would hand it over.
func reparse(p *ber.Packet) *ber.Packet {
	out, err := ber.DecodePacketErr(p.Bytes())
	if err != nil {
		panic(err)
	}
	return out
}

func TestParsePasswordModify(t *testing.T) {
	t.Parallel()
	ok := []struct {
		name string
		body *ber.Packet
		want PasswordChange
	}{
		{"no value", pmBody(nil), PasswordChange{Op: OpPasswordModify}},
		{"empty value", pmBody([]byte{}), PasswordChange{Op: OpPasswordModify}},
		{"all fields", pmBody(pmValue([2]any{ber.Tag(0), "uid=ann,ou=users,dc=x"}, [2]any{ber.Tag(1), "old-pw"}, [2]any{ber.Tag(2), "new-pw"})),
			PasswordChange{Op: OpPasswordModify, Identity: "uid=ann,ou=users,dc=x", Old: []byte("old-pw"), New: []byte("new-pw")}},
		{"new only", pmBody(pmValue([2]any{ber.Tag(2), "new-pw"})), PasswordChange{Op: OpPasswordModify, New: []byte("new-pw")}},
	}
	for _, tc := range ok {
		got, err := parsePasswordModify(tc.body)
		if err != nil || got.Op != tc.want.Op || got.Identity != tc.want.Identity || string(got.Old) != string(tc.want.Old) || string(got.New) != string(tc.want.New) {
			t.Errorf("%s: %+v %v", tc.name, got, err)
		}
	}
	constructed := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "v")
	constructed.AppendChild(ber.Encode(ber.ClassContext, ber.TypeConstructed, 2, nil, "new"))
	bad := map[string]*ber.Packet{
		"order":       pmBody(pmValue([2]any{ber.Tag(2), "new"}, [2]any{ber.Tag(1), "old"})),
		"twice":       pmBody(pmValue([2]any{ber.Tag(2), "a"}, [2]any{ber.Tag(2), "b"})),
		"unknown tag": pmBody(pmValue([2]any{ber.Tag(3), "x"})),
		"not BER":     pmBody([]byte{0x30, 0x05, 0x80}),
		"not a seq":   pmBody(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "x", "").Bytes()),
		"constructed": pmBody(constructed.Bytes()),
		"four fields": pmBody(pmValue([2]any{ber.Tag(0), "a"}, [2]any{ber.Tag(1), "b"}, [2]any{ber.Tag(2), "c"}, [2]any{ber.Tag(2), "d"})),
	}
	for name, body := range bad {
		if got, err := parsePasswordModify(body); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
}

// modifyBody is the body of a Modify request of dn with the changes.
func modifyBody(dn string, changes ...ldap.Change) *ber.Packet {
	req := ldap.NewModifyRequest(dn, nil)
	for _, c := range changes {
		switch c.Operation {
		case ldap.AddAttribute:
			req.Add(c.Modification.Type, c.Modification.Vals)
		case ldap.DeleteAttribute:
			req.Delete(c.Modification.Type, c.Modification.Vals)
		default:
			req.Replace(c.Modification.Type, c.Modification.Vals)
		}
	}
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationModifyRequest, nil, "Modify")
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, req.DN, "DN"))
	seq := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "Changes")
	for _, c := range req.Changes {
		ch := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "Change")
		ch.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, uint64(c.Operation), "Operation"))
		attr := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "Attribute")
		attr.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, c.Modification.Type, "Type"))
		set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "Vals")
		for _, v := range c.Modification.Vals {
			set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, "Val"))
		}
		attr.AppendChild(set)
		ch.AppendChild(attr)
		seq.AppendChild(ch)
	}
	op.AppendChild(seq)
	return reparse(op)
}

func change(op uint, attr string, vals ...string) ldap.Change {
	return ldap.Change{Operation: op, Modification: ldap.PartialAttribute{Type: attr, Vals: vals}}
}

func TestParsePasswordReplace(t *testing.T) {
	t.Parallel()
	got, ok := parsePasswordReplace(modifyBody("uid=ann,ou=users,dc=x", change(ldap.ReplaceAttribute, "userPassword", "new-pw")))
	if !ok || got.Op != OpModify || got.Identity != "uid=ann,ou=users,dc=x" || string(got.New) != "new-pw" || got.Old != nil {
		t.Fatalf("replace: %+v %v", got, ok)
	}
	if got, ok := parsePasswordReplace(modifyBody("uid=ann,dc=x", change(ldap.ReplaceAttribute, "USERPASSWORD", "x"))); !ok || string(got.New) != "x" {
		t.Fatalf("the attribute name ignores case: %+v %v", got, ok)
	}
	for name, body := range map[string]*ber.Packet{
		"add":          modifyBody("uid=ann,dc=x", change(ldap.AddAttribute, "userPassword", "x")),
		"delete":       modifyBody("uid=ann,dc=x", change(ldap.DeleteAttribute, "userPassword", "x")),
		"two values":   modifyBody("uid=ann,dc=x", change(ldap.ReplaceAttribute, "userPassword", "x", "y")),
		"no value":     modifyBody("uid=ann,dc=x", change(ldap.ReplaceAttribute, "userPassword")),
		"other attr":   modifyBody("uid=ann,dc=x", change(ldap.ReplaceAttribute, "mail", "x@example.org")),
		"two changes":  modifyBody("uid=ann,dc=x", change(ldap.ReplaceAttribute, "userPassword", "x"), change(ldap.ReplaceAttribute, "mail", "x@example.org")),
		"delete + add": modifyBody("uid=ann,dc=x", change(ldap.DeleteAttribute, "userPassword", "old"), change(ldap.AddAttribute, "userPassword", "new")),
		"no changes":   modifyBody("uid=ann,dc=x"),
	} {
		if got, ok := parsePasswordReplace(body); ok {
			t.Errorf("%s: a password change %+v", name, got)
		}
	}
}

// TestPasswordChange_Listener: a handler that does not offer the change
// gets the request and it is refused as a write; one that offers it
// answers it; any other Modify never reaches the handler.
func TestPasswordChange_Listener(t *testing.T) {
	t.Parallel()
	h := &changer{fakeHandler: &fakeHandler{}}
	ts := start(t, Config{Handler: h})
	c := ts.dial(t)
	if err := c.Bind("ok", "pw"); err != nil {
		t.Fatal(err)
	}
	mod := ldap.NewModifyRequest("uid=ok,dc=x", nil)
	mod.Replace("userPassword", []string{"new-pw"})
	other := ldap.NewModifyRequest("uid=ok,dc=x", nil)
	other.Replace("mail", []string{"ok@example.org"})

	// Not offered: both are refused as before, with op_denied.
	if _, err := c.PasswordModify(ldap.NewPasswordModifyRequest("", "old-pw", "new-pw")); !ldap.IsErrorWithCode(err, ldap.LDAPResultUnwillingToPerform) {
		t.Fatalf("password modify not offered: %v", err)
	}
	if err := c.Modify(mod); !ldap.IsErrorWithCode(err, ldap.LDAPResultUnwillingToPerform) {
		t.Fatalf("modify not offered: %v", err)
	}
	if evs := ts.ev.find(events.OpDenied); len(evs) != 2 || evs[0].Data["op"] != "extended" || evs[0].Data["oid"] != oidPasswordModify || evs[1].Data["op"] != "modify" {
		t.Fatalf("op_denied: %+v", evs)
	}

	// Offered: the handler answers.
	h.mu.Lock()
	h.offer = true
	h.mu.Unlock()
	if _, err := c.PasswordModify(ldap.NewPasswordModifyRequest("", "old-pw", "new-pw")); err != nil {
		t.Fatalf("password modify: %v", err)
	}
	if _, err := c.PasswordModify(ldap.NewPasswordModifyRequest("", "old-pw", "weak")); !ldap.IsErrorWithCode(err, ldap.LDAPResultConstraintViolation) {
		t.Fatalf("a refused password: %v", err)
	}
	if err := c.Modify(mod); err != nil {
		t.Fatalf("modify of userPassword: %v", err)
	}
	if err := c.Modify(other); !ldap.IsErrorWithCode(err, ldap.LDAPResultUnwillingToPerform) {
		t.Fatalf("another modify: %v", err)
	}
	h.mu.Lock()
	got := h.got
	h.mu.Unlock()
	if len(got) != 5 || got[2].Op != OpPasswordModify || string(got[2].Old) != "old-pw" || string(got[2].New) != "new-pw" ||
		got[4].Op != OpModify || got[4].Identity != "uid=ok,dc=x" || string(got[4].New) != "new-pw" {
		t.Fatalf("the handler got %+v", got)
	}
	if evs := ts.ev.find(events.OpDenied); len(evs) != 3 || evs[2].Data["op"] != "modify" {
		t.Fatalf("op_denied after the offered changes: %+v", evs)
	}
}

// TestPasswordChange_Malformed: a Password Modify whose value does not
// decode is answered protocolError, never reaches the handler, and the
// connection stays usable.
func TestPasswordChange_Malformed(t *testing.T) {
	t.Parallel()
	h := &changer{fakeHandler: &fakeHandler{}, offer: true}
	ts := start(t, Config{Handler: h})
	raw, rd := rawConn(t, ts.addr)
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationExtendedRequest, nil, "Extended")
	op.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, oidPasswordModify, "requestName"))
	v := ber.Encode(ber.ClassContext, ber.TypePrimitive, 1, nil, "requestValue")
	v.Data.Write([]byte{0x04, 0x01, 'x'})
	op.AppendChild(v)
	if _, err := raw.Write(envelope(1, op, nil).Bytes()); err != nil {
		t.Fatal(err)
	}
	m := readRaw(t, rd)
	if m.Op != ldap.ApplicationExtendedResponse || len(m.Body.Children) < 1 {
		t.Fatalf("answer: %+v", m)
	}
	if code, _ := m.Body.Children[0].Value.(int64); code != ldap.LDAPResultProtocolError {
		t.Fatalf("result code %d, want protocolError", code)
	}
	if _, err := raw.Write(extendedPacket(2, oidPasswordModify)); err != nil {
		t.Fatal(err)
	}
	if m := readRaw(t, rd); m.ID != 2 {
		t.Fatalf("the connection after a malformed request: %+v", m)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.got) != 1 || h.got[0].New != nil {
		t.Fatalf("the handler got %+v", h.got)
	}
}
