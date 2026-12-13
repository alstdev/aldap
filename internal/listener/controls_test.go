package listener

import (
	"errors"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// control builds a Control element from its parts; nil leaves a part out.
func control(oid string, crit *bool, value *string) *ber.Packet {
	p := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "Control")
	p.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, oid, "controlType"))
	if crit != nil {
		p.AppendChild(ber.NewBoolean(ber.ClassUniversal, ber.TypePrimitive, ber.TagBoolean, *crit, "criticality"))
	}
	if value != nil {
		p.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, *value, "controlValue"))
	}
	return p
}

// withControls is bindPacket with a Controls element.
func withControls(ctls ...*ber.Packet) []byte {
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationBindRequest, nil, "Bind")
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 3, "version"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "cn=x", "name"))
	op.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, "pw", "password"))
	p := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAPMessage")
	p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 2, "messageID"))
	p.AppendChild(op)
	cs := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "Controls")
	for _, c := range ctls {
		cs.AppendChild(c)
	}
	p.AppendChild(cs)
	return p.Bytes()
}

// TestParseMessage_RequestControls: a request control is read as its type,
// criticality and value; one the server does not act on is accepted with any
// value or none, so the bind of SSSD and OpenLDAP with the password policy
// request control (no value) is not refused as malformed. The paged results
// control is decoded strictly as before, and a broken Control is malformed.
func TestParseMessage_RequestControls(t *testing.T) {
	yes, no := true, false
	val, bad := "opaque", "not BER"
	ppolicy := ldap.NewControlBeheraPasswordPolicy().Encode() // as SSSD sends it: type only
	paging := ldap.NewControlPaging(25).Encode()
	extra := control("1.2.3.4", &no, &val)
	extra.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "x", "extra"))
	notOID := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "Control")
	notOID.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 1, "controlType"))
	for _, tc := range []struct {
		name string
		raw  []byte
		want []ldap.Control // nil: malformed
	}{
		{"ppolicy_request", withControls(ppolicy), []ldap.Control{&ldap.ControlString{ControlType: ldap.ControlTypeBeheraPasswordPolicy}}},
		{"ppolicy_critical", withControls(control(ldap.ControlTypeBeheraPasswordPolicy, &yes, nil)),
			[]ldap.Control{&ldap.ControlString{ControlType: ldap.ControlTypeBeheraPasswordPolicy, Criticality: true}}},
		{"unknown_with_value", withControls(control("1.2.3.4", &no, &val)), []ldap.Control{&ldap.ControlString{ControlType: "1.2.3.4", ControlValue: val}}},
		{"value_not_ber", withControls(control(ldap.ControlTypeBeheraPasswordPolicy, nil, &bad)),
			[]ldap.Control{&ldap.ControlString{ControlType: ldap.ControlTypeBeheraPasswordPolicy, ControlValue: bad}}},
		{"paging", withControls(paging, ppolicy), []ldap.Control{ldap.NewControlPaging(25), &ldap.ControlString{ControlType: ldap.ControlTypeBeheraPasswordPolicy}}},
		{"paging_without_value", withControls(control(ldap.ControlTypePaging, nil, nil)), nil},
		{"paging_value_not_ber", withControls(control(ldap.ControlTypePaging, nil, &bad)), nil},
		{"empty_type", withControls(control("", nil, nil)), nil},
		{"type_not_string", withControls(notOID), nil},
		{"extra_element", withControls(extra), nil},
		{"not_a_sequence", withControls(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "1.2.3", "x")), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, err := parseMessage(tc.raw)
			if tc.want == nil {
				if !errors.Is(err, ErrMalformed) {
					t.Fatalf("err = %v, want malformed", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if len(m.Controls) != len(tc.want) {
				t.Fatalf("controls = %d, want %d", len(m.Controls), len(tc.want))
			}
			for i, c := range m.Controls {
				if c.GetControlType() != tc.want[i].GetControlType() || c.String() != tc.want[i].String() {
					t.Errorf("control %d = %s, want %s", i, c, tc.want[i])
				}
			}
		})
	}
}

// TestBind_PasswordPolicyRequestControl: a client that sends the password
// policy request control with its bind, as SSSD does, is bound, and its
// connection goes on (before, the request was malformed and the connection
// ended with a Notice of Disconnection).
func TestBind_PasswordPolicyRequestControl(t *testing.T) {
	ts := start(t, Config{Profile: "p"})
	c := ts.dial(t)
	req := ldap.NewSimpleBindRequest("ok", "S3CR3T-pw", []ldap.Control{ldap.NewControlBeheraPasswordPolicy()})
	if _, err := c.SimpleBind(req); err != nil {
		t.Fatalf("bind with the password policy control: %v", err)
	}
	if _, err := c.Search(ldap.NewSearchRequest("ou=users,dc=x", ldap.ScopeBaseObject, 0, 0, 0, false, "(objectClass=*)", nil,
		[]ldap.Control{ldap.NewControlBeheraPasswordPolicy()})); err != nil {
		t.Fatalf("search on the same connection: %v", err)
	}
	ts.h.mu.Lock()
	defer ts.h.mu.Unlock()
	if len(ts.h.binds) != 1 || ts.h.binds[0] != "ok" {
		t.Errorf("binds = %q", ts.h.binds)
	}
}
