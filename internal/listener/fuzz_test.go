package listener

import (
	"bufio"
	"bytes"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// FuzzParseMessage feeds arbitrary bytes through the bounded reader and the
// LDAPMessage decoder (TESTING.md: fuzz of the listener's BER input).
func FuzzParseMessage(f *testing.F) {
	f.Add(bindPacket(1, 3, "cn=x", "pw"))
	f.Add(extendedPacket(2, oidStartTLS))
	filter, _ := ldap.CompileFilter("(&(objectClass=user)(cn=a*))")
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchRequest, nil, "Search")
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "dc=x", "base"))
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, 2, "scope"))
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, 0, "deref"))
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 0, "size"))
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 0, "time"))
	op.AppendChild(ber.NewBoolean(ber.ClassUniversal, ber.TypePrimitive, ber.TagBoolean, false, "typesOnly"))
	op.AppendChild(filter)
	attrs := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "attrs")
	attrs.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "cn", "attr"))
	op.AppendChild(attrs)
	f.Add(envelope(3, op, []ldap.Control{ldap.NewControlPaging(100)}).Bytes())
	f.Add([]byte{0x30, 0x80})
	f.Add([]byte{0x30, 0x84, 0x7f, 0xff, 0xff, 0xff})
	f.Add([]byte{0x16, 0x03, 0x01})
	f.Fuzz(func(_ *testing.T, data []byte) {
		raw, err := readMessage(bufio.NewReader(bytes.NewReader(data)), 1<<16)
		if err != nil {
			return
		}
		m, err := parseMessage(raw)
		if err != nil {
			return
		}
		switch m.Op {
		case ldap.ApplicationBindRequest:
			_, _ = parseBind(m.Body)
		case ldap.ApplicationSearchRequest:
			if req, err := parseSearch(m.Body); err == nil {
				_ = encodeResult(m.ID, ldap.ApplicationSearchResultDone, Result{Code: 0, Controls: req.Controls})
			}
		case ldap.ApplicationExtendedRequest:
			_, _ = extendedName(m.Body)
		default:
		}
	})
}

// FuzzParsePasswordModify feeds arbitrary values of a Password Modify
// request (RFC 3062) through the decoder (TESTING.md 130).
func FuzzParsePasswordModify(f *testing.F) {
	f.Add(pmValue([2]any{ber.Tag(0), "uid=ann,dc=x"}, [2]any{ber.Tag(1), "old"}, [2]any{ber.Tag(2), "new"}))
	f.Add(pmValue([2]any{ber.Tag(2), "new"}))
	f.Add([]byte{})
	f.Add([]byte{0x30, 0x80})
	f.Add([]byte{0x30, 0x03, 0xa2, 0x01, 0x00})
	f.Fuzz(func(t *testing.T, value []byte) {
		req, err := parsePasswordModify(pmBody(value))
		if err == nil && (req == nil || req.Op != OpPasswordModify) {
			t.Fatalf("decoded without a request: %+v", req)
		}
	})
}

// FuzzParsePasswordReplace feeds arbitrary Modify requests through the
// reader, the decoder and the check of a password replace: only a replace
// of userPassword with one value is one (TESTING.md 130).
func FuzzParsePasswordReplace(f *testing.F) {
	f.Add(envelope(1, modifyBody("uid=ann,dc=x", change(ldap.ReplaceAttribute, "userPassword", "new")), nil).Bytes())
	f.Add(envelope(2, modifyBody("uid=ann,dc=x", change(ldap.ReplaceAttribute, "mail", "a@example.org")), nil).Bytes())
	f.Add([]byte{0x30, 0x06, 0x02, 0x01, 0x01, 0x66, 0x01, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		raw, err := readMessage(bufio.NewReader(bytes.NewReader(data)), 1<<16)
		if err != nil {
			return
		}
		m, err := parseMessage(raw)
		if err != nil || m.Op != ldap.ApplicationModifyRequest {
			return
		}
		req, ok := parsePasswordReplace(m.Body)
		if ok && (req.Op != OpModify || req.Old != nil) {
			t.Fatalf("a password replace %+v", req)
		}
	})
}
