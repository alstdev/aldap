package listener

// Tests of Stage 38b, finding A-1: a critical control the server does not
// support for the operation (RFC 4511 §4.1.11).

import (
	"bufio"
	"net"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"aldap/internal/events"
)

// operation is a request body of the application tag with string fields.
func operation(tag ber.Tag, fields ...string) *ber.Packet {
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "op")
	for _, f := range fields {
		op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, f, "field"))
	}
	return op
}

// extended is an ExtendedRequest of the name.
func extended(name string) *ber.Packet {
	op := operation(ldap.ApplicationExtendedRequest)
	op.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, name, "requestName"))
	return op
}

// simpleBind is a BindRequest with a password.
func simpleBind(name string) *ber.Packet {
	op := operation(ldap.ApplicationBindRequest)
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 3, "version"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, "name"))
	op.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, "pw", "password"))
	return op
}

// searchAll is a SearchRequest for every entry under ou=users.
func searchAll(t *testing.T) *ber.Packet {
	t.Helper()
	op := operation(ldap.ApplicationSearchRequest, "ou=users,dc=x")
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, 2, "scope"))
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, 0, "deref"))
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 0, "size"))
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 0, "time"))
	op.AppendChild(ber.NewBoolean(ber.ClassUniversal, ber.TypePrimitive, ber.TagBoolean, false, "typesOnly"))
	f, err := ldap.CompileFilter("(objectClass=*)")
	if err != nil {
		t.Fatal(err)
	}
	op.AppendChild(f)
	op.AppendChild(ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "attributes"))
	return op
}

// wire is a raw connection that sends requests with controls.
type wire struct {
	nc net.Conn
	r  *bufio.Reader
	id int64
}

// send writes one request and returns the tag and the resultCode of its
// final answer; without an answer (abandon) want is false.
func (w *wire) send(t *testing.T, op *ber.Packet, want bool, ctls ...*ber.Packet) (ber.Tag, int) {
	t.Helper()
	w.id++
	p := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAPMessage")
	p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, w.id, "messageID"))
	p.AppendChild(op)
	if len(ctls) > 0 {
		cs := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "Controls")
		for _, c := range ctls {
			cs.AppendChild(c)
		}
		p.AppendChild(cs)
	}
	if _, err := w.nc.Write(p.Bytes()); err != nil {
		t.Fatal(err)
	}
	for want {
		a, err := ber.ReadPacket(w.r)
		if err != nil {
			t.Fatalf("answer: %v", err)
		}
		if id := a.Children[0].Value.(int64); id != w.id {
			t.Fatalf("answer to message %d, want %d", id, w.id)
		}
		if a.Children[1].Tag != ldap.ApplicationSearchResultEntry {
			return a.Children[1].Tag, int(a.Children[1].Children[0].Value.(int64))
		}
	}
	return 0, 0
}

// TestAudit38_A1_CriticalControl: a request with a critical control the
// server does not support for its operation is answered with
// unavailableCriticalExtension and not performed; without the criticality
// the control changes nothing. An abandon ignores it.
func TestAudit38_A1_CriticalControl(t *testing.T) {
	const proxied = "2.16.840.1.113730.3.4.18"
	yes, no := true, false
	value := "dn:cn=other,dc=x"
	page := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "realSearchControlValue")
	page.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 5, "size"))
	page.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "cookie"))
	pageValue := string(page.Bytes())
	modify := func() *ber.Packet {
		return modifyBody("cn=ok,ou=users,dc=x", change(ldap.ReplaceAttribute, "userPassword", "new-pw"))
	}
	const critical = ldap.LDAPResultUnavailableCriticalExtension
	for _, tc := range []struct {
		name   string
		op     func() *ber.Packet
		answer ber.Tag
		plain  int // resultCode when the control is not critical
		denied bool
	}{
		{"bind", func() *ber.Packet { return simpleBind("ok") }, ldap.ApplicationBindResponse, ldap.LDAPResultSuccess, false},
		{"search", func() *ber.Packet { return searchAll(t) }, ldap.ApplicationSearchResultDone, ldap.LDAPResultSuccess, false},
		{"modify", modify, ldap.ApplicationModifyResponse, ldap.LDAPResultSuccess, true},
		{"add", func() *ber.Packet { return operation(ldap.ApplicationAddRequest, "cn=n,dc=x") }, ldap.ApplicationAddResponse, ldap.LDAPResultUnwillingToPerform, true},
		{"modify_dn", func() *ber.Packet { return operation(ldap.ApplicationModifyDNRequest, "cn=n,dc=x", "cn=m") }, ldap.ApplicationModifyDNResponse, ldap.LDAPResultUnwillingToPerform, true},
		{"compare", func() *ber.Packet { return operation(ldap.ApplicationCompareRequest, "cn=n,dc=x") }, ldap.ApplicationCompareResponse, ldap.LDAPResultCompareFalse, true},
		{"password_modify", func() *ber.Packet { return pmBody(pmValue([2]any{ber.Tag(2), "new-pw"})) }, ldap.ApplicationExtendedResponse, ldap.LDAPResultSuccess, true},
		{"extended", func() *ber.Packet { return extended("1.2.3.4") }, ldap.ApplicationExtendedResponse, ldap.LDAPResultUnwillingToPerform, true},
		{"starttls", func() *ber.Packet { return extended(oidStartTLS) }, ldap.ApplicationExtendedResponse, ldap.LDAPResultUnwillingToPerform, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &changer{fakeHandler: &fakeHandler{}, offer: true}
			ts := start(t, Config{Profile: "p", Handler: h})
			nc, r := rawConn(t, ts.addr)
			w := &wire{nc: nc, r: r}
			calls := func() int {
				h.fakeHandler.mu.Lock()
				defer h.fakeHandler.mu.Unlock()
				h.mu.Lock()
				defer h.mu.Unlock()
				return len(h.binds) + len(h.searches) + len(h.got)
			}
			if tag, code := w.send(t, tc.op(), true, control(proxied, &no, &value)); tag != tc.answer || code != tc.plain {
				t.Fatalf("not critical: answer %d code %d, want %d code %d", tag, code, tc.answer, tc.plain)
			}
			before, denied := calls(), len(ts.ev.find(events.OpDenied))
			for name, ctls := range map[string][]*ber.Packet{
				"alone":  {control(proxied, &yes, &value)},
				"second": {control(proxied, &no, &value), control("1.2.3.4", &yes, nil)},
			} {
				if tag, code := w.send(t, tc.op(), true, ctls...); tag != tc.answer || code != critical {
					t.Errorf("critical, %s: answer %d code %d, want %d code %d", name, tag, code, tc.answer, critical)
				}
			}
			if n := calls(); n != before {
				t.Errorf("the operation was performed: %d calls of the handler", n-before)
			}
			if n := len(ts.ev.find(events.OpDenied)) - denied; tc.denied && n != 2 || !tc.denied && n != 0 {
				t.Errorf("op_denied events = %d (denied operation: %v)", n, tc.denied)
			}
			// Paged results is supported on a search only.
			wantPaged := critical
			if tc.name == "search" {
				wantPaged = ldap.LDAPResultSuccess
			}
			if _, code := w.send(t, tc.op(), true, control(ldap.ControlTypePaging, &yes, &pageValue)); code != wantPaged {
				t.Errorf("critical paged results: code %d, want %d", code, wantPaged)
			}
			// The connection goes on, an abandon included.
			abandon := ber.NewInteger(ber.ClassApplication, ber.TypePrimitive, ldap.ApplicationAbandonRequest, 1, "abandon")
			w.send(t, abandon, false, control(proxied, &yes, &value))
			if _, code := w.send(t, searchAll(t), true); code != ldap.LDAPResultSuccess {
				t.Errorf("the next search: code %d", code)
			}
		})
	}
}

// TestAudit38_A1_BindResets: a bind refused for a critical control leaves
// the connection anonymous, as every bind that fails.
func TestAudit38_A1_BindResets(t *testing.T) {
	yes := true
	ts := start(t, Config{Profile: "p"})
	nc, r := rawConn(t, ts.addr)
	w := &wire{nc: nc, r: r}
	if _, code := w.send(t, simpleBind("ok"), true); code != ldap.LDAPResultSuccess {
		t.Fatalf("bind: %d", code)
	}
	if _, code := w.send(t, simpleBind("ok"), true, control("1.2.3.4", &yes, nil)); code != ldap.LDAPResultUnavailableCriticalExtension {
		t.Fatalf("bind with a critical control: %d", code)
	}
	w.send(t, extended("1.2.3.4"), true)
	ev := ts.ev.find(events.OpDenied)
	if len(ev) != 1 || ev[0].Account != "" {
		t.Errorf("the connection is still bound: %+v", ev)
	}
}
