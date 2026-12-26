package listener

import (
	"errors"
	"runtime"
	"strings"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// pagingMessage is an Abandon request with a paged results control for each
// number of extra: its value holds that many empty elements more than the
// three of a control.
func pagingMessage(extra ...int) []byte {
	msg := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAPMessage")
	msg.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 1, "messageID"))
	msg.AppendChild(ber.NewInteger(ber.ClassApplication, ber.TypePrimitive, ldap.ApplicationAbandonRequest, 1, "abandon"))
	controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "controls")
	for _, n := range extra {
		value := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "value")
		value.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 10, "size"))
		value.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "cookie"))
		for range n {
			value.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "extra"))
		}
		text := string(value.Bytes())
		controls.AppendChild(control(ldap.ControlTypePaging, nil, &text))
	}
	msg.AppendChild(controls)
	return msg.Bytes()
}

// TestStage38f_ControlValueLimit (N56, scenario 549): the elements of the
// control value the server decodes count towards maxBERElements together with
// those of the message and of its other controls, and a value over the limit
// is refused before it is decoded.
func TestStage38f_ControlValueLimit(t *testing.T) {
	// The envelope, the message ID, the operation and the controls, and for
	// each control its sequence, type and value, and the three elements of
	// the value.
	const envelope, each = 4, 6
	for _, tc := range []struct {
		name  string
		extra []int
		ok    bool
	}{
		{"ordinary", []int{0}, true},
		{"at_the_limit", []int{maxBERElements - envelope - each}, true},
		{"over_the_limit", []int{maxBERElements - envelope - each + 1}, false},
		{"two_at_the_limit", []int{4000, maxBERElements - envelope - 2*each - 4000}, true},
		{"two_over_the_limit", []int{4000, maxBERElements - envelope - 2*each - 4000 + 1}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := pagingMessage(tc.extra...)
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			_, err := parseMessage(raw)
			runtime.ReadMemStats(&after)
			if tc.ok != (err == nil) || !tc.ok && !errors.Is(err, ErrMalformed) {
				t.Fatalf("err = %v, want accepted=%v", err, tc.ok)
			}
			if tc.name == "over_the_limit" && after.TotalAlloc-before.TotalAlloc > 4*uint64(len(raw)) {
				t.Errorf("a refused message of %d bytes allocated %d", len(raw), after.TotalAlloc-before.TotalAlloc)
			}
		})
	}
}

// TestStage38f_AttributeNames: a search asks for names of an ordinary length
// and number; more is refused, not kept anywhere.
func TestStage38f_AttributeNames(t *testing.T) {
	filter, err := ldap.CompileFilter("(cn=*)")
	if err != nil {
		t.Fatal(err)
	}
	names := func(n, size int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = strings.Repeat("a", size)
		}
		return out
	}
	for name, tt := range map[string]struct {
		attrs []string
		ok    bool
	}{
		"none":              {nil, true},
		"with an option":    {[]string{"*", "+", "1.1", "userCertificate;binary", "member;range=0-1499", "msDS-ReplAttributeMetaData;binary"}, true},
		"a name at limit":   {names(1, maxAttrName), true},
		"a name over limit": {append(names(3, 5), names(1, maxAttrName+1)...), false},
		"as many as may be": {names(maxAttrNames, 8), true},
		"one more":          {names(maxAttrNames+1, 8), false},
	} {
		m, err := parseRaw(searchWith(1, filter, tt.attrs...), 1<<20)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		req, err := parseSearch(m.Body)
		if tt.ok != (err == nil) || !tt.ok && !errors.Is(err, ErrMalformed) || tt.ok && len(req.Attrs) != len(tt.attrs) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
