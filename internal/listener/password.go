package listener

// This file: the change of the own password over LDAP (SPEC §26.4):
// Password Modify (RFC 3062) and a Modify that replaces userPassword. The
// listener decodes both; a Handler that implements PasswordChanger
// decides. Without one, or when it does not offer the change, both are
// refused like every other write (op_denied).

import (
	"context"
	"fmt"
	"strings"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// oidPasswordModify is the Password Modify extended operation (RFC 3062).
const oidPasswordModify = "1.3.6.1.4.1.4203.1.11.1"

// Kinds of a PasswordChange (op_denied data.op of a refusal).
const (
	OpPasswordModify = "password_modify"
	OpModify         = "modify"
)

// PasswordChange is a decoded request to change a password.
type PasswordChange struct {
	// Op is OpPasswordModify or OpModify.
	Op string
	// Identity is the userIdentity of Password Modify ("" without one:
	// the bound user) or the object DN of a Modify.
	Identity string
	// Old is the oldPasswd of Password Modify; nil without one and for a
	// Modify.
	Old []byte
	// New is the new password; nil when Password Modify asks the server
	// to generate one.
	New []byte
}

// wipe zeroes the passwords of the request.
func (p *PasswordChange) wipe() {
	wipe(p.Old)
	wipe(p.New)
}

// PasswordChanger is a Handler that may let a bound user change its own
// password over LDAP.
type PasswordChanger interface {
	// ChangePassword answers the request. offered is false when the change
	// is not offered on this connection: the request is then refused as a
	// write, as before.
	ChangePassword(ctx context.Context, c *Conn, req *PasswordChange) (res Result, offered bool)
}

// parsePasswordModify decodes the value of a Password Modify request:
// PasswdModifyRequestValue ::= SEQUENCE { userIdentity [0] OCTET STRING
// OPTIONAL, oldPasswd [1] OCTET STRING OPTIONAL, newPasswd [2] OCTET
// STRING OPTIONAL }. A request without a value asks to change the
// password of the bound user to a generated one.
func parsePasswordModify(body *ber.Packet) (*PasswordChange, error) {
	req := &PasswordChange{Op: OpPasswordModify}
	switch len(body.Children) {
	case 1:
		return req, nil
	case 2:
	default:
		return nil, fmt.Errorf("%w: password modify request", ErrMalformed)
	}
	v := body.Children[1]
	if v.ClassType != ber.ClassContext || v.Tag != 1 || v.TagType != ber.TypePrimitive {
		return nil, fmt.Errorf("%w: password modify value", ErrMalformed)
	}
	raw := v.Data.Bytes()
	if len(raw) == 0 {
		return req, nil
	}
	if err := req.decodeValue(raw); err != nil {
		return nil, err
	}
	return req, nil
}

// decodeValue fills req from a PasswdModifyRequestValue: the fields are
// optional, primitive and in the order of their tags.
func (p *PasswordChange) decodeValue(raw []byte) error {
	if err := scanBER(raw); err != nil {
		return fmt.Errorf("%w: password modify value: %w", ErrMalformed, err)
	}
	seq, err := ber.DecodePacketErr(raw)
	if err != nil {
		return fmt.Errorf("%w: password modify value: %w", ErrMalformed, err)
	}
	if seq.ClassType != ber.ClassUniversal || seq.Tag != ber.TagSequence || seq.TagType != ber.TypeConstructed || len(seq.Children) > 3 {
		return fmt.Errorf("%w: password modify value", ErrMalformed)
	}
	last := ber.Tag(0)
	for i, f := range seq.Children {
		if f.ClassType != ber.ClassContext || f.TagType != ber.TypePrimitive || f.Tag > 2 || (i > 0 && f.Tag <= last) {
			return fmt.Errorf("%w: password modify field", ErrMalformed)
		}
		last = f.Tag
		b := append([]byte(nil), f.Data.Bytes()...)
		if f.Tag == 0 {
			p.Identity = string(b)
			continue
		}
		if f.Tag == 1 {
			p.Old = b
			continue
		}
		p.New = b
	}
	return nil
}

// parsePasswordReplace decodes a Modify request that replaces
// userPassword with one value and changes nothing else; ok is false for
// any other Modify, which stays refused as a write.
func parsePasswordReplace(body *ber.Packet) (req *PasswordChange, ok bool) {
	if len(body.Children) != 2 {
		return nil, false
	}
	dn, isStr := body.Children[0].Value.(string)
	changes := body.Children[1]
	if !isStr || changes.ClassType != ber.ClassUniversal || changes.Tag != ber.TagSequence || len(changes.Children) != 1 {
		return nil, false
	}
	ch := changes.Children[0]
	if ch.Tag != ber.TagSequence || len(ch.Children) != 2 {
		return nil, false
	}
	op, isInt := ch.Children[0].Value.(int64)
	attr := ch.Children[1]
	if !isInt || op != ldap.ReplaceAttribute || attr.Tag != ber.TagSequence || len(attr.Children) != 2 {
		return nil, false
	}
	name, isStr := attr.Children[0].Value.(string)
	vals := attr.Children[1]
	if !isStr || !strings.EqualFold(name, "userPassword") || vals.Tag != ber.TagSet || len(vals.Children) != 1 {
		return nil, false
	}
	return &PasswordChange{Op: OpModify, Identity: dn, New: append([]byte(nil), vals.Children[0].Data.Bytes()...)}, true
}

// handlePasswordModify answers Password Modify through the handler, or
// refuses it as a write.
func (g *generation) handlePasswordModify(ctx context.Context, c *Conn, m *message) bool {
	pc, ok := g.cfg.Handler.(PasswordChanger)
	if !ok {
		return g.deny(c, m, oidPasswordModify)
	}
	req, err := parsePasswordModify(m.Body)
	if err != nil {
		return c.write(encodeExtended(m.ID, Result{Code: ldap.LDAPResultProtocolError, Diagnostic: "malformed password modify request"}, ""), g.cfg.WriteTimeout) == nil
	}
	defer req.wipe()
	res, offered := pc.ChangePassword(ctx, c, req)
	if !offered {
		return g.deny(c, m, oidPasswordModify)
	}
	return c.write(encodeExtended(m.ID, res, ""), g.cfg.WriteTimeout) == nil
}

// handleModify answers a Modify that replaces userPassword through the
// handler; every other Modify is refused as a write.
func (g *generation) handleModify(ctx context.Context, c *Conn, m *message) bool {
	pc, ok := g.cfg.Handler.(PasswordChanger)
	if !ok || m.unsupportedCritical() != "" {
		return g.deny(c, m, "")
	}
	req, ok := parsePasswordReplace(m.Body)
	if !ok {
		return g.deny(c, m, "")
	}
	defer req.wipe()
	res, offered := pc.ChangePassword(ctx, c, req)
	if !offered {
		return g.deny(c, m, "")
	}
	return c.write(encodeResult(m.ID, ldap.ApplicationModifyResponse, res), g.cfg.WriteTimeout) == nil
}
