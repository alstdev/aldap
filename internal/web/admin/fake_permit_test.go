package admin

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"math/big"
	"net/http"
	"time"

	"aldap/internal/web/core"
)

// testRequestCode is the code of the request the fake creates.
const testRequestCode = "ABCD2345"

// testActionSignature is the signature the fake takes without a key of
// the browser.
const testActionSignature = "action-signature-1"

// fakePermit is the permission of the server of the session (SPEC §33.4)
// as the core keeps it.
type fakePermit struct {
	// state is a state of core.Permit; "" is none.
	state   string
	code    string
	until   time.Time
	expires time.Time
	noStore bool
	// many makes a request refused as one too many.
	many bool
	// config is what the configuration in force shows.
	config core.ConfigView
}

func (p *fakePermit) info() *core.Permit {
	out := &core.Permit{State: core.PermitNone, Store: !p.noStore}
	if p.state != "" {
		out.State = p.state
	}
	if p.state == core.PermitActive {
		u := p.until
		out.Until = &u
	}
	if p.code != "" {
		out.Code = p.code
		e := p.expires
		out.Expires = &e
	}
	return out
}

func (f *fakeCore) AdminPermitRequest(_ context.Context, who core.Caller, kind, challenge, signature string) (core.Permit, error) {
	if err := f.note(who, "permit-request "+kind+" "+challenge+" "+signature); err != nil {
		return core.Permit{}, err
	}
	if err := f.session(who, true); err != nil {
		return core.Permit{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.role != core.RoleAdmin {
		return core.Permit{}, &core.Error{Status: http.StatusForbidden, Code: "forbidden", Message: "role"}
	}
	unsigned := &core.Error{Status: http.StatusForbidden, Code: "action_unsigned", Message: "sign"}
	if k := f.keys; k != nil {
		if !k.challenges[challenge] {
			return core.Permit{}, unsigned
		}
		delete(k.challenges, challenge)
		raw, err := base64.RawURLEncoding.DecodeString(signature)
		h := sha256.Sum256([]byte("aldap console action\n" + challenge + "\n" + core.ActionRequest + "\n" + kind))
		if err != nil || len(raw) != 64 || !ecdsa.Verify(k.pub, h[:], new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:])) {
			return core.Permit{}, unsigned
		}
	} else if challenge != "challenge-1" || signature != testActionSignature {
		return core.Permit{}, unsigned
	}
	if f.permit.many {
		return core.Permit{}, &core.Error{Status: http.StatusTooManyRequests, Code: "too_many_requests", Message: "wait"}
	}
	if f.permit.state != core.PermitActive {
		f.permit.state = core.PermitPending
	}
	f.permit.code, f.permit.expires = testRequestCode, testNow.Add(10*time.Minute)
	return *f.permit.info(), nil
}

func (f *fakeCore) AdminConfig(_ context.Context, who core.Caller) (core.ConfigView, error) {
	if err := f.note(who, "config"); err != nil {
		return core.ConfigView{}, err
	}
	if err := f.session(who, false); err != nil {
		return core.ConfigView{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.role != core.RoleAdmin {
		return core.ConfigView{}, &core.Error{Status: http.StatusForbidden, Code: "forbidden", Message: "role"}
	}
	if f.permit.state != core.PermitActive {
		return core.ConfigView{}, &core.Error{Status: http.StatusForbidden, Code: "permit_required", Message: "permission"}
	}
	return f.permit.config, nil
}
