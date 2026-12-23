package admin

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"math/big"
	"net/http"
	"slices"
	"time"

	"aldap/internal/web/core"
)

// fakeDrafts is the draft of the session and the values of the console
// as the core keeps them (SPEC §33.6).
type fakeDrafts struct {
	// keys are the keys the console can set; another key is refused.
	keys map[string]core.KeyInfo
	// values is the draft by key; empty without one.
	values  map[string]string
	changed time.Time
	version int
	// diverged, invalid and critical make the draft refused for that
	// reason; readOnly is console_read_only.
	diverged, readOnly bool
	invalid            []core.ConfigIssue
	// applied are the values the last apply set; reset the keys returned
	// to the file.
	applied  map[string]string
	reset    []string
	returned []string
	// change is the request to apply the draft on the server.
	change *core.ChangeRequest
	// seen are the explanations the administrator closed.
	seen []string
}

func (f *fakeCore) AdminGuides(_ context.Context, who core.Caller) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case who.Session == "":
		return nil, core.ErrSession
	case f.noStore:
		return nil, coreError(http.StatusConflict, "no_store")
	}
	return slices.Clone(f.drafts.seen), nil
}

func (f *fakeCore) AdminGuideSeen(_ context.Context, who core.Caller, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case who.Session == "":
		return core.ErrSession
	case f.noStore:
		return coreError(http.StatusConflict, "no_store")
	}
	f.drafts.seen = append(f.drafts.seen, name)
	return nil
}

// sampleDraftKeys are the keys of the tests of the draft.
func sampleDraftKeys() map[string]core.KeyInfo {
	return map[string]core.KeyInfo{
		"ratelimit.ip.window":           {Key: "ratelimit.ip.window", Type: "duration", Value: `"1m"`, Origin: core.OriginFile},
		"server.trusted_proxies":        {Key: "server.trusted_proxies", Type: "[]string", Value: `["192.0.2.10/32"]`, Origin: core.OriginConsole},
		"api.enabled":                   {Key: "api.enabled", Type: "bool", Value: "true", Critical: true, Restart: true},
		"upstream.corp.bind_password":   {Key: "upstream.corp.bind_password", Type: "secret", Value: testSecretValue, Secret: true, Critical: true, Origin: core.OriginFile},
		"intrusion.spray.min_accounts":  {Key: "intrusion.spray.min_accounts", Type: "int", Value: "5"},
		"profile.chat.honeytokens":      {Key: "profile.chat.honeytokens", Type: "array of tables", Value: `[{"dn":"cn=trap,dc=example,dc=org"}]`},
		"profile.chat.attribute_rename": {Key: "profile.chat.attribute_rename", Type: "table of string", Value: `{"mail":"email"}`},
	}
}

// digest is the digest of the draft the page applies.
func (d *fakeDrafts) digest() string { return fmt.Sprintf("digest-%d", d.version) }

// view is the draft as the core shows it: whole with the permission of
// the server, the summary without it.
func (f *fakeCore) draftView() core.Draft {
	d := &f.drafts
	if len(d.values) == 0 {
		return core.Draft{Request: d.change}
	}
	c := d.changed
	out := core.Draft{Exists: true, Changes: len(d.values), Started: &c, Changed: &c, Digest: d.digest(), Request: d.change}
	if f.permit.state != core.PermitActive {
		return out
	}
	out.Errors = d.invalid
	for _, k := range slices.Sorted(maps.Keys(d.values)) {
		info := d.keys[k]
		e := core.DraftEntry{Key: k, Type: info.Type, Value: d.values[k], Current: info.Value, Origin: info.Origin, Secret: info.Secret,
			Critical: info.Critical, Restart: info.Restart, Diverged: d.diverged}
		if e.Secret {
			e.Value, e.Current = "", ""
		}
		out.Critical = out.Critical || e.Critical
		out.Entries = append(out.Entries, e)
	}
	return out
}

// admin checks the session and the role admin.
func (f *fakeCore) adminOnly(who core.Caller, call string, write bool) error {
	if err := f.note(who, call); err != nil {
		return err
	}
	if err := f.session(who, write); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.role != core.RoleAdmin {
		return coreError(http.StatusForbidden, "forbidden")
	}
	return nil
}

func (f *fakeCore) AdminConfigKey(_ context.Context, who core.Caller, key string) (core.KeyInfo, error) {
	if err := f.adminOnly(who, "config-key "+key, false); err != nil {
		return core.KeyInfo{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch info, ok := f.drafts.keys[key]; {
	case f.noStore:
		return core.KeyInfo{}, coreError(http.StatusConflict, "no_store")
	case f.permit.state != core.PermitActive:
		return core.KeyInfo{}, coreError(http.StatusForbidden, "permit_required")
	case !ok:
		return core.KeyInfo{}, coreError(http.StatusBadRequest, "bad_request")
	default:
		if info.Secret {
			info.Value = ""
		}
		return info, nil
	}
}

func (f *fakeCore) AdminDraft(_ context.Context, who core.Caller) (core.Draft, error) {
	if err := f.adminOnly(who, "draft", false); err != nil {
		return core.Draft{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.noStore {
		return core.Draft{}, coreError(http.StatusConflict, "no_store")
	}
	return f.draftView(), nil
}

func (f *fakeCore) AdminDraftSave(_ context.Context, who core.Caller, key, value string, drop bool) (core.Draft, error) {
	if err := f.adminOnly(who, fmt.Sprintf("draft-save %s %s %t", key, value, drop), true); err != nil {
		return core.Draft{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	d := &f.drafts
	switch _, ok := d.keys[key]; {
	case f.noStore:
		return core.Draft{}, coreError(http.StatusConflict, "no_store")
	case !ok || (!drop && !json.Valid([]byte(value))):
		return core.Draft{}, coreError(http.StatusBadRequest, "bad_request")
	}
	if d.values == nil {
		d.values = map[string]string{}
	}
	if drop {
		delete(d.values, key)
	} else {
		d.values[key] = value
	}
	d.version++
	d.changed = testNow
	return f.draftView(), nil
}

func (f *fakeCore) AdminDraftDelete(_ context.Context, who core.Caller) error {
	if err := f.act(who, "draft-delete", core.RoleAdmin, true); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.drafts.values) == 0 {
		return coreError(http.StatusNotFound, "not_found")
	}
	f.drafts.values = nil
	return nil
}

func (f *fakeCore) AdminDraftReview(_ context.Context, who core.Caller) (core.Draft, error) {
	if err := f.act(who, "draft-review", core.RoleAdmin, false); err != nil {
		return core.Draft{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.permit.state != core.PermitActive {
		return core.Draft{}, coreError(http.StatusForbidden, "permit_required")
	}
	f.drafts.diverged = false
	f.drafts.version++
	return f.draftView(), nil
}

// signedAction checks the signature of the browser over a challenge that
// names action and digest, as the core does.
func (f *fakeCore) signedAction(challenge, signature, action, digest string) bool {
	k := f.keys
	if k == nil {
		return challenge == "challenge-1" && signature == testActionSignature
	}
	if !k.challenges[challenge] {
		return false
	}
	delete(k.challenges, challenge)
	raw, err := base64.RawURLEncoding.DecodeString(signature)
	h := sha256.Sum256([]byte("aldap console action\n" + challenge + "\n" + action + "\n" + digest))
	return err == nil && len(raw) == 64 && ecdsa.Verify(k.pub, h[:], new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:]))
}

func (f *fakeCore) AdminDraftApply(_ context.Context, who core.Caller, digest, challenge, signature string) (core.DraftApplied, error) {
	if err := f.act(who, "draft-apply "+digest, core.RoleAdmin, true); err != nil {
		return core.DraftApplied{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	d := &f.drafts
	if f.permit.state != core.PermitActive {
		return core.DraftApplied{}, coreError(http.StatusForbidden, "permit_required")
	}
	if !f.signedAction(challenge, signature, core.ActionApply, digest) {
		return core.DraftApplied{}, coreError(http.StatusForbidden, "action_unsigned")
	}
	view := f.draftView()
	switch {
	case d.readOnly:
		return core.DraftApplied{}, coreError(http.StatusForbidden, "not_allowed")
	case !view.Exists:
		return core.DraftApplied{}, coreError(http.StatusNotFound, "not_found")
	case digest != d.digest():
		return core.DraftApplied{}, coreError(http.StatusConflict, core.CodeDraftChanged)
	case d.diverged:
		return core.DraftApplied{}, coreError(http.StatusConflict, core.CodeDraftDiverged)
	case view.Critical:
		return core.DraftApplied{}, coreError(http.StatusConflict, core.CodeChangeRequired)
	case len(d.invalid) > 0:
		return core.DraftApplied{}, coreError(http.StatusConflict, core.CodeDraftInvalid)
	}
	out := core.DraftApplied{Keys: slices.Sorted(maps.Keys(d.values)), Restart: []string{}}
	for _, k := range out.Keys {
		if d.keys[k].Restart {
			out.Restart = append(out.Restart, k)
		}
	}
	d.applied, d.values = d.values, nil
	return out, nil
}

func (f *fakeCore) AdminChangeRequest(_ context.Context, who core.Caller, digest, challenge, signature string) (core.ChangeRequest, error) {
	if err := f.act(who, "draft-change "+digest, core.RoleAdmin, false); err != nil {
		return core.ChangeRequest{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	d := &f.drafts
	if !f.signedAction(challenge, signature, core.ActionChange, digest) {
		return core.ChangeRequest{}, coreError(http.StatusForbidden, "action_unsigned")
	}
	switch {
	case d.readOnly:
		return core.ChangeRequest{}, coreError(http.StatusForbidden, "not_allowed")
	case len(d.values) == 0:
		return core.ChangeRequest{}, coreError(http.StatusNotFound, "not_found")
	case digest != d.digest():
		return core.ChangeRequest{}, coreError(http.StatusConflict, core.CodeDraftChanged)
	case d.diverged:
		return core.ChangeRequest{}, coreError(http.StatusConflict, core.CodeDraftDiverged)
	case len(d.invalid) > 0:
		return core.ChangeRequest{}, coreError(http.StatusConflict, core.CodeDraftInvalid)
	}
	if d.change == nil || d.change.State != core.ChangePending {
		d.change = &core.ChangeRequest{State: core.ChangePending, Code: testChangeCode, Expires: testNow.Add(10 * time.Minute)}
	}
	return *d.change, nil
}

// testChangeCode is the code of the request to apply the draft.
const testChangeCode = "WXYZ6789"

func (f *fakeCore) AdminConfigReset(_ context.Context, who core.Caller, key string) error {
	if err := f.act(who, "config-reset "+key, core.RoleAdmin, true); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch info, ok := f.drafts.keys[key]; {
	case f.permit.state != core.PermitActive:
		return coreError(http.StatusForbidden, "permit_required")
	case f.drafts.readOnly:
		return coreError(http.StatusForbidden, "not_allowed")
	case !ok || info.Origin != core.OriginConsole:
		return coreError(http.StatusNotFound, "not_found")
	case info.Critical:
		return coreError(http.StatusConflict, core.CodeChangeRequired)
	}
	f.drafts.reset = append(f.drafts.reset, key)
	return nil
}

func (f *fakeCore) AdminDraftReturn(_ context.Context, who core.Caller, key string) error {
	if err := f.act(who, "draft-return "+key, core.RoleAdmin, false); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.drafts.returned = append(f.drafts.returned, key)
	return nil
}
