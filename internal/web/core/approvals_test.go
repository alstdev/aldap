package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"testing"
)

// TestClient_Approvals: the calls about the requests to confirm a sign-in,
// what they send and how the refusals of the core read (SPEC §36.3).
func TestClient_Approvals(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	var code, seen string
	status := http.StatusOK
	_, c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		seen = r.Method + " " + r.URL.EscapedPath() + " " + string(body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		switch {
		case code != "":
			_, err = io.WriteString(w, `{"error":"x","code":"`+code+`"}`)
		case r.URL.Path == portalPrefix+"approvals":
			_, err = io.WriteString(w, `{"coded":true,"requests":[{"id":"`+id+`","title":"Chat"}]}`)
		case r.URL.Path == adminPrefix+"approvals":
			_, err = io.WriteString(w, `[{"id":"`+id+`","account":"kate","profile":"chat"}]`)
		}
		if err != nil {
			t.Error(err)
		}
	})
	ctx := context.Background()
	if l, err := c.PortalApprovals(ctx, browser); err != nil || !l.Coded || len(l.Requests) != 1 || l.Requests[0].Title != "Chat" {
		t.Errorf("requests of a person: %+v, %v", l, err)
	}
	if l, err := c.Approvals(ctx, browser); err != nil || len(l) != 1 || l[0].Account != "kate" {
		t.Errorf("requests in the admin panel: %+v, %v", l, err)
	}
	status = http.StatusNoContent
	answer := func() error {
		return c.PortalAnswer(ctx, browser, id, AnswerNotMe, ActionProof{Challenge: "ch", Signature: "si"})
	}
	if err := answer(); err != nil || seen != `POST `+portalPrefix+`approvals/answer {"id":"`+id+`","answer":"not_me","challenge":"ch","signature":"si"}` {
		t.Errorf("answer: %v, sent %s", err, seen)
	}
	if err := c.CancelApproval(ctx, browser, "a/b"); err != nil || seen != `POST `+adminPrefix+`approvals/a%2Fb/cancel {}` {
		t.Errorf("cancel: %v, sent %s", err, seen)
	}
	for _, open := range []bool{true, false} {
		want := fmt.Sprintf(`POST %sapprovals/window {"app":"chat","open":%t,"challenge":"ch","signature":"si"}`, portalPrefix, open)
		if err := c.PortalWindowSet(ctx, browser, "chat", open, ActionProof{Challenge: "ch", Signature: "si"}); err != nil || seen != want {
			t.Errorf("window: %v, sent %s", err, seen)
		}
	}
	if err := c.PortalDisown(ctx, browser, id, ActionProof{Challenge: "ch", Signature: "si"}); err != nil || seen != `POST `+portalPrefix+`approvals/not-me {"id":"`+id+`","challenge":"ch","signature":"si"}` {
		t.Errorf("not me: %v, sent %s", err, seen)
	}
	for _, tc := range []struct {
		status int
		code   string
		want   error
	}{
		{http.StatusConflict, "approval_gone", ErrApprovalGone},
		{http.StatusForbidden, "session_without_code", ErrNoCode},
		{http.StatusUnauthorized, "session_required", ErrSession},
	} {
		status, code = tc.status, tc.code
		if err := answer(); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", tc.code, err)
		}
	}
}
