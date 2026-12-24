package events

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestWebhook_ErrorNamesTheHost: an error of a webhook names its host and
// nothing else of the address, which may carry a token.
func TestWebhook_ErrorNamesTheHost(t *testing.T) {
	t.Parallel()
	const token = "made-up-collector-token"
	status := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(code)
		}
	}
	for name, h := range map[string]http.HandlerFunc{
		"refused": status(http.StatusForbidden), "failed": status(http.StatusBadGateway), "redirect": status(http.StatusFound),
		"broken off": func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, "nobody listens": nil,
	} {
		srv := httptest.NewServer(h)
		host := strings.TrimPrefix(srv.URL, "http://")
		if h == nil {
			srv.Close()
		}
		s, err := NewWebhookSink(WebhookOptions{URL: "http://collector:" + token + "@" + host + "/" + token + "?token=" + token, Timeout: 5 * time.Second})
		if err != nil {
			t.Fatal(err)
		}
		err = s.Write(context.Background(), []Record{{Event: BindOK}})
		if err == nil || strings.Contains(err.Error(), token) || !strings.Contains(err.Error(), host) {
			t.Errorf("%s: %v", name, err)
		}
		if h != nil {
			srv.Close()
		}
	}
	if _, err := NewWebhookSink(WebhookOptions{URL: "https://collector.example.org/%zz" + token}); err == nil || strings.Contains(err.Error(), token) {
		t.Errorf("a broken address: %v", err)
	}
}
