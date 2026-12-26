package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/listener"
	"aldap/internal/tlsutil"
	"aldap/internal/vdir"
)

// TestStage38d_StoredServerPair (N47): with the built-in CA the API and the
// web API serve the pair stored next to it. A reload after that pair was
// taken away or replaced puts the new one in force, and says so.
func TestStage38d_StoredServerPair(t *testing.T) {
	dir := t.TempDir()
	logs := &safeBuffer{}
	log := slog.New(slog.NewTextHandler(logs, nil))
	profile := tlsutil.Options{Profile: "app", Mode: tlsutil.ModeBuiltinCA, CADir: dir, AutoInit: true, SANs: certSANs([]string{"127.0.0.1:636"}, nil, "aldap-test"),
		AutoRenewBefore: 24 * time.Hour, Logger: log}
	issued := func() *big.Int { // what the LDAP listeners do at every reload
		t.Helper()
		m, err := tlsutil.New(profile)
		if err != nil {
			t.Fatal(err)
		}
		return m.Leaf().SerialNumber
	}
	first := issued()
	o := profile
	o.Profile, o.NoPersist = "api", true
	l := &liveTLS{name: "api", log: log}
	served := func(when string, want *big.Int, loads int) {
		t.Helper()
		if err := l.load(o); err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		if got := l.cur.Load().m.Leaf().SerialNumber; got.Cmp(want) != 0 {
			t.Errorf("%s: serves %v, want %v", when, got, want)
		}
		if n := strings.Count(logs.String(), "certificate loaded again"); n != loads {
			t.Errorf("%s: loaded again %d times, want %d", when, n, loads)
		}
	}
	served("at the start", first, 0)
	served("nothing changed", first, 0)
	for _, f := range []string{tlsutil.ServerCertFile, tlsutil.ServerKeyFile} {
		if err := os.Remove(filepath.Join(dir, f)); err != nil {
			t.Fatal(err)
		}
	}
	second := issued()
	if second.Cmp(first) == 0 {
		t.Fatal("the pair was not issued anew: the test proves nothing")
	}
	served("after the pair was taken away", second, 1)
	served("nothing changed since", second, 1)
}

// TestStage38d_CheckOutput (N49): what `aldap check` prints holds no
// character a terminal obeys, in the text and in the JSON: a value of the
// directory erases and forges no line.
func TestStage38d_CheckOutput(t *testing.T) {
	const forged = "a\x1b[2K\x1b[1A\r\ndn: uid=forged\u009b2K"
	r := vdir.TestResult{Entries: []listener.Entry{{DN: "uid=x" + forged, Attrs: []listener.Attribute{{Name: "title", Values: []string{forged, "Senior\tEngineer", "Пані"}}}}},
		DeniedAttrs: []string{forged}, DeniedTerms: []string{forged}, UpstreamFilter: forged, PostFilter: forged, Honeytoken: forged,
		UpstreamRequests: []vdir.UpstreamRequest{{Base: forged, Filter: forged}, {Base: forged, Filter: forged}}}
	res := checkResult{ClientTest: &clientTest{Entries: r.Entries, Text: r.String()}, Config: "aldap.toml",
		Online:   []onlineCheck{{Upstream: "ad", Server: "ldaps://dc.example.org", Check: "bind", OK: true, Msg: forged}},
		Errors:   []config.Issue{{Path: "upstream.ad", Msg: forged}},
		Warnings: []config.Issue{{Path: "upstream.ad", Msg: forged}}}
	var out bytes.Buffer
	printReport(&out, res)
	text := out.String()
	if strings.ContainsAny(text, "\x1b\r\u009b") {
		t.Errorf("control characters: %q", text)
	}
	for line := range strings.Lines(text) {
		if strings.HasPrefix(line, "dn: uid=forged") {
			t.Errorf("a forged line:\n%s", text)
		}
	}
	for _, want := range []string{`dn: "uid=xa\x1b[2K`, `title: "a\x1b[2K`, "title: Пані\n", "OK    ad ldaps://dc.example.org bind:", "ERROR ", "FAILED: aldap.toml, 1 errors, 1 warnings\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("the output lacks %q:\n%s", want, text)
		}
	}
	b, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte("\u009b")) {
		t.Error("encoding/json writes the character now: the check of the JSON proves nothing")
	}
	stdout := &bytes.Buffer{}
	if code := run([]string{"check", "--json", "--config", filepath.Join(t.TempDir(), "none\u009b2K.toml")}, stdout, &bytes.Buffer{}); code != 1 || bytes.ContainsAny(stdout.Bytes(), "\u009b\x1b") {
		t.Errorf("exit %d, %q", code, stdout.String())
	}
	var back checkResult
	if err := json.Unmarshal(stdout.Bytes(), &back); err != nil || !strings.Contains(back.Config, "none\u009b2K") {
		t.Errorf("the JSON: %v, %q", err, back.Config)
	}
}
