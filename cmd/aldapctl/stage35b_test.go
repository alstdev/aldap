package main

import (
	"strings"
	"testing"
)

// TestCLI_UnlockScope: unlock removes every lock of a key, or one lock
// with --profile (an application) or --scope (all applications, the
// directory), the same as the console (SPEC §38.3, scenario 348).
func TestCLI_UnlockScope(t *testing.T) {
	for _, tc := range []struct {
		name          string
		args          []string
		query, stdout string
	}{
		{"every", []string{"unlock", "--yes", "jdoe"}, "", "unlocked account jdoe\n"},
		{"application", []string{"unlock", "--yes", "--profile", "chat", "jdoe"}, "profile=chat&scope=app", "unlocked account jdoe in chat\n"},
		{"all", []string{"unlock", "--yes", "--scope", "all", "jdoe"}, "scope=all", "unlocked account jdoe in all applications\n"},
		{"directory", []string{"unlock", "--yes", "--scope", "directory", "jdoe"}, "scope=directory", "unlocked account jdoe in the directory\n"},
		{"address", []string{"unlock", "--yes", "--profile", "chat", "192.0.2.10"}, "profile=chat&scope=app", "unlocked ip 192.0.2.10 in chat\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeAPI(t)
			r := f.run(t, "", false, tc.args...)
			calls := f.calls("DELETE /v1/locks/")
			if r.code != 0 || r.stdout != tc.stdout || len(calls) != 1 || calls[0].query != tc.query {
				t.Fatalf("%+v calls %+v", r, calls)
			}
		})
	}
	for _, args := range [][]string{
		{"unlock", "--yes", "--profile", "chat", "--scope", "all", "jdoe"},
		{"unlock", "--yes", "--scope", "sub", "jdoe"},
	} {
		f := newFakeAPI(t)
		r := f.run(t, "", false, args...)
		if r.code != exitUsage || !strings.Contains(r.stderr, "unlock:") || len(f.calls("DELETE")) != 0 {
			t.Errorf("%v: %+v", args, r)
		}
	}
}
