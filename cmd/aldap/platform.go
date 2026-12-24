package main

import (
	"runtime"

	"aldap/internal/config"
)

// experimentalWindows is the warning of SPEC §42.10.
const experimentalWindows = "Insigno on Windows is experimental: it has not been tested on Windows and is not recommended for production."

// hostOS is the operating system the program runs on; tests replace it.
var hostOS = runtime.GOOS

// platformWarning is the warning about an operating system Insigno is not
// tested on; empty on the others.
func platformWarning(goos string) string {
	if goos == "windows" {
		return experimentalWindows
	}
	return ""
}

// platformIssues is platformWarning as the warnings of `aldap check`.
func platformIssues(goos string) []config.Issue {
	msg := platformWarning(goos)
	if msg == "" {
		return nil
	}
	return []config.Issue{{Path: "platform", Msg: msg}}
}
