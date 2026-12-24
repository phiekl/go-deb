// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

// Package testtools lets tests that compare with external tools skip when
// the tools are missing. When RequireEnv is set, as in CI, the tests fail
// instead of passing without having checked anything.
package testtools

import (
	"os"
	"os/exec"
	"testing"
)

// RequireEnv is the environment variable that, set to anything but empty,
// makes missing tools fail the tests instead of skipping them.
const RequireEnv = "DEB_REQUIRE_TOOLS"

func required() bool { return os.Getenv(RequireEnv) != "" }

// missing skips the test, or fails it if tools are required.
func missing(t testing.TB, what string) {
	t.Helper()
	if required() {
		t.Fatalf("%s not found, but %s is set", what, RequireEnv)
	}
	t.Skipf("%s not found", what)
}

// Need skips the test unless the commands are installed, or fails it if
// tools are required.
func Need(t testing.TB, commands ...string) {
	t.Helper()
	for _, c := range commands {
		if _, err := exec.LookPath(c); err != nil {
			missing(t, c)
		}
	}
}

// Have reports whether the command is installed, for checks that are
// left out without it. It fails the test if tools are required.
func Have(t testing.TB, command string) bool {
	t.Helper()
	if _, err := exec.LookPath(command); err != nil {
		if required() {
			t.Fatalf("%s not found, but %s is set", command, RequireEnv)
		}
		return false
	}
	return true
}
