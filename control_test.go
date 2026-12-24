// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package deb

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"pxy.se/go/deb/internal/testtools"
)

// fieldsBase holds the fields that dpkg-deb -f needs in a control file.
// The cases add their fields to it.
const fieldsBase = "Package: t\nVersion: 1\nArchitecture: all\nMaintainer: m\nDescription: d\n"

// controlCases are control files that test each rule of dpkg's parser in
// lib/dpkg/parse.c. Each case gives the value of the field X-A, or that
// ParseStanza fails. dpkg reads those that are unsupported.
var controlCases = []struct {
	name, text string
	value      string
	ok         bool // The field X-A is present.
	fail       bool

	unsupported bool
}{
	{name: "field", text: fieldsBase + "X-A: b\n", value: "b", ok: true},
	{name: "leading newlines and Ctrl+Z", text: "\n\n\x1a\n" + fieldsBase + "X-A: b\n", value: "b", ok: true},
	{name: "trailing newlines", text: fieldsBase + "X-A: b\n\n\n", value: "b", ok: true},
	{name: "no space after the colon", text: fieldsBase + "X-A:b\n", value: "b", ok: true},
	{name: "blanks before the colon", text: fieldsBase + "X-A \t: b\n", value: "b", ok: true},
	{name: "blanks around the value", text: fieldsBase + "X-A: \t b \t\n", value: "b", ok: true},
	{name: "continuation lines", text: fieldsBase + "X-A:   b  \n  c \t\n\td\n", value: "b  \n  c \t\n\td", ok: true},
	{name: "continuation of a carriage return", text: fieldsBase + "X-A: b\n\rc\n", value: "b\n\rc", ok: true},
	{name: "value on the next line", text: fieldsBase + "X-A:\n b\n", value: "\n b", ok: true},
	{name: "value of a dot line", text: fieldsBase + "X-A: b\n .\n c\n", value: "b\n .\n c", ok: true},
	{name: "a name after the last newline", text: fieldsBase + "X-A: b\nC", value: "b", ok: true},
	{name: "Ctrl+Z ending a value", text: fieldsBase + "X-A: b\x1a", value: "b", ok: true},
	{name: "Ctrl+Z after the stanza", text: fieldsBase + "X-A: b\n\x1a\n", value: "b", ok: true},
	{name: "a name of #", text: fieldsBase + "#X: b\n"},
	{name: "a name of UTF-8", text: fieldsBase + "X-É: b\n"},
	{name: "comment", text: fieldsBase + "# a comment\n", fail: true},
	{name: "empty field name", text: fieldsBase + ": b\n", fail: true},
	{name: "name of a hyphen first", text: fieldsBase + "-X: b\n", fail: true},
	{name: "newline in a field name", text: fieldsBase + "X-A\nb\n", fail: true},
	{name: "no colon", text: fieldsBase + "X-A b\n", fail: true},
	{name: "Ctrl+Z in a field name", text: fieldsBase + "X-A\x1a: b\n", fail: true},
	{name: "Ctrl+Z first in a value", text: fieldsBase + "X-A: \x1a\n", fail: true},
	{name: "end of file after a name", text: fieldsBase + "X-A", fail: true},
	{name: "no final newline", text: fieldsBase + "X-A: b", fail: true},
	{name: "empty value at the end", text: fieldsBase + "X-A:\n", fail: true},
	{name: "blank line in a value", text: fieldsBase + "X-A: b\n \n c\n", fail: true},
	{name: "blank line at the end of a value", text: fieldsBase + "X-A: b\n \n", fail: true},
	{name: "line of a carriage return", text: fieldsBase + "X-A: b\n\r\n", fail: true},
	{name: "duplicate field", text: fieldsBase + "X-A: b\nx-a: c\n", fail: true},
	{name: "duplicate known field", text: fieldsBase + "package: u\n", fail: true},
	{name: "names that differ in the case of a letter outside ASCII", text: fieldsBase + "X-É: b\nX-é: c\nX-A: d\n", value: "d", ok: true},
	{name: "name of one character", text: fieldsBase + "X: b\n", fail: true},
	{name: "two stanzas", text: fieldsBase + "\nPackage: u\n", fail: true},
	{name: "NUL in a value", text: fieldsBase + "X-A: abc\x00def\n", value: "abc", ok: true},
	{name: "NUL in a name", text: fieldsBase + "X-B\x00c: 1\nX-A: 2\n", value: "2", unsupported: true},
	{name: "NUL in the name of a known field", text: "Package\x00: good\n" + fieldsBase + "X-A: b\n", value: "b", unsupported: true},
	{name: "name of one character and a NUL", text: fieldsBase + "X\x00: b\nX-A: c\n", value: "c", unsupported: true},
	{name: "NUL in a name without a colon", text: fieldsBase + "X-A\x00 b\n", fail: true},
	{name: "no Package", text: "Version: 1\nX-A: b\n", fail: true},
	{name: "no Version", text: "Package: t\nX-A: b\n", fail: true},
	{name: "empty Package", text: "Package:\nVersion: 1\nX-A: b\n", fail: true},
	{name: "empty Version", text: "Package: t\nVersion:\nX-A: b\n", fail: true},
	{name: "Package of a NUL first", text: "Package: \x00t\nVersion: 1\nX-A: b\n", fail: true},
	{name: "Version of a NUL first", text: "Package: t\nVersion: \x001\nX-A: b\n", fail: true},
	{name: "a Revision without a Version", text: "Package: t\nRevision: 1\nX-A: b\n", fail: true},
	{name: "only Package and Version", text: "Version: 1\nPackage: t\nX-A: b\n", value: "b", ok: true},
	{name: "Status", text: fieldsBase + "Status: install ok installed\nX-A: b\n", fail: true},
	{name: "empty Status", text: fieldsBase + "Status:\nX-A: b\n", fail: true},
	{name: "Config-Version", text: fieldsBase + "Config-Version: 1\nX-A: b\n", fail: true},
	{name: "Triggers-Pending", text: fieldsBase + "Triggers-Pending: a\nX-A: b\n", fail: true},
	{name: "Triggers-Awaited of another case", text: fieldsBase + "triggers-awaited: a\nX-A: b\n", fail: true},
	{name: "Conffiles", text: fieldsBase + "Conffiles:\n /etc/a 0123\nX-A: b\n", value: "b", ok: true},
	{name: "empty file", text: "", fail: true},
	{name: "newlines only", text: "\n\n", fail: true},
}

// TestParseStanza checks ParseStanza with each of controlCases.
// Where dpkg-deb is installed, it checks that dpkg-deb -f prints the same
// value of X-A, or fails where ParseStanza returns ErrCorrupt.
func TestParseStanza(t *testing.T) {
	haveDpkg := testtools.Have(t, "dpkg-deb")
	for _, c := range controlCases {
		t.Run(c.name, func(t *testing.T) {
			p, err := ParseStanza([]byte(c.text))
			switch {
			case c.fail:
				if !errors.Is(err, ErrCorrupt) {
					t.Fatalf("ParseStanza: %v, %v, want ErrCorrupt", p, err)
				}
			case c.unsupported:
				if !errors.Is(err, ErrUnsupported) {
					t.Fatalf("ParseStanza: %v, %v, want ErrUnsupported", p, err)
				}
			default:
				if err != nil {
					t.Fatalf("ParseStanza: %v", err)
				}
				if v, ok := p.Get("x-a"); v != c.value || ok != c.ok {
					t.Errorf("X-A = %q, %v, want %q, %v", v, ok, c.value, c.ok)
				}
				if v, ok := p.Get("PACKAGE"); v != "t" || !ok {
					t.Errorf("Package = %q, %v", v, ok)
				}
			}
			if !haveDpkg {
				return
			}
			pkg := filepath.Join(t.TempDir(), "p.deb")
			ctrl := tarBytes(dir("./"), regular("./control", c.text))
			if err := os.WriteFile(pkg, deb(t, "", ctrl, dataTar), 0o644); err != nil {
				t.Fatal(err)
			}
			// dpkg-deb 1.22 crashes for an empty Package, which later releases
			// reject, and leaves its temporary directory behind.
			cmd := exec.Command("dpkg-deb", "-f", pkg, "X-A")
			cmd.Env = append(os.Environ(), "TMPDIR="+t.TempDir())
			out, err := cmd.Output()
			switch {
			case c.fail:
				if err == nil {
					t.Errorf("dpkg-deb prints %q", out)
				}
			case err != nil:
				t.Errorf("dpkg-deb: %v", err)
			case string(out) != c.value+"\n":
				t.Errorf("dpkg-deb prints %q, want %q", out, c.value+"\n")
			}
		})
	}
}

// TestParseStanzaFieldLimit checks that a control file can have maxFields
// fields and no more, and that a duplicate is found among that many.
func TestParseStanzaFieldLimit(t *testing.T) {
	var b bytes.Buffer
	b.WriteString("Package: t\nVersion: 1\n")
	for i := range maxFields - 3 {
		fmt.Fprintf(&b, "X%08d: a\n", i)
	}
	text := b.String()
	for _, c := range []struct {
		name, last string
		err        error
	}{
		{"at the limit", "X-Last: a\n", nil},
		{"duplicate of the first field", "x00000000: a\n", ErrCorrupt},
		{"over the limit", "X-Last: a\nX-More: a\n", ErrLimit},
	} {
		st, err := ParseStanza([]byte(text + c.last))
		if !errors.Is(err, c.err) {
			t.Errorf("%s: %v, want %v", c.name, err, c.err)
		}
		if c.err == nil && err == nil && len(st.Fields) != maxFields {
			t.Errorf("%s: %d fields, want %d", c.name, len(st.Fields), maxFields)
		}
	}
}

// TestParseStanzaErrorLength checks that an error holds only the start of a
// field name, as the name can be as long as the control file.
func TestParseStanzaErrorLength(t *testing.T) {
	name := strings.Repeat("\x01", 1<<16)
	for _, text := range []string{
		"-" + name + ": b\n",
		name,
		name + "\n",
		name + "\x1a",
		name + " b\n",
		name + ": b",
		name + ":",
		name + ": \x1a",
		name + ": b\n \n c\n",
		name + ": b\n" + name + ": c\n",
		name + "\x00: b\n",
	} {
		_, err := ParseStanza([]byte(fieldsBase + text))
		if err == nil {
			t.Errorf("no error for %.20q and %.20q", text, text[len(text)-min(len(text), 10):])
		} else if len(err.Error()) > 1000 || !strings.Contains(err.Error(), `\x01\x01`) {
			t.Errorf("error of %d bytes: %.200s", len(err.Error()), err)
		}
	}
}

// TestStanzaGet checks that names are compared ignoring ASCII case and
// no other case, as strncasecmp does in the C locale.
func TestStanzaGet(t *testing.T) {
	p, err := ParseStanza([]byte("Package: t\nVersion: 1\nName-\xff: a\nK-k: b\n"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		ok   bool
	}{
		{"name-\xff", true},
		{"NAME-\xff", true},
		{"name-\xfe", false},
		{"k-K", true},
		{"\u212a-k", false},
		{"K-", false},
	} {
		if _, ok := p.Get(c.name); ok != c.ok {
			t.Errorf("Get(%q) = %v", c.name, ok)
		}
	}
	if len(p.Fields) != 4 || p.Fields[2].Name != "Name-\xff" || p.Fields[3].Value != "b" {
		t.Errorf("fields %q", p.Fields)
	}
}

// unusableControls are control members without a control file that can be
// read. Each gives an error that the error of ControlFields also matches.
var unusableControls = []struct {
	name    string
	entries []tarEntry
	err     error
}{
	{"missing", []tarEntry{regular("./postinst", "")}, fs.ErrNotExist},
	{"symlink to a missing file", []tarEntry{symlink("./control", "missing")}, fs.ErrNotExist},
	{"symlink to itself", []tarEntry{symlink("./control", "control")}, ErrLoop},
	{"directory", []tarEntry{dir("./control/")}, errIsDir},
	{"symlink to a directory", []tarEntry{dir("./d/"), symlink("./control", "d")}, errIsDir},
	{"symlink through a file", []tarEntry{regular("./f", controlFile), symlink("./control", "f/x")}, errNotDir},
}

// TestControlFieldsUnusable checks that ControlFields returns ErrCorrupt for
// a control member without a control file that can be read. Where dpkg-deb is
// installed, it checks that dpkg-deb -f fails too.
func TestControlFieldsUnusable(t *testing.T) {
	haveDpkg := testtools.Have(t, "dpkg-deb")
	for _, c := range unusableControls {
		t.Run(c.name, func(t *testing.T) {
			b := deb(t, "", tarBytes(c.entries...), dataTar)
			st, err := mustOpen(t, b).ControlFields()
			if !errors.Is(err, ErrCorrupt) || !errors.Is(err, c.err) {
				t.Errorf("ControlFields: %v, %v, want ErrCorrupt and %v", st, err, c.err)
			}
			if !haveDpkg {
				return
			}
			pkg := filepath.Join(t.TempDir(), "p.deb")
			if err := os.WriteFile(pkg, b, 0o644); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command("dpkg-deb", "-f", pkg, "Package").Output(); err == nil {
				t.Errorf("dpkg-deb prints %q", out)
			}
		})
	}
}
