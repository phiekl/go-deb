// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package deb

import (
	"context"
	"errors"
	"strings"
	"testing"

	"pxy.se/go/deb/internal/testtools"
)

// conffilesCases are entries for the control member of a package whose data
// member has the entries of conffilesData. Each case says whether Data
// fails, and whether dpkg --unpack does.
var conffilesCases = []struct {
	name           string
	entry          tarEntry
	fail, dpkgFail bool
}{
	{"file", regular("./conffiles", "/etc/a\n"), false, false},
	{"file that isn't in the package", regular("./conffiles", "/etc/b\n"), false, false},
	{"empty", regular("./conffiles", ""), false, false},
	{"blank lines", regular("./conffiles", "\n/etc/a\n \t \n\n"), false, false},
	{"blanks after a name", regular("./conffiles", "/etc/a \t\r\n"), false, false},
	{"name with a space", regular("./conffiles", "/etc/a b\n"), false, false},
	{"file listed twice", regular("./conffiles", "/etc/a\n/etc/a\n"), false, false},
	{"no newline at the end", regular("./conffiles", "/etc/a"), true, true},
	{"longest line", regular("./conffiles", "/"+strings.Repeat("a", 995)+"\n"), false, false},
	{"line too long", regular("./conffiles", "/"+strings.Repeat("a", 996)+"\n"), true, true},
	{"line too long with blanks", regular("./conffiles", "/etc/a"+strings.Repeat(" ", 991)+"\n"), true, true},
	{"NUL byte first in a line", regular("./conffiles", "/etc/a\n\x00\n"), true, true},
	{"NUL byte in a name", regular("./conffiles", "/etc/a\x00b\n"), true, true},
	{"relative name", regular("./conffiles", "etc/a\n"), true, true},
	{"blank before a name", regular("./conffiles", " /etc/a\n"), true, true},
	{"unknown flag", regular("./conffiles", "keep /etc/a\n"), true, true},
	{"flag of another case", regular("./conffiles", "Remove-On-Upgrade /etc/b\n"), true, true},
	{"flag without a name", regular("./conffiles", "remove-on-upgrade \n"), true, true},
	{"flag and a relative name", regular("./conffiles", "remove-on-upgrade etc/b\n"), true, true},
	{"flag and two spaces", regular("./conffiles", "remove-on-upgrade  /etc/b\n"), true, true},
	{"removed file", regular("./conffiles", "remove-on-upgrade /etc/b\n"), false, false},
	{"removed file in a missing directory", regular("./conffiles", "remove-on-upgrade /x/y\n"), false, false},
	{"removed file under a file", regular("./conffiles", "remove-on-upgrade /etc/a/b\n"), false, false},
	{"removed file under a symlink", regular("./conffiles", "remove-on-upgrade /etc/l/x\n"), false, false},
	{"removed file in the package", regular("./conffiles", "remove-on-upgrade /etc/a\n"), true, true},
	{"removed file, then the same file", regular("./conffiles", "remove-on-upgrade /etc/a\n/etc/a\n"), true, true},
	{"removed directory in the package", regular("./conffiles", "remove-on-upgrade /etc/d\n"), true, true},
	{"removed symlink in the package", regular("./conffiles", "remove-on-upgrade /etc/l\n"), true, true},
	{"directory", dir("./conffiles/"), true, true},
	{"symlink to itself", symlink("./conffiles", "conffiles"), true, true},

	// dpkg compares the names as spelled, and moves the file of the
	// package away in this case.
	{"removed file in the package of another spelling", regular("./conffiles", "remove-on-upgrade /etc//a\n"), true, false},
	// dpkg unpacks the directory with ".dpkg-new" appended, and then
	// doesn't find it for the file in it.
	{"listed directory", regular("./conffiles", "/etc/d\n"), false, true},
	// dpkg syncs each file of the control member before it reads this one,
	// and fails to open it.
	{"symlink to a missing file", symlink("./conffiles", "missing"), false, true},
}

// conffilesData are the entries of the data member for conffilesCases.
var conffilesData = []tarEntry{
	dir("./"), dir("./etc/"), regular("./etc/a", "a"), dir("./etc/d/"), regular("./etc/d/x", "x"), symlink("./etc/l", "d"),
}

// TestConffiles checks that Data fails for the conffiles of conffilesCases
// that dpkg refuses. Where dpkg is installed, it compares with dpkg
// --unpack.
func TestConffiles(t *testing.T) {
	haveDpkg := testtools.Have(t, "dpkg")
	for _, c := range conffilesCases {
		t.Run(c.name, func(t *testing.T) {
			for _, compression := range []string{"", "gzip"} {
				pkg := deb(t, compression, tarBytes(dir("./"), regular("./control", controlFile), c.entry), tarBytes(conffilesData...))
				fsys, err := mustOpen(t, pkg).Data(context.Background(), newMemTemp)
				if (fsys == nil) != c.fail {
					t.Errorf("Data returns the FS %v", fsys)
				}
				if c.fail && !errors.Is(err, ErrCorrupt) || !c.fail && err != nil {
					t.Errorf("Data: %v, want it to fail: %v", err, c.fail)
				}
				if !haveDpkg || compression != "" {
					continue
				}
				if _, err := unpackRoot(t, pkg); (err != nil) != c.dpkgFail {
					t.Errorf("dpkg: %v, want it to fail: %v", err, c.dpkgFail)
				} else if err != nil && !strings.Contains(err.Error(), "conffile") && c.fail {
					t.Errorf("dpkg fails for another reason: %v", err)
				}
			}
		})
	}
}

// TestConffilesReplaced checks that Data fails for a conffile that is marked
// for removal when the package has an entry of its path, also when a later
// entry replaces a directory on it. Where dpkg is installed, it checks that
// dpkg refuses the package for the conffile.
func TestConffilesReplaced(t *testing.T) {
	haveDpkg := testtools.Have(t, "dpkg")
	ctrl := tarBytes(dir("./"), regular("./control", controlFile), regular("./conffiles", "/x\nremove-on-upgrade /a/b\n"))
	for _, c := range []struct {
		name    string
		entries []tarEntry
		fail    bool
	}{
		{"directory", []tarEntry{dir("./a/"), dir("./a/b/"), regular("./a", "")}, true},
		{"fifo", []tarEntry{dir("./a/"), fifo("./a/b"), regular("./a", "")}, true},
		{"symlink that a directory replaces", []tarEntry{dir("./a/"), symlink("./a/b", "x"), dir("./a/b/")}, true},
		{"symlink ending in . that is left out", []tarEntry{dir("./a/"), dir("./a/b/"), symlink("./a/b/.", "x"), regular("./a", "")}, true},
		{"another path", []tarEntry{dir("./a/"), dir("./a/c/"), regular("./a", "")}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			pkg := deb(t, "gzip", ctrl, tarBytes(append([]tarEntry{dir("./")}, c.entries...)...))
			if _, err := mustOpen(t, pkg).Data(context.Background(), newMemTemp); errors.Is(err, ErrCorrupt) != c.fail || !c.fail && err != nil {
				t.Errorf("Data: %v, want it to fail: %v", err, c.fail)
			}
			if !haveDpkg {
				return
			}
			if _, err := unpackRoot(t, pkg); (err != nil) != c.fail || c.fail && !strings.Contains(err.Error(), "conffile") {
				t.Errorf("dpkg: %v, want it to fail: %v", err, c.fail)
			}
		})
	}

	// No entry is unpacked through a symlink, also when that leads to the marked
	// path. The name of an entry is compared before its path is followed.
	for _, c := range []struct {
		name    string
		entries []tarEntry
		err     error
	}{
		{"file", []tarEntry{regular("./l/b", "")}, ErrUnsupported},
		{"fifo that is replaced", []tarEntry{fifo("./l/b"), regular("./a", "")}, ErrUnsupported},
		{"directory ending in .", []tarEntry{dir("./l/b/.")}, ErrUnsupported},
		{"symlink", []tarEntry{symlink("./l/b", "x")}, ErrUnsupported},
		{"another path", []tarEntry{fifo("./l/c")}, ErrUnsupported},
		{"marked path after a symlink", []tarEntry{symlink("./l/b", "x"), fifo("./a/b")}, ErrCorrupt},
		{"marked path through a symlink", []tarEntry{symlink("./a", "t"), regular("./a/b", "")}, ErrCorrupt},
	} {
		entries := tarBytes(append([]tarEntry{dir("./"), dir("./a/"), symlink("./l", "a")}, c.entries...)...)
		if _, err := mustOpen(t, deb(t, "", ctrl, entries)).Data(context.Background(), newMemTemp); !errors.Is(err, c.err) {
			t.Errorf("Data of a %s: %v, want %v", c.name, err, c.err)
		}
	}
}

// TestConffilesOrder checks that Data compares the cleaned name of each entry
// with the paths marked for removal, and not where a symlink leads. The symlink
// l/b/. goes through l to a/b in the order of the archive, and to t/b once the
// file has replaced the directory a.
func TestConffilesOrder(t *testing.T) {
	head := []tarEntry{regular("./t/b/f", ""), dir("./a/"), fifo("./a/b/c"), symlink("./a", "t"), symlink("./l", "a")}
	for _, c := range []struct {
		name   string
		entry  tarEntry
		marked string
		err    error
	}{
		{"symlink through l", symlink("./l/b/.", "x"), "/t/b", ErrUnsupported},
		{"symlink through l", symlink("./l/b/.", "x"), "/a/b", ErrUnsupported},
		{"symlink through l", symlink("./l/b/.", "x"), "/l/b", ErrCorrupt},
		// These go through no symlink. The file a replaces the directory of the
		// first one, which still counts.
		{"symlink", symlink("./a/b/.", "x"), "/a/b", ErrCorrupt},
		{"directory", dir("./t/b/."), "/t/b", ErrCorrupt},
		{"directory", dir("./t/b/."), "/a/b", nil},
	} {
		entries := tarBytes(append(head[:len(head):len(head)], c.entry, regular("./a", ""))...)
		ctrl := tarBytes(regular("./control", controlFile), regular("./conffiles", "remove-on-upgrade "+c.marked+"\n"))
		if _, err := mustOpen(t, deb(t, "", ctrl, entries)).Data(context.Background(), newMemTemp); !errors.Is(err, c.err) {
			t.Errorf("Data of a %s with %s marked for removal: %v, want %v", c.name, c.marked, err, c.err)
		}
	}
}

// TestConffilesImplicit checks that a directory which is missing from the
// archive isn't taken for a conffile that is marked for removal.
func TestConffilesImplicit(t *testing.T) {
	ctrl := tarBytes(regular("./control", controlFile), regular("./conffiles", "remove-on-upgrade /etc\nremove-on-upgrade /\n"))
	for _, c := range []struct {
		data []byte
		err  error
	}{
		{tarBytes(regular("./etc/a", "a")), nil},
		{tarBytes(dir("./"), regular("./etc/a", "a")), ErrCorrupt},
		{tarBytes(dir("./etc/"), regular("./etc/a", "a")), ErrCorrupt},
	} {
		if _, err := mustOpen(t, deb(t, "", ctrl, c.data)).Data(context.Background(), newMemTemp); !errors.Is(err, c.err) {
			t.Errorf("Data: %v, want %v", err, c.err)
		}
	}
}
