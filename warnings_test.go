// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package deb

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"pxy.se/go/deb/internal/testtools"
)

// TestWarningString checks the strings of warnings, which quote the names
// from the package.
func TestWarningString(t *testing.T) {
	for _, c := range []struct {
		w    Warning
		want string
	}{
		{Warning{Kind: DpkgFails, Path: "a\x1bb", Message: "why"}, `dpkg fails: "a\x1bb": why`},
		{Warning{Kind: DpkgDiffers, Field: "Class", Message: "why"}, `dpkg differs: field "Class": why`},
		{Warning{Kind: DpkgDiffers, Message: "why"}, "dpkg differs: why"},
		{Warning{Message: "why"}, "WarningKind(0): why"},
	} {
		if got := c.w.String(); got != c.want {
			t.Errorf("String() = %q, want %q", got, c.want)
		}
	}
}

// TestWarningsLimit checks that the limit on the warnings of one kind doesn't
// hide those of the other, and that a caller can't change the list of an FS.
func TestWarningsLimit(t *testing.T) {
	var fsys FS
	for i := range maxWarnings {
		fsys.warns.add(DpkgFails, fmt.Sprint(i), "why %d", i)
	}
	if list, cut := fsys.Warnings(); len(list) != maxWarnings || cut {
		t.Errorf("%d warnings, cut %v, want %d", len(list), cut, maxWarnings)
	}
	fsys.warns.add(DpkgFails, "more", "why")
	fsys.warns.add(DpkgDiffers, "other", "why")
	list, cut := fsys.Warnings()
	if len(list) != maxWarnings+1 || !cut {
		t.Fatalf("%d warnings, cut %v, want %d and cut", len(list), cut, maxWarnings+1)
	}
	if want := (Warning{Kind: DpkgFails, Path: "7", Message: "why 7"}); list[7] != want {
		t.Errorf("warning %v, want %v", list[7], want)
	}
	if last := list[maxWarnings]; last.Path != "other" || last.Kind != DpkgDiffers {
		t.Errorf("last warning %v", last)
	}
	list[0].Path = "changed"
	if again, _ := fsys.Warnings(); again[0].Path != "0" {
		t.Error("a caller can change the warnings of the FS")
	}
}

// stanzaCases are control files with the fields that dpkg reads as something
// else. They are of the package t.
var stanzaCases = []struct {
	name, text string
	// want holds a warning for each field that dpkg takes in another way, by
	// the field's name, and what its message must have.
	want [][2]string
	// fails is set where dpkg -i refuses the package.
	fails bool
	// dpkg is what dpkg reads as the Version, Recommends, Suggests and
	// Priority, with "|" between them.
	dpkg string
}{
	{name: "none", text: fieldsBase + "Priority: extra\n", dpkg: "1|||extra"},
	{name: "Revision", text: fieldsBase + "Revision: 9\n", want: [][2]string{{"Revision", `"1-9"`}}, dpkg: "1-9|||"},
	{name: "Package_Revision of another case", text: fieldsBase + "package_revision: 9\n", want: [][2]string{{"package_revision", `"1-9"`}}, dpkg: "1-9|||"},
	{name: "two revisions", text: "Revision: 2\nPackage-Revision: 3\n", want: [][2]string{{"Revision", `"1:1-1-2"`}, {"Package-Revision", `"1:1-1-2-3"`}}, dpkg: "1:1-1-2-3|||"},
	{name: "Revision before the Version", text: "Package: t\nRevision: 9\nVersion: 1\nArchitecture: all\nMaintainer: m\nDescription: d\n", dpkg: "1|||"},
	{name: "empty Revision", text: "Revision:\nX-A: a\n", dpkg: "1:1-1|||"},
	{name: "Recommended", text: fieldsBase + "Recommended: x\n", want: [][2]string{{"Recommended", `"x"`}}, dpkg: "1|x||"},
	{name: "Recommended and Recommends", text: fieldsBase + "Recommends: y\nRecommended: x\n", want: [][2]string{{"Recommended", "Recommends"}}, dpkg: "1|y, x||"},
	{name: "Optional", text: fieldsBase + "Optional: x\n", want: [][2]string{{"Optional", "Suggests"}}, dpkg: "1||x|"},
	{name: "empty Recommended and Optional", text: "Recommended:\nOptional:\nX-A: a\n", dpkg: "1:1-1|||"},
	{name: "Class", text: fieldsBase + "Class: extra\n", want: [][2]string{{"Class", `"extra"`}}, dpkg: "1|||extra"},
	{name: "Class after a Priority", text: fieldsBase + "Priority: optional\nClass: extra\n", want: [][2]string{{"Class", `"extra"`}}, dpkg: "1|||extra"},
	{name: "Class before a Priority", text: fieldsBase + "Class: extra\nPriority: optional\n", dpkg: "1|||optional"},
	{name: "Class before an empty Priority", text: fieldsBase + "Class: extra\nPriority:\nX-A: a\n", want: [][2]string{{"Class", `"extra"`}}, dpkg: "1|||extra"},
	{name: "Class of the same Priority", text: fieldsBase + "Priority: extra\nClass: extra\n", dpkg: "1|||extra"},
	{name: "Class of the same Priority in another case", text: fieldsBase + "Priority: optional\nClass: OPTIONAL\n", dpkg: "1|||optional"},
	{name: "Class of another Priority in upper case", text: fieldsBase + "Priority: optional\nClass: EXTRA\n", want: [][2]string{{"Class", `"extra"`}}, dpkg: "1|||extra"},
	{name: "Class of a custom Priority in another case", text: fieldsBase + "Priority: custom\nClass: CUSTOM\n", want: [][2]string{{"Class", `"CUSTOM"`}}, dpkg: "1|||CUSTOM"},
	{name: "Class of unknown in another case", text: fieldsBase + "Priority: unknown\nClass: UNKNOWN\n", want: [][2]string{{"Class", `"UNKNOWN"`}}, dpkg: "1|||UNKNOWN"},
	{name: "empty Class", text: fieldsBase + "Priority: extra\nClass:\nX-A: a\n", dpkg: "1|||extra"},
	{name: "Package in upper case", text: "Package: T\nVersion: 1\nArchitecture: all\nMaintainer: m\nDescription: d\n", want: [][2]string{{"Package", `"t"`}}, dpkg: "1|||"},
	{name: "no Architecture", text: "Package: t\nVersion: 1\nMaintainer: m\nDescription: d\n", want: [][2]string{{"Architecture", "without"}}, fails: true},
	{name: "empty Architecture", text: "Package: t\nVersion: 1\narchitecture:\nMaintainer: m\nDescription: d\n", want: [][2]string{{"architecture", "empty"}}, fails: true},
}

// TestStanzaWarnings checks the warnings for each of stanzaCases. Where dpkg
// is installed, it checks that dpkg refuses the package or reads the fields as
// the case says.
func TestStanzaWarnings(t *testing.T) {
	haveDpkg := testtools.Have(t, "dpkg") && testtools.Have(t, "dpkg-query")
	for _, c := range stanzaCases {
		t.Run(c.name, func(t *testing.T) {
			text := c.text
			if !strings.Contains(text, "Package:") {
				text = "Package: t\nVersion: 1:1-1\nArchitecture: all\nMaintainer: m\nDescription: d\n" + text
			}
			st, err := ParseStanza([]byte(text))
			if err != nil {
				t.Fatal(err)
			}
			kind := DpkgDiffers
			if c.fails {
				kind = DpkgFails
			}
			got := st.Warnings()
			if len(got) != len(c.want) {
				t.Fatalf("warnings %v, want %d", got, len(c.want))
			}
			for i, w := range got {
				if w.Kind != kind || w.Path != "" || w.Field != c.want[i][0] || !strings.Contains(w.Message, c.want[i][1]) {
					t.Errorf("warning %+v, want %v for %q", w, kind, c.want[i])
				}
			}
			if !haveDpkg {
				return
			}
			root, err := unpackRoot(t, deb(t, "", tarBytes(dir("./"), regular("./control", text)), dataTar))
			if (err != nil) != c.fails {
				t.Fatalf("dpkg: %v, want it to fail: %v", err, c.fails)
			}
			if c.fails {
				return
			}
			out := runCmd(t, "dpkg-query", "--admindir="+filepath.Join(filepath.Dir(root), "admin"),
				"-W", "-f", "${Version}|${Recommends}|${Suggests}|${Priority}", "t")
			if string(out) != c.dpkg && string(out) != c.dpkg+"unknown" {
				t.Errorf("dpkg reads %q, want %q", out, c.dpkg)
			}
		})
	}
}

// TestStanzaWarningsLength checks that a warning holds only the start of a
// value, as a value can be as long as the control file. The character of the
// values takes the most bytes once it is escaped.
func TestStanzaWarningsLength(t *testing.T) {
	long := strings.Repeat("\U000e0001", 1<<14)
	st := &Stanza{Fields: []Field{{"Version", long}, {"Revision", long}, {"Recommended", long}, {"Optional", long}, {"Class", long}}}
	list := st.Warnings()
	if len(list) != 5 {
		t.Errorf("%d warnings, want 5", len(list))
	}
	for _, w := range list {
		if len(w.Message) > maxMessage {
			t.Errorf("warning of %d bytes for %s", len(w.Message), w.Field)
		}
	}
}

// tarNames returns the names of the entries that a Reader reads from the
// archive, and "error" at the end when it fails.
func tarNames(b []byte) []string {
	var names []string
	tr := NewReader(bytes.NewReader(b))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return names
		}
		if err != nil {
			return append(names, "error")
		}
		names = append(names, h.Name)
	}
}

// TestWarningsStreams checks that a member of several xz streams or zstd
// frames has a warning when the first one lacks a part of the archive. Where
// dpkg-deb is installed, it checks that dpkg-deb then reads other entries, and
// the same ones otherwise.
func TestWarningsStreams(t *testing.T) {
	haveDpkg := testtools.Have(t, "dpkg-deb")
	entries := []tarEntry{dir("./"), regular("./control", controlFile), regular("./b", "b")}
	tb, all := tarBytes(entries...), len(tarRaw(entries...))
	skippable := []byte{0x50, 0x2a, 0x4d, 0x18, 4, 0, 0, 0, 'a', 'b', 'c', 'd'}
	type memberCase struct {
		name, compression string
		data              []byte
		warn              bool
	}
	cases := []memberCase{
		{"skippable zstd frame first", "zstd", slices.Concat(skippable, compress(t, "zstd", tb)), true},
		{"skippable zstd frame last", "zstd", slices.Concat(compress(t, "zstd", tb), skippable), false},
		{"one entry first, without blocks of zeros", "xz", slices.Concat(compress(t, "xz", tb[:blockSize]), compress(t, "xz", tb[blockSize:all])), true},
	}
	for _, compression := range []string{"", "gzip", "xz", "zstd"} {
		cases = append(cases, memberCase{"one stream", compression, compress(t, compression, tb), false})
		if compression == "" {
			continue
		}
		for _, s := range []struct {
			name string
			at   int
			warn bool
		}{
			{"nothing first", 0, true},
			{"one entry first", blockSize, true},
			{"a part of a header first", blockSize + 100, true},
			{"a part of a file first", 2*blockSize + 10, true},
			{"all entries first", all, false},
			{"all entries and a part of a block of zeros first", all + 100, true},
			{"all entries and a block of zeros first", all + blockSize, false},
			{"everything first", len(tb), false},
		} {
			member := slices.Concat(compress(t, compression, tb[:s.at]), compress(t, compression, tb[s.at:]))
			// dpkg reads all members of gzip data.
			cases = append(cases, memberCase{s.name, compression, member, s.warn && compression != "gzip"})
		}
	}
	for _, c := range cases {
		t.Run(c.compression+" "+c.name, func(t *testing.T) {
			ext := extensions[c.compression]
			pkg := arBytes(arMember{name: "debian-binary", data: []byte("2.0\n")},
				arMember{name: "control.tar" + ext, data: c.data}, arMember{name: "data.tar" + ext, data: c.data})
			p := mustOpen(t, pkg)
			data, err := p.Data(context.Background(), newMemTemp)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range []struct {
				name, flag string
				fsys       *FS
			}{{"control.tar", "--ctrl-tarfile", p.Control()}, {"data.tar", "--fsys-tarfile", data}} {
				list, cut := m.fsys.Warnings()
				if len(list) != 0 != c.warn || cut {
					t.Fatalf("%s: warnings %v, cut %v, want one: %v", m.name, list, cut, c.warn)
				}
				if c.warn && (len(list) != 1 || list[0].Kind != DpkgDiffers || list[0].Path != "" || !strings.Contains(list[0].Message, m.name+ext)) {
					t.Errorf("%s: warnings %v", m.name, list)
				}
				if !haveDpkg {
					continue
				}
				debFile := filepath.Join(t.TempDir(), "p.deb")
				if err := os.WriteFile(debFile, pkg, 0o644); err != nil {
					t.Fatal(err)
				}
				out := runCmd(t, "dpkg-deb", m.flag, debFile)
				if got, want := tarNames(out), tarNames(tb); slices.Equal(got, want) == c.warn {
					t.Errorf("dpkg-deb reads the entries %q of %s, want others than %q: %v", got, m.name, want, c.warn)
				}
			}
		})
	}
}

// TestWarningsStreamsFirst checks that the warning about several streams is
// there when a member has more entries to warn about than the limit.
func TestWarningsStreamsFirst(t *testing.T) {
	entries := []tarEntry{dir("./"), regular("./control", controlFile)}
	for i := range maxWarnings + 1 {
		entries = append(entries, regular(fmt.Sprintf("./%d.x", i), ""))
	}
	tb := tarBytes(entries...)
	pkg := arBytes(arMember{name: "debian-binary", data: []byte("2.0\n")},
		arMember{name: "control.tar.xz", data: slices.Concat(compress(t, "xz", tb[:blockSize]), compress(t, "xz", tb[blockSize:]))},
		arMember{name: "data.tar", data: dataTar})
	list, cut := mustOpen(t, pkg).Control().Warnings()
	if len(list) != maxWarnings+1 || !cut || list[0].Path != "" {
		t.Errorf("%d warnings, cut %v, the first is %v", len(list), cut, list[0])
	}
}

// TestControlMemberWarnings checks the warnings about the files of the control
// member. Where dpkg is installed, it checks that dpkg refuses the package, or
// which files it installs in its database.
func TestControlMemberWarnings(t *testing.T) {
	haveDpkg := testtools.Have(t, "dpkg")
	long := strings.Repeat("n", maxControlName)
	const (
		noDir = "dpkg takes no directory"
		link  = "dpkg fails when this symlink doesn't lead to a file"
	)
	for _, c := range []struct {
		name    string
		entries []tarEntry
		// want has the start of the string of each warning.
		want []string
		// installed are the files that dpkg installs in its database, or nil
		// when it fails.
		installed []string
	}{
		{"files", []tarEntry{regular("./conffiles", ""), regular("./md5sums", ""), regular("./other", "")}, nil, []string{"conffiles", "md5sums", "other"}},
		{"symlink", []tarEntry{regular("./other", ""), symlink("./s", "other")}, []string{`dpkg differs: "s": ` + link}, []string{"other", "s"}},
		{"symlink that isn't UTF-8", []tarEntry{symlink("./s\xff", "missing")}, []string{`dpkg differs: "s\xff": ` + link}, nil},
		{"hard link to a symlink", []tarEntry{regular("./other", ""), symlink("./s", "other"), linkToSymlink("./h", "./s")}, []string{`dpkg differs: "h": ` + link, `dpkg differs: "s": ` + link}, []string{"h", "other", "s"}},
		{"name of a dot", []tarEntry{regular("./postinst.bak", ""), regular("./other", "")}, []string{`dpkg differs: "postinst.bak": dpkg leaves out a control file with a dot`}, []string{"other"}},
		{"long name of a dot", []tarEntry{longName('L', "./n."+long), regular("./x", "")}, []string{`dpkg differs: "n.` + long + `": dpkg leaves out`}, []string{}},
		{"directory of a dot", []tarEntry{dir("./d.d/"), regular("./d.d/x", "")}, []string{`dpkg fails: "d.d": ` + noDir}, nil},
		{"list", []tarEntry{regular("./list", "/x\n")}, []string{`dpkg differs: "list": dpkg leaves out a control file of this name`}, []string{}},
		{"longest name", []tarEntry{longName('L', "./"+long), regular("./x", "")}, nil, []string{long}},
		{"longest name and one byte", []tarEntry{longName('L', "./"+long+"n"), regular("./x", "")}, []string{`dpkg fails: "` + long + `n": dpkg takes no control file with a name`}, nil},
		{"directory", []tarEntry{dir("./d/")}, []string{`dpkg fails: "d": ` + noDir}, nil},
		{"directory of a file", []tarEntry{dir("./d/"), regular("./d/x", "")}, []string{`dpkg fails: "d": ` + noDir}, nil},
		{"directory over a file", []tarEntry{regular("./d", ""), dir("./d/")}, []string{`dpkg fails: "d": ` + noDir}, nil},
		{"missing directory of a file", []tarEntry{regular("./d/x", "")}, []string{`dpkg fails: "d": ` + noDir}, nil},
		{"symlink to a missing file", []tarEntry{symlink("./s", "missing")}, []string{`dpkg differs: "s": ` + link}, nil},
		{"symlink to itself", []tarEntry{symlink("./s.s", "s.s")}, []string{`dpkg differs: "s.s": ` + link}, nil},
		{"symlink to the root", []tarEntry{symlink("./s", ".")}, []string{`dpkg differs: "s": ` + link}, nil},
		{"fifo", []tarEntry{fifo("./p")}, []string{`dpkg fails: "p": dpkg opens each control file, and waits forever`}, nil},
		{"device", []tarEntry{device("./null", '3', 1, 3)}, []string{`dpkg fails: "null": dpkg opens and syncs each control file`}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctrl := tarBytes(append([]tarEntry{dir("./"), regular("./control", controlFile)}, c.entries...)...)
			pkg := deb(t, "", ctrl, dataTar)
			if got := warningStrings(t, mustOpen(t, pkg).Control()); !slices.EqualFunc(got, c.want, strings.HasPrefix) {
				t.Errorf("warnings %q, want %q", got, c.want)
			}
			// dpkg never finishes for a fifo, and GNU tar needs root to make
			// a device.
			if !haveDpkg || c.name == "fifo" || c.name == "device" {
				return
			}
			root, err := unpackRoot(t, pkg)
			if (err != nil) != (c.installed == nil && c.want != nil) {
				t.Fatalf("dpkg: %v, want it to fail: %v", err, c.installed == nil)
			}
			if err != nil {
				return
			}
			files, err := filepath.Glob(filepath.Join(filepath.Dir(root), "admin", "info", "test.*"))
			if err != nil {
				t.Fatal(err)
			}
			var installed []string
			for _, f := range files {
				name := strings.TrimPrefix(filepath.Base(f), "test.")
				b, err := os.ReadFile(f)
				// dpkg writes the list of files itself.
				if name != "list" {
					installed = append(installed, name)
					// The symlinks lead to nothing.
					if link := slices.Contains([]string{"h", "s"}, name); (err != nil) != link {
						t.Errorf("read the installed %s: %v", name, err)
					}
				} else if err != nil || strings.Contains(string(b), "/x\n") {
					t.Errorf("dpkg installs the list %q, %v", b, err)
				}
			}
			// dpkg makes md5sums when the package has none.
			installed = slices.DeleteFunc(installed, func(name string) bool {
				return name == "md5sums" && !slices.Contains(c.installed, name)
			})
			if !slices.Equal(installed, c.installed) {
				t.Errorf("dpkg installs %q, want %q", installed, c.installed)
			}
		})
	}
}

// warningStrings returns the strings of the warnings of an FS.
func warningStrings(t *testing.T, fsys *FS) []string {
	t.Helper()
	list, cut := fsys.Warnings()
	if cut {
		t.Error("the warnings are cut")
	}
	var got []string
	for _, w := range list {
		if w.Field != "" || w.Message == "" {
			t.Errorf("warning %#v", w)
		}
		got = append(got, w.String())
	}
	return got
}

// TestDataWarnings checks the warnings about the entries of a data member.
// Where dpkg is installed, it checks that dpkg --unpack does what they say.
func TestDataWarnings(t *testing.T) {
	haveDpkg := testtools.Have(t, "dpkg")
	const (
		missing = "the package has no entry for a directory on its path"
		suffix  = "dpkg gives files names that end in "
		mode    = "an entry replaces a setuid, setgid or sticky file here"
	)
	setuid := tarEntry{name: "./a", typ: '0', mode: 0o4755}
	setuidLink := tarEntry{name: "./b", typ: '1', mode: 0o4755, linkname: "./a"}
	e246, e247 := strings.Repeat("e", 246), strings.Repeat("e", 247)
	// deep returns a path of n bytes, with elements of up to 200 bytes, after
	// the entries for the directories on it.
	deep := func(n int) (dirs []tarEntry, path string) {
		path = "./"
		for len(path)-2+200 < n {
			path += strings.Repeat("d", 199) + "/"
			dirs = append(dirs, longName('L', path), dir("./x"))
		}
		return dirs, path + strings.Repeat("f", n-(len(path)-2))
	}
	long := func(n int) []tarEntry {
		dirs, path := deep(n)
		return append(dirs, longName('L', path), regular("./x", ""))
	}
	_, path4086 := deep(4086)
	for _, c := range []struct {
		name    string
		entries []tarEntry
		dpkg    dpkgResult
		// want has the start of the string of each warning.
		want []string
	}{
		{"missing directory", []tarEntry{regular("./a/b/c", "")}, dpkgFails, []string{`dpkg fails: "a/b/c": ` + missing}},
		{"missing directory of several files", []tarEntry{regular("./a/b", ""), regular("./a/c", ""), regular("./a/d/e", "")}, dpkgFails, []string{`dpkg fails: "a/b": ` + missing, `dpkg fails: "a/d/e": ` + missing}},
		{"later directory of a file", []tarEntry{regular("./a/b", ""), dir("./a/")}, dpkgFails, []string{`dpkg fails: "a/b": ` + missing}},
		{"later directory of a symlink", []tarEntry{symlink("./a/s", "t"), dir("./a/")}, dpkgSame, nil},
		{"missing directory of a symlink and a file", []tarEntry{symlink("./a/s", "t"), regular("./a/f", "")}, dpkgFails, []string{`dpkg fails: "a/f": ` + missing}},
		{"no entry for the root", []tarEntry{regular("./a", "")}, dpkgSame, nil},
		{"missing directory of a symlink", []tarEntry{symlink("./a/s", "t")}, dpkgFails, []string{`dpkg fails: "a/s": ` + missing}},
		{"later directory of two symlinks", []tarEntry{dir("./t/"), symlink("./a", "t"), symlink("./a/s", "x"), dir("./a/")}, dpkgSame, nil},
		{"hard link to a symlink", []tarEntry{symlink("./a", "x"), hardlink("./b", "./a")}, dpkgFails, []string{`dpkg differs: "b": it is a hard link to a symlink`}},
		{"hard link to a symlink that a directory replaces", []tarEntry{symlink("./a", "x"), dir("./a/"), hardlink("./b", "./a")}, dpkgFails, []string{`dpkg differs: "b": it is a hard link to a symlink`}},
		{"hard link to a symlink in a missing directory", []tarEntry{symlink("./a/s", "x"), hardlink("./b", "./a/s")}, dpkgFails, []string{`dpkg fails: "a/s": ` + missing, `dpkg differs: "b": it is a hard link to a symlink`}},
		{"hard link to a replaced file", []tarEntry{regular("./a", ""), fifo("./a"), hardlink("./b", "./a"), regular("./a", "")}, dpkgFails, []string{`dpkg fails: "b": its target was replaced`}},
		{"hard link of another spelling", []tarEntry{dir("./a/"), regular("./a/x", ""), hardlink("./b", "a//x")}, dpkgFails, []string{`dpkg differs: "b": it spells the path of its target in another way than the target's own entry`}},
		{"hard link of another spelling to a fifo", []tarEntry{dir("./a/"), fifo("./a/x"), hardlink("./b", "a//x")}, dpkgSame, nil},
		{"hard link to an earlier fifo", []tarEntry{dir("./a/"), fifo("./a/x"), regular("./a//x", ""), hardlink("./b", "./a/x")}, dpkgDiffers, []string{`dpkg differs: "b": it spells the path of its target in another way than the last entry`}},
		{"hard link to the fifo it replaces", []tarEntry{fifo("./a"), hardlink("./a", "./a")}, dpkgDiffers, []string{`dpkg differs: "a": a hard link replaces its own target`}},
		{"directory over a file", []tarEntry{regular("./a", ""), dir("./a/")}, dpkgFails, []string{`dpkg fails: "a": a directory, device or fifo replaces a file`}},
		{"directory over a file over a directory", []tarEntry{dir("./a/"), regular("./a", ""), dir("./a/")}, dpkgFails, []string{`dpkg fails: "a": a directory and a file or link have this path`}},
		{"two spellings", []tarEntry{dir("./a/"), regular("./a/x", ""), regular("./a/./x", "")}, dpkgFails, []string{`dpkg fails: "a/x": two entries spell this path`}},
		{"two spellings of a directory", []tarEntry{dir("./a/"), dir("./a/b/"), dir("./a//b/")}, dpkgSame, nil},
		{"fifo of a trailing slash", []tarEntry{fifo("./a/")}, dpkgFails, []string{`dpkg fails: "a": dpkg takes no name that ends in a slash here, as "./a/" does`}},
		{"slashes at the end of a missing directory", []tarEntry{regular("./a/x", ""), dir("./a//")}, dpkgFails, []string{`dpkg fails: "a/x": ` + missing, `dpkg fails: "a": dpkg takes no name that ends in a slash here`}},
		{"slashes at the end of a directory that a file replaces", []tarEntry{dir("./a/"), regular("./a", ""), dir("./a//")}, dpkgFails, []string{`dpkg fails: "a": a directory and a file or link have this path`}},
		{"slash at the end of a file", []tarEntry{regular("./a/", ""), regular("./a", "")}, dpkgSame, nil},
		{"directory over a hard link to a fifo", []tarEntry{fifo("./a"), hardlink("./b", "./a"), dir("./b/")}, dpkgFails, []string{`dpkg fails: "b": a directory, device or fifo replaces a file`}},
		{"file, directory, symlink", []tarEntry{regular("./a", ""), dir("./a/"), symlink("./a", "b")}, dpkgFails, []string{`dpkg fails: "a": a directory, device or fifo replaces a file`}},
		{"symlink over a file", []tarEntry{regular("./a", ""), symlink("./a", "b"), regular("./b", "")}, dpkgFails, []string{`dpkg fails: "a": a file and a link that isn't one have this path`}},
		{"symlink over a hard link", []tarEntry{regular("./b", ""), hardlink("./a", "./b"), symlink("./a", "b")}, dpkgSame, nil},
		{"file over a hard link, then a symlink", []tarEntry{regular("./b", ""), hardlink("./a", "./b"), regular("./a", ""), symlink("./a", "b")}, dpkgFails, []string{`dpkg fails: "a": a file and a link that isn't one have this path`}},
		{"hard link to itself of another spelling", []tarEntry{dir("./a/"), fifo("./a/b"), hardlink("./a//b", "./a/b")}, dpkgDiffers, []string{`dpkg differs: "a/b": a hard link replaces its own target`}},
		{"element of 246 bytes", []tarEntry{longName('L', "./"+e246), regular("./x", "")}, dpkgSame, nil},
		{"element of 247 bytes", []tarEntry{longName('L', "./"+e247), regular("./x", "")}, dpkgFails, []string{`dpkg fails: "` + e247 + `": dpkg appends .dpkg-new to its name`}},
		{"directory of 247 bytes", []tarEntry{longName('L', "./"+e247+"/"), dir("./x")}, dpkgFails, []string{`dpkg fails: "` + e247 + `": dpkg appends .dpkg-new to its name`}},
		// A path that is as long as Linux takes can't be unpacked below
		// another directory, which dpkg does here.
		{"path of 4085 bytes", long(4085), dpkgFails, nil},
		{"path of 4086 bytes", long(4086), dpkgFails, []string{fmt.Sprintf("dpkg fails: %q: dpkg appends .dpkg-new to its path", path4086[2:])}},
		{"name out of the root", []tarEntry{regular("./../x", "")}, dpkgDiffers, []string{`dpkg differs: "x": its name "./../x" leads out of the root`}},
		{"directory out of the root", []tarEntry{dir("./../")}, dpkgSame, []string{`dpkg differs: ".": its name "./../" leads out of the root`}},
		{"symlink of a directory out of the root", []tarEntry{symlink("./../.", "x")}, dpkgSame, []string{`dpkg differs: ".": its name "./../." leads out of the root`}},

		{"setuid file with a hard link replaced", []tarEntry{setuid, setuidLink, regular("./a", "")}, dpkgDiffers, []string{`dpkg differs: "a": ` + mode}},
		{"hard link to a setuid file replaced", []tarEntry{setuid, setuidLink, regular("./b", "")}, dpkgDiffers, []string{`dpkg differs: "b": ` + mode}},
		{"hard link to a setuid file replaced by a symlink", []tarEntry{setuid, setuidLink, symlink("./b", "x")}, dpkgDiffers, []string{`dpkg differs: "b": ` + mode}},
		{"setuid file replaced by another hard link", []tarEntry{setuid, setuidLink, regular("./c", ""), hardlink("./a", "./c")}, dpkgDiffers, []string{`dpkg differs: "a": ` + mode}},
		{"setgid file with a hard link replaced", []tarEntry{{name: "./a", typ: '0', mode: 0o2644}, {name: "./b", typ: '1', mode: 0o2644, linkname: "./a"}, regular("./a", "")}, dpkgDiffers, []string{`dpkg differs: "a": ` + mode}},
		{"sticky file with two hard links replaced twice", []tarEntry{{name: "./a", typ: '0', mode: 0o1644}, {name: "./b", typ: '1', mode: 0o1644, linkname: "./a"}, {name: "./c", typ: '1', mode: 0o1644, linkname: "./a"}, regular("./a", ""), regular("./b", "")}, dpkgDiffers, []string{`dpkg differs: "a": ` + mode}},
		{"file made setuid by its hard link replaced", []tarEntry{regular("./a", ""), setuidLink, regular("./a", "")}, dpkgDiffers, []string{`dpkg differs: "a": ` + mode}},
		{"setuid file without another hard link replaced", []tarEntry{setuid, regular("./a", "")}, dpkgSame, nil},
		{"setuid file and its hard link replaced", []tarEntry{setuid, setuidLink, regular("./a", ""), regular("./b", "")}, dpkgSame, nil},
		{"setuid file replaced by its hard link", []tarEntry{setuid, setuidLink, {name: "./a", typ: '1', mode: 0o4755, linkname: "./b"}}, dpkgSame, nil},
		{"setuid file replaced before another hard link", []tarEntry{setuid, setuidLink, regular("./a", ""), {name: "./c", typ: '1', mode: 0o4755, linkname: "./b"}}, dpkgSame, nil},
		{"setuid file replaced before and after another hard link", []tarEntry{setuid, setuidLink, regular("./a", ""), {name: "./c", typ: '1', mode: 0o4755, linkname: "./b"}, regular("./b", "")}, dpkgDiffers, []string{`dpkg differs: "b": ` + mode}},
		{"file with a hard link replaced", []tarEntry{regular("./a", ""), hardlink("./b", "./a"), regular("./a", "")}, dpkgSame, nil},

		// These are the names of doc/compatibility.md.
		{"file a.dpkg-new, then file a", []tarEntry{regular("./a.dpkg-new", "1"), regular("./a", "2")}, dpkgDiffers, []string{`dpkg differs: "a.dpkg-new": ` + suffix}},
		{"file a.dpkg-new, then symlink a", []tarEntry{regular("./a.dpkg-new", "1"), symlink("./a", "2")}, dpkgDiffers, []string{`dpkg differs: "a.dpkg-new": ` + suffix}},
		{"file a.dpkg-new, then hard link a", []tarEntry{regular("./a.dpkg-new", "1"), regular("./b", "2"), hardlink("./a", "./b")}, dpkgDiffers, []string{`dpkg differs: "a.dpkg-new": ` + suffix}},
		{"fifo a.dpkg-new, then file a", []tarEntry{fifo("./a.dpkg-new"), regular("./a", "2")}, dpkgDiffers, []string{`dpkg differs: "a.dpkg-new": ` + suffix}},
		{"file a.dpkg-tmp, then file a", []tarEntry{regular("./a.dpkg-tmp", "1"), regular("./a", "2")}, dpkgDiffers, []string{`dpkg differs: "a.dpkg-tmp": ` + suffix}},
		{"file a, then file a.dpkg-tmp", []tarEntry{dir("./d/"), regular("./d/a", "1"), regular("./d/a.dpkg-tmp", "2")}, dpkgDiffers, []string{`dpkg differs: "d/a.dpkg-tmp": ` + suffix}},
		{"directory a.dpkg-new with a file, then file a", []tarEntry{dir("./a.dpkg-new/"), regular("./a.dpkg-new/x", "1"), regular("./a", "2")}, dpkgFails, []string{`dpkg differs: "a.dpkg-new": ` + suffix}},
		{"file a.dpkg-new, then file a twice", []tarEntry{regular("./a.dpkg-new", "1"), regular("./a", "2"), regular("./a", "3")}, dpkgDiffers, []string{`dpkg differs: "a.dpkg-new": ` + suffix}},
		{"file in a.dpkg-new, then that directory and file a", []tarEntry{regular("./a.dpkg-new/x", ""), dir("./a.dpkg-new/"), regular("./a", "2")}, dpkgFails, []string{`dpkg fails: "a.dpkg-new/x": ` + missing, `dpkg differs: "a.dpkg-new": ` + suffix}},
		{"file in a, then file a.dpkg-new", []tarEntry{regular("./a/x", ""), regular("./a.dpkg-new", "1")}, dpkgFails, []string{`dpkg fails: "a/x": ` + missing, `dpkg differs: "a.dpkg-new": ` + suffix}},
		{"directory a, then a//, then its file .dpkg-tmp", []tarEntry{dir("./a/"), dir("./a//"), regular("./a/.dpkg-tmp", "1")}, dpkgDiffers, []string{`dpkg differs: "a/.dpkg-tmp": ` + suffix}},
		{"file a.dpkg-new alone", []tarEntry{regular("./a.dpkg-new", "1")}, dpkgSame, []string{`dpkg differs: "a.dpkg-new": ` + suffix + newSuffix}},
		{"file a.dpkg-old alone", []tarEntry{regular("./a.dpkg-old", "1")}, dpkgSame, []string{`dpkg differs: "a.dpkg-old": ` + suffix + oldSuffix}},
		{"file .dpkg-new.a", []tarEntry{regular("./.dpkg-new.a", "1")}, dpkgSame, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			pkg := deb(t, "", controlTar(), tarBytes(c.entries...))
			fsys, err := mustOpen(t, pkg).Data(context.Background(), newMemTemp)
			if err != nil {
				t.Fatal(err)
			}
			if got := warningStrings(t, fsys); !slices.EqualFunc(got, c.want, strings.HasPrefix) {
				t.Errorf("warnings\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(c.want, "\n"))
			}
			if !haveDpkg {
				return
			}
			root, err := unpackRoot(t, pkg)
			if (err != nil) != (c.dpkg == dpkgFails) {
				t.Fatalf("dpkg: %v, want it to fail: %v", err, c.dpkg == dpkgFails)
			}
			if err != nil {
				return
			}
			got, want := withoutOwners(describe(t, fsys)), describeDir(t, root)
			if (got == want) != (c.dpkg == dpkgSame) {
				t.Errorf("Data has\n%s\nand dpkg\n%s", got, want)
			}
		})
	}
}

// TestDataWarningsOver checks the warnings about entries that dpkg fails on,
// but installs in another way without an error when the system has a file or
// directory at some path. Data fails for an entry through a symlink, which dpkg
// also unpacks then.
func TestDataWarningsOver(t *testing.T) {
	haveDpkg := testtools.Have(t, "dpkg")
	for _, c := range []struct {
		name    string
		entries []tarEntry
		have    map[string]string
		// path is the entry that the warning is about, or "" where Data returns
		// ErrUnsupported. dpkg has the given data at the path file.
		path, file, data string
	}{
		{"file through a symlink", []tarEntry{dir("./opt/"), dir("./opt/d/"), symlink("./etc", "opt"), regular("./etc/d/f", "new")}, map[string]string{"etc/d/": ""}, "", "etc/d/f", "new"},
		{"hard link to a file through a symlink", []tarEntry{dir("./opt/"), regular("./opt/f", "new"), symlink("./etc", "opt"), hardlink("./h", "./etc/f")}, map[string]string{"etc/f": "old"}, "", "h", "old"},
		{"hard link of another spelling", []tarEntry{dir("./etc/"), regular("./etc/f", "new"), hardlink("./h", "./etc//f")}, map[string]string{"etc/f": "old"}, "h", "h", "old"},
		{"hard link to a symlink", []tarEntry{symlink("./a", "x"), hardlink("./h", "./a")}, map[string]string{"a": "old"}, "h", "h", "old"},
		{"hard link to a file out of the root", []tarEntry{regular("./f", "new"), hardlink("./h", "../f")}, map[string]string{"../f": "old"}, "h", "h", "old"},
	} {
		t.Run(c.name, func(t *testing.T) {
			pkg := deb(t, "", controlTar(), tarBytes(append([]tarEntry{dir("./")}, c.entries...)...))
			fsys, err := mustOpen(t, pkg).Data(context.Background(), newMemTemp)
			if c.path == "" {
				if !errors.Is(err, ErrUnsupported) {
					t.Errorf("Data: %v, want %v", err, ErrUnsupported)
				}
			} else if err != nil {
				t.Fatal(err)
			} else if list, _ := fsys.Warnings(); len(list) != 1 || list[0].Kind != DpkgDiffers || list[0].Path != c.path {
				t.Errorf("warnings %v, want that dpkg differs for %q", list, c.path)
			}
			if !haveDpkg {
				return
			}
			root, err := unpackOver(t, pkg, c.have)
			if err != nil {
				t.Fatalf("dpkg: %v", err)
			}
			if b, err := os.ReadFile(filepath.Join(root, c.file)); err != nil || string(b) != c.data {
				t.Errorf("dpkg has %q at %s, %v, want %q", b, c.file, err, c.data)
			}
			if c.path == "" {
				return
			}
			if b, err := fsys.ReadFile(c.file); err == nil && string(b) == c.data {
				t.Errorf("Data has %q at %s too", b, c.file)
			}
		})
	}
}

// TestDataWarningsLimit checks that many entries that dpkg fails on don't hide
// a later one that dpkg installs in another way.
func TestDataWarningsLimit(t *testing.T) {
	var entries []tarEntry
	for i := range 2 * maxWarnings {
		entries = append(entries, regular(fmt.Sprintf("./%d/f", i), ""))
	}
	entries = append(entries, regular("./a.dpkg-new", "1"), regular("./a", "2"))
	fsys, err := dataFS(t, "", tarBytes(entries...))
	if err != nil {
		t.Fatal(err)
	}
	list, cut := fsys.Warnings()
	if len(list) != maxWarnings+1 || !cut {
		t.Fatalf("%d warnings, cut %v, want %d and cut", len(list), cut, maxWarnings+1)
	}
	if w := list[maxWarnings]; w.Kind != DpkgDiffers || w.Path != "a.dpkg-new" {
		t.Errorf("last warning %v", w)
	}
}

// TestConffileWarnings checks the warnings about conffiles that dpkg -i
// doesn't install. Where dpkg is installed, it checks what dpkg does when it
// configures the package.
func TestConffileWarnings(t *testing.T) {
	haveDpkg := testtools.Have(t, "dpkg")
	const (
		link   = `dpkg differs: "a": it is a conffile, and dpkg can leave out a symlink`
		suffix = "dpkg gives files names that end in "
	)
	e246 := strings.Repeat("e", 246)
	for _, c := range []struct {
		name, conffiles string
		entries         []tarEntry
		// dpkg is what dpkg does when it installs the package for the first
		// time.
		dpkg dpkgResult
		want []string
	}{
		{"file", "/a\n/b\n", []tarEntry{regular("./a", "a"), hardlink("./b", "./a")}, dpkgSame, nil},
		{"file that isn't in the package", "/b\n", []tarEntry{regular("./a", "a")}, dpkgSame, nil},
		{"directory", "/a\n/a\n", []tarEntry{dir("./a/")}, dpkgFails, []string{`dpkg fails: "a": it is a conffile, and dpkg takes no directory`}},
		{"directory of a file", "/a\n", []tarEntry{dir("./a/"), regular("./a/x", "x")}, dpkgFails, []string{`dpkg fails: "a": it is a conffile, and dpkg takes no directory`}},
		{"later directory of a file", "/a\n", []tarEntry{regular("./a/x", "x"), dir("./a/")}, dpkgFails, []string{`dpkg fails: "a/x": the package has no entry for a directory`, `dpkg fails: "a": it is a conffile, and dpkg takes no directory`}},
		{"directory and a symlink", "/a\n", []tarEntry{dir("./a/"), symlink("./a", "b"), regular("./b", "b")}, dpkgDiffers, []string{`dpkg differs: "a": it is a conffile, and dpkg fails or installs the symlink`}},
		{"directory of a file and a symlink", "/a\n", []tarEntry{dir("./a/"), regular("./a/x", "x"), symlink("./a", "b"), regular("./b", "b")}, dpkgFails, []string{`dpkg fails: "a": it is a conffile, and dpkg takes no directory`}},
		{"directory of another spelling", "/a/\n", []tarEntry{dir("./a/"), regular("./a/x", "x")}, dpkgSame, nil},
		{"root", "/\n", []tarEntry{regular("./a", "a")}, dpkgFails, []string{`dpkg fails: ".": the conffiles file lists the root`}},
		{"fifo", "/a\n/a\n", []tarEntry{fifo("./a")}, dpkgFails, []string{`dpkg fails: "a": it is a conffile, and dpkg waits forever`}},
		{"device", "/a\n", []tarEntry{device("./a", '3', 1, 3)}, dpkgFails, []string{`dpkg fails: "a": it is a conffile, and dpkg reads all of it`}},
		{"block device", "/a\n", []tarEntry{device("./a", '4', 7, 0)}, dpkgFails, []string{`dpkg fails: "a": it is a conffile, and dpkg reads all of it`}},
		{"symlink", "/a\n", []tarEntry{symlink("./a", "b"), regular("./b", "b")}, dpkgSame, []string{link}},
		{"symlink to a directory", "/a\n", []tarEntry{symlink("./a", "b"), dir("./b/")}, dpkgFails, []string{link}},
		{"symlink to a missing file", "/a\n/a\n", []tarEntry{symlink("./a", "b")}, dpkgDiffers, []string{link}},
		{"symlink that isn't UTF-8", "/a\xff\n", []tarEntry{symlink("./a\xff", "b")}, dpkgDiffers, []string{`dpkg differs: "a\xff": it is a conffile, and dpkg can leave out a symlink`}},
		{"symlink to a later conffile", "/a\n/b\n", []tarEntry{symlink("./a", "b"), regular("./b", "b")}, dpkgDiffers, []string{link}},
		{"symlink to an earlier conffile", "/b\n/a\n", []tarEntry{symlink("./a", "b"), regular("./b", "b")}, dpkgSame, []string{link}},
		{"symlinks to a conffile through another", "/a\n/c\n", []tarEntry{symlink("./a", "c"), symlink("./c", "b"), regular("./b", "b")}, dpkgDiffers, []string{link, `dpkg differs: "c": it is a conffile, and dpkg can leave out a symlink`}},
		{"file of the name with .dpkg-new", "/a\n", []tarEntry{regular("./a.dpkg-new", "a")}, dpkgDiffers, []string{`dpkg differs: "a.dpkg-new": ` + suffix}},
		{"directory of the name with .dpkg-new", "/a\n", []tarEntry{dir("./a.dpkg-new/")}, dpkgFails, []string{`dpkg differs: "a.dpkg-new": ` + suffix}},
		{"file of the name with .dpkg-new through a symlink", "/l/a\n", []tarEntry{dir("./d/"), symlink("./l", "d"), regular("./d/a.dpkg-new", "a")}, dpkgDiffers, []string{`dpkg differs: "d/a.dpkg-new": ` + suffix}},
		{"path below a file", "/a/x\n", []tarEntry{regular("./a", "a")}, dpkgFails, []string{`dpkg fails: "a/x": it is a conffile, and dpkg fails as the package has something other than a directory`}},
		{"path of a file and a slash", "/a/\n", []tarEntry{regular("./a", "a")}, dpkgFails, []string{`dpkg fails: "a": it is a conffile, and dpkg fails as the package has something other than a directory`}},
		{"two names of one path", "/b\n/a/../b\n/b\n/a/../b\n", []tarEntry{regular("./a", "a"), symlink("./b", "missing")}, dpkgFails, []string{`dpkg differs: "b": it is a conffile, and dpkg can leave out a symlink`, `dpkg fails: "b": it is a conffile, and dpkg fails as the package has something other than a directory`}},
		// dpkg only looks for /a/../b before it renames a.dpkg-new to a.
		{"two names of one path before a conffile", "/a/../b\n/b\n/a\n", []tarEntry{regular("./a", "a"), symlink("./b", "missing")}, dpkgDiffers, []string{`dpkg fails: "b": it is a conffile, and dpkg fails as the package has something other than a directory`, `dpkg differs: "b": it is a conffile, and dpkg can leave out a symlink`}},
		{"path below a missing directory", "/x/y\n", []tarEntry{regular("./a", "a")}, dpkgSame, nil},
		{"path through a symlink to itself", "/l/x\n", []tarEntry{symlink("./l", "l")}, dpkgFails, nil},
		{"missing name of 246 bytes", "/" + e246 + "\n", nil, dpkgSame, nil},
		{"missing name of 247 bytes", "/" + e246 + "e\n", nil, dpkgFails, []string{`dpkg fails: "` + e246 + `e": it is a conffile, and dpkg fails as its name is longer`}},
		{"path below a missing directory of 256 bytes", "/" + e246 + "0123456789/x\n", nil, dpkgFails, []string{`dpkg fails: "` + e246 + `0123456789/x": it is a conffile, and dpkg fails as its name is longer`}},
		{"removed file", "remove-on-upgrade /d/../f\n", []tarEntry{dir("./d/")}, dpkgSame, nil},
		{"removed file through a symlink", "remove-on-upgrade /l/f\n", []tarEntry{dir("./t/"), regular("./t/f", "f"), symlink("./l", "t")}, dpkgDiffers, []string{`dpkg differs: "l/f": it is marked for removal on upgrade`}},
		{"removed file with .dpkg-dist", "remove-on-upgrade /f\n", []tarEntry{regular("./f.dpkg-dist", "f")}, dpkgDiffers, []string{`dpkg differs: "f.dpkg-dist": ` + suffix}},
		{"removed file with .dpkg-dist through a symlink", "remove-on-upgrade /l/f\n", []tarEntry{dir("./t/"), regular("./t/f.dpkg-dist", "f"), symlink("./l", "t")}, dpkgDiffers, []string{`dpkg differs: "t/f.dpkg-dist": ` + suffix, `dpkg differs: "l/f": it is marked for removal on upgrade`}},
		{"removed name of a conffile with .dpkg-new", "/a\nremove-on-upgrade /a.dpkg-new\n", []tarEntry{regular("./a", "a")}, dpkgDiffers, []string{`dpkg differs: "a.dpkg-new": it is marked for removal on upgrade`}},
		{"removed file out of the root", "remove-on-upgrade /d/../../f\n", []tarEntry{dir("./d/")}, dpkgSame, []string{`dpkg differs: "f": the name "d/../../f" leads out of the root`}},
		{"removed root", "remove-on-upgrade /\n", nil, dpkgFails, []string{`dpkg fails: ".": the conffiles file lists the root`}},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctrl := tarBytes(regular("./control", controlFile), regular("./conffiles", c.conffiles))
			entries := append([]tarEntry{dir("./")}, c.entries...)
			if c.name == "removed root" {
				// Data fails when the root has an entry.
				entries = []tarEntry{regular("./x", "x")}
			}
			pkg := deb(t, "gzip", ctrl, tarBytes(entries...))
			fsys, err := mustOpen(t, pkg).Data(context.Background(), newMemTemp)
			if err != nil {
				t.Fatal(err)
			}
			if got := warningStrings(t, fsys); !slices.EqualFunc(got, c.want, strings.HasPrefix) {
				t.Errorf("warnings %q, want %q", got, c.want)
			}
			// dpkg never finishes for a fifo and needs root to make a device,
			// and describe only takes UTF-8.
			if !haveDpkg || c.name == "fifo" || strings.HasSuffix(c.name, "device") || !utf8.ValidString(c.conffiles) {
				return
			}
			root, err := unpackRoot(t, pkg)
			if err == nil {
				err = runDpkg(root, "--configure", "-a")
			}
			if (err != nil) != (c.dpkg == dpkgFails) {
				t.Fatalf("dpkg: %v, want it to fail: %v", err, c.dpkg == dpkgFails)
			}
			if err != nil {
				return
			}
			got, want := withoutOwners(describe(t, fsys)), describeDir(t, root)
			if (got == want) != (c.dpkg == dpkgSame) {
				t.Errorf("Data has\n%s\nand dpkg\n%s", got, want)
			}
		})
	}
}

// TestSymlinkConffileUpgrade checks that dpkg leaves a symlink that is a
// conffile under another name when it installs the package again. That is why
// there is a warning about each such symlink.
func TestSymlinkConffileUpgrade(t *testing.T) {
	testtools.Need(t, "dpkg")
	ctrl := tarBytes(regular("./control", controlFile), regular("./conffiles", "/a\n"))
	root, err := unpackRoot(t, deb(t, "", ctrl, tarBytes(dir("./"), symlink("./a", "b"), regular("./b", "b"))))
	if err != nil {
		t.Fatal(err)
	}
	if err := runDpkg(root, "--configure", "-a"); err != nil {
		t.Fatal(err)
	}
	const once = "a Lrwxrwxrwx -> b\nb -rw-r--r-- \"b\""
	if got := describeDir(t, root); got != once {
		t.Errorf("installed\n%s\nwant\n%s", got, once)
	}
	if err := runDpkg(root, "--install", filepath.Join(filepath.Dir(root), "p.deb")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(root, "a.dpkg-new")); err != nil {
		t.Errorf("installed again: %v", err)
	}
}

// TestNoWarnings checks that packages which dpkg-deb builds in each
// compression have no warnings.
func TestNoWarnings(t *testing.T) {
	testtools.Need(t, "dpkg-deb")
	src := t.TempDir()
	// dpkg -i fails for a hard link to a symlink.
	tree := sampleTree()
	delete(tree, "usr/lib/link-hard")
	writeTree(t, src, tree)
	for _, c := range dpkgCompressions {
		p := mustOpen(t, buildDeb(t, src, c.flag))
		data, err := p.Data(context.Background(), newMemTemp)
		if err != nil {
			t.Fatal(err)
		}
		st, err := p.ControlFields()
		if err != nil {
			t.Fatal(err)
		}
		control, cut := p.Control().Warnings()
		list, dataCut := data.Warnings()
		if list = slices.Concat(control, list, st.Warnings()); len(list) != 0 || cut || dataCut {
			t.Errorf("%s: warnings %v", c.flag, list)
		}
	}
}
