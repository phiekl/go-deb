// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package deb

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"testing"

	"pxy.se/go/compress/xz"
	"pxy.se/go/compress/zstd"
)

// These builders make the ar and tar archives of the tests. They can make
// any structure, including ones that dpkg-deb doesn't write and damaged
// ones.

// tarEntry is an entry of a tar archive that the tests build.
type tarEntry struct {
	name     string
	typ      byte
	mode     int64
	uid, gid int64
	uname    string
	gname    string
	data     string
	linkname string
	mtime    int64
	major    int64
	minor    int64
	// format sets the magic of the header. It is "gnu", the default,
	// "ustar" or "v7".
	format string
	prefix string
	// size, where set, is written as the size in place of the length
	// of data.
	size *int64
	// edit edits the header before its checksum is computed, and
	// editSum after.
	edit, editSum func(h []byte)
}

func regular(name, data string) tarEntry {
	return tarEntry{name: name, typ: '0', mode: 0o644, data: data}
}

func dir(name string) tarEntry { return tarEntry{name: name, typ: '5', mode: 0o755} }

func symlink(name, target string) tarEntry {
	return tarEntry{name: name, typ: '2', mode: 0o777, linkname: target}
}

func hardlink(name, target string) tarEntry {
	return tarEntry{name: name, typ: '1', mode: 0o644, linkname: target}
}

func fifo(name string) tarEntry { return tarEntry{name: name, typ: '6', mode: 0o644} }

func device(name string, typ byte, major, minor int64) tarEntry {
	return tarEntry{name: name, typ: typ, mode: 0o600, major: major, minor: minor}
}

// longName returns a GNU long name entry for name, as GNU tar writes it.
// The type typ is 'L' or 'K'.
func longName(typ byte, name string) tarEntry {
	return tarEntry{name: "././@LongLink", typ: typ, mode: 0o644, data: name + "\x00"}
}

// cutName returns a GNU long name entry for name, whose header has a size that
// ends within name.
func cutName(typ byte, name string, size int64) tarEntry {
	return tarEntry{name: "././@LongLink", typ: typ, mode: 0o644, data: name, size: &size}
}

// octal returns n as an octal field of size bytes, ending in a NUL byte.
func octal(n int64, size int) []byte {
	return []byte(fmt.Sprintf("%0*o\x00", size-1, n))
}

func (e tarEntry) header() []byte {
	h := make([]byte, blockSize)
	copy(h[0:100], e.name)
	copy(h[100:108], octal(e.mode, 8))
	copy(h[108:116], octal(e.uid, 8))
	copy(h[116:124], octal(e.gid, 8))
	size := int64(len(e.data))
	if e.size != nil {
		size = *e.size
	}
	copy(h[124:136], octal(size, 12))
	copy(h[136:148], octal(e.mtime, 12))
	h[156] = e.typ
	copy(h[157:257], e.linkname)
	switch e.format {
	case "", "gnu":
		copy(h[257:265], "ustar  \x00")
	case "ustar":
		copy(h[257:265], "ustar\x0000")
	}
	if e.format != "v7" {
		copy(h[265:297], e.uname)
		copy(h[297:329], e.gname)
		copy(h[329:337], octal(e.major, 8))
		copy(h[337:345], octal(e.minor, 8))
		copy(h[345:500], e.prefix)
	}
	if e.edit != nil {
		e.edit(h)
	}
	setChecksum(h)
	if e.editSum != nil {
		e.editSum(h)
	}
	return h
}

// setChecksum sets the checksum of the header h, as GNU tar writes it.
func setChecksum(h []byte) {
	copy(h[148:156], "        ")
	sum := 0
	for _, c := range h {
		sum += int(c)
	}
	copy(h[148:156], fmt.Sprintf("%06o\x00 ", sum))
}

// pad pads b with zeros to a whole number of blocks.
func pad(b []byte) []byte {
	return append(b, make([]byte, -len(b)&(blockSize-1))...)
}

// tarRaw returns the headers and data of the entries, without the blocks
// of zeros that end an archive.
func tarRaw(entries ...tarEntry) []byte {
	var b []byte
	for _, e := range entries {
		b = append(b, e.header()...)
		b = append(b, pad([]byte(e.data))...)
	}
	return b
}

// tarBytes returns an archive of the entries that ends in two blocks of
// zeros.
func tarBytes(entries ...tarEntry) []byte {
	return append(tarRaw(entries...), make([]byte, 2*blockSize)...)
}

// arMember is a member of an ar archive that the tests build.
type arMember struct {
	// name is written as it is, padded with spaces.
	name string
	data []byte
	// size, where not empty, is written as the size field.
	size string
	// noPad leaves out the padding to an even size.
	noPad bool
	// fmag, where not empty, is written in place of "`\n".
	fmag string
}

func arBytes(members ...arMember) []byte {
	b := []byte(arMagic)
	for _, m := range members {
		size := m.size
		if size == "" {
			size = fmt.Sprint(len(m.data))
		}
		fmag := m.fmag
		if fmag == "" {
			fmag = arFmag
		}
		h := fmt.Sprintf("%-16.16s%-12d%-6d%-6d%-8o%-10.10s%s", m.name, 1700000000, 0, 0, 0o100644, size, fmag)
		b = append(b, h...)
		b = append(b, m.data...)
		if len(m.data)%2 != 0 && !m.noPad {
			b = append(b, '\n')
		}
	}
	return b
}

// controlFile is the control file of the packages the tests build.
const controlFile = "Package: test\nVersion: 1.0\nArchitecture: all\nMaintainer: Test <test@example.com>\nDescription: a test\n"

// controlTar returns a control.tar that holds controlFile.
func controlTar() []byte {
	return tarBytes(dir("./"), regular("./control", controlFile))
}

// compress returns data compressed with the compression, which is named
// as in Member.Compression.
func compress(t testing.TB, compression string, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	var w io.WriteCloser
	var err error
	switch compression {
	case "":
		return data
	case "gzip":
		w = gzip.NewWriter(&buf)
	case "xz":
		w, err = xz.NewWriter(&buf)
	case "zstd":
		w, err = zstd.NewWriter(&buf)
	default:
		t.Fatalf("unknown compression %q", compression)
	}
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// extensions maps each compression to the extension of a member's name.
var extensions = map[string]string{"": "", "gzip": ".gz", "xz": ".xz", "zstd": ".zst"}

// deb returns a package of the control.tar and data.tar, both compressed
// with the compression.
func deb(t testing.TB, compression string, control, data []byte) []byte {
	t.Helper()
	ext := extensions[compression]
	return arBytes(
		arMember{name: "debian-binary", data: []byte("2.0\n")},
		arMember{name: "control.tar" + ext, data: compress(t, compression, control)},
		arMember{name: "data.tar" + ext, data: compress(t, compression, data)},
	)
}

// memTemp is a Temp in memory.
type memTemp struct{ b []byte }

func (m *memTemp) Write(p []byte) (int, error) {
	m.b = append(m.b, p...)
	return len(p), nil
}

func (m *memTemp) ReadAt(p []byte, off int64) (int, error) {
	if off >= int64(len(m.b)) {
		return 0, io.EOF
	}
	n := copy(p, m.b[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func newMemTemp() (Temp, error) { return &memTemp{}, nil }

// open opens the package b.
func open(b []byte) (*Package, error) {
	return Open(context.Background(), bytes.NewReader(b), int64(len(b)))
}

func mustOpen(t testing.TB, b []byte) *Package {
	t.Helper()
	p, err := open(b)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return p
}

// dataFS returns the FS of data.tar in a package with the compression.
func dataFS(t testing.TB, compression string, data []byte) (*FS, error) {
	t.Helper()
	p := mustOpen(t, deb(t, compression, controlTar(), data))
	return p.Data(context.Background(), newMemTemp)
}

// describe describes the FS with a line for each path, sorted by path.
// Each line gives the type, mode, owners, link target and data, and the first
// path that shares the file through hard links.
func describe(t testing.TB, fsys *FS) string {
	t.Helper()
	var lines []string
	first := map[uint64]string{}
	var walk func(dir string)
	walk = func(dir string) {
		ents, err := fsys.ReadDir(dir)
		if err != nil {
			t.Fatalf("ReadDir %s: %v", dir, err)
		}
		for _, e := range ents {
			p := e.Name()
			if dir != "." {
				p = dir + "/" + p
			}
			info, err := fsys.Lstat(p)
			if err != nil {
				t.Fatalf("Lstat %s: %v", p, err)
			}
			st := info.Sys().(*Stat)
			line := fmt.Sprintf("%s %v %d:%d", p, info.Mode(), st.UID, st.GID)
			switch {
			case info.Mode().IsRegular():
				b, err := fsys.ReadFile(p)
				if err != nil {
					t.Fatalf("ReadFile %s: %v", p, err)
				}
				line += fmt.Sprintf(" %q", b)
			case info.Mode()&fs.ModeSymlink != 0:
				line += " -> " + st.Linkname
			case info.Mode()&fs.ModeDevice != 0:
				line += fmt.Sprintf(" %d,%d", st.Major, st.Minor)
			}
			if !info.IsDir() {
				line += sharedWith(first, st.Ino, p)
			}
			lines = append(lines, line)
			if info.IsDir() {
				walk(p)
			}
		}
	}
	walk(".")
	return strings.Join(lines, "\n")
}

// sharedWith returns what a description has for the file path, whose inode is
// ino, when an earlier path shares it. first has the first path of each inode.
func sharedWith(first map[uint64]string, ino uint64, path string) string {
	if p, ok := first[ino]; ok {
		return " = " + p
	}
	first[ino] = path
	return ""
}
