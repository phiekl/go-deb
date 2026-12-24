// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package deb

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"testing"
	"time"

	"pxy.se/go/deb/internal/testtools"
)

// readTar reads the archive b with a Reader. It returns the headers, the
// data of each entry and the error.
func readTar(b []byte) ([]*Header, []string, error) {
	tr := NewReader(bytes.NewReader(b))
	var hs []*Header
	var data []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return hs, data, nil
		}
		if err != nil {
			return hs, data, err
		}
		d, err := io.ReadAll(tr)
		if err != nil {
			return hs, data, err
		}
		hs = append(hs, h)
		data = append(data, string(d))
	}
}

// field returns an edit that writes s at off in a header.
func field(off int, s string) func([]byte) {
	return func(h []byte) { copy(h[off:], s) }
}

// signedChecksum sets the checksum of a header to the sum of its bytes
// taken as signed, as some old tars wrote it.
func signedChecksum(h []byte) {
	copy(h[148:156], "        ")
	sum := 0
	for _, c := range h {
		sum += int(int8(c))
	}
	copy(h[148:156], fmt.Sprintf("%06o\x00 ", sum))
}

// tarCases are archives that test each rule of dpkg's tar reader in
// lib/dpkg/tarfn.c. Each gives the error that Reader returns and a check
// of what it reads.
var tarCases = []struct {
	name  string
	b     []byte
	err   error
	check func(t *testing.T, hs []*Header, data []string)
	// dataErr is set for an archive that the Reader reads, but that dpkg
	// -i fails to unpack, as Data does.
	dataErr bool
	// noDpkg is set for a case that isn't checked with dpkg. Either dpkg -i
	// makes the devices only when run as root, or it reads an archive that
	// the Reader rejects.
	noDpkg bool
}{
	{name: "empty archive", b: nil},
	{name: "zero blocks only", b: make([]byte, 2*blockSize)},
	{name: "gnu", b: tarBytes(dir("./"), regular("./f", "data")), check: func(t *testing.T, hs []*Header, data []string) {
		want := []string{"./ . 5 drwxr-xr-x", "./f f 0 -rw-r--r--"}
		for i, h := range hs {
			if got := fmt.Sprintf("%s %s %c %v", h.Name, h.Path, h.Typeflag, h.Mode); got != want[i] {
				t.Errorf("header %q, want %q", got, want[i])
			}
		}
		if data[1] != "data" {
			t.Errorf("data %q", data[1])
		}
	}},
	{name: "v7", b: tarBytes(tarEntry{name: "./f", typ: '0', mode: 0o644, data: "data", format: "v7"}), check: wantNames("./f")},
	{name: "v7 of a typeflag of NUL", b: tarBytes(tarEntry{name: "./f", typ: 0, mode: 0o644, data: "data", format: "v7"}), check: func(t *testing.T, hs []*Header, data []string) {
		if hs[0].Typeflag != TypeReg || data[0] != "data" {
			t.Errorf("typeflag %q, data %q", hs[0].Typeflag, data[0])
		}
	}},
	{name: "v7 of owner names", b: tarBytes(tarEntry{name: "./f", typ: '0', mode: 0o644, format: "v7", edit: field(265, "user\x00\x00\x00\x00")}), check: func(t *testing.T, hs []*Header, _ []string) {
		if hs[0].Uname != "user" {
			t.Errorf("uname %q", hs[0].Uname)
		}
	}},
	{name: "ustar prefix", b: tarBytes(tarEntry{name: "f", typ: '0', mode: 0o644, format: "ustar", prefix: "."}), check: wantNames("./f")},
	{name: "ustar prefix and name of full fields", b: tarBytes(longName('L', strings.Repeat("p", 155)+"/"), dir("ignored/"), tarEntry{name: strings.Repeat("n", 100), typ: '0', mode: 0o644, format: "ustar", prefix: strings.Repeat("p", 155)}), check: func(t *testing.T, hs []*Header, _ []string) {
		if want := strings.Repeat("p", 155) + "/" + strings.Repeat("n", 100); hs[1].Name != want {
			t.Errorf("name %q, want %q", hs[1].Name, want)
		}
	}},
	{name: "gnu ignores the prefix", b: tarBytes(tarEntry{name: "./f", typ: '0', mode: 0o644, prefix: "./a"}), check: wantNames("./f")},
	{name: "name of 100 bytes", b: tarBytes(tarEntry{name: "./" + strings.Repeat("n", 98), typ: '0', mode: 0o644}), check: wantNames("./" + strings.Repeat("n", 98))},

	{name: "signed checksum", b: tarBytes(tarEntry{name: "./f\xe9", typ: '0', mode: 0o644, editSum: signedChecksum}), err: ErrCorrupt},
	{name: "wrong checksum", b: tarBytes(tarEntry{name: "./f", typ: '0', mode: 0o644, editSum: field(148, "0000001\x00")}), err: ErrCorrupt},
	{name: "checksum field not octal", b: tarBytes(tarEntry{name: "./f", typ: '0', mode: 0o644, editSum: field(148, "00009\x00 \x00")}), err: ErrCorrupt},
	{name: "checksum of leading spaces", b: tarBytes(tarEntry{name: "./f", typ: '0', mode: 0o644, editSum: func(h []byte) {
		sum, _ := atol8(h[148:156])
		copy(h[148:156], fmt.Sprintf("  %05o ", sum))
	}}), check: wantNames("./f")},

	{name: "size of leading spaces", b: tarBytes(tarEntry{name: "./f", typ: '0', mode: 0o644, data: "abc", edit: field(124, "        3 \x00\x00")}), check: wantData("abc")},
	{name: "size of spaces", b: tarBytes(tarEntry{name: "./f", typ: '0', mode: 0o644, edit: field(124, "            ")}), err: ErrCorrupt},
	{name: "size followed by junk", b: tarBytes(tarEntry{name: "./f", typ: '0', mode: 0o644, data: "abc", edit: field(124, "0000003 x\x00\x00\x00")}), err: ErrCorrupt},
	{name: "size of a digit 8", b: tarBytes(tarEntry{name: "./f", typ: '0', mode: 0o644, edit: field(124, "00000000008\x00")}), err: ErrCorrupt},
	{name: "size of NUL bytes", b: tarBytes(tarEntry{name: "./f", typ: '0', mode: 0o644, edit: field(124, "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")}), check: wantData("")},
	{name: "size of a NUL byte, then digits", b: tarBytes(tarEntry{name: "./f", typ: '0', mode: 0o644, edit: field(124, "\x0000000000077")}), err: ErrCorrupt},
	{name: "size of 12 digits", b: tarBytes(tarEntry{name: "./f", typ: '0', mode: 0o644, data: "abc", edit: field(124, "000000000003")}), check: wantData("abc")},
	{name: "base-256 size", b: tarBytes(tarEntry{name: "./f", typ: '0', mode: 0o644, data: "abc", edit: field(124, "\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03")}), check: wantData("abc")},
	{name: "base-256 negative size", b: tarBytes(tarEntry{name: "./f", typ: '0', mode: 0o644, edit: field(124, "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xfd")}), err: ErrCorrupt},
	{name: "base-256 size over 63 bits", b: tarBytes(tarEntry{name: "./f", typ: '0', mode: 0o644, edit: field(124, "\x80\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x03")}), err: ErrCorrupt},
	{name: "base-256 negative time", b: tarBytes(tarEntry{name: "./f", typ: '0', mode: 0o644, edit: field(136, "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xfe")}), check: func(t *testing.T, hs []*Header, _ []string) {
		if !hs[0].Mtime.Equal(time.Unix(-2, 0)) {
			t.Errorf("time %v", hs[0].Mtime)
		}
	}},
	{name: "time of junk", b: tarBytes(tarEntry{name: "./f", typ: '0', mode: 0o644, edit: field(136, "0000000000x\x00")}), err: ErrCorrupt},
	{name: "base-256 owner of 32 bits", b: tarBytes(tarEntry{name: "./f", typ: '0', mode: 0o644, edit: field(108, "\x80\x00\x00\x00\xff\xff\xff\xff")}), check: func(t *testing.T, hs []*Header, _ []string) {
		if hs[0].UID != 1<<32-1 {
			t.Errorf("uid %d", hs[0].UID)
		}
	}},
	{name: "base-256 owner over 32 bits", b: tarBytes(tarEntry{name: "./f", typ: '0', mode: 0o644, edit: field(108, "\x80\x00\x00\x01\x00\x00\x00\x00")}), err: ErrCorrupt},
	{name: "owner of junk", b: tarBytes(tarEntry{name: "./f", typ: '0', mode: 0o644, edit: field(108, "00x\x00\x00\x00\x00\x00")}), err: ErrCorrupt},
	{name: "group of junk", b: tarBytes(tarEntry{name: "./f", typ: '0', mode: 0o644, edit: field(116, "00x\x00\x00\x00\x00\x00")}), err: ErrCorrupt},
	{name: "mode of junk", b: tarBytes(tarEntry{name: "./f", typ: '0', mode: 0o644, edit: field(100, "0644x\x00\x00\x00")}), check: wantMode(sIFREG)},
	{name: "base-256 mode over 32 bits", b: tarBytes(tarEntry{name: "./f", typ: '0', mode: 0o644, edit: field(100, "\x80\x00\x00\x01\x00\x00\x00\x00")}), check: wantMode(sIFREG | 0o7777)},
	{name: "mode of type bits", b: tarBytes(tarEntry{name: "./f", typ: '0', mode: 0o40755}), check: wantMode(sIFREG | 0o755)},
	// dpkg -i makes devices only when run as root.
	{name: "device numbers", b: tarBytes(device("./c", '3', 1, 3), device("./b", '4', 8, 1)), noDpkg: true, check: func(t *testing.T, hs []*Header, _ []string) {
		if hs[0].Major != 1 || hs[0].Minor != 3 || hs[0].Mode != fs.ModeDevice|fs.ModeCharDevice|0o600 {
			t.Errorf("char device %d,%d", hs[0].Major, hs[0].Minor)
		}
		if hs[1].Major != 8 || hs[1].Minor != 1 || hs[1].UnixMode != sIFBLK|0o600 {
			t.Errorf("block device %d,%d %o", hs[1].Major, hs[1].Minor, hs[1].UnixMode)
		}
	}},
	{name: "device numbers of junk", b: tarBytes(tarEntry{name: "./c", typ: '3', mode: 0o600, edit: field(329, "00x\x00\x00\x00\x00\x00")}), noDpkg: true, check: func(t *testing.T, hs []*Header, _ []string) {
		if hs[0].Major != 0 {
			t.Errorf("major %d", hs[0].Major)
		}
	}},
	{name: "base-256 device numbers over 32 bits", b: tarBytes(tarEntry{name: "./c", typ: '3', mode: 0o600, edit: field(329, "\x80\x00\x00\x01\x00\x00\x00\x05")}), noDpkg: true, check: func(t *testing.T, hs []*Header, _ []string) {
		if hs[0].Major != 5 {
			t.Errorf("major %d", hs[0].Major)
		}
	}},

	{name: "long name", b: tarBytes(longName('L', "./"+strings.Repeat("l", 200)), regular("./x", "data")), check: wantNames("./" + strings.Repeat("l", 200))},
	{name: "long link target", b: tarBytes(regular("./a", "a"), longName('K', "./a"), hardlink("./x", "ignored")), check: func(t *testing.T, hs []*Header, _ []string) {
		if hs[1].Linkname != "./a" {
			t.Errorf("link target %q", hs[1].Linkname)
		}
	}},
	{name: "link targets of other entries", b: tarBytes(
		tarEntry{name: "./f", typ: '0', mode: 0o644, linkname: "./other", data: "data"},
		longName('K', "./other"), dir("./d/"),
		tarEntry{name: "./p", typ: '6', mode: 0o644, linkname: "./other"},
		symlink("./s", "target"), hardlink("./h", "./f"),
	), check: func(t *testing.T, hs []*Header, _ []string) {
		for i, want := range []string{"", "", "", "target", "./f"} {
			if hs[i].Linkname != want {
				t.Errorf("%s: Linkname %q, want %q", hs[i].Name, hs[i].Linkname, want)
			}
		}
	}},
	{name: "long name and link target", b: tarBytes(longName('L', "./"+strings.Repeat("l", 200)), longName('K', strings.Repeat("t", 300)), symlink("./x", "y")), check: func(t *testing.T, hs []*Header, _ []string) {
		if hs[0].Name != "./"+strings.Repeat("l", 200) || hs[0].Linkname != strings.Repeat("t", 300) {
			t.Errorf("name %q, link target %q", hs[0].Name, hs[0].Linkname)
		}
	}},
	{name: "two long names", b: tarBytes(longName('L', "./first"), longName('L', "./second"), regular("./x", "")), check: wantNames("./second")},
	{name: "long name of each entry", b: tarBytes(longName('L', "./first"), regular("./x", ""), regular("./y", "")), check: wantNames("./first", "./y")},
	{name: "long name at the end", b: tarBytes(regular("./x", ""), longName('L', "./ignored")), check: wantNames("./x")},
	{name: "long name without NUL", b: tarBytes(tarEntry{name: "././@LongLink", typ: 'L', mode: 0o644, data: "./abc"}, regular("./x", "")), check: wantNames("./abc")},
	{name: "long name of a NUL", b: tarBytes(tarEntry{name: "././@LongLink", typ: 'L', mode: 0o644, data: "./abc\x00def"}, regular("./x", "")), check: wantNames("./abc")},
	{name: "long name of an empty name", b: tarBytes(tarEntry{name: "", typ: 'L', mode: 0o644, data: "./abc\x00"}, regular("./x", "")), err: ErrCorrupt},
	{name: "empty long name", b: tarBytes(tarEntry{name: "././@LongLink", typ: 'L', mode: 0o644}, regular("./x", "")), err: ErrCorrupt},
	{name: "long name over the limit", b: tarBytes(longName('L', "./"+strings.Repeat("l", maxLongName)), regular("./x", "")), err: ErrLimit, noDpkg: true},
	{name: "long name cut at a block", b: tarRaw(regular("./x", ""), tarEntry{name: "././@LongLink", typ: 'L', mode: 0o644, data: strings.Repeat("l", 600)})[:3*blockSize], check: wantNames("./x")},
	{name: "long name cut in a block", b: tarRaw(regular("./x", ""), tarEntry{name: "././@LongLink", typ: 'L', mode: 0o644, data: strings.Repeat("l", 600)})[:3*blockSize+100], err: ErrCorrupt},

	{name: "contiguous file", b: tarBytes(tarEntry{name: "./f", typ: '7', mode: 0o644}), err: ErrCorrupt},
	{name: "GNU volume", b: tarBytes(tarEntry{name: "./f", typ: 'V', mode: 0o644}), err: ErrCorrupt},
	{name: "GNU multivolume", b: tarBytes(tarEntry{name: "./f", typ: 'M', mode: 0o644}), err: ErrCorrupt},
	{name: "GNU sparse", b: tarBytes(tarEntry{name: "./f", typ: 'S', mode: 0o644}), err: ErrCorrupt},
	{name: "GNU dump directory", b: tarBytes(tarEntry{name: "./f", typ: 'D', mode: 0o644}), err: ErrCorrupt},
	{name: "Solaris extended", b: tarBytes(tarEntry{name: "./f", typ: 'X', mode: 0o644}), err: ErrCorrupt},
	{name: "Solaris ACL", b: tarBytes(tarEntry{name: "./f", typ: 'A', mode: 0o644}), err: ErrCorrupt},
	{name: "PAX extended", b: tarBytes(tarEntry{name: "./f", typ: 'x', mode: 0o644, data: "11 path=g\n"}), err: ErrCorrupt},
	{name: "PAX global", b: tarBytes(tarEntry{name: "./f", typ: 'g', mode: 0o644, data: "11 path=g\n"}), err: ErrCorrupt},
	{name: "regular file of a trailing slash", b: tarBytes(tarEntry{name: "./f/", typ: '0', mode: 0o644, data: "data"}, regular("./g", "")), check: func(t *testing.T, hs []*Header, data []string) {
		if hs[0].Path != "f" || hs[0].Typeflag != TypeReg || data[0] != "data" || hs[1].Name != "./g" {
			t.Errorf("%+v, data %q", hs[0], data[0])
		}
	}},

	{name: "no blocks of zeros", b: tarRaw(regular("./f", "data")), check: wantNames("./f")},
	{name: "a block of zeros, then junk", b: append(tarRaw(regular("./f", "data")), append(make([]byte, blockSize), "junk"...)...), check: wantNames("./f")},
	{name: "header of no name that fails, then junk", b: append(tarRaw(regular("./f", "data")), append([]byte("\x00junk of a header"), make([]byte, 2*blockSize)...)...), check: wantNames("./f")},
	{name: "partial header", b: append(tarRaw(regular("./f", "data")), make([]byte, 100)...), err: ErrCorrupt},
	{name: "empty name", b: tarBytes(regular("", "data")), err: ErrCorrupt},
	{name: "data cut short", b: tarRaw(regular("./f", strings.Repeat("d", 1000)))[:blockSize+600], err: ErrCorrupt},
	{name: "padding cut short", b: tarRaw(regular("./f", strings.Repeat("d", 1000)))[:blockSize+1000], err: ErrCorrupt},
	{name: "data of a directory", b: tarBytes(tarEntry{name: "./d/", typ: '5', mode: 0o755, data: "data"}, regular("./f", "")), err: ErrCorrupt},

	{name: "newline in a name", b: tarBytes(dir("./"), regular("./a\nb", "data")), dataErr: true, check: wantNames("./", "./a\nb")},
	{name: "symlink of an empty target", b: tarBytes(dir("./"), symlink("./s", "")), dataErr: true, check: wantNames("./", "./s")},
	{name: "file of a name ending in a directory", b: tarBytes(dir("./"), dir("./a/"), regular("./a/.", "data")), dataErr: true, check: func(t *testing.T, hs []*Header, data []string) {
		if hs[2].Path != "a" || data[2] != "data" {
			t.Errorf("path %q, data %q", hs[2].Path, data[2])
		}
	}},
}

func wantNames(names ...string) func(*testing.T, []*Header, []string) {
	return func(t *testing.T, hs []*Header, _ []string) {
		t.Helper()
		var got []string
		for _, h := range hs {
			got = append(got, h.Name)
		}
		if strings.Join(got, "\n") != strings.Join(names, "\n") {
			t.Errorf("names %q, want %q", got, names)
		}
	}
}

func wantData(want string) func(*testing.T, []*Header, []string) {
	return func(t *testing.T, _ []*Header, data []string) {
		t.Helper()
		if data[0] != want {
			t.Errorf("data %q, want %q", data[0], want)
		}
	}
}

func wantMode(mode uint32) func(*testing.T, []*Header, []string) {
	return func(t *testing.T, hs []*Header, _ []string) {
		t.Helper()
		if hs[0].UnixMode != mode || hs[0].Mode != fileMode(mode) {
			t.Errorf("mode %o, %v, want %o", hs[0].UnixMode, hs[0].Mode, mode)
		}
	}
}

// TestTarRules checks the Reader and Data with each of tarCases. Where
// dpkg is installed, it checks that dpkg -i unpacks those that Data reads
// and fails on the others.
func TestTarRules(t *testing.T) {
	haveDpkg := testtools.Have(t, "dpkg")
	for _, c := range tarCases {
		t.Run(c.name, func(t *testing.T) {
			hs, data, err := readTar(c.b)
			if c.err != nil {
				if !errors.Is(err, c.err) {
					t.Fatalf("read: %v, want %v", err, c.err)
				}
			} else {
				if err != nil {
					t.Fatalf("read: %v", err)
				}
				if c.check != nil {
					c.check(t, hs, data)
				}
			}
			// Data fails where the Reader fails, and for the cases of
			// dataErr. A member is never empty, and the empty archive
			// is left out.
			if len(c.b) == 0 {
				return
			}
			pkg := deb(t, "", controlTar(), c.b)
			_, ferr := mustOpen(t, pkg).Data(context.Background(), newMemTemp)
			if wantFail := err != nil || c.dataErr; (ferr != nil) != wantFail {
				t.Errorf("Data: %v, but read: %v", ferr, err)
			}
			if c.dataErr && !errors.Is(ferr, ErrCorrupt) {
				t.Errorf("Data: %v, want ErrCorrupt", ferr)
			}
			if !haveDpkg || c.noDpkg {
				return
			}
			// dpkg opens each file to sync it otherwise, which only root can do
			// for a file with a mode of 0.
			if _, dpkgErr := unpackOver(t, pkg, nil, "--force-unsafe-io"); (dpkgErr == nil) != (ferr == nil) {
				t.Errorf("dpkg: %v, but Data: %v", dpkgErr, ferr)
			}
		})
	}
}

// TestReaderRead checks reads of the data of entries in parts, and reads
// of entries without data.
func TestReaderRead(t *testing.T) {
	b := tarBytes(dir("./"), regular("./f", "0123456789"), symlink("./s", "f"), regular("./g", "rest"))
	tr := NewReader(bytes.NewReader(b))
	h, err := tr.Next()
	if err != nil || h.Typeflag != TypeDir {
		t.Fatalf("Next: %v, %v", h, err)
	}
	if n, err := tr.Read(make([]byte, 10)); n != 0 || err != io.EOF {
		t.Errorf("Read of a directory: %d, %v", n, err)
	}
	if _, err := tr.Next(); err != nil {
		t.Fatal(err)
	}
	p := make([]byte, 4)
	if n, err := tr.Read(p); n != 4 || err != nil || string(p) != "0123" {
		t.Errorf("Read: %d, %v, %q", n, err, p)
	}
	// The rest of the data is skipped.
	if h, err := tr.Next(); err != nil || h.Linkname != "f" {
		t.Fatalf("Next: %v, %v", h, err)
	}
	if h, err := tr.Next(); err != nil || h.Name != "./g" {
		t.Fatalf("Next: %v, %v", h, err)
	}
	if b, err := io.ReadAll(tr); err != nil || string(b) != "rest" {
		t.Errorf("ReadAll: %q, %v", b, err)
	}
	for range 2 {
		if _, err := tr.Next(); err != io.EOF {
			t.Errorf("Next at the end: %v", err)
		}
	}
}

// TestNewControlReader checks where a Reader of the control member differs from
// one of the data member. TestControlNumbers has the rules for numbers.
func TestNewControlReader(t *testing.T) {
	long := tarRaw(regular("./f", ""), longName('L', "./"+strings.Repeat("x", 150)))
	noName := tarEntry{typ: '0', mode: 0o644, editSum: func(h []byte) { h[200] = 1 }}
	for _, c := range []struct {
		name string
		b    []byte
		// data and control are what is read in each member, which is the mode, uid
		// and path of each entry and then the error.
		data, control string
	}{
		{"same in both", tarBytes(dir("./"), regular("./f", "data")), "40755 0 ., 100644 0 f, EOF", "40755 0 ., 100644 0 f, EOF"},
		{"mode with more after it", tarBytes(tarEntry{name: "./f", typ: '0', edit: field(100, "0644 xyz")}), "100000 0 f, EOF", "100644 0 f, EOF"},
		{"uid with more after it", tarBytes(tarEntry{name: "./f", typ: '0', mode: 0o644, edit: field(108, "01 xyz\x00\x00")}), "ErrCorrupt", "100644 1 f, EOF"},
		{"mode that isn't a number", tarBytes(tarEntry{name: "./f", typ: '0', edit: field(100, "junk")}), "100000 0 f, EOF", "ErrCorrupt"},
		{"damaged header without a name", tarBytes(regular("./f", ""), noName), "100644 0 f, EOF", "100644 0 f, ErrCorrupt"},
		{"data ending within a long name", long[:2*blockSize], "100644 0 f, EOF", "100644 0 f, ErrCorrupt"},
		{"long name past its size", tarBytes(cutName('L', "./postinst", 6), regular("x", "")), "100644 0 post, EOF", "100644 0 postinst, EOF"},
	} {
		for _, m := range []struct {
			name      string
			newReader func(io.Reader) *Reader
			want      string
		}{{"NewReader", NewReader, c.data}, {"NewControlReader", NewControlReader, c.control}} {
			// A wrapped reader reads the same.
			for _, r := range []io.Reader{bytes.NewReader(c.b), bufio.NewReader(bytes.NewReader(c.b))} {
				tr := m.newReader(r)
				var got []string
				for {
					h, err := tr.Next()
					if errors.Is(err, ErrCorrupt) {
						got = append(got, "ErrCorrupt")
						break
					}
					if err != nil {
						got = append(got, err.Error())
						break
					}
					got = append(got, fmt.Sprintf("%o %d %s", h.UnixMode, h.UID, h.Path))
				}
				if got := strings.Join(got, ", "); got != m.want {
					t.Errorf("%s, %s of a %T: %s, want %s", c.name, m.name, r, got, m.want)
				}
			}
		}
	}
}

// lastErrReader returns err with the last data of b, and io.EOF after that.
type lastErrReader struct {
	b   []byte
	err error
}

func (r *lastErrReader) Read(p []byte) (int, error) {
	if len(r.b) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.b)
	if r.b = r.b[n:]; len(r.b) == 0 {
		return n, r.err
	}
	return n, nil
}

// TestReaderErrorWithData checks that a Reader returns an error that comes with
// data, also when the source only returns it once.
func TestReaderErrorWithData(t *testing.T) {
	errRead := errors.New("read failed")
	file := tarRaw(regular("./f", strings.Repeat("d", blockSize)))
	padded := tarRaw(regular("./f", "data"))
	long := tarRaw(longName('L', "./"+strings.Repeat("f", 150)), regular("./x", ""))
	for _, c := range []struct {
		name string
		b    []byte
		// names is how many entries come before the error.
		names int
		// eof is what Next returns in the end when the source ends without an error.
		eof error
	}{
		{"block of zeros", append(bytes.Clone(file), make([]byte, blockSize)...), 1, io.EOF},
		{"after the end", append(bytes.Clone(file), make([]byte, 10*blockSize)...), 1, io.EOF},
		{"data", file, 1, io.EOF},
		{"padding", padded, 1, io.EOF},
		{"header", tarRaw(dir("./")), 1, io.EOF},
		{"header of a file with data", file[:blockSize], 1, ErrCorrupt},
		{"header of a long name", long[:blockSize], 0, io.EOF},
		{"long name", long[:2*blockSize], 0, io.EOF},
	} {
		for _, end := range []error{errRead, io.EOF} {
			want := end
			if end == io.EOF {
				want = c.eof
			}
			// next reads the entries, and their data too when it is set to.
			next := func(data bool) (names int, err error) {
				tr := NewReader(&lastErrReader{b: c.b, err: end})
				for ; ; names++ {
					if _, err := tr.Next(); err != nil {
						return names, err
					}
					if data {
						if _, err := io.ReadAll(tr); err != nil {
							return names + 1, err
						}
					}
				}
			}
			for _, data := range []bool{false, true} {
				if names, err := next(data); names != c.names || !errors.Is(err, want) {
					t.Errorf("%s, source ending with %v, reading the data %v: %v after %d entries, want %v after %d", c.name, end, data, err, names, want, c.names)
				}
			}
		}
	}
}

// TestAtol checks the parsing of numbers in tar headers.
func TestAtol(t *testing.T) {
	for _, c := range []struct {
		s string
		n uint64
		e numErr
	}{
		{s: "0000644\x00", n: 0o644},
		{s: "   644  ", n: 0o644},
		{s: "644\x00\x00 \x00 ", n: 0o644},
		{s: "        ", e: numInvalid},
		{s: "\x00\x00 \x00", n: 0},
		{s: "\x00abc", e: numInvalid},
		{s: "64 4", e: numInvalid},
		{s: "649", e: numRange},
		{s: "-1", e: numRange},
		{s: "77777777", n: 0o77777777},
		{s: "\x80\x00\x00\x00\x00\x00\x01\x00", n: 256},
		{s: "\xff\xff\xff\xff\xff\xff\xff\xff", n: 1<<64 - 1},
		{s: "\x80\x80\x00\x00\x00\x00\x00\x00", n: 1 << 55},
		{s: "\x80\x00\x00\x00\x7f\xff\xff\xff\xff\xff\xff\xff", n: 1<<63 - 1},
		{s: "\x80\x00\x00\x00\x80\x00\x00\x00\x00\x00\x00\x00", e: numRange, n: 1<<64 - 1},
		{s: "\x80\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00", e: numRange, n: 1<<64 - 1},
		{s: "\xff\xff\xff\xff\x7f\x00\x00\x00\x00\x00\x00\x00", e: numRange},
	} {
		n, e := atol([]byte(c.s), 0, 1<<64-1)
		if n != c.n || e != c.e {
			t.Errorf("atol(%q) = %d, %d, want %d, %d", c.s, n, e, c.n, c.e)
		}
	}
	if n, e := atoul([]byte("\x80\x00\x00\x01\x00\x00\x00\x00"), 1<<32-1); n != 1<<64-1 || e != numRange {
		t.Errorf("atoul over the maximum: %d, %d", n, e)
	}
}
