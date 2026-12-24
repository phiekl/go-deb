// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package deb

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"pxy.se/go/compress/bzip2"
	"pxy.se/go/compress/lzma"
	"pxy.se/go/deb/internal/testtools"
)

// These are the members of a valid package, which the tests vary.
var (
	binaryMember = arMember{name: "debian-binary", data: []byte("2.0\n")}
	ctrlMember   = arMember{name: "control.tar", data: controlTar()}
	dataTar      = tarBytes(dir("./"), regular("./f", "data\n"))
	dataMem      = arMember{name: "data.tar", data: dataTar}
)

// arCases are packages that test each rule of the ar archive and its
// members in src/deb/extract.c and lib/dpkg/ar.c, with the error that Open
// returns.
var arCases = []struct {
	name string
	b    []byte
	err  error
	// version is the format version of a package that opens.
	version string
	// newer is set for a package that dpkg rejects since 1.23.6 and
	// accepts before that.
	newer bool
	// legacy is set for a package in a format that dpkg reads and go-deb
	// doesn't.
	legacy bool
}{
	{name: "valid", b: arBytes(binaryMember, ctrlMember, dataMem), version: "2.0"},
	{name: "empty file", b: nil, err: ErrNotDeb},
	{name: "short file", b: []byte("!<arc"), err: ErrNotDeb},
	{name: "magic only", b: []byte(arMagic), err: ErrCorrupt},
	{name: "other magic", b: []byte("PK\x03\x04 not an ar archive"), err: ErrNotDeb},
	{name: "ASCII mode magic", b: append([]byte("!<arch>\r\n"), arBytes(binaryMember, ctrlMember, dataMem)[8:]...), err: ErrNotDeb},
	{name: "deb-old", b: debOld(), err: ErrNotDeb, legacy: true},
	{name: "odd size", b: append(arBytes(binaryMember, ctrlMember, dataMem), 0), err: ErrCorrupt, newer: true},
	{name: "bad header magic", b: arBytes(binaryMember, arMember{name: "control.tar", data: controlTar(), fmag: "`\r"}, dataMem), err: ErrCorrupt},
	{name: "short header", b: append(arBytes(binaryMember, ctrlMember), make([]byte, 30)...), err: ErrCorrupt},
	{name: "no data member", b: arBytes(binaryMember, ctrlMember), err: ErrCorrupt},
	{name: "no control member", b: arBytes(binaryMember), err: ErrCorrupt},
	{name: "first member not debian-binary", b: arBytes(ctrlMember, binaryMember, dataMem), err: ErrNotDeb},
	{name: "underscore member first", b: arBytes(arMember{name: "_x", data: []byte("x")}, binaryMember, ctrlMember, dataMem), err: ErrNotDeb},
	{name: "debian-binary of another case", b: arBytes(arMember{name: "Debian-binary", data: []byte("2.0\n")}, ctrlMember, dataMem), err: ErrNotDeb},
	{name: "names ending in a slash", b: arBytes(arMember{name: "debian-binary/", data: []byte("2.0\n")}, arMember{name: "control.tar/", data: controlTar()}, arMember{name: "data.tar/", data: dataTar}), version: "2.0"},
	{name: "name of two slashes", b: arBytes(arMember{name: "debian-binary//", data: []byte("2.0\n")}, ctrlMember, dataMem), err: ErrNotDeb},
	{name: "name padded with NUL", b: arBytes(arMember{name: "debian-binary\x00\x00\x00", data: []byte("2.0\n")}, ctrlMember, dataMem), version: "2.0"},
	{name: "name after NUL", b: arBytes(arMember{name: "debian-binary\x00xy", data: []byte("2.0\n")}, ctrlMember, dataMem), version: "2.0"},
	{name: "name of a leading space", b: arBytes(arMember{name: " debian-binary", data: []byte("2.0\n")}, ctrlMember, dataMem), err: ErrNotDeb},
	{name: "size of leading spaces", b: arBytes(arMember{name: "debian-binary", data: []byte("2.0\n"), size: "    4"}, ctrlMember, dataMem), version: "2.0"},
	{name: "size of junk after a space", b: arBytes(arMember{name: "debian-binary", data: []byte("2.0\n"), size: "4 junk"}, ctrlMember, dataMem), version: "2.0"},
	{name: "size of a plus", b: arBytes(arMember{name: "debian-binary", data: []byte("2.0\n"), size: "+4"}, ctrlMember, dataMem), err: ErrCorrupt},
	{name: "size of a NUL", b: arBytes(arMember{name: "debian-binary", data: []byte("2.0\n"), size: "4\x00"}, ctrlMember, dataMem), err: ErrCorrupt},
	{name: "size of spaces", b: arBytes(arMember{name: "debian-binary", data: nil, size: "          "}, ctrlMember, dataMem), err: ErrCorrupt},
	{name: "padding of any byte", b: bytes.Replace(arBytes(binaryMember, arMember{name: "_odd", data: []byte("odd")}, ctrlMember, dataMem), []byte("odd\n"), []byte("oddX"), 1), version: "2.0"},
	{name: "debian-binary past the end", b: arBytes(arMember{name: "debian-binary", data: []byte("2.0\n"), size: "1000"}), err: ErrCorrupt},
	{name: "control past the end", b: arBytes(binaryMember, arMember{name: "control.tar", data: controlTar(), size: "99999998"}), err: ErrCorrupt},
	{name: "data past the end", b: arBytes(binaryMember, ctrlMember, arMember{name: "data.tar", data: dataTar, size: "99999998"}), err: ErrCorrupt},
	{name: "member past the end before data", b: arBytes(binaryMember, ctrlMember, arMember{name: "_x", data: []byte("x"), size: "99999998"}), err: ErrCorrupt},
	{name: "data after the end of the data member", b: append(arBytes(binaryMember, ctrlMember, dataMem), "garbage!"...), version: "2.0"},
	{name: "members after data", b: arBytes(binaryMember, ctrlMember, dataMem, dataMem, arMember{name: "junk", data: []byte("junk")}), version: "2.0"},

	{name: "version 2.1", b: arBytes(arMember{name: "debian-binary", data: []byte("2.1\n")}, ctrlMember, dataMem), version: "2.1"},
	{name: "version 2.999", b: arBytes(arMember{name: "debian-binary", data: []byte("2.999\n")}, ctrlMember, dataMem), version: "2.999"},
	{name: "version of leading zeros", b: arBytes(arMember{name: "debian-binary", data: []byte("0002.00\n")}, ctrlMember, dataMem), version: "2.0"},
	{name: "version of more lines", b: arBytes(arMember{name: "debian-binary", data: []byte("2.0\nmore\nlines")}, ctrlMember, dataMem), version: "2.0"},
	{name: "version of no newline", b: arBytes(arMember{name: "debian-binary", data: []byte("2.0")}, ctrlMember, dataMem), err: ErrCorrupt},
	{name: "version ending in NUL", b: arBytes(arMember{name: "debian-binary", data: []byte("2.0\x00\n")}, ctrlMember, dataMem), err: ErrCorrupt},
	{name: "empty debian-binary", b: arBytes(arMember{name: "debian-binary", data: nil}, ctrlMember, dataMem), err: ErrCorrupt},
	{name: "version of a leading space", b: arBytes(arMember{name: "debian-binary", data: []byte(" 2.0\n")}, ctrlMember, dataMem), err: ErrCorrupt},
	{name: "version of no dot", b: arBytes(arMember{name: "debian-binary", data: []byte("2\n")}, ctrlMember, dataMem), err: ErrCorrupt},
	{name: "version of no minor", b: arBytes(arMember{name: "debian-binary", data: []byte("2.\n")}, ctrlMember, dataMem), err: ErrCorrupt},
	{name: "version of a trailing space", b: arBytes(arMember{name: "debian-binary", data: []byte("2.0 \n")}, ctrlMember, dataMem), err: ErrCorrupt},
	{name: "version of CRLF", b: arBytes(arMember{name: "debian-binary", data: []byte("2.0\r\n")}, ctrlMember, dataMem), err: ErrCorrupt},
	{name: "version too big", b: arBytes(arMember{name: "debian-binary", data: []byte("2147483648.0\n")}, ctrlMember, dataMem), err: ErrCorrupt},
	{name: "version of the largest minor", b: arBytes(arMember{name: "debian-binary", data: []byte("2.2147483647\n")}, ctrlMember, dataMem), version: "2.2147483647"},
	{name: "version 3.0", b: arBytes(arMember{name: "debian-binary", data: []byte("3.0\n")}, ctrlMember, dataMem), err: ErrNotDeb},
	{name: "version 1.0", b: arBytes(arMember{name: "debian-binary", data: []byte("1.0\n")}, ctrlMember, dataMem), err: ErrNotDeb},

	{name: "underscore members", b: arBytes(binaryMember, arMember{name: "_a", data: []byte("a")}, ctrlMember, arMember{name: "_b"}, dataMem), version: "2.0"},
	{name: "data before control", b: arBytes(binaryMember, dataMem, ctrlMember), err: ErrCorrupt},
	{name: "other member before control", b: arBytes(binaryMember, arMember{name: "other", data: []byte("x")}, ctrlMember, dataMem), err: ErrCorrupt},
	{name: "other member before data", b: arBytes(binaryMember, ctrlMember, arMember{name: "other", data: []byte("x")}, dataMem), err: ErrCorrupt},
	{name: "control of another case", b: arBytes(binaryMember, arMember{name: "CONTROL.TAR", data: controlTar()}, dataMem), err: ErrCorrupt},
	{name: "two control members", b: arBytes(binaryMember, ctrlMember, ctrlMember, dataMem), err: ErrCorrupt},
	{name: "control.tar.bz2", b: arBytes(binaryMember, arMember{name: "control.tar.bz2", data: controlTar()}, dataMem), err: ErrCorrupt},
	{name: "control.tar.lzma", b: arBytes(binaryMember, arMember{name: "control.tar.lzma", data: controlTar()}, dataMem), err: ErrCorrupt},
	{name: "control.tar of another extension", b: arBytes(binaryMember, arMember{name: "control.tar.zip", data: controlTar()}, dataMem), err: ErrCorrupt},
	{name: "data.tar.bz2", b: arBytes(binaryMember, ctrlMember, arMember{name: "data.tar.bz2", data: legacyCompress("bzip2", dataTar)}), err: ErrUnsupported},
	{name: "data.tar.lzma", b: arBytes(binaryMember, ctrlMember, arMember{name: "data.tar.lzma", data: legacyCompress("lzma", dataTar)}), err: ErrUnsupported},
	{name: "data.tar of another extension", b: arBytes(binaryMember, ctrlMember, arMember{name: "data.tar.zip", data: dataTar}), err: ErrCorrupt},
	{name: "empty control", b: arBytes(binaryMember, arMember{name: "control.tar"}, dataMem), err: ErrCorrupt, newer: true},
	{name: "empty data", b: arBytes(binaryMember, ctrlMember, arMember{name: "data.tar"}), err: ErrCorrupt, newer: true},
}

// debOld returns a package in the old format of deb-old(5). It starts
// with a line for the version and a line for the size of the control
// member, followed by the control member and the data member, which are
// both tar.gz.
func debOld() []byte {
	ctrl := compressOrPanic("gzip", controlTar())
	b := []byte("0.939000\n" + strconv.Itoa(len(ctrl)) + "\n")
	b = append(b, ctrl...)
	return append(b, compressOrPanic("gzip", dataTar)...)
}

// legacyCompress returns data compressed with bzip2 or lzma, which dpkg
// still reads in data members.
func legacyCompress(compression string, data []byte) []byte {
	var buf bytes.Buffer
	var w io.WriteCloser
	var err error
	switch compression {
	case "bzip2":
		w = bzip2.NewWriter(&buf)
	case "lzma":
		w, err = lzma.NewWriter(&buf)
	}
	if err != nil {
		panic(err)
	}
	if _, err := w.Write(data); err != nil {
		panic(err)
	}
	if err := w.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

// compressOrPanic calls compress for the tables of cases.
func compressOrPanic(compression string, data []byte) []byte {
	var tb panicTB
	return compress(&tb, compression, data)
}

// panicTB is a testing.TB that panics when it fails. It is used for the
// tables of cases, which are made before the tests run.
type panicTB struct{ testing.TB }

func (panicTB) Helper()                   {}
func (panicTB) Fatal(args ...any)         { panic(fmt.Sprint(args...)) }
func (panicTB) Fatalf(f string, a ...any) { panic(fmt.Sprintf(f, a...)) }

// TestArRules checks Open with each of arCases. Where dpkg-deb is
// installed, it checks that dpkg-deb reads the data member of those that
// open and fails on the others, except on those that are marked newer.
func TestArRules(t *testing.T) {
	haveDpkg := testtools.Have(t, "dpkg-deb")
	for _, c := range arCases {
		t.Run(c.name, func(t *testing.T) {
			p, err := open(c.b)
			if c.err == nil {
				if err != nil {
					t.Fatalf("Open: %v", err)
				}
				if got := p.FormatVersion(); got != c.version {
					t.Errorf("FormatVersion() = %q, want %q", got, c.version)
				}
				if got := Detect(c.b); !got {
					t.Errorf("Detect = false")
				}
			} else if !errors.Is(err, c.err) {
				t.Fatalf("Open: %v, want %v", err, c.err)
			}
			if !haveDpkg {
				return
			}
			deb := filepath.Join(t.TempDir(), "p.deb")
			if err := os.WriteFile(deb, c.b, 0o644); err != nil {
				t.Fatal(err)
			}
			out, dpkgErr := exec.Command("dpkg-deb", "--fsys-tarfile", deb).Output()
			if c.err == nil || errors.Is(c.err, ErrUnsupported) || c.legacy {
				if dpkgErr != nil {
					t.Fatalf("dpkg-deb: %v", dpkgErr)
				}
				if c.err == nil {
					got, err := p.DataTar(context.Background())
					if err != nil {
						t.Fatal(err)
					}
					b, err := io.ReadAll(got)
					if err != nil || !bytes.Equal(b, out) {
						t.Errorf("data.tar differs from dpkg-deb's: %v", err)
					}
				}
				return
			}
			if dpkgErr == nil && !c.newer {
				t.Errorf("dpkg-deb reads the data member")
			}
		})
	}
}

// TestDetect checks Detect with the start of a package and with too few
// bytes.
func TestDetect(t *testing.T) {
	b := arBytes(binaryMember, ctrlMember, dataMem)
	if !Detect(b[:DetectSize]) {
		t.Error("Detect of a package = false")
	}
	if Detect(b[:DetectSize-1]) {
		t.Error("Detect of too little = true")
	}
	if Detect([]byte(strings.Replace(string(b[:DetectSize]), "debian-binary", "debian-binarz", 1))) {
		t.Error("Detect of another member = true")
	}
}

// TestMembers checks the members of a package.
func TestMembers(t *testing.T) {
	b := deb(t, "xz", controlTar(), dataTar)
	p := mustOpen(t, b)
	c, d := p.ControlMember(), p.DataMember()
	if c.Name != "control.tar.xz" || c.Compression != "xz" || d.Name != "data.tar.xz" || d.Compression != "xz" {
		t.Errorf("members %+v, %+v", c, d)
	}
	if c.Offset != 8+60+4+60 || d.Offset != c.Offset+c.Size+c.Size%2+60 || d.Offset+d.Size+d.Size%2 != int64(len(b)) {
		t.Errorf("members at %d+%d and %d+%d, of %d bytes", c.Offset, c.Size, d.Offset, d.Size, len(b))
	}
}

// errReaderAt fails the reads past off with err.
type errReaderAt struct {
	r   io.ReaderAt
	off int64
	err error
}

func (e *errReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off+int64(len(p)) > e.off {
		n := max(0, e.off-off)
		if n > 0 {
			if _, err := e.r.ReadAt(p[:n], off); err != nil {
				return 0, err
			}
		}
		return int(n), e.err
	}
	return e.r.ReadAt(p, off)
}

// TestReadErrors checks that an error of the io.ReaderAt in each part of
// a package is returned, and isn't taken as damage.
func TestReadErrors(t *testing.T) {
	errRead := errors.New("read failed")
	for _, compression := range []string{"", "gzip", "xz", "zstd"} {
		b := deb(t, compression, controlTar(), tarBytes(dir("./"), regular("./f", strings.Repeat("data", 1000))))
		p := mustOpen(t, b)
		for _, off := range []int64{0, 4, 8, 30, 70, p.ControlMember().Offset + 10, p.DataMember().Offset - 10, p.DataMember().Offset + 10, int64(len(b)) - 2} {
			r := &errReaderAt{r: bytes.NewReader(b), off: off, err: errRead}
			p, err := Open(context.Background(), r, int64(len(b)))
			if err == nil {
				_, err = p.Data(context.Background(), newMemTemp)
			}
			if err == nil {
				t.Errorf("%q, failing at %d: no error", compression, off)
				continue
			}
			if !errors.Is(err, errRead) || errors.Is(err, ErrCorrupt) || errors.Is(err, ErrNotDeb) {
				t.Errorf("%q, failing at %d: %v", compression, off, err)
			}
		}
	}

	// A file shorter than its size is an io.ErrUnexpectedEOF, also where it
	// ends within debian-binary, whose data is the 4 bytes at DetectSize.
	b := deb(t, "", controlTar(), dataTar)
	for _, n := range []int{0, 50, DetectSize, DetectSize + 2, DetectSize + 4, len(b) - 20} {
		_, err := Open(context.Background(), bytes.NewReader(b[:n]), int64(len(b)))
		if err == nil {
			p := mustOpen(t, b)
			p.r = bytes.NewReader(b[:n])
			_, err = p.Data(context.Background(), newMemTemp)
		}
		if !errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, ErrCorrupt) {
			t.Errorf("of %d bytes: %v", n, err)
		}
	}
}

// TestReadErrorsBetweenStreams checks that an error of the io.ReaderAt is
// returned where another compressed stream may follow the first one, and
// isn't taken for the end of the data. The archive is split between two
// entries and within one.
func TestReadErrorsBetweenStreams(t *testing.T) {
	errRead := errors.New("read failed")
	tb := tarBytes(regular("./a", strings.Repeat("a", 2000)), regular("./b", "b"))
	for _, compression := range []string{"gzip", "xz", "zstd"} {
		for _, split := range []int{blockSize + 2048, blockSize + 1000} {
			first := compress(t, compression, tb[:split])
			member := append(bytes.Clone(first), compress(t, compression, tb[split:])...)
			b := arBytes(binaryMember, ctrlMember, arMember{name: "data.tar" + extensions[compression], data: member})
			p := mustOpen(t, b)
			second := p.DataMember().Offset + int64(len(first))
			for off := second - 1; off <= second+12; off++ {
				p.r = &errReaderAt{r: bytes.NewReader(b), off: off, err: errRead}
				rc, err := p.DataTar(context.Background())
				if err == nil {
					_, err = io.ReadAll(rc)
				}
				if !errors.Is(err, errRead) || errors.Is(err, ErrCorrupt) {
					t.Errorf("%s split at %d, failing at %d: DataTar: %v", compression, split, off-second, err)
				}
				if _, err := p.Data(context.Background(), newMemTemp); !errors.Is(err, errRead) || errors.Is(err, ErrCorrupt) {
					t.Errorf("%s split at %d, failing at %d: Data: %v", compression, split, off-second, err)
				}
			}
		}
	}
}

// TestContext checks that a context that is done stops Open and Data with
// its cause.
func TestContext(t *testing.T) {
	cause := errors.New("cause")
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(cause)
	b := deb(t, "gzip", controlTar(), dataTar)
	if _, err := Open(ctx, bytes.NewReader(b), int64(len(b))); !errors.Is(err, cause) {
		t.Errorf("Open: %v", err)
	}
	p := mustOpen(t, b)
	if _, err := p.Data(ctx, newMemTemp); !errors.Is(err, cause) {
		t.Errorf("Data: %v", err)
	}
	if _, err := p.DataTar(ctx); !errors.Is(err, cause) {
		t.Errorf("DataTar: %v", err)
	}
	// Data refuses this package when the context isn't done.
	b = deb(t, "", tarBytes(regular("./control", controlFile), dir("./conffiles/")), dataTar)
	if _, err := mustOpen(t, b).Data(ctx, newMemTemp); !errors.Is(err, cause) || errors.Is(err, ErrCorrupt) {
		t.Errorf("Data with a directory as the conffiles file: %v", err)
	}

	// A cause that wraps ErrLimit isn't taken for a limit of this package. The
	// context is done at the last header, which is also past the lower limit.
	limited := fmt.Errorf("another package: %w", ErrLimit)
	b = deb(t, "", controlTar(), tarBytes(symlink("a/s", "x"), regular("t/1/2/3/4/f", strings.Repeat("x", 64000)), dir("a/"), regular("f", "")))
	for _, limit := range []int{0, 8} {
		p, err := OpenWith(context.Background(), bytes.NewReader(b), int64(len(b)), Options{MaxDataEntries: limit})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancelCause(context.Background())
		p.r = &cancelReaderAt{r: p.r, off: p.DataMember().Offset + 64<<10, cancel: func() { cancel(limited) }}
		if _, err := p.Data(ctx, newMemTemp); !errors.Is(err, limited) {
			t.Errorf("Data with a limit of %d and a cause that wraps ErrLimit: %v", limit, err)
		}
	}

	// A context that is done while reading stops the read.
	ctx, cancel = context.WithCancelCause(context.Background())
	rc, err := p.DataTar(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	tr := NewReader(rc)
	if _, err := tr.Next(); err != nil {
		t.Fatal(err)
	}
	cancel(cause)
	for {
		if _, err = tr.Next(); err != nil {
			break
		}
	}
	if !errors.Is(err, cause) {
		t.Errorf("Next: %v", err)
	}
}

// TestContextCauseEOF checks that a cause that readers take for the end of
// the data, or for data that ends early, is returned as an error and isn't
// taken for either. Open reads nothing once the context is done, and wraps the
// cause.
func TestContextCauseEOF(t *testing.T) {
	// The files are larger than the buffer that members are read through.
	big := strings.Repeat("0123456789abcdef", 8<<10)
	tb := tarBytes(dir("./"), regular("./a", big), regular("./b", big), regular("./c", big))
	for _, cause := range []error{io.EOF, io.ErrUnexpectedEOF} {
		small := deb(t, "", controlTar(), dataTar)
		ctx, cancel := context.WithCancelCause(context.Background())
		cancel(cause)
		r := &countReaderAt{r: bytes.NewReader(small)}
		if _, err := Open(ctx, r, int64(len(small))); err == cause || !errors.Is(err, cause) || r.reads > 0 {
			t.Errorf("Open with the cause %v done: %v after %d reads", cause, err, r.reads)
		}
		// A file that is too short for the magic has the same error.
		for size := range int64(len(arMagic)) {
			if _, err := Open(ctx, r, size); err == cause || !errors.Is(err, cause) || errors.Is(err, ErrNotDeb) || r.reads > 0 {
				t.Errorf("Open of %d bytes with the cause %v done: %v after %d reads", size, cause, err, r.reads)
			}
		}
		// The first read is that of the magic, and the next one is that of a
		// member's header.
		ctx, cancel = context.WithCancelCause(context.Background())
		r = &countReaderAt{r: bytes.NewReader(small), cancelAt: 1, cancel: func() { cancel(cause) }}
		if _, err := Open(ctx, r, int64(len(small))); err == cause || !errors.Is(err, cause) || r.reads > 1 {
			t.Errorf("Open with the cause %v after the magic: %v after %d reads", cause, err, r.reads)
		}

		for compression := range extensions {
			b := deb(t, compression, controlTar(), tb)
			ctx, cancel := context.WithCancelCause(context.Background())
			rc, err := mustOpen(t, b).DataTar(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(rc, make([]byte, 1000)); err != nil {
				t.Fatal(err)
			}
			cancel(cause)
			if _, err := io.ReadAll(rc); !errors.Is(err, cause) || errors.Is(err, ErrCorrupt) {
				t.Errorf("%q: DataTar with the cause %v: %v", compression, cause, err)
			}
			_ = rc.Close()
		}

		// The context is done at any of the reads of an uncompressed member,
		// between two entries and within one.
		b := deb(t, "", controlTar(), tb)
		p := mustOpen(t, b)
		for off := p.DataMember().Offset; off < int64(len(b)); off += 32 << 10 {
			ctx, cancel := context.WithCancelCause(context.Background())
			p.r = &cancelReaderAt{r: bytes.NewReader(b), off: off, cancel: func() { cancel(cause) }}
			if _, err := p.Data(ctx, newMemTemp); !errors.Is(err, cause) || errors.Is(err, ErrCorrupt) {
				t.Errorf("Data with the cause %v at %d: %v", cause, off, err)
			}
		}
	}
}

// failTemp is a Temp in memory whose writes fail once it holds max bytes,
// and whose reads fail with readErr where that is set, or read short with
// short set.
type failTemp struct {
	memTemp
	max     int
	readErr error
	short   bool
}

func (f *failTemp) Write(p []byte) (int, error) {
	if len(f.b)+len(p) > f.max {
		n := f.max - len(f.b)
		f.b = append(f.b, p[:n]...)
		return n, errWrite
	}
	return f.memTemp.Write(p)
}

func (f *failTemp) ReadAt(p []byte, off int64) (int, error) {
	if f.readErr != nil {
		return 0, f.readErr
	}
	if f.short {
		n, _ := f.memTemp.ReadAt(p[:len(p)/2], off)
		return n, nil
	}
	return f.memTemp.ReadAt(p, off)
}

var errWrite = errors.New("write failed")

// TestTempErrors checks that an error of the Temp is returned, and isn't
// taken as damage. A write fails partway through the archive, where it
// fills the buffer, and at the end, where the buffer is flushed. A read
// fails or reads short once the FS is built. A write that fails as the header of
// an entry is read isn't hidden by the limit on entries.
func TestTempErrors(t *testing.T) {
	big := tarBytes(dir("./"), regular("./f", strings.Repeat("0123456789abcdef", 64<<10)))
	small := tarBytes(dir("./"), regular("./f", "data"))
	for _, c := range []struct {
		name string
		data []byte
		max  int
	}{
		{"partway", big, 300 << 10},
		{"at the end", small, 1000},
	} {
		p := mustOpen(t, deb(t, "zstd", controlTar(), c.data))
		_, err := p.Data(context.Background(), func() (Temp, error) { return &failTemp{max: c.max}, nil })
		if !errors.Is(err, errWrite) || errors.Is(err, ErrCorrupt) {
			t.Errorf("write failing %s: %v", c.name, err)
		}
	}

	// The headers of 512 entries fill the buffer of 256 KiB, and that of entry
	// 513 makes it flush.
	var files []tarEntry
	for i := range 540 {
		files = append(files, regular(fmt.Sprintf("./%d", i), ""))
	}
	for _, compression := range []string{"gzip", "xz", "zstd"} {
		b := deb(t, compression, controlTar(), tarBytes(files...))
		p, err := OpenWith(context.Background(), bytes.NewReader(b), int64(len(b)), Options{MaxDataEntries: 520})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Data(context.Background(), func() (Temp, error) { return &failTemp{max: 1024}, nil }); !errors.Is(err, errWrite) {
			t.Errorf("write failing before the limit on entries, %s: %v", compression, err)
		}
	}

	errRead := errors.New("read failed")
	for _, c := range []struct {
		name  string
		temp  *failTemp
		check func(error) bool
	}{
		{"failing", &failTemp{max: 1 << 30, readErr: errRead}, func(err error) bool { return errors.Is(err, errRead) }},
		{"short", &failTemp{max: 1 << 30, short: true}, func(err error) bool { return errors.Is(err, io.ErrUnexpectedEOF) }},
	} {
		p := mustOpen(t, deb(t, "gzip", controlTar(), small))
		fsys, err := p.Data(context.Background(), func() (Temp, error) { return c.temp, nil })
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fsys.ReadFile("f"); !c.check(err) || errors.Is(err, ErrCorrupt) {
			t.Errorf("ReadFile from a Temp %s: %v", c.name, err)
		}
		f, err := fsys.Open("f")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Read(make([]byte, 10)); !c.check(err) {
			t.Errorf("Read from a Temp %s: %v", c.name, err)
		}
	}
}

// TestPackageReadErrors checks the files of an uncompressed data member,
// which are read from the package, when the package's io.ReaderAt fails or
// reads short once the FS is built.
func TestPackageReadErrors(t *testing.T) {
	errRead := errors.New("read failed")
	b := deb(t, "", controlTar(), tarBytes(dir("./"), regular("./f", "data")))
	// The file's data starts after the headers of ./ and ./f.
	fileOff := mustOpen(t, b).DataMember().Offset + 2*blockSize
	for _, c := range []struct {
		name string
		r    io.ReaderAt
		want error
	}{
		{"failing", &errReaderAt{r: bytes.NewReader(b), off: 0, err: errRead}, errRead},
		{"short", bytes.NewReader(b[:fileOff+2]), io.ErrUnexpectedEOF},
	} {
		p := mustOpen(t, b)
		fsys, err := p.Data(context.Background(), newMemTemp)
		if err != nil {
			t.Fatal(err)
		}
		p.r, fsys.r = c.r, c.r
		if _, err := fsys.ReadFile("f"); !errors.Is(err, c.want) || errors.Is(err, ErrCorrupt) {
			t.Errorf("ReadFile from a package %s: %v", c.name, err)
		}
		rc, err := p.DataTar(context.Background())
		if err == nil {
			_, err = io.ReadAll(rc)
		}
		if !errors.Is(err, c.want) || errors.Is(err, ErrCorrupt) {
			t.Errorf("DataTar from a package %s: %v", c.name, err)
		}
	}
}

// cancelReaderAt cancels a context when it is read at off or past it.
type cancelReaderAt struct {
	r      io.ReaderAt
	off    int64
	cancel func()
}

func (c *cancelReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off+int64(len(p)) > c.off {
		c.cancel()
	}
	return c.r.ReadAt(p, off)
}

// TestContextVersion checks that a context that is done while
// debian-binary is read stops Open with its cause.
func TestContextVersion(t *testing.T) {
	cause := errors.New("cause")
	b := deb(t, "", controlTar(), dataTar)
	ctx, cancel := context.WithCancelCause(context.Background())
	// debian-binary's data starts after the magic and its header.
	r := &cancelReaderAt{r: bytes.NewReader(b), off: int64(DetectSize), cancel: func() { cancel(cause) }}
	if _, err := Open(ctx, r, int64(len(b))); !errors.Is(err, cause) {
		t.Errorf("Open: %v", err)
	}
}

// countReaderAt cancels a context at a given read, and counts the reads.
type countReaderAt struct {
	r        io.ReaderAt
	reads    int
	cancelAt int
	cancel   func()
}

func (c *countReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if c.reads++; c.reads == c.cancelAt {
		c.cancel()
	}
	return c.r.ReadAt(p, off)
}

// TestContextWithoutData checks that a context that is done stops Open at
// once in a long part of a package that gives no data, and that nothing is
// read after that.
func TestContextWithoutData(t *testing.T) {
	const size = 512 << 10
	repeat := func(b []byte) []byte { return bytes.Repeat(b, size/len(b)) }
	gz := compress(t, "gzip", controlTar())
	// The deflate data after the 10 bytes of a gzip header starts with empty
	// stored blocks.
	blocks := slices.Concat(gz[:10], repeat([]byte{0, 0, 0, 0xff, 0xff}), gz[10:])
	xzData, zst := compress(t, "xz", controlTar()), compress(t, "zstd", controlTar())
	version := []byte("2." + strings.Repeat("0", 64<<10) + "\n")
	skippable := binary.LittleEndian.AppendUint32(nil, zstdSkippableMagic)
	skippable = binary.LittleEndian.AppendUint32(skippable, size)
	control := func(ext string, parts ...[]byte) []byte {
		return arBytes(binaryMember, arMember{name: "control.tar" + ext, data: slices.Concat(parts...)}, dataMem)
	}
	for _, c := range []struct {
		name string
		pkg  []byte
	}{
		{"a long version", arBytes(arMember{name: "debian-binary", data: version}, ctrlMember, dataMem)},
		{"a long gzip name", control(".gz", gzipRaw(8, nil, repeat([]byte("n")), nil, false, false, false, controlTar()))},
		{"empty gzip members", control(".gz", repeat(compress(t, "gzip", nil)), gz)},
		{"empty deflate blocks", control(".gz", blocks)},
		{"xz padding", control(".xz", compress(t, "xz", nil), repeat([]byte{0}), xzData)},
		{"empty zstd frames", control(".zst", repeat(zstdRaw(0, nil)), zst)},
		{"a skippable zstd frame", control(".zst", skippable, repeat([]byte{0}), zst)},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := &countReaderAt{r: bytes.NewReader(c.pkg)}
			if _, err := Open(context.Background(), r, int64(len(c.pkg))); err != nil {
				t.Fatal(err)
			}
			total := r.reads
			if total < 10 {
				t.Fatalf("read in %d reads", total)
			}
			cause := errors.New("cause")
			for n := 1; n < total-1; n++ {
				ctx, cancel := context.WithCancelCause(context.Background())
				r := &countReaderAt{r: bytes.NewReader(c.pkg), cancelAt: n, cancel: func() { cancel(cause) }}
				_, err := Open(ctx, r, int64(len(c.pkg)))
				if !errors.Is(err, cause) || errors.Is(err, ErrCorrupt) {
					t.Errorf("done at read %d of %d: %v", n, total, err)
				}
				if r.reads > n {
					t.Errorf("done at read %d of %d, and read %d more times", n, total, r.reads-n)
				}
			}
		})
	}
}

// dpkgDebVersion returns the major, minor and patch version of dpkg-deb.
func dpkgDebVersion(t *testing.T) []int {
	t.Helper()
	out, err := exec.Command("dpkg-deb", "--version").Output()
	if err != nil {
		t.Fatal(err)
	}
	v := make([]int, 3)
	if i := bytes.Index(out, []byte("version ")); i < 0 {
		t.Fatalf("no version in %q", out)
	} else if _, err := fmt.Sscanf(string(out[i:]), "version %d.%d.%d", &v[0], &v[1], &v[2]); err != nil {
		t.Fatalf("version in %q: %v", out, err)
	}
	return v
}

// TestDpkgVersionRules checks that dpkg-deb rejects the cases of arCases
// that are marked newer, as go-deb does. It is skipped with a dpkg-deb
// before 1.23.6, which accepts them.
func TestDpkgVersionRules(t *testing.T) {
	testtools.Need(t, "dpkg-deb")
	v := dpkgDebVersion(t)
	if slices.Compare(v, []int{1, 23, 6}) < 0 {
		t.Skipf("dpkg-deb %v accepts what 1.23.6 rejects", v)
	}
	for _, c := range arCases {
		if !c.newer {
			continue
		}
		deb := filepath.Join(t.TempDir(), "p.deb")
		if err := os.WriteFile(deb, c.b, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := exec.Command("dpkg-deb", "--fsys-tarfile", deb).Run(); err == nil {
			t.Errorf("%s: dpkg-deb %v reads the data member", c.name, v)
		}
	}
}
