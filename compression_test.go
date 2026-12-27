// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package deb

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"pxy.se/go/compress/lzma"
	"pxy.se/go/compress/xz"
	"pxy.se/go/compress/zstd"
	"pxy.se/go/deb/internal/testtools"
)

// zstdRaw returns a zstd frame that holds data in a raw block, with the
// given window descriptor and without a content size or checksum.
func zstdRaw(window byte, data []byte) []byte {
	b := binary.LittleEndian.AppendUint32(nil, zstdFrameMagic)
	b = append(b, 0, window)
	block := uint32(len(data))<<3 | 1
	b = append(b, byte(block), byte(block>>8), byte(block>>16))
	return append(b, data...)
}

// zstdOld returns a frame in the format of zstd 0.7 that holds data in a
// raw block, with a window of 1 MiB.
func zstdOld(data []byte) []byte {
	b := binary.LittleEndian.AppendUint32(nil, zstdFrameMagic-1)
	b = append(b, 0, 10<<3)
	b = append(b, 1<<6|byte(len(data)>>16), byte(len(data)>>8), byte(len(data)))
	return append(append(b, data...), 3<<6, 0, 0)
}

// zstdSingle returns the header of a single segment zstd frame with a 4
// byte content size field, followed by data.
func zstdSingle(contentSize uint32, data []byte) []byte {
	b := binary.LittleEndian.AppendUint32(nil, zstdFrameMagic)
	b = append(b, 0x20|2<<6)
	b = binary.LittleEndian.AppendUint32(b, contentSize)
	return append(b, data...)
}

// gzipRaw returns a gzip member of data with the given header fields.
// With hcrc set, the header has a checksum, which is wrong with badHCRC.
// With badSize set, the length after the data is wrong.
func gzipRaw(method byte, extra, name, comment []byte, hcrc, badHCRC, badSize bool, data []byte) []byte {
	var flags byte
	if hcrc {
		flags |= gzipFlagHCRC
	}
	if extra != nil {
		flags |= gzipFlagExtra
	}
	if name != nil {
		flags |= gzipFlagName
	}
	if comment != nil {
		flags |= gzipFlagComment
	}
	b := []byte{0x1f, 0x8b, method, flags, 0, 0, 0, 0, 0, 3}
	if extra != nil {
		b = binary.LittleEndian.AppendUint16(b, uint16(len(extra)))
		b = append(b, extra...)
	}
	if name != nil {
		b = append(append(b, name...), 0)
	}
	if comment != nil {
		b = append(append(b, comment...), 0)
	}
	if hcrc {
		sum := uint16(crc32.ChecksumIEEE(b))
		if badHCRC {
			sum++
		}
		b = binary.LittleEndian.AppendUint16(b, sum)
	}
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.DefaultCompression)
	if err != nil {
		panic(err)
	}
	if _, err := w.Write(data); err != nil {
		panic(err)
	}
	if err := w.Close(); err != nil {
		panic(err)
	}
	b = append(b, buf.Bytes()...)
	b = binary.LittleEndian.AppendUint32(b, crc32.ChecksumIEEE(data))
	size := uint32(len(data))
	if badSize {
		size++
	}
	return binary.LittleEndian.AppendUint32(b, size)
}

// xzCheck returns an xz stream of data whose integrity check has the
// given ID. The check is computed as CRC-32, which has the same size as
// the reserved IDs 2 and 3.
func xzCheck(t testing.TB, id byte, data []byte) []byte {
	var buf bytes.Buffer
	w, err := xz.WriterConfig{CheckSum: xz.CRC32}.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	b := buf.Bytes()
	b[7] = id
	binary.LittleEndian.PutUint32(b[8:], crc32.ChecksumIEEE(b[6:8]))
	footer := b[len(b)-12:]
	footer[9] = id
	binary.LittleEndian.PutUint32(footer, crc32.ChecksumIEEE(footer[4:10]))
	return b
}

// zstdSingleRaw returns a zstd frame of a single segment that holds data
// in a raw block. Its content size field has 1, 2, 4 or 8 bytes for a
// flag of 0, 1, 2 or 3.
func zstdSingleRaw(flag byte, data []byte) []byte {
	b := binary.LittleEndian.AppendUint32(nil, zstdFrameMagic)
	b = append(b, 0x20|flag<<6)
	switch flag {
	case 0:
		b = append(b, byte(len(data)))
	case 1:
		b = binary.LittleEndian.AppendUint16(b, uint16(len(data)-256))
	case 2:
		b = binary.LittleEndian.AppendUint32(b, uint32(len(data)))
	case 3:
		b = binary.LittleEndian.AppendUint64(b, uint64(len(data)))
	}
	block := uint32(len(data))<<3 | 1
	b = append(b, byte(block), byte(block>>8), byte(block>>16))
	return append(b, data...)
}

// compressionCases are data members that test each rule of dpkg's
// decompression in lib/dpkg/compress.c, and the error that reading them
// gives. Those without an error and without want read as dpkg-deb
// --fsys-tarfile writes them.
func compressionCases(t testing.TB) []struct {
	name, compression string
	member            []byte
	err               error
	// differs is set for a member that dpkg reads and go-deb doesn't.
	differs bool
	// varies is set for a member that dpkg reads or not, depending on its
	// release or on that of zlib.
	varies bool
	// want is what go-deb reads from a member of several streams, of which
	// dpkg reads only the first.
	want []byte
} {
	tb := tarBytes(dir("./"), regular("./a", strings.Repeat("a", 3000)), regular("./b", "b\n"))
	half := len(tb) / 2
	gz := compress(t, "gzip", tb)
	badCRC := bytes.Clone(gz)
	badCRC[len(badCRC)-8] ^= 1
	reserved := bytes.Clone(gz)
	reserved[3] |= 0x80
	xzData := compress(t, "xz", tb)
	badXZ := bytes.Clone(xzData)
	badXZ[len(badXZ)/2] ^= 0x55
	zst := compress(t, "zstd", tb)
	skippable := []byte{0x50, 0x2a, 0x4d, 0x18, 4, 0, 0, 0, 'a', 'b', 'c', 'd'}
	// xz1, xz2, zst1 and zst2 hold the halves of tb.
	xz1, xz2 := compress(t, "xz", tb[:half]), compress(t, "xz", tb[half:])
	zst1, zst2 := compress(t, "zstd", tb[:half]), compress(t, "zstd", tb[half:])
	badHeader := bytes.Clone(xz2)
	badHeader[8] ^= 1
	zeros := make([]byte, 8)
	return []struct {
		name, compression string
		member            []byte
		err               error
		differs, varies   bool
		want              []byte
	}{
		{name: "none", member: tb},
		{name: "none followed by junk", member: append(bytes.Clone(tb), "junk"...)},
		{name: "gzip", compression: "gzip", member: gz},
		{name: "gzip of two members", compression: "gzip", member: append(compress(t, "gzip", tb[:half]), compress(t, "gzip", tb[half:])...)},
		{name: "gzip followed by junk", compression: "gzip", member: append(bytes.Clone(gz), "junk"...)},
		{name: "gzip followed by a byte of the magic", compression: "gzip", member: append(bytes.Clone(gz), 0x1f)},
		{name: "gzip of plain data", compression: "gzip", member: tb},
		// With zlib 1.3.2, dpkg takes gzip data that ends early as complete. It
		// ignores a member that fails before any of its data is read, and
		// copies data that starts with the magic and has a wrong method or
		// unknown flags. It fails for all of these with an older zlib.
		{name: "gzip cut short", compression: "gzip", member: gz[:len(gz)-10], err: ErrCorrupt, varies: true},
		{name: "gzip of a second member cut short", compression: "gzip", member: append(bytes.Clone(gz), gz[:20]...), err: ErrCorrupt, varies: true},
		{name: "gzip of a wrong checksum", compression: "gzip", member: badCRC, err: ErrCorrupt},
		{name: "gzip of reserved flags", compression: "gzip", member: reserved, err: ErrCorrupt, varies: true},
		{name: "gzip of a long name", compression: "gzip", member: gzipRaw(8, nil, bytes.Repeat([]byte("n"), 600), nil, false, false, false, tb)},
		{name: "gzip of a long comment", compression: "gzip", member: gzipRaw(8, nil, nil, bytes.Repeat([]byte("c"), 600), false, false, false, tb)},
		{name: "gzip of every header field", compression: "gzip", member: gzipRaw(8, []byte("extra"), []byte("name"), []byte("comment"), true, false, false, tb)},
		{name: "gzip of a wrong header checksum", compression: "gzip", member: gzipRaw(8, nil, []byte("name"), nil, true, true, false, tb), err: ErrCorrupt, varies: true},
		{name: "gzip of an unknown method", compression: "gzip", member: gzipRaw(7, nil, nil, nil, false, false, false, tb), err: ErrCorrupt, varies: true},
		{name: "gzip of a wrong length", compression: "gzip", member: gzipRaw(8, nil, nil, nil, false, false, true, tb), err: ErrCorrupt},
		{name: "gzip cut in its header", compression: "gzip", member: gzipRaw(8, nil, []byte("name"), nil, false, false, false, tb)[:12], err: ErrCorrupt},
		{name: "gzip cut in its trailer", compression: "gzip", member: gz[:len(gz)-3], err: ErrCorrupt, varies: true},
		{name: "xz", compression: "xz", member: xzData},
		{name: "xz of two streams", compression: "xz", member: slices.Concat(xz1, xz2), want: tb},
		{name: "xz of two streams and junk", compression: "xz", member: slices.Concat(xz1, xz2, []byte("junk")), want: tb},
		{name: "xz of two streams with padding", compression: "xz", member: slices.Concat(xz1, zeros[:4], xz2, zeros), want: tb},
		{name: "xz of an empty stream first", compression: "xz", member: slices.Concat(compress(t, "xz", nil), xzData), want: tb},
		{name: "xz followed by padding", compression: "xz", member: slices.Concat(xzData, zeros)},
		{name: "xz followed by padding and junk", compression: "xz", member: slices.Concat(xzData, zeros, []byte("a longer piece of junk"))},
		{name: "xz followed by zeros that aren't padding", compression: "xz", member: slices.Concat(xz1, zeros[:3], xz2)},
		{name: "xz followed by a part of the magic", compression: "xz", member: slices.Concat(xzData, xzData[:5])},
		{name: "xz of a second stream cut short", compression: "xz", member: slices.Concat(xz1, xz2[:len(xz2)-10]), err: ErrCorrupt, differs: true},
		{name: "xz of a second stream cut in its header", compression: "xz", member: slices.Concat(xz1, xz2[:8]), err: ErrCorrupt, differs: true},
		{name: "xz of a second stream of a wrong header", compression: "xz", member: slices.Concat(xz1, badHeader), err: ErrCorrupt, differs: true},
		{name: "xz of a second stream of a reserved check", compression: "xz", member: slices.Concat(xz1, xzCheck(t, 2, tb[half:])), err: ErrUnsupported, differs: true},
		{name: "xz followed by junk", compression: "xz", member: append(bytes.Clone(xzData), "junk"...)},
		{name: "xz cut short", compression: "xz", member: xzData[:len(xzData)-10], err: ErrCorrupt},
		{name: "xz damaged", compression: "xz", member: badXZ, err: ErrCorrupt},
		{name: "xz of plain data", compression: "xz", member: tb, err: ErrCorrupt},
		{name: "xz of CRC-32", compression: "xz", member: xzCheck(t, xz.CRC32, tb)},
		{name: "xz of a reserved check", compression: "xz", member: xzCheck(t, 2, tb), err: ErrUnsupported, differs: true},
		{name: "xz of reserved stream flags", compression: "xz", member: xzCheck(t, 0x12, tb), err: ErrCorrupt},
		{name: "zstd", compression: "zstd", member: zst},
		{name: "zstd of two frames", compression: "zstd", member: slices.Concat(zst1, zst2), want: tb},
		{name: "zstd of two frames and junk", compression: "zstd", member: slices.Concat(zst1, zst2, []byte("junk")), want: tb},
		// pzstd writes a skippable frame before each frame.
		{name: "zstd of pzstd", compression: "zstd", member: slices.Concat(skippable, zst1, skippable, zst2), want: tb},
		{name: "zstd of an empty frame first", compression: "zstd", member: slices.Concat(zstdRaw(0, nil), zst), want: tb},
		{name: "zstd of a skippable frame alone", compression: "zstd", member: skippable},
		{name: "zstd of a skippable frame last", compression: "zstd", member: slices.Concat(zst, skippable)},
		{name: "zstd followed by a part of the magic", compression: "zstd", member: slices.Concat(zst, zst[:3])},
		{name: "zstd of a second frame cut short", compression: "zstd", member: slices.Concat(zst1, zst2[:len(zst2)-10]), err: ErrCorrupt, differs: true},
		{name: "zstd of a second frame cut in its header", compression: "zstd", member: slices.Concat(zst1, zst2[:5]), err: ErrCorrupt, differs: true},
		{name: "zstd of a skippable frame cut short", compression: "zstd", member: slices.Concat(zst, skippable[:10]), err: ErrCorrupt, differs: true},
		{name: "zstd of a skippable frame cut in its header", compression: "zstd", member: slices.Concat(zst, skippable[:6]), err: ErrCorrupt, differs: true},
		{name: "zstd of a second frame of a window of 144 MiB", compression: "zstd", member: slices.Concat(zst1, zstdRaw(0x89, tb[half:])), err: ErrLimit, differs: true},
		{name: "zstd of a second frame in the format of zstd 0.7", compression: "zstd", member: slices.Concat(zst1, zstdOld(tb[half:])), err: ErrUnsupported, differs: true},
		{name: "zstd followed by junk", compression: "zstd", member: append(bytes.Clone(zst), "junk"...)},
		{name: "zstd of a skippable frame first", compression: "zstd", member: slices.Concat(skippable, zst), want: tb},
		{name: "zstd of a raw block", compression: "zstd", member: zstdRaw(0x88, tb)},
		{name: "zstd of a content size of 1 byte", compression: "zstd", member: zstdSingleRaw(0, tb[:200])},
		{name: "zstd of a content size of 2 bytes", compression: "zstd", member: zstdSingleRaw(1, tb)},
		{name: "zstd of a content size of 4 bytes", compression: "zstd", member: zstdSingleRaw(2, tb)},
		{name: "zstd of a content size of 8 bytes", compression: "zstd", member: zstdSingleRaw(3, tb)},
		{name: "zstd of plain data", compression: "zstd", member: tb, err: ErrCorrupt},
		{name: "zstd in the format of zstd 0.7", compression: "zstd", member: zstdOld(tb), err: ErrUnsupported, differs: true},
		// dpkg reads this since the fix for CVE-2026-2219, which is in
		// 1.22.22 and 1.23.6. Releases without it fail.
		{name: "zstd cut short", compression: "zstd", member: zst[:len(zst)-10], err: ErrCorrupt, varies: true},
		{name: "zstd of a window of 128 MiB", compression: "zstd", member: zstdRaw(0x88, tb)},
		{name: "zstd of a window of 144 MiB", compression: "zstd", member: zstdRaw(0x89, tb), err: ErrLimit},
		{name: "zstd of a window of 256 MiB", compression: "zstd", member: zstdRaw(0x90, tb), err: ErrLimit},
		{name: "zstd of a single segment over 128 MiB", compression: "zstd", member: zstdSingle(1<<27+2, tb), err: ErrLimit},
	}
}

// TestCompression checks the data members of compressionCases. Where
// dpkg-deb is installed, it checks that dpkg-deb reads the same data, or
// fails on the same members, except on those that are marked otherwise.
func TestCompression(t *testing.T) {
	haveDpkg := testtools.Have(t, "dpkg-deb")
	for _, c := range compressionCases(t) {
		t.Run(c.name, func(t *testing.T) {
			pkg := arBytes(binaryMember, ctrlMember, arMember{name: "data.tar" + extensions[c.compression], data: c.member})
			p := mustOpen(t, pkg)
			rc, err := p.DataTar(context.Background())
			var got []byte
			if err == nil {
				got, err = io.ReadAll(rc)
				_ = rc.Close()
			}
			if c.err != nil {
				if !errors.Is(err, c.err) {
					t.Fatalf("read: %v, want %v", err, c.err)
				}
			} else if err != nil {
				t.Fatalf("read: %v", err)
			}
			if c.want != nil && !bytes.Equal(got, c.want) {
				t.Errorf("read %d bytes, want %d", len(got), len(c.want))
			}
			if !haveDpkg {
				return
			}
			deb := filepath.Join(t.TempDir(), "p.deb")
			if err := os.WriteFile(deb, pkg, 0o644); err != nil {
				t.Fatal(err)
			}
			want, dpkgErr := exec.Command("dpkg-deb", "--fsys-tarfile", deb).Output()
			switch {
			case c.varies:
			case c.differs:
				if dpkgErr != nil {
					t.Errorf("dpkg-deb fails: %v", dpkgErr)
				}
			case (dpkgErr == nil) != (c.err == nil):
				t.Errorf("dpkg-deb: %v", dpkgErr)
			case c.want != nil:
				if len(want) >= len(got) || !bytes.HasPrefix(got, want) {
					t.Errorf("dpkg-deb reads %d bytes, which aren't the first of the %d", len(want), len(got))
				}
			case c.err == nil && !bytes.Equal(got, want):
				t.Errorf("read %d bytes, and dpkg-deb %d", len(got), len(want))
			}
		})
	}
}

// xzDict returns data compressed as an xz stream whose dictionary has
// the given size.
func xzDict(t testing.TB, size int, data []byte) []byte {
	var buf bytes.Buffer
	w, err := xz.WriterConfig{DictCap: size}.NewWriter(&buf)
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

// TestSkippableFrameError checks that an error in the first zstd frame with data
// comes at once, also when a skippable frame is before it.
func TestSkippableFrameError(t *testing.T) {
	skippable := []byte{0x50, 0x2a, 0x4d, 0x18, 4, 0, 0, 0, 'a', 'b', 'c', 'd'}
	pkg := arBytes(arMember{name: "debian-binary", data: []byte("2.0\n")}, arMember{name: "control.tar", data: controlTar()},
		arMember{name: "data.tar.zst", data: slices.Concat(skippable, skippable, compress(t, "zstd", dataTar))})
	p, err := OpenWith(context.Background(), bytes.NewReader(pkg), int64(len(pkg)), Options{MaxWindow: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.DataTar(context.Background()); !errors.Is(err, ErrLimit) {
		t.Errorf("DataTar: %v, want ErrLimit", err)
	}
	if _, err := p.Data(context.Background(), func() (Temp, error) {
		t.Error("Data asks for a Temp")
		return newMemTemp()
	}); !errors.Is(err, ErrLimit) {
		t.Errorf("Data: %v, want ErrLimit", err)
	}
}

// TestMaxWindow checks the limits of Options.MaxWindow on the data
// member and on the control member.
func TestMaxWindow(t *testing.T) {
	tb := tarBytes(regular("./a", "a"))
	xz8 := compress(t, "xz", tb)
	for _, c := range []struct {
		name, compression string
		member            []byte
		maxWindow         int64
		err               error
	}{
		{"zstd of 256 MiB, of a limit beyond what zstd declares", "zstd", zstdRaw(0x90, tb), 1 << 62, nil},
		{"zstd of 256 MiB, of a negative limit", "zstd", zstdRaw(0x90, tb), -1, ErrLimit},
		{"zstd of 256 MiB, of a limit of 256 MiB", "zstd", zstdRaw(0x90, tb), 1 << 28, nil},
		{"zstd of 256 MiB, of a limit of 255 MiB", "zstd", zstdRaw(0x90, tb), 1<<28 - 1, ErrLimit},
		{"zstd of 128 MiB, of a limit of 1 MiB", "zstd", zstdRaw(0x88, tb), 1 << 20, ErrLimit},
		{"zstd of 1 KiB, of a limit of 1 byte", "zstd", zstdRaw(0x00, tarRaw(regular("./a", "a"))), 1, nil},
		{"zstd of 1 KiB with a larger block, of dpkg's limit", "zstd", zstdRaw(0x00, tb), 0, ErrCorrupt},
		{"xz of 8 MiB, of dpkg's limit", "xz", xz8, 0, nil},
		{"xz of 8 MiB, of a limit of 8 MiB", "xz", xz8, 8 << 20, nil},
		{"xz of 8 MiB, of a limit of 1 MiB", "xz", xz8, 1 << 20, ErrLimit},
		{"xz of 8 MiB, of a negative limit", "xz", xz8, -1, nil},
		{"xz of 4 KiB, of a limit of 1 byte", "xz", xzDict(t, 4<<10, tb), 1, nil},
		{"xz of 8 KiB, of a limit of 1 byte", "xz", xzDict(t, 8<<10, tb), 1, ErrLimit},
		{"xz of 8 KiB, of a limit of 8 KiB", "xz", xzDict(t, 8<<10, tb), 8 << 10, nil},
		{"xz of 4 KiB and then 8 KiB, of a limit of 4 KiB", "xz", append(xzDict(t, 4<<10, tb), xzDict(t, 8<<10, tb)...), 4 << 10, ErrLimit},
		{"zstd of 1 KiB and then 1 MiB, of a limit of 512 KiB", "zstd", append(zstdRaw(0x00, tb[:blockSize]), zstdRaw(0x50, tb)...), 512 << 10, ErrLimit},
	} {
		t.Run(c.name, func(t *testing.T) {
			check := func(what string, err error) {
				t.Helper()
				if !errors.Is(err, c.err) || c.err == nil && err != nil {
					t.Errorf("%s: %v, want %v", what, err, c.err)
				}
				// The decompressor can return the same error for corrupt data.
				if c.err != ErrLimit && errors.Is(err, ErrLimit) {
					t.Errorf("%s: %v wraps ErrLimit", what, err)
				}
				// The decompressor's error tells the limit from the others.
				var dictSize *lzma.ErrDictSize
				if c.err == ErrLimit && !errors.As(err, &dictSize) && !errors.Is(err, zstd.ErrWindowSizeExceeded) {
					t.Errorf("%s: %v doesn't wrap the decompressor's error", what, err)
				}
			}
			opts := Options{MaxWindow: c.maxWindow}
			ext := extensions[c.compression]
			pkg := arBytes(binaryMember, ctrlMember, arMember{name: "data.tar" + ext, data: c.member})
			p, err := OpenWith(context.Background(), bytes.NewReader(pkg), int64(len(pkg)), opts)
			if err != nil {
				t.Fatal(err)
			}
			rc, err := p.DataTar(context.Background())
			if err == nil {
				_, err = io.ReadAll(rc)
			}
			check("DataTar", err)
			_, err = p.Data(context.Background(), newMemTemp)
			check("Data", err)

			// The same stream as a control member limits Open.
			pkg = arBytes(binaryMember, arMember{name: "control.tar" + ext, data: c.member}, dataMem)
			_, err = OpenWith(context.Background(), bytes.NewReader(pkg), int64(len(pkg)), opts)
			check("Open of a control member", err)
		})
	}
}

// TestZstdWindow checks the window that each kind of zstd frame header
// declares, with a content size field of each width, and headers that are
// cut short.
func TestZstdWindow(t *testing.T) {
	for _, c := range []struct {
		name string
		head []byte
		want uint64
		ok   bool
	}{
		{"descriptor of 1 KiB", zstdRaw(0x00, nil), 1 << 10, true},
		{"descriptor of 1.125 KiB", zstdRaw(0x01, nil), 1<<10 + 1<<7, true},
		{"descriptor of 128 MiB", zstdRaw(0x88, nil), 1 << 27, true},
		{"single segment of 1 byte", zstdSingleRaw(0, make([]byte, 200))[:6], 1 << 10, true},
		{"single segment of 2 bytes", zstdSingleRaw(1, make([]byte, 5000))[:7], 5000, true},
		{"single segment of 2 bytes at their most", append(binary.LittleEndian.AppendUint32(nil, zstdFrameMagic), 0x20|1<<6, 0xff, 0xff), 0xffff + 256, true},
		{"single segment of 4 bytes", zstdSingle(1<<27+2, nil), 1<<27 + 2, true},
		{"single segment of 8 bytes", zstdSingleRaw(3, make([]byte, 5000))[:13], 5000, true},
		{"single segment of 8 bytes over 32 bits", binary.LittleEndian.AppendUint64(append(binary.LittleEndian.AppendUint32(nil, zstdFrameMagic), 0x20|3<<6), 1<<40), 1 << 40, true},
		{"single segment of 8 bytes cut short", zstdSingleRaw(3, make([]byte, 5000))[:12], 0, false},
		{"dictionary ID of 4 bytes", append(binary.LittleEndian.AppendUint32(nil, zstdFrameMagic), 0x20|3, 1, 2, 3, 4, 200), 1 << 10, true},
		{"not a frame", []byte("not a zstd frame"), 0, false},
	} {
		if got, ok := zstdWindow(c.head); got != c.want || ok != c.ok {
			t.Errorf("%s: %d, %v, want %d, %v", c.name, got, ok, c.want, c.ok)
		}
	}

	// Every kind of header is cut short at each of its lengths, as at the end
	// of a member. The descriptor sets the lengths of the dictionary ID and of
	// the content size, and whether there is a window descriptor.
	for descriptor := range 256 {
		n := 5 + []int{0, 1, 2, 4}[descriptor&3]
		if descriptor&0x20 != 0 {
			n += []int{1, 2, 4, 8}[descriptor>>6]
		} else {
			n = 6
		}
		head := append(binary.LittleEndian.AppendUint32(nil, zstdFrameMagic), byte(descriptor))
		head = append(head, make([]byte, n-len(head))...)
		for i := range n + 1 {
			if _, ok := zstdWindow(head[:i]); ok != (i == n) {
				t.Errorf("descriptor %#x of %d bytes: %v", descriptor, i, ok)
			}
		}
	}

	// Members that end within the header are corrupt.
	short := append(binary.LittleEndian.AppendUint32(nil, zstdFrameMagic), 0x23, 0, 0, 0)
	for n := 1; n <= len(short); n++ {
		member := arMember{name: "data.tar.zst", data: short[:n]}
		if _, err := mustOpen(t, arBytes(binaryMember, ctrlMember, member)).Data(context.Background(), newMemTemp); !errors.Is(err, ErrCorrupt) {
			t.Errorf("Data of a header of %d bytes: %v", n, err)
		}
		member.name = "control.tar.zst"
		if _, err := open(arBytes(binaryMember, member, dataMem)); !errors.Is(err, ErrCorrupt) {
			t.Errorf("Open of a header of %d bytes: %v", n, err)
		}
	}

	// A frame that declares more than the limit fails before it is read.
	head := binary.LittleEndian.AppendUint64(append(binary.LittleEndian.AppendUint32(nil, zstdFrameMagic), 0x20|3<<6), 1<<28)
	pkg := arBytes(binaryMember, ctrlMember, arMember{name: "data.tar.zst", data: head})
	if _, err := mustOpen(t, pkg).DataTar(context.Background()); !errors.Is(err, ErrLimit) {
		t.Errorf("DataTar of a content size of 256 MiB: %v", err)
	}
}

// TestDataTarError checks that DataTar returns a nil reader when it fails,
// for a caller that closes any reader that isn't nil.
func TestDataTarError(t *testing.T) {
	for compression, member := range map[string][]byte{
		"gzip": gzipRaw(7, nil, nil, nil, false, false, false, dataTar),
		"xz":   dataTar,
		"zstd": zstdRaw(0x90, dataTar),
	} {
		p := mustOpen(t, arBytes(binaryMember, ctrlMember, arMember{name: "data.tar" + extensions[compression], data: member}))
		if rc, err := p.DataTar(context.Background()); err == nil || rc != nil {
			t.Errorf("%s: DataTar() = %v, %v, want nil and an error", compression, rc, err)
		}
	}
}

// TestReadAfterClose checks that the stream of DataTar fails with
// fs.ErrClosed once it is closed, whether or not it was read to its end,
// and that it can be closed again.
func TestReadAfterClose(t *testing.T) {
	for compression := range extensions {
		p := mustOpen(t, deb(t, compression, controlTar(), dataTar))
		for _, n := range []int64{0, 100, int64(len(dataTar)) + 1} {
			rc, err := p.DataTar(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.CopyN(io.Discard, rc, n); err != nil && err != io.EOF {
				t.Fatal(err)
			}
			for range 2 {
				if err := rc.Close(); err != nil {
					t.Errorf("%q: Close after %d bytes: %v", compression, n, err)
				}
				if m, err := rc.Read(make([]byte, 10)); m != 0 || !errors.Is(err, fs.ErrClosed) || errors.Is(err, ErrCorrupt) {
					t.Errorf("%q: Read after %d bytes and Close = %d, %v, want fs.ErrClosed", compression, n, m, err)
				}
			}
		}
	}
}

// TestMaxControlSize checks the limit of Options.MaxControlSize.
func TestMaxControlSize(t *testing.T) {
	ctrl := controlTar()
	pkg := deb(t, "gzip", ctrl, dataTar)
	for _, c := range []struct {
		limit int64
		err   error
	}{
		{0, nil},
		{-1, nil},
		{int64(len(ctrl)), nil},
		{int64(len(ctrl)) - 1, ErrLimit},
		{1, ErrLimit},
		{math.MaxInt64 - 1, nil},
		{math.MaxInt64, nil},
	} {
		p, err := OpenWith(context.Background(), bytes.NewReader(pkg), int64(len(pkg)), Options{MaxControlSize: c.limit})
		if !errors.Is(err, c.err) || c.err == nil && err != nil {
			t.Errorf("of a limit of %d: %v, want %v", c.limit, err, c.err)
		}
		if err != nil {
			continue
		}
		if b, err := p.Control().ReadFile("control"); err != nil || string(b) != controlFile {
			t.Errorf("of a limit of %d: control file %q, %v", c.limit, b, err)
		}
	}

	// Damage right after the limit is reported as such.
	member := gzipRaw(8, nil, nil, nil, false, false, true, ctrl)
	pkg = arBytes(binaryMember, arMember{name: "control.tar.gz", data: member}, dataMem)
	if _, err := OpenWith(context.Background(), bytes.NewReader(pkg), int64(len(pkg)), Options{MaxControlSize: int64(len(ctrl))}); !errors.Is(err, ErrCorrupt) {
		t.Errorf("of a damaged member as long as the limit: %v", err)
	}
}

// TestMaxEntriesEarly checks that Data stops at the limit of
// Options.MaxDataEntries once the archive can't fit it anymore, and not only at the
// end. It doesn't reach a damaged header after that. It writes nothing to the
// Temp either when what it has read is smaller than the buffer of that.
func TestMaxEntriesEarly(t *testing.T) {
	ctx := context.Background()
	bad := regular("bad", "")
	bad.editSum = func(h []byte) { h[0]++ }
	// data returns the error of Data, and how much it wrote to the Temp.
	data := func(compression string, limit int, entries ...tarEntry) (int, error) {
		t.Helper()
		pkg := deb(t, compression, controlTar(), tarBytes(entries...))
		p, err := OpenWith(ctx, bytes.NewReader(pkg), int64(len(pkg)), Options{MaxDataEntries: limit})
		if err != nil {
			t.Fatal(err)
		}
		temp := &memTemp{}
		_, err = p.Data(ctx, func() (Temp, error) { return temp, nil })
		return len(temp.b), err
	}

	entries := []tarEntry{symlink("a/s", "x")}
	for i := range 600 {
		entries = append(entries, regular(fmt.Sprint(i), ""))
	}
	entries = append(entries, bad)
	for limit, want := range map[int]error{1: ErrLimit, 100: ErrLimit, 601: ErrLimit, 602: ErrCorrupt} {
		// The headers up to a limit of 601 fill the buffer.
		if n, err := data("gzip", limit, entries...); !errors.Is(err, want) || limit <= 100 && n > 0 {
			t.Errorf("Data with a limit of %d: %v after %d bytes, want %v", limit, err, n, want)
		}
	}

	// Each of these is past the limit at the header of a large file. Its data
	// would fill the buffer that Data writes to the Temp from. One more entry is
	// enough when the entries in rest follow.
	big := regular("big", strings.Repeat("x", 300<<10))
	for _, c := range []struct {
		name    string
		entries []tarEntry
		limit   int
		// rest is what the archive still needs, which is the directory a when it is
		// nil. err is the error without it, and with one more entry.
		rest []tarEntry
		err  error
	}{
		{"symlink through a symlink", []tarEntry{symlink("a", "."), symlink("a/s", "x"), big}, 3, nil, ErrUnsupported},
		{"symlink through a later symlink", []tarEntry{symlink("a/s", "x"), symlink("a", "."), big}, 3, nil, ErrUnsupported},
		{"missing directory", []tarEntry{symlink("a/s", "x"), big}, 2, nil, nil},
		{"two missing directories", []tarEntry{symlink("a/u/s", "x"), big}, 3, nil, nil},
		{"missing directory that others share", []tarEntry{symlink("a/s", "x"), symlink("a/t", "x"), hardlink("a/h", "a/s"), big}, 4, nil, nil},
		{"missing directory of a symlink ending in .", []tarEntry{symlink("a/.", "x"), big}, 2, nil, ErrCorrupt},
		// The directory is there, but has no entry.
		{"directory of a file at the path of a symlink", []tarEntry{regular("a/f", ""), symlink("a", "x"), big}, 4, nil, ErrUnsupported},
		{"directory of a file at the path of two symlinks", []tarEntry{regular("a/f", ""), symlink("a", "x"), symlink("a", "y"), big}, 5, nil, ErrUnsupported},
		{"directory that a fifo replaces", []tarEntry{dir("a/"), symlink("a/s", "x"), fifo("a"), big}, 4, nil, ErrCorrupt},
		{"two directories that a fifo replaces", []tarEntry{dir("a/"), dir("a/u/"), symlink("a/u/s", "x"), fifo("a"), big}, 6, nil, ErrCorrupt},
		// Each of the directories needs an entry, or one entry that replaces both
		// and one that puts the directory with the symlinks back.
		{"directories of files at the paths of two symlinks", []tarEntry{regular("a/f", ""), regular("b/f", ""), symlink("a", "x"), symlink("b", "x"), big}, 8, []tarEntry{dir("a/"), dir("b/")}, ErrUnsupported},
		{"directories of fifos at the paths of two symlinks", []tarEntry{fifo("a/b/p"), fifo("a/c/p"), symlink("a/b", "x"), symlink("a/c", "x"), big}, 9, []tarEntry{fifo("a"), dir("a/")}, ErrUnsupported},
	} {
		for _, compression := range []string{"", "gzip"} {
			for _, more := range [][]tarEntry{nil, {bad}, {dir("a/")}} {
				if n, err := data(compression, c.limit, append(slices.Clone(c.entries), more...)...); !errors.Is(err, ErrLimit) || n > 0 {
					t.Errorf("%s, %q: %v after %d bytes, want %v", c.name, compression, err, n, ErrLimit)
				}
			}
			rest := c.rest
			if rest == nil {
				rest = []tarEntry{dir("a/")}
			}
			if _, err := data(compression, c.limit+1, append(slices.Clone(c.entries), rest...)...); err != nil {
				t.Errorf("%s, %q, with one more entry and the rest: %v", c.name, compression, err)
			}
			if _, err := data(compression, c.limit+1, c.entries...); !errors.Is(err, c.err) {
				t.Errorf("%s, %q, with one more entry: %v, want %v", c.name, compression, err, c.err)
			}
		}
	}

	// Each of these symlinks has 2000 directories of its own. Its name counts as
	// 15 more entries.
	var links []tarEntry
	for i := range 2 {
		links = append(links, longName('L', fmt.Sprintf("%d/", i)+strings.Repeat("a/", 1999)+"s"), symlink("s", "x"))
	}
	for _, compression := range []string{"", "gzip"} {
		for _, c := range []struct {
			limit   int
			entries []tarEntry
			err     error
		}{
			{4031, links, ErrLimit},
			{4031, append(slices.Clone(links), bad), ErrLimit},
			{4032, links, nil},
			{4032, append(slices.Clone(links), bad), ErrCorrupt},
		} {
			if _, err := data(compression, c.limit, c.entries...); !errors.Is(err, c.err) || errors.Is(err, ErrCorrupt) != (c.err == ErrCorrupt) {
				t.Errorf("Data of %d entries for two symlinks, %q, with a limit of %d: %v, want %v", len(c.entries), compression, c.limit, err, c.err)
			}
		}
	}

	// This hard link fails before the symlink needs a directory.
	for _, limit := range []int{2, 3} {
		if _, err := data("", limit, hardlink("a", "missing"), symlink("a/s", "x")); !errors.Is(err, ErrCorrupt) {
			t.Errorf("Data of a link to a missing file with a limit of %d: %v, want %v", limit, err, ErrCorrupt)
		}
	}
}

// TestMaxEntries checks the limits of Options.MaxControlEntries and
// Options.MaxDataEntries, and what counts towards them.
func TestMaxEntries(t *testing.T) {
	// parents returns an archive with a control file and files that have n
	// directories or a few more as their parents, which are missing from
	// it. Each file has 2000 of its own, as a path can't have many more.
	parents := func(n int) []byte {
		entries := []tarEntry{regular("control", controlFile)}
		for i := range (n + 1999) / 2000 {
			name := fmt.Sprintf("%d/", i) + strings.Repeat("a/", 1999) + "f"
			entries = append(entries, longName('L', name), regular("f", ""))
		}
		return tarBytes(entries...)
	}
	long := strings.Repeat("./", 100)
	for _, c := range []struct {
		name string
		tar  []byte
		// n is how many entries the archive counts as.
		n int
	}{
		{"entries", tarBytes(regular("control", controlFile), dir("d/"), regular("d/f", ""), fifo("d/p")), 4},
		{"repeated entries", tarBytes(regular("control", controlFile), dir("d/"), dir("d/"), dir("d/")), 4},
		{"missing directories", tarBytes(regular("control", controlFile), regular("a/b/c/f", ""), regular("a/b/g", "")), 6},
		{"missing directories of a symlink", tarBytes(regular("control", controlFile), symlink("a/b/l", "x")), 4},
		{"directories ending in .", tarBytes(regular("control", controlFile), dir("a/."), dir("b/c/./."), dir("a/.")), 5},
		{"a long name", tarBytes(regular("control", controlFile), longName('L', long+long+"f"), regular("f", "")), 3},
		{"names of an owner and group", tarBytes(regular("control", controlFile), longName('L', long+"f"), tarEntry{name: "f", typ: '0', mode: 0o644, uname: strings.Repeat("u", 31), gname: strings.Repeat("g", 31)}), 3},
		{"a long name and link target", tarBytes(regular("control", controlFile), longName('L', long+"l"), longName('K', long+long), symlink("l", "x")), 4},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			for _, compression := range []string{"", "gzip"} {
				pkg := deb(t, compression, controlTar(), c.tar)
				for _, l := range []struct {
					limit int
					err   error
				}{{c.n, nil}, {c.n - 1, ErrLimit}, {0, nil}, {-1, nil}} {
					p, err := OpenWith(ctx, bytes.NewReader(pkg), int64(len(pkg)), Options{MaxDataEntries: l.limit})
					if err != nil {
						t.Fatal(err)
					}
					if _, err := p.Data(ctx, newMemTemp); !errors.Is(err, l.err) || errors.Is(err, ErrCorrupt) {
						t.Errorf("Data with a limit of %d: %v, want %v", l.limit, err, l.err)
					}
				}
			}
			pkg := deb(t, "", c.tar, dataTar)
			for limit, want := range map[int]error{c.n: nil, c.n - 1: ErrLimit} {
				if _, err := OpenWith(ctx, bytes.NewReader(pkg), int64(len(pkg)), Options{MaxControlEntries: limit}); !errors.Is(err, want) {
					t.Errorf("Open with a limit of %d: %v, want %v", limit, err, want)
				}
			}
		})
	}

	// The directories that a symlink or a hard link to one needs count once, whether
	// they have an entry of their own or not. The control member can't have some of
	// these.
	for _, c := range []struct {
		name    string
		entries []tarEntry
		n       int
	}{
		{"symlink before its directory", []tarEntry{symlink("a/s", "x"), dir("a/")}, 2},
		{"symlink after its directory", []tarEntry{dir("a/"), symlink("a/s", "x")}, 2},
		{"symlink before its directory ending in .", []tarEntry{symlink("a/s", "x"), dir("a/.")}, 2},
		{"symlink without its directory", []tarEntry{symlink("a/s", "x")}, 2},
		{"symlink ending in . before its directory", []tarEntry{symlink("a/.", "x"), dir("a/")}, 2},
		{"symlink through .. of a missing directory", []tarEntry{symlink("a/../s", "x")}, 2},
		{"symlink through .. of the root", []tarEntry{symlink("../../s", "x")}, 1},
		{"symlink before a file in its directory", []tarEntry{symlink("a/s", "x"), regular("a/f", "")}, 3},
		{"symlinks of the same directories", []tarEntry{symlink("a/u/s", "x"), symlink("a/u/t", "x"), symlink("a/v", "x")}, 5},
		{"symlinks of other directories", []tarEntry{symlink("a/u/s", "x"), symlink("b/u/s", "x")}, 6},
		{"symlinks of one path", []tarEntry{symlink("a/s", "x"), symlink("a/s", "y")}, 3},
		{"symlinks of nested directories, then the inner one", []tarEntry{symlink("a/u/s", "x"), symlink("a/s", "x"), dir("a/u/")}, 4},
		{"hard link to a symlink in a missing directory", []tarEntry{symlink("a/s", "x"), hardlink("h", "a/s")}, 3},
		{"directory of a file at the path of a symlink", []tarEntry{regular("a/f", ""), symlink("a", "x"), dir("a/")}, 4},
		{"directory of a file at the path of a symlink, ending in .", []tarEntry{regular("a/f", ""), symlink("a", "x"), dir("a/.")}, 4},
		{"directories at the paths of symlinks that a fifo replaces", []tarEntry{dir("a/b/d/"), dir("a/c/d/"), symlink("a/b", "x"), symlink("a/c", "x"), fifo("a"), dir("a/")}, 9},
		{"directories at the paths of three symlinks that a fifo replaces", []tarEntry{dir("a/b/d/"), dir("a/c/d/"), dir("a/e/d/"), symlink("a/b", "x"), symlink("a/c", "x"), symlink("a/e", "x"), fifo("a"), dir("a/")}, 12},
		{"hard link to a symlink, in a missing directory", []tarEntry{symlink("s", "x"), hardlink("a/h", "s")}, 3},
		{"symlinks of a long target", []tarEntry{longName('K', long+long), symlink("a/s", "x"), symlink("a/t", "x")}, 4},
		// The entry is that of a directory that its own name goes through.
		{"directory of a name that returns to it", []tarEntry{dir("a/../a")}, 1},
		{"directory of a name that returns to it, ending in a slash", []tarEntry{dir("a/../a/")}, 1},
		{"directory of a name that returns to it, ending in .", []tarEntry{dir("a/../a/.")}, 1},
		{"directory of a name that returns to it twice", []tarEntry{dir("a/../a/../a/.")}, 1},
		{"directory of a name that returns to it from another", []tarEntry{dir("a/b/../../a/.")}, 2},
		{"directory of a name that returns to it, in a missing directory", []tarEntry{dir("a/b/../b/")}, 2},
		{"directory of a name that returns to its parent", []tarEntry{dir("a/../a/b/")}, 2},
		{"directory of a name that returns to it, after its entry", []tarEntry{dir("a/"), dir("a/../a/.")}, 2},
		{"symlink before its directory of a name that returns to it", []tarEntry{symlink("a/s", "x"), dir("a/../a/.")}, 2},
		{"directory of a name through .. of a missing one", []tarEntry{dir("a/../b/")}, 2},
		{"file in place of a directory that its name goes through", []tarEntry{regular("a/../a", "")}, 2},
		{"directory in place of a symlink", []tarEntry{symlink("a", "."), symlink("a/s", "x"), dir("a/")}, 3},
		{"directory in place of a later symlink", []tarEntry{symlink("a/s", "x"), symlink("a", "."), dir("a/")}, 3},
		{"directories in place of two symlinks", []tarEntry{symlink("a", "."), symlink("b", "."), symlink("a/s", "x"), symlink("b/y", "x"), dir("a/"), dir("b/")}, 6},
		{"directory in place of a symlink before one in it", []tarEntry{symlink("b", "t"), symlink("b/u/s", "x"), dir("b/"), dir("b/u/")}, 4},
		{"directory in place of a symlink in a missing directory", []tarEntry{symlink("a/b", "x"), symlink("a/b/s", "x"), dir("a/b/")}, 4},
		// The fifo replaces the directories, and what is in them has to be made
		// again.
		{"directory after a fifo that replaced it", []tarEntry{dir("a/"), symlink("a/s", "x"), fifo("a"), dir("a/")}, 4},
		{"directories after a fifo that replaced them", []tarEntry{dir("a/"), dir("a/u/"), symlink("a/u/s", "x"), fifo("a"), dir("a/")}, 6},
		{"directories of no symlink after a fifo that replaced them", []tarEntry{dir("a/"), dir("a/u/"), symlink("a/s", "x"), fifo("a"), dir("a/")}, 5},
		{"symlink after a fifo that replaced its directory", []tarEntry{dir("a/"), dir("a/u/"), fifo("a"), symlink("a/u/s", "x"), dir("a/")}, 6},
		{"directory in place of a symlink in one that was replaced", []tarEntry{dir("a/"), symlink("a/b", "x"), symlink("a/b/s", "x"), fifo("a"), dir("a/"), dir("a/b/")}, 6},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx := context.Background()
			for _, compression := range []string{"", "gzip"} {
				pkg := deb(t, compression, controlTar(), tarBytes(c.entries...))
				for limit, want := range map[int]error{c.n: nil, c.n - 1: ErrLimit} {
					if limit == 0 {
						continue
					}
					p, err := OpenWith(ctx, bytes.NewReader(pkg), int64(len(pkg)), Options{MaxDataEntries: limit})
					if err != nil {
						t.Fatal(err)
					}
					if _, err := p.Data(ctx, newMemTemp); !errors.Is(err, want) {
						t.Errorf("Data of a member with the compression %q and a limit of %d: %v, want %v", compression, limit, err, want)
					}
				}
			}
		})
	}

	// The default is lower for the control member than for the data member.
	many := parents(defaultMaxControlEntries)
	pkg := deb(t, "gzip", many, dataTar)
	if _, err := open(pkg); !errors.Is(err, ErrLimit) {
		t.Errorf("Open with the default limit: %v", err)
	}
	// A limit for one member leaves that of the other one as it is.
	ctx := context.Background()
	for _, limit := range []int{-1, defaultMaxDataEntries} {
		if _, err := OpenWith(ctx, bytes.NewReader(pkg), int64(len(pkg)), Options{MaxDataEntries: limit}); !errors.Is(err, ErrLimit) {
			t.Errorf("Open with a limit of %d for the data member: %v", limit, err)
		}
	}
	p, err := OpenWith(ctx, bytes.NewReader(pkg), int64(len(pkg)), Options{MaxControlEntries: -1, MaxDataEntries: 1})
	if err != nil {
		t.Fatalf("Open without a limit for the control member: %v", err)
	}
	if _, err := p.Data(ctx, newMemTemp); !errors.Is(err, ErrLimit) {
		t.Errorf("Data with a limit of 1: %v", err)
	}
	// DataTar and NewReader keep no entries, and read them all.
	rc, err := p.DataTar(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	entries := 0
	for tr := NewReader(rc); ; entries++ {
		if _, err = tr.Next(); err != nil {
			break
		}
	}
	if hs, _, _ := readTar(dataTar); err != io.EOF || entries != len(hs) || len(hs) < 2 {
		t.Errorf("DataTar with a limit of 1 has %d entries and ends with %v, want %d", entries, err, len(hs))
	}

	if _, err := dataFS(t, "gzip", many); err != nil {
		t.Errorf("Data with the default limit: %v", err)
	}

	// Data stops at its default limit, whatever that of the control member is.
	pkg = deb(t, "gzip", controlTar(), parents(defaultMaxDataEntries))
	if p, err = OpenWith(ctx, bytes.NewReader(pkg), int64(len(pkg)), Options{MaxControlEntries: -1}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Data(ctx, newMemTemp); !errors.Is(err, ErrLimit) {
		t.Errorf("Data past the default limit: %v", err)
	}
}

// TestControlCompression checks that a control member is read with each
// compression, and fails when it is damaged.
func TestControlCompression(t *testing.T) {
	for _, c := range []string{"", "gzip", "xz", "zstd"} {
		ctrl := compress(t, c, controlTar())
		pkg := arBytes(binaryMember, arMember{name: "control.tar" + extensions[c], data: ctrl}, dataMem)
		p := mustOpen(t, pkg)
		if b, err := io.ReadAll(p.ControlTar()); err != nil || !bytes.Equal(b, controlTar()) {
			t.Errorf("%q: control.tar differs: %v", c, err)
		}
		if c == "" {
			continue
		}
		pkg = arBytes(binaryMember, arMember{name: "control.tar" + extensions[c], data: ctrl[:len(ctrl)-10]}, dataMem)
		if _, err := open(pkg); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%q cut short: %v", c, err)
		}
	}
}

// TestControlEmpty checks that a control member without any data is refused, and
// that an archive without entries isn't. Where dpkg-deb is installed, it checks
// that dpkg-deb does the same.
func TestControlEmpty(t *testing.T) {
	haveDpkg := testtools.Have(t, "dpkg-deb")
	for _, c := range []string{"gzip", "xz", "zstd"} {
		for _, size := range []int{0, blockSize} {
			pkg := arBytes(binaryMember, arMember{name: "control.tar" + extensions[c], data: compress(t, c, make([]byte, size))}, dataMem)
			_, err := open(pkg)
			if size == 0 && !errors.Is(err, ErrCorrupt) || size > 0 && err != nil {
				t.Errorf("Open of a %s member of %d bytes: %v", c, size, err)
			}
			if !haveDpkg {
				continue
			}
			debFile := filepath.Join(t.TempDir(), "p.deb")
			if err := os.WriteFile(debFile, pkg, 0o644); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command("dpkg-deb", "-e", debFile, filepath.Join(t.TempDir(), "DEBIAN")).CombinedOutput(); (err != nil) != (size == 0) {
				t.Errorf("dpkg-deb -e of a %s member of %d bytes: %v: %s", c, size, err, out)
			}
		}
	}
}

// TestXZFilters checks that xz data whose blocks use filters before LZMA2,
// which the xz tool writes and dpkg reads, returns ErrUnsupported. Where
// dpkg-deb is installed, it checks that dpkg-deb reads them.
func TestXZFilters(t *testing.T) {
	testtools.Need(t, "xz")
	haveDpkg := testtools.Have(t, "dpkg-deb")
	tb := tarBytes(dir("./"), regular("./a", strings.Repeat("a", 3000)))
	for _, args := range [][]string{{"--x86", "--lzma2"}, {"--delta=dist=4", "--lzma2"}, {"--arm64", "--lzma2"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			cmd := exec.Command("xz", append([]string{"-c"}, args...)...)
			cmd.Stdin = bytes.NewReader(tb)
			member, err := cmd.Output()
			if err != nil {
				t.Fatal(err)
			}
			pkg := arBytes(binaryMember, ctrlMember, arMember{name: "data.tar.xz", data: member})
			_, err = mustOpen(t, pkg).Data(context.Background(), newMemTemp)
			if !errors.Is(err, ErrUnsupported) || !errors.Is(err, errors.ErrUnsupported) {
				t.Errorf("Data: %v, want ErrUnsupported", err)
			}
			ctrl := arBytes(binaryMember, arMember{name: "control.tar.xz", data: member}, dataMem)
			if _, err := open(ctrl); !errors.Is(err, ErrUnsupported) {
				t.Errorf("Open of a control member: %v, want ErrUnsupported", err)
			}
			if !haveDpkg {
				return
			}
			deb := filepath.Join(t.TempDir(), "p.deb")
			if err := os.WriteFile(deb, pkg, 0o644); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command("dpkg-deb", "--fsys-tarfile", deb).Output(); err != nil || !bytes.Equal(out, tb) {
				t.Errorf("dpkg-deb --fsys-tarfile: %v", err)
			}
		})
	}
}
