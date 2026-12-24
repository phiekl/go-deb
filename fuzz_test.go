// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package deb

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The inputs are kept small, as compressed data may expand a lot.
const maxFuzzSize = 1 << 14

// maxFuzzData is the most decompressed data that a fuzz test goes on to
// check further.
const maxFuzzData = 16 << 20

// fuzzOptions limit the memory that a fuzzed package may take.
var fuzzOptions = Options{MaxWindow: 8 << 20, MaxControlSize: 1 << 20}

// fuzzTar returns an archive with entries of each type, long names,
// replaced entries and hard links.
func fuzzTar() []byte {
	return tarBytes(
		dir("./"),
		dir("./usr/"),
		regular("./usr/f", "data of a file\n"),
		hardlink("./usr/h", "./usr/f"),
		symlink("./usr/s", "f"),
		symlink("./usr/abs", "/usr/f"),
		device("./usr/c", TypeChar, 1, 3),
		fifo("./usr/p"),
		longName('L', "./usr/"+strings.Repeat("l", 120)),
		regular("./x", "long\n"),
		regular("./usr/f", "replaced\n"),
		regular("./implicit/f", "f"),
		tarEntry{name: "f", typ: '0', mode: 0o644, format: "ustar", prefix: "./usr", data: "ustar"},
	)
}

// fuzzSeeds returns packages in each compression, and packages that
// dpkg-deb builds where it is installed.
func fuzzSeeds(f *testing.F) [][]byte {
	var seeds [][]byte
	for _, c := range []string{"", "gzip", "xz", "zstd"} {
		seeds = append(seeds, deb(f, c, controlTar(), fuzzTar()))
	}
	seeds = append(seeds, arBytes(binaryMember, arMember{name: "_x", data: []byte("x")}, ctrlMember, dataMem, dataMem))
	// Members of several streams, with padding and a skippable frame.
	tb := fuzzTar()
	xz1, xz2 := compress(f, "xz", tb[:1000]), compress(f, "xz", tb[1000:])
	zst1, zst2 := compress(f, "zstd", tb[:1000]), compress(f, "zstd", tb[1000:])
	seeds = append(seeds,
		arBytes(binaryMember, ctrlMember, arMember{name: "data.tar.xz", data: slices.Concat(xz1, make([]byte, 4), xz2)}),
		arBytes(binaryMember, ctrlMember, arMember{name: "data.tar.zst", data: slices.Concat(zst1, []byte("\x50\x2a\x4d\x18\x01\x00\x00\x00x"), zst2)}))
	// A zstd frame that ends within its header, in the dictionary ID.
	seeds = append(seeds, arBytes(binaryMember, arMember{name: "control.tar.zst", data: []byte("\x28\xb5\x2f\xfd\x22\x00")}, dataMem))
	if _, err := exec.LookPath("dpkg-deb"); err == nil {
		src := f.TempDir()
		writeTree(f, src, map[string]string{
			"DEBIAN/control":      controlFile,
			"DEBIAN/postinst|755": "#!/bin/sh\n",
			"usr/bin/x|755":       "x\n",
			"usr/lib/l":           "->../bin/x",
			"usr/lib/h":           "=>usr/bin/x",
		})
		for _, c := range dpkgCompressions {
			seeds = append(seeds, buildDeb(f, src, c.flag))
		}
	}
	return seeds
}

// expectedErr reports whether err is one that reading a package from
// memory may return.
func expectedErr(err error) bool {
	return errors.Is(err, ErrNotDeb) || errors.Is(err, ErrCorrupt) ||
		errors.Is(err, ErrUnsupported) || errors.Is(err, ErrLimit)
}

// FuzzOpen checks that any package opens or fails with one of the
// package's errors, without a panic. For a package that opens, it checks
// that the listings and reads of its FSs agree with each other and with
// its Readers.
func FuzzOpen(f *testing.F) {
	for _, s := range fuzzSeeds(f) {
		f.Add(s)
	}
	for _, c := range unusableControls {
		f.Add(deb(f, "", tarBytes(c.entries...), dataTar))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > maxFuzzSize {
			return
		}
		ctx := context.Background()
		p, err := OpenWith(ctx, bytes.NewReader(b), int64(len(b)), fuzzOptions)
		if err != nil {
			if !expectedErr(err) {
				t.Fatalf("Open: %v", err)
			}
			return
		}
		checkFS(t, p.Control(), NewControlReader(p.ControlTar()))
		if _, err := p.ControlFields(); err != nil && !expectedErr(err) {
			t.Errorf("ControlFields: %v", err)
		}

		// The stream is decompressed, unless it is too large.
		rc, err := p.DataTar(ctx)
		if err != nil {
			if !expectedErr(err) {
				t.Fatalf("DataTar: %v", err)
			}
			return
		}
		stream, err := io.ReadAll(io.LimitReader(rc, maxFuzzData+1))
		_ = rc.Close()
		if len(stream) > maxFuzzData {
			return
		}
		if err != nil && !expectedErr(err) {
			t.Fatalf("DataTar: %v", err)
		}
		fsys, dataErr := p.Data(ctx, newMemTemp)
		if (dataErr == nil) != (err == nil) && err != nil {
			t.Fatalf("Data: %v, but DataTar: %v", dataErr, err)
		}
		if dataErr != nil {
			if !expectedErr(dataErr) {
				t.Fatalf("Data: %v", dataErr)
			}
			return
		}
		checkFS(t, fsys, NewReader(bytes.NewReader(stream)))

		// A Reader of a second stream reads the same entries.
		got, gotData, err := readTar(stream)
		if err != nil {
			t.Fatalf("Reader of DataTar: %v", err)
		}
		rc2, err := p.DataTar(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer rc2.Close()
		tr2 := NewReader(rc2)
		for i := 0; ; i++ {
			h, err := tr2.Next()
			if err == io.EOF {
				if i != len(got) {
					t.Fatalf("%d entries, and %d of DataTar", i, len(got))
				}
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			d, err := io.ReadAll(tr2)
			if err != nil {
				t.Fatal(err)
			}
			if i >= len(got) || *h != *got[i] || string(d) != gotData[i] {
				t.Fatalf("entry %d differs of DataTar", i)
			}
		}
	})
}

// readAll reads the entries of tr and their data, and returns the error that it
// ends with, if any.
func readAll(tr *Reader) error {
	for {
		if _, err := tr.Next(); err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
		if _, err := io.Copy(io.Discard, tr); err != nil {
			return err
		}
	}
}

// FuzzTar checks that any archive reads with a Reader, or fails with one
// of the package's errors, without a panic. For an archive that reads, it
// checks that its FS agrees with the Reader. It does so with the rules of each
// member.
func FuzzTar(f *testing.F) {
	f.Add(fuzzTar())
	f.Add(controlTar())
	for _, c := range tarCases {
		if len(c.b) <= maxFuzzSize {
			f.Add(c.b)
		}
	}
	for _, c := range unpackCases {
		f.Add(tarBytes(c.entries...))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > maxFuzzSize {
			return
		}
		// Each member has rules of its own, and either can fail.
		for _, gnuTar := range []bool{false, true} {
			newReader := func() *Reader {
				if gnuTar {
					return NewControlReader(bytes.NewReader(b))
				}
				return NewReader(bytes.NewReader(b))
			}
			err := readAll(newReader())
			fsys, fsErr := buildFS(context.Background(), newReader(), bytes.NewReader(b), 0, rules{gnuTar: gnuTar, limit: defaultMaxDataEntries})
			switch {
			case err != nil && !expectedErr(err):
				t.Fatalf("read, with GNU tar's rules %v: %v", gnuTar, err)
			case err != nil && fsErr == nil:
				t.Fatalf("FS reads an archive that the Reader fails on, with GNU tar's rules %v: %v", gnuTar, err)
			case err != nil:
			case fsErr == nil:
				checkFS(t, fsys, newReader())
			case !errors.Is(fsErr, ErrCorrupt) && !errors.Is(fsErr, ErrUnsupported):
				t.Fatalf("FS, with GNU tar's rules %v: %v", gnuTar, fsErr)
			}
		}
	})
}

// FuzzStanza checks that any control file parses or fails with one of the
// package's errors, without a panic, and that its fields are found by
// name.
func FuzzStanza(f *testing.F) {
	for _, c := range controlCases {
		f.Add([]byte(c.text))
	}
	f.Add([]byte(controlFile))
	f.Add([]byte(controlFile + "Recommended: " + strings.Repeat("\U000e0001", 100) + "\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := ParseStanza(b)
		if err != nil {
			if !expectedErr(err) {
				t.Fatalf("ParseStanza: %v", err)
			}
			return
		}
		if len(p.Fields) == 0 {
			t.Fatal("no fields")
		}
		for _, fl := range p.Fields {
			upper := []byte(fl.Name)
			for i, c := range upper {
				if c >= 'a' && c <= 'z' {
					upper[i] = c - 'a' + 'A'
				}
			}
			if v, ok := p.Get(string(upper)); !ok || v != fl.Value {
				t.Errorf("Get(%q) = %q, %v", fl.Name, v, ok)
			}
			if strings.ContainsAny(fl.Name, " \t\n:\x00") || strings.Contains(fl.Value, "\x00") {
				t.Errorf("field %q: %q", fl.Name, fl.Value)
			}
		}
		for _, w := range p.Warnings() {
			// Only a missing Architecture has a warning without a field.
			if _, ok := p.Get(w.Field); !ok && w.Field != "Architecture" || w.Path != "" {
				t.Errorf("warning %#v", w)
			}
			checkMessage(t, w)
		}
	})
}

// maxMessage is more than the longest message of a warning has, in bytes. A
// message quotes at most 100 characters of one value, each of which takes at
// most 10 bytes once it is escaped, and has less than 198 bytes of its own.
const maxMessage = 1200

// checkMessage checks that the warning has a kind and a message without
// characters that a terminal takes for something else.
func checkMessage(t *testing.T, w Warning) {
	t.Helper()
	if w.Kind != DpkgFails && w.Kind != DpkgDiffers || w.Message == "" || len(w.Message) > maxMessage || strings.ContainsFunc(w.Message, func(r rune) bool { return !strconv.IsPrint(r) }) {
		t.Errorf("warning %#v", w)
	}
}

// checkFS checks that the FS reads as it lists, by path and by each way
// of reading a file. It also checks that the FS agrees with the entries
// that tr reads. Each entry of the FS must come from an entry that tr
// reads at its path. A regular file must have the name and data of the last
// regular file there. The warnings must be well formed.
func checkFS(t *testing.T, fsys *FS, tr *Reader) {
	t.Helper()
	type entry struct {
		names map[string]bool
		last  *Header
		data  string
	}
	entries := map[string]*entry{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("Next: %v", err)
		}
		d, err := io.ReadAll(tr)
		if err != nil {
			t.Fatalf("Read: %v", err)
		}
		e := entries[h.Path]
		if e == nil {
			e = &entry{names: map[string]bool{}}
			entries[h.Path] = e
		}
		e.names[h.Name] = true
		if h.Typeflag == TypeReg {
			e.last, e.data = h, string(d)
		}
	}

	left := 500
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if left--; left < 0 {
			return fs.SkipAll
		}
		if err != nil {
			// Names that aren't valid UTF-8 can't be walked into.
			if !fs.ValidPath(p) {
				return nil
			}
			return err
		}
		info, err := fsys.Lstat(p)
		if err != nil {
			if !fs.ValidPath(p) {
				return fs.SkipDir
			}
			return err
		}
		if info.Mode().Type() != d.Type() || info.Name() != baseName(p) {
			t.Errorf("%s: Lstat %v %q, listed %v", p, info.Mode(), info.Name(), d.Type())
		}
		st := info.Sys().(*Stat)
		e := entries[p]
		switch {
		case st.Implicit:
			if st.Name != "" || !info.IsDir() {
				t.Errorf("%s: implicit, of name %q, mode %v", p, st.Name, info.Mode())
			}
		case e == nil || !e.names[st.Name]:
			t.Errorf("%s: of name %q, of no entry there", p, st.Name)
		}
		if info.IsDir() {
			ents, err := fsys.ReadDir(p)
			if err != nil {
				return err
			}
			if !slices.IsSortedFunc(ents, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) }) {
				t.Errorf("%s: not sorted", p)
			}
			return nil
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		b, err := fsys.ReadFile(p)
		if err != nil {
			return err
		}
		if int64(len(b)) != info.Size() {
			t.Errorf("%s: %d bytes, of a size of %d", p, len(b), info.Size())
		}
		if st.Linkname == "" && e != nil && e.last != nil && (e.last.Name != st.Name || e.data != string(b)) {
			t.Errorf("%s: data of %q, of the last entry %q", p, st.Name, e.last.Name)
		}
		f, err := fsys.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		rb, err := io.ReadAll(f)
		if err != nil || !bytes.Equal(rb, b) {
			t.Errorf("%s: Read differs: %v", p, err)
		}
		for off := int64(0); off < int64(len(b)); off += 333 {
			chunk := make([]byte, 100)
			n, err := f.(io.ReaderAt).ReadAt(chunk, off)
			if (err != nil && err != io.EOF) || !bytes.Equal(chunk[:n], b[off:min(off+100, int64(len(b)))]) {
				t.Errorf("%s: ReadAt %d differs: %v", p, off, err)
			}
		}
		return nil
	})
	if err != nil {
		t.Errorf("walk: %v", err)
	}

	list, cut := fsys.Warnings()
	if len(list) > 2*maxWarnings+2 || cut && len(list) < maxWarnings {
		t.Errorf("%d warnings, cut %v", len(list), cut)
	}
	for _, w := range list {
		if w.Path != "" && w.Path != cleanPath(w.Path) || w.Field != "" {
			t.Errorf("warning %#v", w)
		}
		checkMessage(t, w)
	}
}

// baseName returns the last element of p, as the FileInfo of p names it.
func baseName(p string) string {
	if p == "." {
		return "."
	}
	return filepath.Base(p)
}
