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
	"math"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"
)

// sampleFS returns the FS of a data.tar with entries of each type, owners
// other than root, symlinks of each kind and a directory that is missing
// from the archive. When broken is set, it also has symlinks that lead
// nowhere.
func sampleFS(t *testing.T, broken bool) *FS {
	t.Helper()
	owned := func(e tarEntry) tarEntry {
		e.uid, e.gid, e.uname, e.gname, e.mtime = 1000, 100, "user", "users", 1234567890
		return e
	}
	root := owned(dir("./"))
	root.mode = 0o700
	var brokenLinks []tarEntry
	if broken {
		brokenLinks = []tarEntry{
			symlink("./usr/lib/dangling", "missing"),
			symlink("./usr/lib/loop1", "loop2"),
			symlink("./usr/lib/loop2", "loop1"),
			symlink("./usr/lib/self", "self"),
		}
	}
	fsys, err := dataFS(t, "zstd", tarBytes(append([]tarEntry{
		root,
		dir("./etc/"),
		owned(regular("./etc/conf", "conf\n")),
		dir("./usr/"),
		dir("./usr/lib/"),
		regular("./usr/lib/data", strings.Repeat("0123456789", 100)),
		hardlink("./usr/lib/hard", "./usr/lib/data"),
		symlink("./usr/lib/rel", "data"),
		symlink("./usr/lib/abs", "/usr/lib/data"),
		symlink("./usr/lib/up", "../../etc/conf"),
		symlink("./usr/lib/above", "../../../../etc"),
		symlink("./usr/lib/dir", "/etc"),
		symlink("./usr/lib/root", "/"),
		symlink("./usr/lib/chain", "rel"),
		device("./dev/null", TypeChar, 1, 3),
		device("./dev/sda", TypeBlock, 8, 0),
		fifo("./dev/fifo"),
		regular("./implicit/a/b", "deep"),
	}, brokenLinks...)...))
	if err != nil {
		t.Fatal(err)
	}
	return fsys
}

func TestFSSymlinks(t *testing.T) {
	fsys := sampleFS(t, true)
	for _, c := range []struct {
		name string
		data string
		err  error
	}{
		{"usr/lib/rel", strings.Repeat("0123456789", 100), nil},
		{"usr/lib/abs", strings.Repeat("0123456789", 100), nil},
		{"usr/lib/up", "conf\n", nil},
		{"usr/lib/above/conf", "conf\n", nil},
		{"usr/lib/dir/conf", "conf\n", nil},
		{"usr/lib/root/etc/conf", "conf\n", nil},
		{"usr/lib/chain", strings.Repeat("0123456789", 100), nil},
		{"usr/lib/dangling", "", fs.ErrNotExist},
		{"usr/lib/loop1", "", ErrLoop},
		{"usr/lib/self", "", ErrLoop},
		{"usr/lib/data/x", "", errNotDir},
		{"etc/missing", "", fs.ErrNotExist},
		{"/etc/conf", "", fs.ErrInvalid},
		{"usr/../etc/conf", "", fs.ErrInvalid},
		{"", "", fs.ErrInvalid},
	} {
		b, err := fsys.ReadFile(c.name)
		if c.err != nil {
			if !errors.Is(err, c.err) {
				t.Errorf("ReadFile %q: %v, want %v", c.name, err, c.err)
			}
			continue
		}
		if err != nil || string(b) != c.data {
			t.Errorf("ReadFile %q = %q, %v", c.name, b, err)
		}
	}

	if target, err := fsys.ReadLink("usr/lib/abs"); err != nil || target != "/usr/lib/data" {
		t.Errorf("ReadLink = %q, %v", target, err)
	}
	if _, err := fsys.ReadLink("usr/lib/data"); !errors.Is(err, fs.ErrInvalid) {
		t.Errorf("ReadLink of a file: %v", err)
	}
	// ReadLink follows a symlink to a directory on the way, but not the
	// symlink at the end.
	if target, err := fsys.ReadLink("usr/lib/root/usr/lib/rel"); err != nil || target != "data" {
		t.Errorf("ReadLink through a symlink = %q, %v", target, err)
	}
	info, err := fsys.Lstat("usr/lib/dangling")
	if err != nil || info.Mode()&fs.ModeSymlink == 0 || info.Size() != int64(len("missing")) {
		t.Errorf("Lstat of a symlink: %v, %v", info, err)
	}
	if info, err := fsys.Stat("usr/lib/dir"); err != nil || !info.IsDir() || info.Name() != "dir" {
		t.Errorf("Stat of a symlink to a directory: %v, %v", info, err)
	}
	if ents, err := fsys.ReadDir("usr/lib/dir"); err != nil || len(ents) != 1 || ents[0].Name() != "conf" {
		t.Errorf("ReadDir of a symlink: %v, %v", ents, err)
	}
}

func TestFSStat(t *testing.T) {
	fsys := sampleFS(t, false)
	for _, c := range []struct {
		name string
		want Stat
	}{
		{".", Stat{Mode: fs.ModeDir | 0o700, UnixMode: sIFDIR | 0o700, Nlink: 6, Ino: 1, UID: 1000, GID: 100, Uname: "user", Gname: "users", Mtime: time.Unix(1234567890, 0), Name: "./"}},
		{"etc/conf", Stat{Mode: 0o644, UnixMode: sIFREG | 0o644, Nlink: 1, Ino: 9, UID: 1000, GID: 100, Uname: "user", Gname: "users", Size: 5, Mtime: time.Unix(1234567890, 0), Name: "./etc/conf"}},
		{"usr/lib/hard", Stat{Mode: 0o644, UnixMode: sIFREG | 0o644, Nlink: 2, Ino: 16, Size: 1000, Mtime: time.Unix(0, 0), Name: "./usr/lib/hard", Linkname: "./usr/lib/data"}},
		{"usr/lib/rel", Stat{Mode: fs.ModeSymlink | 0o777, UnixMode: sIFLNK | 0o777, Nlink: 1, Ino: 18, Size: 4, Mtime: time.Unix(0, 0), Name: "./usr/lib/rel", Linkname: "data"}},
		{"dev/null", Stat{Mode: fs.ModeDevice | fs.ModeCharDevice | 0o600, UnixMode: sIFCHR | 0o600, Nlink: 1, Ino: 7, Major: 1, Minor: 3, Mtime: time.Unix(0, 0), Name: "./dev/null"}},
		{"dev/sda", Stat{Mode: fs.ModeDevice | 0o600, UnixMode: sIFBLK | 0o600, Nlink: 1, Ino: 8, Major: 8, Mtime: time.Unix(0, 0), Name: "./dev/sda"}},
		{"dev/fifo", Stat{Mode: fs.ModeNamedPipe | 0o644, UnixMode: sIFIFO | 0o644, Nlink: 1, Ino: 6, Mtime: time.Unix(0, 0), Name: "./dev/fifo"}},
		{"dev", Stat{Mode: fs.ModeDir | 0o755, UnixMode: sIFDIR | 0o755, Nlink: 2, Ino: 2, Mtime: time.Unix(0, 0), Implicit: true}},
		{"implicit/a", Stat{Mode: fs.ModeDir | 0o755, UnixMode: sIFDIR | 0o755, Nlink: 2, Ino: 10, Mtime: time.Unix(0, 0), Implicit: true}},
	} {
		info, err := fsys.Lstat(c.name)
		if err != nil {
			t.Errorf("Lstat %s: %v", c.name, err)
			continue
		}
		if st := info.Sys().(*Stat); *st != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, *st, c.want)
		}
		if info.Mode() != c.want.Mode || info.Size() != c.want.Size || !info.ModTime().Equal(c.want.Mtime) {
			t.Errorf("%s: %v %d %v", c.name, info.Mode(), info.Size(), info.ModTime())
		}
	}
	if err := fstest.TestFS(fsys, "etc/conf", "usr/lib/data", "usr/lib/hard", "dev/null", "implicit/a/b"); err != nil {
		t.Error(err)
	}
}

// TestFSHardLinkAttrs checks that a hard link sets the attributes of the
// file it links to, as dpkg -i does.
func TestFSHardLinkAttrs(t *testing.T) {
	fsys, err := dataFS(t, "", tarBytes(
		dir("./"),
		regular("./a", "data"),
		tarEntry{name: "./b", typ: TypeLink, linkname: "./a", mode: 0o4750, uid: 5, uname: "five", mtime: 99},
	))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a", "b"} {
		info, err := fsys.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		st := info.Sys().(*Stat)
		if st.UnixMode != sIFREG|0o4750 || st.UID != 5 || st.Uname != "five" || st.Mtime.Unix() != 99 || st.Size != 4 {
			t.Errorf("%s: %+v", name, st)
		}
	}
}

func TestFSFile(t *testing.T) {
	fsys := sampleFS(t, true)
	f, err := fsys.Open("usr/lib/data")
	if err != nil {
		t.Fatal(err)
	}
	r := f.(interface {
		io.ReaderAt
		io.ReadSeeker
	})
	p := make([]byte, 10)
	if n, err := r.ReadAt(p, 995); n != 5 || err != io.EOF || string(p[:5]) != "56789" {
		t.Errorf("ReadAt at the end: %d, %v, %q", n, err, p[:n])
	}
	if n, err := r.ReadAt(p, 1000); n != 0 || err != io.EOF {
		t.Errorf("ReadAt past the end: %d, %v", n, err)
	}
	if _, err := r.ReadAt(p, -1); err == nil {
		t.Error("ReadAt at -1: no error")
	}
	if off, err := r.Seek(-3, io.SeekEnd); off != 997 || err != nil {
		t.Errorf("Seek: %d, %v", off, err)
	}
	if b, err := io.ReadAll(r); string(b) != "789" || err != nil {
		t.Errorf("Read: %q, %v", b, err)
	}
	if off, err := r.Seek(-10, io.SeekCurrent); off != 990 || err != nil {
		t.Errorf("Seek: %d, %v", off, err)
	}
	if _, err := r.Seek(-1, io.SeekStart); err == nil {
		t.Error("Seek to -1: no error")
	}
	if err := f.Close(); err != nil {
		t.Error(err)
	}
	d, err := fsys.Open("usr/lib")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Read(p); err == nil {
		t.Error("Read of a directory: no error")
	}
	var names []string
	for {
		ents, err := d.(fs.ReadDirFile).ReadDir(5)
		for _, e := range ents {
			names = append(names, e.Name())
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	want := "above abs chain dangling data dir hard loop1 loop2 rel root self up"
	if got := strings.Join(names, " "); got != want {
		t.Errorf("ReadDir: %s, want %s", got, want)
	}

	dev, err := fsys.Open("dev/null")
	if err != nil {
		t.Fatal(err)
	}
	if n, err := dev.Read(p); n != 0 || err != io.EOF {
		t.Errorf("Read of a device: %d, %v", n, err)
	}
	if _, err := fsys.ReadDir("usr/lib/data"); err == nil {
		t.Error("ReadDir of a file: no error")
	}
	if _, err := fsys.ReadFile("usr"); err == nil {
		t.Error("ReadFile of a directory: no error")
	}
}

// TestFSClosed checks that each method of a closed file returns an error
// that wraps fs.ErrClosed, as those of an *os.File do.
func TestFSClosed(t *testing.T) {
	fsys := sampleFS(t, false)
	for _, name := range []string{"usr/lib/data", "usr/lib"} {
		f, err := fsys.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		p := make([]byte, 1)
		_, statErr := f.Stat()
		_, readErr := f.Read(p)
		_, readAtErr := f.(io.ReaderAt).ReadAt(p, 0)
		_, seekErr := f.(io.Seeker).Seek(0, io.SeekStart)
		_, readDirErr := f.(fs.ReadDirFile).ReadDir(-1)
		for _, c := range []struct {
			method, op string
			err        error
		}{
			{"Stat", "stat", statErr},
			{"Read", "read", readErr},
			{"ReadAt", "read", readAtErr},
			{"Seek", "seek", seekErr},
			{"ReadDir", "readdir", readDirErr},
			{"Close", "close", f.Close()},
		} {
			var pe *fs.PathError
			if !errors.As(c.err, &pe) || !errors.Is(c.err, fs.ErrClosed) || pe.Op != c.op || pe.Path != path.Base(name) {
				t.Errorf("%s of the closed %s: %v", c.method, name, c.err)
			}
		}
	}
}

// TestReadFileTooLarge reads a file whose size doesn't fit an int, which
// only a system with an int of 32 bits can have.
func TestReadFileTooLarge(t *testing.T) {
	if math.MaxInt > math.MaxInt32 {
		t.Skip("an int has more than 32 bits")
	}
	fsys := sampleFS(t, false)
	d, err := fsys.lookup("open", "usr/lib/data", true)
	if err != nil {
		t.Fatal(err)
	}
	d.n.size = 1 << 31
	var pe *fs.PathError
	if b, err := fsys.ReadFile("usr/lib/data"); !errors.As(err, &pe) || !errors.Is(err, errTooLarge) {
		t.Errorf("ReadFile: %d bytes, %v", len(b), err)
	}
}

// TestFSConcurrent reads a file from several goroutines, for the race
// detector to check.
func TestFSConcurrent(t *testing.T) {
	fsys := sampleFS(t, false)
	f, err := fsys.Open("usr/lib/data")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			p := make([]byte, 10)
			for off := int64(i); off < 990; off += 10 {
				if _, err := f.(io.ReaderAt).ReadAt(p, off); err != nil {
					t.Error(err)
					return
				}
				if _, err := f.Read(p[:1]); err != nil && err != io.EOF {
					t.Error(err)
					return
				}
				if _, err := fsys.ReadFile("usr/lib/rel"); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
}

// TestFSNonUTF8 checks a name that isn't valid UTF-8. It is listed and
// opens with DirEntry.Open, but no path can name it. Header.Path has it as it is.
func TestFSNonUTF8(t *testing.T) {
	b := tarBytes(dir("./"), dir("./d\xff/"), regular("./d\xff/f", "data"))
	fsys, err := dataFS(t, "", b)
	if err != nil {
		t.Fatal(err)
	}
	if hs, _, err := readTar(b); err != nil || len(hs) != 3 || hs[2].Path != "d\xff/f" {
		t.Errorf("headers: %v, %v", hs, err)
	}
	ents, err := fsys.ReadDir(".")
	if err != nil || len(ents) != 1 || ents[0].Name() != "d\xff" || !ents[0].IsDir() {
		t.Fatalf("ReadDir: %v, %v", ents, err)
	}
	if _, err := fsys.Open("d\xff/f"); !errors.Is(err, fs.ErrInvalid) {
		t.Errorf("Open: %v", err)
	}
	d, err := ents[0].(*DirEntry).Open()
	if err != nil {
		t.Fatal(err)
	}
	sub, err := d.(fs.ReadDirFile).ReadDir(-1)
	if err != nil || len(sub) != 1 {
		t.Fatalf("ReadDir: %v, %v", sub, err)
	}
	f, err := sub[0].(*DirEntry).Open()
	if err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(f); string(b) != "data" || err != nil {
		t.Errorf("Read: %q, %v", b, err)
	}
}

// TestDataTemp checks that the Temp holds the archive up to its end, and
// not what follows it. It also checks that Data fails without a Temp when it
// needs one.
func TestDataTemp(t *testing.T) {
	tb := tarRaw(dir("./"), regular("./f", "data"))
	member := append(append(tb, make([]byte, 2*blockSize)...), strings.Repeat("junk", 1000)...)
	p := mustOpen(t, arBytes(binaryMember, ctrlMember, arMember{name: "data.tar.gz", data: compress(t, "gzip", member)}))
	temp := &memTemp{}
	fsys, err := p.Data(context.Background(), func() (Temp, error) { return temp, nil })
	if err != nil {
		t.Fatal(err)
	}
	if len(temp.b) != len(tb)+blockSize {
		t.Errorf("temporary of %d bytes, want %d", len(temp.b), len(tb)+blockSize)
	}
	if b, err := fsys.ReadFile("f"); string(b) != "data" || err != nil {
		t.Errorf("ReadFile: %q, %v", b, err)
	}

	errTemp := errors.New("no temporary")
	if _, err := p.Data(context.Background(), func() (Temp, error) { return nil, errTemp }); !errors.Is(err, errTemp) {
		t.Errorf("Data: %v", err)
	}
	// The data is only decompressed when there is a place for it.
	for name, newTemp := range map[string]func() (Temp, error){"nil newTemp": nil, "nil Temp": func() (Temp, error) { return nil, nil }} {
		if fsys, err := p.Data(context.Background(), newTemp); err == nil || fsys != nil || !strings.Contains(err.Error(), "newTemp") {
			t.Errorf("Data with a %s: %v, %v, want an error", name, fsys, err)
		}
		if _, err := mustOpen(t, deb(t, "", controlTar(), dataTar)).Data(context.Background(), newTemp); err != nil {
			t.Errorf("Data of an uncompressed member with a %s: %v", name, err)
		}
	}

	// A file that was used before works once it is at its start.
	f, err := os.CreateTemp(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(strings.Repeat("x", 10*blockSize)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	fsys, err = p.Data(context.Background(), func() (Temp, error) { return f, nil })
	if err != nil {
		t.Fatal(err)
	}
	if b, err := fsys.ReadFile("f"); string(b) != "data" || err != nil {
		t.Errorf("ReadFile from a file that was used before: %q, %v", b, err)
	}
}

// TestControl checks the control member's FS, its entries and its fields.
func TestControl(t *testing.T) {
	ctrl := tarBytes(dir("./"), regular("./control", controlFile), regular("./postinst", "#!/bin/sh\n"), symlink("./link", "control"))
	p := mustOpen(t, deb(t, "xz", ctrl, dataTar))
	if b, err := p.Control().ReadFile("postinst"); err != nil || string(b) != "#!/bin/sh\n" {
		t.Errorf("ReadFile: %q, %v", b, err)
	}
	hs, _, err := readTar(ctrl)
	if err != nil {
		t.Fatal(err)
	}
	tr := NewControlReader(p.ControlTar())
	for _, want := range hs {
		h, err := tr.Next()
		if err != nil || h.Name != want.Name {
			t.Errorf("Next: %v, %v, want %s", h, err, want.Name)
		}
	}
	if _, err := tr.Next(); err != io.EOF {
		t.Errorf("Next at the end: %v", err)
	}
	f, err := p.ControlFields()
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := f.Get("package"); !ok || v != "test" {
		t.Errorf("Get(package) = %q, %v", v, ok)
	}

	// ControlFields fails for a control member without a control file or with a
	// damaged one, and follows a symlink to the control file.
	for _, c := range []struct {
		ctrl []byte
		err  error
	}{
		{tarBytes(dir("./"), regular("./postinst", "")), fs.ErrNotExist},
		{tarBytes(dir("./"), regular("./control", "Package test\n")), ErrCorrupt},
		{tarBytes(dir("./"), regular("./real", controlFile), symlink("./control", "real")), nil},
	} {
		p := mustOpen(t, deb(t, "", c.ctrl, dataTar))
		if _, err := p.ControlFields(); !errors.Is(err, c.err) || c.err == nil && err != nil {
			t.Errorf("Fields: %v, want %v", err, c.err)
		}
	}

	// A damaged control member fails Open.
	damaged := tarEntry{name: "./x", typ: '0', editSum: func(h []byte) { h[0]++ }}
	if _, err := open(deb(t, "", tarBytes(regular("./control", controlFile), damaged), dataTar)); !errors.Is(err, ErrCorrupt) {
		t.Errorf("Open: %v", err)
	}
}

// TestConcurrentData decompresses the data member with Data and DataTar
// from several goroutines at once, for the race detector to check.
func TestConcurrentData(t *testing.T) {
	data := tarBytes(dir("./"), regular("./f", strings.Repeat("data", 10000)))
	p := mustOpen(t, deb(t, "xz", controlTar(), data))
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			fsys, err := p.Data(context.Background(), newMemTemp)
			if err != nil {
				t.Error(err)
				return
			}
			if b, err := fsys.ReadFile("f"); err != nil || len(b) != 40000 {
				t.Errorf("ReadFile: %d bytes, %v", len(b), err)
			}
		})
		wg.Go(func() {
			rc, err := p.DataTar(context.Background())
			if err != nil {
				t.Error(err)
				return
			}
			defer rc.Close()
			if b, err := io.ReadAll(rc); err != nil || len(b) != len(data) {
				t.Errorf("DataTar: %d bytes, %v", len(b), err)
			}
		})
		wg.Go(func() {
			if _, err := p.ControlFields(); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
}

// TestImplicitRoot checks the root of an archive without a ./ entry,
// which is a directory missing from the archive.
func TestImplicitRoot(t *testing.T) {
	fsys, err := dataFS(t, "", tarBytes(regular("./f", "f"), dir("./d/")))
	if err != nil {
		t.Fatal(err)
	}
	info, err := fsys.Stat(".")
	if err != nil {
		t.Fatal(err)
	}
	want := Stat{Mode: fs.ModeDir | 0o755, UnixMode: sIFDIR | 0o755, Nlink: 3, Ino: 1, Mtime: time.Unix(0, 0), Implicit: true}
	if st := info.Sys().(*Stat); *st != want {
		t.Errorf("root %+v, want %+v", *st, want)
	}
}

// TestHardLinkIno checks that entries that share a file through hard
// links share their Ino and count their links, and that a hard link keeps
// its file when a later entry replaces the path that it links to.
func TestHardLinkIno(t *testing.T) {
	fsys, err := dataFS(t, "", tarBytes(
		dir("./"),
		regular("./a", "one"),
		hardlink("./b", "./a"),
		hardlink("./c", "./a"),
		regular("./a", "two"),
	))
	if err != nil {
		t.Fatal(err)
	}
	stat := func(name string) *Stat {
		info, err := fsys.Lstat(name)
		if err != nil {
			t.Fatal(err)
		}
		return info.Sys().(*Stat)
	}
	a, b, c := stat("a"), stat("b"), stat("c")
	if b.Ino != c.Ino || b.Nlink != 2 || c.Nlink != 2 {
		t.Errorf("b and c: Ino %d and %d, Nlink %d and %d", b.Ino, c.Ino, b.Nlink, c.Nlink)
	}
	if a.Ino == b.Ino || a.Nlink != 1 {
		t.Errorf("a: Ino %d, Nlink %d, and b: Ino %d", a.Ino, a.Nlink, b.Ino)
	}
	// b's Linkname names the path that it linked to, which a later entry
	// replaced.
	if b.Linkname != "./a" {
		t.Errorf("b: Linkname %q", b.Linkname)
	}
	if data, err := fsys.ReadFile("b"); err != nil || string(data) != "one" {
		t.Errorf("ReadFile b: %q, %v", data, err)
	}
}

// TestHardLinkToSymlink checks that a hard link to a symlink shares its
// file and has the symlink's target, and that both have the owner and time of
// the hard link. dpkg-deb writes such a link for a symlink of two names.
func TestHardLinkToSymlink(t *testing.T) {
	b := tarEntry{name: "./b", typ: '1', mode: 0o644, linkname: "./a", uid: 5, gid: 6, uname: "five", gname: "six", mtime: 99}
	fsys, err := dataFS(t, "", tarBytes(dir("./"), regular("./f", "f"), symlink("./a", "f"), b))
	if err != nil {
		t.Fatal(err)
	}
	var inos []uint64
	for _, name := range []string{"a", "b"} {
		info, err := fsys.Lstat(name)
		if err != nil {
			t.Fatal(err)
		}
		st := info.Sys().(*Stat)
		if st.Mode != fs.ModeSymlink|0o777 || st.Nlink != 2 || st.Linkname != "f" {
			t.Errorf("%s: mode %v, %d links, Linkname %q", name, st.Mode, st.Nlink, st.Linkname)
		}
		if st.UID != 5 || st.GID != 6 || st.Uname != "five" || st.Gname != "six" || st.Mtime.Unix() != 99 {
			t.Errorf("%s: owner %d:%d %s:%s, time %v", name, st.UID, st.GID, st.Uname, st.Gname, st.Mtime)
		}
		inos = append(inos, st.Ino)
		if target, err := fsys.ReadLink(name); err != nil || target != "f" {
			t.Errorf("ReadLink %s: %q, %v", name, target, err)
		}
		if data, err := fsys.ReadFile(name); err != nil || string(data) != "f" {
			t.Errorf("ReadFile %s: %q, %v", name, data, err)
		}
	}
	if inos[0] != inos[1] {
		t.Errorf("Ino %d and %d", inos[0], inos[1])
	}
}

// TestHardLinkToItself checks that a hard link that names a file or a symlink at
// its own path leaves all of its attributes as they are.
func TestHardLinkToItself(t *testing.T) {
	file := tarEntry{name: "./f", typ: TypeReg, mode: 0o644, uid: 1, uname: "one", mtime: 11, data: "data"}
	link := tarEntry{name: "./s", typ: TypeSymlink, mode: 0o777, uid: 1, uname: "one", mtime: 11, linkname: "f"}
	itself := func(name string) tarEntry {
		return tarEntry{name: name, typ: TypeLink, mode: 0o600, uid: 2, uname: "two", mtime: 22, linkname: name}
	}
	stats := func(entries ...tarEntry) (sts [2]Stat) {
		fsys, err := dataFS(t, "", tarBytes(entries...))
		if err != nil {
			t.Fatal(err)
		}
		for i, name := range []string{"f", "s"} {
			info, err := fsys.Lstat(name)
			if err != nil {
				t.Fatal(err)
			}
			sts[i] = *info.Sys().(*Stat)
		}
		return sts
	}
	want := stats(dir("./"), file, link)
	if got := stats(dir("./"), file, link, itself("./f"), itself("./s")); got != want {
		t.Errorf("with links to themselves\n%+v\nwant\n%+v", got, want)
	}

	// A directory hides the symlink h, and the hard link s to it is still there.
	h := link
	h.name = "./h"
	s := tarEntry{name: "./s", typ: TypeLink, mode: 0o777, uid: 1, uname: "one", mtime: 11, linkname: "./h"}
	want = stats(dir("./"), file, h, s, dir("./h/"))
	for _, entries := range [][]tarEntry{
		{dir("./"), file, h, s, itself("./h"), dir("./h/")},
		{dir("./"), file, h, s, dir("./h/"), itself("./h")},
	} {
		if got := stats(entries...); got != want {
			t.Errorf("with a hidden symlink that is linked to itself\n%+v\nwant\n%+v", got, want)
		}
	}
}

// TestSymlinkMode checks that a symlink has the mode that Linux gives it, also
// after a hard link to it, and not that of its header.
func TestSymlinkMode(t *testing.T) {
	b := tarBytes(dir("./"), regular("./control", controlFile),
		tarEntry{name: "./s", typ: TypeSymlink, mode: 0o4644, linkname: "foo"}, hardlink("./h", "./s"))
	fsys, err := dataFS(t, "", b)
	if err != nil {
		t.Fatal(err)
	}
	for member, fsys := range map[string]*FS{"data": fsys, "control": mustOpen(t, deb(t, "", b, dataTar)).Control()} {
		for _, name := range []string{"s", "h"} {
			info, err := fsys.Lstat(name)
			if err != nil {
				t.Fatal(err)
			}
			st := info.Sys().(*Stat)
			if want := fs.ModeSymlink | 0o777; info.Mode() != want || st.Mode != want || st.UnixMode != sIFLNK|0o777 {
				t.Errorf("%s member: %s has mode %v, Stat %v and %o", member, name, info.Mode(), st.Mode, st.UnixMode)
			}
		}
	}
	hs, _, err := readTar(b)
	if err != nil {
		t.Fatal(err)
	}
	if hs[2].UnixMode != sIFLNK|0o4644 {
		t.Errorf("Header: mode %o", hs[2].UnixMode)
	}
}

// TestLinkname checks that Stat has no link target for a regular file whose
// tar header records one.
func TestLinkname(t *testing.T) {
	fsys, err := dataFS(t, "", tarBytes(dir("./"), tarEntry{name: "./f", typ: '0', mode: 0o644, linkname: "./other", data: "f"}))
	if err != nil {
		t.Fatal(err)
	}
	info, err := fsys.Lstat("f")
	if err != nil {
		t.Fatal(err)
	}
	if st := info.Sys().(*Stat); st.Linkname != "" || st.Nlink != 1 {
		t.Errorf("Linkname %q, %d links", st.Linkname, st.Nlink)
	}
}

// TestDirEntryOpenSymlink checks that DirEntry.Open opens a symlink
// itself, which reads as its target.
func TestDirEntryOpenSymlink(t *testing.T) {
	fsys := sampleFS(t, true)
	ents, err := fsys.ReadDir("usr/lib")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.Name() != "dangling" && e.Name() != "abs" {
			continue
		}
		f, err := e.(*DirEntry).Open()
		if err != nil {
			t.Fatal(err)
		}
		target, err := fsys.ReadLink("usr/lib/" + e.Name())
		if err != nil {
			t.Fatal(err)
		}
		if b, err := io.ReadAll(f); err != nil || string(b) != target {
			t.Errorf("%s: read %q, %v, want %q", e.Name(), b, err, target)
		}
		p := make([]byte, 3)
		if n, err := f.(io.ReaderAt).ReadAt(p, 2); n != 3 || err != nil || string(p) != target[2:5] {
			t.Errorf("%s: ReadAt %q, %v", e.Name(), p[:n], err)
		}
		if info, err := f.Stat(); err != nil || info.Mode()&fs.ModeSymlink == 0 || info.Size() != int64(len(target)) {
			t.Errorf("%s: Stat %v, %v", e.Name(), info, err)
		}
	}
}

// TestBuildContext checks that building an FS stops with the cause of a
// context that is done once the archive has been read.
func TestBuildContext(t *testing.T) {
	cause := errors.New("cause")
	for _, entries := range [][]tarEntry{
		{symlink("./a", "x")},
		{dir("./d/"), regular("./d/f", "f")},
	} {
		b := tarBytes(entries...)
		ctx, cancel := context.WithCancelCause(context.Background())
		tr := NewReader(bytes.NewReader(b))
		tr.onEnd = func() error { cancel(cause); return nil }
		if _, err := buildFS(ctx, tr, bytes.NewReader(b), 0, rules{limit: defaultMaxDataEntries}); err != cause {
			t.Errorf("%s: %v, want %v", entries[0].name, err, cause)
		}
	}
}

// countContext is a context that is done once Err was called n times.
type countContext struct {
	context.Context
	n int
}

func (c *countContext) Err() error {
	if c.n--; c.n < 0 {
		return context.Canceled
	}
	return nil
}

// TestSortContext checks that sorting the entries of a large directory
// stops when its context is done after the sort has begun.
func TestSortContext(t *testing.T) {
	n := implicitDir()
	for i := range 100000 {
		n.put(&dirent{name: strconv.Itoa(i), n: &inode{}})
	}
	if err := sortDirs(&countContext{context.Background(), 1}, n); err != context.Canceled {
		t.Errorf("sortDirs: %v, want %v", err, context.Canceled)
	}
}
