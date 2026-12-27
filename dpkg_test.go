// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package deb

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"pxy.se/go/deb/internal/testtools"
)

// These tests read packages that dpkg-deb builds, and compare what
// go-deb reads with what dpkg-deb and dpkg read. They are skipped where
// dpkg-deb or dpkg isn't installed, as testtools describes.

// sourceDateEpoch is the time that dpkg-deb gives the packages it builds.
const sourceDateEpoch = 1700000000

// dpkgCompressions are the compressions that dpkg-deb takes with -Z, and
// their names in Member.Compression.
var dpkgCompressions = []struct{ flag, name string }{
	{"none", ""}, {"gzip", "gzip"}, {"xz", "xz"}, {"zstd", "zstd"},
}

// runCmd runs the command and returns its standard output. It fails the
// test if the command fails.
func runCmd(t testing.TB, name string, args ...string) []byte {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), fmt.Sprintf("SOURCE_DATE_EPOCH=%d", sourceDateEpoch), "LC_ALL=C", "TZ=UTC")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s %s: %v: %s", name, strings.Join(args, " "), err, stderr.String())
	}
	return out
}

// writeTree writes the files of the map, which maps paths to contents,
// under dir. A path that ends in "/" is a directory. A content that starts
// with "->" makes a symlink to the rest, and one that starts with "=>"
// makes a hard link to the path in the rest. A mode can be set after a
// "|" at the end of the path.
func writeTree(t testing.TB, dir string, files map[string]string) {
	t.Helper()
	for _, p := range slices.Sorted(func(yield func(string) bool) {
		for p := range files {
			if !yield(p) {
				return
			}
		}
	}) {
		content := files[p]
		mode := os.FileMode(0o644)
		if name, m, ok := strings.Cut(p, "|"); ok {
			var perm uint32
			if _, err := fmt.Sscanf(m, "%o", &perm); err != nil {
				t.Fatal(err)
			}
			p, mode = name, os.FileMode(perm)
		}
		full := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		var err error
		switch {
		case strings.HasSuffix(p, "/"):
			if mode == 0o644 {
				mode = 0o755
			}
			err = os.Mkdir(full, mode)
			if err == nil || os.IsExist(err) {
				err = os.Chmod(full, mode)
			}
		case strings.HasPrefix(content, "->"):
			err = os.Symlink(content[2:], full)
		case strings.HasPrefix(content, "=>"):
			err = os.Link(filepath.Join(dir, content[2:]), full)
		default:
			if err = os.WriteFile(full, []byte(content), mode); err == nil {
				err = os.Chmod(full, mode)
			}
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

// buildDeb builds a package of the tree in dir with dpkg-deb, using the
// compression given to -Z and files owned by root.
func buildDeb(t testing.TB, dir, compression string) []byte {
	t.Helper()
	// dpkg-deb rejects DEBIAN if a restrictive umask left it with mode 0700.
	if err := os.Chmod(filepath.Join(dir, "DEBIAN"), 0o755); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "p.deb")
	runCmd(t, "dpkg-deb", "--root-owner-group", "-Z"+compression, "--build", dir, out)
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// sampleTree is a package tree with files of the kinds that dpkg-deb
// writes. It has long names and link targets, which GNU tar writes as GNU
// long names.
func sampleTree() map[string]string {
	long := strings.Repeat("long-directory-name/", 6) + strings.Repeat("x", 120)
	return map[string]string{
		"DEBIAN/control":         controlFile + "X-Custom: value\n continued\n .\n more\nX-Empty-Next:\n next line\n",
		"DEBIAN/postinst|755":    "#!/bin/sh\nexit 0\n",
		"DEBIAN/conffiles":       "/etc/test.conf\n",
		"etc/test.conf":          "key=value\n",
		"usr/bin/test|755":       "#!/bin/sh\necho test\n",
		"usr/bin/suid|4755":      "setuid\n",
		"usr/share/doc/test/a b": "a name with a space\n",
		"usr/share/doc/test/é":   "a name of UTF-8\n",
		"usr/share/empty/":       "",
		"usr/share/sticky/|1777": "",
		"usr/lib/big":            strings.Repeat("0123456789abcdef", 10000) + "end",
		"usr/lib/empty-file":     "",
		"usr/lib/link":           "->big",
		"usr/lib/abs-link":       "->/usr/lib/big",
		"usr/lib/dir-link":       "->../share/doc",
		"usr/lib/hard":           "=>usr/lib/big",
		"usr/lib/link-hard":      "=>usr/lib/link",
		long:                     "long\n",
		"usr/lib/long-link":      "->" + strings.Repeat("../", 40) + long,
	}
}

// TestDpkgDeb builds a package with dpkg-deb in each compression, and
// compares what go-deb reads from it with what dpkg-deb reads.
func TestDpkgDeb(t *testing.T) {
	testtools.Need(t, "dpkg-deb")
	src := t.TempDir()
	writeTree(t, src, sampleTree())
	for _, c := range dpkgCompressions {
		t.Run(c.flag, func(t *testing.T) {
			pkg := filepath.Join(t.TempDir(), "p.deb")
			if err := os.WriteFile(pkg, buildDeb(t, src, c.flag), 0o644); err != nil {
				t.Fatal(err)
			}
			f, err := os.Open(pkg)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			info, err := f.Stat()
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			p, err := Open(ctx, f, info.Size())
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			if got := p.FormatVersion(); got != "2.0" {
				t.Errorf("FormatVersion() = %q, want 2.0", got)
			}
			if got := p.DataMember().Compression; got != c.name {
				t.Errorf("data compression %q, want %q", got, c.name)
			}
			if got := p.ControlMember().Compression; got != c.name {
				t.Errorf("control compression %q, want %q", got, c.name)
			}

			ctrlTar, err := io.ReadAll(p.ControlTar())
			if err != nil {
				t.Fatal(err)
			}
			if want := runCmd(t, "dpkg-deb", "--ctrl-tarfile", pkg); !bytes.Equal(ctrlTar, want) {
				t.Errorf("control.tar differs from dpkg-deb --ctrl-tarfile")
			}
			rc, err := p.DataTar(ctx)
			if err != nil {
				t.Fatal(err)
			}
			dataTar, err := io.ReadAll(rc)
			if err != nil {
				t.Fatal(err)
			}
			_ = rc.Close()
			if want := runCmd(t, "dpkg-deb", "--fsys-tarfile", pkg); !bytes.Equal(dataTar, want) {
				t.Errorf("data.tar differs from dpkg-deb --fsys-tarfile")
			}

			var temps int
			data, err := p.Data(ctx, func() (Temp, error) {
				temps++
				tf, err := os.CreateTemp(t.TempDir(), "data-")
				if err != nil {
					return nil, err
				}
				t.Cleanup(func() { tf.Close() })
				return tf, nil
			})
			if err != nil {
				t.Fatalf("Data: %v", err)
			}
			if want := map[bool]int{true: 0, false: 1}[c.name == ""]; temps != want {
				t.Errorf("%d temporaries, want %d", temps, want)
			}

			x := t.TempDir()
			runCmd(t, "dpkg-deb", "-x", pkg, x)
			compareTree(t, data, x, true)
			e := filepath.Join(t.TempDir(), "DEBIAN")
			runCmd(t, "dpkg-deb", "-e", pkg, e)
			compareTree(t, p.Control(), e, false)

			compareReader(t, p, dataTar)
			compareFields(t, p, pkg)

			if err := fstest.TestFS(data, "usr/lib/big", "usr/lib/hard", "usr/share/doc/test/a b"); err != nil {
				t.Error(err)
			}
			if err := fstest.TestFS(p.Control(), "control", "postinst"); err != nil {
				t.Error(err)
			}
		})
	}
}

// compareTree compares the FS with the tree that dpkg-deb extracted into
// dir. It compares each path, type, permissions, size, data, link target,
// time and number of links, and which files share an inode.
// Owners must be root, as the package is built with --root-owner-group,
// and aren't compared with the extracted files, which belong to the user.
// When dirTimes is set, the times of directories are compared too, which
// dpkg-deb -e doesn't set. Directories that hold symlinks are left out,
// as GNU tar sets their times after it makes the symlinks.
func compareTree(t *testing.T, fsys *FS, dir string, dirTimes bool) {
	t.Helper()
	seen := map[string]bool{}
	// inos maps the Ino of each file to its inode on disk.
	inos := map[uint64]uint64{}
	err := filepath.WalkDir(dir, func(full string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, full)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		seen[rel] = true
		want, err := os.Lstat(full)
		if err != nil {
			return err
		}
		got, err := fsys.Lstat(rel)
		if err != nil {
			t.Errorf("Lstat %s: %v", rel, err)
			return nil
		}
		st := got.Sys().(*Stat)
		if got.Mode() != want.Mode() {
			t.Errorf("%s: mode %v, want %v", rel, got.Mode(), want.Mode())
		}
		if st.UID != 0 || st.GID != 0 || st.Uname != "root" || st.Gname != "root" {
			t.Errorf("%s: owner %d:%d %s:%s, want root", rel, st.UID, st.GID, st.Uname, st.Gname)
		}
		if (!want.IsDir() || dirTimes && !hasSymlink(t, full)) && !got.ModTime().Equal(want.ModTime()) {
			t.Errorf("%s: mtime %v, want %v", rel, got.ModTime(), want.ModTime())
		}
		switch {
		case want.Mode().IsRegular():
			b, err := fsys.ReadFile(rel)
			if err != nil {
				t.Errorf("ReadFile %s: %v", rel, err)
				return nil
			}
			wb, err := os.ReadFile(full)
			if err != nil {
				return err
			}
			if !bytes.Equal(b, wb) {
				t.Errorf("%s: data differs", rel)
			}
			if got.Size() != want.Size() {
				t.Errorf("%s: size %d, want %d", rel, got.Size(), want.Size())
			}
		case want.Mode()&fs.ModeSymlink != 0:
			target, err := os.Readlink(full)
			if err != nil {
				return err
			}
			if got, err := fsys.ReadLink(rel); err != nil || got != target {
				t.Errorf("ReadLink %s = %q, %v, want %q", rel, got, err, target)
			}
		}
		// Hard links share their file and its number of links.
		if ino, nlink, ok := inodeOf(want); ok && !want.IsDir() {
			if uint64(st.Nlink) != nlink {
				t.Errorf("%s: %d links, want %d", rel, st.Nlink, nlink)
			}
			if other, ok := inos[st.Ino]; ok && other != ino {
				t.Errorf("%s: shares its Ino with a file that it doesn't share", rel)
			}
			inos[st.Ino] = ino
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	err = fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !seen[p] {
			t.Errorf("%s: not extracted by dpkg-deb", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// hasSymlink reports whether the directory holds a symlink.
func hasSymlink(t *testing.T, dir string) bool {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return slices.ContainsFunc(ents, func(e fs.DirEntry) bool { return e.Type()&fs.ModeSymlink != 0 })
}

// compareReader compares the entries that a Reader reads from the
// data.tar with those that the standard library reads.
func compareReader(t *testing.T, p *Package, dataTar []byte) {
	t.Helper()
	rc, err := p.DataTar(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	tr := NewReader(rc)
	std := tar.NewReader(bytes.NewReader(dataTar))
	for {
		want, wantErr := std.Next()
		got, err := tr.Next()
		if wantErr == io.EOF {
			if err != io.EOF {
				t.Errorf("Next: %v, %v, want io.EOF", got, err)
			}
			return
		}
		if wantErr != nil || err != nil {
			t.Fatalf("Next: %v, want %v", err, wantErr)
		}
		if got.Name != want.Name || got.Typeflag != want.Typeflag || got.Linkname != want.Linkname ||
			got.Size != want.Size || int64(got.UnixMode&0o7777) != want.Mode&0o7777 ||
			int64(got.UID) != int64(want.Uid) || got.Uname != want.Uname ||
			!got.Mtime.Equal(want.ModTime) {
			t.Errorf("entry %+v, want %+v", got, want)
		}
		if got.Path != cleanPath(skipSlashDotSlash(strings.TrimSuffix(want.Name, "/"))) {
			t.Errorf("%s: path %q", got.Name, got.Path)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		wb, err := io.ReadAll(std)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(b, wb) {
			t.Errorf("%s: data differs", got.Name)
		}
	}
}

// compareFields compares the fields of the control file with what
// dpkg-deb -f prints for the whole file, and for each field that dpkg
// doesn't print in a form of its own.
func compareFields(t *testing.T, p *Package, pkg string) {
	t.Helper()
	para, err := p.ControlFields()
	if err != nil {
		t.Fatalf("Fields: %v", err)
	}
	raw, err := p.Control().ReadFile("control")
	if err != nil {
		t.Fatal(err)
	}
	if want := runCmd(t, "dpkg-deb", "-f", pkg); !bytes.Equal(raw, want) {
		t.Errorf("control file %q, want %q", raw, want)
	}
	for _, f := range para.Fields {
		want := runCmd(t, "dpkg-deb", "-f", pkg, f.Name)
		if got := f.Value + "\n"; got != string(want) {
			t.Errorf("field %s = %q, want %q", f.Name, got, want)
		}
		if v, ok := para.Get(strings.ToUpper(f.Name)); !ok || v != f.Value {
			t.Errorf("Get(%q) = %q, %v", strings.ToUpper(f.Name), v, ok)
		}
	}
}

// unpackRoot unpacks the package with dpkg into a new root, as a user
// other than root. It returns the root and dpkg's error. It passes
// --force-bad-path, as dpkg otherwise refuses to unpack when PATH lacks
// /usr/sbin, which is the default in Debian for a user other than root.
func unpackRoot(t *testing.T, pkg []byte) (string, error) {
	t.Helper()
	return unpackOver(t, pkg, nil)
}

// unpackOver is unpackRoot for a root that has the files of the map already,
// which writeTree writes. It passes the options in opts to dpkg too.
func unpackOver(t *testing.T, pkg []byte, files map[string]string, opts ...string) (string, error) {
	t.Helper()
	tmp := t.TempDir()
	root := filepath.Join(tmp, "root")
	admin := filepath.Join(tmp, "admin")
	for _, d := range []string{root, filepath.Join(admin, "updates"), filepath.Join(admin, "info")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"status", "available"} {
		if err := os.WriteFile(filepath.Join(admin, f), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeTree(t, root, files)
	debFile := filepath.Join(tmp, "p.deb")
	if err := os.WriteFile(debFile, pkg, 0o644); err != nil {
		t.Fatal(err)
	}
	return root, runDpkg(root, append(opts, "--unpack", debFile)...)
}

// runDpkg runs dpkg with the arguments for the root that unpackOver made.
//
// The container images of Debian set force-unsafe-io in /etc/dpkg/dpkg.cfg.d,
// and dpkg then unpacks some packages that it fails for otherwise. This turns it
// off, and a test can turn it on again in args.
func runDpkg(root string, args ...string) error {
	tmp := filepath.Dir(root)
	cmd := exec.Command("dpkg", append([]string{
		"--root=" + root, "--admindir=" + filepath.Join(tmp, "admin"), "--log=" + filepath.Join(tmp, "log"),
		"--force-not-root", "--force-bad-path", "--force-script-chrootless", "--no-force-unsafe-io", "--no-triggers"}, args...)...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%v: %s", err, out)
	}
	return nil
}

// extractRoot extracts the data member of the package with GNU tar into a
// new directory, and returns the directory.
func extractRoot(t *testing.T, pkg []byte) string {
	t.Helper()
	debFile := filepath.Join(t.TempDir(), "p.deb")
	if err := os.WriteFile(debFile, pkg, 0o644); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "root")
	runCmd(t, "dpkg-deb", "-x", debFile, root)
	return root
}

// describeDir describes the tree in dir as describe describes an FS. It
// leaves out the owners, which are the user's.
func describeDir(t *testing.T, dir string) string {
	t.Helper()
	var lines []string
	first := map[uint64]string{}
	err := filepath.WalkDir(dir, func(full string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if full == dir {
			return nil
		}
		rel, err := filepath.Rel(dir, full)
		if err != nil {
			return err
		}
		info, err := os.Lstat(full)
		if err != nil {
			return err
		}
		line := fmt.Sprintf("%s %v", filepath.ToSlash(rel), info.Mode())
		switch {
		case info.Mode().IsRegular():
			b, err := os.ReadFile(full)
			if err != nil {
				return err
			}
			line += fmt.Sprintf(" %q", b)
		case info.Mode()&fs.ModeSymlink != 0:
			target, err := os.Readlink(full)
			if err != nil {
				return err
			}
			line += " -> " + target
		}
		if ino, _, ok := inodeOf(info); ok && !info.IsDir() {
			line += sharedWith(first, ino, filepath.ToSlash(rel))
		}
		lines = append(lines, line)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}

// withoutOwners returns a description from describe without the owners.
func withoutOwners(desc string) string {
	lines := strings.Split(desc, "\n")
	for i, l := range lines {
		f := strings.SplitN(l, " ", 4)
		if len(f) >= 3 {
			f = slices.Delete(f, 2, 3)
		}
		lines[i] = strings.Join(f, " ")
	}
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}

// dpkgResult is what dpkg -i does with a case of unpackCases.
type dpkgResult int

const (
	// dpkgSame is for a case that dpkg -i unpacks as Data does, or that
	// both fail.
	dpkgSame dpkgResult = iota
	// dpkgFails is for a case that only dpkg -i fails to unpack, because
	// it unpacks to another name and renames at the end. GNU tar extracts
	// what Data shows.
	dpkgFails
	// dpkgFailsAndTarDiffers is a case of dpkgFails where GNU tar extracts
	// something else, as it doesn't unpack the symlinks last.
	dpkgFailsAndTarDiffers
	// dpkgDiffers is for a case that dpkg -i unpacks in another way than
	// Data does, or that only Data fails.
	dpkgDiffers
	// tarUnpacks is for a case that Data and dpkg -i fail, and that GNU tar
	// extracts.
	tarUnpacks
	// tarFails is for a case that Data, dpkg -i and GNU tar all fail.
	tarFails
	// onlyData is for a case that dpkg -i and GNU tar both fail, and that Data
	// unpacks.
	onlyData
)

// unpackCases are data.tars that dpkg -i unpacks or fails to unpack. They
// have entries that replace each other, hard links, and names spelled in
// other ways. TestUnpackMissingParents has the cases that unpack with a missing
// parent, other than those of hard links to symlinks.
var unpackCases = []struct {
	name    string
	entries []tarEntry
	dpkg    dpkgResult
	// want is the FS as describe describes it without owners, and empty when
	// Data fails with err.
	want string
	err  error
}{
	{"plain", []tarEntry{dir("./"), dir("./a/"), regular("./a/f", "f\n"), symlink("./a/s", "f"), fifo("./p")}, dpkgSame, "a drwxr-xr-x\na/f -rw-r--r-- \"f\\n\"\na/s Lrwxrwxrwx -> f\np prw-r--r--", nil},
	{"file twice", []tarEntry{dir("./"), regular("./a", "one\n"), regular("./a", "two\n")}, dpkgSame, "a -rw-r--r-- \"two\\n\"", nil},
	{"file over directory", []tarEntry{dir("./"), dir("./a/"), regular("./a", "file\n")}, dpkgSame, "a -rw-r--r-- \"file\\n\"", nil},
	{"file over directory of a file", []tarEntry{dir("./"), dir("./a/"), regular("./a/x", "x\n"), regular("./a", "file\n")}, dpkgSame, "", ErrCorrupt},
	{"file over directory of a directory", []tarEntry{dir("./"), dir("./a/"), dir("./a/b/"), regular("./a", "file\n")}, dpkgSame, "a -rw-r--r-- \"file\\n\"", nil},
	{"file over directory of a fifo", []tarEntry{dir("./"), dir("./a/"), fifo("./a/p"), regular("./a", "file\n")}, dpkgSame, "a -rw-r--r-- \"file\\n\"", nil},
	{"file over directory of a deeper file", []tarEntry{dir("./"), dir("./a/"), dir("./a/b/"), regular("./a/b/x", "x\n"), regular("./a", "file\n")}, dpkgSame, "", ErrCorrupt},
	{"file over directory of a hard link to a fifo", []tarEntry{dir("./"), dir("./a/"), fifo("./a/p"), hardlink("./a/q", "./a/p"), regular("./a", "file\n")}, dpkgSame, "", ErrCorrupt},
	{"file over directory of a symlink", []tarEntry{dir("./"), dir("./a/"), symlink("./a/s", "t"), regular("./a", "file\n")}, dpkgSame, "", ErrCorrupt},
	{"fifo over directory of a file", []tarEntry{dir("./"), dir("./a/"), regular("./a/x", "x\n"), fifo("./a")}, dpkgSame, "", ErrCorrupt},
	{"fifo over directory of a directory", []tarEntry{dir("./"), dir("./a/"), dir("./a/b/"), fifo("./a")}, dpkgSame, "a prw-r--r--", nil},
	{"hard link over directory of a file", []tarEntry{dir("./"), regular("./f", "f\n"), dir("./a/"), regular("./a/x", "x\n"), hardlink("./a", "./f")}, dpkgSame, "", ErrCorrupt},
	{"directory over file", []tarEntry{dir("./"), regular("./a", "one\n"), dir("./a/")}, dpkgFails, "a drwxr-xr-x", nil},
	{"file, directory, file", []tarEntry{dir("./"), regular("./a", "one\n"), dir("./a/"), regular("./a", "two\n")}, dpkgSame, "a -rw-r--r-- \"two\\n\"", nil},
	{"directory twice", []tarEntry{dir("./"), {name: "./a/", typ: '5', mode: 0o700}, dir("./a/")}, dpkgSame, "a drwx------", nil},
	{"fifo over file", []tarEntry{dir("./"), regular("./a", "one\n"), fifo("./a")}, dpkgFails, "a prw-r--r--", nil},
	{"file over fifo", []tarEntry{dir("./"), fifo("./a"), regular("./a", "one\n")}, dpkgSame, "a -rw-r--r-- \"one\\n\"", nil},
	{"directory over fifo", []tarEntry{dir("./"), fifo("./a"), dir("./a/")}, dpkgSame, "a drwxr-xr-x", nil},
	{"fifo replacing a directory, then the directory again", []tarEntry{dir("./"), dir("./a/"), regular("./a/x", "x\n"), fifo("./a"), dir("./a/"), regular("./a/x", "y\n")}, dpkgDiffers, "", ErrCorrupt},
	{"child of a file", []tarEntry{dir("./"), regular("./a", "one\n"), regular("./a/b", "x\n")}, dpkgSame, "", ErrCorrupt},
	{"symlink, then file", []tarEntry{dir("./"), symlink("./a", "x"), regular("./a", "one\n")}, dpkgFailsAndTarDiffers, "a Lrwxrwxrwx -> x", nil},
	{"file, then symlink", []tarEntry{dir("./"), regular("./a", "one\n"), symlink("./a", "x")}, dpkgFails, "a Lrwxrwxrwx -> x", nil},
	{"directory, then symlink", []tarEntry{dir("./"), dir("./a/"), symlink("./a", "x")}, dpkgSame, "a drwxr-xr-x", nil},
	{"symlink, then directory", []tarEntry{dir("./"), symlink("./a", "x"), dir("./a/")}, dpkgSame, "a drwxr-xr-x", nil},
	{"symlink twice", []tarEntry{dir("./"), symlink("./a", "x"), symlink("./a", "y")}, dpkgSame, "a Lrwxrwxrwx -> y", nil},
	{"symlink of a trailing slash over a directory", []tarEntry{dir("./"), dir("./a/"), symlink("./a/", "t")}, dpkgSame, "a drwxr-xr-x", nil},
	{"symlink of a trailing slash to a missing directory", []tarEntry{dir("./"), symlink("./a/", "t")}, dpkgFails, "a Lrwxrwxrwx -> t", nil},
	{"symlink of a trailing slash over a file", []tarEntry{dir("./"), regular("./a", "one\n"), symlink("./a/", "t")}, dpkgFails, "a Lrwxrwxrwx -> t", nil},
	{"symlink ending in // of a missing directory", []tarEntry{dir("./"), symlink("./a//", "t")}, dpkgFails, "a Lrwxrwxrwx -> t", nil},
	{"symlink ending in . of a missing directory", []tarEntry{dir("./"), symlink("./a/.", "t")}, dpkgSame, "", ErrCorrupt},
	{"symlink ending in . of a directory", []tarEntry{dir("./"), dir("./a/"), symlink("./a/.", "t")}, dpkgSame, "a drwxr-xr-x", nil},
	{"symlink of an empty target over a directory", []tarEntry{dir("./"), dir("./d/"), symlink("./d", "")}, dpkgSame, "d drwxr-xr-x", nil},
	{"directory, file, symlink", []tarEntry{dir("./"), dir("./a/"), regular("./a", "x\n"), symlink("./a", "t")}, dpkgFails, "a Lrwxrwxrwx -> t", nil},
	{"directory, hard link, symlink", []tarEntry{dir("./"), regular("./f", "x\n"), dir("./a/"), symlink("./a", "t"), hardlink("./a", "./f")}, dpkgFailsAndTarDiffers, "a Lrwxrwxrwx -> t\nf -rw-r--r-- \"x\\n\"", nil},
	{"directory, file, file", []tarEntry{dir("./"), dir("./a/"), regular("./a", "one\n"), regular("./a", "two\n")}, dpkgSame, "a -rw-r--r-- \"two\\n\"", nil},
	{"directory, file, file, symlink", []tarEntry{dir("./"), dir("./a/"), regular("./a", "one\n"), regular("./a", "two\n"), symlink("./a", "t")}, dpkgFails, "a Lrwxrwxrwx -> t", nil},
	{"directory, file, directory", []tarEntry{dir("./"), dir("./a/"), regular("./a", "one\n"), dir("./a/")}, dpkgFails, "a drwxr-xr-x", nil},
	{"directory, file, fifo", []tarEntry{dir("./"), dir("./a/"), regular("./a", "one\n"), fifo("./a")}, dpkgFails, "a prw-r--r--", nil},
	{"file, symlink, symlink", []tarEntry{dir("./"), regular("./a", "one\n"), symlink("./a", "t"), symlink("./a", "u")}, dpkgFails, "a Lrwxrwxrwx -> u", nil},
	{"directory, symlink, symlink", []tarEntry{dir("./"), dir("./a/"), symlink("./a", "t"), symlink("./a", "u")}, dpkgSame, "a drwxr-xr-x", nil},
	{"directory ending in // of a directory", []tarEntry{dir("./"), dir("./a/"), dir("./a//")}, dpkgSame, "a drwxr-xr-x", nil},
	{"directory ending in // of a missing directory", []tarEntry{dir("./"), dir("./a//")}, dpkgFails, "a drwxr-xr-x", nil},
	{"directory ending in // of a file's path", []tarEntry{dir("./"), regular("./a", "one\n"), dir("./a//")}, dpkgFails, "a drwxr-xr-x", nil},
	{"directory ending in // of a symlink", []tarEntry{dir("./"), dir("./t/"), symlink("./a", "t"), dir("./a//")}, dpkgFails, "a drwxr-xr-x\nt drwxr-xr-x", nil},
	{"directory ending in . of a missing directory", []tarEntry{dir("./"), dir("./a/.")}, dpkgFails, "a drwxr-xr-x", nil},
	{"directory ending in .. of a missing directory", []tarEntry{dir("./"), dir("./a/"), dir("./a/b/..")}, dpkgSame, "", ErrCorrupt},
	{"directory ending in .. of a directory", []tarEntry{dir("./"), dir("./a/"), dir("./a/b/"), dir("./a/b/..")}, dpkgSame, "a drwxr-xr-x\na/b drwxr-xr-x", nil},
	{"file, fifo, symlink", []tarEntry{dir("./"), regular("./a", "one\n"), fifo("./a"), symlink("./a", "t")}, dpkgFails, "a Lrwxrwxrwx -> t", nil},
	{"symlink of an empty target", []tarEntry{dir("./"), symlink("./a", "")}, dpkgSame, "", ErrCorrupt},
	{"hard link", []tarEntry{dir("./"), regular("./a", "one\n"), hardlink("./b", "./a")}, dpkgSame, "a -rw-r--r-- \"one\\n\"\nb -rw-r--r-- \"one\\n\" = a", nil},
	{"hard link without ./", []tarEntry{dir("./"), regular("./a", "one\n"), hardlink("./b", "a")}, dpkgSame, "a -rw-r--r-- \"one\\n\"\nb -rw-r--r-- \"one\\n\" = a", nil},
	{"hard link of an absolute target", []tarEntry{dir("./"), regular("./a", "one\n"), hardlink("./b", "/a")}, dpkgSame, "a -rw-r--r-- \"one\\n\"\nb -rw-r--r-- \"one\\n\" = a", nil},
	{"hard link to a later file", []tarEntry{dir("./"), hardlink("./b", "./a"), regular("./a", "one\n")}, dpkgSame, "", ErrCorrupt},
	{"hard link to nothing", []tarEntry{dir("./"), hardlink("./b", "./missing")}, dpkgSame, "", ErrCorrupt},
	{"hard link to a directory", []tarEntry{dir("./"), dir("./a/"), hardlink("./b", "./a")}, dpkgSame, "", ErrCorrupt},
	{"hard link to the root", []tarEntry{dir("./"), hardlink("./b", "./")}, dpkgSame, "", ErrCorrupt},
	{"hard link to a symlink", []tarEntry{dir("./"), symlink("./a", "x"), linkToSymlink("./b", "./a")}, dpkgFails, "a Lrwxrwxrwx -> x\nb Lrwxrwxrwx -> x = a", nil},
	{"symlink of another mode", []tarEntry{dir("./"), {name: "./a", typ: '2', mode: 0o644, linkname: "x"}}, dpkgSame, "a Lrwxrwxrwx -> x", nil},
	{"hard link of another mode to a symlink", []tarEntry{dir("./"), symlink("./a", "x"), hardlink("./b", "./a")}, dpkgFails, "a Lrwxrwxrwx -> x\nb Lrwxrwxrwx -> x = a", nil},
	{"hard links to a symlink in a row", []tarEntry{dir("./"), symlink("./a", "x"), linkToSymlink("./b", "./a"), linkToSymlink("./c", "./b")}, dpkgFails, "a Lrwxrwxrwx -> x\nb Lrwxrwxrwx -> x = a\nc Lrwxrwxrwx -> x = a", nil},
	{"hard link to a symlink of a file's path", []tarEntry{dir("./"), regular("./a", "one\n"), symlink("./a", "x"), hardlink("./b", "./a")}, dpkgFailsAndTarDiffers, "a Lrwxrwxrwx -> x\nb -rw-r--r-- \"one\\n\"", nil},
	{"hard link to a symlink, then its file", []tarEntry{dir("./"), symlink("./a", "x"), linkToSymlink("./b", "./a"), regular("./a", "one\n")}, dpkgFailsAndTarDiffers, "a Lrwxrwxrwx -> x\nb Lrwxrwxrwx -> x = a", nil},
	{"hard link to a symlink, then a directory", []tarEntry{dir("./"), symlink("./a", "x"), linkToSymlink("./b", "./a"), dir("./a/")}, dpkgFails, "a drwxr-xr-x\nb Lrwxrwxrwx -> x", nil},
	{"hard link to a symlink over a directory", []tarEntry{dir("./"), symlink("./a", "x"), dir("./b/"), linkToSymlink("./b", "./a")}, dpkgFailsAndTarDiffers, "a Lrwxrwxrwx -> x\nb drwxr-xr-x", nil},
	{"hard link to a symlink over a file", []tarEntry{dir("./"), symlink("./a", "x"), regular("./b", "one\n"), linkToSymlink("./b", "./a")}, dpkgFails, "a Lrwxrwxrwx -> x\nb Lrwxrwxrwx -> x = a", nil},
	{"hard link to a later symlink", []tarEntry{dir("./"), linkToSymlink("./b", "./a"), symlink("./a", "x")}, dpkgSame, "", ErrCorrupt},
	{"hard link to a symlink of an empty target over a directory", []tarEntry{dir("./"), dir("./a/"), symlink("./a", ""), linkToSymlink("./b", "./a")}, dpkgSame, "", ErrCorrupt},
	{"hard link over a directory to a symlink of an empty target over another", []tarEntry{dir("./"), dir("./a/"), symlink("./a", ""), dir("./b/"), linkToSymlink("./b", "./a")}, tarFails, "", ErrCorrupt},
	{"hard link of a symlink to itself", []tarEntry{dir("./"), symlink("./a", "x"), linkToSymlink("./a", "./a")}, dpkgFails, "a Lrwxrwxrwx -> x", nil},
	{"hard link of a trailing slash", []tarEntry{dir("./"), regular("./a", "one\n"), hardlink("./b/", "./a")}, dpkgFails, "a -rw-r--r-- \"one\\n\"\nb -rw-r--r-- \"one\\n\" = a", nil},
	{"hard link to a file of a trailing slash", []tarEntry{dir("./"), regular("./a", "one\n"), hardlink("./b", "./a/")}, dpkgSame, "", ErrCorrupt},
	{"hard link to a hard link", []tarEntry{dir("./"), regular("./a", "one\n"), hardlink("./b", "./a"), hardlink("./c", "./b")}, dpkgSame, "a -rw-r--r-- \"one\\n\"\nb -rw-r--r-- \"one\\n\" = a\nc -rw-r--r-- \"one\\n\" = a", nil},
	{"hard link to a fifo", []tarEntry{dir("./"), fifo("./a"), hardlink("./b", "./a")}, dpkgSame, "a prw-r--r--\nb prw-r--r-- = a", nil},
	{"hard link to a hard link to a fifo", []tarEntry{dir("./"), fifo("./a"), hardlink("./b", "./a"), hardlink("./c", "./b")}, dpkgSame, "a prw-r--r--\nb prw-r--r-- = a\nc prw-r--r-- = a", nil},
	{"hard link to itself", []tarEntry{dir("./"), hardlink("./b", "./b")}, dpkgSame, "", ErrCorrupt},
	{"hard link to the file it replaces", []tarEntry{dir("./"), regular("./a", "one\n"), hardlink("./a", "./a")}, dpkgFails, "a -rw-r--r-- \"one\\n\"", nil},
	{"hard link of another mode to the file it replaces", []tarEntry{dir("./"), regular("./a", "one\n"), {name: "./a", typ: '1', mode: 0o600, linkname: "./a"}}, dpkgFails, "a -rw-r--r-- \"one\\n\"", nil},
	{"hard link to the fifo it replaces", []tarEntry{dir("./"), fifo("./a"), hardlink("./a", "./a")}, dpkgDiffers, "a prw-r--r--", nil},
	{"hard link, then its file replaced", []tarEntry{dir("./"), regular("./a", "one\n"), hardlink("./b", "./a"), regular("./a", "two\n")}, dpkgSame, "a -rw-r--r-- \"two\\n\"\nb -rw-r--r-- \"one\\n\"", nil},
	{"hard link to a replaced file", []tarEntry{dir("./"), regular("./a", "one\n"), regular("./a", "two\n"), hardlink("./b", "./a")}, dpkgSame, "a -rw-r--r-- \"two\\n\"\nb -rw-r--r-- \"two\\n\" = a", nil},
	{"hard link to a file replaced by a fifo", []tarEntry{dir("./"), regular("./a", "one\n"), fifo("./a"), hardlink("./b", "./a"), regular("./a", "x\n")}, dpkgFails, "a -rw-r--r-- \"x\\n\"\nb prw-r--r--", nil},
	{"hard link of another spelling", []tarEntry{dir("./"), dir("./a/"), regular("./a/x", "one\n"), hardlink("./b", "./a/./x")}, dpkgFails, "a drwxr-xr-x\na/x -rw-r--r-- \"one\\n\"\nb -rw-r--r-- \"one\\n\" = a/x", nil},
	{"hard link through ..", []tarEntry{dir("./"), dir("./a/"), regular("./x", "one\n"), hardlink("./b", "./a/../x")}, dpkgFails, "a drwxr-xr-x\nb -rw-r--r-- \"one\\n\"\nx -rw-r--r-- \"one\\n\" = b", nil},
	{"hard link of the mode of its own", []tarEntry{dir("./"), regular("./a", "one\n"), {name: "./b", typ: '1', mode: 0o600, linkname: "./a"}}, dpkgSame, "a -rw------- \"one\\n\"\nb -rw------- \"one\\n\" = a", nil},
	{"names of ..", []tarEntry{dir("./"), dir("./a/"), regular("./a/../x", "one\n")}, dpkgSame, "a drwxr-xr-x\nx -rw-r--r-- \"one\\n\"", nil},
	{"names of . and //", []tarEntry{dir("./"), dir("./a/"), regular("./a/./x", "one\n"), regular("./a//y", "two\n")}, dpkgSame, "a drwxr-xr-x\na/x -rw-r--r-- \"one\\n\"\na/y -rw-r--r-- \"two\\n\"", nil},
	{"one path of two spellings", []tarEntry{dir("./"), dir("./a/"), regular("./a/x", "one\n"), regular("./a/./x", "two\n")}, dpkgFails, "a drwxr-xr-x\na/x -rw-r--r-- \"two\\n\"", nil},
	{"directory ending in .", []tarEntry{dir("./"), dir("./a/"), dir("./a/./")}, dpkgSame, "a drwxr-xr-x", nil},
	{"file ending in .", []tarEntry{dir("./"), dir("./a/"), regular("./a/.", "one\n")}, dpkgSame, "", ErrCorrupt},
	{"fifo of a trailing slash", []tarEntry{dir("./"), fifo("./a/")}, dpkgFails, "a prw-r--r--", nil},
	{"file of a trailing slash", []tarEntry{dir("./"), {name: "./a/", typ: '0', mode: 0o755, data: "data"}, regular("./b", "x\n")}, dpkgSame, "a -rwxr-xr-x \"data\"\nb -rw-r--r-- \"x\\n\"", nil},
	{"root as a file", []tarEntry{dir("./"), regular(".", "one\n")}, dpkgSame, "", ErrCorrupt},
	{"root as .", []tarEntry{dir("."), regular("./a", "one\n")}, dpkgSame, "a -rw-r--r-- \"one\\n\"", nil},
	{"root as /", []tarEntry{dir("/"), regular("/a", "one\n")}, dpkgSame, "a -rw-r--r-- \"one\\n\"", nil},
	{"names of ././", []tarEntry{dir("./"), regular("././a", "one\n")}, dpkgSame, "a -rw-r--r-- \"one\\n\"", nil},
	{"file through a symlink", []tarEntry{dir("./"), dir("./t/"), symlink("./a", "t"), regular("./a/f", "f\n")}, tarUnpacks, "", ErrUnsupported},
	{"file through a symlink that replaces a file", []tarEntry{dir("./"), dir("./t/"), regular("./t/f", "old\n"), symlink("./a", "t"), regular("./a/f", "new\n")}, tarUnpacks, "", ErrUnsupported},
	{"fifo through a symlink", []tarEntry{dir("./"), dir("./t/"), symlink("./a", "t"), fifo("./a/p")}, tarUnpacks, "", ErrUnsupported},
	{"directory through a symlink", []tarEntry{dir("./"), dir("./t/"), symlink("./a", "t"), dir("./a/d/"), regular("./a/d/f", "f\n")}, tarUnpacks, "", ErrUnsupported},
	{"symlink through a symlink", []tarEntry{dir("./"), dir("./t/"), symlink("./a", "t"), symlink("./a/s", "x")}, tarUnpacks, "", ErrUnsupported},
	{"symlink through a symlink, then a directory", []tarEntry{dir("./"), dir("./t/"), symlink("./a", "t"), symlink("./a/s", "x"), dir("./a/")}, dpkgSame, "a drwxr-xr-x\na/s Lrwxrwxrwx -> x\nt drwxr-xr-x", nil},
	{"symlink through a symlink, then a file at its path", []tarEntry{dir("./"), dir("./t/"), symlink("./a", "t"), symlink("./a/s", "x"), regular("./t/s", "s\n")}, tarUnpacks, "", ErrUnsupported},
	{"symlink through a symlink, then a file at and through its path", []tarEntry{dir("./"), dir("./t/"), symlink("./a", "t"), symlink("./a/s", "x"), regular("./t/s", "s\n"), regular("./a/f", "f\n")}, tarUnpacks, "", ErrUnsupported},
	{"symlink through a symlink, then a file below its path", []tarEntry{dir("./"), dir("./t/"), dir("./t/x/"), symlink("./a", "t"), symlink("./a/s", "x"), regular("./t/s/f", "f\n")}, tarUnpacks, "", ErrUnsupported},
	{"symlink through a symlink, then a file below its path and one at it", []tarEntry{dir("./"), dir("./t/"), dir("./t/x/"), symlink("./a", "t"), symlink("./a/s", "x"), regular("./t/s/f", "f\n"), regular("./t/s", "s\n"), regular("./z", "z\n")}, tarUnpacks, "", ErrCorrupt},
	{"symlink through a symlink, then a file at its path and a directory", []tarEntry{dir("./"), dir("./t/"), symlink("./a", "t"), symlink("./a/s", "x"), regular("./t/s", "s\n"), dir("./a/")}, dpkgSame, "a drwxr-xr-x\na/s Lrwxrwxrwx -> x\nt drwxr-xr-x\nt/s -rw-r--r-- \"s\\n\"", nil},
	{"hard link to a symlink through a symlink, then a file at its path", []tarEntry{dir("./"), dir("./t/"), symlink("./l", "x"), symlink("./a", "t"), linkToSymlink("./a/s", "./l"), regular("./t/s", "s\n")}, tarUnpacks, "", ErrUnsupported},
	{"symlink through a symlink to a later directory", []tarEntry{dir("./"), symlink("./a", "t"), symlink("./a/s", "x"), dir("./t/")}, tarFails, "", ErrUnsupported},
	{"file through a symlink through a symlink", []tarEntry{dir("./"), dir("./t/"), dir("./t/u/"), symlink("./a", "t"), symlink("./a/s", "u"), regular("./a/s/f", "f\n")}, tarUnpacks, "", ErrUnsupported},
	{"hard link through a symlink", []tarEntry{dir("./"), dir("./t/"), regular("./f", "f\n"), symlink("./a", "t"), hardlink("./a/h", "./f")}, tarUnpacks, "", ErrUnsupported},
	{"hard link to a file through a symlink", []tarEntry{dir("./"), dir("./t/"), regular("./t/f", "f\n"), symlink("./a", "t"), hardlink("./h", "./a/f")}, tarUnpacks, "", ErrUnsupported},
	{"hard link to a symlink through a symlink", []tarEntry{dir("./"), dir("./t/"), symlink("./a", "t"), symlink("./t/s", "x"), linkToSymlink("./h", "./a/s")}, tarUnpacks, "", ErrUnsupported},
	{"hard link to .. through a symlink", []tarEntry{dir("./"), dir("./d/"), dir("./d/t/"), regular("./f", "one\n"), regular("./d/f", "two\n"), symlink("./a", "d/t"), hardlink("./h", "./a/../f")}, tarUnpacks, "", ErrUnsupported},
	{"file through a hard link to a symlink", []tarEntry{dir("./"), dir("./t/"), symlink("./a", "t"), linkToSymlink("./b", "./a"), regular("./b/f", "f\n")}, tarUnpacks, "", ErrUnsupported},
	{"file through symlinks in a row", []tarEntry{dir("./"), dir("./t/"), dir("./t/d/"), symlink("./b", "./t//d/"), symlink("./a", "b"), regular("./a/f", "f\n")}, tarUnpacks, "", ErrUnsupported},
	{"file through a symlink of a file's path", []tarEntry{dir("./"), dir("./t/"), regular("./a", "one\n"), symlink("./a", "t"), regular("./a/f", "f\n")}, tarUnpacks, "", ErrUnsupported},
	{"file through a symlink that changes", []tarEntry{dir("./"), dir("./t/"), dir("./u/"), symlink("./a", "t"), regular("./a/f", "f\n"), symlink("./a", "u"), regular("./a/g", "g\n")}, tarUnpacks, "", ErrUnsupported},
	{"file through a symlink, then a file", []tarEntry{dir("./"), dir("./t/"), symlink("./a", "t"), regular("./a/f", "f\n"), regular("./a", "one\n")}, tarUnpacks, "", ErrUnsupported},
	{"file through a symlink, then a directory", []tarEntry{dir("./"), dir("./t/"), symlink("./a", "t"), regular("./a/f", "f\n"), dir("./a/"), regular("./a/g", "g\n")}, tarUnpacks, "", ErrUnsupported},
	{"file through a symlink, then a hard link to it", []tarEntry{dir("./"), dir("./t/"), symlink("./a", "t"), regular("./a/f", "f\n"), linkToSymlink("./b", "./a"), regular("./b/g", "g\n")}, tarUnpacks, "", ErrUnsupported},
	{"file through a symlink, then a symlink over a directory", []tarEntry{dir("./"), dir("./t/"), symlink("./a", "t"), regular("./a/f", "f\n"), dir("./b/"), symlink("./b", "t")}, tarUnpacks, "", ErrUnsupported},
	{"file over a directory of a symlink that is followed", []tarEntry{dir("./"), dir("./t/"), symlink("./t/s", "."), regular("./t/s/f", "f\n"), regular("./t", "one\n")}, tarFails, "", ErrUnsupported},
	{"symlink, then a directory of a file", []tarEntry{dir("./"), dir("./t/"), symlink("./a", "t"), dir("./a/"), regular("./a/f", "f\n")}, dpkgSame, "a drwxr-xr-x\na/f -rw-r--r-- \"f\\n\"\nt drwxr-xr-x", nil},
	{"directory ending in . of a symlink", []tarEntry{dir("./"), {name: "./t/", typ: '5', mode: 0o700}, symlink("./a", "t"), dir("./a/.")}, tarUnpacks, "", ErrUnsupported},
	{"file through a symlink that a file replaces", []tarEntry{dir("./"), dir("./t/"), symlink("./a", "t"), regular("./a", "one\n"), regular("./a/f", "f\n")}, tarFails, "", ErrCorrupt},
	{"file through a later symlink", []tarEntry{dir("./"), dir("./t/"), regular("./a/f", "f\n"), symlink("./a", "t")}, tarFails, "", ErrUnsupported},
	{"files through a symlink before and after it", []tarEntry{dir("./"), dir("./t/"), regular("./a/f", "f\n"), symlink("./a", "t"), regular("./a/g", "g\n")}, tarFails, "", ErrUnsupported},
	{"file through a later symlink, then a hard link to the file", []tarEntry{dir("./"), dir("./t/"), regular("./a/f", "f\n"), symlink("./a", "t"), hardlink("./h", "./a/f")}, tarFails, "", ErrUnsupported},
	{"file through a symlink to nothing", []tarEntry{dir("./"), symlink("./a", "t"), regular("./a/f", "f\n")}, tarFails, "", ErrUnsupported},
	{"file through a symlink to a later directory", []tarEntry{dir("./"), symlink("./a", "t"), regular("./a/f", "f\n"), dir("./t/")}, tarFails, "", ErrUnsupported},
	{"file through a symlink to a file", []tarEntry{dir("./"), regular("./t", "one\n"), symlink("./a", "t"), regular("./a/f", "f\n")}, tarFails, "", ErrUnsupported},
	{"file through a symlink to itself", []tarEntry{dir("./"), symlink("./a", "a"), regular("./a/f", "f\n")}, tarFails, "", ErrUnsupported},
	{"file through an absolute symlink", []tarEntry{dir("./"), dir("./t/"), symlink("./a", "/t"), regular("./a/f", "f\n")}, tarFails, "", ErrUnsupported},
	{"file through a symlink to ..", []tarEntry{dir("./"), dir("./t/"), dir("./d/"), symlink("./d/a", "../t"), regular("./d/a/f", "f\n")}, tarFails, "", ErrUnsupported},
	{"file through a symlink to a symlink to ..", []tarEntry{dir("./"), dir("./t/"), dir("./d/"), symlink("./d/b", "../t"), symlink("./d/a", "b"), regular("./d/a/f", "f\n")}, tarFails, "", ErrUnsupported},
	{"file through a symlink and ..", []tarEntry{dir("./"), dir("./t/"), symlink("./a", "t"), regular("./a/../f", "f\n")}, tarFails, "", ErrUnsupported},
	{"symlink through a symlink and ..", []tarEntry{dir("./"), dir("./t/"), symlink("./a", "t"), symlink("./a/../s", "x")}, tarFails, "", ErrUnsupported},
	// The archive can't tell what dpkg -i does with these, as that depends on what
	// the system has at the path of the symlink. TestUnpackThroughSymlinksOver has
	// them with other roots.
	{"file through a symlink to a directory in another", []tarEntry{dir("./"), dir("./usr/"), dir("./usr/lib/"), symlink("./lib", "usr/lib"), regular("./lib/x", "x\n")}, tarUnpacks, "", ErrUnsupported},
	{"file through a later symlink to a directory in another", []tarEntry{dir("./"), dir("./usr/"), dir("./usr/lib/"), regular("./lib/x", "x\n"), symlink("./lib", "usr/lib")}, tarFails, "", ErrUnsupported},
	{"symlink through a symlink to a directory in another", []tarEntry{dir("./"), dir("./usr/"), dir("./usr/lib/"), symlink("./lib", "usr/lib"), symlink("./lib/s", "x")}, tarUnpacks, "", ErrUnsupported},
	{"symlink through a later symlink to a directory in another", []tarEntry{dir("./"), dir("./usr/"), dir("./usr/lib/"), symlink("./lib/s", "x"), symlink("./lib", "usr/lib")}, tarFails, "", ErrUnsupported},
	// A directory can take the place of the symlink before an entry needs it, and
	// a symlink only needs it at the end.
	{"symlink through a later symlink, then a directory", []tarEntry{dir("./"), dir("./t/"), symlink("./a/s", "x"), symlink("./a", "t"), dir("./a/")}, dpkgSame, "a drwxr-xr-x\na/s Lrwxrwxrwx -> x\nt drwxr-xr-x", nil},
	{"symlink ending in . of a later directory", []tarEntry{dir("./"), symlink("./a/.", "x"), dir("./a/")}, dpkgSame, "a drwxr-xr-x", nil},
	{"symlink ending in . of a symlink", []tarEntry{dir("./"), dir("./t/"), symlink("./a", "t"), symlink("./a/.", "x")}, tarFails, "", ErrUnsupported},
	{"symlink ending in . of a later symlink", []tarEntry{dir("./"), dir("./t/"), symlink("./a/.", "x"), symlink("./a", "t")}, tarFails, "", ErrUnsupported},
	{"symlink ending in . of the directory of a later symlink", []tarEntry{dir("./"), symlink("./a/.", "x"), symlink("./a/s", "x")}, tarFails, "", ErrCorrupt},
	{"file through a symlink in a directory that was replaced", []tarEntry{dir("./"), dir("./t/"), dir("./a/"), symlink("./a/b", "../t"), fifo("./a"), dir("./a/"), regular("./a/b/f", "f\n"), dir("./a/b/")}, tarFails, "", ErrUnsupported},
	{"file through a symlink that a fifo replaces, in a directory that was replaced", []tarEntry{dir("./"), dir("./t/"), dir("./a/"), symlink("./a/b", "../t"), fifo("./a/b"), fifo("./a"), dir("./a/"), regular("./a/b/f", "f\n"), dir("./a/b/")}, tarFails, "", ErrUnsupported},
	{"symlink of a directory that a name leads out of", []tarEntry{dir("./"), dir("./t/"), regular("./a/../f", "f\n"), symlink("./a", "t")}, tarFails, "", ErrUnsupported},
	// A symlink doesn't make its parent before the end.
	{"directory ending in .. of the missing directory of a symlink", []tarEntry{dir("./"), symlink("./a/s", "x"), dir("./a/..")}, tarFails, "", ErrCorrupt},
	{"hard link through .. of the missing directory of a symlink", []tarEntry{dir("./"), regular("./f", "f\n"), symlink("./a/s", "x"), hardlink("./h", "./a/../f")}, tarUnpacks, "", ErrCorrupt},
	// A hard link can link to a symlink that is still to be unpacked. What is on
	// the path of the symlink matters once the hard link comes.
	{"hard link to a symlink that a directory replaces", []tarEntry{dir("./"), symlink("./a", "x"), dir("./a/"), linkToSymlink("./h", "./a")}, onlyData, "a drwxr-xr-x\nh Lrwxrwxrwx -> x", nil},
	{"hard link to a symlink through a symlink, then a directory", []tarEntry{dir("./"), dir("./t/"), symlink("./a", "t"), symlink("./a/s", "x"), linkToSymlink("./h", "./a/s"), dir("./a/")}, tarUnpacks, "", ErrUnsupported},
	{"hard link to a symlink through a symlink that a directory replaces", []tarEntry{dir("./"), dir("./t/"), symlink("./a", "t"), symlink("./a/s", "x"), dir("./a/"), linkToSymlink("./h", "./a/s")}, onlyData, "a drwxr-xr-x\na/s Lrwxrwxrwx -> x\nh Lrwxrwxrwx -> x = a/s\nt drwxr-xr-x", nil},
	{"hard link to a symlink through a later symlink, then a directory", []tarEntry{dir("./"), dir("./t/"), symlink("./a/s", "x"), symlink("./a", "t"), linkToSymlink("./h", "./a/s"), dir("./a/")}, tarFails, "", ErrUnsupported},
	{"hard link to a symlink, then a symlink and a directory on its path", []tarEntry{dir("./"), dir("./t/"), symlink("./a/s", "x"), linkToSymlink("./h", "./a/s"), symlink("./a", "t"), dir("./a/")}, onlyData, "a drwxr-xr-x\na/s Lrwxrwxrwx -> x\nh Lrwxrwxrwx -> x = a/s\nt drwxr-xr-x", nil},
	{"hard link to a symlink through a symlink after a file, then a directory", []tarEntry{dir("./"), dir("./t/"), regular("./a/f", "f\n"), symlink("./a", "t"), symlink("./a/s", "x"), linkToSymlink("./h", "./a/s"), dir("./a/")}, onlyData, "a drwxr-xr-x\na/f -rw-r--r-- \"f\\n\"\na/s Lrwxrwxrwx -> x\nh Lrwxrwxrwx -> x = a/s\nt drwxr-xr-x", nil},
	{"hard link to a symlink in a missing directory", []tarEntry{symlink("./a/s", "x"), linkToSymlink("./h", "./a/s")}, dpkgFails, "a drwxr-xr-x\na/s Lrwxrwxrwx -> x\nh Lrwxrwxrwx -> x = a/s", nil},
	{"hard link to a symlink in a directory that a fifo replaces, then the directory", []tarEntry{dir("./"), dir("./a/"), symlink("./a/s", "x"), fifo("./a"), linkToSymlink("./h", "./a/s"), dir("./a/")}, tarFails, "", ErrCorrupt},
	{"hard link to a symlink in a directory that is back after a fifo", []tarEntry{dir("./"), dir("./a/"), symlink("./a/s", "x"), fifo("./a"), dir("./a/"), linkToSymlink("./h", "./a/s")}, onlyData, "a drwxr-xr-x\na/s Lrwxrwxrwx -> x\nh Lrwxrwxrwx -> x = a/s", nil},
	{"hard link to a symlink through .. of its missing directory", []tarEntry{dir("./"), symlink("./a/../s", "x"), linkToSymlink("./h", "./a/../s")}, onlyData, "a drwxr-xr-x\nh Lrwxrwxrwx -> x\ns Lrwxrwxrwx -> x = h", nil},
	{"hard link to a symlink through .. of the missing directory of another", []tarEntry{dir("./"), symlink("./s", "x"), symlink("./a/t", "x"), linkToSymlink("./h", "./a/../s")}, dpkgFails, "a drwxr-xr-x\na/t Lrwxrwxrwx -> x\nh Lrwxrwxrwx -> x\ns Lrwxrwxrwx -> x = h", nil},
	{"hard link to a symlink through .. of a missing directory", []tarEntry{dir("./"), symlink("./s", "x"), linkToSymlink("./h", "./a/../s")}, tarUnpacks, "", ErrCorrupt},
	{"hard link to a symlink with a slash", []tarEntry{dir("./"), dir("./t/"), symlink("./a", "t"), hardlink("./h", "./a/")}, tarFails, "", ErrCorrupt},
	{"hard link to . of a symlink", []tarEntry{dir("./"), dir("./t/"), symlink("./a", "t"), hardlink("./h", "./a/.")}, tarFails, "", ErrCorrupt},
	{"newline in a name", []tarEntry{dir("./"), regular("./a\nb", "one\n")}, dpkgSame, "", ErrCorrupt},
	{"newline in a symlink's name", []tarEntry{dir("./"), symlink("./a\nb", "x")}, dpkgSame, "", ErrCorrupt},
	{"newline in a symlink's target", []tarEntry{dir("./"), symlink("./a", "x\ny")}, dpkgSame, "a Lrwxrwxrwx -> x\ny", nil},
	{"directory of data", []tarEntry{dir("./"), {name: "./d/", typ: '5', mode: 0o755, data: "data"}, regular("./b", "x\n")}, dpkgSame, "", ErrCorrupt},
	{"symlink of data", []tarEntry{dir("./"), {name: "./s", typ: '2', mode: 0o777, linkname: "t", data: "data"}, regular("./b", "x\n")}, dpkgSame, "", ErrCorrupt},
	{"contiguous file", []tarEntry{dir("./"), {name: "./a", typ: '7', mode: 0o644}}, dpkgSame, "", ErrCorrupt},
	{"pax header", []tarEntry{dir("./"), {name: "./PaxHeaders/a", typ: 'x', mode: 0o644, data: "11 path=a\n"}, regular("./a", "x")}, dpkgSame, "", ErrCorrupt},
}

// linkToSymlink returns a hard link of the mode of a symlink.
func linkToSymlink(name, target string) tarEntry {
	return tarEntry{name: name, typ: '1', mode: 0o777, linkname: target}
}

// TestUnpack checks that Data unpacks the data.tars of unpackCases as
// the cases describe, and that it warns where dpkg does something else.
// TestUnpackLikeDpkg checks the cases against dpkg.
func TestUnpack(t *testing.T) {
	for _, c := range unpackCases {
		t.Run(c.name, func(t *testing.T) {
			fsys, err := dataFS(t, "", tarBytes(c.entries...))
			if c.err != nil {
				_, gzipErr := dataFS(t, "gzip", tarBytes(c.entries...))
				for _, err := range []error{err, gzipErr} {
					if !errors.Is(err, c.err) {
						t.Errorf("Data: %v, want %v", err, c.err)
					}
				}
				if c.err != ErrUnsupported {
					return
				}
				// DataTar still has the entries in their order.
				rc, err := mustOpen(t, deb(t, "", controlTar(), tarBytes(c.entries...))).DataTar(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				defer rc.Close()
				b, err := io.ReadAll(rc)
				if err != nil {
					t.Fatal(err)
				}
				hs, _, err := readTar(b)
				if err != nil || len(hs) != len(c.entries) {
					t.Fatalf("DataTar has %d entries, %v, want %d", len(hs), err, len(c.entries))
				}
				for i, h := range hs {
					if h.Name != c.entries[i].name || h.Linkname != c.entries[i].linkname {
						t.Errorf("DataTar has %q to %q, want %q to %q", h.Name, h.Linkname, c.entries[i].name, c.entries[i].linkname)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("Data: %v", err)
			}
			if got := withoutOwners(describe(t, fsys)); got != c.want {
				t.Errorf("unpacked\n%s\nwant\n%s", got, c.want)
			}
			if fsys, err := dataFS(t, "gzip", tarBytes(c.entries...)); err != nil {
				t.Errorf("Data of a compressed member: %v", err)
			} else if got := withoutOwners(describe(t, fsys)); got != c.want {
				t.Errorf("unpacked a compressed member\n%s\nwant\n%s", got, c.want)
			}
			// The warnings tell what dpkg -i does with the case.
			list, cut := fsys.Warnings()
			differs := slices.ContainsFunc(list, func(w Warning) bool { return w.Kind == DpkgDiffers })
			if (len(list) > 0) != (c.dpkg != dpkgSame) || c.dpkg == dpkgDiffers && !differs || cut {
				t.Errorf("warnings %v", list)
			}
		})
	}
}

// TestUnpackLikeDpkg unpacks the data.tars of unpackCases with dpkg into
// a new root, and checks that Data unpacks them as dpkg -i does, or fails
// where it fails. Where only dpkg -i fails, it checks that Data unpacks
// them as GNU tar, which dpkg-deb -x runs. For other cases that dpkg -i fails,
// it checks whether GNU tar does.
func TestUnpackLikeDpkg(t *testing.T) {
	testtools.Need(t, "dpkg", "dpkg-deb")
	for _, c := range unpackCases {
		t.Run(c.name, func(t *testing.T) {
			pkg := deb(t, "", controlTar(), tarBytes(c.entries...))
			root, dpkgErr := unpackRoot(t, pkg)
			p := mustOpen(t, pkg)
			fsys, err := p.Data(context.Background(), newMemTemp)
			if !errors.Is(err, c.err) {
				t.Fatalf("Data: %v, want %v", err, c.err)
			}
			if c.dpkg == dpkgDiffers {
				if dpkgErr != nil {
					t.Fatalf("dpkg: %v, want it to unpack", dpkgErr)
				}
				if err == nil && withoutOwners(describe(t, fsys)) == describeDir(t, root) {
					t.Error("dpkg unpacks it as Data does")
				}
				return
			}
			switch c.dpkg {
			case tarUnpacks, tarFails, onlyData:
				out, tarErr := exec.Command("dpkg-deb", "-x", filepath.Join(filepath.Dir(root), "p.deb"), filepath.Join(t.TempDir(), "root")).CombinedOutput()
				if (err == nil) != (c.dpkg == onlyData) || dpkgErr == nil || (tarErr == nil) != (c.dpkg == tarUnpacks) {
					t.Fatalf("Data: %v, dpkg: %v, and GNU tar: %v: %s", err, dpkgErr, tarErr, out)
				}
				return
			}
			if c.dpkg != dpkgSame {
				if dpkgErr == nil || err != nil {
					t.Fatalf("Data: %v, and dpkg: %v, want only dpkg to fail", err, dpkgErr)
				}
				got, want := withoutOwners(describe(t, fsys)), describeDir(t, extractRoot(t, pkg))
				if (got == want) != (c.dpkg == dpkgFails) {
					t.Errorf("unpacked\n%s\nand GNU tar\n%s", got, want)
				}
				return
			}
			if (err != nil) != (dpkgErr != nil) {
				t.Fatalf("Data: %v, but dpkg: %v", err, dpkgErr)
			}
			if err != nil {
				return
			}
			if got, want := withoutOwners(describe(t, fsys)), describeDir(t, root); got != want {
				t.Errorf("unpacked\n%s\nwant\n%s", got, want)
			}
		})
	}
}

// TestNameLength checks the limits of Linux on the length of names and of
// link targets, for both members. Where dpkg-deb is installed, it checks
// that GNU tar extracts the names that Open takes in the control member and
// fails for the others, except where that depends on the system.
func TestNameLength(t *testing.T) {
	haveDpkg := testtools.Have(t, "dpkg-deb")
	// path returns a path of n bytes, with elements of up to 200 bytes.
	path := func(n int) string {
		return strings.Repeat(strings.Repeat("d", 199)+"/", (n-1)/200) + strings.Repeat("f", (n-1)%200+1)
	}
	link := func(typ byte, target string) []tarEntry {
		return []tarEntry{longName('K', target), {name: "./x", typ: typ, mode: 0o777}}
	}
	named := func(name string) []tarEntry {
		return []tarEntry{longName('L', name), regular("./x", "x")}
	}
	for _, c := range []struct {
		name    string
		entries []tarEntry
		// data and control tell whether each member can have the entries.
		// GNU tar extracts to a relative path, whose limit is that of the
		// name as spelled and not of the path with a slash.
		data, control bool
		// varies is set where the result of GNU tar depends on the system. Some
		// file systems don't take a symlink to 4095 bytes, and GNU tar extracts
		// some longer paths where it has the fix for CVE-2025-45582.
		varies bool
	}{
		{"element of 255 bytes", named("./" + strings.Repeat("e", 255)), true, true, false},
		{"element of 256 bytes", named("./" + strings.Repeat("e", 256)), false, false, false},
		{"directory of 256 bytes", named("./" + strings.Repeat("e", 256) + "/x"), false, false, false},
		{"path of 4093 bytes", named("./" + path(4093)), true, true, false},
		{"path of 4094 bytes", named("./" + path(4094)), true, false, true},
		{"path of 4095 bytes", named("./" + path(4095)), false, false, true},
		{"path of 4094 bytes without ./", named(path(4094)), true, true, false},
		{"path of 4095 bytes without ./", named(path(4095)), false, true, false},
		{"path of 4096 bytes without ./", named(path(4096)), false, false, true},
		{"name of 4095 bytes with slashes after its .", named("." + strings.Repeat("/", 4093) + "f"), true, true, false},
		{"name of 4096 bytes with slashes after its .", named("." + strings.Repeat("/", 4094) + "f"), true, false, true},
		{"slashes before a name", named(strings.Repeat("/", 5000) + "f"), true, true, false},
		{"slashes after the name of a directory", []tarEntry{longName('L', "./d"+strings.Repeat("/", 5000)), dir("x")}, true, true, false},
		{"path of many directories", named("./" + strings.Repeat("d/", 2046) + "f"), true, true, false},
		{"path of too many directories", named("./" + strings.Repeat("d/", 2048) + "f"), false, false, false},
		{"symlink to 4095 bytes", link('2', path(4095)), true, true, true},
		{"symlink to 4096 bytes", link('2', path(4096)), false, false, false},
		{"hard link to 4095 bytes", append([]tarEntry{regular("./a", "a")}, link('1', strings.Repeat("./", 2047)+"a")...), true, true, false},
		{"hard link to 4097 bytes", append([]tarEntry{regular("./a", "a")}, link('1', strings.Repeat("./", 2048)+"a")...), false, false, true},
		{"hard link to 4095 bytes after ..", append([]tarEntry{regular("./a", "a")}, link('1', "x/../"+strings.Repeat("./", 2047)+"a")...), false, true, false},
		{"hard link to 4097 bytes after ..", append([]tarEntry{regular("./a", "a")}, link('1', "x/../"+strings.Repeat("./", 2048)+"a")...), false, false, true},
		{"hard link to a name after .. and slashes", append([]tarEntry{regular("./a", "a")}, link('1', ".."+strings.Repeat("/", 5000)+"a")...), false, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			tarball := tarBytes(append([]tarEntry{dir("./"), regular("./control", controlFile)}, c.entries...)...)
			for _, m := range []struct {
				name          string
				control, data []byte
				ok            bool
			}{{"data", controlTar(), tarball, c.data}, {"control", tarball, dataTar, c.control}} {
				pkg := deb(t, "", m.control, m.data)
				p, err := open(pkg)
				if err == nil {
					_, err = p.Data(context.Background(), newMemTemp)
				}
				if m.ok && err != nil || !m.ok && !errors.Is(err, ErrCorrupt) {
					t.Errorf("%s: %v, want success %v", m.name, err, m.ok)
				}
				if err != nil && len(err.Error()) > 1000 {
					t.Errorf("%s: error of %d bytes", m.name, len(err.Error()))
				}
				if !haveDpkg || c.varies || m.ok != c.control {
					continue
				}
				debFile := filepath.Join(t.TempDir(), "p.deb")
				if err := os.WriteFile(debFile, pkg, 0o644); err != nil {
					t.Fatal(err)
				}
				flag := map[string]string{"data": "-x", "control": "-e"}[m.name]
				out, err := exec.Command("dpkg-deb", flag, debFile, filepath.Join(t.TempDir(), "root")).CombinedOutput()
				if (err == nil) != m.ok {
					t.Errorf("dpkg-deb %s: %v, want success %v: %.300s", flag, err, m.ok, out)
				}
			}
		})
	}
}

// TestDeviceNumbers checks that Data and Open fail for a device with numbers
// that Linux doesn't take. Where dpkg is installed, it checks that dpkg fails
// for the same numbers. It fails for the others too when it doesn't run as
// root, but with another error.
func TestDeviceNumbers(t *testing.T) {
	haveDpkg := testtools.Have(t, "dpkg")
	for _, c := range []struct {
		typ          byte
		major, minor int64
		ok           bool
	}{
		{TypeChar, 4095, 1048575, true},
		{TypeChar, 4096, 0, false},
		{TypeBlock, 4096, 0, false},
		{TypeBlock, 0, 1048576, false},
	} {
		t.Run(fmt.Sprintf("%c %d %d", c.typ, c.major, c.minor), func(t *testing.T) {
			tarball := tarBytes(dir("./"), regular("./control", controlFile), device("./d", c.typ, c.major, c.minor))
			pkg := deb(t, "", controlTar(), tarball)
			_, err := mustOpen(t, pkg).Data(context.Background(), newMemTemp)
			_, openErr := open(deb(t, "", tarball, dataTar))
			for _, err := range []error{err, openErr} {
				if c.ok && err != nil || !c.ok && !errors.Is(err, ErrCorrupt) {
					t.Errorf("%v, want success %v", err, c.ok)
				}
			}
			if !haveDpkg {
				return
			}
			_, err = unpackRoot(t, pkg)
			if invalid := err != nil && strings.Contains(err.Error(), "Invalid argument"); invalid == c.ok {
				t.Errorf("dpkg: %v, want it to take the numbers %v", err, c.ok)
			}
		})
	}
}

// TestUnpackMissingParents checks data.tars with entries whose parent
// directories are missing. dpkg -i fails to unpack them, and Data makes
// the parents as directories.
func TestUnpackMissingParents(t *testing.T) {
	haveDpkg := testtools.Have(t, "dpkg")
	for _, c := range []struct {
		name    string
		entries []tarEntry
		want    string
	}{
		{"file", []tarEntry{regular("./a/b/c", "c")}, "a drwxr-xr-x 0:0\na/b drwxr-xr-x 0:0\na/b/c -rw-r--r-- 0:0 \"c\""},
		{"symlink", []tarEntry{symlink("./a/s", "t")}, "a drwxr-xr-x 0:0\na/s Lrwxrwxrwx 0:0 -> t"},
		{"name through ..", []tarEntry{regular("./a/../x", "x")}, "a drwxr-xr-x 0:0\nx -rw-r--r-- 0:0 \"x\""},
		{"directory before its parent", []tarEntry{dir("./a/b/"), {name: "./a/", typ: '5', mode: 0o700, uid: 7}}, "a drwx------ 7:0\na/b drwxr-xr-x 0:0"},
		{"file, then the symlink and the directory of its parent", []tarEntry{dir("./t/"), regular("./a/f", "f"), symlink("./a", "t"), dir("./a/")}, "a drwxr-xr-x 0:0\na/f -rw-r--r-- 0:0 \"f\"\nt drwxr-xr-x 0:0"},
		{"files before and after the symlink of their parent, then the directory", []tarEntry{dir("./t/"), regular("./a/f", "f"), symlink("./a", "t"), regular("./a/g", "g"), dir("./a/")}, "a drwxr-xr-x 0:0\na/f -rw-r--r-- 0:0 \"f\"\na/g -rw-r--r-- 0:0 \"g\"\nt drwxr-xr-x 0:0"},
		{"file, then the symlink of its parent, a hard link to the file and the directory", []tarEntry{dir("./t/"), regular("./a/f", "f"), symlink("./a", "t"), hardlink("./h", "./a/f"), dir("./a/")}, "a drwxr-xr-x 0:0\na/f -rw-r--r-- 0:0 \"f\"\nh -rw-r--r-- 0:0 \"f\" = a/f\nt drwxr-xr-x 0:0"},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, compression := range []string{"", "gzip"} {
				fsys, err := dataFS(t, compression, tarBytes(c.entries...))
				if err != nil {
					t.Fatal(err)
				}
				if got := describe(t, fsys); got != c.want {
					t.Errorf("unpacked\n%s\nwant\n%s", got, c.want)
				}
				if list, _ := fsys.Warnings(); len(list) != 1 || list[0].Kind != DpkgFails {
					t.Errorf("warnings %v, want that dpkg fails", list)
				}
			}
			if !haveDpkg {
				return
			}
			if _, err := unpackRoot(t, deb(t, "", controlTar(), tarBytes(c.entries...))); err == nil {
				t.Error("dpkg unpacks it")
			}
		})
	}

	// A name with .. at the root stays there, where dpkg -i with --root
	// unpacks it above the root.
	fsys, err := dataFS(t, "", tarBytes(dir("./"), regular("./../x", "x"), symlink("../../s", "x")))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := describe(t, fsys), "s Lrwxrwxrwx 0:0 -> x\nx -rw-r--r-- 0:0 \"x\""; got != want {
		t.Errorf("unpacked\n%s\nwant\n%s", got, want)
	}
}

// TestUnpackThroughManySymlinks checks that Data unpacks no file through the
// longest chain of symlinks that Linux follows, or a longer one. It checks that
// the FS of the chain follows as many. Where dpkg-deb is installed, it checks
// that GNU tar extracts the file through the first chain only, and that Linux
// follows the same symlinks once they are extracted.
func TestUnpackThroughManySymlinks(t *testing.T) {
	haveDpkg := testtools.Have(t, "dpkg-deb")
	for n, ok := range map[int]bool{maxLinks: true, maxLinks + 1: false} {
		entries := []tarEntry{dir("./"), dir("./0/")}
		for i := range n {
			entries = append(entries, symlink(fmt.Sprintf("./%d", i+1), fmt.Sprint(i)))
		}
		last := fmt.Sprint(n)
		through := deb(t, "", controlTar(), tarBytes(append(slices.Clone(entries), regular("./"+last+"/f", "f"))...))
		if _, err := mustOpen(t, through).Data(context.Background(), newMemTemp); !errors.Is(err, ErrUnsupported) {
			t.Errorf("%d symlinks: Data of a file through them: %v, want %v", n, err, ErrUnsupported)
		}
		pkg := deb(t, "", controlTar(), tarBytes(append(entries, regular("./0/f", "f"))...))
		fsys, err := mustOpen(t, pkg).Data(context.Background(), newMemTemp)
		if err != nil {
			t.Fatalf("%d symlinks: %v", n, err)
		}
		if b, err := fsys.ReadFile(last + "/f"); ok && (err != nil || string(b) != "f") || !ok && !errors.Is(err, ErrLoop) {
			t.Errorf("%d symlinks: ReadFile: %q, %v, want success %v", n, b, err, ok)
		}
		if !haveDpkg {
			continue
		}
		if b, err := os.ReadFile(filepath.Join(extractRoot(t, pkg), last, "f")); (err == nil) != ok {
			t.Errorf("%d symlinks: read %q from what GNU tar extracts, %v, want success %v", n, b, err, ok)
		}
		debFile := filepath.Join(t.TempDir(), "p.deb")
		if err := os.WriteFile(debFile, through, 0o644); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("dpkg-deb", "-x", debFile, filepath.Join(t.TempDir(), "root")).CombinedOutput()
		if (err == nil) != ok {
			t.Errorf("%d symlinks: dpkg-deb: %v, want success %v: %s", n, err, ok, out)
		}
	}
}

// TestUnpackThroughSymlinksOver checks that Data fails for an entry whose path
// goes through a symlink of the package, in either order. Where dpkg is
// installed, it checks that dpkg unpacks the same package in a way that depends
// on what the root has, or fails.
func TestUnpackThroughSymlinksOver(t *testing.T) {
	haveDpkg := testtools.Have(t, "dpkg")
	file, link := regular("./lib/x", "x"), symlink("./lib/x", "y")
	pkgOf := func(version, compression string, entries ...tarEntry) []byte {
		ctrl := tarBytes(regular("./control", strings.Replace(controlFile, "Version: 1.0", "Version: "+version, 1)))
		return deb(t, compression, ctrl, tarBytes(append([]tarEntry{dir("./"), dir("./usr/"), dir("./usr/lib/")}, entries...)...))
	}
	lib := symlink("./lib", "usr/lib")
	for _, c := range []struct {
		name string
		have map[string]string
		// upgrade is set to install an earlier version of the package first, which
		// only has the symlink.
		upgrade bool
		// file is the path that dpkg installs the file or symlink to, or "" where
		// it fails. It is only that for a symlink that comes before lib.
		file string
		// late is what file is for a symlink that comes after lib.
		late string
		// lib is the target of the symlink that the root has at lib afterwards, or
		// "" when something else is there.
		lib string
	}{
		{"empty root", nil, false, "", "", ""},
		{"the same symlink", map[string]string{"usr/lib/": "", "lib": "->usr/lib"}, false, "usr/lib/x", "usr/lib/x", "usr/lib"},
		{"a directory", map[string]string{"lib/": ""}, false, "lib/x", "lib/x", ""},
		{"another symlink", map[string]string{"old/": "", "lib": "->old"}, false, "old/x", "", "usr/lib"},
		{"an earlier version", nil, true, "usr/lib/x", "usr/lib/x", "usr/lib"},
	} {
		for _, p := range []struct {
			name    string
			entries []tarEntry
			file    string
		}{
			{"file after the symlink", []tarEntry{lib, file}, c.file},
			{"file before the symlink", []tarEntry{file, lib}, c.file},
			{"symlink after the symlink", []tarEntry{lib, link}, c.late},
			{"symlink before the symlink", []tarEntry{link, lib}, c.file},
		} {
			t.Run(c.name+", "+p.name, func(t *testing.T) {
				pkg := pkgOf("2.0", "", p.entries...)
				for _, b := range [][]byte{pkg, pkgOf("2.0", "gzip", p.entries...)} {
					if _, err := mustOpen(t, b).Data(context.Background(), newMemTemp); !errors.Is(err, ErrUnsupported) {
						t.Errorf("Data: %v, want %v", err, ErrUnsupported)
					}
				}
				if !haveDpkg {
					return
				}
				var root string
				var err error
				if c.upgrade {
					if root, err = unpackRoot(t, pkgOf("1.0", "", lib)); err != nil {
						t.Fatal(err)
					}
					if err := runDpkg(root, "--configure", "-a"); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(filepath.Dir(root), "p.deb"), pkg, 0o644); err != nil {
						t.Fatal(err)
					}
					err = runDpkg(root, "--unpack", filepath.Join(filepath.Dir(root), "p.deb"))
				} else {
					root, err = unpackOver(t, pkg, c.have)
				}
				if (err != nil) != (p.file == "") {
					t.Fatalf("dpkg: %v, want it to unpack to %q", err, p.file)
				}
				if err != nil {
					return
				}
				if _, err := os.Lstat(filepath.Join(root, p.file)); err != nil {
					t.Errorf("dpkg: %v\n%s", err, describeDir(t, root))
				}
				if target, _ := os.Readlink(filepath.Join(root, "lib")); target != c.lib {
					t.Errorf("dpkg has a symlink lib to %q, want %q", target, c.lib)
				}
			})
		}
	}
}

// TestUnpackModTime checks the times of what dpkg -i unpacks. A
// directory takes the time of its first entry, and a file and its hard
// links take the time of the last entry.
func TestUnpackModTime(t *testing.T) {
	testtools.Need(t, "dpkg")
	entries := []tarEntry{
		dir("./"),
		{name: "./d/", typ: '5', mode: 0o755, mtime: 1000},
		{name: "./d/", typ: '5', mode: 0o755, mtime: 2000},
		{name: "./f", typ: '0', mode: 0o644, data: "f", mtime: 3000},
		{name: "./h", typ: '1', mode: 0o640, linkname: "./f", mtime: 4000},
	}
	pkg := deb(t, "", controlTar(), tarBytes(entries...))
	root, err := unpackRoot(t, pkg)
	if err != nil {
		t.Fatal(err)
	}
	fsys, err := mustOpen(t, pkg).Data(context.Background(), newMemTemp)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"d", "f", "h"} {
		want, err := os.Lstat(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		got, err := fsys.Lstat(name)
		if err != nil {
			t.Fatal(err)
		}
		if !got.ModTime().Equal(want.ModTime()) || got.Mode() != want.Mode() {
			t.Errorf("%s: %v %v, want %v %v", name, got.ModTime(), got.Mode(), want.ModTime().In(time.UTC), want.Mode())
		}
	}
}

// listFS lists the paths of the FS with their types, modes, data and link
// targets, quoting each path, as names may have a newline.
func listFS(t *testing.T, fsys *FS) []string {
	t.Helper()
	var lines []string
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == "." {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		line := fmt.Sprintf("%q %v", p, info.Mode())
		switch {
		case info.Mode().IsRegular():
			b, err := fsys.ReadFile(p)
			if err != nil {
				return err
			}
			line += fmt.Sprintf(" %q", b)
		case info.Mode()&fs.ModeSymlink != 0:
			target, err := fsys.ReadLink(p)
			if err != nil {
				return err
			}
			line += " -> " + target
		}
		lines = append(lines, line)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(lines)
	return lines
}

// listDir lists the tree in dir as listFS lists an FS.
func listDir(t *testing.T, dir string) []string {
	t.Helper()
	var lines []string
	err := filepath.WalkDir(dir, func(full string, d fs.DirEntry, err error) error {
		if err != nil || full == dir {
			return err
		}
		rel, err := filepath.Rel(dir, full)
		if err != nil {
			return err
		}
		info, err := os.Lstat(full)
		if err != nil {
			return err
		}
		line := fmt.Sprintf("%q %v", filepath.ToSlash(rel), info.Mode())
		switch {
		case info.Mode().IsRegular():
			b, err := os.ReadFile(full)
			if err != nil {
				return err
			}
			line += fmt.Sprintf(" %q", b)
		case info.Mode()&fs.ModeSymlink != 0:
			target, err := os.Readlink(full)
			if err != nil {
				return err
			}
			line += " -> " + target
		}
		lines = append(lines, line)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(lines)
	return lines
}

// TestControlRules checks that Open lays out a control member as GNU tar
// extracts it, and fails where GNU tar fails. Where dpkg-deb is installed,
// it compares the tree with the one that dpkg-deb -e extracts with GNU tar,
// and checks that dpkg-deb -f reads the control file.
func TestControlRules(t *testing.T) {
	haveDpkg := testtools.Have(t, "dpkg-deb")
	for _, c := range []struct {
		name    string
		entries []tarEntry
		fail    bool
	}{
		{"newline in a name", []tarEntry{regular("./x\ny", "z")}, false},
		{"file, then directory", []tarEntry{regular("./x", "1"), dir("./x/")}, false},
		{"file over an empty directory", []tarEntry{dir("./x/"), regular("./x", "1")}, false},
		{"file over a directory of a directory", []tarEntry{dir("./x/"), dir("./x/y/"), regular("./x", "1")}, true},
		{"file over a directory of a symlink", []tarEntry{dir("./x/"), symlink("./x/s", "file"), regular("./x", "1"), dir("./x/")}, true},
		{"fifo over a directory of a hard link to a symlink", []tarEntry{symlink("./s", "file"), dir("./x/"), linkToSymlink("./x/s", "./s"), fifo("./x"), dir("./x/")}, true},
		{"fifo over a directory of a fifo", []tarEntry{dir("./x/"), fifo("./x/y"), fifo("./x")}, true},
		{"hard link over a directory of a file", []tarEntry{dir("./x/"), regular("./x/y", "1"), hardlink("./x", "./control")}, true},
		{"symlink of the root", []tarEntry{symlink("./", "x")}, true},
		{"symlink ending in . of a directory", []tarEntry{dir("./x/"), symlink("./x/.", "y")}, true},
		{"directory twice", []tarEntry{dir("./x/"), {name: "./x/", typ: '5', mode: 0o700}}, false},
		{"directory twice, by the name of its .", []tarEntry{dir("./x/"), {name: "./x/.", typ: '5', mode: 0o700}}, false},
		{"directory after its file", []tarEntry{regular("./x/y", "1"), {name: "./x/", typ: '5', mode: 0o700}}, false},
		{"directory ending in // of a missing directory", []tarEntry{dir("./d//")}, false},
		{"name of ..", []tarEntry{dir("./..")}, true},
		{"name through ..", []tarEntry{dir("./d/"), regular("./d/../control", "x")}, true},
		{"names of dots", []tarEntry{regular("./..x", "1"), regular("./x..", "2")}, false},
		{"hard link", []tarEntry{regular("./x", "x"), {name: "./y", typ: '1', mode: 0o600, linkname: "./x"}}, false},
		{"hard link of another spelling", []tarEntry{dir("./d/"), regular("./d/x", "x"), hardlink("./y", "./d/./x")}, false},
		{"hard link to a missing file", []tarEntry{hardlink("./y", "./missing")}, true},
		{"hard link to itself", []tarEntry{regular("./x", "x"), hardlink("./x", "./x")}, false},
		{"hard link of a directory to itself", []tarEntry{{name: "./d/", typ: '5', mode: 0o700}, hardlink("./d", "./d"), hardlink("./d/", "d/."), hardlink("./", "/")}, false},
		{"hard link of a directory to itself by 4095 bytes", []tarEntry{longName('K', "."+strings.Repeat("/", 4094)), hardlink(".", "")}, false},
		{"hard link of a directory to itself by 4096 bytes", []tarEntry{longName('K', "."+strings.Repeat("/", 4095)), hardlink(".", "")}, true},
		{"hard link of a directory to itself from 4095 bytes", []tarEntry{dir("./d/"), longName('L', "."+strings.Repeat("/", 4093)+"d"), hardlink("", "./d")}, false},
		{"hard link of a directory to itself from 4096 bytes", []tarEntry{dir("./d/"), longName('L', "."+strings.Repeat("/", 4094)+"d"), hardlink("", "./d")}, true},
		{"hard link to another directory", []tarEntry{dir("./d/"), dir("./e/"), hardlink("./e", "./d")}, true},
		{"hard link to a directory", []tarEntry{dir("./d/"), hardlink("./e", "./d")}, true},
		{"hard link to a symlink", []tarEntry{symlink("./s", "control"), hardlink("./y", "./s")}, false},
		{"hard link through .. to a file of the root", []tarEntry{dir("./d/"), regular("./x", "x"), hardlink("./y", "./d/../x")}, false},
		{"hard link through .. to another file", []tarEntry{dir("./d/"), dir("./d/e/"), regular("./d/x", "x"), hardlink("./y", "./d/e/../x")}, true},
		{"symlink of an empty target", []tarEntry{symlink("./s", "")}, true},
		{"symlinks", []tarEntry{dir("./d/"), symlink("./d/s", "../control"), symlink("./t", "d/s"), symlink("./u", "missing"), symlink("./v", ".")}, false},
		{"damaged header without a name", []tarEntry{{typ: '0', mode: 0o644, editSum: func(h []byte) { h[200] = 1 }}}, true},
		{"mode of junk", []tarEntry{{name: "./x", typ: '0', edit: field(100, "0644x\x00\x00\x00")}}, true},
		{"mode of spaces", []tarEntry{{name: "./x", typ: '0', edit: field(100, "        ")}}, true},
		{"mode of junk in the header of a long name", []tarEntry{{name: "././@LongLink", typ: 'L', data: "./y\x00", edit: field(100, "0644x\x00\x00\x00")}, regular("./x", "1")}, false},
		{"end within a long name", []tarEntry{{name: "././@LongLink", typ: 'L', size: new(int64(5000))}}, true},
		{"directory without a name", []tarEntry{{typ: '5', mode: 0o700}}, false},
		{"file without a name", []tarEntry{regular("", "x")}, true},
		{"hard link without a name", []tarEntry{hardlink("", "./control")}, true},
		{"symlink without a name", []tarEntry{symlink("", "control")}, true},
		{"fifo without a name", []tarEntry{fifo("")}, true},
		{"long name without a name of its own", []tarEntry{{typ: 'L', data: "./y\x00"}, regular("./x", "1")}, false},
		{"empty long name of a file", []tarEntry{{name: "././@LongLink", typ: 'L'}, regular("./x", "1")}, true},
		{"empty long name of a directory", []tarEntry{{name: "././@LongLink", typ: 'L'}, {name: "./x", typ: '5', mode: 0o700}}, false},
		// GNU tar doesn't end a long name at its size, which would hide the
		// names of these files.
		{"maintainer script by a long name past its size", []tarEntry{cutName('L', "./postinst", 6), {name: "x", typ: '0', mode: 0o755, data: "#!/bin/sh\n"}}, false},
		{"control file by a long name past its size", []tarEntry{cutName('L', "./control", 8), regular("x", strings.Replace(controlFile, "1.0", "9.9", 1))}, false},
		{"long link target past its size", []tarEntry{cutName('K', "control", 3), symlink("./s", "x")}, false},
		{"long name past its size that fills its block", []tarEntry{cutName('L', "./"+strings.Repeat("d/", 254)+"f", 509), regular("x", "1")}, false},
		{"long name past its size without a NUL byte", []tarEntry{cutName('L', "./"+strings.Repeat("n", 510), 5), regular("x", "1")}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctrl := tarBytes(append([]tarEntry{dir("./"), regular("./control", controlFile)}, c.entries...)...)
			pkg := deb(t, "", ctrl, dataTar)
			p, err := open(pkg)
			if c.fail {
				if !errors.Is(err, ErrCorrupt) {
					t.Fatalf("Open: %v, want ErrCorrupt", err)
				}
			} else if err != nil {
				t.Fatalf("Open: %v", err)
			}
			if !haveDpkg {
				return
			}
			e, dpkgErr := extractControl(t, pkg)
			if c.fail {
				// GNU tar extracts this one where it has the fix for CVE-2025-45582.
				if dpkgErr == nil && c.name != "hard link of a directory to itself from 4096 bytes" {
					t.Error("dpkg-deb -e extracts it")
				}
				return
			}
			if dpkgErr != nil {
				t.Fatalf("dpkg-deb -e: %v", dpkgErr)
			}
			if got, want := listFS(t, p.Control()), listDir(t, e); !slices.Equal(got, want) {
				t.Errorf("control member\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			if out, err := exec.Command("dpkg-deb", "-f", filepath.Join(filepath.Dir(e), "p.deb"), "Package").Output(); err != nil || string(out) != "test\n" {
				t.Errorf("dpkg-deb -f: %q, %v", out, err)
			}
		})
	}
}

// TestControlTypes checks which error the types of entries have that go-deb
// doesn't read. Open returns ErrUnsupported for the ones that GNU tar extracts
// or takes as a description of other entries, and ErrCorrupt for one that it
// fails on. Data returns ErrCorrupt for all of them, as dpkg refuses them. Where
// dpkg is installed, it checks the control members with dpkg-deb and the data
// members with dpkg.
func TestControlTypes(t *testing.T) {
	haveDpkg := testtools.Have(t, "dpkg")
	for _, c := range []struct {
		name string
		e    tarEntry
		want error
	}{
		{"pax header", tarEntry{name: "./PaxHeaders/x", typ: 'x', data: "19 path=./postinst\n"}, ErrUnsupported},
		{"pax header without a name", tarEntry{typ: 'x', data: "19 path=./postinst\n"}, ErrUnsupported},
		{"pax header with an owner that isn't a number", tarEntry{name: "./PaxHeaders/x", typ: 'x', data: "19 path=./postinst\n", edit: field(108, "junk")}, ErrUnsupported},
		{"global pax header", tarEntry{name: "pax_global_header", typ: 'g', data: "13 comment=x\n"}, ErrUnsupported},
		{"Solaris extended header", tarEntry{name: "./x", typ: 'X'}, ErrUnsupported},
		{"Solaris ACL", tarEntry{name: "./x", typ: 'A'}, ErrUnsupported},
		{"volume label", tarEntry{name: "label", typ: 'V'}, ErrUnsupported},
		{"sparse file", tarEntry{name: "./x", typ: 'S', mode: 0o644}, ErrUnsupported},
		{"directory of a dump", tarEntry{name: "./x", typ: 'D', mode: 0o755}, ErrUnsupported},
		{"file of another volume", tarEntry{name: "./x", typ: 'M', mode: 0o644}, ErrCorrupt},
		{"contiguous file", tarEntry{name: "./x", typ: '7', mode: 0o644}, ErrUnsupported},
		{"unknown type", tarEntry{name: "./x", typ: 'Z', mode: 0o644}, ErrUnsupported},
	} {
		t.Run(c.name, func(t *testing.T) {
			entries := []tarEntry{dir("./"), c.e, regular("./control", controlFile)}
			pkg := deb(t, "", tarBytes(entries...), dataTar)
			if _, err := open(pkg); !errors.Is(err, c.want) {
				t.Errorf("Open: %v, want %v", err, c.want)
			}
			data := deb(t, "", controlTar(), tarBytes(entries...))
			if _, err := mustOpen(t, data).Data(context.Background(), nil); !errors.Is(err, ErrCorrupt) {
				t.Errorf("Data: %v, want ErrCorrupt", err)
			}
			if !haveDpkg {
				return
			}
			if _, err := extractControl(t, pkg); (err != nil) != (c.want == ErrCorrupt) {
				t.Errorf("dpkg-deb -e: %v, want it to fail: %v", err, c.want == ErrCorrupt)
			}
			if _, err := unpackRoot(t, data); err == nil {
				t.Error("dpkg unpacks the data member")
			}
		})
	}
}

// TestControlEnd checks how a control member may end. GNU tar ignores a part of
// a block after the last entry, but not one within an entry or one that is all
// of the member. Where dpkg-deb is installed, it checks that.
func TestControlEnd(t *testing.T) {
	haveDpkg := testtools.Have(t, "dpkg-deb")
	ctrl := tarRaw(dir("./"), regular("./control", controlFile))
	long := tarRaw(dir("./"), regular("./control", controlFile), longName('L', "./x"))
	stray := func(b []byte, n int) []byte { return append(slices.Clone(b), strings.Repeat("x", n)...) }
	for _, c := range []struct {
		name string
		ctrl []byte
		fail bool
	}{
		{"no blocks of zeros", ctrl, false},
		{"stray byte", stray(ctrl, 1), false},
		{"most of a block", stray(ctrl, blockSize-1), false},
		{"stray bytes after a long name", stray(long, 5), false},
		{"end after a long name", long, false},
		{"end within a long name", long[:len(long)-blockSize/2], true},
		{"end within the data of a file", ctrl[:len(ctrl)-blockSize/2], true},
		{"stray bytes alone", stray(nil, 5), true},
	} {
		t.Run(c.name, func(t *testing.T) {
			pkg := deb(t, "", c.ctrl, dataTar)
			p, err := open(pkg)
			if c.fail != errors.Is(err, ErrCorrupt) || !c.fail && err != nil {
				t.Errorf("Open: %v, want it to fail: %v", err, c.fail)
			}
			if err == nil {
				if b, err := p.Control().ReadFile("control"); err != nil || string(b) != controlFile {
					t.Errorf("control file %q, %v", b, err)
				}
			}
			if !haveDpkg {
				return
			}
			if _, err := extractControl(t, pkg); (err != nil) != c.fail {
				t.Errorf("dpkg-deb -e: %v, want it to fail: %v", err, c.fail)
			}
		})
	}
}

// TestControlNumbers checks that Open and NewControlReader read the numbers in
// the headers of a control member as GNU tar does, also when another io.Reader
// wraps the member. Where dpkg-deb is installed, it compares them with the file
// that dpkg-deb -e extracts, other than the owner, which needs root, and a time
// that doesn't fit in 32 bits.
func TestControlNumbers(t *testing.T) {
	haveDpkg := testtools.Have(t, "dpkg-deb")
	const mode, uid, gid, size, mtime = 100, 108, 116, 124, 136
	// base256 returns a field of 12 bytes that starts with first and ends in n,
	// with fill between them.
	base256 := func(first, fill string, n uint64) string {
		return first + strings.Repeat(fill, 3) + string(binary.BigEndian.AppendUint64(nil, n))
	}
	for _, c := range []struct {
		off int
		// field is written to off, over the bytes that a header has there.
		field string
		want  int64
		fail  bool
	}{
		{off: mode, field: "0600\x00xyz", want: 0o600},
		{off: mode, field: "0600 xyz", want: 0o600},
		{off: mode, field: "0600\txyz", want: 0o600},
		{off: mode, field: "\x000000600", want: 0o600},
		{off: mode, field: "\x00 \t 0600", want: 0o600},
		{off: mode, field: "\t0600\x00\x00\x00", want: 0o600},
		{off: mode, field: "00000600", want: 0o600},
		{off: mode, field: "\x80\x01\x00\x00\x00\x00\x01\x80", want: 0o600},
		{off: mode, field: "\xff\xff\xff\xff\xff\xff\xf1\x80", want: 0o600},
		{off: mode, field: "\x00       ", fail: true},
		{off: mode, field: "        ", fail: true},
		{off: mode, field: "0600x\x00\x00\x00", fail: true},
		{off: mode, field: "0608\x00\x00\x00\x00", fail: true},
		{off: mode, field: "       \x80", fail: true},
		{off: mode, field: "\x81\x00\x00\x00\x00\x00\x00\x00", fail: true},
		{off: uid, field: "01 xyz\x00\x00", want: 1},
		{off: uid, field: "\x00\x00xyzxyz", want: 0},
		{off: uid, field: "\x80\x00\x00\x00\xff\xff\xff\xff", want: 1<<32 - 1},
		{off: uid, field: "\x80\x00\x00\x01\x00\x00\x00\x00", fail: true},
		{off: uid, field: "\xff\xff\xff\xff\xff\xff\xff\xff", fail: true},
		{off: uid, field: "\x00       ", fail: true},
		{off: gid, field: "01 xyz\x00\x00", want: 1},
		{off: gid, field: "\x80\x00\x00\x01\x00\x00\x00\x00", fail: true},
		{off: gid, field: "\x00       ", fail: true},
		{off: size, field: "\x003 xyzxyzxyz", want: 3},
		{off: size, field: base256("\x80", "\x00", 3), want: 3},
		{off: size, field: "\x00           ", fail: true},
		{off: size, field: base256("\xff", "\xff", 1<<64-1), fail: true},
		{off: size, field: base256("\x80", "\x00", 1<<63), fail: true},
		{off: mtime, field: "012 xyzxyzxy", want: 10},
		{off: mtime, field: "\x00\x00xyzxyzxyzx", want: 0},
		{off: mtime, field: base256("\xff", "\xff", 1<<64-10), want: -10},
		{off: mtime, field: "\x00           ", fail: true},
		{off: mtime, field: base256("\xff", "\xff", 1<<63-1), fail: true},
		{off: mtime, field: "\x80\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x01", fail: true},

		// These are in base-64, which GNU tar still reads.
		{off: mode, field: "+GA\x00\x00\x00\x00\x00", want: 0o600},
		{off: mode, field: "\x00 +GA xy", want: 0o600},
		{off: mode, field: "+AAAAAGA", want: 0o600},
		{off: mode, field: "-!!!!!!!", fail: true},
		{off: mode, field: "+GA!\x00\x00\x00\x00", fail: true},
		{off: uid, field: "+D/////\x00", want: 1<<32 - 1},
		{off: uid, field: "+EAAAAA\x00", fail: true},
		{off: uid, field: "+\x00\x00\x00\x00\x00\x00\x00", want: 0},
		{off: gid, field: "-AAAAAB\x00", fail: true},
		{off: size, field: "+D          ", want: 3},
		{off: mtime, field: "-K          ", want: -10},
		{off: mtime, field: "+H//////////", want: 1<<63 - 1},
		{off: mtime, field: "+P//////////", fail: true},
		{off: mtime, field: "+QAAAAAAAAAA", fail: true},
	} {
		t.Run(fmt.Sprintf("%q at %d", c.field, c.off), func(t *testing.T) {
			x := tarEntry{name: "./x", typ: '0', mode: 0o600, data: "abc", edit: field(c.off, c.field)}
			pkg := deb(t, "", tarBytes(dir("./"), regular("./control", controlFile), x), dataTar)
			p, err := open(pkg)
			if c.fail != errors.Is(err, ErrCorrupt) || !c.fail && err != nil {
				t.Fatalf("Open: %v, want it to fail: %v", err, c.fail)
			}
			if !c.fail {
				info, err := p.Control().Lstat("x")
				if err != nil {
					t.Fatal(err)
				}
				st := info.Sys().(*Stat)
				got := map[int]int64{mode: int64(st.UnixMode & 0o7777), uid: int64(st.UID), gid: int64(st.GID), size: st.Size, mtime: st.Mtime.Unix()}[c.off]
				if got != c.want {
					t.Errorf("read as %d, want %d", got, c.want)
				}
				// NewControlReader reads the same numbers.
				for name, r := range map[string]io.Reader{"ControlTar": p.ControlTar(), "a wrapped ControlTar": bufio.NewReader(p.ControlTar())} {
					tr := NewControlReader(r)
					var h *Header
					for h == nil || h.Path != "x" {
						if h, err = tr.Next(); err != nil {
							t.Fatalf("Next of %s: %v", name, err)
						}
					}
					if h.UnixMode != st.UnixMode || h.UID != st.UID || h.GID != st.GID || h.Size != st.Size || !h.Mtime.Equal(st.Mtime) {
						t.Errorf("NewControlReader reads %+v from %s, and Control has %+v", h, name, st)
					}
				}
			}
			if !haveDpkg {
				return
			}
			e, err := extractControl(t, pkg)
			if (err != nil) != c.fail {
				t.Fatalf("dpkg-deb -e: %v, want it to fail: %v", err, c.fail)
			}
			// File systems store a time that is too late for them as an earlier one,
			// and a 32 bit program only gets the low 32 bits of a time.
			if c.fail || c.off == uid || c.off == gid || c.off == mtime && c.want > math.MaxInt32 {
				return
			}
			info, err := os.Lstat(filepath.Join(e, "x"))
			if err != nil {
				t.Fatal(err)
			}
			got := map[int]int64{mode: int64(info.Mode().Perm()), size: info.Size(), mtime: info.ModTime().Unix()}[c.off]
			if got != c.want {
				t.Errorf("dpkg-deb reads %d, want %d", got, c.want)
			}
		})
	}

	// GNU tar doesn't look at the size of a hard link, or at most numbers of a
	// long name entry. It takes only an octal number as the checksum.
	sum := func(format string) func([]byte) {
		return func(h []byte) {
			copy(h[148:156], fmt.Sprintf(format, headerChecksum((*[blockSize]byte)(h)))+"\x00")
		}
	}
	base256Sum := func(h []byte) {
		binary.BigEndian.PutUint64(h[148:156], 0x80<<56|uint64(headerChecksum((*[blockSize]byte)(h))))
	}
	for _, c := range []struct {
		name    string
		entries []tarEntry
		fail    bool
	}{
		{"size of a hard link", []tarEntry{{name: "./x", typ: '1', mode: 0o644, linkname: "./control", edit: field(124, "00000001000")}}, false},
		{"size of junk of a hard link", []tarEntry{{name: "./x", typ: '1', mode: 0o644, linkname: "./control", edit: field(124, "junk")}}, false},
		{"size of a directory", []tarEntry{{name: "./x", typ: '5', mode: 0o755, edit: field(124, "junk")}}, true},
		{"owner and time of a long name", []tarEntry{{name: "././@LongLink", typ: 'L', data: "./y\x00", edit: func(h []byte) {
			field(108, "junk")(h)
			field(136, "junk")(h)
		}}, regular("./x", "1")}, false},
		{"size of a long name", []tarEntry{{name: "././@LongLink", typ: 'L', data: "./y\x00", edit: field(124, "junk")}, regular("./x", "1")}, true},
		{"checksum with more after it", []tarEntry{{name: "./x", typ: '0', mode: 0o644, editSum: sum("%05o x")}}, false},
		{"checksum after a tab", []tarEntry{{name: "./x", typ: '0', mode: 0o644, editSum: sum("\t%05o")}}, false},
		{"checksum of signed bytes", []tarEntry{{name: "./x", typ: '0', mode: 0o644, uname: "\xe9", editSum: signedChecksum}}, false},
		{"checksum with a letter", []tarEntry{{name: "./x", typ: '0', mode: 0o644, editSum: sum("%05ox")}}, true},
		{"checksum in base-256", []tarEntry{{name: "./x", typ: '0', mode: 0o644, editSum: base256Sum}}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			pkg := deb(t, "", tarBytes(append([]tarEntry{dir("./"), regular("./control", controlFile)}, c.entries...)...), dataTar)
			if _, err := open(pkg); c.fail != errors.Is(err, ErrCorrupt) || !c.fail && err != nil {
				t.Errorf("Open: %v, want it to fail: %v", err, c.fail)
			}
			if !haveDpkg {
				return
			}
			// GNU tar fails for this one where it has the fix for CVE-2026-5704.
			if _, err := extractControl(t, pkg); (err != nil) != c.fail && c.name != "size of junk of a hard link" {
				t.Errorf("dpkg-deb -e: %v, want it to fail: %v", err, c.fail)
			}
		})
	}
}

// TestControlDevices checks that Open reads the numbers of a device in the
// control member as GNU tar does. Where dpkg-deb is installed, which needs GNU
// tar, it compares them with what GNU tar lists, as only root can make most
// devices.
func TestControlDevices(t *testing.T) {
	haveTar := testtools.Have(t, "dpkg-deb")
	const gnu, ustar = "ustar  \x00", "ustar\x0000"
	for _, c := range []struct {
		name, magic  string
		major, minor string
		// want has the numbers as GNU tar lists them, and is "" where it fails.
		want string
	}{
		{"GNU format", gnu, "0000001\x00", "0000003\x00", "1,3"},
		{"ustar format", ustar, "0000001\x00", "0000003\x00", "1,3"},
		{"ustar format of another version", "ustar\x00xx", "0000001\x00", "0000003\x00", "1,3"},
		{"v7 format", "", "0000001\x00", "0000003\x00", "0,0"},
		{"v7 format, out of range", "", "0010000\x00", "0000003\x00", "0,0"},
		{"v7 format, junk", "", "junk", "junk", "0,0"},
		{"number with more after it", gnu, "01 xyz\x00\x00", "03\x00xyz\x00\x00", "1,3"},
		{"base-256 numbers", gnu, "\x80\x00\x00\x00\x00\x00\x00\x01", "\x80\x00\x00\x00\x00\x00\x00\x03", "1,3"},
		{"empty numbers", gnu, "\x00", "\x00", "0,0"},
		{"major number above 32 bits", gnu, "\x80\x00\x00\x01\x00\x00\x00\x01", "0000003\x00", ""},
		{"minor number above 32 bits", ustar, "0000001\x00", "\x80\x00\x00\x01\x00\x00\x00\x03", ""},
		{"major number of 32 bits", gnu, "\x80\x00\x00\x00\xff\xff\xff\xff", "0000003\x00", ""},
		{"major number of junk", gnu, "00x\x00\x00\x00\x00\x00", "0000003\x00", ""},
		{"minor number of junk", gnu, "0000001\x00", "00x\x00\x00\x00\x00\x00", ""},
		{"major number of spaces", ustar, "        ", "0000003\x00", ""},
		{"minor number of spaces", gnu, "0000001\x00", "        ", ""},
		{"unknown magic", "ustar  x", "0000001\x00", "0000003\x00", "0,0"},
		{"unknown magic with a space", "ustar 00", "0000001\x00", "0000003\x00", "0,0"},
	} {
		for _, typ := range []byte{TypeChar, TypeBlock} {
			t.Run(fmt.Sprintf("%s, %c", c.name, typ), func(t *testing.T) {
				x := tarEntry{name: "./x", typ: typ, mode: 0o600, format: "v7", edit: func(h []byte) {
					field(257, c.magic)(h)
					field(329, c.major)(h)
					field(337, c.minor)(h)
				}}
				ctrl := tarBytes(dir("./"), regular("./control", controlFile), x)
				p, err := open(deb(t, "", ctrl, dataTar))
				if fail := c.want == ""; fail != errors.Is(err, ErrCorrupt) || !fail && err != nil {
					t.Fatalf("Open: %v, want it to fail: %v", err, fail)
				}
				if c.want != "" {
					info, err := p.Control().Lstat("x")
					if err != nil {
						t.Fatal(err)
					}
					if st := info.Sys().(*Stat); fmt.Sprintf("%d,%d", st.Major, st.Minor) != c.want {
						t.Errorf("read as %d,%d, want %s", st.Major, st.Minor, c.want)
					}
				}
				if !haveTar {
					return
				}
				cmd := exec.Command("tar", "-tvf", "-")
				cmd.Stdin = bytes.NewReader(ctrl)
				out, err := cmd.Output()
				if (err != nil) != (c.want == "") {
					t.Fatalf("tar: %v, want it to fail: %v", err, c.want == "")
				}
				if err == nil && !strings.Contains(string(out), " "+c.want+" ") {
					t.Errorf("tar lists\n%s\nwant the numbers %s", out, c.want)
				}
			})
		}
	}
}

// extractControl extracts the control member of the package with dpkg-deb -e,
// and returns the directory that it is in. The package is next to that
// directory, with the name p.deb.
func extractControl(t *testing.T, pkg []byte) (string, error) {
	t.Helper()
	tmp := t.TempDir()
	debFile := filepath.Join(tmp, "p.deb")
	if err := os.WriteFile(debFile, pkg, 0o644); err != nil {
		t.Fatal(err)
	}
	e := filepath.Join(tmp, "DEBIAN")
	if out, err := exec.Command("dpkg-deb", "-e", debFile, e).CombinedOutput(); err != nil {
		return "", fmt.Errorf("%w: %s", err, out)
	}
	return e, nil
}

// TestControlFileNamedAsDirectory checks that a package can't hide a
// control file in the data of a regular file whose name ends in a slash.
// GNU tar takes such an entry as a directory and its data as entries, and
// dpkg-deb then reads the control file in it. GNU tar leaves the data out
// where it has the fix for CVE-2026-5704, and which file dpkg-deb reads
// then depends on the system.
func TestControlFileNamedAsDirectory(t *testing.T) {
	hidden := string(tarRaw(
		regular("./control", strings.Replace(controlFile, "test", "evil", 1)),
		regular("./d", ""),
	))
	for _, typ := range []byte{'0', 0} {
		pkg := deb(t, "", tarBytes(dir("./"), regular("./control", controlFile),
			tarEntry{name: "./d/", typ: typ, mode: 0o755, data: hidden}), dataTar)
		if _, err := open(pkg); !errors.Is(err, ErrUnsupported) {
			t.Errorf("typeflag %q: Open: %v, want ErrUnsupported", typ, err)
		}
		if !testtools.Have(t, "dpkg-deb") {
			continue
		}
		debFile := filepath.Join(t.TempDir(), "p.deb")
		if err := os.WriteFile(debFile, pkg, 0o644); err != nil {
			t.Fatal(err)
		}
		if got := string(runCmd(t, "dpkg-deb", "-f", debFile, "Package")); got != "evil\n" && got != "test\n" {
			t.Errorf("typeflag %q: dpkg-deb -f: package %q, want evil or test", typ, got)
		}
	}
}

// TestControlSymlinks checks that a package can't use a symlink in the
// control member to show another control file than dpkg reads. Where
// dpkg-deb is installed, it checks which one that is.
func TestControlSymlinks(t *testing.T) {
	haveDpkg := testtools.Have(t, "dpkg-deb")
	good := regular("./control", strings.Replace(controlFile, "test", "good", 1))
	shown := regular("./shown", good.data)
	evil := regular("./control", strings.Replace(controlFile, "test", "evil", 1))
	named := func(name string, e tarEntry) tarEntry { e.name = name; return e }
	for _, c := range []struct {
		name    string
		entries []tarEntry
		// ok is set where Open succeeds, and dpkg is the package that
		// dpkg-deb -f prints, or empty where it depends on the system.
		ok   bool
		dpkg string
	}{
		{"symlink", []tarEntry{shown, symlink("./control", "shown")}, true, "good"},
		{"symlink before its target", []tarEntry{symlink("./control", "shown"), shown}, true, "good"},
		{"symlink to a symlink", []tarEntry{dir("./d/"), shown, symlink("./d/s", "../shown"), symlink("./control", "d/s")}, true, "good"},
		{"hard link to a symlink", []tarEntry{shown, symlink("./s", "shown"), linkToSymlink("./control", "./s")}, true, "good"},
		{"replaced symlink", []tarEntry{shown, symlink("./control", "shown"), evil}, false, "evil"},
		{"symlink that replaces a file", []tarEntry{named("./shown", evil), good, symlink("./control", "shown")}, false, "evil"},
		{"symlink that replaces a symlink", []tarEntry{shown, named("./evil", evil), symlink("./control", "shown"), symlink("./control", "evil")}, false, "evil"},
		{"symlink that replaces a directory", []tarEntry{dir("./control/"), named("./evil", evil), symlink("./control", "evil")}, false, "evil"},
		{"file through a symlink", []tarEntry{good, symlink("./x", "."), named("./x/control", evil)}, false, "evil"},
		{"symlink through a symlink", []tarEntry{named("./evil", evil), good, symlink("./x", "."), symlink("./x/control", "evil")}, false, "evil"},
		{"hard link through a symlink", []tarEntry{dir("./d/"), named("./d/evil", evil), symlink("./x", "d"), hardlink("./control", "./x/evil")}, false, "evil"},
		{"directory of a symlink's path", []tarEntry{good, dir("./d/"), symlink("./x", "d"), dir("./x/")}, false, "good"},
		{"absolute symlink", []tarEntry{shown, symlink("./control", "/shown")}, false, ""},
		{"symlink above the root", []tarEntry{shown, symlink("./control", "../shown")}, false, ""},
		{"symlink above the root of a directory", []tarEntry{shown, dir("./d/"), symlink("./d/s", "../../shown"), symlink("./control", "d/s")}, false, ""},
		{"hard link to a symlink as deep", []tarEntry{dir("./d/"), dir("./e/"), shown, symlink("./d/s", "../shown"), linkToSymlink("./e/s", "./d/s"), symlink("./control", "e/s")}, true, "good"},
		{"hard link to a symlink that leads above the root from there", []tarEntry{dir("./d/"), shown, symlink("./d/s", "../shown"), linkToSymlink("./control", "./d/s")}, false, ""},
		{"symlink above the root through a symlink", []tarEntry{shown, dir("./d/"), symlink("./d/r", ".."), symlink("./control", "d/r/../shown")}, false, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			pkg := deb(t, "", tarBytes(append([]tarEntry{dir("./")}, c.entries...)...), dataTar)
			p, err := open(pkg)
			if !c.ok {
				if !errors.Is(err, ErrUnsupported) {
					t.Errorf("Open: %v, want ErrUnsupported", err)
				}
			} else if err != nil {
				t.Errorf("Open: %v", err)
			} else if s, err := p.ControlFields(); err != nil {
				t.Errorf("ControlFields: %v", err)
			} else if got, _ := s.Get("Package"); got != c.dpkg {
				t.Errorf("ControlFields: package %q, want %q", got, c.dpkg)
			}
			if !haveDpkg || c.dpkg == "" {
				return
			}
			debFile := filepath.Join(t.TempDir(), "p.deb")
			if err := os.WriteFile(debFile, pkg, 0o644); err != nil {
				t.Fatal(err)
			}
			if got := string(runCmd(t, "dpkg-deb", "-f", debFile, "Package")); got != c.dpkg+"\n" {
				t.Errorf("dpkg-deb -f: package %q, want %q", got, c.dpkg)
			}
		})
	}
}
