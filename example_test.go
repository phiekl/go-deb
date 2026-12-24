// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package deb_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"time"

	"pxy.se/go/deb"
)

// extract writes the data member of the package to dir, as dpkg-deb -x
// does, and then the control member to dir/DEBIAN, as dpkg-deb -e does.
// This is the layout that dpkg-deb -R writes.
func extract(ctx context.Context, p *deb.Package, dir string) error {
	// The data member is decompressed into a temporary file, which is
	// removed when done.
	var temp *os.File
	defer func() {
		if temp != nil {
			_ = temp.Close()
			_ = os.Remove(temp.Name())
		}
	}()
	fsys, err := p.Data(ctx, func() (deb.Temp, error) {
		f, err := os.CreateTemp("", "data-*.tar")
		if err != nil {
			return nil, err
		}
		temp = f
		return f, nil
	})
	if err != nil {
		return fmt.Errorf("read data member: %w", err)
	}
	if err := extractFS(fsys, dir); err != nil {
		return fmt.Errorf("extract data member: %w", err)
	}
	if err := extractFS(p.Control(), filepath.Join(dir, "DEBIAN")); err != nil {
		return fmt.Errorf("extract control member: %w", err)
	}
	return nil
}

// extractor writes the entries of an FS to a directory.
type extractor struct {
	// root is the directory. It refuses paths that lead out of it, as the
	// name of an entry can on Windows, where a backslash in it separates
	// directories.
	root *os.Root
	// links maps the Ino of each regular file and symlink extracted to its
	// path, to make the entries that share it hard links.
	links map[uint64]string
	// dirs are the directories made, whose modes and times are set last,
	// as making entries in a directory changes its time, and a directory
	// without write permission can't be filled.
	dirs []dirAttrs
}

type dirAttrs struct {
	path string
	info fs.FileInfo
}

// extractFS writes the entries of fsys to dir, which it makes. It reads
// directories with ReadDir and opens entries with DirEntry.Open, as an
// fs.FS path can't name an entry whose name isn't valid UTF-8.
func extractFS(fsys *deb.FS, dir string) error {
	top, err := fsys.Open(".")
	if err != nil {
		return err
	}
	defer top.Close()
	info, err := top.Stat()
	if err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	x := &extractor{root: root, links: map[uint64]string{}, dirs: []dirAttrs{{".", info}}}
	if err := x.extractDir(top.(fs.ReadDirFile), "."); err != nil {
		return err
	}
	for i := len(x.dirs) - 1; i >= 0; i-- {
		if err := x.setAttrs(x.dirs[i].path, x.dirs[i].info); err != nil {
			return err
		}
	}
	return nil
}

func (x *extractor) extractDir(d fs.ReadDirFile, dir string) error {
	ents, err := d.ReadDir(-1)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if err := x.extract(e.(*deb.DirEntry), filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// extract writes the entry e to path in the root.
func (x *extractor) extract(e *deb.DirEntry, path string) error {
	info, err := e.Info()
	if err != nil {
		return err
	}
	// Root.Link links to a symlink itself, and not to its target.
	ino := info.Sys().(*deb.Stat).Ino
	if first, ok := x.links[ino]; ok {
		return x.root.Link(first, path)
	}
	switch mode := info.Mode(); {
	case mode.IsDir():
		if err := x.root.Mkdir(path, 0o700); err != nil {
			return err
		}
		x.dirs = append(x.dirs, dirAttrs{path, info})
		f, err := e.Open()
		if err != nil {
			return err
		}
		defer f.Close()
		return x.extractDir(f.(fs.ReadDirFile), path)

	case mode.IsRegular():
		x.links[ino] = path
		f, err := e.Open()
		if err != nil {
			return err
		}
		defer f.Close()
		out, err := x.root.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if _, err := io.Copy(out, f); err != nil {
			_ = out.Close()
			return err
		}
		if err := out.Close(); err != nil {
			return err
		}
		return x.setAttrs(path, info)

	case mode&fs.ModeSymlink != 0:
		// A symlink that DirEntry.Open opens reads as its target. The
		// time of a symlink can't be set with the os package, and is
		// left as it is.
		x.links[ino] = path
		f, err := e.Open()
		if err != nil {
			return err
		}
		defer f.Close()
		target, err := io.ReadAll(f)
		if err != nil {
			return err
		}
		return x.root.Symlink(string(target), path)

	default:
		// Devices need root to be made, and fifos a call of the syscall
		// package. This example leaves both out.
		return nil
	}
}

// setAttrs sets the mode and the modification time of the file at path in
// the root. The mode comes last, as the root itself can't be reached once
// its mode forbids that. Owners need root to be set, and this example leaves
// them out. It leaves out the setuid and setgid bits too, as a file that is
// setuid to another user would become setuid to the user who runs this,
// such as root. A program that needs these bits has to set the owner before
// the mode.
func (x *extractor) setAttrs(path string, info fs.FileInfo) error {
	if err := x.root.Chtimes(path, info.ModTime(), info.ModTime()); err != nil {
		return err
	}
	return x.root.Chmod(path, info.Mode()&(fs.ModePerm|fs.ModeSticky))
}

// list prints the entries of the directory d, whose path is dir, and of the
// directories in it. It opens each directory with DirEntry.Open, which also
// opens names that aren't valid UTF-8.
func list(d fs.ReadDirFile, dir string) error {
	ents, err := d.ReadDir(-1)
	if err != nil {
		return err
	}
	for _, e := range ents {
		info, err := e.Info()
		if err != nil {
			return err
		}
		name := path.Join(dir, e.Name())
		fmt.Printf("%q %v %d\n", name, info.Mode(), info.Size())
		if !e.IsDir() {
			continue
		}
		sub, err := e.(*deb.DirEntry).Open()
		if err != nil {
			return err
		}
		err = list(sub.(fs.ReadDirFile), name)
		_ = sub.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// Print the name of a package and each path in its data member, with its
// mode and size.
func Example_list() {
	ctx := context.Background()
	b, err := examplePackage()
	if err != nil {
		fmt.Println(err)
		return
	}
	// The package can be an *os.File too, with the size that Stat gives.
	p, err := deb.Open(ctx, bytes.NewReader(b), int64(len(b)))
	if err != nil {
		fmt.Println(err)
		return
	}
	stanza, err := p.ControlFields()
	if err != nil {
		fmt.Println(err)
		return
	}
	name, _ := stanza.Get("Package")
	fmt.Println("package", name)

	// The data member is decompressed into a temporary file, which stays
	// open for as long as the FS is used.
	temp, err := os.CreateTemp("", "data-*.tar")
	if err != nil {
		fmt.Println(err)
		return
	}
	defer os.Remove(temp.Name())
	defer temp.Close()
	fsys, err := p.Data(ctx, func() (deb.Temp, error) { return temp, nil })
	if err != nil {
		fmt.Println(err)
		return
	}
	root, err := fsys.Open(".")
	if err != nil {
		fmt.Println(err)
		return
	}
	defer root.Close()
	if err := list(root.(fs.ReadDirFile), ""); err != nil {
		fmt.Println(err)
	}
	// Output:
	// package example
	// "usr" drwxr-xr-x 0
	// "usr/bin" drwxr-xr-x 0
	// "usr/bin/helper" urwxr-xr-x 13
	// "usr/bin/tool" -rwxr-xr-x 15
	// "usr/bin/tool-link" -rwxr-xr-x 15
	// "usr/bin/tool-symlink" Lrwxrwxrwx 4
	// "usr/bin/tool-symlink-link" Lrwxrwxrwx 4
	// "usr/share" drwxr-xr-x 0
	// "usr/share/caf\xe9" -rw-r--r-- 5
	// "var" drwxr-xr-x 0
	// "var/tmp" dtrwxrwxrwx 0
}

// Extract a package to a directory, with its control member in DEBIAN, and
// list what was extracted.
func Example_extract() {
	ctx := context.Background()
	b, err := examplePackage()
	if err != nil {
		fmt.Println(err)
		return
	}
	p, err := deb.Open(ctx, bytes.NewReader(b), int64(len(b)))
	if err != nil {
		fmt.Println(err)
		return
	}
	stanza, err := p.ControlFields()
	if err != nil {
		fmt.Println(err)
		return
	}
	name, _ := stanza.Get("Package")
	fmt.Println("package", name)

	tmp, err := os.MkdirTemp("", "example-")
	if err != nil {
		fmt.Println(err)
		return
	}
	defer os.RemoveAll(tmp)
	dir := filepath.Join(tmp, "root")
	if err := extract(ctx, p, dir); err != nil {
		fmt.Println(err)
		return
	}

	var seen []os.FileInfo
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || path == dir {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		line := fmt.Sprintf("%q %v", filepath.ToSlash(rel), info.Mode())
		switch {
		case info.Mode().IsRegular():
			line += fmt.Sprintf(" %d bytes, %s", info.Size(), info.ModTime().UTC().Format(time.DateOnly))
		case info.Mode()&fs.ModeSymlink != 0:
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			line += " -> " + target
		}
		if slices.ContainsFunc(seen, func(first os.FileInfo) bool { return os.SameFile(first, info) }) {
			line += ", a hard link"
		}
		seen = append(seen, info)
		fmt.Println(line)
		return nil
	})
	if err != nil {
		fmt.Println(err)
	}
	// Output:
	// package example
	// "DEBIAN" drwxr-xr-x
	// "DEBIAN/control" -rw-r--r-- 92 bytes, 2026-01-02
	// "DEBIAN/postinst" -rwxr-xr-x 10 bytes, 2026-01-02
	// "usr" drwxr-xr-x
	// "usr/bin" drwxr-xr-x
	// "usr/bin/helper" -rwxr-xr-x 13 bytes, 2026-01-02
	// "usr/bin/tool" -rwxr-xr-x 15 bytes, 2026-01-02
	// "usr/bin/tool-link" -rwxr-xr-x 15 bytes, 2026-01-02, a hard link
	// "usr/bin/tool-symlink" Lrwxrwxrwx -> tool
	// "usr/bin/tool-symlink-link" Lrwxrwxrwx -> tool, a hard link
	// "usr/share" drwxr-xr-x
	// "usr/share/caf\xe9" -rw-r--r-- 5 bytes, 2026-01-02
	// "var" drwxr-xr-x
	// "var/tmp" dtrwxrwxrwx
}

// Print where dpkg fails on a package or installs something else than this
// library shows, such as before an untrusted package is installed.
func Example_warnings() {
	ctx := context.Background()
	b, err := trickyPackage()
	if err != nil {
		fmt.Println(err)
		return
	}
	p, err := deb.Open(ctx, bytes.NewReader(b), int64(len(b)))
	if err != nil {
		fmt.Println(err)
		return
	}
	stanza, err := p.ControlFields()
	if err != nil {
		fmt.Println(err)
		return
	}
	temp, err := os.CreateTemp("", "data-*.tar")
	if err != nil {
		fmt.Println(err)
		return
	}
	defer os.Remove(temp.Name())
	defer temp.Close()
	data, err := p.Data(ctx, func() (deb.Temp, error) { return temp, nil })
	if err != nil {
		fmt.Println(err)
		return
	}

	for _, w := range stanza.Warnings() {
		fmt.Println(w)
	}
	for _, fsys := range []*deb.FS{p.Control(), data} {
		list, cut := fsys.Warnings()
		for _, w := range list {
			fmt.Println(w)
		}
		if cut {
			fmt.Println("there are more warnings")
		}
	}
	// Output:
	// dpkg differs: field "Revision": dpkg appends it to the Version, and reads the version "1.0-2"
	// dpkg fails: "etc/motd": the package has no entry for a directory on its path before it, and dpkg fails unless the system has the directory
	// dpkg differs: "tool.dpkg-new": dpkg gives files names that end in .dpkg-new itself, and can mix them up with this entry or remove it
}

// trickyPackage returns a package that dpkg doesn't install as this library
// shows it.
func trickyPackage() ([]byte, error) {
	mtime := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	ctrl, err := tarOf([]*tar.Header{
		{Name: "./control", Mode: 0o644},
	}, []string{"Package: tricky\nVersion: 1.0\nRevision: 2\nArchitecture: all\nMaintainer: Example\nDescription: an example\n"}, mtime)
	if err != nil {
		return nil, err
	}
	data, err := tarOf([]*tar.Header{
		{Name: "./", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "./etc/motd", Mode: 0o644},
		{Name: "./tool.dpkg-new", Mode: 0o755},
		{Name: "./tool", Mode: 0o755},
	}, []string{"", "hello\n", "installed\n", "shown\n"}, mtime)
	if err != nil {
		return nil, err
	}
	return packageOf(ctrl, data, mtime)
}

// examplePackage returns a package built with archive/tar, whose data
// member is compressed with gzip. Its entries are ordered as GNU tar
// writes them, with each name in the sorted order that ReadDir lists it.
func examplePackage() ([]byte, error) {
	mtime := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	ctrl, err := tarOf([]*tar.Header{
		{Name: "./", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "./control", Mode: 0o644},
		{Name: "./postinst", Mode: 0o755},
	}, []string{"", "Package: example\nVersion: 1.0\nArchitecture: all\nMaintainer: Example\nDescription: an example\n", "#!/bin/sh\n"}, mtime)
	if err != nil {
		return nil, err
	}
	data, err := tarOf([]*tar.Header{
		{Name: "./", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "./usr/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "./usr/bin/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "./usr/bin/helper", Mode: 0o4755},
		{Name: "./usr/bin/tool", Mode: 0o755},
		{Name: "./usr/bin/tool-link", Typeflag: tar.TypeLink, Linkname: "./usr/bin/tool", Mode: 0o755},
		{Name: "./usr/bin/tool-symlink", Typeflag: tar.TypeSymlink, Linkname: "tool", Mode: 0o777},
		{Name: "./usr/bin/tool-symlink-link", Typeflag: tar.TypeLink, Linkname: "./usr/bin/tool-symlink", Mode: 0o777},
		{Name: "./usr/share/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "./usr/share/caf\xe9", Mode: 0o644},
		{Name: "./var/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "./var/tmp/", Typeflag: tar.TypeDir, Mode: 0o1777},
	}, []string{"", "", "", "#!/bin/sh\nid\n", "#!/bin/sh\ntrue\n", "", "", "", "", "café", "", ""}, mtime)
	if err != nil {
		return nil, err
	}
	return packageOf(ctrl, data, mtime)
}

// packageOf returns a package of the tar archives ctrl and data. The data
// member is compressed with gzip.
func packageOf(ctrl, data []byte, mtime time.Time) ([]byte, error) {
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	if _, err := w.Write(data); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	b.WriteString("!<arch>\n")
	for _, m := range []struct {
		name string
		data []byte
	}{
		{"debian-binary", []byte("2.0\n")},
		{"control.tar", ctrl},
		{"data.tar.gz", gz.Bytes()},
	} {
		fmt.Fprintf(&b, "%-16s%-12d%-6d%-6d%-8o%-10d`\n", m.name, mtime.Unix(), 0, 0, 0o100644, len(m.data))
		b.Write(m.data)
		if len(m.data)%2 != 0 {
			b.WriteByte('\n')
		}
	}
	return b.Bytes(), nil
}

// tarOf returns a tar archive in the GNU format of the headers, each
// followed by the data of the same index.
func tarOf(hdrs []*tar.Header, data []string, mtime time.Time) ([]byte, error) {
	if len(hdrs) != len(data) {
		return nil, errors.New("a header without data")
	}
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for i, h := range hdrs {
		h.Format = tar.FormatGNU
		h.ModTime = mtime
		h.Uname, h.Gname = "root", "root"
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
			h.Size = int64(len(data[i]))
		}
		if err := w.WriteHeader(h); err != nil {
			return nil, err
		}
		if _, err := io.WriteString(w, data[i]); err != nil {
			return nil, err
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
