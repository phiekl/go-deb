// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package deb

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
)

// maxConffileLine is the longest line that dpkg reads in a conffiles file,
// with its newline. That is the buffer of deb_parse_conffiles in
// src/main/unpack.c.
const maxConffileLine = 997

// removeOnUpgrade is the flag of a conffile that dpkg removes when it
// upgrades the package.
const removeOnUpgrade = "remove-on-upgrade"

// eachConffile calls f with each conffile of the conffiles file of the control
// member, if there is one, and whether it is marked for removal. It returns
// ErrCorrupt for a file that dpkg -i refuses, as deb_parse_conffiles in
// src/main/unpack.c of dpkg does. It stops with the first error of f, and with
// the cause of ctx once ctx is done.
func (p *Package) eachConffile(ctx context.Context, f func(name string, remove bool) error) error {
	b, err := p.ctrlFS.ReadFile("conffiles")
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	for len(b) > 0 {
		if err := context.Cause(ctx); err != nil {
			return fmt.Errorf("read conffiles: %w", err)
		}
		n := bytes.IndexByte(b, '\n') + 1
		if n == 0 {
			return errCorrupt("conffiles has no newline at the end")
		}
		if n > maxConffileLine {
			return errCorrupt("conffiles has a line longer than %d bytes", maxConffileLine)
		}
		line := string(b[:n])
		b = b[n:]
		name, remove, err := parseConffile(line)
		if err != nil {
			return err
		}
		if name == "" {
			continue
		}
		if err := f(name, remove); err != nil {
			return err
		}
	}
	return nil
}

// removedConffiles returns the paths that the conffiles file marks for removal
// on upgrade. No entry of the data member can have one of them, as tarobject in
// src/main/archives.c of dpkg fails for it.
func (p *Package) removedConffiles(ctx context.Context) (map[string]struct{}, error) {
	var removed map[string]struct{}
	err := p.eachConffile(ctx, func(name string, remove bool) error {
		if remove {
			if removed == nil {
				removed = map[string]struct{}{}
			}
			removed[cleanPath(name)] = struct{}{}
		}
		return nil
	})
	return removed, err
}

// checkConffiles checks the conffiles file against the data member in fsys, and
// adds the warnings about it. The data member has no entry with a path that the
// file marks for removal, as the builder fails for it. It stops with the cause
// of ctx once ctx is done.
func (p *Package) checkConffiles(ctx context.Context, fsys *FS) error {
	w := conffileWarner{f: fsys}
	return p.eachConffile(ctx, func(name string, remove bool) error {
		if remove {
			w.warnRemoved(name)
		} else {
			w.warn(name)
		}
		return nil
	})
}

// parseConffile parses a line of a conffiles file. It returns the name of
// the conffile, which is "" for a blank line, and whether the line has the
// flag to remove it.
func parseConffile(line string) (name string, remove bool, err error) {
	if strings.Contains(line, "\x00") {
		return "", false, errCorrupt("line %q of conffiles has a NUL byte", line)
	}
	for line != "" && isSpace(line[len(line)-1]) {
		line = line[:len(line)-1]
	}
	if line == "" || line[0] == '/' {
		return line, false, nil
	}
	flag, name, ok := strings.Cut(line, " ")
	if !ok || name[0] != '/' {
		return "", false, errCorrupt("line %q of conffiles has no absolute path", line)
	}
	if flag != removeOnUpgrade {
		return "", false, errCorrupt("line %q of conffiles has an unknown flag", line)
	}
	return name, true, nil
}

// entry returns the entry of the archive at the path name, or nil when there
// is none. It follows no symlinks, and leaves out a directory that is missing
// from the archive.
func (f *FS) entry(name string) *dirent {
	d := f.root
	if p := cleanPath(name); p != "." {
		for _, elem := range strings.Split(p, "/") {
			if d = d.n.lookup(elem); d == nil {
				return nil
			}
		}
	}
	if d.n.implicit {
		return nil
	}
	return d
}

// conffileWarner warns about the conffiles that dpkg -i fails on or installs in
// another way than the FS shows.
//
// dpkg -i leaves each conffile with ".dpkg-new" appended when it unpacks the
// package. Later it reads that to get a checksum and renames it, in the order
// of the conffiles file, as deferred_configure_conffile in src/main/configure.c
// does. It finds the entry of a conffile only when the conffiles file spells
// its name as the entry does.
type conffileWarner struct {
	f *FS
	// warned has the warnings that were added, as a line can come many times.
	warned map[conffileWarning]bool
}

// conffileWarning is the kind and path of a warning about a conffile. Names of
// different spellings can have the same path, and dpkg can fail on one of them
// and only read another in its own way.
type conffileWarning struct {
	kind WarningKind
	path string
}

// add adds a warning about path, unless there is one of this kind from this
// conffileWarner.
func (w *conffileWarner) add(kind WarningKind, path, format string, args ...any) {
	key := conffileWarning{kind, path}
	if w.warned[key] || w.f.warns.full(kind) {
		return
	}
	if w.warned == nil {
		w.warned = map[conffileWarning]bool{}
	}
	w.warned[key] = true
	w.f.warns.add(kind, path, format, args...)
}

// conffile returns the entry that dpkg -i takes as the conffile name, or nil
// when there is none. The name has no slashes and "./" at its start.
func (f *FS) conffile(name string) *dirent {
	d := f.entry(name)
	if d == nil {
		return nil
	}
	typ := byte(TypeLink)
	switch {
	case d.n.isDir():
		typ = TypeDir
	case d.linkname == "":
		typ = TypeReg
	}
	if dpkgName(typ, d.tarName) != name {
		return nil
	}
	return d
}

// rootConffile is the message for a conffiles file that lists the root.
const rootConffile = "the conffiles file lists the root, and dpkg fails to read its own database after it has installed the package"

// warn warns about the conffile name.
func (w *conffileWarner) warn(name string) {
	name = skipSlashDotSlash(name)
	path := cleanPath(name)
	if name == "" {
		w.add(DpkgFails, path, rootConffile)
		return
	}
	d := w.f.conffile(name)
	if d == nil {
		w.warnMissing(name)
		return
	}
	switch d.n.mode & sIFMT {
	case sIFLNK:
		// dpkg -i looks for the ".dpkg-new" name next to what the symlink
		// leads to when it has installed the symlink before.
		w.add(DpkgDiffers, path, "it is a conffile, and dpkg can leave out a symlink that is one, or leave it with %s appended", newSuffix)
	case sIFDIR:
		if d.n.hidLink && len(d.n.list) == 0 {
			// The last entry has the ".dpkg-new" name.
			w.add(DpkgDiffers, path, "it is a conffile, and dpkg fails or installs the symlink that the package also has here instead of the directory")
			return
		}
		w.add(DpkgFails, path, "it is a conffile, and dpkg takes no directory as one")
	case sIFIFO:
		w.add(DpkgFails, path, "it is a conffile, and dpkg waits forever to read from a fifo")
	case sIFCHR, sIFBLK:
		w.add(DpkgFails, path, "it is a conffile, and dpkg reads all of it, which fails or never ends for most devices")
	}
}

// reach returns the last entry that the path name leads to without following
// a symlink, and the elements of name that are left after it. There are some
// left when that entry isn't a directory or doesn't have the next element.
func (f *FS) reach(name string) (d *dirent, rest []string) {
	dirs := []*dirent{f.root}
	rest = strings.Split(name, "/")
	for len(rest) > 0 {
		d = dirs[len(dirs)-1]
		if !d.n.isDir() {
			return d, rest
		}
		switch elem := rest[0]; elem {
		case "", ".":
		case "..":
			if len(dirs) > 1 {
				dirs = dirs[:len(dirs)-1]
			}
		default:
			next := d.n.lookup(elem)
			if next == nil {
				return d, rest
			}
			dirs = append(dirs, next)
		}
		rest = rest[1:]
	}
	return dirs[len(dirs)-1], nil
}

// warnMissing warns about the conffile name, which has no entry. dpkg -i
// ignores it, but fails when it can't look for a file with ".dpkg-new" appended
// to the name.
func (w *conffileWarner) warnMissing(name string) {
	path := cleanPath(name)
	d, rest := w.f.reach(name)
	switch {
	case len(rest) == 0 || d.n.isSymlink():
	case !d.n.isDir():
		w.add(DpkgFails, path, "it is a conffile, and dpkg fails as the package has something other than a directory on its path")
	case len(rest[0]) > maxElem || len(rest) == 1 && len(rest[0])+len(newSuffix) > maxElem:
		w.add(DpkgFails, path, "it is a conffile, and dpkg fails as its name is longer than the %d bytes that Linux takes with %s appended", maxElem, newSuffix)
	}
}

// warnRemoved warns about the conffile name, which is marked for removal on
// upgrade and has no entry. dpkg -i also does that when it installs the package
// for the first time, as pkg_remove_conffile_on_upgrade in src/main/unpack.c
// does. It appends ".dpkg-old" to the name of the file, and removes one with
// ".dpkg-dist" appended.
func (w *conffileWarner) warnRemoved(name string) {
	name = skipSlashDotSlash(name)
	path := cleanPath(name)
	d, rest := w.f.reach(name)
	switch {
	case name == "":
		w.add(DpkgFails, path, rootConffile)
	case leadsAbove(name):
		w.add(DpkgDiffers, path, "the name %.100q leads out of the root, and dpkg removes the file there with --root", name)
	case dpkgSuffix(name) != "":
		w.add(DpkgDiffers, path, "it is marked for removal on upgrade, and dpkg gives files names that end in %s itself, and can remove one of them", dpkgSuffix(name))
	case len(rest) > 0 && d.n.isSymlink():
		w.add(DpkgDiffers, path, "it is marked for removal on upgrade, and its path goes through a symlink of the package, where dpkg can remove another file")
	}
}

// leadsAbove reports whether a ".." in the path name leads out of the root,
// when no symlink is on it.
func leadsAbove(name string) bool {
	depth := 0
	for e := range strings.SplitSeq(name, "/") {
		switch e {
		case "", ".":
		case "..":
			if depth--; depth < 0 {
				return true
			}
		default:
			depth++
		}
	}
	return false
}
