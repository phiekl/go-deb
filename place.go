// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package deb

import "strings"

// These are what dpkg -i appends to the path of an entry while it unpacks the
// data member. It unpacks the entry to the first name, and moves what was at
// the path to the second. It removes both once it is done.
const (
	newSuffix = ".dpkg-new"
	tmpSuffix = ".dpkg-tmp"
)

// These are what dpkg -i appends to the path of a conffile, other than
// newSuffix. It keeps the conffile that it replaces or removes under the first
// name, and a new version that the user doesn't want under the second.
const (
	oldSuffix  = ".dpkg-old"
	distSuffix = ".dpkg-dist"
)

// dpkgSuffix returns the suffix of name that dpkg -i appends to names itself,
// or "" when there is none.
func dpkgSuffix(name string) string {
	for _, suffix := range [...]string{newSuffix, tmpSuffix, oldSuffix, distSuffix} {
		if strings.HasSuffix(name, suffix) {
			return suffix
		}
	}
	return ""
}

// place is what dpkg -i has at one path while it unpacks the data member, as
// tarobject and tar_deferred_extract in src/main/archives.c do it. The builder
// only uses it to warn, for where dpkg -i ends up with something else.
//
// dpkg -i renames a directory, device or fifo from its ".dpkg-new" name to the
// path at once. It renames a regular file, hard link or symlink at the end,
// once for each name that such an entry has as spelled.
type place struct {
	// path is the path in the FS. It is only set once there is a problem.
	path string
	// at is what is at the path, and next is what has the ".dpkg-new" name.
	// aside is a directory that was moved to the ".dpkg-tmp" name.
	at, next, aside *inode
	// name is the name that is renamed at the end, and names is how many
	// such names there are, up to 2.
	name  string
	names int
	// file is set once a regular file was unpacked. dpkg -i then opens the
	// ".dpkg-new" name to sync it before it renames anything, whatever has
	// that name by then.
	file bool
}

// placeOf returns the place of the entry d when no other entry had its path
// before. It is empty when d is nil or is a directory that is missing from the
// archive.
func placeOf(d *dirent) place {
	switch {
	case d == nil || d.n.implicit:
		return place{}
	case d.linkname != "":
		return place{next: d.n, name: dpkgName(TypeLink, d.tarName), names: 1}
	case d.n.mode&sIFMT == sIFREG:
		return place{next: d.n, name: dpkgName(TypeReg, d.tarName), names: 1, file: true}
	}
	return place{at: d.n}
}

// dpkgName returns the name of an entry of the type typ as dpkg -i compares
// names. It only takes a slash from the end of the name of a directory or a
// regular file, and only one.
func dpkgName(typ byte, name string) string {
	if typ == TypeDir || typ == TypeReg {
		name = strings.TrimSuffix(name, "/")
	}
	return skipSlashDotSlash(name)
}

// keepsDir reports whether dpkg -i leaves out an entry of the type typ, as a
// directory is at its path already. Before it looks there, it moves back what
// it moved aside when nothing is at the path.
func (p *place) keepsDir(typ byte) bool {
	at := p.at
	if at == nil {
		at = p.aside
	}
	return (typ == TypeDir || typ == TypeSymlink) && at != nil && at.isDir()
}

// unpack unpacks an entry of the type typ and the given name, whose inode is n.
// It returns the file that had the ".dpkg-new" name, which dpkg -i removes first,
// or nil when there is none.
func (p *place) unpack(typ byte, name string, n *inode) (removed *inode) {
	if p.at == nil {
		p.at, p.aside = p.aside, nil
	}
	if p.keepsDir(typ) {
		return nil
	}
	removed = p.next
	p.aside = nil
	if p.at != nil && (typ == TypeDir || p.at.isDir()) {
		p.at, p.aside = nil, p.at
	}
	switch typ {
	case TypeReg, TypeLink, TypeSymlink:
		p.next = n
		p.file = p.file || typ == TypeReg
		if p.names == 0 {
			p.name, p.names = name, 1
		} else if p.name != name {
			p.names = 2
		}
	default:
		p.at, p.next = n, nil
	}
	return removed
}

// secureUnlink reports whether dpkg -i gives the file n the mode 0600 when it
// removes a name of n, as secure_unlink_statted in lib/dpkg/path-remove.c does.
// It means to stop the use of a setuid file through a hard link that someone
// made to it. It does the same to a device, which is left out here and has no
// warning.
func (n *inode) secureUnlink() bool {
	return n.mode&sIFMT == sIFREG && n.mode&0o7000 != 0
}

// lostMode is a file whose mode dpkg -i changes when an entry at path replaces
// the file.
type lostMode struct {
	n    *inode
	path string
}

// problem returns the kind and message of the warning for what dpkg -i does
// at the end, or a kind of 0 when it installs what the FS has.
func (p *place) problem() (WarningKind, string) {
	switch {
	case p.names == 0:
		return 0, ""
	case p.next == nil:
		return DpkgFails, "a directory, device or fifo replaces a file or link here, which dpkg still renames at the end"
	case p.at != nil && p.at.isDir():
		return DpkgFails, "a directory and a file or link have this path, and dpkg fails to rename one over the other"
	case p.file && p.next.mode&sIFMT != sIFREG:
		return DpkgFails, "a file and a link that isn't one have this path, and dpkg fails to open the link to sync the file"
	case p.next == p.at:
		// Linux does nothing when both names are links to the same file.
		return DpkgDiffers, "a hard link replaces its own target here, and dpkg leaves a copy with " + newSuffix + " appended"
	case p.names > 1:
		return DpkgFails, "two entries spell this path in different ways, and dpkg renames the same file for both"
	}
	return 0, ""
}

// walked is what the builder's walk of a path went through. It is for warnings,
// other than left.
type walked struct {
	// missing has the directories that no entry has made yet, other than
	// those that a warning was given for.
	missing []*inode
	// left is set when a ".." leads out of a directory that isn't there yet, but
	// that an entry in last needs.
	left bool
	// above is set when a ".." leads out of the root.
	above bool
}

// step notes that the walk goes through the directory n.
func (w *walked) step(n *inode) {
	if n.implicit && !n.warned {
		w.missing = append(w.missing, n)
	}
}

// pathOf returns the path in the FS of the element base in the last directory
// of stack, or of that directory when base is "".
func pathOf(stack []walkedDir, base string) string {
	var elems []string
	for _, d := range stack[1:] {
		elems = append(elems, d.name)
	}
	if base != "" {
		elems = append(elems, base)
	}
	if len(elems) == 0 {
		return "."
	}
	return strings.Join(elems, "/")
}

// placeAt returns the place at the location l.
func (b *builder) placeAt(l location) place {
	if p := b.places[l]; p != nil {
		return *p
	}
	return placeOf(l.dir.children[l.name])
}

// warn adds a warning about the entry base in the last directory of stack.
func (b *builder) warn(kind WarningKind, stack []walkedDir, base, format string, args ...any) {
	if !b.gnuTar && !b.warns.full(kind) {
		b.warns.add(kind, pathOf(stack, base), format, args...)
	}
}

// warnEntry warns when dpkg -i fails on the entry d of the type typ or unpacks
// it in another way. The walk to its path has just returned stack and base,
// and the entry isn't in the FS yet.
func (b *builder) warnEntry(typ byte, d *dirent, stack []walkedDir, base string) {
	if b.gnuTar {
		return
	}
	if len(b.via.missing) > 0 {
		for _, n := range b.via.missing {
			n.warned = true
		}
		b.warn(DpkgFails, stack, base, "the package has no entry for a directory on its path before it, and dpkg fails unless the system has the directory")
	}
	if b.via.above {
		b.warn(DpkgDiffers, stack, base, "its name %.100q leads out of the root, and dpkg follows it there with --root", d.tarName)
	}
	if base == "" {
		return
	}
	l := location{stack[len(stack)-1].n, base}
	p, cur := b.placeAt(l), l.dir.children[base]
	name := dpkgName(typ, d.tarName)
	if !p.keepsDir(typ) {
		switch {
		case strings.HasSuffix(name, "/"):
			b.warn(DpkgFails, stack, base, "dpkg takes no name that ends in a slash here, as %.100q does", d.tarName)
		case len(base)+len(newSuffix) > maxElem:
			b.warn(DpkgFails, stack, base, "dpkg appends %s to its name, which is then longer than the %d bytes that Linux takes", newSuffix, maxElem)
		case 1+len(name)+len(newSuffix) > maxPath:
			b.warn(DpkgFails, stack, base, "dpkg appends %s to its path, which is then longer than the %d bytes that Linux takes", newSuffix, maxPath)
		}
	}
	if cur == nil || cur.n.implicit {
		if suffix := dpkgSuffix(base); suffix != "" {
			b.warn(DpkgDiffers, stack, base, "dpkg gives files names that end in %s itself, and can mix them up with this entry or remove it", suffix)
		}
	}
	if cur == nil {
		return
	}
	stored := b.places[l]
	if stored == nil {
		if p.keepsDir(typ) || cur.n.implicit {
			return
		}
		stored = &p
		b.places[l] = stored
		b.placeList = append(b.placeList, stored)
	}
	// An entry that is a hard link to the file it replaces sets the mode again.
	if old := stored.unpack(typ, name, d.n); old != nil && old != d.n && old.linked && old.lost == 0 && old.secureUnlink() {
		b.lost = append(b.lost, lostMode{old, pathOf(stack, base)})
		old.lost = len(b.lost)
	}
	if kind, _ := stored.problem(); kind != 0 && stored.path == "" {
		stored.path = pathOf(stack, base)
	}
}

// warnLink warns when dpkg -i fails to make the hard link d, whose path is
// that of stack and base, or links it to another file. Its target is at the
// location at, and via is what the path to that goes through.
func (b *builder) warnLink(d *dirent, stack []walkedDir, base string, at location, via walked) {
	switch {
	case b.gnuTar:
		return
	case via.above:
		b.warn(DpkgDiffers, stack, base, "its target %.100q leads out of the root, and dpkg follows it there with --root", d.linkname)
		return
	}
	p := b.placeAt(at)
	if at == (location{stack[len(stack)-1].n, base}) {
		// dpkg -i removes this before it unpacks the link to the same name.
		p.next = nil
	}
	// dpkg -i links to the ".dpkg-new" name when an entry has the name of the
	// target and is still to be renamed.
	renamed := p.names > 1 || p.names == 1 && p.name == skipSlashDotSlash(d.linkname)
	switch {
	case renamed && p.next == nil:
		b.warn(DpkgFails, stack, base, "its target was replaced, and dpkg looks for the file that was there before")
	case renamed:
	case p.at == nil:
		b.warn(DpkgDiffers, stack, base, "it spells the path of its target in another way than the target's own entry, and dpkg fails or links to what the system has there")
	case p.at != at.dir.children[at.name].n:
		b.warn(DpkgDiffers, stack, base, "it spells the path of its target in another way than the last entry there, and dpkg links it to an earlier one")
	}
}

// warnPlaces adds the warnings for what dpkg -i does at the end.
func (b *builder) warnPlaces() {
	for _, p := range b.placeList {
		if kind, message := p.problem(); kind != 0 {
			b.warns.add(kind, p.path, "%s", message)
		}
	}
	b.places, b.placeList = nil, nil
}

// warnModes adds the warnings for the files that dpkg -i leaves with the mode
// 0600, once the FS is indexed. A file that has no name left is none of them. The
// warning is about the entry that took the mode last, as a hard link set the mode
// again after the ones before it.
func (b *builder) warnModes() {
	for i, l := range b.lost {
		if l.n.lost == i+1 && l.n.nlink > 0 {
			b.warns.add(DpkgDiffers, l.path, "an entry replaces a setuid, setgid or sticky file here, and dpkg leaves the other hard links to that file with the mode 0600")
		}
	}
	b.lost = nil
}
