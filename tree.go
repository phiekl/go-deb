// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package deb

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

// inode is a file in an FS. Hard links to a file share its inode.
type inode struct {
	mode         uint32
	uid, gid     uint32
	uname, gname string
	mtime        int64
	// size and off are the size of a regular file's data and where it is
	// in the FS's io.ReaderAt.
	size, off    int64
	target       string
	major, minor uint32
	// implicit is set for a directory that is missing from the archive
	// and was made as the parent of an entry.
	implicit bool
	// warned is set once there is a warning about the inode, where many
	// entries can cause the same one.
	warned bool
	// hidLink is set for a directory that a symlink was left out for.
	hidLink bool
	// linked is set once a hard link to the file was unpacked.
	linked bool
	// lost is set when dpkg -i has given the file the mode 0600, as secureUnlink
	// tells, until another hard link sets the mode again. It is the length of
	// the builder's lost up to the entry that did it.
	lost int
	// children holds a directory's entries by name while the FS is built.
	// Once it is, list holds the same entries sorted by name instead, which
	// takes far less memory.
	children map[string]*dirent
	list     []*dirent
	// ino is the inode's number in the FS, and nlink the number of links
	// to it, which are set once the FS is built.
	ino   uint64
	nlink uint32
}

func (n *inode) isDir() bool     { return n.mode&sIFMT == sIFDIR }
func (n *inode) isSymlink() bool { return n.mode&sIFMT == sIFLNK }

// put puts d into the directory n, in place of any entry of its name.
func (n *inode) put(d *dirent) {
	if n.children == nil {
		n.children = map[string]*dirent{}
	}
	n.children[d.name] = d
}

// lookup returns the entry of the given name in the directory n, once the
// FS is built, or nil when there is none.
func (n *inode) lookup(name string) *dirent {
	i, ok := slices.BinarySearchFunc(n.list, name, func(d *dirent, name string) int { return strings.Compare(d.name, name) })
	if !ok {
		return nil
	}
	return n.list[i]
}

// dirent is a path in an FS where an entry of the archive was unpacked.
type dirent struct {
	name string
	n    *inode
	// tarName and linkname are the name and link target of the entry.
	tarName, linkname string
}

func implicitDir() *inode {
	return &inode{mode: sIFDIR | 0o755, implicit: true}
}

// symlinkMode is the mode of a symlink on Linux, whatever its header has.
const symlinkMode = sIFLNK | 0o777

// newInode returns the inode for the entry h. The data of a regular file
// is at off.
func newInode(h *Header, off int64) *inode {
	n := &inode{
		mode: h.UnixMode, uid: h.UID, gid: h.GID, uname: h.Uname, gname: h.Gname,
		mtime: h.Mtime.Unix(), major: h.Major, minor: h.Minor,
	}
	switch h.Typeflag {
	case TypeReg:
		n.size, n.off = h.Size, off
	case TypeSymlink:
		n.target = h.Linkname
		n.mode = symlinkMode
	}
	return n
}

// setAttrs sets the attributes of n to those of from, which is the inode
// of an entry. dpkg -i does that for a directory it makes and for the file
// that a hard link links to. The mode of a symlink never changes.
func (n *inode) setAttrs(from *inode) {
	if !n.isSymlink() {
		n.mode = n.mode&sIFMT | from.mode&0o7777
	}
	n.uid, n.gid, n.uname, n.gname = from.uid, from.gid, from.uname, from.gname
	n.mtime = from.mtime
	n.lost = 0
}

// builder builds an FS from the entries of an archive, as dpkg -i unpacks
// them into an empty root with tarobject and tar_deferred_extract in
// src/main/archives.c. Entries are unpacked in their order, except that
// symlinks are unpacked at the end. A directory entry keeps a directory
// that is already there, with the attributes of the first entry for it. A
// symlink is left out where a directory is. Any other entry replaces what
// is at its path, but fails to replace a directory with a file in it.
//
// dpkg -i unpacks each file, hard link and symlink next to its path and
// renames it at the end, and finds these by their names as spelled. Some
// entries only fail there because of that, such as a directory that
// replaces a file, or a hard link to a symlink. The builder unpacks these
// by the same rules as other entries. That is also what GNU tar extracts,
// other than that GNU tar unpacks symlinks in their order.
//
// dpkg -i also fails for an entry whose path, or the target of a hard link,
// goes through a symlink of the archive, as that symlink isn't there yet. When
// the system has a directory or symlink there already, dpkg -i uses that, which
// the archive can't tell. The builder returns ErrUnsupported for such an entry,
// also when the symlink comes after it. A directory entry can take the place of
// the symlink. When the symlink comes first, the directory has to come before the
// entry, unless that is a symlink too and is unpacked at the end. The directory
// entry can also come last when the builder made the directory for an entry that
// came before the symlink.
//
// dpkg extracts the control member with GNU tar, and gnuTar is set to
// follow GNU tar where it differs. It rejects a name with a "..", fails to
// replace a directory with any entry in it, gives a directory the
// attributes of its last entry, and leaves those of a file alone when it
// makes a hard link to it. It has no rule against newlines in names. It
// also unpacks symlinks in their order, as the builder then does, and writes
// through them. The builder returns ErrUnsupported for that too, and for a
// symlink and another entry of the same path.
type builder struct {
	rules
	root *dirent
	// last holds the entries that are unpacked at the end, which are the symlinks
	// and the hard links to them. It stays empty with gnuTar.
	last []*lastEntry
	// kept is the root of the paths of the entries in last, and paths has those
	// below it. kept is nil with gnuTar.
	kept  *keptPath
	paths map[keptName]*keptPath
	// missing is how many directories the entries in last need that aren't there
	// yet. Each takes one more entry of the limit, whether it gets an entry of its
	// own or unpackLast makes it. It isn't taken from left before that.
	missing int
	// blocked is how many paths of entries in last have a directory that has no
	// entry. One such directory needs at least one more entry, which is its own or
	// one that replaces it. Several need at least two. An entry can only replace
	// them all when it has the path of a directory above them, and the entries in
	// last then need that directory back.
	blocked int
	// left is how many entries are left of the limit.
	left int
	// stack and made are what walk returns, and via is what it went through.
	stack []walkedDir
	made  []*inode
	via   walked
	// visits counts how often a path in paths was looked for and a directory was
	// taken out of the tree. Tests check with it that the work to replace a
	// directory doesn't depend on how many entries in last have a path below it.
	visits int

	// These are only used to warn, and not with gnuTar. places has what
	// dpkg -i has at the paths that several entries were unpacked to, and
	// placeList has them in the order that their second entries came in.
	warns     warnings
	places    map[location]*place
	placeList []*place
	// lost has the files that dpkg -i gives the mode 0600 as it replaces one of
	// their names. It has a file again when that happens after a hard link set the
	// mode again.
	lost []lostMode
}

// location is the path of the element name in the directory dir.
type location struct {
	dir  *inode
	name string
}

// lastEntry is an entry that is unpacked at the end. Its path is the one
// that walk takes.
type lastEntry struct {
	path string
	d    *dirent
	// target is the symlink that a hard link links to, and nil for a symlink. The
	// inode of d only holds the attributes of a hard link.
	target *inode
	// itself is set for a hard link whose target has the path of the link.
	itself bool
}

// symlink returns the inode of the symlink that l is or links to.
func (l *lastEntry) symlink() *inode {
	if l.target != nil {
		return l.target
	}
	return l.d.n
}

// keptPath is a path that an entry in last has or goes through. It stays when an
// entry replaces a directory on it, and is found again once the directory is
// back.
type keptPath struct {
	// link is the latest entry in last that has the path, if any.
	link *lastEntry
	// replaced is set once another entry was unpacked to the path of link.
	replaced bool
	// dir is set when an entry in last needs a directory here.
	dir bool
}

// pending reports whether an entry whose path goes through p goes through the
// link there, where d is what the tree has at p and isn't a directory. It goes
// through d when that came after the link, although the link replaces d at the
// end. d can be gone again, with a directory that it was in.
func (p *keptPath) pending(d *dirent) bool {
	return p != nil && p.link != nil && (d == nil || !p.replaced)
}

// keptName is the path of the element name below the path dir.
type keptName struct {
	dir  *keptPath
	name string
}

// walkedDir is a directory that walk went through. kept is its path in the
// builder's paths, or nil when no entry in last has it or goes through it. absent
// is set when the directory isn't there yet, but an entry in last needs it and
// unpackLast makes it.
type walkedDir struct {
	*dirent
	kept   *keptPath
	absent bool
}

// rules are what the builder of one member does in another way than that of
// the other.
type rules struct {
	// gnuTar is set to unpack the entries as GNU tar does.
	gnuTar bool
	// limit is the most entries that Options.MaxControlEntries or
	// Options.MaxDataEntries allows.
	limit int
	// removed has the paths that the conffiles file marks for removal, which no
	// entry can have.
	removed map[string]struct{}
}

func newBuilder(r rules) *builder {
	b := &builder{
		rules:  r,
		root:   &dirent{name: ".", n: implicitDir()},
		places: map[location]*place{},
		left:   r.limit,
	}
	if !r.gnuTar {
		b.kept, b.paths = &keptPath{}, map[keptName]*keptPath{}
	}
	return b
}

// entryNameSize is the length of the names and link target of an entry
// that counts as one more entry.
const entryNameSize = 256

// count takes n entries from the limit, and returns ErrLimit when fewer
// are left.
func (b *builder) count(n int) error {
	if n > b.left {
		return b.errLimit()
	}
	b.left -= n
	return nil
}

func (b *builder) errLimit() error {
	return fmt.Errorf("%w: archive has more than %d entries, with long names and missing directories counted", ErrLimit, b.limit)
}

// entryCount returns how many entries the entry h counts as.
func entryCount(h *Header) int {
	return 1 + (len(h.Name)+len(h.Linkname)+len(h.Uname)+len(h.Gname))/entryNameSize
}

// unpackErr returns the error for the entry name, whose path walk failed to
// follow with err. That is ErrCorrupt, unless the path goes through a symlink.
func (b *builder) unpackErr(name string, err error) error {
	if err == errParentSymlink {
		return errSymlink(name, err.Error())
	}
	return errCorrupt("unpack %q: %v", name, err)
}

// errSymlink returns ErrUnsupported for the entry name, which go-deb doesn't
// unpack because of a symlink of the package. dpkg can unpack it, or GNU tar
// does in the control member.
func errSymlink(name, why string) error {
	return fmt.Errorf("%w: unpack %q: %s", ErrUnsupported, name, why)
}

// These are the errors for the paths of entries, which unpackErr wraps.
var (
	errParentNotDir  = errors.New("a directory on its path isn't one")
	errParentSymlink = errors.New("a directory on its path is a symlink of the package")
	errParentMissing = errors.New("a directory on its path is missing")
	errDirMissing    = errors.New("the directory that its name ends in is missing")
)

// walk follows the path name through directories, as Linux resolves it in
// the root that dpkg -i unpacks into. It returns the directories it went
// through, starting at the root, and the last element of name. The last
// element is "" for a name that ends in a directory, such as "", "." and
// "..". It follows no symlinks, and returns errParentSymlink for a path through
// one, also when that is still in last. It goes through a directory that is in the
// place of a symlink in last, and unpackLink checks that the directory gets an
// entry.
//
// walk makes the directories that are missing when create is set, and returns them
// as made. The caller takes them from the limit. When create isn't set, it returns
// errParentMissing for a directory that no entry in last needs. The next call of
// walk overwrites the stack, made and via.
func (b *builder) walk(name string, create bool) (stack []walkedDir, base string, made []*inode, err error) {
	stack = append(b.stack[:0], walkedDir{dirent: b.root, kept: b.kept})
	made = b.made[:0]
	b.via = walked{missing: b.via.missing[:0]}
	defer func() { b.stack, b.made = stack[:0], made[:0] }()
	for more := true; more; {
		var e string
		e, name, more = strings.Cut(name, "/")
		top := stack[len(stack)-1]
		switch e {
		case "", ".":
			continue
		case "..":
			if len(stack) == 1 {
				b.via.above = true
				continue
			}
			if top.absent {
				b.via.left = true
			}
			stack = stack[:len(stack)-1]
			continue
		}
		if !more {
			return stack, e, made, nil
		}
		next := walkedDir{dirent: top.n.children[e], kept: b.keptIn(top.kept, e)}
		switch {
		case next.dirent != nil && next.n.isDir():
			b.via.step(next.n)
		case next.kept.pending(next.dirent) || next.dirent != nil && next.n.isSymlink():
			return nil, "", nil, errParentSymlink
		case next.dirent != nil:
			return nil, "", nil, errParentNotDir
		case create:
			next.dirent = &dirent{name: e, n: implicitDir()}
			b.putDir(top.n, next)
			made = append(made, next.n)
			b.via.step(next.n)
		case next.kept != nil && next.kept.dir:
			next.dirent, next.absent = &dirent{name: e, n: implicitDir()}, true
		default:
			return nil, "", nil, errParentMissing
		}
		stack = append(stack, next)
	}
	return stack, "", made, nil
}

// check fails for the entries that can't be unpacked whatever came before
// them, and for names that tarobject in src/main/archives.c of dpkg, or
// GNU tar for the control member, rejects or takes for something else.
func (b *builder) check(h *Header) error {
	if (h.Typeflag == TypeChar || h.Typeflag == TypeBlock) && (h.Major > maxMajor || h.Minor > maxMinor) {
		return errCorrupt("device %q has the numbers %d and %d, and Linux takes at most %d and %d", h.Name, h.Major, h.Minor, maxMajor, maxMinor)
	}
	// The entry is unpacked to this path, or fails when its name goes through a
	// symlink.
	if _, ok := b.removed[h.Path]; ok {
		return errCorrupt("conffile %q is marked for removal on upgrade, but is in the package", "/"+h.Path)
	}
	switch {
	case b.gnuTar && hasDotDot(h.Name):
		return errCorrupt("name %q has a \"..\", which GNU tar rejects", h.Name)
	case b.gnuTar && h.Typeflag == TypeReg && strings.HasSuffix(h.Name, "/"):
		// GNU tar takes this as a directory, as old formats write one, and
		// reads what would be the data of the file as the next entries, or
		// leaves it out where it has the fix for CVE-2026-5704.
		return fmt.Errorf("%w: regular file %q has the name of a directory", ErrUnsupported, h.Name)
	case !b.gnuTar && strings.Contains(h.Name, "\n"):
		return errCorrupt("name %q has a newline, which dpkg -i rejects", h.Name)
	}
	// Only a directory or a symlink can have a name that ends in a
	// directory. dpkg -i skips a symlink when a directory is there, where
	// GNU tar fails.
	if h.Typeflag != TypeDir && (h.Typeflag != TypeSymlink || b.gnuTar) && endsInDir(h.unpack) {
		return errCorrupt("name %q ends in a directory, but the entry is of type %q", h.Name, h.Typeflag)
	}
	return nil
}

// endsInDir reports whether the last element of the path name is always a
// directory.
func endsInDir(name string) bool {
	base := name[strings.LastIndexByte(name, '/')+1:]
	return base == "" || base == "." || base == ".."
}

// These are the limits of Linux on names, in bytes. A file can't have a
// name of more than NAME_MAX bytes in its directory, on most file systems.
// A path or the target of a symlink can't be longer than PATH_MAX, which
// counts the NUL byte that ends it.
const (
	maxElem = 255
	maxPath = 4095
)

// These are the highest numbers of a device that mknod takes on Linux.
const (
	maxMajor = 1<<12 - 1
	maxMinor = 1<<20 - 1
)

// checkLength fails for the names that are too long for Linux. Nothing can
// open such a path there by its whole name, and dpkg -i fails for it. The path
// of a file has the slash that it starts with once the package is installed.
// dpkg -i fails for names that are up to 9 bytes shorter too, as it appends
// ".dpkg-new" to them. GNU tar with the fix for CVE-2025-45582 extracts some of
// the longer paths, as it opens their directories one after another.
//
// GNU tar extracts the control member to the names as they are spelled, other than
// the slashes around them. It leaves out the start of a hard link's target up to
// the last "..", with the slashes after that.
//
// This also limits how many directories one entry can make. A GNU long name of
// maxLongName bytes could otherwise make about 32700 of them in one another,
// which took 16 seconds and 2.3 GiB of memory to walk.
func (b *builder) checkLength(h *Header) error {
	name, target := 1+len(h.unpack), len(h.Linkname)
	if b.gnuTar {
		name = len(strings.Trim(h.Name, "/"))
		if h.Typeflag == TypeLink {
			target = len(strings.TrimLeft(afterDotDot(h.Linkname), "/"))
		}
	}
	if name > maxPath {
		return errCorrupt("name %.100q is longer than the %d bytes that Linux takes", h.Name, maxPath)
	}
	for e := range strings.SplitSeq(h.unpack, "/") {
		if len(e) > maxElem {
			return errCorrupt("name %.100q has an element longer than the %d bytes that Linux takes", h.Name, maxElem)
		}
	}
	if (h.Typeflag == TypeSymlink || h.Typeflag == TypeLink) && target > maxPath {
		return errCorrupt("link target %.100q of %.100q is longer than the %d bytes that Linux takes", h.Linkname, h.Name, maxPath)
	}
	return nil
}

// hasDotDot reports whether an element of the path name is "..".
func hasDotDot(name string) bool {
	return slices.Contains(strings.Split(name, "/"), "..")
}

// add unpacks the entry h. The data of a regular file is at off. It returns
// ErrLimit when h is past the limit, or when the entries so far need more than are
// left of it, whatever follows them. It counts the least that they can need, which
// is too low for some archives with more than two directories in blocked. The
// builder then only finds out at a later entry. A closer count would gain little
// and make the builder harder to follow. If it was ever too high, it would refuse
// packages that are within the limit.
func (b *builder) add(h *Header, off int64) error {
	if err := b.count(entryCount(h)); err != nil {
		return err
	}
	if err := b.checkLength(h); err != nil {
		return err
	}
	if b.gnuTar && h.Typeflag == TypeLink && b.linksDirToItself(h) {
		return nil
	}
	if err := b.check(h); err != nil {
		return err
	}
	if err := b.unpack(h, off); err != nil {
		return err
	}
	if b.missing+min(b.blocked, 2) > b.left {
		return b.errLimit()
	}
	return nil
}

// unpack unpacks the entry h, or keeps it for unpackLast.
func (b *builder) unpack(h *Header, off int64) error {
	d := &dirent{n: newInode(h, off), tarName: h.Name, linkname: h.Linkname}
	var target linked
	var targetVia walked
	if h.Typeflag == TypeLink {
		var err error
		if target, err = b.linkTarget(d); err != nil {
			return err
		}
		targetVia = b.via
	}
	if h.Typeflag == TypeSymlink || h.Typeflag == TypeLink && target.n.isSymlink() {
		l := &lastEntry{path: h.unpack, d: d, target: target.n}
		if b.gnuTar {
			return b.unpackLink(l)
		}
		b.keep(l, target.kept)
		return nil
	}
	stack, base, made, err := b.walk(h.unpack, true)
	if err != nil {
		return b.unpackErr(h.Name, err)
	}
	top := stack[len(stack)-1]
	cur := top.dirent
	if base != "" {
		cur = top.n.children[base]
	}
	n := len(made)
	if h.Typeflag == TypeDir && cur != nil && slices.Contains(made, cur.n) {
		// The entry is that of a directory that walk made for it, such as the one
		// of the name "a/." or "a/../a".
		n--
	}
	if err := b.count(n); err != nil {
		return err
	}
	if base == "" {
		// The entry is a directory whose name ends in a directory, such
		// as "./" for the root or "a/." for a. A ".." needs the directory
		// that it leads out of.
		if len(made) > 0 && strings.HasSuffix(h.unpack, "..") {
			return errCorrupt("unpack %q: %v", h.Name, errDirMissing)
		}
		b.warnEntry(h.Typeflag, d, stack, base)
		b.enterDir(top, d)
		return nil
	}
	dir, kept := top.n, b.keptIn(top.kept, base)
	if kept != nil {
		kept.replaced = true
	}
	if b.gnuTar && cur != nil && cur.n.isSymlink() {
		return errSymlink(h.Name, "a symlink is at its path")
	}
	d.name = base
	// GNU tar leaves a file or symlink as it is when a hard link names it at
	// its own path. dpkg -i fails for it, but not for a fifo or a device, which
	// gets the attributes of the link.
	itself := false
	switch h.Typeflag {
	case TypeDir:
		if cur != nil && cur.n.isDir() {
			b.warnEntry(h.Typeflag, d, stack, base)
			b.enterDir(walkedDir{dirent: cur, kept: kept}, d)
			return nil
		}
	case TypeLink:
		itself = target.at == location{dir, base} && target.n.mode&sIFMT == sIFREG
		if !b.gnuTar && !itself {
			target.n.setAttrs(d.n)
			target.n.linked = true
		}
		d.n = target.n
	}
	if cur != nil && cur.n.isDir() && (b.gnuTar && len(cur.n.children) > 0 || !b.removeDir(walkedDir{dirent: cur, kept: kept})) {
		return errCorrupt("unpack %q: it replaces a directory with entries in it", h.Name)
	}
	if h.Typeflag == TypeLink {
		b.warnLink(d, stack, base, target.at, targetVia)
	}
	b.warnEntry(h.Typeflag, d, stack, base)
	switch {
	case h.Typeflag == TypeDir:
		b.putDir(dir, walkedDir{dirent: d, kept: kept})
	case !itself:
		dir.put(d)
	}
	return nil
}

// enterDir gives the directory dir the attributes of the entry d, when d is the
// first entry for it. The last one counts with gnuTar.
func (b *builder) enterDir(dir walkedDir, d *dirent) {
	if !dir.n.implicit && !b.gnuTar {
		return
	}
	if dir.blocks() {
		b.blocked--
	}
	dir.n.setAttrs(d.n)
	dir.n.implicit = false
	dir.tarName = d.tarName
}

// keep keeps the entry l for unpackLast. target is the path of the symlink that a
// hard link links to. Another entry can still change what is on the path of l,
// and unpackLast returns the error if none does. keep only counts what it still
// needs.
//
// The path can also end in a directory, as "a/." does. The symlink is then left
// out when the directory is there at the end, and nothing can link to it.
func (b *builder) keep(l *lastEntry, target *keptPath) {
	b.last = append(b.last, l)
	stack := append(b.stack[:0], walkedDir{dirent: b.root, kept: b.kept})
	defer func() { b.stack = stack[:0] }()
	for path, more := l.path, true; more; {
		var e string
		e, path, more = strings.Cut(path, "/")
		switch e {
		case "", ".":
			continue
		case "..":
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
			continue
		}
		top := stack[len(stack)-1]
		p := b.keptIn(top.kept, e)
		if p == nil {
			p = &keptPath{}
			b.paths[keptName{top.kept, e}] = p
		}
		next := walkedDir{kept: p}
		if top.dirent != nil {
			if d := top.n.children[e]; d != nil && d.n.isDir() {
				next.dirent = d
			}
		}
		if !more {
			counted := next.blocks()
			l.itself = p == target
			p.link, p.replaced = l, false
			if !counted && next.blocks() {
				b.blocked++
			}
			return
		}
		if !p.dir {
			p.dir = true
			if next.dirent == nil {
				b.missing++
			}
		}
		stack = append(stack, next)
	}
}

// keptIn returns the path of the element name below the path p, or nil when no
// entry in last has it or goes through it.
func (b *builder) keptIn(p *keptPath, name string) *keptPath {
	if p == nil {
		return nil
	}
	b.visits++
	return b.paths[keptName{p, name}]
}

// blocks reports whether an entry in last has the path of the directory d and d
// has no entry. d can be nil.
func (d walkedDir) blocks() bool {
	return d.dirent != nil && d.n.implicit && d.kept != nil && d.kept.link != nil
}

// putDir puts the directory d into dir, which has no directory of its name.
func (b *builder) putDir(dir *inode, d walkedDir) {
	dir.put(d.dirent)
	if d.kept != nil && d.kept.dir {
		b.missing--
	}
}

// removeDir takes the directory d and those in it from the ones that entries in
// last need, as another entry replaces d. They are missing again. It reports
// whether that entry can replace d, which it can't when a regular file or a link
// is in one of them. dpkg -i and GNU tar both fail to replace such a directory.
// dpkg -i replaces one that only has directories, devices and fifos in it.
func (b *builder) removeDir(d walkedDir) bool {
	dirs := []walkedDir{d}
	for len(dirs) > 0 {
		d := dirs[len(dirs)-1]
		dirs = dirs[:len(dirs)-1]
		b.visits++
		if d.kept != nil && d.kept.dir {
			b.missing++
		}
		if d.blocks() {
			b.blocked--
		}
		for name, c := range d.n.children {
			if c.n.isDir() {
				dirs = append(dirs, walkedDir{dirent: c, kept: b.keptIn(d.kept, name)})
			} else if c.n.mode&sIFMT == sIFREG || c.linkname != "" {
				return false
			}
		}
	}
	return true
}

// linked is what a hard link links to.
type linked struct {
	n *inode
	// at is where the file is in the tree. For a symlink that is still in last,
	// kept is its path instead.
	at   location
	kept *keptPath
}

// linkTarget returns what the hard link d links to, which has to come before it.
// That is the file at the path of its target, or else the symlink in last that
// has the path. A directory can be there in place of the symlink.
//
// The path to a symlink in last can go through directories that are missing but
// that entries in last need. unpackLast makes them before it unpacks the hard
// link, which comes after those entries. A file in the tree has no such
// directories on its path, unless the target leads out of one with a "..".
func (b *builder) linkTarget(d *dirent) (linked, error) {
	fail := func(why string) (linked, error) {
		return linked{}, errCorrupt("hard link %q to %q: %s", d.tarName, d.linkname, why)
	}
	name := skipSlashDotSlash(d.linkname)
	switch {
	case b.gnuTar:
		name = afterDotDot(name)
	case endsInDir(name):
		// This can't be a file, also when it goes through a symlink.
		return fail("the target is a directory")
	}
	stack, base, _, err := b.walk(name, false)
	switch {
	case err == errParentSymlink:
		return linked{}, errSymlink(d.tarName, "a directory on the path of its target is a symlink of the package")
	case err != nil:
		return fail(err.Error())
	case base == "":
		return fail("the target is a directory")
	}
	top := stack[len(stack)-1]
	t, kept := top.n.children[base], b.keptIn(top.kept, base)
	switch {
	case t != nil && !t.n.isDir():
		if b.via.left {
			return fail(errParentMissing.Error())
		}
		return linked{n: t.n, at: location{top.n, base}}, nil
	case kept != nil && kept.link != nil:
		n := kept.link.symlink()
		if n.target == "" {
			return fail("the target is a symlink with an empty target")
		}
		return linked{n: n, kept: kept}, nil
	case t != nil:
		return fail("the target is a directory")
	}
	return fail("the target isn't unpacked before the link")
}

// linksDirToItself reports whether the hard link h names a directory as its
// target and at its own path. GNU tar ignores such an entry, although it fails to
// link to a directory at another path.
func (b *builder) linksDirToItself(h *Header) bool {
	if hasDotDot(h.Name) {
		return false
	}
	dir := b.dirAt(h.unpack)
	return dir != nil && dir == b.dirAt(afterDotDot(h.Linkname))
}

// dirAt returns the directory at the path name, or nil when there is none. It
// follows no symlinks.
func (b *builder) dirAt(name string) *inode {
	stack, base, _, err := b.walk(name, false)
	if err != nil {
		return nil
	}
	top := stack[len(stack)-1].n
	if base == "" {
		return top
	}
	if d := top.children[base]; d != nil && d.n.isDir() {
		return d.n
	}
	return nil
}

// afterDotDot returns the part of the path name after its last "..", which
// is all that GNU tar takes of the target of a hard link.
func afterDotDot(name string) string {
	elems := strings.Split(name, "/")
	for i := len(elems) - 1; i >= 0; i-- {
		if elems[i] == ".." {
			return strings.Join(elems[i+1:], "/")
		}
	}
	return name
}

// unpackLast unpacks the entries in last, and makes the directories that they
// still miss. It stops with the cause of ctx once ctx is done.
func (b *builder) unpackLast(ctx context.Context) error {
	last := b.last
	b.last = nil
	for _, l := range last {
		if err := context.Cause(ctx); err != nil {
			return err
		}
		if err := b.unpackLink(l); err != nil {
			return err
		}
	}
	b.kept, b.paths = nil, nil
	return nil
}

// unpackLink unpacks the entry l, which is a symlink or a hard link to one. It
// leaves the entry out where the archive has a directory. A directory that is
// only there as the parent of other entries isn't enough, as those entries then
// have a path through the symlink.
func (b *builder) unpackLink(l *lastEntry) error {
	d := l.d
	stack, base, made, err := b.walk(l.path, true)
	if err != nil {
		return b.unpackErr(d.tarName, err)
	}
	if err := b.count(len(made)); err != nil {
		return err
	}
	// A symlink whose name ends in a directory, such as "a/.", is left out
	// when that directory is there.
	if base == "" {
		if len(made) > 0 {
			return errCorrupt("unpack %q: %v", d.tarName, errDirMissing)
		}
		b.warnEntry(TypeSymlink, d, stack, base)
		return nil
	}
	dir := stack[len(stack)-1].n
	cur := dir.children[base]
	isLink := l.target != nil
	depth := len(stack) - 1
	if b.gnuTar {
		switch {
		case cur != nil:
			return errSymlink(d.tarName, "another entry is at the path of the symlink")
		case !isLink && leadsOut(d.linkname, depth):
			return errSymlink(d.tarName, "the symlink can lead out of the control member")
		}
	}
	typ := byte(TypeSymlink)
	if isLink {
		typ = TypeLink
		b.warn(DpkgDiffers, stack, base, "it is a hard link to a symlink, which dpkg only unpacks at the end, and dpkg fails or links to what the system has there")
	}
	b.warnEntry(typ, d, stack, base)
	if isLink {
		// The link can be closer to the root than the symlink is.
		if b.gnuTar && leadsOut(l.target.target, depth) {
			return errSymlink(d.tarName, "the symlink that it links to can lead out of the control member from here")
		}
		if l.itself {
			// As in unpack, a hard link to itself changes nothing. That is so
			// too when a directory is there and the symlink was left out.
			return nil
		}
		if !b.gnuTar {
			l.target.setAttrs(d.n)
		}
		// A hard link to a symlink is a symlink of the same target.
		d.n, d.linkname = l.target, l.target.target
	}
	skip := cur != nil && cur.n.isDir()
	if skip {
		cur.n.hidLink = true
	}
	switch {
	case skip && cur.n.implicit:
		return errSymlink(d.tarName, "other entries have a path through the symlink")
	case skip:
	case d.linkname == "":
		return errCorrupt("symlink %q has an empty target", d.tarName)
	default:
		d.name = base
		dir.put(d)
	}
	return nil
}

// finish unpacks what is left to unpack at the end, and indexes the FS. Nothing
// is read anymore, and it stops with the cause of ctx once ctx is done.
func (b *builder) finish(ctx context.Context) error {
	if err := b.unpackLast(ctx); err != nil {
		return err
	}
	b.warnPlaces()
	if err := index(ctx, b.root); err != nil {
		return err
	}
	b.warnModes()
	return nil
}

// leadsOut reports whether the target of a symlink can lead out of the
// root, where the symlink is depth directories below the root. A ".." that
// follows a name can, as the name can be another symlink.
func leadsOut(target string, depth int) bool {
	if strings.HasPrefix(target, "/") {
		return true
	}
	named := false
	for _, e := range strings.Split(target, "/") {
		switch e {
		case "", ".":
		case "..":
			if named || depth == 0 {
				return true
			}
			depth--
		default:
			named = true
		}
	}
	return false
}

// index sorts the entries of each directory under root by name. It then
// numbers the inodes from 1 at the root, in the order that a walk of the
// sorted entries finds them, and counts the links to each. A directory has
// a link from its entry, from its own "." and from the ".." of each
// directory in it. It stops with the cause of ctx once ctx is done.
func index(ctx context.Context, root *dirent) error {
	if err := sortDirs(ctx, root.n); err != nil {
		return err
	}
	root.n.ino = 1
	next := uint64(2)
	dirs := []*inode{root.n}
	for len(dirs) > 0 {
		n := dirs[len(dirs)-1]
		dirs = dirs[:len(dirs)-1]
		n.nlink = 2
		for i := len(n.list) - 1; i >= 0; i-- {
			c := n.list[i].n
			if c.isDir() {
				n.nlink++
				dirs = append(dirs, c)
			} else {
				c.nlink++
			}
		}
		for _, d := range n.list {
			if d.n.ino == 0 {
				d.n.ino = next
				next++
			}
		}
	}
	return nil
}

// sortDirs lists the entries of each directory under n by name, and drops
// the maps of them. It stops with the cause of ctx once ctx is done.
func sortDirs(ctx context.Context, n *inode) error {
	dirs := []*inode{n}
	for len(dirs) > 0 {
		if err := context.Cause(ctx); err != nil {
			return err
		}
		n := dirs[len(dirs)-1]
		dirs = dirs[:len(dirs)-1]
		if n.list != nil || len(n.children) == 0 {
			continue
		}
		n.list = make([]*dirent, 0, len(n.children))
		for _, d := range n.children {
			n.list = append(n.list, d)
			if d.n.isDir() {
				dirs = append(dirs, d.n)
			}
		}
		// A directory can have a million entries. Once ctx is done, they
		// all compare as equal, which ends the sort soon.
		var err error
		steps := 0
		slices.SortFunc(n.list, func(a, b *dirent) int {
			if steps++; steps%(1<<16) == 0 && err == nil {
				err = context.Cause(ctx)
			}
			if err != nil {
				return 0
			}
			return strings.Compare(a.name, b.name)
		})
		if err != nil {
			return err
		}
		n.children = nil
	}
	return nil
}

// buildFS reads the archive from tr into an FS. The FS reads regular
// files from r, at base plus their offset in the archive. The entries are
// laid out as dpkg -i unpacks the data member, or with gnuTar set as GNU tar
// extracts the control member. tr reads them by the rules of the same member,
// as NewReader or NewControlReader returns it. buildFS returns ErrLimit for an
// archive of more entries than the limit, as Options tells how to count them. It
// stops with the cause of ctx once ctx is done.
func buildFS(ctx context.Context, tr *Reader, r io.ReaderAt, base int64, u rules) (*FS, error) {
	b := newBuilder(u)
	// The cause of ctx can wrap any error, such as ErrLimit. It comes before the
	// errors of the archive.
	fail := func(err error) (*FS, error) {
		if cause := context.Cause(ctx); cause != nil {
			return nil, cause
		}
		return nil, err
	}
	for {
		if err := context.Cause(ctx); err != nil {
			return nil, err
		}
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if err := b.add(h, base+tr.dataPos); err != nil {
			return fail(err)
		}
	}
	if err := b.finish(ctx); err != nil {
		return fail(err)
	}
	return &FS{r: r, root: b.root, warns: b.warns}, nil
}
