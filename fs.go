// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package deb

import (
	"errors"
	"io"
	"io/fs"
	"path"
	"strings"
	"sync"
	"time"
)

var (
	// ErrLoop is returned for a path through too many symlinks.
	ErrLoop = errors.New("too many levels of symlinks")

	errNotDir   = errors.New("not a directory")
	errIsDir    = errors.New("is a directory")
	errTooLarge = errors.New("file is too large to read into memory")
)

// FS is a member of a package, laid out as dpkg -i unpacks it into an
// empty root. It implements fs.FS, fs.ReadDirFS, fs.ReadFileFS, fs.StatFS
// and fs.ReadLinkFS. Its files also implement io.ReaderAt and io.Seeker.
// It is safe for concurrent use.
type FS struct {
	r     io.ReaderAt
	root  *dirent
	warns warnings
}

// Stat describes an entry, and is what the Sys method of the entry's
// fs.FileInfo returns. A hard link and the file it links to share their
// attributes. In the data member, these come from the last entry of either, as
// dpkg -i sets them. In the control member, they come from the entry of the
// file, as GNU tar leaves them alone when it makes a hard link. A directory that
// is missing from the archive but is the parent of an entry has a mode of 0755
// and owners of 0.
type Stat struct {
	// Mode is the entry's mode, and UnixMode is the same mode with Unix
	// bits. The mode of a symlink is 0777, as on Linux.
	Mode     fs.FileMode
	UnixMode uint32
	// Nlink is the number of links to the entry's file. For a directory
	// it counts its entry, its "." and the ".." of each directory in it.
	Nlink uint32
	// UID and GID are the owner and group, and Uname and Gname are their
	// names, if the archive records them.
	UID, GID     uint32
	Uname, Gname string
	// Major and Minor are the numbers of a device.
	Major, Minor uint32
	// Size is the size of a regular file, or the length of a symlink's
	// target.
	Size int64
	// Ino is the number of the entry's file in the FS, which entries that
	// share a file through hard links share. Numbers start at 1 for the
	// root.
	Ino uint64
	// Mtime is the time of the last modification, to the second.
	Mtime time.Time
	// Name is the name of the entry in the archive, and Linkname is the
	// target of a symlink or a hard link as recorded. Both are empty for a
	// directory that is missing from the archive. A hard link's Linkname
	// names the file that it linked to when it was unpacked, and a later
	// entry may have replaced that path since. A hard link to a symlink is
	// a symlink itself, and has the target of that symlink. Ino tells which
	// entries share a file.
	Name, Linkname string
	// Implicit is true for a directory that is missing from the archive.
	Implicit bool
}

func newStat(d *dirent) *Stat {
	n := d.n
	st := &Stat{
		Mode: fileMode(n.mode), UnixMode: n.mode, Nlink: n.nlink, UID: n.uid, GID: n.gid,
		Uname: n.uname, Gname: n.gname, Major: n.major, Minor: n.minor,
		Ino: n.ino, Mtime: time.Unix(n.mtime, 0),
		Name: d.tarName, Linkname: d.linkname, Implicit: n.implicit,
	}
	switch n.mode & sIFMT {
	case sIFREG:
		st.Size = n.size
	case sIFLNK:
		st.Size = int64(len(n.target))
	}
	return st
}

// maxLinks is how many symlinks a path is followed through, as in Linux.
const maxLinks = 40

// lookup returns the entry at name, which is a valid path for fs.FS. It
// follows symlinks on the way, and at the end too when follow is set. An
// absolute symlink target is resolved from the root, as for a package
// unpacked into "/", and ".." at the root stays there.
func (f *FS) lookup(op, name string, follow bool) (*dirent, error) {
	fail := func(err error) (*dirent, error) {
		return nil, &fs.PathError{Op: op, Path: name, Err: err}
	}
	if !fs.ValidPath(name) {
		return fail(fs.ErrInvalid)
	}
	dirs := []*dirent{f.root}
	rest := strings.Split(name, "/")
	links := 0
	for len(rest) > 0 {
		elem := rest[0]
		rest = rest[1:]
		cur := dirs[len(dirs)-1]
		if !cur.n.isDir() {
			return fail(errNotDir)
		}
		switch elem {
		case ".", "":
			continue
		case "..":
			if len(dirs) > 1 {
				dirs = dirs[:len(dirs)-1]
			}
			continue
		}
		d := cur.n.lookup(elem)
		if d == nil {
			return fail(fs.ErrNotExist)
		}
		if d.n.mode&sIFMT == sIFLNK && (follow || len(rest) > 0) {
			if links++; links > maxLinks {
				return fail(ErrLoop)
			}
			if strings.HasPrefix(d.n.target, "/") {
				dirs = dirs[:1]
			}
			rest = append(strings.Split(d.n.target, "/"), rest...)
			continue
		}
		dirs = append(dirs, d)
	}
	return dirs[len(dirs)-1], nil
}

// Open opens the file or directory name, following symlinks. A file also
// implements io.ReaderAt and io.Seeker, and a directory implements
// fs.ReadDirFile with entries of type *DirEntry. The methods of a closed file
// return an error that wraps fs.ErrClosed. A name that isn't valid UTF-8 can't
// be part of a valid path, and its entry is opened with DirEntry.Open instead.
func (f *FS) Open(name string) (fs.File, error) {
	d, err := f.lookup("open", name, true)
	if err != nil {
		return nil, err
	}
	return &file{f: f, d: d, name: path.Base(name)}, nil
}

// Stat returns the fs.FileInfo of the entry name, following symlinks.
func (f *FS) Stat(name string) (fs.FileInfo, error) {
	d, err := f.lookup("stat", name, true)
	if err != nil {
		return nil, err
	}
	return &fileInfo{name: path.Base(name), st: newStat(d)}, nil
}

// Lstat returns the fs.FileInfo of the entry name, not following a
// symlink there.
func (f *FS) Lstat(name string) (fs.FileInfo, error) {
	d, err := f.lookup("lstat", name, false)
	if err != nil {
		return nil, err
	}
	return &fileInfo{name: path.Base(name), st: newStat(d)}, nil
}

// ReadLink returns the target of the symlink name.
func (f *FS) ReadLink(name string) (string, error) {
	d, err := f.lookup("readlink", name, false)
	if err != nil {
		return "", err
	}
	if d.n.mode&sIFMT != sIFLNK {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: fs.ErrInvalid}
	}
	return d.n.target, nil
}

// ReadDir returns the entries of the directory name, sorted by name. Each of
// them has the type *DirEntry.
func (f *FS) ReadDir(name string) ([]fs.DirEntry, error) {
	d, err := f.lookup("readdir", name, true)
	if err != nil {
		return nil, err
	}
	if !d.n.isDir() {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: errNotDir}
	}
	return f.dirEntries(d), nil
}

func (f *FS) dirEntries(d *dirent) []fs.DirEntry {
	entries := make([]fs.DirEntry, len(d.n.list))
	for i, e := range d.n.list {
		entries[i] = &DirEntry{f: f, d: e}
	}
	return entries
}

// ReadFile returns the data of the regular file name, following symlinks.
// It returns an error for a file that is too large for a slice, which is
// one of 2 GiB or more on a system where int has 32 bits.
func (f *FS) ReadFile(name string) ([]byte, error) {
	d, err := f.lookup("readfile", name, true)
	if err != nil {
		return nil, err
	}
	if d.n.isDir() {
		return nil, &fs.PathError{Op: "readfile", Path: name, Err: errIsDir}
	}
	if int64(int(d.n.size)) != d.n.size {
		return nil, &fs.PathError{Op: "readfile", Path: name, Err: errTooLarge}
	}
	b := make([]byte, d.n.size)
	if err := f.readAt(d.n, b, 0); err != nil {
		return nil, &fs.PathError{Op: "readfile", Path: name, Err: err}
	}
	return b, nil
}

// readAt reads len(b) bytes of the regular file n at off, within its size.
func (f *FS) readAt(n *inode, b []byte, off int64) error {
	if len(b) == 0 {
		return nil
	}
	m, err := f.r.ReadAt(b, n.off+off)
	if m == len(b) {
		return nil
	}
	if err == nil || err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return err
}

type fileInfo struct {
	name string
	st   *Stat
}

func (fi *fileInfo) Name() string       { return fi.name }
func (fi *fileInfo) Size() int64        { return fi.st.Size }
func (fi *fileInfo) Mode() fs.FileMode  { return fi.st.Mode }
func (fi *fileInfo) ModTime() time.Time { return fi.st.Mtime }
func (fi *fileInfo) IsDir() bool        { return fi.st.Mode.IsDir() }
func (fi *fileInfo) Sys() any           { return fi.st }

// DirEntry is an entry of a directory. FS.ReadDir and the ReadDir method of an
// open directory return their entries as this type.
type DirEntry struct {
	f *FS
	d *dirent
}

// Name returns the name of the entry in its directory. It may not be
// valid UTF-8.
func (e *DirEntry) Name() string { return e.d.name }

// IsDir reports whether the entry is a directory.
func (e *DirEntry) IsDir() bool { return e.d.n.isDir() }

// Type returns the type bits of the entry's mode.
func (e *DirEntry) Type() fs.FileMode { return fileMode(e.d.n.mode).Type() }

// Info returns the fs.FileInfo of the entry, without following a symlink.
func (e *DirEntry) Info() (fs.FileInfo, error) {
	return &fileInfo{name: e.d.name, st: newStat(e.d)}, nil
}

// String returns the entry as fs.FormatDirEntry formats it.
func (e *DirEntry) String() string { return fs.FormatDirEntry(e) }

// Open opens the entry itself without following a symlink. A symlink
// reads as its target. Open also opens entries whose names aren't valid
// UTF-8, which no fs.FS path can name.
func (e *DirEntry) Open() (fs.File, error) {
	return &file{f: e.f, d: e.d, name: e.d.name}, nil
}

// file is an open file or directory. Once it is closed, its methods return
// an error that wraps fs.ErrClosed.
type file struct {
	f    *FS
	d    *dirent
	name string

	mu     sync.Mutex
	off    int64
	ents   []fs.DirEntry
	listed bool
	closed bool
}

// closedErr returns the error of the operation op on a closed file.
func (fl *file) closedErr(op string) error {
	return &fs.PathError{Op: op, Path: fl.name, Err: fs.ErrClosed}
}

func (fl *file) Stat() (fs.FileInfo, error) {
	fl.mu.Lock()
	defer fl.mu.Unlock()
	if fl.closed {
		return nil, fl.closedErr("stat")
	}
	return &fileInfo{name: fl.name, st: newStat(fl.d)}, nil
}

func (fl *file) Read(p []byte) (int, error) {
	fl.mu.Lock()
	defer fl.mu.Unlock()
	if fl.closed {
		return 0, fl.closedErr("read")
	}
	n, err := fl.readAt(p, fl.off)
	fl.off += int64(n)
	return n, err
}

// ReadAt reads the file's data at off.
func (fl *file) ReadAt(p []byte, off int64) (int, error) {
	fl.mu.Lock()
	closed := fl.closed
	fl.mu.Unlock()
	if closed {
		return 0, fl.closedErr("read")
	}
	if off < 0 {
		return 0, &fs.PathError{Op: "read", Path: fl.name, Err: fs.ErrInvalid}
	}
	n, err := fl.readAt(p, off)
	if err == nil && n < len(p) {
		err = io.EOF
	}
	return n, err
}

// readAt reads at off, up to the size of a regular file. A symlink reads
// as its target, and devices and fifos read as empty. It returns io.EOF
// only when it reads nothing.
func (fl *file) readAt(p []byte, off int64) (int, error) {
	n := fl.d.n
	if n.isDir() {
		return 0, &fs.PathError{Op: "read", Path: fl.name, Err: errIsDir}
	}
	if n.mode&sIFMT == sIFLNK {
		if off >= int64(len(n.target)) {
			return 0, io.EOF
		}
		return copy(p, n.target[off:]), nil
	}
	if n.mode&sIFMT != sIFREG || off >= n.size {
		return 0, io.EOF
	}
	if int64(len(p)) > n.size-off {
		p = p[:n.size-off]
	}
	if err := fl.f.readAt(n, p, off); err != nil {
		return 0, &fs.PathError{Op: "read", Path: fl.name, Err: err}
	}
	return len(p), nil
}

// Seek sets where Read reads next.
func (fl *file) Seek(offset int64, whence int) (int64, error) {
	fl.mu.Lock()
	defer fl.mu.Unlock()
	if fl.closed {
		return 0, fl.closedErr("seek")
	}
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		offset += fl.off
	case io.SeekEnd:
		offset += newStat(fl.d).Size
	default:
		return 0, &fs.PathError{Op: "seek", Path: fl.name, Err: fs.ErrInvalid}
	}
	if offset < 0 {
		return 0, &fs.PathError{Op: "seek", Path: fl.name, Err: fs.ErrInvalid}
	}
	fl.off = offset
	return offset, nil
}

// ReadDir returns the next n entries of a directory, sorted by name, as
// fs.ReadDirFile specifies.
func (fl *file) ReadDir(n int) ([]fs.DirEntry, error) {
	fl.mu.Lock()
	defer fl.mu.Unlock()
	if fl.closed {
		return nil, fl.closedErr("readdir")
	}
	if !fl.d.n.isDir() {
		return nil, &fs.PathError{Op: "readdir", Path: fl.name, Err: errNotDir}
	}
	if !fl.listed {
		fl.ents, fl.listed = fl.f.dirEntries(fl.d), true
	}
	if n > 0 && len(fl.ents) == 0 {
		return nil, io.EOF
	}
	if n <= 0 || n > len(fl.ents) {
		n = len(fl.ents)
	}
	ents := fl.ents[:n:n]
	fl.ents = fl.ents[n:]
	return ents, nil
}

func (fl *file) Close() error {
	fl.mu.Lock()
	defer fl.mu.Unlock()
	if fl.closed {
		return fl.closedErr("close")
	}
	fl.closed = true
	return nil
}

var (
	_ fs.ReadDirFS   = (*FS)(nil)
	_ fs.ReadFileFS  = (*FS)(nil)
	_ fs.StatFS      = (*FS)(nil)
	_ fs.ReadLinkFS  = (*FS)(nil)
	_ io.ReaderAt    = (*file)(nil)
	_ io.Seeker      = (*file)(nil)
	_ fs.ReadDirFile = (*file)(nil)
)
