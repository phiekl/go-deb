// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package deb

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
)

// readControl reads the control member into memory and indexes it.
func (p *Package) readControl(ctx context.Context) error {
	s, err := p.openMember(ctx, p.control)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	limit := p.opts.MaxControlSize
	if limit == 0 {
		limit = defaultMaxControlSize
	}
	var r io.Reader = s
	if limit > 0 {
		r = io.LimitReader(s, limit)
	}
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(r); err != nil {
		return err
	}
	// limit+1 would overflow for the largest limit, and what follows the
	// limit is read on its own.
	if int64(buf.Len()) == limit {
		switch _, err := io.ReadFull(s, make([]byte, 1)); err {
		case io.EOF:
		case nil:
			return fmt.Errorf("%w: %s decompresses to more than %d bytes", ErrLimit, p.control.Name, limit)
		default:
			return err
		}
	}
	// GNU tar takes no data at all for a file that isn't an archive.
	if buf.Len() == 0 {
		return errCorrupt("member %s decompresses to nothing", p.control.Name)
	}
	p.ctrlTar = buf.Bytes()
	tr := NewControlReader(bytes.NewReader(p.ctrlTar))
	p.ctrlFS, err = buildFS(ctx, tr, bytes.NewReader(p.ctrlTar), 0, rules{gnuTar: true, limit: entryLimit(p.opts.MaxControlEntries, defaultMaxControlEntries)})
	if err != nil {
		return fmt.Errorf("%s: %w", p.control.Name, err)
	}
	p.ctrlFS.warnControlFiles()
	s.warnStreams(tr, &p.ctrlFS.warns)
	return nil
}

// maxControlName is the longest name of a file in the control member that
// dpkg -i takes, which is MAXCONTROLFILENAME in lib/dpkg/dpkg.h.
const maxControlName = 100

// warnControlFiles adds warnings about the entries of the control member that
// dpkg -i doesn't install in its database, or fails on. It first opens and
// syncs each of them, as dir_sync_contents in lib/dpkg/dir.c does, and later
// installs them with pkg_infodb_update in src/main/unpack.c.
func (f *FS) warnControlFiles() {
	for _, d := range f.root.n.list {
		switch {
		case d.n.isSymlink():
			// ControlFields fails when the control file leads to no file.
			if d.name != "control" {
				f.warns.add(DpkgDiffers, d.name, "dpkg fails when this symlink doesn't lead to a file, and otherwise installs one that leads to nothing, as it gives each control file another name")
			}
		case d.n.isDir():
			f.warns.add(DpkgFails, d.name, "dpkg takes no directory in the control member")
		case d.n.mode&sIFMT == sIFIFO:
			f.warns.add(DpkgFails, d.name, "dpkg opens each control file, and waits forever for a reader of a fifo")
		case d.n.mode&sIFMT != sIFREG:
			f.warns.add(DpkgFails, d.name, "dpkg opens and syncs each control file, which fails for most devices")
		case strings.Contains(d.name, "."):
			f.warns.add(DpkgDiffers, d.name, "dpkg leaves out a control file with a dot in its name")
		case len(d.name) > maxControlName:
			f.warns.add(DpkgFails, d.name, "dpkg takes no control file with a name of more than %d bytes", maxControlName)
		case d.name == "list":
			f.warns.add(DpkgDiffers, d.name, "dpkg leaves out a control file of this name, as it writes its own")
		}
	}
}

// ControlTar returns the decompressed control member from memory. It is a
// tar archive with the same bytes that dpkg-deb --ctrl-tarfile writes, and
// NewControlReader reads its entries. NewReader can read other numbers in the
// headers than Control has. As in DataTar, all streams of the member are read.
func (p *Package) ControlTar() io.Reader { return bytes.NewReader(p.ctrlTar) }

// Control returns the control member as an FS, read from memory. dpkg
// extracts this member with GNU tar, and the FS is laid out as GNU tar lays
// it out. Open returns ErrCorrupt where GNU tar fails, such as for a name
// with a "..". It returns ErrUnsupported for a symlink that leads out of
// the member, or that another entry replaces or is unpacked through, for a
// regular file whose name ends in a slash, and for a tar format that dpkg's
// own tar reader doesn't take, such as pax. FS.Warnings tells which entries
// dpkg -i fails on or leaves out.
func (p *Package) Control() *FS { return p.ctrlFS }

// ControlFields parses the control file, which is the file named
// "control" in the control member, and returns its stanza. Symlinks are
// followed. It returns ErrCorrupt when that file is missing or can't be
// read, which also matches the error of the FS, such as fs.ErrNotExist.
func (p *Package) ControlFields() (*Stanza, error) {
	// The control member is in memory, and an error is the package's fault.
	b, err := p.ctrlFS.ReadFile("control")
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	return ParseStanza(b)
}

// Temp is the storage that Data decompresses the data member to. Data writes
// the member in order, and ReadAt has to read the first byte that Data wrote at
// offset 0. A new file from os.CreateTemp does that. Seek to the start of a file
// that was used before, as Data writes from where the file is. The FS reads the
// wrong data otherwise. It reads from the Temp for as long as it is used.
type Temp interface {
	io.Writer
	io.ReaderAt
}

// Data returns the data member as an FS, laid out as dpkg -i unpacks it.
// It returns ErrCorrupt for entries that can't be unpacked, such as a hard
// link to a missing file, and for a name with a newline, which dpkg -i
// rejects. Entries that dpkg -i only fails to unpack because it renames
// files at the end, such as a hard link to a symlink, are laid out by the
// same rules as others. FS.Warnings tells where dpkg -i fails or installs
// something else.
//
// Data returns ErrUnsupported for an entry whose path goes through a symlink of
// the package, whichever of them comes first, and for a hard link whose target
// does. dpkg -i unpacks the symlink last. What it does with the entry depends on
// what the system has at the path of the symlink, and Data only knows the
// package. A directory in the package can take the place of the symlink. When
// the symlink comes before the first file in it, the directory has to come before
// that file too. DataTar still reads the entries of a package that Data can't
// unpack.
//
// Data decompresses the member into the Temp that newTemp returns, and
// indexes the archive in the same pass, writing it up to its end. The FS
// reads its files from the Temp. The caller owns the Temp and closes it
// once done with the FS, also when Data fails. An uncompressed member is
// read where it is in the package, and then newTemp isn't called and the
// FS reads its files from the package's io.ReaderAt. Otherwise Data returns an
// error when newTemp is nil or returns a nil Temp. Data stops with an error
// that wraps the cause of ctx once ctx is done.
//
// Data also reads the conffiles file of the control member. It returns
// ErrCorrupt when dpkg -i refuses that file, or when the file marks a path
// of the data member for removal on upgrade.
//
// The decompressed size of the member isn't limited. To limit it, return
// an error from the Write method of the Temp, which Data returns wrapped.
func (p *Package) Data(ctx context.Context, newTemp func() (Temp, error)) (*FS, error) {
	// openMember checks this too, but only after the conffiles file is read.
	if err := context.Cause(ctx); err != nil {
		return nil, fmt.Errorf("read %s: %w", p.data.Name, err)
	}
	removed, err := p.removedConffiles(ctx)
	if err != nil {
		return nil, err
	}
	s, err := p.openMember(ctx, p.data)
	if err != nil {
		return nil, err
	}
	defer func() { _ = s.Close() }()
	u := rules{limit: entryLimit(p.opts.MaxDataEntries, defaultMaxDataEntries), removed: removed}
	if p.data.Compression == "" {
		fsys, err := buildFS(ctx, NewReader(s), p.r, p.data.Offset, u)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p.data.Name, err)
		}
		if err := p.checkConffiles(ctx, fsys); err != nil {
			return nil, err
		}
		return fsys, nil
	}

	if newTemp == nil {
		return nil, fmt.Errorf("%s needs temporary storage, but newTemp is nil", p.data.Name)
	}
	temp, err := newTemp()
	if err != nil {
		return nil, fmt.Errorf("create temporary storage: %w", err)
	}
	if temp == nil {
		return nil, errors.New("create temporary storage: newTemp returned nil")
	}
	w := bufio.NewWriterSize(temp, 256<<10)
	tee := &teeReader{r: s, w: w}
	tr := NewReader(tee)
	// What follows the archive is read, but not kept.
	tr.onEnd = func() error {
		tee.w = nil
		if err := w.Flush(); err != nil {
			return fmt.Errorf("write temporary storage: %w", err)
		}
		return nil
	}
	fsys, err := buildFS(ctx, tr, temp, 0, u)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p.data.Name, err)
	}
	if err := p.checkConffiles(ctx, fsys); err != nil {
		return nil, err
	}
	s.warnStreams(tr, &fsys.warns)
	return fsys, nil
}

// teeReader writes what is read from r to w, until w is nil. It returns no data
// when a write fails, as io.ReadFull drops an error that comes with enough of
// it.
type teeReader struct {
	r io.Reader
	w io.Writer
}

func (t *teeReader) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if n > 0 && t.w != nil {
		if _, werr := t.w.Write(p[:n]); werr != nil {
			return 0, fmt.Errorf("write temporary storage: %w", werr)
		}
	}
	return n, err
}
