// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

// Package deb reads Debian binary packages (.deb) of format 2.0, as modern
// Debian and Ubuntu ship them, with their control and data members. It
// lays out the data member as dpkg -i unpacks it. It follows dpkg 1.23, and
// rejects a package that dpkg has a reason to reject. A package that dpkg
// only fails on because of a bug or a quirk of its own is still read. The
// methods named Warnings tell where dpkg fails on a package that is read, or
// installs something else.
//
// There are two exceptions. The values of the fields in the control file aren't
// checked, and a package whose name or version dpkg refuses is read without a
// warning. Data returns ErrUnsupported for a package with an entry whose path
// goes through one of its own symlinks.
package deb

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
)

var (
	// ErrNotDeb is returned by Open for a file that isn't a Debian binary
	// package of format 2.0. That is a file with another magic or with a
	// first member other than debian-binary, a package in the old format
	// of deb-old(5), which starts with "0.93", or a package whose format
	// version isn't 2.
	ErrNotDeb = errors.New("not a Debian binary package")
	// ErrCorrupt is returned for a package whose structures are damaged
	// or that dpkg has a reason to reject, such as a member that runs past
	// the end of the file, a tar header with a wrong checksum or a hard
	// link to a missing file.
	ErrCorrupt = errors.New("corrupt Debian binary package")
	// ErrUnsupported is returned for a package that dpkg reads but go-deb
	// doesn't. Open returns it for a data member compressed with bzip2 or
	// lzma, which dpkg still reads but calls obsolete, and for a control
	// member in a tar format that only GNU tar reads, such as pax, with a
	// symlink that leads out of it or that another entry replaces or is
	// unpacked through, or with a regular file whose name ends in a slash.
	// Data returns it for an entry whose path goes through a symlink of the
	// package, and for a hard link whose target does. Reading a member
	// returns it for xz data that uses filters other than LZMA2 alone or a
	// reserved integrity check, and for zstd data in the format of a version
	// before 0.8. ParseStanza returns it for a field name with a NUL byte.
	// It wraps errors.ErrUnsupported.
	ErrUnsupported error = &wrapError{"unsupported Debian binary package", errors.ErrUnsupported}
	// ErrLimit is returned when a package exceeds a limit of Options,
	// including the default limits that apply when Options leaves them
	// unset, or has a GNU long name or link target longer than 64 KiB or
	// more than 10000 fields in its control file.
	ErrLimit = errors.New("limit exceeded")
)

// wrapError is an error with its own message that wraps another error.
type wrapError struct {
	msg string
	err error
}

func (e *wrapError) Error() string { return e.msg }
func (e *wrapError) Unwrap() error { return e.err }

func errCorrupt(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrCorrupt, fmt.Sprintf(format, args...))
}

func errNotDeb(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrNotDeb, fmt.Sprintf(format, args...))
}

// The ar archive that holds the members, as dpkg reads it (lib/dpkg/ar.c).
const (
	arMagic      = "!<arch>\n"
	arHeaderSize = 60
	arFmag       = "`\n"
)

// The names of the members, as src/deb/extract.c matches them.
const (
	debianBinary  = "debian-binary"
	controlMember = "control.tar"
	dataMember    = "data.tar"
)

// DetectSize is the number of bytes at the start of a file that Detect
// needs. They hold the ar magic and the header of the first member.
const DetectSize = len(arMagic) + arHeaderSize

// Detect reports whether head, the start of a file, is a Debian binary
// package. It checks the ar magic and that the first member is named
// debian-binary. It needs DetectSize bytes and doesn't check the format
// version.
func Detect(head []byte) bool {
	if len(head) < DetectSize || string(head[:len(arMagic)]) != arMagic {
		return false
	}
	h := head[len(arMagic):DetectSize]
	return string(h[58:60]) == arFmag && arName(h[:16]) == debianBinary
}

// Options set the limits of a package that OpenWith opens. OpenWith checks
// those of the control member, and Data checks those of the data member. DataTar
// only checks MaxWindow, as it returns a stream and keeps no entries.
type Options struct {
	// MaxWindow limits the dictionary size of an xz stream and the window
	// size of a zstd frame, in bytes, as these set the memory that
	// decompressing them takes. It applies to both members. Zero or less
	// applies dpkg's limits, which are none for xz and 128 MiB, the
	// libzstd default, for zstd. A value below the least that a format
	// can declare is raised to that, which is 4 KiB for xz and 1 KiB for
	// zstd. A value beyond the most that a format can declare sets no
	// limit for it. A stream that declares more than the limit returns
	// ErrLimit. That error also wraps *lzma.ErrDictSize for xz and
	// zstd.ErrWindowSizeExceeded for zstd, both of pxy.se/go/compress,
	// which tell this limit from the others. Check for ErrLimit as well,
	// as the ErrCorrupt of damaged zstd data can also wrap
	// zstd.ErrWindowSizeExceeded.
	MaxWindow int64
	// MaxControlSize limits the decompressed size of the control member,
	// which is kept in memory. Zero sets a limit of 64 MiB, and a
	// negative value sets none. A larger member returns ErrLimit.
	MaxControlSize int64
	// MaxControlEntries limits the number of entries in the FS of the
	// control member, and MaxDataEntries the number in that of the data
	// member. Each FS is kept in memory. Every entry of the archive counts,
	// and so does every directory that is made because it is missing from
	// the archive. The name, link target and names of the owner and group
	// of an entry count as one more entry for each 256 bytes that they have
	// together, as they take memory too. Zero sets a limit of 10000 for the
	// control member and 1048576 for the data member, and a negative value
	// sets none. OpenWith returns ErrLimit for a control member with more
	// entries, and Data for a data member. They stop at the entry that is
	// past the limit, or at an earlier one when they can tell there that
	// the member needs more entries than are left.
	MaxControlEntries, MaxDataEntries int
}

// defaultMaxControlSize is the limit on the control member's size when
// Options.MaxControlSize is zero.
const defaultMaxControlSize = 64 << 20

// These are the limits on the entries of the members when
// Options.MaxControlEntries or Options.MaxDataEntries is zero. A control
// member holds a few files, and Open always indexes it.
const (
	defaultMaxControlEntries = 10000
	defaultMaxDataEntries    = 1 << 20
)

// entryLimit returns the limit on the entries of a member that n sets, which
// is MaxControlEntries or MaxDataEntries. The default limit is def.
func entryLimit(n, def int) int {
	switch {
	case n == 0:
		return def
	case n < 0:
		return math.MaxInt
	}
	return n
}

// Member is a member of the package's ar archive.
type Member struct {
	// Name is the name of the member as dpkg reads it, without the
	// spaces and slash that end it in its header, as "data.tar.xz".
	Name string
	// Offset and Size are where the member's data is in the package.
	Offset, Size int64
	// Compression is the compression of the member, as the extension of
	// its name gives it. It is "" for none, or "gzip", "xz" or "zstd".
	Compression string
}

// Package is a Debian binary package, read through an io.ReaderAt. Its
// control member is read by Open and kept in memory. It is safe for
// concurrent use.
type Package struct {
	r       io.ReaderAt
	size    int64
	opts    Options
	version string
	control Member
	data    Member
	ctrlTar []byte
	ctrlFS  *FS
}

// Open reads the package of the given size from r and opens no files
// itself. It reads the members as dpkg does, up to the header of the data
// member, which must lie within size. It decompresses the control member
// into memory and indexes it. It stops with an error that wraps the cause of
// ctx once ctx is done.
func Open(ctx context.Context, r io.ReaderAt, size int64) (*Package, error) {
	return OpenWith(ctx, r, size, Options{})
}

// OpenWith is Open with the given options.
func OpenWith(ctx context.Context, r io.ReaderAt, size int64, opts Options) (*Package, error) {
	p := &Package{r: r, size: size, opts: opts}
	if err := p.readMembers(ctx); err != nil {
		return nil, err
	}
	if err := p.readControl(ctx); err != nil {
		return nil, err
	}
	return p, nil
}

// FormatVersion returns the archive format version from the debian-binary
// member, such as "2.0", without leading zeros. For the package's own
// version, call Get("Version") on the stanza returned by ControlFields.
func (p *Package) FormatVersion() string { return p.version }

// ControlMember returns the control member, which is named control.tar
// with the extension of its compression.
func (p *Package) ControlMember() Member { return p.control }

// DataMember returns the data member, which is named data.tar with the
// extension of its compression.
func (p *Package) DataMember() Member { return p.data }

// readAt reads len(b) bytes at off. It returns io.ErrUnexpectedEOF when r
// has fewer bytes there, and no error when r returns io.EOF with a full
// buffer.
func readAt(r io.ReaderAt, b []byte, off int64) error {
	n, err := r.ReadAt(b, off)
	if n == len(b) {
		return nil
	}
	if err == nil || err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return err
}

// arName returns the name in a member's name field as
// dpkg_ar_normalize_name reads it. The spaces at the end are removed, then
// one slash before them, and the name ends at a NUL byte.
func arName(field []byte) string {
	s := strings.TrimRight(string(field), " ")
	s = strings.TrimSuffix(s, "/")
	if i := strings.IndexByte(s, 0); i >= 0 {
		s = s[:i]
	}
	return s
}

// arSize parses the size field of a member's header as
// dpkg_ar_member_parse_size does. It reads decimal digits after any
// leading spaces, up to a space, and ignores anything after that.
func arSize(field []byte, name string) (int64, error) {
	s := strings.TrimLeft(string(field), " ")
	var size int64
	for i := 0; i < len(s) && s[i] != ' '; i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return 0, errCorrupt("size of member %q has the invalid character %q", name, c)
		}
		size = size*10 + int64(c-'0')
	}
	return size, nil
}

// compressions maps the extensions of the members' names to the
// compressions that go-deb reads, as compressor_find_by_extension in dpkg
// finds them.
var compressions = map[string]string{
	"":     "",
	".gz":  "gzip",
	".xz":  "xz",
	".zst": "zstd",
}

// obsoleteCompressions maps the extensions of the compressions that dpkg
// still reads in a data member, but not in a control member, and go-deb
// doesn't read.
var obsoleteCompressions = map[string]string{
	".bz2":  "bzip2",
	".lzma": "lzma",
}

// readMembers reads the ar archive up to the header of the data member, as
// extracthalf in src/deb/extract.c of dpkg 1.23 does when it unpacks a
// package.
func (p *Package) readMembers(ctx context.Context) error {
	if err := context.Cause(ctx); err != nil {
		return fmt.Errorf("read magic: %w", err)
	}
	if p.size < int64(len(arMagic)) {
		return errNotDeb("file too short for the ar magic")
	}
	magic := make([]byte, len(arMagic))
	if err := readAt(p.r, magic, 0); err != nil {
		return fmt.Errorf("read magic: %w", err)
	}
	switch {
	case string(magic) == arMagic:
	case strings.HasPrefix(string(magic), "0.93"):
		return errNotDeb("package is in the old format of deb-old(5), which isn't read")
	default:
		return errNotDeb("no ar magic")
	}
	// ar pads each member to an even size, and dpkg takes a package of an
	// odd size as truncated since 1.23.6.
	if p.size%2 != 0 {
		return errCorrupt("package is truncated, as its size of %d bytes is odd", p.size)
	}

	pos := int64(len(arMagic))
	hdr := make([]byte, arHeaderSize)
	first := true
	for {
		if err := context.Cause(ctx); err != nil {
			return fmt.Errorf("read member header at offset %d: %w", pos, err)
		}
		if pos+arHeaderSize > p.size {
			return errCorrupt("member header at offset %d runs past the end of the file", pos)
		}
		if err := readAt(p.r, hdr, pos); err != nil {
			return fmt.Errorf("read member header at offset %d: %w", pos, err)
		}
		if string(hdr[58:60]) != arFmag {
			return errCorrupt("member header at offset %d has a bad magic", pos)
		}
		name := arName(hdr[:16])
		size, err := arSize(hdr[48:58], name)
		if err != nil {
			return err
		}
		m := Member{Name: name, Offset: pos + arHeaderSize, Size: size}
		// The next member starts after this one and the padding that
		// makes its size even.
		next := m.Offset + size + size&1
		inFile := next <= p.size

		switch {
		case first:
			if name != debianBinary {
				return errNotDeb("first member %q is not %s", name, debianBinary)
			}
			if !inFile {
				return errCorrupt("member %s runs past the end of the file", name)
			}
			if err := p.readVersion(ctx, m); err != nil {
				return err
			}
			first = false
		case strings.HasPrefix(name, "_"):
			// Members whose names start with an underscore are
			// optional, and dpkg skips those it doesn't know.
		case strings.HasPrefix(name, controlMember):
			ext := name[len(controlMember):]
			c, ok := compressions[ext]
			if !ok {
				return errCorrupt("member %q has an unknown compression", name)
			}
			if p.control.Name != "" {
				return errCorrupt("package has two control members")
			}
			if size == 0 {
				return errCorrupt("member %s is empty", name)
			}
			if !inFile {
				return errCorrupt("member %s runs past the end of the file", name)
			}
			m.Compression = c
			p.control = m
		case p.control.Name == "":
			return errCorrupt("member %q comes before %s", name, controlMember)
		case strings.HasPrefix(name, dataMember):
			ext := name[len(dataMember):]
			c, ok := compressions[ext]
			if !ok {
				if o, obsolete := obsoleteCompressions[ext]; obsolete {
					return fmt.Errorf("%w: member %s uses obsolete %s compression", ErrUnsupported, name, o)
				}
				return errCorrupt("member %q has an unknown compression", name)
			}
			if size == 0 {
				return errCorrupt("member %s is empty", name)
			}
			if !inFile {
				return errCorrupt("member %s runs past the end of the file", name)
			}
			m.Compression = c
			p.data = m
			// Anything after the data member is never read.
			return nil
		default:
			return errCorrupt("member %q comes before %s", name, dataMember)
		}
		pos = next
	}
}

// readVersion reads the debian-binary member as deb_version_parse in dpkg
// does. Its first line is the format version, which is a major and a
// minor version of decimal digits with a dot between them, each at most
// the largest C int. The line ends at a newline or at the first NUL byte,
// and the newline must come first. The major version must be 2.
func (p *Package) readVersion(ctx context.Context, m Member) error {
	br := bufio.NewReader(p.source(ctx, m))
	// The first line must end in a newline before any NUL byte.
	for {
		c, err := br.ReadByte()
		if err == io.EOF || err == nil && c == 0 {
			return errCorrupt("%s has no newline", debianBinary)
		}
		if err != nil {
			return fmt.Errorf("read %s: %w", debianBinary, err)
		}
		if c == '\n' {
			break
		}
	}

	br.Reset(p.source(ctx, m))
	// number reads digits and returns their value and the byte after
	// them, which is 0 at the end of the member.
	number := func(what string) (int64, byte, error) {
		var n int64
		digits := 0
		for ; ; digits++ {
			c, err := br.ReadByte()
			if err == io.EOF {
				c = 0
			} else if err != nil {
				return 0, 0, fmt.Errorf("read %s: %w", debianBinary, err)
			}
			if c < '0' || c > '9' {
				if digits == 0 {
					return 0, 0, errCorrupt("format version has an empty %s component", what)
				}
				return n, c, nil
			}
			if n = n*10 + int64(c-'0'); n > math.MaxInt32 {
				return 0, 0, errCorrupt("format version has a %s component that is too big", what)
			}
		}
	}
	major, c, err := number("major")
	if err != nil {
		return err
	}
	if c != '.' {
		return errCorrupt("format version has no dot")
	}
	minor, c, err := number("minor")
	if err != nil {
		return err
	}
	if c != '\n' && c != 0 {
		return errCorrupt("format version is followed by %q", c)
	}
	if major != 2 {
		return errNotDeb("package has format version %d.%d", major, minor)
	}
	p.version = fmt.Sprintf("%d.%d", major, minor)
	return nil
}
