// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package deb

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"math"
	"path"
	"strings"
	"time"
)

// These are the types of entries, as the typeflag of their tar headers
// gives them.
const (
	// TypeReg is a regular file. A typeflag of 0 is read as TypeReg.
	TypeReg = '0'
	// TypeLink is a hard link to the file named by Header.Linkname.
	TypeLink = '1'
	// TypeSymlink is a symlink to Header.Linkname.
	TypeSymlink = '2'
	// TypeChar is a character device.
	TypeChar = '3'
	// TypeBlock is a block device.
	TypeBlock = '4'
	// TypeDir is a directory.
	TypeDir = '5'
	// TypeFifo is a named pipe.
	TypeFifo = '6'
)

// These are the file type bits of a Unix mode.
const (
	sIFMT   = 0o170000
	sIFSOCK = 0o140000
	sIFLNK  = 0o120000
	sIFREG  = 0o100000
	sIFBLK  = 0o060000
	sIFDIR  = 0o040000
	sIFCHR  = 0o020000
	sIFIFO  = 0o010000
)

// blockSize is the size of a tar header and of the blocks of its data.
const blockSize = 512

// maxLongName is the longest name or link target in a GNU long name
// entry that is read. Linux takes paths of up to 4 KiB.
const maxLongName = 64 << 10

// Header is an entry of a tar archive, as dpkg reads it.
type Header struct {
	// Name is the name of the entry as recorded. It comes from a GNU long
	// name entry before it where there is one. In the ustar format, the
	// prefix is joined to it.
	Name string
	// Path is where dpkg unpacks the entry, relative to the root, such as
	// "usr/bin/x". It is the cleaned name without the slashes and "./"
	// that it starts with, and without the slashes that it ends with. The
	// root directory is ".", and a ".." at the root stays there. Symlinks
	// of the archive aren't followed, and Package.Data returns
	// ErrUnsupported for an entry whose name goes through one.
	//
	// Path keeps the bytes of the name, which may not be valid UTF-8. The
	// methods of FS then return an error that wraps fs.ErrInvalid for it.
	// Find such an entry with FS.ReadDir and open it with DirEntry.Open.
	Path string
	// Typeflag is the type of the entry, which is one of TypeReg,
	// TypeLink, TypeSymlink, TypeChar, TypeBlock, TypeDir and TypeFifo. A
	// typeflag of 0 is returned as TypeReg.
	Typeflag byte
	// Mode and UnixMode are the entry's mode with the bits of its type,
	// as dpkg takes it. A hard link has the type of a regular file.
	Mode     fs.FileMode
	UnixMode uint32
	// Size is the size that the header records. Only a regular file has
	// that much data.
	Size int64
	// Linkname is the target of a symlink or a hard link. It is empty for
	// any other entry, whatever its header records.
	Linkname string
	// UID and GID are the owner and group, and Uname and Gname are their
	// names, if the header records them.
	UID, GID     uint32
	Uname, Gname string
	// Mtime is the time of the last modification, to the second.
	Mtime time.Time
	// Major and Minor are the numbers of a device. They are the low 32
	// bits of what is recorded, as dpkg takes them.
	Major, Minor uint32

	// unpack is the name that the entry is unpacked to, without the
	// slashes and "./" it starts with.
	unpack string
}

// Reader reads a tar archive as dpkg reads a data member, with the rules
// of tar_extractor in lib/dpkg/tarfn.c. It reads the v7, ustar and GNU
// formats, with GNU long names and link targets and base-256 numbers. The
// data of each regular file is read with Read. A Reader doesn't apply the
// checks that dpkg -i makes when it unpacks the entries, which Package.Data
// applies. NewControlReader tells how a Reader of the control member differs.
type Reader struct {
	r   io.Reader
	pos int64
	blk [blockSize]byte
	hdr *Header
	// dataPos is where the data of the current regular file starts.
	// remain is how much of that data is left to read, and pad is the
	// length of the padding after it.
	dataPos     int64
	remain, pad int64
	err         error
	// endPos is where the archive ends, once it did. That is at the start of
	// the header that ends it, or at the end of the data.
	endPos int64
	// onEnd is called at the end of the archive, before what follows it
	// is read.
	onEnd func() error
	// gnuTar is set to follow GNU tar in what it takes as a number in a header,
	// as a GNU long name and as the end of the archive, and to return entries
	// without a name. It then also fails where dpkg's own reader ends the archive
	// without an error, but GNU tar fails. That is at a damaged header without a
	// name, and where the data ends within a GNU long name.
	gnuTar bool
}

// NewReader returns a Reader of the data member in r, such as the stream that
// Package.DataTar returns. Use NewControlReader for the control member, as dpkg
// reads that by other rules.
func NewReader(r io.Reader) *Reader {
	return &Reader{r: &stickyReader{r: r}}
}

// NewControlReader returns a Reader of the control member in r, such as the
// stream that Package.ControlTar returns. dpkg extracts that member with GNU
// tar. The Reader reads the numbers in the headers as GNU tar does. It also
// reads a GNU long name or link target up to its first NUL byte, where a Reader
// that NewReader returns ends it at the size in its header at the latest. It
// returns ErrCorrupt for a damaged header without a name that isn't a block of
// zeros, and where the data ends within a GNU long name, as GNU tar fails there.
// The Reader that NewReader returns ends the archive at these.
//
// Both read the same formats. GNU tar also reads others, such as pax, and the
// Reader returns ErrUnsupported for the types of entries that only these have.
// It ignores a few stray bytes after the last entry, as GNU tar does, and
// returns entries without a name. GNU tar takes such a directory as the root, and
// fails to extract other files without a name.
func NewControlReader(r io.Reader) *Reader {
	return &Reader{r: &stickyReader{r: r}, gnuTar: true}
}

// stickyReader reads from r, and returns the first error of r again for each
// later read. io.ReadFull and io.CopyN drop an error that comes with all the
// data they want, and r may not repeat it.
type stickyReader struct {
	r   io.Reader
	err error
}

func (s *stickyReader) Read(p []byte) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	n, err := s.r.Read(p)
	s.err = err
	return n, err
}

// read reads len(b) bytes and returns how many it read. It returns
// io.EOF when there were none.
func (tr *Reader) read(b []byte) (int, error) {
	n, err := io.ReadFull(tr.r, b)
	tr.pos += int64(n)
	return n, err
}

// skip reads past n bytes.
func (tr *Reader) skip(n int64) error {
	m, err := io.CopyN(io.Discard, tr.r, n)
	tr.pos += m
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return err
}

// fail makes err the error of every later call. An io.ErrUnexpectedEOF
// at the end of the archive becomes ErrCorrupt.
func (tr *Reader) fail(err error) error {
	if err == io.ErrUnexpectedEOF {
		err = errCorrupt("tar archive ends unexpectedly")
	}
	tr.err = err
	return err
}

// end ends the archive at pos after reading what follows it, as dpkg -i
// does. It fails when the decompressor fails.
func (tr *Reader) end(pos int64) error {
	tr.hdr, tr.endPos = nil, pos
	if tr.onEnd != nil {
		if err := tr.onEnd(); err != nil {
			return tr.fail(err)
		}
	}
	n, err := io.Copy(io.Discard, tr.r)
	tr.pos += n
	if err != nil {
		return tr.fail(err)
	}
	tr.err = io.EOF
	return io.EOF
}

// Next skips what is left of the current entry's data, advances to the
// next entry and returns its header. It returns io.EOF at the end of the
// archive. The archive ends at a header that fails to decode and has no
// name, such as a block of zeros, or where the data ends after a header.
// Next reads the data that follows the end, as dpkg -i does, and returns
// any error in it, such as damaged compression. When reading fails right after
// a whole header, Next returns that header, and the next call that has to read
// more returns the error. It returns ErrCorrupt for the headers that dpkg
// rejects, and ErrLimit for a GNU long name or link target longer than 64 KiB.
// In the control member, it returns ErrUnsupported for an entry of a type that
// only GNU tar reads.
func (tr *Reader) Next() (*Header, error) {
	if tr.err != nil {
		return nil, tr.err
	}
	if err := tr.skip(tr.remain); err != nil {
		return nil, tr.fail(err)
	}
	tr.remain = 0
	if err := tr.skip(tr.pad); err != nil {
		return nil, tr.fail(err)
	}
	tr.pad = 0
	tr.hdr = nil

	var longName, longLink *string
	for {
		n, err := tr.read(tr.blk[:])
		if n == 0 && err == io.EOF {
			return nil, tr.end(tr.pos)
		}
		if err == io.ErrUnexpectedEOF {
			// GNU tar ignores a part of a block at the end, but fails for an
			// archive that has no whole one.
			if tr.gnuTar && tr.pos >= blockSize {
				return nil, tr.end(tr.pos - int64(n))
			}
			return nil, tr.fail(errCorrupt("partially read tar header"))
		}
		if err != nil {
			return nil, tr.fail(err)
		}
		h, msg := decodeHeader(&tr.blk, tr.gnuTar)
		if msg != "" {
			// A block of zeros fails its checksum and has no name,
			// and ends the archive.
			if h.Name == "" && (!tr.gnuTar || tr.blk == [blockSize]byte{}) {
				return nil, tr.end(tr.pos - blockSize)
			}
			return nil, tr.fail(errCorrupt("%s in the header of %q", msg, h.Name))
		}
		typ := h.Typeflag
		if typ != 'L' && typ != 'K' {
			if longName != nil {
				h.Name = *longName
			}
			if longLink != nil {
				h.Linkname = *longLink
			}
			longName, longLink = nil, nil
		}
		if h.Name == "" && !tr.gnuTar {
			return nil, tr.fail(errCorrupt("invalid tar header with empty name field"))
		}
		switch typ {
		case TypeReg, TypeLink, TypeSymlink, TypeChar, TypeBlock, TypeDir, TypeFifo:
		case 'L', 'K':
			s, end, err := tr.readLong(h.Size)
			if err != nil {
				return nil, tr.fail(err)
			}
			if end {
				if tr.gnuTar {
					return nil, tr.fail(io.ErrUnexpectedEOF)
				}
				return nil, tr.end(tr.pos)
			}
			if typ == 'L' {
				longName = &s
			} else {
				longLink = &s
			}
			continue
		case 'V', 'M', 'S', 'D':
			return nil, tr.fail(tr.errType("unsupported GNU", typ))
		case 'X', 'A':
			return nil, tr.fail(tr.errType("unsupported Solaris", typ))
		case 'g', 'x':
			return nil, tr.fail(tr.errType("unsupported PAX", typ))
		default:
			return nil, tr.fail(tr.errType("unknown", typ))
		}
		// Every header has a field for a link target, which dpkg only uses
		// for links.
		if typ != TypeSymlink && typ != TypeLink {
			h.Linkname = ""
		}
		h.setPath()
		tr.hdr = h
		if typ == TypeReg {
			tr.dataPos = tr.pos
			tr.remain = h.Size
			tr.pad = -h.Size & (blockSize - 1)
		}
		return h, nil
	}
}

// errType returns the error for an entry of the type typ, which the Reader
// doesn't read. dpkg's own reader rejects them all. GNU tar reads them, other
// than a file that goes on from another volume, and takes a type that it doesn't
// know as a regular file.
func (tr *Reader) errType(kind string, typ byte) error {
	err := ErrCorrupt
	if tr.gnuTar && typ != 'M' {
		err = ErrUnsupported
	}
	return fmt.Errorf("%w: %s tar header type %q", err, kind, typ)
}

// readLong reads the data of a GNU long name or link target entry of the
// given size as tar_gnu_long in dpkg does. The data is a string up to its
// first NUL byte. With gnuTar set, that byte can also come after the size, in
// the padding of the last block, as read_header in src/list.c of GNU tar reads
// whole blocks. It returns end when the archive ends before a block of the data,
// which ends the archive without an error, as in dpkg.
func (tr *Reader) readLong(size int64) (string, bool, error) {
	if size > maxLongName {
		return "", false, fmt.Errorf("%w: GNU long name or link target is %d bytes, more than %d", ErrLimit, size, maxLongName)
	}
	b := make([]byte, 0, size)
	for left := size; left > 0; left -= blockSize {
		n, err := tr.read(tr.blk[:])
		if n == 0 && err == io.EOF {
			return "", true, nil
		}
		if err == io.ErrUnexpectedEOF {
			return "", false, errCorrupt("partially read tar header")
		}
		if err != nil {
			return "", false, err
		}
		take := min(left, blockSize)
		if tr.gnuTar {
			take = blockSize
		}
		b = append(b, tr.blk[:take]...)
	}
	return cString(b), false, nil
}

// Read reads the data of the current entry. Only a regular file has any
// data.
func (tr *Reader) Read(b []byte) (int, error) {
	if tr.err != nil && tr.err != io.EOF {
		return 0, tr.err
	}
	if tr.remain == 0 {
		return 0, io.EOF
	}
	if int64(len(b)) > tr.remain {
		b = b[:tr.remain]
	}
	n, err := tr.r.Read(b)
	tr.pos += int64(n)
	tr.remain -= int64(n)
	if err == io.EOF && tr.remain > 0 {
		err = io.ErrUnexpectedEOF
	}
	if err != nil && err != io.EOF {
		return n, tr.fail(err)
	}
	return n, nil
}

// setPath sets the paths of the entry. The slashes that end its name are
// left out, as GNU tar does. Only one is left out for a regular file, which
// tar_extractor unpacks as a directory but dpkg -i unpacks as a file.
func (h *Header) setPath() {
	name := h.Name
	if h.Typeflag == TypeReg {
		name = strings.TrimSuffix(name, "/")
	} else {
		name = strings.TrimRight(name, "/")
	}
	h.unpack = skipSlashDotSlash(name)
	h.Path = cleanPath(h.unpack)
}

// skipSlashDotSlash returns s without the slashes and "./" it starts
// with, as path_skip_slash_dotslash in dpkg does.
func skipSlashDotSlash(s string) string {
	for len(s) > 0 && (s[0] == '/' || s[0] == '.' && len(s) > 1 && s[1] == '/') {
		s = s[1:]
	}
	return s
}

// cleanPath returns the path that name, relative to the root, leads to
// through directories. It is an fs.FS path if name is valid UTF-8. A ".." at
// the root stays there.
func cleanPath(name string) string {
	p := path.Clean("/" + name)
	if p == "/" {
		return "."
	}
	return p[1:]
}

// cString returns b up to its first NUL byte.
func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// numErr is the errno that dpkg sets when a number in a tar header fails
// to parse.
type numErr int

const (
	numOK numErr = iota
	numInvalid
	numRange
)

// atol8 parses an octal number as tar_atol8 in dpkg does. It takes any
// leading spaces, then digits up to a NUL byte or a space, and allows
// only NUL bytes and spaces after them.
func atol8(s []byte) (uint64, numErr) {
	i := 0
	for i < len(s) && s[i] == ' ' {
		i++
	}
	if i == len(s) {
		return 0, numInvalid
	}
	var n uint64
	for ; i < len(s) && s[i] != 0 && s[i] != ' '; i++ {
		if s[i] < '0' || s[i] > '7' {
			return 0, numRange
		}
		n = n*8 + uint64(s[i]-'0')
	}
	for ; i < len(s); i++ {
		if s[i] != 0 && s[i] != ' ' {
			return 0, numInvalid
		}
	}
	return n, numOK
}

// atol256 parses a base-256 two's complement number, whose first byte is
// 0x80 or 0xff, as tar_atol256 in dpkg does. The number has at most 64
// bits. A number out of range returns minimum when it is negative and
// maximum otherwise.
func atol256(s []byte, minimum int64, maximum uint64) (uint64, numErr) {
	var n uint64
	c := s[0]
	s = s[1:]
	if c == 0x80 {
		c = 0
	} else {
		n = math.MaxUint64
	}
	sign := c
	outOfRange := func() (uint64, numErr) {
		if sign != 0 {
			return uint64(minimum), numRange
		}
		return maximum, numRange
	}
	size := len(s) + 1
	for ; size > 8; size-- {
		if c != sign {
			return outOfRange()
		}
		c = s[0]
		s = s[1:]
	}
	if c&0x80 != sign&0x80 {
		return outOfRange()
	}
	for {
		n = n<<8 | uint64(c)
		if size--; size == 0 {
			break
		}
		c = s[0]
		s = s[1:]
	}
	return n, numOK
}

func atol(s []byte, minimum int64, maximum uint64) (uint64, numErr) {
	if s[0] == 0xff || s[0] == 0x80 {
		return atol256(s, minimum, maximum)
	}
	return atol8(s)
}

// atoul parses an unsigned number of at most maximum, as tar_atoul in
// dpkg does.
func atoul(s []byte, maximum uint64) (uint64, numErr) {
	n, e := atol(s, 0, math.MaxUint64)
	if n > maximum {
		return math.MaxUint64, numRange
	}
	return n, e
}

// atosl parses a signed number as tar_atosl in dpkg does, for a time_t
// of 64 bits.
func atosl(s []byte) (int64, numErr) {
	n, e := atol(s, math.MinInt64, math.MaxInt64)
	return int64(n), e
}

// fromHeader parses a number as from_header in src/list.c of GNU tar does, and
// reports whether the field s has one from minimum to maximum. It returns a
// negative number in two's complement.
func fromHeader(s []byte, minimum int64, maximum uint64) (uint64, bool) {
	s = skipBlanks(s)
	switch {
	case len(s) > 1 && (s[0] == 0x80 || s[0] == 0xff):
		return fromBase256(s, minimum, maximum)
	case len(s) > 0 && (s[0] == '+' || s[0] == '-'):
		return fromBase64(s, minimum, maximum)
	}
	return fromOctal(s, maximum)
}

// skipBlanks returns the field s without the NUL byte and the white space that
// GNU tar skips at its start.
func skipBlanks(s []byte) []byte {
	if s[0] == 0 {
		s = s[1:]
	}
	for len(s) > 0 && isSpace(s[0]) {
		s = s[1:]
	}
	return s
}

// fromOctal parses the octal number that s starts with. It ends at a NUL byte
// or white space, whatever follows that, and has no digits when s starts with a
// NUL byte.
func fromOctal(s []byte, maximum uint64) (uint64, bool) {
	if len(s) == 0 {
		return 0, false
	}
	// The longest field has 12 digits, which don't overflow.
	var n uint64
	for len(s) > 0 && s[0] >= '0' && s[0] <= '7' {
		n = n*8 + uint64(s[0]-'0')
		s = s[1:]
	}
	if len(s) > 0 && s[0] != 0 && !isSpace(s[0]) {
		return 0, false
	}
	return n, n <= maximum
}

// base64Digits are the digits of a base-64 number in their order.
const base64Digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

// fromBase64 parses s as a base-64 number after its sign, as test versions of
// GNU tar from 1999 wrote numbers. It ends as an octal number does.
func fromBase64(s []byte, minimum int64, maximum uint64) (uint64, bool) {
	negative := s[0] == '-'
	var n uint64
	for s = s[1:]; len(s) > 0; s = s[1:] {
		digit := strings.IndexByte(base64Digits, s[0])
		if digit < 0 {
			break
		}
		if n > math.MaxUint64>>6 {
			return 0, false
		}
		n = n<<6 | uint64(digit)
	}
	if len(s) > 0 && s[0] != 0 && !isSpace(s[0]) {
		return 0, false
	}
	if negative {
		return -n, n <= uint64(-minimum)
	}
	return n, n <= maximum
}

// fromBase256 parses s as a base-256 two's complement number, whose first byte
// is 0x80 or 0xff.
func fromBase256(s []byte, minimum int64, maximum uint64) (uint64, bool) {
	var n uint64
	if s[0] == 0xff {
		n = math.MaxUint64
	}
	sign := n >> 56
	for _, c := range s[1:] {
		if n>>56 != sign {
			return 0, false
		}
		n = n<<8 | uint64(c)
	}
	if sign != 0 {
		return n, -n <= uint64(-minimum)
	}
	return n, n <= maximum
}

// headerChecksum returns the sum of the bytes of the header, taken as
// unsigned, with the checksum field counted as spaces.
func headerChecksum(b *[blockSize]byte) int64 {
	sum := int64(' ' * 8)
	for i, c := range b {
		if i < 148 || i >= 156 {
			sum += int64(c)
		}
	}
	return sum
}

// signedHeaderChecksum is headerChecksum with the bytes taken as signed.
func signedHeaderChecksum(b *[blockSize]byte) int64 {
	sum := headerChecksum(b)
	for i, c := range b {
		if c >= 0x80 && (i < 148 || i >= 156) {
			sum -= 0x100
		}
	}
	return sum
}

// decodeHeader decodes a tar header as tar_header_decode in dpkg does, or with
// gnuTar set, with its numbers as GNU tar reads them. It returns the message of
// the error when the header fails to decode. The name is decoded before
// anything can fail.
func decodeHeader(b *[blockSize]byte, gnuTar bool) (*Header, string) {
	h := &Header{Typeflag: b[156]}
	if h.Typeflag == 0 {
		h.Typeflag = TypeReg
	}
	ustar := string(b[257:263]) == "ustar\x00"
	if ustar && b[345] != 0 {
		h.Name = cString(b[345:500]) + "/" + cString(b[0:100])
	} else {
		h.Name = cString(b[0:100])
	}
	h.Linkname = cString(b[157:257])
	h.Uname = cString(b[265:297])
	h.Gname = cString(b[297:329])
	if gnuTar {
		return h, h.decodeGNUNumbers(b)
	}
	return h, h.decodeNumbers(b)
}

// setMode sets the mode of h to the permissions in mode, with the bits of the
// type of h.
func (h *Header) setMode(mode uint64) {
	var typ uint32
	switch h.Typeflag {
	case TypeReg, TypeLink:
		typ = sIFREG
	case TypeSymlink:
		typ = sIFLNK
	case TypeDir:
		typ = sIFDIR
	case TypeChar:
		typ = sIFCHR
	case TypeBlock:
		typ = sIFBLK
	case TypeFifo:
		typ = sIFIFO
	}
	h.UnixMode = typ | uint32(mode)&0o7777
	h.Mode = fileMode(h.UnixMode)
}

// decodeNumbers decodes the numbers of the header b as dpkg does, and checks
// its checksum. It returns the message of the error when one is invalid.
func (h *Header) decodeNumbers(b *[blockSize]byte) string {
	// dpkg ignores an error in the mode, and takes the value that the
	// parser returns. That is 0 for a field that isn't a number, and
	// 0o7777 after masking for a base-256 number that is out of range.
	mode, _ := atoul(b[100:108], math.MaxUint32)
	h.setMode(mode)
	size, e := atoul(b[124:136], math.MaxInt64)
	if e != numOK {
		return "invalid tar header size field"
	}
	h.Size = int64(size)
	mtime, e := atosl(b[136:148])
	if e != numOK {
		return "invalid tar header mtime field"
	}
	h.Mtime = time.Unix(mtime, 0)
	if h.Typeflag == TypeChar || h.Typeflag == TypeBlock {
		major, _ := atoul(b[329:337], math.MaxUint64)
		minor, _ := atoul(b[337:345], math.MaxUint64)
		h.Major, h.Minor = uint32(major), uint32(minor)
	}
	uid, e := atoul(b[108:116], math.MaxUint32)
	if e != numOK {
		return "invalid tar header uid field"
	}
	h.UID = uint32(uid)
	gid, e := atoul(b[116:124], math.MaxUint32)
	if e != numOK {
		return "invalid tar header gid field"
	}
	h.GID = uint32(gid)

	sum, e := atol8(b[148:156])
	if e != numOK {
		return "invalid tar header checksum field"
	}
	if int64(sum) != headerChecksum(b) {
		return "invalid tar header checksum"
	}
	return ""
}

// decodeGNUNumbers is decodeNumbers by the rules of read_header, tar_checksum
// and decode_header in src/list.c of GNU tar.
func (h *Header) decodeGNUNumbers(b *[blockSize]byte) string {
	// Only an octal number is taken as the checksum. Some old tars wrote the sum
	// of the bytes taken as signed.
	sum, ok := fromOctal(skipBlanks(b[148:156]), math.MaxInt32)
	if !ok {
		return "invalid tar header checksum field"
	}
	if int64(sum) != headerChecksum(b) && int64(sum) != signedHeaderChecksum(b) {
		return "invalid tar header checksum"
	}
	// The size of a hard link is ignored.
	if h.Typeflag != TypeLink {
		size, ok := fromHeader(b[124:136], 0, math.MaxInt64)
		if !ok {
			return "invalid tar header size field"
		}
		h.Size = int64(size)
	}
	// Only the size of an entry that describes others is used, as a long name or
	// a pax header does.
	switch h.Typeflag {
	case 'L', 'K', 'X', 'g', 'x':
		return ""
	}
	mode, ok := fromHeader(b[100:108], math.MinInt64, math.MaxUint64)
	if !ok {
		return "invalid tar header mode field"
	}
	h.setMode(mode)
	mtime, ok := fromHeader(b[136:148], math.MinInt64, math.MaxInt64)
	if !ok {
		return "invalid tar header mtime field"
	}
	h.Mtime = time.Unix(int64(mtime), 0)
	uid, ok := fromHeader(b[108:116], 0, math.MaxUint32)
	if !ok {
		return "invalid tar header uid field"
	}
	gid, ok := fromHeader(b[116:124], 0, math.MaxUint32)
	if !ok {
		return "invalid tar header gid field"
	}
	h.UID, h.GID = uint32(uid), uint32(gid)
	if h.Typeflag != TypeChar && h.Typeflag != TypeBlock {
		return ""
	}
	// A header in the v7 format has no fields for the numbers of a device, which
	// are then 0.
	if magic := string(b[257:265]); magic[:6] != "ustar\x00" && magic != "ustar  \x00" {
		return ""
	}
	// These are C ints in GNU tar. Linux has no devices with negative numbers,
	// and builder.check refuses the large ones that they become here.
	major, ok := fromHeader(b[329:337], math.MinInt32, math.MaxInt32)
	if !ok {
		return "invalid tar header major device number field"
	}
	minor, ok := fromHeader(b[337:345], math.MinInt32, math.MaxInt32)
	if !ok {
		return "invalid tar header minor device number field"
	}
	h.Major, h.Minor = uint32(major), uint32(minor)
	return ""
}

// fileMode returns the fs.FileMode of the Unix mode m.
func fileMode(m uint32) fs.FileMode {
	mode := fs.FileMode(m & 0o777)
	if m&0o4000 != 0 {
		mode |= fs.ModeSetuid
	}
	if m&0o2000 != 0 {
		mode |= fs.ModeSetgid
	}
	if m&0o1000 != 0 {
		mode |= fs.ModeSticky
	}
	switch m & sIFMT {
	case sIFDIR:
		mode |= fs.ModeDir
	case sIFLNK:
		mode |= fs.ModeSymlink
	case sIFCHR:
		mode |= fs.ModeDevice | fs.ModeCharDevice
	case sIFBLK:
		mode |= fs.ModeDevice
	case sIFIFO:
		mode |= fs.ModeNamedPipe
	case sIFSOCK:
		mode |= fs.ModeSocket
	}
	return mode
}
