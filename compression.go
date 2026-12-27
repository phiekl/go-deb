// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package deb

import (
	"bufio"
	"compress/flate"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"math"
	"slices"

	"pxy.se/go/compress/lzma"
	"pxy.se/go/compress/xz"
	"pxy.se/go/compress/zstd"
)

// DataTar returns the decompressed data member. It is a tar archive with
// the same bytes that dpkg-deb --fsys-tarfile writes, and NewReader reads
// its entries. dpkg reads only the first stream of xz data or the first
// frame of zstd data, and DataTar reads all of them. The Warnings of the FS
// from Data tell when that makes a difference. DataTar reads the package as
// it is read, and stops with an error that wraps the cause of ctx once ctx
// is done. Close it to free the decompressor. Reading it after that returns
// an error that wraps fs.ErrClosed.
func (p *Package) DataTar(ctx context.Context) (io.ReadCloser, error) {
	s, err := p.openMember(ctx, p.data)
	if err != nil {
		// A nil *stream in the interface wouldn't compare equal to nil.
		return nil, err
	}
	return s, nil
}

// source reads a member from the io.ReaderAt, until ctx is done. A
// decompressor can read a lot before it returns any data, and checking ctx
// here stops it. source keeps the error of a read that fails, to tell it
// apart from damaged compressed data.
type source struct {
	ctx      context.Context
	r        io.ReaderAt
	off, end int64
	err      error
}

// source returns a source of the data of the member m.
func (p *Package) source(ctx context.Context, m Member) *source {
	return &source{ctx: ctx, r: p.r, off: m.Offset, end: m.Offset + m.Size}
}

func (s *source) Read(p []byte) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	if s.off >= s.end {
		return 0, io.EOF
	}
	if err := context.Cause(s.ctx); err != nil {
		s.err = fmt.Errorf("stopped at offset %d: %w", s.off, err)
		return 0, s.err
	}
	if int64(len(p)) > s.end-s.off {
		p = p[:s.end-s.off]
	}
	n, err := s.r.ReadAt(p, s.off)
	s.off += int64(n)
	if n == len(p) {
		return n, nil
	}
	// The member ends before the size the package was opened with.
	if err == nil || err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	s.err = fmt.Errorf("read at offset %d: %w", s.off, err)
	return n, s.err
}

// stream is the decompressed data of a member.
type stream struct {
	ctx    context.Context
	name   string
	src    *source
	r      io.Reader
	c      io.Closer
	err    error
	closed bool
	// multi is the r of xz and zstd data.
	multi *multiReader
}

func (s *stream) Read(p []byte) (int, error) {
	if s.closed {
		return 0, fmt.Errorf("read %s: %w", s.name, fs.ErrClosed)
	}
	if s.err != nil {
		return 0, s.err
	}
	// The source checks ctx too, but isn't read for each Read here. The
	// cause is wrapped, as it may be io.EOF, which readers take for the end
	// of the data.
	if err := context.Cause(s.ctx); err != nil {
		return 0, fmt.Errorf("read %s: %w", s.name, err)
	}
	n, err := s.r.Read(p)
	if err != nil {
		s.err = s.classify(err)
	}
	return n, s.err
}

func (s *stream) Close() error {
	closed := s.closed
	s.closed = true
	if closed || s.c == nil {
		return nil
	}
	return s.c.Close()
}

// classify returns the error for a failed read of the stream. That is
// the error of the source where it failed, or else ErrLimit,
// ErrUnsupported or ErrCorrupt for the decompressor's error.
func (s *stream) classify(err error) error {
	var dictSize *lzma.ErrDictSize
	switch {
	case err == io.EOF:
		return err
	case s.src.err != nil:
		return fmt.Errorf("read %s: %w", s.name, s.src.err)
	case errors.As(err, &dictSize):
		return fmt.Errorf("%w: %s: %w", ErrLimit, s.name, err)
	case errors.Is(err, ErrCorrupt), errors.Is(err, ErrLimit), errors.Is(err, ErrUnsupported):
		return err
	// The xz decoder of pxy.se/go/compress v0.1.0 reads blocks with LZMA2
	// alone, and fails with this message for a block header that is
	// intact but lists more filters, such as BCJ or delta before LZMA2.
	// liblzma reads these.
	case err.Error() == "xz: unsupported filter count":
		return fmt.Errorf("%w: %s: xz block uses filters other than LZMA2 alone", ErrUnsupported, s.name)
	}
	return fmt.Errorf("%w: %s: %w", ErrCorrupt, s.name, err)
}

// zstdDefaultWindow is the largest zstd window that dpkg reads, which is
// the libzstd default ZSTD_MAXWINDOWSIZE_DEFAULT.
const zstdDefaultWindow = 1<<27 + 1

// maxZstdWindow is the largest window that the zstd decoder takes.
const maxZstdWindow = 1<<41 + 7<<38

// maxDictCap is the largest dictionary that lzma and xz declare, as an int.
const maxDictCap = int(min(lzma.MaxDictCap, math.MaxInt))

// xzDictCap returns the limit on an xz dictionary for the given
// Options.MaxWindow, or 0 for no limit. The xz decoder raises a limit
// below lzma.MinDictCap to that.
func xzDictCap(maxWindow int64) int {
	if maxWindow <= 0 || maxWindow >= int64(maxDictCap) {
		return 0
	}
	return max(int(maxWindow), lzma.MinDictCap)
}

// zstdWindowLimit returns the limit on a zstd window for the given
// Options.MaxWindow.
func zstdWindowLimit(maxWindow int64) uint64 {
	if maxWindow <= 0 {
		return zstdDefaultWindow
	}
	return uint64(min(max(maxWindow, zstd.MinWindowSize), maxZstdWindow))
}

// These are the magic numbers of zstd data.
const (
	zstdFrameMagic = 0xfd2fb528
	// zstdSkippableMagic starts a skippable frame. Its low 4 bits can have
	// any value.
	zstdSkippableMagic = 0x184d2a50
	// zstdOldMagic starts a frame in the format of zstd 0.5. The numbers
	// after it, up to zstdFrameMagic, are those of zstd 0.6 and 0.7.
	// libzstd still reads these.
	zstdOldMagic = 0xfd2fb525
)

// zstdWindow returns the window size of the zstd frame whose header b
// starts with, as libzstd takes it. That is the window its descriptor
// declares or, for a single segment, its content size, and at least 1 KiB.
// It returns false when b is too short or doesn't start with a frame.
func zstdWindow(b []byte) (uint64, bool) {
	if len(b) < 6 || binary.LittleEndian.Uint32(b) != zstdFrameMagic {
		return 0, false
	}
	descriptor := b[4]
	if descriptor&0x20 == 0 {
		exponent := uint64(b[5] >> 3)
		base := uint64(1) << (10 + exponent)
		return base + base/8*uint64(b[5]&7), true
	}
	// The dictionary ID comes between the descriptor and the content size.
	off := 5 + []int{0, 1, 2, 4}[descriptor&3]
	if len(b) < off {
		return 0, false
	}
	b = b[off:]
	var size uint64
	switch descriptor >> 6 {
	case 0:
		if len(b) < 1 {
			return 0, false
		}
		size = uint64(b[0])
	case 1:
		if len(b) < 2 {
			return 0, false
		}
		size = uint64(binary.LittleEndian.Uint16(b)) + 256
	case 2:
		if len(b) < 4 {
			return 0, false
		}
		size = uint64(binary.LittleEndian.Uint32(b))
	default:
		if len(b) < 8 {
			return 0, false
		}
		size = binary.LittleEndian.Uint64(b)
	}
	return max(size, zstd.MinWindowSize), true
}

// openMember returns the data of the member m, decompressed as
// lib/dpkg/compress.c decompresses it, except that dpkg reads only the
// first stream of xz data and the first frame of zstd data. All of them
// are read here, up to data that isn't one, as gzread in zlib reads the
// members of gzip data. Data that doesn't start as gzip is read as it is.
func (p *Package) openMember(ctx context.Context, m Member) (*stream, error) {
	if err := context.Cause(ctx); err != nil {
		return nil, fmt.Errorf("read %s: %w", m.Name, err)
	}
	src := p.source(ctx, m)
	s := &stream{ctx: ctx, name: m.Name, src: src}
	br := bufio.NewReaderSize(src, 64<<10)
	switch m.Compression {
	case "":
		s.r = br
	case "gzip":
		z, err := newGzipReader(br)
		if err != nil {
			return nil, s.classify(err)
		}
		s.r = z
	case "xz":
		x := &xzStreams{br: br, name: m.Name}
		x.conf = xz.ReaderConfig{SingleStream: true, DictCap: xzDictCap(p.opts.MaxWindow)}
		r, err := newMultiReader(x.next)
		if err != nil {
			return nil, s.classify(err)
		}
		s.r, s.multi = r, r
	case "zstd":
		z := &zstdFrames{br: br, name: m.Name, limit: zstdWindowLimit(p.opts.MaxWindow)}
		r, err := newMultiReader(z.next)
		if err != nil {
			return nil, s.classify(err)
		}
		s.r, s.multi, s.c = r, r, z
	default:
		return nil, fmt.Errorf("%w: %s compression is unknown", ErrUnsupported, m.Compression)
	}
	return s, nil
}

// multiReader reads several compressed streams in a row as one.
type multiReader struct {
	// next returns a reader of the next stream. It returns io.EOF when no
	// other stream follows.
	next func() (io.Reader, error)
	r    io.Reader
	err  error
	// n is how much data was read. first is how much of it is from the first
	// stream, or -1 while none is from another one. later is set once the
	// first stream has ended.
	n, first int64
	later    bool
}

// newMultiReader returns a multiReader that has started the first stream.
func newMultiReader(next func() (io.Reader, error)) (*multiReader, error) {
	m := &multiReader{next: next, first: -1}
	// This also reads past the streams without data at the start, for an error
	// in the one after them to come now.
	for {
		m.r, m.err = next()
		if _, empty := m.r.(eofReader); !empty {
			break
		}
		m.later = true
	}
	if m.err != nil && m.err != io.EOF {
		return nil, m.err
	}
	return m, nil
}

func (m *multiReader) Read(p []byte) (int, error) {
	for m.err == nil {
		n, err := m.r.Read(p)
		if n > 0 && m.later && m.first < 0 {
			m.first = m.n
		}
		m.n += int64(n)
		if err != io.EOF {
			return n, err
		}
		m.later = true
		m.r, m.err = m.next()
		if n > 0 || len(p) == 0 {
			return n, nil
		}
	}
	return 0, m.err
}

// warnStreams adds a warning to w when dpkg misses a part of the archive that
// tr read from s, as it reads only the first stream of xz data and the first
// frame of zstd data. There is no difference when the first one has all the
// entries, with or without the block that ends the archive. The warning comes
// before the others and doesn't count towards maxWarnings, as entries could
// otherwise hide it.
func (s *stream) warnStreams(tr *Reader, w *warnings) {
	if s.multi == nil || s.multi.first < 0 || s.multi.first == tr.endPos || s.multi.first >= tr.endPos+blockSize {
		return
	}
	w.list = slices.Insert(w.list, 0, Warning{Kind: DpkgDiffers, Message: fmt.Sprintf(
		"dpkg reads only the first xz stream or zstd frame of %s, and misses entries in what follows or fails", s.name)})
}

// xzMagic is what an xz stream starts with.
const xzMagic = "\xfd7zXZ\x00"

// xzStreams reads the streams of xz data.
type xzStreams struct {
	br   *bufio.Reader
	name string
	conf xz.ReaderConfig
	// started is set once the first stream was read.
	started bool
}

// next returns a reader of the next stream, for a multiReader. The first
// stream must be there. Another one follows when the xz magic does, after
// any stream padding, which is zero bytes in multiples of four. Other data
// is ignored.
func (x *xzStreams) next() (io.Reader, error) {
	if x.started {
		if err := x.skipPadding(); err != nil {
			return nil, err
		}
		b, err := x.br.Peek(len(xzMagic))
		if err != nil {
			return nil, err
		}
		if string(b) != xzMagic {
			return nil, io.EOF
		}
	}
	x.started = true
	if err := xzCheckSupported(x.br); err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrUnsupported, x.name, err)
	}
	r, err := x.conf.NewReader(x.br)
	if err != nil {
		return nil, noEOF(err)
	}
	return r, nil
}

// skipPadding skips the stream padding. It returns io.EOF when the data
// ends, or when it has zero bytes that aren't stream padding.
func (x *xzStreams) skipPadding() error {
	for n := 0; ; n = (n + 1) % 4 {
		c, err := x.br.ReadByte()
		if err != nil {
			return err
		}
		if c != 0 {
			if n != 0 {
				return io.EOF
			}
			return x.br.UnreadByte()
		}
	}
}

// zstdFrames reads the frames of zstd data with one decoder, which it
// closes with Close.
type zstdFrames struct {
	br    *bufio.Reader
	name  string
	limit uint64
	z     *zstd.Decoder
	// started is set once the first frame was read.
	started bool
}

// next returns a reader of the next frame, for a multiReader. The first
// frame must be there. A skippable frame counts as one without data, and dpkg
// reads nothing after it either. What follows the frames is ignored when it
// doesn't start with the magic number of one.
func (f *zstdFrames) next() (io.Reader, error) {
	b, err := f.br.Peek(4)
	if err != nil && err != io.EOF {
		return nil, err
	}
	var magic uint32
	if len(b) == 4 {
		magic = binary.LittleEndian.Uint32(b)
	}
	switch {
	case magic == zstdFrameMagic:
		f.started = true
		return f.open()
	case magic&^0xf == zstdSkippableMagic:
		f.started = true
		if err := f.skip(); err != nil {
			return nil, err
		}
		return eofReader{}, nil
	case magic >= zstdOldMagic && magic < zstdFrameMagic:
		return nil, fmt.Errorf("%w: %s: zstd data is in the format of a version before 0.8", ErrUnsupported, f.name)
	case f.started:
		return nil, io.EOF
	}
	return nil, zstd.ErrMagicMismatch
}

// eofReader is a reader without data.
type eofReader struct{}

func (eofReader) Read([]byte) (int, error) { return 0, io.EOF }

// open starts the decoder on the frame that follows.
func (f *zstdFrames) open() (io.Reader, error) {
	head, _ := f.br.Peek(18)
	if w, ok := zstdWindow(head); ok && w > f.limit {
		return nil, fmt.Errorf("%w: %s: %w: zstd window is %d bytes, more than %d", ErrLimit, f.name, zstd.ErrWindowSizeExceeded, w, f.limit)
	}
	var err error
	if f.z == nil {
		f.z, err = zstd.NewReader(f.br, zstd.WithDecoderMultistream(false),
			zstd.WithDecoderMaxWindow(f.limit), zstd.WithDecoderMaxMemory(f.limit))
	} else {
		err = f.z.Reset(f.br)
	}
	if err != nil {
		return nil, noEOF(err)
	}
	return f.z, nil
}

// skip skips the skippable frame that follows. Its size comes after its
// magic number.
func (f *zstdFrames) skip() error {
	var h [8]byte
	if _, err := io.ReadFull(f.br, h[:]); err != nil {
		return noEOF(err)
	}
	_, err := io.CopyN(io.Discard, f.br, int64(binary.LittleEndian.Uint32(h[4:])))
	return noEOF(err)
}

func (f *zstdFrames) Close() error {
	if f.z != nil {
		f.z.Close()
	}
	return nil
}

// xzCheckSupported returns an error when br starts with an intact xz
// stream header that declares a reserved integrity check. liblzma skips
// such a check and reads the stream, while the xz decoder of
// pxy.se/go/compress fails with an error that can't be told apart from
// damage.
func xzCheckSupported(br *bufio.Reader) error {
	h, _ := br.Peek(12)
	if len(h) < 12 || string(h[:6]) != xzMagic ||
		crc32.ChecksumIEEE(h[6:8]) != binary.LittleEndian.Uint32(h[8:]) ||
		h[6] != 0 || h[7]&0xf0 != 0 {
		return nil
	}
	switch check := h[7]; check {
	case xz.None, xz.CRC32, xz.CRC64, xz.SHA256:
		return nil
	default:
		return fmt.Errorf("xz stream uses the reserved integrity check %#x", check)
	}
}

// gzipReader reads gzip data as gzread in zlib does. It reads members in
// a row up to the end, or up to data that doesn't start with the gzip
// magic, which it ignores. Data that doesn't start with the magic at all
// is read as it is. Like zlib, it checks the header checksum where there
// is one, and the checksum and length after each member. A member that ends
// early or has a wrong header is an error, as in zlib before 1.3.2. dpkg
// doesn't notice these with zlib 1.3.2, and can install a part of the data.
type gzipReader struct {
	br     *bufio.Reader
	f      io.ReadCloser
	digest uint32
	size   uint32
	raw    bool
	eof    bool
}

// gzipMagic reports whether a gzip member follows in br. It returns an
// error when reading br fails, but not at the end of the data.
func gzipMagic(br *bufio.Reader) (bool, error) {
	b, err := br.Peek(2)
	if err != nil && err != io.EOF {
		return false, err
	}
	return len(b) == 2 && b[0] == 0x1f && b[1] == 0x8b, nil
}

// The flags of a gzip header.
const (
	gzipFlagHCRC    = 1 << 1
	gzipFlagExtra   = 1 << 2
	gzipFlagName    = 1 << 3
	gzipFlagComment = 1 << 4
	gzipFlagsKnown  = 0x1f
)

func newGzipReader(br *bufio.Reader) (*gzipReader, error) {
	g := &gzipReader{br: br}
	member, err := gzipMagic(br)
	if err != nil {
		return nil, err
	}
	if !member {
		g.raw = true
		return g, nil
	}
	if err := g.readHeader(); err != nil {
		return nil, err
	}
	return g, nil
}

// noEOF turns io.EOF into io.ErrUnexpectedEOF, for data that must follow.
func noEOF(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

// readHeader reads the header of a gzip member, as inflate in zlib reads
// it, and starts to decompress the member's data. A name or comment can
// be of any length.
func (g *gzipReader) readHeader() error {
	var h [10]byte
	if _, err := io.ReadFull(g.br, h[:]); err != nil {
		return noEOF(err)
	}
	if h[2] != 8 {
		return fmt.Errorf("gzip header has the unknown compression method %d", h[2])
	}
	flags := h[3]
	if flags&^gzipFlagsKnown != 0 {
		return errors.New("gzip header has unknown flags set")
	}
	crc := crc32.ChecksumIEEE(h[:])
	if flags&gzipFlagExtra != 0 {
		var n [2]byte
		if _, err := io.ReadFull(g.br, n[:]); err != nil {
			return noEOF(err)
		}
		crc = crc32.Update(crc, crc32.IEEETable, n[:])
		extra := make([]byte, binary.LittleEndian.Uint16(n[:]))
		if _, err := io.ReadFull(g.br, extra); err != nil {
			return noEOF(err)
		}
		crc = crc32.Update(crc, crc32.IEEETable, extra)
	}
	for _, flag := range []byte{gzipFlagName, gzipFlagComment} {
		if flags&flag == 0 {
			continue
		}
		for {
			c, err := g.br.ReadByte()
			if err != nil {
				return noEOF(err)
			}
			crc = crc32.Update(crc, crc32.IEEETable, []byte{c})
			if c == 0 {
				break
			}
		}
	}
	if flags&gzipFlagHCRC != 0 {
		var sum [2]byte
		if _, err := io.ReadFull(g.br, sum[:]); err != nil {
			return noEOF(err)
		}
		if binary.LittleEndian.Uint16(sum[:]) != uint16(crc) {
			return errors.New("gzip header has a wrong checksum")
		}
	}
	if g.f == nil {
		g.f = flate.NewReader(g.br)
	} else if err := g.f.(flate.Resetter).Reset(g.br, nil); err != nil {
		return err
	}
	g.digest, g.size = 0, 0
	return nil
}

func (g *gzipReader) Read(p []byte) (int, error) {
	if g.raw {
		return g.br.Read(p)
	}
	for !g.eof {
		n, err := g.f.Read(p)
		g.digest = crc32.Update(g.digest, crc32.IEEETable, p[:n])
		g.size += uint32(n)
		if err != io.EOF {
			return n, err
		}
		var trailer [8]byte
		if _, err := io.ReadFull(g.br, trailer[:]); err != nil {
			return n, noEOF(err)
		}
		if binary.LittleEndian.Uint32(trailer[:4]) != g.digest {
			return n, errors.New("gzip member has a wrong checksum")
		}
		if binary.LittleEndian.Uint32(trailer[4:]) != g.size {
			return n, errors.New("gzip member has a wrong length")
		}
		member, err := gzipMagic(g.br)
		if err != nil {
			return n, err
		}
		if member {
			if err := g.readHeader(); err != nil {
				return n, err
			}
		} else {
			g.eof = true
		}
		if n > 0 || len(p) == 0 {
			return n, nil
		}
	}
	return 0, io.EOF
}
