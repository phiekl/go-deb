// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package deb

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"path"
	"strings"
	"testing"
)

// describeFS returns the path, type, target, inode number and warnings of all
// that is in the FS.
func describeFS(f *FS) string {
	var s strings.Builder
	var add func(path string, n *inode)
	add = func(path string, n *inode) {
		fmt.Fprintf(&s, "%s %o %q %d\n", path, n.mode, n.target, n.ino)
		for _, d := range n.list {
			add(path+"/"+d.name, d.n)
		}
	}
	add(".", f.root.n)
	fmt.Fprint(&s, f.warns.list)
	return s.String()
}

// describeEntries returns the type, name and link target of each entry.
func describeEntries(entries []tarEntry) string {
	var names []string
	for _, e := range entries {
		names = append(names, fmt.Sprintf("%c %s>%s", e.typ, e.name, e.linkname))
	}
	return strings.Join(names, ", ")
}

// countNeeded counts the directories that the entries in b.last need and that
// aren't in the tree, and those that have the path of such an entry but no entry
// of their own. It looks at all of the paths.
func countNeeded(b *builder) (missing, blocked int) {
	// dirAt returns the directory at path, or nil when none is there.
	dirAt := func(path string) *inode {
		n := b.root.n
		for _, e := range strings.Split(path[1:], "/") {
			d := n.children[e]
			if d == nil || !d.n.isDir() {
				return nil
			}
			n = d.n
		}
		return n
	}
	seen := map[string]bool{}
	for _, l := range b.last {
		dir := "/"
		elems := strings.Split(l.path, "/")
		for _, e := range elems[:len(elems)-1] {
			if dir = path.Join(dir, e); dir != "/" && !seen[dir] && dirAt(dir) == nil {
				seen[dir] = true
				missing++
			}
		}
	}
	seen = map[string]bool{}
	for _, l := range b.last {
		p := path.Join("/", l.path)
		if endsInDir(l.path) || seen[p] {
			continue
		}
		seen[p] = true
		if n := dirAt(p); n != nil && n.implicit {
			blocked++
		}
	}
	return missing, blocked
}

// buildLayout returns the FS of an archive without a limit that matters, and how
// many entries its layout counts as. It checks what the builder counts as still
// needed after each entry.
func buildLayout(t *testing.T, archive []byte) (string, int, error) {
	t.Helper()
	b := newBuilder(rules{limit: defaultMaxDataEntries})
	tr := NewReader(bytes.NewReader(archive))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err == nil {
			err = b.add(h, tr.dataPos)
		}
		if err != nil {
			return "", 0, err
		}
		if missing, blocked := countNeeded(b); b.missing != missing || b.blocked != blocked {
			t.Errorf("%d directories are missing and %d have no entry after %q, want %d and %d", b.missing, b.blocked, h.Name, missing, blocked)
		}
	}
	if err := b.finish(context.Background()); err != nil {
		return "", 0, err
	}
	return describeFS(&FS{root: b.root, warns: b.warns}), defaultMaxDataEntries - b.left, nil
}

// TestLayoutsLimit builds random archives of symlinks, hard links to them and
// entries that replace the directories on their paths. The layout has to be the
// same at any limit that it fits, and a lower one has to return ErrLimit.
func TestLayoutsLimit(t *testing.T) {
	links := []tarEntry{
		symlink("a", "x"), symlink("a/s", "x"), symlink("a/b/s", "x"), symlink("a/b/c/s", "x"), symlink("b/c/s", "x"), symlink("a/b", "x"),
		symlink("a/.", "x"), symlink("a/b/../s", "x"), symlink("b/../a/s", "x"), symlink("s", "a/s"),
		linkToSymlink("h", "a/s"), linkToSymlink("a/h", "a/b/s"), linkToSymlink("a/s", "a/s"), linkToSymlink("b/h", "h"),
	}
	dirs := []tarEntry{dir("a/"), dir("a/b/"), dir("a/b/c/"), dir("b/"), dir("b/c/"), dir("a/."), dir("a/b/..")}
	others := []tarEntry{
		fifo("a"), fifo("a/b"), fifo("a/b/c"), fifo("b"), fifo("b/c"), fifo("a/s"),
		regular("a/f", ""), regular("a/b/c/f", ""), regular("d/e/f", ""), regular("a/s", ""), regular("a", ""), hardlink("g", "a/f"), hardlink("g", "a/b"),
	}
	// The target counts as more entries than the symlink does.
	long := longName('K', strings.Repeat("./", 640)+".")
	r := rand.New(rand.NewPCG(1, 2))
	valid := 0
	for range 4000 {
		// The entries in last replace what others have left on the paths of the links.
		var entries, last []tarEntry
		for _, d := range dirs[:5] {
			if r.IntN(4) > 0 {
				last = append(last, d)
			}
		}
		more := 4 + r.IntN(8)
		// Some archives start with symlinks at the paths of directories that have no
		// entry. These get one at the end, or a fifo replaces them.
		if r.IntN(4) == 0 {
			last, more = nil, r.IntN(4)
			for _, p := range []string{"a/b", "a/d", "a/e", "a/f"} {
				if r.IntN(4) > 0 {
					entries = append(entries, dir(p+"/x/"), symlink(p, "x"))
					last = append(last, dir(p+"/"))
				}
			}
			if r.IntN(2) == 0 {
				last = []tarEntry{fifo("a"), dir("a/")}
			}
		}
		for range more {
			switch n := r.IntN(20); {
			case n < 7:
				entries = append(entries, links[r.IntN(len(links))])
			case n < 8:
				entries = append(entries, long, links[r.IntN(len(links))])
			case n < 16:
				entries = append(entries, dirs[r.IntN(len(dirs))])
			default:
				entries = append(entries, others[r.IntN(len(others))])
			}
		}
		entries = append(entries, last...)
		b := tarBytes(entries...)
		want, n, err := buildLayout(t, b)
		if t.Failed() {
			t.Fatal(describeEntries(entries))
		}
		if errors.Is(err, ErrCorrupt) || errors.Is(err, ErrUnsupported) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		valid++
		for limit := max(n-3, 1); limit < n+3; limit++ {
			fsys, err := buildFS(context.Background(), NewReader(bytes.NewReader(b)), bytes.NewReader(b), 0, rules{limit: limit})
			if limit < n && errors.Is(err, ErrLimit) || limit >= n && err == nil && describeFS(fsys) == want {
				continue
			}
			t.Errorf("the layout counts as %d entries, and a limit of %d gives another or fails with %v: %s", n, limit, err, describeEntries(entries))
		}
	}
	if valid < 500 {
		t.Errorf("only %d archives have a layout", valid)
	}
}

// TestReplaceDirVisits checks that the work to replace a directory and put it
// back grows with the directories in it, and not with the symlinks that wait for
// them. It counts what the builder looks at, as times would depend on the
// computer.
func TestReplaceDirVisits(t *testing.T) {
	const rounds = 50
	// visits returns how often the builder looks at a directory or path in the
	// rounds, which replace a directory that has the given number of others.
	visits := func(links, dirs int) int {
		b := newBuilder(rules{limit: defaultMaxDataEntries})
		add := func(entries ...tarEntry) {
			t.Helper()
			tr := NewReader(bytes.NewReader(tarBytes(entries...)))
			for {
				h, err := tr.Next()
				if err == io.EOF {
					return
				}
				if err == nil {
					err = b.add(h, 0)
				}
				if err != nil {
					t.Fatal(err)
				}
			}
		}
		// Some symlinks are in directories that never come, and in other ones.
		for i := range links {
			add(symlink(fmt.Sprintf("a/%d", i), "x"), symlink(fmt.Sprintf("a/d%d/%d", i%dirs, i), "x"), symlink(fmt.Sprintf("a/m/%d/s", i), "x"))
		}
		round := []tarEntry{dir("a/")}
		for i := range dirs {
			round = append(round, dir(fmt.Sprintf("a/d%d/", i)))
		}
		round = append(round, fifo("a"))
		before := b.visits
		for range rounds {
			add(round...)
		}
		if missing, blocked := countNeeded(b); b.missing != missing || b.blocked != blocked {
			t.Errorf("%d directories are missing and %d have no entry, want %d and %d", b.missing, b.blocked, missing, blocked)
		}
		return b.visits - before
	}
	for _, dirs := range []int{1, 10, 100} {
		few, many := visits(200, dirs), visits(5000, dirs)
		if few != many {
			t.Errorf("%d directories: %d visits with 600 symlinks, and %d with 15000", dirs, few, many)
		}
		// Each directory is made and removed, and so is the one that has them.
		if most := 6 * rounds * (dirs + 1); many > most {
			t.Errorf("%d directories: %d visits, want at most %d", dirs, many, most)
		}
	}
}
