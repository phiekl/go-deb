// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package deb

import (
	"fmt"
	"slices"
)

// WarningKind is what dpkg -i does with something that a Warning is about.
type WarningKind int

const (
	// DpkgFails is for what dpkg -i most likely fails on or never finishes. It
	// is also for a package that dpkg can't read its own database after.
	DpkgFails WarningKind = iota + 1
	// DpkgDiffers is for what dpkg -i can read or install in another way than
	// go-deb shows, without an error. It can also fail on it, and that can
	// depend on what the system has already.
	DpkgDiffers
)

// String returns "dpkg fails" or "dpkg differs".
func (k WarningKind) String() string {
	switch k {
	case DpkgFails:
		return "dpkg fails"
	case DpkgDiffers:
		return "dpkg differs"
	}
	return fmt.Sprintf("WarningKind(%d)", int(k))
}

// Warning is about something that go-deb reads in a package, but that dpkg -i
// fails on or takes in another way.
type Warning struct {
	Kind WarningKind
	// Path is the path in the FS of the entry that the warning is about, such
	// as "usr/bin/x". A later entry may have replaced what is there. The path
	// of a conffile may have no entry. It may not be valid UTF-8, as with
	// Header.Path. It is "" when the warning is about the whole member or about
	// a field.
	Path string
	// Field is the name of the field that a warning of a Stanza is about, as
	// written in the control file. It is "" in a warning of an FS.
	Field string
	// Message tells in English what dpkg -i does and why. Names from the
	// package are quoted in it.
	Message string
}

// String returns the kind, the path or field and the message.
func (w Warning) String() string {
	switch {
	case w.Path != "":
		return fmt.Sprintf("%v: %q: %s", w.Kind, w.Path, w.Message)
	case w.Field != "":
		return fmt.Sprintf("%v: field %q: %s", w.Kind, w.Field, w.Message)
	}
	return fmt.Sprintf("%v: %s", w.Kind, w.Message)
}

// maxWarnings is the most warnings of each kind that an FS has. A hostile
// package can have a million entries to warn about. The limit is one for each
// kind, as the entries of one kind could otherwise hide those of the other.
const maxWarnings = 100

// warnings collects the warnings of an FS.
type warnings struct {
	list []Warning
	// count has the number of warnings of each kind.
	count [DpkgDiffers + 1]int
	// cut is set once a warning was left out.
	cut bool
}

// full reports whether there are maxWarnings of the kind already. It is called
// before a warning is added, and notes that one is left out then.
func (w *warnings) full(kind WarningKind) bool {
	if w.count[kind] < maxWarnings {
		return false
	}
	w.cut = true
	return true
}

// add adds a warning about the entry at path, unless there are maxWarnings of
// its kind already.
func (w *warnings) add(kind WarningKind, path, format string, args ...any) {
	if w.full(kind) {
		return
	}
	w.count[kind]++
	w.list = append(w.list, Warning{Kind: kind, Path: path, Message: fmt.Sprintf(format, args...)})
}

// Warnings returns what dpkg -i most likely fails on in the member, or
// can install in another way than the FS shows. The warnings of the data member
// include those about the conffiles file.
//
// The list is a best effort. An empty one doesn't promise that dpkg installs
// the package. It has at most 100 warnings about entries of each kind, and cut
// reports whether more were left out. A kind that is missing from the list was
// never left out, as the limit is one for each kind.
func (f *FS) Warnings() (list []Warning, cut bool) {
	return slices.Clone(f.warns.list), f.warns.cut
}
