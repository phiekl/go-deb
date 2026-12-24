// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package deb

import (
	"fmt"
	"slices"
	"strings"
)

// Field is a field of a control file.
type Field struct {
	// Name is the name of the field as written.
	Name string
	// Value is the value as dpkg keeps it. It starts at the first
	// character after the colon and the blanks that follow it, includes
	// the continuation lines and their newlines, and leaves out the
	// whitespace at its end. A value that starts on the next line starts
	// with a newline. It ends at its first NUL byte, as dpkg keeps values
	// as C strings.
	Value string
}

// Stanza is the stanza of fields in a control file. dpkg used to call it
// a paragraph.
//
// The fields are the ones in the file. dpkg still reads some obsolete names
// as other fields, with a warning. It appends a Revision, Package-Revision
// or Package_Revision to the Version before it, and takes Recommended as
// Recommends, Optional as Suggests and Class as Priority. A caller that
// needs what dpkg installs has to look for these too, and Warnings finds
// them.
type Stanza struct {
	// Fields holds the fields in their order.
	Fields []Field
}

// Get returns the value of the named field. Names are compared ignoring
// ASCII case. Obsolete names aren't resolved, and Get("Version") doesn't
// include a Revision field. Warnings tells where dpkg reads another value.
func (p *Stanza) Get(name string) (string, bool) {
	for _, f := range p.Fields {
		if equalFold(f.Name, name) {
			return f.Value, true
		}
	}
	return "", false
}

// Warnings returns what dpkg -i fails on or reads as something else in the
// stanza. It looks for a missing or empty Architecture, for upper case letters
// in the Package and for the obsolete names of fields. A field with an obsolete
// name is left out when it makes no difference to dpkg, such as a Revision
// before the Version. The values of the other fields aren't checked, and dpkg
// can still refuse them.
func (p *Stanza) Warnings() []Warning {
	var list []Warning
	warn := func(kind WarningKind, field, format string, args ...any) {
		list = append(list, Warning{Kind: kind, Field: field, Message: fmt.Sprintf(format, args...)})
	}
	// dpkg sets its fields in the order of the file. These hold what it has
	// for the version and the priority so far, and which Class set the latter.
	version, hasVersion := "", false
	priority, class := "", -1
	arch := false
	for i, f := range p.Fields {
		switch foldCase(f.Name) {
		case "architecture":
			arch = true
			if f.Value == "" {
				warn(DpkgFails, f.Name, "dpkg refuses to install a package with an empty architecture")
			}
		case "package":
			if name := foldCase(f.Value); name != f.Value {
				warn(DpkgDiffers, f.Name, "dpkg takes only names in lower case, and reads the name %.100q", name)
			}
		case "version":
			version, hasVersion = f.Value, true
		case "revision", "package-revision", "package_revision":
			// A Version that follows replaces all of this.
			if f.Value != "" && hasVersion {
				version += "-" + f.Value
				warn(DpkgDiffers, f.Name, "dpkg appends it to the Version, and reads the version %.100q", version)
			}
		case "recommended":
			if f.Value != "" {
				warn(DpkgDiffers, f.Name, "dpkg reads it as Recommends, and adds %.100q to that", f.Value)
			}
		case "optional":
			if f.Value != "" {
				warn(DpkgDiffers, f.Name, "dpkg reads it as Suggests, and adds %.100q to that", f.Value)
			}
		case "class":
			if f.Value != "" {
				class = i
			}
		case "priority":
			if f.Value != "" {
				priority, class = dpkgPriority(f.Value), -1
			}
		}
	}
	if class >= 0 {
		f := p.Fields[class]
		if c := dpkgPriority(f.Value); c != priority {
			warn(DpkgDiffers, f.Name, "dpkg reads it as the Priority, which is then %.100q", c)
		}
	}
	if !arch {
		warn(DpkgFails, "Architecture", "dpkg refuses to install a package without this field")
	}
	return list
}

// dpkgPriority returns the priority that dpkg reads from value, as f_priority in
// lib/dpkg/fields.c does. It knows a few priorities in any case, and keeps any
// other as it is. That includes "unknown", which it means to know too but never
// finds, as its table has a hole before it.
func dpkgPriority(value string) string {
	switch p := foldCase(value); p {
	case "required", "important", "standard", "optional", "extra":
		return p
	}
	return value
}

// equalFold reports whether a and b are equal ignoring ASCII case, as
// strncasecmp compares them in the C locale.
func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if lower(a[i]) != lower(b[i]) {
			return false
		}
	}
	return true
}

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// foldCase returns s with its ASCII letters in lower case. Two strings are
// equal by equalFold when their foldCase is the same.
func foldCase(s string) string {
	b := []byte(s)
	for i, c := range b {
		b[i] = lower(c)
	}
	return string(b)
}

// msdosEOF is the end of file character of MS-DOS (Ctrl+Z), which dpkg
// takes as the end of a line.
const msdosEOF = 0x1a

// isSpace is C's isspace in the C locale.
func isSpace(c byte) bool {
	return c == ' ' || c >= '\t' && c <= '\r'
}

// requiredFields are the fields that dpkg can't do without. It only warns
// when others are missing.
var requiredFields = []string{"Package", "Version"}

// statusFields are the fields that dpkg keeps for its own status database,
// and refuses in the control file of a package.
var statusFields = []string{"Status", "Config-Version", "Triggers-Pending", "Triggers-Awaited"}

// ParseStanza parses the control file of a binary package, which has one
// stanza. It follows the syntax that parse_stanza in lib/dpkg/parse.c
// reads, but doesn't check the values of the fields that dpkg knows. It
// returns ErrCorrupt where dpkg fails, such as for a field without a
// colon, a line of only blanks in a value, a missing newline at the end,
// a duplicate field or a field name of one character. It also returns
// ErrCorrupt when Package or Version is missing or empty, and for the
// fields of dpkg's status database, such as Status. A stanza without an
// Architecture is returned, as dpkg-deb reads such a package and only
// dpkg -i refuses it, which Stanza.Warnings tells.
//
// It returns ErrUnsupported for a field name with a NUL byte. dpkg reads
// that as a user-defined field, and prints only the part of its name before
// the NUL byte, which can be the name of another field. It returns ErrLimit
// for a control file of more than 10000 fields.
func ParseStanza(data []byte) (*Stanza, error) {
	ps := &parser{data: data, lno: 1}
	var para *Stanza
	for {
		fields, ok, err := ps.stanza()
		if err != nil {
			return nil, err
		}
		if !ok {
			break
		}
		if para != nil {
			return nil, ps.errorf("several package info entries found, only one allowed")
		}
		para = &Stanza{Fields: fields}
		if ps.eof() {
			break
		}
	}
	if para == nil {
		return nil, errCorrupt("control file has no package information")
	}
	return para, nil
}

// maxFields is the most fields that a stanza can have. The control files of
// packages have a few dozen. Each field takes many times its own size in
// memory.
const maxFields = 10000

// parser is the state of dpkg's parser. The next byte is at pos, and
// lno is the number of the line it is on.
type parser struct {
	data []byte
	pos  int
	lno  int
}

func (ps *parser) eof() bool { return ps.pos >= len(ps.data) }

func (ps *parser) getc() byte {
	c := ps.data[ps.pos]
	ps.pos++
	return c
}

// errorf returns ErrCorrupt with the line that the parser is on. Callers
// quote only the start of a field name, as it can fill the control file.
func (ps *parser) errorf(format string, args ...any) error {
	return errCorrupt("control file, near line %d: %s", ps.lno, fmt.Sprintf(format, args...))
}

// stanza parses a stanza and returns its fields. It returns false when
// no stanza is left.
func (ps *parser) stanza() ([]Field, bool, error) {
	var c byte
	for !ps.eof() {
		c = ps.getc()
		if c != '\n' && c != msdosEOF {
			break
		}
		ps.lno++
	}
	if ps.eof() {
		return nil, false, nil
	}

	var fields []Field
	// values holds the values of the fields found so far, by their names
	// in lower case.
	values := map[string]string{}
	for {
		nameStart := ps.pos - 1
		for !ps.eof() && !isSpace(c) && c != ':' && c != msdosEOF {
			c = ps.getc()
		}
		name := string(ps.data[nameStart : ps.pos-1])
		if name == "" {
			return nil, false, ps.errorf("empty field name")
		}
		if name[0] == '-' {
			return nil, false, ps.errorf("field name %.100q cannot start with hyphen", name)
		}

		for !ps.eof() && c != '\n' && isSpace(c) {
			c = ps.getc()
		}
		switch {
		case ps.eof():
			return nil, false, ps.errorf("end of file after field name %.100q", name)
		case c == '\n':
			return nil, false, ps.errorf("newline in field name %.100q", name)
		case c == msdosEOF:
			return nil, false, ps.errorf("MSDOS end of file (Ctrl+Z) in field name %.100q", name)
		case c != ':':
			return nil, false, ps.errorf("field name %.100q must be followed by colon", name)
		}

		for !ps.eof() {
			c = ps.getc()
			if c == '\n' || !isSpace(c) {
				break
			}
		}
		if ps.eof() {
			return nil, false, ps.errorf("end of file before value of field %.100q (missing final newline)", name)
		}
		if c == msdosEOF {
			return nil, false, ps.errorf("MSDOS end of file (Ctrl+Z) in value of field %.100q (missing newline?)", name)
		}

		blank := false
		valueStart := ps.pos - 1
		for {
			if c == '\n' || c == msdosEOF {
				if blank {
					return nil, false, ps.errorf("blank line in value of field %.100q", name)
				}
				ps.lno++
				if ps.eof() {
					break
				}
				c = ps.getc()
				// An empty line ends the stanza, and a line that
				// starts with something other than a blank starts
				// another field.
				if ps.eof() || c == '\n' || !isSpace(c) {
					break
				}
				ps.pos--
				blank = true
			} else if blank && !isSpace(c) {
				blank = false
			}
			if ps.eof() {
				return nil, false, ps.errorf("end of file during value of field %.100q (missing final newline)", name)
			}
			c = ps.getc()
		}
		valueEnd := ps.pos - 1
		for valueEnd > valueStart && isSpace(ps.data[valueEnd-1]) {
			valueEnd--
		}
		value := cString(ps.data[valueStart:valueEnd])

		if strings.Contains(name, "\x00") {
			return nil, false, fmt.Errorf("%w: control file, near line %d: field name %.100q has a NUL byte",
				ErrUnsupported, ps.lno, name)
		}
		key := foldCase(name)
		if _, ok := values[key]; ok {
			return nil, false, ps.errorf("duplicate value for %.100q field", name)
		}
		// All the fields that dpkg knows have longer names.
		if len(name) < 2 {
			return nil, false, ps.errorf("user-defined field name %q is too short", name)
		}
		if slices.ContainsFunc(statusFields, func(f string) bool { return equalFold(f, name) }) {
			return nil, false, ps.errorf("%q field not allowed in a package", name)
		}
		if len(fields) == maxFields {
			return nil, false, fmt.Errorf("%w: control file has more than %d fields", ErrLimit, maxFields)
		}
		values[key] = value
		fields = append(fields, Field{Name: name, Value: value})

		if ps.eof() || c == '\n' || c == msdosEOF {
			break
		}
	}
	if c == '\n' {
		ps.lno++
	}
	for _, f := range requiredFields {
		if values[foldCase(f)] == "" {
			return nil, false, ps.errorf("missing or empty %q field", f)
		}
	}
	return fields, true, nil
}
