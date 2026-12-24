<!--
SPDX-FileCopyrightText: 2026 Philip Eklöf

SPDX-License-Identifier: MIT
-->

# go-deb

`pxy.se/go/deb` reads Debian binary packages (.deb) of format 2.0 without
running dpkg. It parses the control file and exposes the control and data
members through `io/fs` and as tar streams. It lays out the data member as
`dpkg -i` unpacks it. Members can be uncompressed or compressed with gzip, xz or
zstd.

go-deb follows dpkg 1.23. It rejects a package that dpkg has a reason to
reject, and still reads one that dpkg only fails on because of a bug or a quirk
of its own. `FS.Warnings` and `Stanza.Warnings` list where dpkg fails on a
package that go-deb reads, or installs something else.

There are two exceptions.

- go-deb doesn't check the [values of the
  fields](doc/compatibility.md#control-file) in the control file. It reads a
  package whose name or version dpkg refuses, and has no warning for it.
- `Package.Data` returns `ErrUnsupported` for a package with [paths through its
  own symlinks](doc/compatibility.md#paths-through-symlinks), as what dpkg does
  with those depends on the system.

The library requires Go 1.26 or later. Start with `Open`,
`Package.ControlFields` and `Package.Data`. Run `go doc -all pxy.se/go/deb` for
the package API. The [Go examples](example_test.go) list the files of a package,
extract it to a directory and print its warnings. Read about [untrusted
packages](doc/packages.md#untrusted-packages) before you open any, as not every
resource is limited by default.

- [Reading and extracting packages](doc/packages.md)
- [dpkg compatibility and limits](doc/compatibility.md)
- [Running the tests](doc/testing.md)
