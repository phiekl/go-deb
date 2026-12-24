<!--
SPDX-FileCopyrightText: 2026 Philip Eklöf

SPDX-License-Identifier: MIT
-->

# Reading and extracting packages

## Opening a package

`Open` takes an `io.ReaderAt` and the size of the package, and opens no files
itself. It keeps the decompressed control member in memory. The data member
isn't read until it is asked for.

`Package.ControlFields` parses the control file. Call `Get` on the stanza that
it returns to read a field, such as `Get("Version")` for the version of the
package. `Package.FormatVersion` returns the version of the archive format
instead, which is usually `2.0`. `Package.Control` returns all files of the
control member as an `FS`.

## Reading the data member

`Data` decompresses the data member into a `Temp` that the caller provides,
such as an `*os.File`, and indexes it in the same pass. An uncompressed data
member is read from the package itself, and no `Temp` is asked for. Keep both
the package and the `Temp` open for as long as the `FS` is used. The caller then
closes the `Temp`, also when `Data` fails.

A new file from `os.CreateTemp` works as a `Temp`. `Data` writes to a file from
where the file is, and the `FS` reads the data from offset 0. Seek to the start
of a file that was used before, or the `FS` reads the wrong data without an
error.

`DataTar` streams the data member without temporary storage. `NewReader` reads
the entries of that stream in the order of the archive, without the checks
that `Data` makes on how they unpack. `ControlTar` returns the control member as
a stream too. Read that one with `NewControlReader`, as dpkg reads the control
member by the rules of GNU tar.

## Files and links

A parent directory that is missing from the archive is listed with a mode of
0755, owners of 0 and `Stat.Implicit` set. An absolute symlink is resolved
from the root of the `FS`, as for a package installed into `/`.

`Data` returns `ErrUnsupported` when the path of an entry, or the target of a
hard link, goes [through a symlink of the
package](compatibility.md#paths-through-symlinks). `DataTar` still reads such a
package.

An `fs.FS` path must be valid UTF-8, but the name of an entry may not be.
`Header.Path` and `Warning.Path` have such a name as it is, and `FS.Open` fails
for it. `ReadDir` lists the entry as a `*deb.DirEntry`, and `DirEntry.Open`
opens it. `DirEntry.Open` doesn't follow a symlink, which reads as its target.

Entries that share a file through hard links have the same `Stat.Ino`. Use
that to find them rather than `Stat.Linkname`, as a later entry may have
replaced the path that it names.

## Warnings

A package that go-deb reads can still fail in dpkg, or install something else.
`FS.Warnings` lists what is known of that for a member, and `Stanza.Warnings`
for the control file. A warning has a kind and a message. It also has the path
of an entry or the name of a field, unless it is about a whole member.

- `DpkgFails` is for what `dpkg -i` most likely fails on or never finishes.
- `DpkgDiffers` is for what `dpkg -i` can read or install in another way without
  an error. It can also fail, which can depend on what the system has.

The list is a best effort, and [the compatibility
document](compatibility.md#warnings) says what it covers. An empty list doesn't
promise that dpkg installs the package.

An `FS` lists at most 100 warnings about entries of each kind, and `Warnings`
also reports whether it left any out. One kind can't hide the other, as each has
a limit of its own. `NewReader` gives no warnings, as they come from how the
entries unpack.

## Extracting a package

`Example_extract` in the [Go examples](../example_test.go) extracts a package
as `dpkg-deb -R` does, but leaves out owners, setuid and setgid bits, devices,
fifos and the times of symlinks. A file that is setuid to another user would
become setuid root if root extracted it with that bit but without its owner. A
program that needs the bits has to set the owner first, as changing the owner
clears them.

`os.CopyFS` isn't enough to extract a package. It fails on names that aren't
valid UTF-8 and on devices and fifos, copies each hard link as a file of its
own, and doesn't keep the modes and times.

The example writes through an `os.Root`, which refuses paths that lead out of
the directory.

## Untrusted packages

### Resources

A package that exceeds one of these limits returns `ErrLimit`. `OpenWith` checks
the options for the control member, and `Data` checks those for the data member.

- `Options.MaxControlSize` limits the decompressed control member to 64 MiB by
  default.
- `Options.MaxControlEntries` limits the control member to 10000 entries by
  default, and `Options.MaxDataEntries` limits the data member to 1048576. A
  directory that is missing from the archive counts as an entry too. The name,
  link target, owner and group of an entry count as one more entry for each 256
  bytes that they have together.
- `Options.MaxWindow` limits the window of zstd data, which is kept in memory,
  to 128 MiB by default. An error for this limit also wraps the one of
  `pxy.se/go/compress`, which is `*lzma.ErrDictSize` for xz and
  `zstd.ErrWindowSizeExceeded` for zstd. To recognise this limit, check for
  both `ErrLimit` and that error, as the `ErrCorrupt` of damaged zstd data can
  also wrap `zstd.ErrWindowSizeExceeded`.
- `ControlFields` and `ParseStanza` read at most 10000 fields, as each takes
  many times its own size in memory.

`DataTar` only checks `Options.MaxWindow`, as it keeps no entries. A program
that keeps what it reads from that stream has to limit the entries itself.

At the default limits, a hostile data member can still take about 800 MiB of
memory while `Data` indexes it, and the `FS` keeps about 500 MiB of that. With
the default garbage collection of Go, the process can grow to about 1.4 GiB. A
hostile `conffiles` file can make it grow by about 450 MiB more. Set lower
limits when several packages are read at once.

Some of what a hostile package can use up isn't limited by default.

- The decompressed size of the data member isn't limited, and a small package
  can fill a disk. Pass `Data` a `Temp` whose `Write` returns an error past
  the size you allow. Stop reading the stream of `DataTar` in the same way.
- The dictionary of xz data can grow to 4 GiB, as in dpkg. Set
  `Options.MaxWindow` to limit it. The presets of `xz` use at most 64 MiB.
- Data after the end of the tar archive is decompressed and checked, but not
  written to the `Temp`. Pass a context with a deadline to limit the time that
  this takes.

### Names and links

Names and link targets are returned as the package has them. The name of a file
can hold any byte except a slash and a NUL byte. `Data` rejects a name with a
newline, as `dpkg -i` does, but `NewReader` returns it, and the control member
can have one too. Quote names before writing them to a log or to a list with one
name per line.

`Header.Name` can start with a slash or have a `..` in it. `Header.Path` is the
cleaned path, which never leads above the root. A backslash in a name separates
directories on Windows. A symlink can point anywhere once it is extracted, and
following it can lead out of the directory. Write to and read from an extracted
package through an `os.Root`.

The value of a field in the control file can be any text, as only its syntax is
checked. `Get("Package")` can return `../../etc`, which dpkg refuses as a name.
Check a value before using it in a path or a command.

### Inspecting packages before they are installed

dpkg can install other content than `Data` shows. It mixes up an entry whose
name ends in `.dpkg-new` or `.dpkg-tmp` with [files of its
own](compatibility.md#names-of-dpkgs-temporary-files), and reads only the first
stream of xz data and the first frame of zstd data, where `Data` reads all of
them. Refuse a package that has a warning of the kind `DpkgDiffers`, which
covers these cases. Look for it in the stanza and in the `FS` of both members.
