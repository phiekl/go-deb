<!--
SPDX-FileCopyrightText: 2026 Philip Eklöf

SPDX-License-Identifier: MIT
-->

# dpkg compatibility and limits

See [reading and extracting packages](packages.md) for how to use the library.

Where releases of dpkg differ, the library follows dpkg 1.23.12. It rejects an
archive of odd size and an empty control or data member, which dpkg accepts
before 1.23.6.

## Archive and compression

- Members whose names start with `_` are skipped, and members after the data
  member are ignored, as in dpkg.
- gzip data is read as zlib's `gzread` reads it. Members in a row are joined,
  data after them that isn't gzip is ignored, and data that doesn't start as
  gzip is read as it is.
- A gzip member that ends early or has a wrong header returns `ErrCorrupt`. dpkg
  fails for it with zlib 1.3.1 and older. With zlib 1.3.2, `dpkg-deb` doesn't
  notice this. When the data stops between two entries, dpkg then installs the
  entries before that and reports no error.
- All streams of xz data and all frames of zstd data are read, and data after
  them that isn't another one is ignored. dpkg reads only the first stream or
  frame. It ignores a small amount of data after that, and fails when there is
  more. With a small amount, `Data` has more entries than dpkg installs, and
  one of them can replace a file that dpkg installs.
- A skippable zstd frame counts as a frame. dpkg reads nothing from a member
  that starts with one, as `pzstd` writes it.
- A zstd stream that ends early returns `ErrCorrupt`. dpkg accepts it without
  an error since 1.22.22 and 1.23.6, which have the fix for CVE-2026-2219. A
  release without the fix fails, or never ends when the stream stops within its
  frame header.
- deb-old(5) packages return `ErrNotDeb`, and a data member compressed with
  bzip2 or lzma returns `ErrUnsupported`. dpkg still reads these.
- xz data with a filter before LZMA2, such as x86, ARM64 or delta, or with a
  reserved integrity check returns `ErrUnsupported`, and so does zstd data in
  the format of a version before 0.8. dpkg reads these but doesn't write them.

## Tar archives

- Both members can be in the v7, ustar and GNU formats, which dpkg's own tar
  reader takes. It refuses others, such as pax, and a data member in one of them
  returns `ErrCorrupt`.
- dpkg hands the control member to GNU tar, which reads more formats. go-deb
  returns `ErrUnsupported` for an entry of a type that only they have, and
  doesn't check whether GNU tar would fail on the rest of the member.
- GNU tar takes a directory without a name as the root, and ignores a few stray
  bytes after the last entry. go-deb does the same in the control member. In the
  data member these return `ErrCorrupt`, as dpkg refuses them there.
- The numbers in the headers of the data member are read as dpkg reads them, and
  those of the control member as GNU tar does. GNU tar takes some that dpkg
  refuses, such as `0644 xyz`, and refuses some that dpkg takes. `NewReader` and
  `NewControlReader` follow the same rules.
- A GNU long name or link target in the control member ends at its first NUL
  byte, as in GNU tar, also when its header has a smaller size. In the data
  member, it ends at that size at the latest, as in dpkg.
- A GNU long name or link target longer than 64 KiB returns `ErrLimit`, as
  does a member past the limits of `Options`. dpkg has no such limits.
- A name that is too long for Linux returns `ErrCorrupt`. That is an element of
  a path of more than 255 bytes, or a path or link target of more than 4095
  bytes. The slash that a path starts with counts in the data member. In the
  control member, each byte of the name as spelled counts, other than the
  slashes around it. Only the part after the last `..` counts for the target of
  a hard link there. GNU tar extracts some of the longer paths where it has the
  fix for CVE-2025-45582, but nothing can open them by their whole name.
- A device whose major number is above 4095 or whose minor number is above
  1048575 returns `ErrCorrupt` too, as Linux has no such devices.

## Control member

dpkg extracts the control member with GNU tar, and `Control` shows the whole
member as GNU tar lays it out.

- `Open` returns `ErrCorrupt` where GNU tar fails to extract the entries, as for
  a name with a `..`, any entry that replaces a directory with entries in it, a
  mode or an owner that isn't a number or a damaged header without a name. It
  does so too for a member that decompresses to nothing.
- A directory has the attributes of its last entry, and a hard link those of the
  file it links to. A hard link of a directory to itself is ignored.
- `Open` returns `ErrUnsupported` when a symlink or a hard link to one leads out
  of the member, or when another entry has the path of a symlink or a path
  through one. GNU tar unpacks symlinks in their order and writes through them,
  and dpkg can then read another control file or maintainer script than the
  member shows at first sight. No real package has these.
- A regular file whose name ends in a slash returns `ErrUnsupported` too. GNU
  tar takes it for a directory, and reads its data as the next entries, which
  can have another control file. GNU tar leaves the data out where it has the
  fix for CVE-2026-5704, and what dpkg installs then depends on the system. In
  the data member the entry is a file, as in `dpkg -i`.

`dpkg -i` opens each file at the top of the member before it reads any. It fails
for a directory, a device and a symlink that doesn't lead to a file, and never
finishes for a fifo. It also fails for a name of more than 100 bytes without a
dot, and leaves out files that are named `list` or have a dot in their name. It
renames the files when it installs them, and a symlink to one of them then leads
to nothing.

## Data member

`Data` lays out the data member as `dpkg -i` unpacks it into an empty root.

- Each entry has its cleaned path, such as `usr/bin/x` for `./usr//bin/x`.
  `dpkg -i` records the name as spelled in its database.
- A `..` at the root stays at the root, as when a package is installed into
  `/`. With `--root`, `dpkg -i` goes above the root.
- Symlinks are unpacked last. An entry replaces what is at its path, except that
  a directory there is kept when the entry is a directory or a symlink.
- `Data` returns `ErrCorrupt` where `dpkg -i` has a reason to fail, as for a
  hard link to a missing file, a name with a newline or a file that replaces a
  directory with a file in it. It makes a missing parent directory, where
  `dpkg -i` fails.
- `dpkg -i` unpacks each file, hard link and symlink next to its path with
  `.dpkg-new` appended, and renames it at the end. It fails for some packages
  only because of that, as when a hard link has a symlink as its target. `Data`
  still reads these, except when a [path goes through a
  symlink](#paths-through-symlinks) of the package. GNU tar extracts most of
  them in the same way. The [warnings](#warnings) list the cases.
- A hard link to itself leaves a file or symlink as it is, with its attributes.
  `dpkg -i` fails for these. For a fifo or device, it sets the attributes and
  leaves a stray `.dpkg-new` file behind, and `Data` only sets the attributes.
- A symlink has the mode 0777, as Linux gives every symlink. `Reader` returns
  the mode in its header.
- The root directory has the attributes of its first entry, such as `./`.
- Owners are returned as recorded. `dpkg -i` maps their names to the IDs of
  the system.

## Paths through symlinks

`Data` returns `ErrUnsupported` when an entry has a path through a symlink of
the package. An example is a symlink `lib` to `usr/lib` with a file `lib/x`.
`dpkg -i` unpacks the symlink last, and uses what the system has at `lib` for
the file. The result is the same whether the file or the symlink comes first.

| `lib` on the system   | What `dpkg -i` does                                 |
| --------------------- | --------------------------------------------------- |
| missing               | It fails to create `lib/x.dpkg-new`.                |
| symlink to `usr/lib`  | It writes `usr/lib/x`.                              |
| directory             | It keeps the directory and writes `lib/x`.          |
| symlink to `old`      | It writes `old/x`, then changes `lib` to `usr/lib`. |
| from an older version | It writes `usr/lib/x`.                              |

`Data` lays out the package in an empty root, and the package alone can't tell
which of these to show. It doesn't guess, which makes this an exception to the
rule that it reads what `dpkg -i` only fails on because of how it works.

`Data` doesn't fall back to the order of GNU tar for these packages either. An
entry can settle whether the fallback applies, but sometimes only the end of the
archive does. `Data` would have to read such an archive twice or build two trees
at once. Two trees can take roughly twice the memory, and it gets hard to tell
when the archive is past the entry limit. None of 330 real packages that were
compared needs the fallback, and 311 of them are from Debian.

The order matters to dpkg only for a symlink `lib/s` in place of the file. When
the system has `lib` as a symlink to `old`, dpkg installs `old/s` if `lib/s`
comes first, and fails if it comes last. `Data` returns `ErrUnsupported` for
both.

- A directory `lib/` in the package takes the place of the symlink, and `Data`
  then unpacks the package. When the symlink `lib` comes before the first file
  in `lib`, the directory has to come before that file too. Otherwise it can
  come last, also when more files in `lib` come after the symlink.
- The directory can always come after a symlink in it, such as `lib/s`. A hard
  link to `lib/s` that comes after the symlink `lib` needs the directory before
  it, unless a file in `lib` comes before the symlink `lib`.
- The target of a hard link can go through a symlink as well, and returns the
  same error. A hard link can name a symlink itself.
- `dpkg-deb -x` extracts many of these packages. GNU tar unpacks the entries in
  their order, and follows a symlink that comes before the file.
- `DataTar` and `NewReader` still read the entries of such a package.

## Names of dpkg's temporary files

`dpkg -i` unpacks a file next to its path with `.dpkg-new` appended, and moves
what was there to the path with `.dpkg-tmp` appended. When an entry of the
package has such a name itself, dpkg mixes the two up. `Data` lists each entry
with its own data, as if the names weren't special.

| Entries                                 | What dpkg installs                |
| --------------------------------------- | --------------------------------- |
| file `a.dpkg-new`, then file `a`        | `a` with the data of `a.dpkg-new` |
| file `a.dpkg-new`, then symlink `a`     | `a` as the file `a.dpkg-new`      |
| file `a.dpkg-new`, then hard link `a`   | `a` as the file `a.dpkg-new`      |
| fifo `a.dpkg-new`, then file `a`        | only `a`                          |
| `a` and `a.dpkg-tmp`, in either order   | only `a`                          |
| directory `a.dpkg-new` with a file, `a` | nothing, as it fails              |

A hard link to `a.dpkg-new` after the file `a` links to `a` in dpkg. `Data`
returns `ErrCorrupt` for it, as the package has no such file.

dpkg also appends `.dpkg-old` and `.dpkg-dist` to the paths of conffiles, and
can remove files with such names. The `FS` has a warning for each entry whose
name ends in one of the four suffixes, also when no other entry gets in its way.

## Conffiles

`Data` returns `ErrCorrupt` for a `conffiles` file that `dpkg -i` refuses. That
is one with a line that isn't an absolute path, has an unknown flag or a NUL
byte, is longer than 997 bytes with its newline, or has no newline. `Data`
ignores a `conffiles` file that is a symlink to a missing file, where `dpkg -i`
fails.

`Data` accepts some packages that `dpkg -i` fails to configure, such as one that
lists a directory as a conffile. The [warnings](#warnings) list these too.

- `dpkg -i` leaves out a conffile that is a symlink to a missing file, or to a
  conffile that comes later in the `conffiles` file. When it installs a package
  with any conffile that is a symlink again, it leaves the new symlink with
  `.dpkg-new` appended.
- When the root is listed as a conffile, dpkg installs the package and then
  fails to read its own database.

A path with the flag `remove-on-upgrade` can't be in the data member, and `Data`
returns `ErrCorrupt` when it is. dpkg finds such a path only when both spell it
in the same way. The flag also has an effect when the package is installed for
the first time. When the path leads to a file through a symlink of the package,
`dpkg -i` appends `.dpkg-old` to the name of that file. It also removes a file
of the package that has the path with `.dpkg-dist` appended.

## Control file

`ParseStanza` checks the syntax and duplicate fields as dpkg does, and that
`Package` and `Version` are there. Like dpkg, it refuses the fields of the
status database, such as `Status`. It doesn't check the values of the fields
that dpkg knows. A value ends at a NUL byte, as in dpkg.

A field name with a NUL byte returns `ErrUnsupported`. dpkg reads that as a
user-defined field, even when the part before the NUL byte is a name it knows.
A control file of more than 10000 fields returns `ErrLimit`. dpkg has no such
limit.

Fields are returned with the names in the file. dpkg reads some obsolete names
as other fields, with a warning. `Stanza.Warnings` finds those that change what
dpkg reads.

| Field in the control file                          | dpkg reads           |
| -------------------------------------------------- | -------------------- |
| `Revision`, `Package-Revision`, `Package_Revision` | the end of `Version` |
| `Recommended`                                      | more of `Recommends` |
| `Optional`                                         | more of `Suggests`   |
| `Class`                                            | `Priority`           |

For a `Version` of `2.0` and then a `Revision` of `9`, `Get("Version")` returns
`2.0` and dpkg installs version `2.0-9`.

A package without an `Architecture` is accepted. `dpkg-deb` reads one with a
warning, but `dpkg -i` refuses to install it. dpkg reads the name in `Package`
in lower case, and `Get` returns it as written.

## Warnings

`Warnings` lists where `dpkg -i` fails on a package that go-deb reads, or can
install something else. The warnings of the data member are about a system that
has no files of the package yet.

These have the kind `DpkgFails`. dpkg never finishes for some of them, such as a
fifo that is a conffile.

- The entry of a parent directory is missing, or comes after an entry in it that
  isn't a symlink.
- A hard link has a target that another entry has replaced, or links a file to
  itself.
- A directory, device or fifo replaces a file or link.
- One path has both a directory and a file or link.
- One path has both a file and a symlink. dpkg opens the symlink to sync the
  file, which it doesn't do with `--force-unsafe-io`.
- Two entries spell one path in different ways.
- A name ends in slashes where dpkg takes none, such as `a//` for a new
  directory.
- The last element of a path has 247 bytes or more, or a path has 4087 bytes or
  more. Either is too long for Linux with `.dpkg-new` appended.
- A conffile is a directory, a fifo, a device or the root, has something other
  than a directory on its path, or has a name that is too long with `.dpkg-new`
  appended.
- The [control member](#control-member) has a directory, a fifo or a device at
  its top, or a file whose name is too long for dpkg.
- The control file has no `Architecture`, or an empty one.

These have the kind `DpkgDiffers`. dpkg can also fail for them.

- A hard link has a symlink as its target, or spells its target in another way
  than the entry there, such as `./a/./x` for `./a/x`.
- A hard link to itself is a fifo or a device.
- An entry replaces a setuid, setgid or sticky file that has another hard link.
  dpkg leaves that link with the mode 0600.
- An entry has one of the [names that dpkg uses
  itself](#names-of-dpkgs-temporary-files).
- A name or the target of a hard link leads out of the root with `--root`.
- A conffile is a symlink, or has a path with both a directory and a symlink.
- A path with the flag `remove-on-upgrade` goes through a symlink of the package
  or out of the root, or is one of the names that dpkg uses itself.
- The archive goes on after the first xz stream or zstd frame.
- The [control member](#control-member) has a file at its top that dpkg leaves
  out, or a symlink other than `control`.
- `Package` has upper case letters.
- An [obsolete field](#control-file) changes what dpkg reads.

There are no warnings for what depends on the system, such as the architecture,
the owners and the files of other packages. These cases have no warning either.

- Data after the xz stream or zstd frame that has all the entries can make dpkg
  fail.
- dpkg can refuse the value of a field, or a `triggers` file.
- dpkg can fail for a conffile that isn't in the package, when its path goes
  through a symlink of the package.
- dpkg reads the relations `<` and `>` in a dependency as `<=` and `>=`, and
  the names of packages there in lower case.
- dpkg leaves the attributes of the root directory alone.
- dpkg gives a device the mode 0600 when an entry replaces it, also when it has
  another hard link.

A warning can be missing or have the wrong kind when several entries have the
path of one conffile, when a conffile has the path of another one as its
directory, or when a name with a `..` goes through a directory that is replaced.
