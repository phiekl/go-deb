<!--
SPDX-FileCopyrightText: 2026 Philip Eklöf

SPDX-License-Identifier: MIT
-->

# Testing

Run the same tests and checks as CI.

```sh
DEB_REQUIRE_TOOLS=1 make test
DEB_REQUIRE_TOOLS=1 GOARCH=386 make test
(umask 077 && DEB_REQUIRE_TOOLS=1 make race)
make vet
reuse lint
```

The second command runs the tests as 32 bit x86 programs, as the sizes in a
package don't fit an `int` there. `TestReadFileTooLarge` is skipped in the
other runs. The race detector needs a C compiler. This run also checks that
`dpkg-deb` can build the test packages with a restrictive umask.

`make vet` runs `gofmt`, `staticcheck` and `go vet`, the last one for Windows
too. Install `staticcheck` with `make tools` if you don't have it. `reuse lint`
checks that each file has a license.

Most tests build their own packages, including damaged ones and ones that
`dpkg-deb` doesn't write. They compare the results with `dpkg-deb`, `dpkg` and
`xz`. These comparisons are left out when a tool is missing, or fail when
`DEB_REQUIRE_TOOLS` is set.

- `dpkg-deb` checks the rules of the ar archive, decompression, the control
  member and the control file. It also builds packages in each compression, and
  the tests check the format version, fields, tar streams and files of these.
- `dpkg --unpack` checks the rules of the tar reader and of the `conffiles`
  file, and the layout of the entries, in a new root as a user other than root.
  Only the numbers of devices are checked, as making one needs root. Entries
  that only dpkg fails to unpack are compared with what GNU tar extracts.
  Packages with a path through one of their own symlinks are unpacked over
  several roots and as an upgrade, where dpkg puts the files in other places.
  The tests turn `force-unsafe-io` off, which the container images of Debian
  set, as dpkg then unpacks more packages.
- `dpkg --unpack` and `dpkg --configure` check that dpkg fails or installs
  something else where the package has a warning, and that it installs what
  `Data` shows where there is none. Some packages are unpacked over a root that
  has files already, or are installed twice, as the result can depend on that.
- `testing/fstest` checks the `FS`. Other tests cover links, names that aren't
  UTF-8, concurrent use, the limits of `Options`, the limit on the fields of a
  control file, the limit on warnings, cancellation, and read and write errors.
- Random archives with symlinks, hard links to them and directories that are
  replaced check that a package has the same layout at any
  `Options.MaxDataEntries` that it fits. They also check how many more entries
  it needs after each one.
- Another test counts the work to replace a directory while many symlinks wait
  for it, which must not depend on how many there are.

The tests pass with dpkg 1.22 and with 1.23. `TestDpkgVersionRules` checks what
dpkg only rejects since 1.23.6, and is skipped with an older dpkg even when
`DEB_REQUIRE_TOOLS` is set. A few results of dpkg depend on the release of zlib,
or on whether GNU tar has the fixes for CVE-2025-45582 and CVE-2026-5704, which
its version doesn't tell. The tests only check what the library does in these
cases. CI runs the tests with the dpkg of Ubuntu, and in a container with the
current dpkg of Debian sid.

Run `make fuzz` to exercise the fuzz targets in the [Makefile](../Makefile).
Set `FUZZTIME` to change the default of 10 seconds per target.
