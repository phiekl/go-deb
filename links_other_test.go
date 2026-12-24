// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

//go:build !unix

package deb

import "io/fs"

// inodeOf returns false, as this system has no inodes to compare with.
func inodeOf(fs.FileInfo) (ino, nlink uint64, ok bool) { return 0, 0, false }
