// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

//go:build unix

package deb

import (
	"io/fs"
	"syscall"
)

// inodeOf returns the inode of a file on disk and the number of links to
// it. It returns false where the system doesn't tell.
func inodeOf(info fs.FileInfo) (ino, nlink uint64, ok bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return uint64(st.Ino), uint64(st.Nlink), true
}
