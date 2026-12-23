//go:build !unix

package store

import "io/fs"

// hasOtherNames always reports false: a link needs someone else who can write
// to the folder, and it is in the user's profile, see [Open].
func hasOtherNames(fs.FileInfo) bool { return false }
