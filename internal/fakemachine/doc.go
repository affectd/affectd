// Package fakemachine builds the parts of fake machines that git can't store,
// for tests that scan them: symlinks out of the scan root, a FIFO, a sparse
// oversized file and an unreadable directory. Committed fixtures in
// testdata/fixtures/ hold everything else.
//
// It only creates files; it never reads them, so it needs no exception from
// the rule that scanned files are read through internal/safeio.
package fakemachine
