package data

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"github.com/sigstore/sigstore-go/pkg/verify"

	"github.com/affectd/affectd/internal/data/datapb"
	"github.com/affectd/affectd/internal/safeio"
)

// The installed copy is the published file after a zstd skippable frame that holds
// its Sigstore bundle. Decoders pass over such a frame (RFC 8878, section 3.1.2), and
// one rename replaces the data together with its signature.
const (
	// bundleMagic is one of the 16 that mark a skippable frame.
	bundleMagic      = 0x184D2A5A
	bundleHeaderSize = 8 // the magic number and the size of what follows
	maxInstalled     = bundleHeaderSize + maxBundle + maxDownload
)

// bundleFrame returns the frame that goes before the data file that bundle signs.
func bundleFrame(bundle []byte) []byte {
	frame := binary.LittleEndian.AppendUint32(nil, bundleMagic)
	frame = binary.LittleEndian.AppendUint32(frame, uint32(len(bundle))) //nolint:gosec // at most maxBundle
	return append(frame, bundle...)
}

// splitInstalled returns the bundle and the data file that [bundleFrame] was put
// before.
func splitInstalled(installed []byte) (bundle, file []byte, err error) {
	if len(installed) >= bundleHeaderSize && binary.LittleEndian.Uint32(installed) == bundleMagic {
		size, rest := binary.LittleEndian.Uint32(installed[4:]), installed[bundleHeaderSize:]
		if size <= maxBundle && int(size) <= len(rest) {
			return rest[:size], rest[size:], nil
		}
	}
	return nil, nil, fmt.Errorf("%w: the installed copy has no signature", ErrUntrusted)
}

// Installed checks that the data file in dir is one that the data workflow signed,
// and returns its header. Call it before each use of the file: someone who can write
// to dir can put another file there. It costs a few milliseconds.
//
// The records aren't checked again, because Update did that and the signature proves
// that it is the same file. The error wraps fs.ErrNotExist if there is no file, and
// [ErrUntrusted], [ErrInvalid] or [safeio.ErrTooLarge] if it isn't one that Update
// installed.
func Installed(ctx context.Context, dir string) (*datapb.Header, error) {
	v, err := embeddedVerifier()
	if err != nil {
		return nil, err
	}
	return readInstalled(ctx, v, dir)
}

// readInstalled is Installed with the verifier as a parameter, for tests.
func readInstalled(ctx context.Context, v *verify.Verifier, dir string) (*datapb.Header, error) {
	root, err := safeio.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close() //nolint:errcheck // read-only, so closing can't lose data
	installed, err := root.ReadFile(ctx, FileName, maxInstalled)
	if err != nil {
		return nil, err
	}
	bundle, file, err := splitInstalled(installed)
	if err != nil {
		return nil, err
	}
	// Nothing is decompressed before this: a forged file can make that slow.
	sum := sha256.Sum256(file)
	if _, err := checkSignature(v, bundle, sum[:]); err != nil {
		return nil, err
	}
	return decodeHeader(bytes.NewReader(file))
}
