package build

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

// maxSourceSize bounds one download. The largest, OSV's file for npm, was 226 MB
// in December 2026.
const maxSourceSize = 2 << 30

// download is a source's file on disk.
type download struct {
	*os.File
	size     int64
	modified time.Time // zero if the source doesn't say
}

// fetch downloads url into a new file in dir. The caller closes it.
func fetch(ctx context.Context, client *http.Client, dir, url string) (*download, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close() //nolint:errcheck // read-only, so closing can't lose data
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download %s: status %d", url, resp.StatusCode)
	}
	f, err := os.CreateTemp(dir, "source-*")
	if err != nil {
		return nil, err
	}
	n, err := io.Copy(f, io.LimitReader(resp.Body, maxSourceSize+1))
	if err == nil && n > maxSourceSize {
		err = errors.New("over the size limit")
	}
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("download %s: %w", url, err)
	}
	modified, err := http.ParseTime(resp.Header.Get("Last-Modified"))
	if err != nil {
		modified = time.Time{}
	}
	return &download{File: f, size: n, modified: modified}, nil
}

// newClient returns the client for the sources. None of them redirects, so a
// redirect is an error.
func newClient() *http.Client {
	return &http.Client{
		Timeout: 10 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("the source redirected the download")
		},
	}
}
