// Package build makes the threat-data file that devices download (decision
// 0018). It runs in the hourly workflow of the affectd/data repository, never on
// a user's machine.
//
// Anyone can get a package with a crafted name reported, so one bad report is
// left out and logged by its ID, and the rest of the file is still published. A
// source that fails or looks incomplete stops the build instead: devices keep
// the file they have.
package build

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"time"

	"github.com/affectd/affectd/internal/data"
	"github.com/affectd/affectd/internal/data/datapb"
)

// ecosystem is one of OSV's files and the ecosystem names used from it. A report
// with any other name, such as "npm:x", is left out: nothing would match it.
type ecosystem struct {
	file  string
	names []string
	// daily means that new reports arrive every day, so an old file has stopped
	// being updated.
	daily bool
}

// ecosystems are the ones that affectd covers. The inventory of editor extensions
// is being added (F05).
var ecosystems = []ecosystem{
	{file: "npm", names: []string{"npm"}, daily: true},
	{file: "PyPI", names: []string{"PyPI"}, daily: true},
	{file: "VSCode", names: []string{"VSCode", "VSCode:https://open-vsx.org"}},
}

// maxKEVSize bounds CISA's list, which was 2 MB in December 2026.
const maxKEVSize = 64 << 20

// Options change how [File] compares the file with the latest release.
type Options struct {
	// First means that there is no release yet, so nothing is compared.
	First bool
	// AllowDrop publishes the file even if many reports are gone or cover fewer
	// versions. They are still logged and returned.
	AllowDrop bool
}

// File returns a new threat-data file made from the sources, which it downloads
// into dir together with the latest release, and the reports that cover less than
// they did in that release.
func File(ctx context.Context, dir string, opts Options) ([]byte, []Loss, error) {
	b := &builder{
		client: newClient(),
		osv:    "https://storage.googleapis.com/osv-vulnerabilities",
		kev:    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
		latest: latest,
		now:    time.Now,
	}
	return b.build(ctx, dir, opts)
}

// builder holds what tests replace.
type builder struct {
	client   *http.Client
	osv, kev string                                      // where the sources are
	latest   func(ctx context.Context, dir string) error // puts the latest release in dir
	now      func() time.Time
}

// latest downloads and verifies the latest release exactly as a device does.
func latest(ctx context.Context, dir string) error {
	u, err := data.NewUpdater(dir)
	if err != nil {
		return err
	}
	_, err = u.Update(ctx)
	return err
}

func (b *builder) build(ctx context.Context, dir string, opts Options) ([]byte, []Loss, error) {
	previousDir := filepath.Join(dir, "previous")
	if !opts.First {
		if err := b.latest(ctx, previousDir); err != nil {
			return nil, nil, fmt.Errorf("get the latest release: %w", err)
		}
	}
	kevAt := b.now()
	exploited, err := b.readKEV(ctx, dir)
	if err != nil {
		return nil, nil, err
	}
	osvAt := b.now()
	c := newCollector(exploited)
	for _, e := range ecosystems {
		if err := b.readOSV(ctx, dir, e, c); err != nil {
			return nil, nil, err
		}
	}
	recs := c.records()
	generatedAt := b.now()
	var losses []Loss
	if !opts.First {
		if losses, err = compare(ctx, previousDir, generatedAt, recs, opts.AllowDrop); err != nil {
			return nil, nil, err
		}
	}
	slog.Info("built threat data", slog.Int("records", len(recs)), slog.Int("left_out", c.leftOut))
	file, err := data.Encode(ctx, generatedAt, []*datapb.Source{
		{Name: "osv", RetrievedAt: osvAt.Unix()},
		{Name: kevSource, RetrievedAt: kevAt.Unix()},
	}, recs)
	if err != nil {
		return nil, nil, err
	}
	return file, losses, nil
}

// readKEV downloads CISA's Known Exploited Vulnerabilities catalogue and returns
// when each CVE was added to it.
func (b *builder) readKEV(ctx context.Context, dir string) (map[string]time.Time, error) {
	f, err := fetch(ctx, b.client, dir, b.kev)
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read from here on, so closing can't lose data
	var catalogue struct {
		Count           int `json:"count"`
		Vulnerabilities []struct {
			CVE       string `json:"cveID"`
			DateAdded string `json:"dateAdded"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(io.NewSectionReader(f, 0, maxKEVSize)).Decode(&catalogue); err != nil {
		return nil, fmt.Errorf("read CISA's list: %w", err)
	}
	if n := len(catalogue.Vulnerabilities); n == 0 || n != catalogue.Count {
		return nil, fmt.Errorf("read CISA's list: %d entries, but it says %d", n, catalogue.Count)
	}
	added := make(map[string]time.Time, catalogue.Count)
	for _, v := range catalogue.Vulnerabilities {
		at, err := time.Parse(time.DateOnly, v.DateAdded)
		if err != nil {
			return nil, fmt.Errorf("read CISA's list: %w", err)
		}
		added[v.CVE] = at
	}
	return added, nil
}

// readOSV downloads OSV's reports for e and adds them to c.
func (b *builder) readOSV(ctx context.Context, dir string, e ecosystem, c *collector) error {
	f, err := fetch(ctx, b.client, dir, b.osv+"/"+e.file+"/all.zip")
	if err != nil {
		return err
	}
	defer f.Close() //nolint:errcheck // read from here on, so closing can't lose data
	// Publishing an old file as new would hide its age from devices, which warn
	// about old data.
	if e.daily && b.now().Sub(f.modified) > data.StaleAfter {
		return fmt.Errorf("OSV's %s file hasn't changed since %s", e.file, f.modified.UTC().Format(time.RFC3339))
	}
	z, err := zip.NewReader(f, f.size)
	if err != nil {
		return fmt.Errorf("read OSV's %s file: %w", e.file, err)
	}
	malicious := c.malicious
	for _, entry := range z.File {
		if err := ctx.Err(); err != nil {
			return err
		}
		id, ok := reportID(entry.Name)
		if !ok {
			continue
		}
		content, err := readReport(entry)
		if err == nil {
			err = c.add(e, id, content)
		}
		if errors.Is(err, errLeftOut) {
			c.logLeftOut(id, err)
		} else if err != nil {
			return fmt.Errorf("read OSV's %s file: %w", e.file, err)
		}
	}
	if c.malicious == malicious {
		return fmt.Errorf("OSV's %s file has no malicious packages", e.file)
	}
	return nil
}

// readReport returns one file of the ZIP file. A damaged ZIP file fails the build
// rather than losing reports.
func readReport(entry *zip.File) ([]byte, error) {
	r, err := entry.Open()
	if err != nil {
		return nil, err
	}
	defer r.Close() //nolint:errcheck // read-only, so closing can't lose data
	content, err := io.ReadAll(io.LimitReader(r, maxReportSize+1))
	if err != nil {
		return nil, err
	}
	if len(content) > maxReportSize {
		return nil, fmt.Errorf("%w: over %d bytes", errLeftOut, maxReportSize)
	}
	return content, nil
}
