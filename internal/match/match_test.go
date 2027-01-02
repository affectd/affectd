package match

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/osv-scalibr/semantic"
	"google.golang.org/protobuf/proto"

	"github.com/affectd/affectd/internal/data"
	"github.com/affectd/affectd/internal/data/datapb"
	"github.com/affectd/affectd/internal/data/datatest"
	"github.com/affectd/affectd/internal/inventory"
	"github.com/affectd/affectd/internal/safeio"
)

const (
	semver    = datapb.RangeType_RANGE_TYPE_SEMVER
	ecosystem = datapb.RangeType_RANGE_TYPE_ECOSYSTEM
)

// openVSX is what reports call the registry of the editors that can't use
// Microsoft's. The inventory calls both VSCode.
const openVSX inventory.Ecosystem = "VSCode:https://open-vsx.org"

func introduced(v string) *datapb.Event {
	return &datapb.Event{Event: &datapb.Event_Introduced{Introduced: v}}
}

func fixed(v string) *datapb.Event {
	return &datapb.Event{Event: &datapb.Event_Fixed{Fixed: v}}
}

func lastAffected(v string) *datapb.Event {
	return &datapb.Event{Event: &datapb.Event_LastAffected{LastAffected: v}}
}

func limit(v string) *datapb.Event {
	return &datapb.Event{Event: &datapb.Event_Limit{Limit: v}}
}

func rng(t datapb.RangeType, events ...*datapb.Event) *datapb.Range {
	return &datapb.Range{Type: t, Events: events}
}

// report returns a record that calls a package malicious.
func report(id string, eco inventory.Ecosystem, name string, affected ...*datapb.Affected) *datapb.Record {
	return &datapb.Record{Id: id, Kind: datapb.Kind_KIND_MALICIOUS, Ecosystem: string(eco), Name: name, Affected: affected}
}

// exploited returns a record of a vulnerability in a package that CISA lists as
// exploited.
func exploited(id string, eco inventory.Ecosystem, name string, affected ...*datapb.Affected) *datapb.Record {
	r := report(id, eco, name, affected...)
	r.Kind = datapb.Kind_KIND_EXPLOITED_VULNERABILITY
	r.Exploited = []*datapb.Exploitation{{Source: "cisa-kev", ReportedAt: 1}}
	return r
}

func versions(source string, v ...string) *datapb.Affected {
	return &datapb.Affected{Source: source, Versions: v}
}

func ranges(source string, r ...*datapb.Range) *datapb.Affected {
	return &datapb.Affected{Source: source, Ranges: r}
}

func every(source string) *datapb.Affected { return ranges(source, rng(semver, introduced("0"))) }

// dataDir returns a folder with a data file that holds recs.
func dataDir(tb testing.TB, file []byte) string {
	tb.Helper()
	dir := tb.TempDir()
	if err := os.WriteFile(filepath.Join(dir, data.FileName), file, 0o600); err != nil {
		tb.Fatal(err)
	}
	return dir
}

func find(tb testing.TB, installed []inventory.Package, recs ...*datapb.Record) []Finding {
	tb.Helper()
	got, err := Find(tb.Context(), dataDir(tb, datatest.File(tb, 1, recs...)), installed)
	if err != nil {
		tb.Fatal(err)
	}
	return got
}

// fixtureReports are the reports that the fixtures are matched against.
func fixtureReports() []*datapb.Record {
	withdrawn := report("MAL-0000-6", inventory.NPM, "fake-withdrawn")
	withdrawn.Withdrawn = 1
	withdrawnExploited := exploited("GHSA-0000-5", inventory.NPM, "express", every("ghsa"))
	withdrawnExploited.Withdrawn = 1
	return []*datapb.Record{
		report("MAL-0000-1", inventory.NPM, "fake-stealer", every("openssf")),
		report("MAL-0000-2", inventory.NPM, "fake-colors", versions("openssf", "5.6.1")),
		report("MAL-0000-3", inventory.NPM, "fake-debug", versions("openssf", "4.4.2")),
		report("MAL-0000-4", inventory.NPM, "@fakescope/fake-worm", ranges("openssf", rng(semver, introduced("1.0.2"), fixed("1.0.4")))),
		report("MAL-0000-5", inventory.NPM, "fake-git-dep", versions("openssf", "2.0.0")),
		withdrawn,
		report("MAL-0000-7", inventory.PyPI, "fake-pypi-only", every("openssf")),
		exploited("GHSA-0000-1", inventory.NPM, "fake-renderer", ranges("ghsa", rng(semver, introduced("19.0.0"), fixed("19.0.1")), rng(semver, introduced("19.1.0"), fixed("19.1.2")))),
		exploited("GHSA-0000-2", inventory.NPM, "fake-bundler", ranges("ghsa", rng(semver, introduced("6.2.0"), fixed("6.2.3")))),
		exploited("PYSEC-0000-3", inventory.PyPI, "fake-agent-server",
			ranges("pypa", rng(ecosystem, introduced("0"), fixed("1.9.2"))), ranges("ghsa", rng(ecosystem, introduced("0"), fixed("1.9.1")))),
		exploited("GHSA-0000-4", inventory.NPM, "lodash", ranges("ghsa", rng(semver, introduced("0"), fixed("4.18.0")))),
		withdrawnExploited,
		report("MAL-0000-8", openVSX, "FakePub.theme", versions("openssf", "5.1.0")),
		report("MAL-0000-9", inventory.VSCode, "MixedPub.CasedName", every("openssf")),
		report("MAL-0000-10", openVSX, "fakepub.nightly", ranges("openssf", rng(semver, introduced("0.9.0-next.3"), fixed("0.9.0")))),
	}
}

func scan(t *testing.T, fixture string) []inventory.Package {
	t.Helper()
	root, err := safeio.OpenRoot(filepath.Join("..", "..", "testdata", "fixtures", fixture))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close() //nolint:errcheck // read-only
	res, err := inventory.Scan(t.Context(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	return res.Packages
}

func TestMatchMalicious(t *testing.T) {
	const npm, malicious = inventory.NPM, datapb.Kind_KIND_MALICIOUS
	want := []Finding{
		{Kind: malicious, Ecosystem: npm, Name: "@fakescope/fake-worm", Version: "1.0.3", Report: "MAL-0000-4", Source: "openssf"},
		{Kind: malicious, Ecosystem: npm, Name: "fake-colors", Version: "5.6.1", Report: "MAL-0000-2", Source: "openssf"},
		{Kind: malicious, Ecosystem: npm, Name: "fake-debug", Version: "4.4.2", Report: "MAL-0000-3", Source: "openssf"},
		{Kind: malicious, Ecosystem: npm, Name: "fake-git-dep", Report: "MAL-0000-5", Source: "openssf", VersionUnclear: true},
		{Kind: malicious, Ecosystem: npm, Name: "fake-stealer", Version: "4.2.0", Report: "MAL-0000-1", Source: "openssf"},
	}
	if got := find(t, scan(t, "infected-npm"), fixtureReports()...); !slices.Equal(got, want) {
		t.Errorf("infected-npm:\ngot  %+v\nwant %+v", got, want)
	}

	want = []Finding{
		{Kind: datapb.Kind_KIND_MALICIOUS, Ecosystem: inventory.VSCode, Name: "fakepub.nightly", Version: "0.9.0-next.4", Report: "MAL-0000-10", Source: "openssf"},
		{Kind: datapb.Kind_KIND_MALICIOUS, Ecosystem: inventory.VSCode, Name: "fakepub.theme", Version: "5.1.0", Report: "MAL-0000-8", Source: "openssf"},
		{Kind: datapb.Kind_KIND_MALICIOUS, Ecosystem: inventory.VSCode, Name: "mixedpub.casedname", Version: "0.4.0", Report: "MAL-0000-9", Source: "openssf"},
	}
	if got := find(t, scan(t, "editors"), fixtureReports()...); !slices.Equal(got, want) {
		t.Errorf("editors:\ngot  %+v\nwant %+v", got, want)
	}

	clean := scan(t, "clean")
	// The near misses only prove something if the scan found them.
	for _, p := range []struct {
		ecosystem     inventory.Ecosystem
		name, version string
	}{{npm, "fake-colors", "5.6.0"}, {npm, "Fake-stealer", "4.2.0"}, {npm, "fake-withdrawn", "1.0.0"}, {npm, "fake-pypi-only", "1.0.0"}, {inventory.PyPI, "fake-stealer", "4.2.0"}, {inventory.VSCode, "fakepub.theme", "5.2.0"}} {
		if !slices.ContainsFunc(clean, func(q inventory.Package) bool {
			return q.Ecosystem == p.ecosystem && q.Name == p.name && q.Version == p.version
		}) {
			t.Errorf("the clean fixture has no %v", p)
		}
	}
	if got := find(t, clean, fixtureReports()...); len(got) != 0 {
		t.Errorf("clean: %+v, want nothing", got)
	}
}

func TestMatchExploited(t *testing.T) {
	const kind = datapb.Kind_KIND_EXPLOITED_VULNERABILITY
	want := []Finding{
		{Kind: kind, Ecosystem: inventory.PyPI, Name: "fake-agent-server", Version: "1.9.1", Report: "PYSEC-0000-3", Source: "pypa", SourcesDisagree: true},
		{Kind: kind, Ecosystem: inventory.NPM, Name: "fake-bundler", Version: "6.2.0", Report: "GHSA-0000-2", Source: "ghsa"},
		{Kind: kind, Ecosystem: inventory.NPM, Name: "fake-renderer", Version: "19.1.0", Report: "GHSA-0000-1", Source: "ghsa"},
	}
	installed := scan(t, "kev-project")
	if len(installed) != 6 {
		t.Errorf("kev-project has %d packages, want 6 with the ones that aren't affected", len(installed))
	}
	if got := find(t, installed, fixtureReports()...); !slices.Equal(got, want) {
		t.Errorf("kev-project:\ngot  %+v\nwant %+v", got, want)
	}
}

// listedBy returns the versions that a lists.
func listedBy(ecosystem inventory.Ecosystem, a *datapb.Affected) *versionSet {
	var s versionSet
	s.add(ecosystem, a)
	s.finish()
	return &s
}

// How one source's versions and ranges are read.
func TestVersionSet(t *testing.T) {
	between := func(from, to string) *datapb.Range { return rng(semver, introduced(from), fixed(to)) }
	tests := []struct {
		name      string
		ecosystem inventory.Ecosystem
		affected  *datapb.Affected
		want      map[string]answer
	}{
		{"every version", inventory.NPM, every("a"),
			map[string]answer{"1.0.0": affected, "0.0.0-0": affected, "": affected, "not a version": affected}},
		{"a list", inventory.NPM, versions("a", "1.0.0", "2.0.0-rc.1", "odd"),
			map[string]answer{"1.0.0": affected, "v1.0.0": affected, "1.0.1": unaffected, "2.0.0": unaffected, "2.0.0-rc.1": affected, "odd": affected, "": unclear, "latest": unclear}},
		{"a list for PyPI", inventory.PyPI, versions("a", "1.0", "2.0RC1", "1!3.0"),
			map[string]answer{"1.0": affected, "1.0.0": affected, "v1.0": affected, "1.0.1": unaffected, "2.0rc1": affected, "3.0": unaffected, "1!3.0": affected, "": unclear, "main": unclear}},
		{"a range", inventory.NPM, ranges("a", between("1.0.0", "1.2.0")),
			map[string]answer{"0.9.9": unaffected, "1.0.0-rc.1": unaffected, "1.0.0": affected, "1.1.9": affected, "1.10.0": unaffected, "1.2.0-rc.1": affected, "1.2.0": unaffected, "": unclear, "latest": unclear}},
		{"a range for PyPI", inventory.PyPI, ranges("a", rng(ecosystem, introduced("0"), fixed("2.0"))),
			map[string]answer{"0.dev0": affected, "1.9": affected, "2.0rc1": affected, "2.0": unaffected, "2.0.0": unaffected, "2.0.post1": unaffected, "": unclear, "main": unclear}},
		{"no end", inventory.NPM, ranges("a", rng(semver, introduced("1.0.0"))),
			map[string]answer{"0.9.0": unaffected, "1.0.0": affected, "99.0.0": affected, "": unclear}},
		{"last affected", inventory.NPM, ranges("a", rng(semver, introduced("1.0.0"), lastAffected("1.2.0"))),
			map[string]answer{"1.2.0": affected, "1.2.1": unaffected}},
		{"one version as a range", inventory.NPM, ranges("a", rng(semver, introduced("1.2.0"), lastAffected("1.2.0"))),
			map[string]answer{"1.1.9": unaffected, "1.2.0": affected, "1.2.1": unaffected}},
		{"limit", inventory.NPM, ranges("a", rng(semver, introduced("0"), limit("2.0.0"))),
			map[string]answer{"1.0.0": affected, "2.0.0": unaffected}},
		{"a limit that excludes nothing", inventory.NPM, ranges("a", rng(semver, introduced("0"), limit("*"))),
			map[string]answer{"1.0.0": affected, "": affected}},
		// Only the highest limit counts.
		{"several limits", inventory.NPM, ranges("a", rng(semver, introduced("0"), limit("2.0.0"), limit("1.0.0"))),
			map[string]answer{"1.5.0": affected, "2.0.0": unaffected, "": unclear}},
		{"a limit and one that excludes nothing", inventory.NPM, ranges("a", rng(semver, introduced("0"), limit("1.0.0"), limit("*"))),
			map[string]answer{"1.5.0": affected, "": affected}},
		{"introduced after the limit", inventory.NPM, ranges("a", rng(semver, introduced("0"), limit("1.0.0"), introduced("2.0.0"))),
			map[string]answer{"0.5.0": affected, "1.0.0": unaffected, "2.5.0": unaffected}},
		{"a limit that can't be read", inventory.NPM, ranges("a", rng(semver, introduced("0"), limit("soon"))),
			map[string]answer{"1.0.0": unclear}},
		{"ranges that overlap", inventory.NPM, ranges("a", between("1.0.0", "3.0.0"), between("2.0.0", "2.5.0"), between("3.0.0", "4.0.0")),
			map[string]answer{"0.9.0": unaffected, "2.7.0": affected, "3.0.0": affected, "4.0.0": unaffected}},
		{"two ranges that cover every version", inventory.NPM, ranges("a", rng(semver, introduced("0"), fixed("2.0.0")), rng(semver, introduced("1.0.0"))),
			map[string]answer{"0.5.0": affected, "9.0.0": affected, "": affected}},
		{"a rebuild of a listed version", inventory.PyPI, versions("a", "1.0", "2.0+b"),
			map[string]answer{"1.0+cu118": affected, "1.0.1+cu118": unaffected, "2.0+b": affected, "2.0": unaffected, "2.0+c": unaffected}},
		{"a rebuild in a range", inventory.PyPI, ranges("a", rng(ecosystem, introduced("1.0"), lastAffected("2.0")), rng(ecosystem, introduced("3.0"), fixed("4.0"))),
			map[string]answer{"1.0+x": affected, "2.0+x": affected, "2.0.1+x": unaffected, "3.9+x": affected, "4.0+x": unaffected}},
		// SCALIBR orders the part after the hyphen in another way than npm.
		{"a hyphen before a number", inventory.NPM, &datapb.Affected{Ranges: []*datapb.Range{between("1.0.0-0", "1.0.1")}, Versions: []string{"2.0.0-a.-1"}},
			map[string]answer{"1.0.0--1": affected, "2.0.0-a.-1": affected, "2.0.0-a.-1+b": affected, "2.0.0-a.-2": unaffected, "1.0.0+-1": affected, "1.0.0--a": affected}},
		{"several limits, the highest last", inventory.NPM, ranges("a", rng(semver, introduced("0"), limit("1.0.0"), limit("2.0.0"))),
			map[string]answer{"1.5.0": affected, "2.0.0": unaffected}},
		{"another ecosystem", "Go", versions("a", "1.0.0"),
			map[string]answer{"1.0.0": affected, "1.0.1": unclear}},
		{"nothing listed", inventory.NPM, versions("a"),
			map[string]answer{"1.0.0": unaffected, "": unaffected}},
		{"events in any order", inventory.NPM, ranges("a", rng(semver, fixed("3.1.0"), introduced("3.0.0"), fixed("1.1.0"), introduced("0"))),
			map[string]answer{"1.0.0": affected, "1.1.0": unaffected, "2.0.0": unaffected, "3.0.5": affected, "3.1.0": unaffected}},
		{"fixed and introduced again at once", inventory.NPM, ranges("a", rng(semver, introduced("0"), introduced("2.0.0"), fixed("2.0.0"))),
			map[string]answer{"1.0.0": affected, "2.0.0": affected, "2.1.0": affected}},
		{"several ranges", inventory.NPM, ranges("a", between("1.0.0", "1.1.0"), between("2.0.0", "2.1.0")),
			map[string]answer{"1.0.5": affected, "1.5.0": unaffected, "2.0.5": affected}},
		{"an end that can't be read", inventory.NPM, ranges("a", rng(semver, introduced("0"), fixed("soon"))),
			map[string]answer{"1.0.0": unclear, "": unclear}},
		{"a range and a list", inventory.NPM, &datapb.Affected{Ranges: []*datapb.Range{between("1.0.0", "1.1.0")}, Versions: []string{"3.0.0"}},
			map[string]answer{"1.0.0": affected, "3.0.0": affected, "2.0.0": unaffected, "": unclear}},
		{"a list and every version", inventory.NPM, &datapb.Affected{Ranges: []*datapb.Range{rng(semver, introduced("0"))}, Versions: []string{"3.0.0"}},
			map[string]answer{"1.0.0": affected, "": affected}},
		{"a workspace of yarn", inventory.NPM, versions("a", "1.0.0"),
			map[string]answer{"0.0.0-use.local": unaffected}},
	}
	for _, tt := range tests {
		for text, want := range tt.want {
			if got := listedBy(tt.ecosystem, tt.affected).answer(newVersion(tt.ecosystem, text)); got != want {
				t.Errorf("%s: %q = %d, want %d", tt.name, text, got, want)
			}
		}
	}
}

func TestFind(t *testing.T) {
	pkg := func(eco inventory.Ecosystem, name, version string) inventory.Package {
		return inventory.Package{Ecosystem: eco, Name: name, Version: version, Locations: []string{"x"}}
	}
	npm := func(version string) []inventory.Package {
		return []inventory.Package{pkg(inventory.NPM, "fake", version)}
	}
	found := func(version, id, source string) Finding {
		return Finding{Kind: datapb.Kind_KIND_MALICIOUS, Ecosystem: inventory.NPM, Name: "fake", Version: version, Report: id, Source: source}
	}
	with := func(f Finding, edit func(*Finding)) Finding { edit(&f); return f }
	disagree := func(f *Finding) { f.SourcesDisagree = true }
	unclear := func(f *Finding) { f.VersionUnclear = true }

	tests := []struct {
		name      string
		installed []inventory.Package
		recs      []*datapb.Record
		want      []Finding
	}{
		{"nothing installed", nil, []*datapb.Record{report("MAL-1", inventory.NPM, "fake", every("a"))}, nil},
		{"several versions and reports, in order",
			[]inventory.Package{pkg(inventory.NPM, "fake", "2.0.0"), pkg(inventory.NPM, "fake", "1.0.0")},
			[]*datapb.Record{report("MAL-2", inventory.NPM, "fake", every("a")), report("MAL-1", inventory.NPM, "fake", versions("a", "1.0.0"))},
			[]Finding{found("1.0.0", "MAL-1", "a"), found("1.0.0", "MAL-2", "a"), found("2.0.0", "MAL-2", "a")}},
		{"PyPI spells the name in another way",
			[]inventory.Package{pkg(inventory.PyPI, "foo-bar", "1.0")},
			[]*datapb.Record{report("MAL-1", inventory.PyPI, "Foo__Bar", every("a"))},
			[]Finding{{Kind: datapb.Kind_KIND_MALICIOUS, Ecosystem: inventory.PyPI, Name: "foo-bar", Version: "1.0", Report: "MAL-1", Source: "a"}}},
		{"npm doesn't", npm("1.0.0"), []*datapb.Record{report("MAL-1", inventory.NPM, "Fake", every("a"))}, nil},
		{"another ecosystem", npm("1.0.0"), []*datapb.Record{report("MAL-1", inventory.PyPI, "fake", every("a"))}, nil},
		{"one report about both registries of extensions",
			[]inventory.Package{pkg(inventory.VSCode, "pub.ext", "1.0.0"), pkg(inventory.VSCode, "pub.ext", "2.0.0"), pkg(inventory.VSCode, "pub.ext", "3.0.0")},
			[]*datapb.Record{report("MAL-1", inventory.VSCode, "pub.ext", versions("a", "1.0.0")), report("MAL-1", openVSX, "Pub.Ext", versions("a", "2.0.0"))},
			[]Finding{{Kind: datapb.Kind_KIND_MALICIOUS, Ecosystem: inventory.VSCode, Name: "pub.ext", Version: "1.0.0", Report: "MAL-1", Source: "a"}, {Kind: datapb.Kind_KIND_MALICIOUS, Ecosystem: inventory.VSCode, Name: "pub.ext", Version: "2.0.0", Report: "MAL-1", Source: "a"}}},
		// The builder splits a report with too many versions for one record.
		{"in the second part of a report", npm("2.0.0"),
			[]*datapb.Record{report("MAL-1", inventory.NPM, "fake", versions("a", "1.0.0")), report("MAL-1", inventory.NPM, "fake", versions("a", "2.0.0"))},
			[]Finding{found("2.0.0", "MAL-1", "a")}},
		{"in the first part of a report", npm("1.0.0"),
			[]*datapb.Record{report("MAL-1", inventory.NPM, "fake", versions("a", "1.0.0")), report("MAL-1", inventory.NPM, "fake", versions("a", "2.0.0"))},
			[]Finding{found("1.0.0", "MAL-1", "a")}},
		{"unclear in one part and certain in another", npm(""),
			[]*datapb.Record{report("MAL-1", inventory.NPM, "fake", versions("a", "1.0.0")), report("MAL-1", inventory.NPM, "fake", every("a"))},
			[]Finding{found("", "MAL-1", "a")}},
		{"only the first source lists it", npm("1.0.0"),
			[]*datapb.Record{report("MAL-1", inventory.NPM, "fake", every("a"), versions("b", "2.0.0"))},
			[]Finding{with(found("1.0.0", "MAL-1", "a"), disagree)}},
		{"only the second source lists it", npm("1.0.0"),
			[]*datapb.Record{report("MAL-1", inventory.NPM, "fake", versions("a", "2.0.0"), every("b"))},
			[]Finding{with(found("1.0.0", "MAL-1", "b"), disagree)}},
		{"both sources list it", npm("1.0.0"),
			[]*datapb.Record{report("MAL-1", inventory.NPM, "fake", versions("a", "1.0.0"), every("b"))},
			[]Finding{found("1.0.0", "MAL-1", "a")}},
		{"malicious and exploited", npm("1.0.0"),
			[]*datapb.Record{exploited("GHSA-1", inventory.NPM, "fake", every("ghsa")), report("MAL-1", inventory.NPM, "fake", every("a"))},
			[]Finding{with(found("1.0.0", "GHSA-1", "ghsa"), func(f *Finding) { f.Kind = datapb.Kind_KIND_EXPLOITED_VULNERABILITY }), found("1.0.0", "MAL-1", "a")}},
		{"the version isn't known", npm(""),
			[]*datapb.Record{report("MAL-1", inventory.NPM, "fake", versions("a", "2.0.0"))},
			[]Finding{with(found("", "MAL-1", "a"), unclear)}},
	}
	for _, tt := range tests {
		if got := find(t, tt.installed, tt.recs...); !slices.Equal(got, tt.want) {
			t.Errorf("%s:\ngot  %+v\nwant %+v", tt.name, got, tt.want)
		}
	}
}

// Whatever goes wrong gives an error, so that it can't be taken for no findings.
func TestFindErrors(t *testing.T) {
	installed := []inventory.Package{{Ecosystem: inventory.NPM, Name: "fake", Version: "1.0.0"}}
	if _, err := Find(t.Context(), t.TempDir(), installed); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("without a file: %v, want fs.ErrNotExist", err)
	}
	file := datatest.File(t, 1, report("MAL-1", inventory.NPM, "fake", every("a")), datatest.Record("npm", "other"))
	for _, n := range []int{0, len(file) / 2, len(file) - 1} {
		if got, err := Find(t.Context(), dataDir(t, file[:n]), installed); !errors.Is(err, data.ErrInvalid) || got != nil {
			t.Errorf("cut to %d bytes: %v, %v; want data.ErrInvalid", n, got, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Find(ctx, dataDir(t, file), installed); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v, want context.Canceled", err)
	}
}

// FuzzMatchReference compares Find with a much simpler matcher that reads
// every record for each package, on small generated inventories and data.
func FuzzMatchReference(f *testing.F) {
	for seed := range uint64(50) {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, seed uint64) {
		g := generator{rand.New(rand.NewPCG(seed, 0))} //nolint:gosec // reproducible test data
		installed, recs := g.installed(), g.records()
		got := map[string]bool{}
		for _, f := range find(t, installed, recs...) {
			got[fmt.Sprint(f.Ecosystem, f.Name, f.Version, f.Report)] = true
		}
		want := map[string]bool{}
		for _, p := range installed {
			for _, rec := range recs {
				if referenceMatch(p, rec) {
					want[fmt.Sprint(p.Ecosystem, p.Name, p.Version, rec.GetId())] = true
				}
			}
		}
		if !maps.Equal(got, want) {
			t.Errorf("got  %v\nwant %v\ninstalled %v\nrecords %v", got, want, installed, recs)
		}
	})
}

// generator makes packages and records that are often about each other.
type generator struct{ *rand.Rand }

func (g generator) version() string { return fmt.Sprintf("1.%d.0", g.IntN(6)) }

func (g generator) pkg() (inventory.Ecosystem, string) {
	ecosystems := []inventory.Ecosystem{inventory.NPM, inventory.PyPI, inventory.VSCode, openVSX}
	names := []string{"a", "a-b", "a_b", "A.b", "@s/a"}
	return ecosystems[g.IntN(len(ecosystems))], names[g.IntN(len(names))]
}

func (g generator) installed() []inventory.Package {
	pkgs := make([]inventory.Package, g.IntN(8))
	for i := range pkgs {
		eco, name := g.pkg()
		if eco == openVSX {
			eco = inventory.VSCode
		}
		pkgs[i] = inventory.Package{Ecosystem: eco, Name: eco.Normalize(name), Version: g.version()}
	}
	return pkgs
}

func (g generator) records() []*datapb.Record {
	recs := make([]*datapb.Record, 1+g.IntN(10))
	for i := range recs {
		eco, name := g.pkg()
		recs[i] = report(fmt.Sprintf("MAL-%d", g.IntN(8)), eco, name)
		recs[i].Withdrawn = int64(g.IntN(5) / 4)
		for s := range 1 + g.IntN(2) {
			a := versions(fmt.Sprintf("source-%d", s), g.version())
			if g.IntN(2) == 0 {
				a.Ranges = append(a.Ranges, rng(semver, introduced("0"), fixed(g.version()), introduced(g.version())))
			}
			if g.IntN(2) == 0 {
				a.Ranges = append(a.Ranges, rng(ecosystem, lastAffected(g.version()), introduced(g.version())))
			}
			if g.IntN(4) == 0 {
				a.Ranges = append(a.Ranges, rng(semver, introduced("0"), limit(g.version()), limit(g.version()), introduced(g.version())))
			}
			recs[i].Affected = append(recs[i].Affected, a)
		}
	}
	return recs
}

func referenceMatch(p inventory.Package, rec *datapb.Record) bool {
	ecosystem, _, _ := strings.Cut(rec.GetEcosystem(), ":")
	return string(p.Ecosystem) == ecosystem && p.Name == p.Ecosystem.Normalize(rec.GetName()) && rec.GetWithdrawn() == 0 &&
		slices.ContainsFunc(rec.GetAffected(), func(a *datapb.Affected) bool {
			return slices.Contains(a.GetVersions(), p.Version) ||
				slices.ContainsFunc(a.GetRanges(), func(r *datapb.Range) bool { return referenceInRange(p.Version, r) })
		})
}

// referenceInRange follows the steps in the OSV schema for evaluating a version:
// it has to be before one of the limits, and the last event up to it decides.
// Versions are 0 or 1.0.0 to 1.9.0, so they sort as text.
func referenceInRange(version string, r *datapb.Range) bool {
	in, last, limited, belowLimit := false, "", false, false
	for _, e := range r.GetEvents() {
		switch e := e.GetEvent().(type) {
		case *datapb.Event_Introduced:
			if version >= e.Introduced && e.Introduced >= last {
				in, last = true, e.Introduced
			}
		case *datapb.Event_Fixed:
			if version >= e.Fixed && e.Fixed > last {
				in, last = false, e.Fixed
			}
		case *datapb.Event_LastAffected:
			// "+" puts it after an event at the same version and before the next.
			if version > e.LastAffected && e.LastAffected+"+" > last {
				in, last = false, e.LastAffected+"+"
			}
		case *datapb.Event_Limit:
			limited = true
			belowLimit = belowLimit || version < e.Limit
		}
	}
	return in && (!limited || belowLimit)
}

// FuzzVersion checks that no text, however odd, is unaffected unless it is a
// version that can be compared, and that a listed one is always found.
func FuzzVersion(f *testing.F) {
	for _, s := range []string{"1.0.0", "", "v1", "1.0.0-rc.1+b", "1!2.0.post1.dev3+l", "latest", "\x00", "99999999999999999999.0.0", "1.0.0.0"} {
		f.Add(s, s)
		f.Add(s, "1.0.0")
	}
	f.Fuzz(func(t *testing.T, installed, listed string) {
		if len(installed) > 256 || len(listed) > 256 {
			return // neither a scan nor the data file gives longer ones
		}
		for _, eco := range []inventory.Ecosystem{inventory.NPM, inventory.PyPI, inventory.VSCode} {
			v := newVersion(eco, installed)
			if listedBy(eco, versions("a", listed)).answer(v) != affected && installed == listed {
				t.Errorf("%s: %q isn't found in a list of it", eco, installed)
			}
			if got := listedBy(eco, every("a")).answer(v); got != affected {
				t.Errorf("%s: %q = %d for every version", eco, installed, got)
			}
			r := rng(semver, introduced("0"), fixed(listed))
			if got := listedBy(eco, ranges("a", r)).answer(v); v.order == nil && got == unaffected {
				t.Errorf("%s: %q is unaffected, but can't be read", eco, installed)
			}
		}
	})
}

// FuzzOrder compares the order of versions with SCALIBR's, which is right unless a
// part of an npm prerelease is a number after a hyphen.
func FuzzOrder(f *testing.F) {
	for _, s := range []string{
		"1.0.0", "v1", "1.2", "01.0.0", "99999999999999999999.0.0", "1.0.0-rc.1", "1.0.0-rc.01+b", "1.0.0-rc", "1.0.0-1", "1.0.0-a..b", "1.0.0--a", "1.0.0-a-1",
		"1!1.0rc1.post2.dev3", "1.0+a.1", "1.0+a.a", "1.0+A_01", "1.0+a", "1.0+1", "1.0rc1+a.b-c",
	} {
		for _, t := range []string{"1.0.0", "1.0.0-rc.2", "1.0+a.2"} {
			f.Add(s, t)
			f.Add(t, s)
		}
	}
	negative := regexp.MustCompile(`^[^-+]*-(?:[^+]*\.)?-\d+(?:[.+]|$)`)
	f.Fuzz(func(t *testing.T, a, b string) {
		if len(a) > 256 || len(b) > 256 {
			return
		}
		check := func(eco inventory.Ecosystem, want int, err error) {
			v, w := newVersion(eco, a).order, newVersion(eco, b).order
			if v == nil || w == nil {
				return
			}
			if got := v.compare(w); got != want || err != nil {
				t.Errorf("%s: %q and %q: %d, want %d, %v", eco, a, b, got, want, err)
			}
		}
		if !negative.MatchString(a) && !negative.MatchString(b) {
			want, err := semantic.ParseSemverVersion(a).Compare(semantic.ParseSemverVersion(b))
			check(inventory.NPM, want, err)
		}
		v, errV := semantic.ParsePyPIVersion(a)
		w, errW := semantic.ParsePyPIVersion(b)
		if errV == nil && errW == nil {
			want, err := v.Compare(w)
			check(inventory.PyPI, want, err)
		}
	})
}

// manyVersions returns n installed versions of a package and a report that lists
// thousands of others, some in ranges, and the first two installed ones. prefix
// starts the last number of each, and can make them long.
func manyVersions(tb testing.TB, eco inventory.Ecosystem, n int, prefix string) ([]inventory.Package, []*datapb.Record) {
	installed := make([]inventory.Package, n)
	for i := range installed {
		installed[i] = inventory.Package{Ecosystem: eco, Name: "fake", Version: fmt.Sprintf("1.%s%d", prefix, i)}
	}
	a := versions("a", installed[0].Version, installed[1].Version)
	for i := range 4000 {
		a.Versions = append(a.Versions, fmt.Sprintf("1.%s%d", prefix, 1_000_000+i))
	}
	for i := range 50 {
		a.Ranges = append(a.Ranges, rng(ecosystem, introduced(fmt.Sprintf("3.%d.0", i)), fixed(fmt.Sprintf("3.%d.1", i))))
	}
	recs, dropped, err := data.Fit(report("MAL-1", eco, "fake", a))
	if err != nil || dropped != 0 {
		tb.Fatalf("Fit dropped %d, %v", dropped, err)
	}
	return installed, recs
}

// manyVersionsCases are the versions that take longest to compare: as long as the
// limit allows, and the same up to the end.
var manyVersionsCases = []struct {
	name      string
	ecosystem inventory.Ecosystem
	prefix    string
}{
	{"npm", inventory.NPM, "0."},
	{"npm-long", inventory.NPM, "0.0-" + strings.Repeat("a.", 120)},
	{"npm-long-numbers", inventory.NPM, "0.0-" + strings.Repeat("1.", 120)},
	{"PyPI", inventory.PyPI, "0."},
	{"PyPI-long", inventory.PyPI, strings.Repeat("0.", 120)},
	{"PyPI-long-local", inventory.PyPI, "0+" + strings.Repeat("a.", 120)},
}

// Whoever publishes a package chooses how many versions its report lists and how
// long they are, and a cloned repository can name any number of them, so matching
// the two must not take their product.
func TestManyVersions(t *testing.T) {
	for _, tt := range manyVersionsCases {
		t.Run(tt.name, func(t *testing.T) {
			// Not parallel: together the cases can pass the limit on a slow machine.
			installed, recs := manyVersions(t, tt.ecosystem, 5000, tt.prefix)
			if tt.prefix != "0." && len(recs) < 10 {
				t.Errorf("%d records, want a report that is split over many", len(recs))
			}
			dir := dataDir(t, datatest.File(t, 1, recs...))
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			if got, err := Find(ctx, dir, installed); err != nil || len(got) != 2 {
				t.Errorf("%d findings, %v; want 2", len(got), err)
			}
		})
	}
}

// BenchmarkManyVersions compares many versions of one package, which
// BenchmarkMatch doesn't.
func BenchmarkManyVersions(b *testing.B) {
	for _, tt := range manyVersionsCases {
		b.Run(tt.name, func(b *testing.B) {
			installed, recs := manyVersions(b, tt.ecosystem, 1000, tt.prefix)
			dir := dataDir(b, datatest.File(b, 1, recs...))
			b.ReportAllocs()
			for b.Loop() {
				if got, err := Find(b.Context(), dir, installed); err != nil || len(got) != 2 {
					b.Fatalf("%d findings, %v; want 2", len(got), err)
				}
			}
		})
	}
}

func BenchmarkMatch(b *testing.B) {
	const records, packages, reported = 250_000, 10_000, 100
	dir := dataDir(b, datatest.Synthetic(b, records))
	installed := make([]inventory.Package, 0, packages)
	left := map[inventory.Ecosystem]int{inventory.NPM: reported / 2, inventory.PyPI: reported / 2}
	_, err := data.Read(b.Context(), dir, func(r *datapb.Record) error {
		eco := inventory.Ecosystem(r.GetEcosystem())
		if left[eco] > 0 {
			left[eco]--
			r = proto.CloneOf(r)
			installed = append(installed, inventory.Package{Ecosystem: eco, Name: eco.Normalize(r.GetName()), Version: "1.0.0"})
		}
		return nil
	})
	if err != nil {
		b.Fatal(err)
	}
	for i := len(installed); i < packages; i++ {
		installed = append(installed, inventory.Package{Ecosystem: inventory.NPM, Name: fmt.Sprintf("package-%d", i), Version: "1.0.0"})
	}
	b.ReportAllocs()
	for b.Loop() {
		if got, err := Find(b.Context(), dir, installed); err != nil || len(got) != reported {
			b.Fatalf("%d findings, %v; want %d", len(got), err, reported)
		}
	}
}
