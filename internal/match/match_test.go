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
	"reflect"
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
	"github.com/affectd/affectd/internal/store"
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

// find returns the findings for res, without any from before.
func find(tb testing.TB, res *inventory.Result, recs ...*datapb.Record) []store.Finding {
	tb.Helper()
	got, err := matchAll(tb.Context(), dataDir(tb, datatest.File(tb, 1, recs...)), res.Packages, res.MCPServers, nil)
	if err != nil {
		tb.Fatal(err)
	}
	return got.Findings
}

// findSaved is find for a scan that goes through the store, as in the service. It
// returns the findings with where their packages are.
func findSaved(t *testing.T, res *inventory.Result, recs ...*datapb.Record) []store.LocatedFinding {
	t.Helper()
	s := openStore(t, t.TempDir())
	replaceInventory(t, s, res)
	if err := Update(t.Context(), s, dataDir(t, datatest.File(t, 1, recs...))); err != nil {
		t.Fatal(err)
	}
	return snapshot(t, s).Findings
}

// withoutPlaces returns the findings alone.
func withoutPlaces(located []store.LocatedFinding) []store.Finding {
	var findings []store.Finding
	for i := range located {
		findings = append(findings, located[i].Finding)
	}
	return findings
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

func scan(t *testing.T, fixture string) *inventory.Result {
	t.Helper()
	return scanDir(t, filepath.Join("..", "..", "testdata", "fixtures", fixture))
}

func scanDir(t *testing.T, dir string) *inventory.Result {
	t.Helper()
	root, err := safeio.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close() //nolint:errcheck // read-only
	res, err := inventory.Scan(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestMatchMalicious(t *testing.T) {
	const npm, malicious = inventory.NPM, store.Malicious
	want := []store.Finding{
		{Kind: malicious, Ecosystem: npm, Name: "@fakescope/fake-worm", Version: "1.0.3", Report: "MAL-0000-4", Source: "openssf"},
		{Kind: malicious, Ecosystem: npm, Name: "fake-colors", Version: "5.6.1", Report: "MAL-0000-2", Source: "openssf"},
		{Kind: malicious, Ecosystem: npm, Name: "fake-debug", Version: "4.4.2", Report: "MAL-0000-3", Source: "openssf"},
		{Kind: malicious, Ecosystem: npm, Name: "fake-git-dep", Report: "MAL-0000-5", Source: "openssf", VersionUnclear: true},
		{Kind: malicious, Ecosystem: npm, Name: "fake-stealer", Version: "4.2.0", Report: "MAL-0000-1", Source: "openssf"},
	}
	if got := withoutPlaces(findSaved(t, scan(t, "infected-npm"), fixtureReports()...)); !slices.Equal(got, want) {
		t.Errorf("infected-npm:\ngot  %+v\nwant %+v", got, want)
	}

	want = []store.Finding{
		{Kind: store.Malicious, Ecosystem: inventory.VSCode, Name: "fakepub.nightly", Version: "0.9.0-next.4", Report: "MAL-0000-10", Source: "openssf"},
		{Kind: store.Malicious, Ecosystem: inventory.VSCode, Name: "fakepub.theme", Version: "5.1.0", Report: "MAL-0000-8", Source: "openssf"},
		{Kind: store.Malicious, Ecosystem: inventory.VSCode, Name: "mixedpub.casedname", Version: "0.4.0", Report: "MAL-0000-9", Source: "openssf"},
	}
	if got := withoutPlaces(findSaved(t, scan(t, "editors"), fixtureReports()...)); !slices.Equal(got, want) {
		t.Errorf("editors:\ngot  %+v\nwant %+v", got, want)
	}

	clean := scan(t, "clean")
	// The near misses only prove something if the scan found them.
	for _, p := range []struct {
		ecosystem     inventory.Ecosystem
		name, version string
	}{{npm, "fake-colors", "5.6.0"}, {npm, "Fake-stealer", "4.2.0"}, {npm, "fake-withdrawn", "1.0.0"}, {npm, "fake-pypi-only", "1.0.0"}, {inventory.PyPI, "fake-stealer", "4.2.0"}, {inventory.VSCode, "fakepub.theme", "5.2.0"}} {
		if !slices.ContainsFunc(clean.Packages, func(q inventory.Package) bool {
			return q.Ecosystem == p.ecosystem && q.Name == p.name && q.Version == p.version
		}) {
			t.Errorf("the clean fixture has no %v", p)
		}
	}
	for _, p := range []inventory.MCPPackage{{Ecosystem: npm, Name: "fake-colors", Version: "5.6.0"}, {Ecosystem: inventory.PyPI, Name: "fake-stealer"}, {Ecosystem: inventory.PyPI, Name: "fake-agent-server", Version: "1.9.2"}} {
		if !slices.ContainsFunc(clean.MCPServers, func(m inventory.MCPServer) bool { return m.Package == p }) {
			t.Errorf("the clean fixture has no MCP server that runs %v", p)
		}
	}
	if got := findSaved(t, clean, fixtureReports()...); len(got) != 0 {
		t.Errorf("clean: %+v, want nothing", got)
	}
}

func TestMatchExploited(t *testing.T) {
	const kind = store.Exploited
	want := []store.Finding{
		{Kind: kind, Ecosystem: inventory.PyPI, Name: "fake-agent-server", Version: "1.9.1", Report: "PYSEC-0000-3", Source: "pypa", SourcesDisagree: true},
		{Kind: kind, Ecosystem: inventory.NPM, Name: "fake-bundler", Version: "6.2.0", Report: "GHSA-0000-2", Source: "ghsa"},
		{Kind: kind, Ecosystem: inventory.NPM, Name: "fake-renderer", Version: "19.1.0", Report: "GHSA-0000-1", Source: "ghsa"},
	}
	installed := scan(t, "kev-project")
	if len(installed.Packages) != 6 {
		t.Errorf("kev-project has %d packages, want 6 with the ones that aren't affected", len(installed.Packages))
	}
	if got := withoutPlaces(findSaved(t, installed, fixtureReports()...)); !slices.Equal(got, want) {
		t.Errorf("kev-project:\ngot  %+v\nwant %+v", got, want)
	}
}

// A server's package is matched even if it was never downloaded, so that it isn't
// among the installed ones.
func TestMatchMCPServers(t *testing.T) {
	res := scan(t, "infected-mcp")
	if len(res.Packages) != 0 || len(res.MCPServers) != 6 {
		t.Fatalf("infected-mcp has %d packages and %d servers, want only 6 servers", len(res.Packages), len(res.MCPServers))
	}
	want := []store.Finding{
		{Kind: store.Exploited, Ecosystem: inventory.PyPI, Name: "fake-agent-server", Version: "1.9.0", Report: "PYSEC-0000-3", Source: "pypa"},
		{Kind: store.Malicious, Ecosystem: inventory.NPM, Name: "fake-colors", Version: "5.6.1", Report: "MAL-0000-2", Source: "openssf"},
		{Kind: store.Malicious, Ecosystem: inventory.NPM, Name: "fake-debug", Report: "MAL-0000-3", Source: "openssf", VersionUnclear: true},
		{Kind: store.Malicious, Ecosystem: inventory.NPM, Name: "fake-stealer", Report: "MAL-0000-1", Source: "openssf"},
	}
	located := findSaved(t, res, fixtureReports()...)
	if got := withoutPlaces(located); !slices.Equal(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
	// Each finding leads back to the servers and their file.
	var servers []string
	for i := range located {
		for _, m := range located[i].MCPServers {
			servers = append(servers, fmt.Sprintf("%s: %s in %s", located[i].Name, m.Name, m.Source))
		}
	}
	wantServers := []string{
		"fake-agent-server: exploited in .cursor/mcp.json",
		"fake-colors: bad-version in .cursor/mcp.json",
		"fake-colors: same-package in .cursor/mcp.json",
		"fake-debug: unclear-version in .cursor/mcp.json",
		"fake-stealer: any-version in .cursor/mcp.json",
	}
	if !slices.Equal(servers, wantServers) {
		t.Errorf("got servers  %q\nwant %q", servers, wantServers)
	}
}

// A cloned repository can repeat one server any number of times, in as many files,
// so matching must not repeat its work for each.
func TestMatchRepeatedServers(t *testing.T) {
	var recs []*datapb.Record
	for i := range 10 {
		recs = append(recs, report(fmt.Sprintf("MAL-%d", i), inventory.NPM, "fake", versions("a", "1.0.0")))
	}
	dir := dataDir(t, datatest.File(t, 1, recs...))
	allocs := func(servers int) float64 {
		repeated := make([]inventory.MCPServer, servers)
		for i := range repeated {
			repeated[i].Package = inventory.MCPPackage{Ecosystem: inventory.NPM, Name: "fake"}
		}
		return testing.AllocsPerRun(5, func() {
			if got, err := matchAll(t.Context(), dir, nil, repeated, nil); err != nil || len(got.Findings) != len(recs) {
				t.Errorf("%d findings, %v; want %d", len(got.Findings), err, len(recs))
			}
		})
	}
	if one, many := allocs(1), allocs(10_000); many > 2*one {
		t.Errorf("10,000 servers for one package take %v allocations, and one takes %v", many, one)
	}
}

// withdraw returns r as the builder leaves it once it is withdrawn.
func withdraw(r *datapb.Record, at int64) *datapb.Record {
	r.Affected, r.Exploited, r.Withdrawn = nil, nil, at
	return r
}

// A withdrawn report clears a finding, and the user is told only about one that
// they had.
func TestMatchWithdrawn(t *testing.T) {
	fake := func(version string) inventory.Package {
		return inventory.Package{Ecosystem: inventory.NPM, Name: "fake", Version: version}
	}
	server := inventory.MCPServer{Name: "x", Command: "npx", Package: inventory.MCPPackage{Ecosystem: inventory.NPM, Name: "fake", Version: "1.0.0"}}
	had := store.Finding{Kind: store.Malicious, Ecosystem: inventory.NPM, Name: "fake", Version: "1.0.0", Report: "MAL-1", Source: "a", SourcesDisagree: true}
	hadWithdrawn := had
	hadWithdrawn.Withdrawn = 5
	current := had
	current.SourcesDisagree = false
	extension := store.Finding{Kind: store.Malicious, Ecosystem: inventory.VSCode, Name: "pub.ext", Version: "1.0.0", Report: "MAL-1", Source: "a"}
	extensionWithdrawn := extension
	extensionWithdrawn.Withdrawn = 5

	reported := func() *datapb.Record { return report("MAL-1", inventory.NPM, "fake", every("a")) }
	withdrawn := withdraw(reported(), 5)
	tests := []struct {
		name     string
		packages []inventory.Package
		servers  []inventory.MCPServer
		previous []store.Finding
		recs     []*datapb.Record
		want     []store.Finding
	}{
		{"a finding is marked", []inventory.Package{fake("1.0.0")}, nil, []store.Finding{had}, []*datapb.Record{withdrawn}, []store.Finding{hadWithdrawn}},
		{"a marked one stays", []inventory.Package{fake("1.0.0")}, nil, []store.Finding{hadWithdrawn}, []*datapb.Record{withdrawn}, []store.Finding{hadWithdrawn}},
		{"for an MCP server too", nil, []inventory.MCPServer{server}, []store.Finding{had}, []*datapb.Record{withdrawn}, []store.Finding{hadWithdrawn}},
		{"once, however often it is there", []inventory.Package{fake("1.0.0"), fake("1.0.0")}, []inventory.MCPServer{server}, []store.Finding{had}, []*datapb.Record{withdrawn}, []store.Finding{hadWithdrawn}},
		{"there was no finding", []inventory.Package{fake("1.0.0")}, nil, nil, []*datapb.Record{withdrawn}, nil},
		{"the finding was about another version", []inventory.Package{fake("2.0.0")}, nil, []store.Finding{had}, []*datapb.Record{withdrawn}, nil},
		{"the package is gone", nil, nil, []store.Finding{had}, []*datapb.Record{withdrawn}, nil},
		{"another report is withdrawn", []inventory.Package{fake("1.0.0")}, nil, []store.Finding{had},
			[]*datapb.Record{reported(), withdraw(report("MAL-2", inventory.NPM, "fake"), 5)}, []store.Finding{current}},
		{"the same ID is withdrawn as an exploited vulnerability", []inventory.Package{fake("1.0.0")}, nil, []store.Finding{had},
			[]*datapb.Record{reported(), withdraw(exploited("MAL-1", inventory.NPM, "fake"), 5)}, []store.Finding{current}},
		{"the report is back", []inventory.Package{fake("1.0.0")}, nil, []store.Finding{hadWithdrawn}, []*datapb.Record{reported()}, []store.Finding{current}},
		{"the report no longer lists the version", []inventory.Package{fake("1.0.0")}, nil, []store.Finding{had},
			[]*datapb.Record{report("MAL-1", inventory.NPM, "fake", versions("a", "2.0.0"))}, nil},
		// The two registries of extensions count as one.
		{"withdrawn for one registry and not the other", []inventory.Package{{Ecosystem: inventory.VSCode, Name: "pub.ext", Version: "1.0.0"}}, nil, []store.Finding{extension},
			[]*datapb.Record{report("MAL-1", inventory.VSCode, "pub.ext", every("a")), withdraw(report("MAL-1", openVSX, "pub.ext"), 5)}, []store.Finding{extension}},
		{"withdrawn for the registry that listed the version", []inventory.Package{{Ecosystem: inventory.VSCode, Name: "pub.ext", Version: "1.0.0"}}, nil, []store.Finding{extension},
			[]*datapb.Record{withdraw(report("MAL-1", inventory.VSCode, "pub.ext"), 5), report("MAL-1", openVSX, "pub.ext", versions("a", "2.0.0"))}, []store.Finding{extensionWithdrawn}},
	}
	for _, tt := range tests {
		got, err := matchAll(t.Context(), dataDir(t, datatest.File(t, 1, tt.recs...)), tt.packages, tt.servers, tt.previous)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got.Findings, tt.want) {
			t.Errorf("%s:\ngot  %+v\nwant %+v", tt.name, got.Findings, tt.want)
		}
	}
}

func openStore(tb testing.TB, dir string) *store.Store {
	tb.Helper()
	s, err := store.Open(tb.Context(), dir)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() {
		if err := s.Close(); err != nil {
			tb.Error(err)
		}
	})
	return s
}

func replaceInventory(tb testing.TB, s *store.Store, res *inventory.Result) {
	tb.Helper()
	if err := s.ReplaceInventory(tb.Context(), "/home/fake-user", 1, res); err != nil {
		tb.Fatal(err)
	}
}

func snapshot(tb testing.TB, s *store.Store) store.Snapshot {
	tb.Helper()
	got, err := s.Snapshot(tb.Context())
	if err != nil {
		tb.Fatal(err)
	}
	return got
}

// From a scan to the saved findings, and through two data updates without another
// scan.
func TestUpdate(t *testing.T) {
	s := openStore(t, t.TempDir())
	dir := dataDir(t, datatest.File(t, 100, datatest.Record("npm", "other")))
	if err := Update(t.Context(), s, dir); !errors.Is(err, store.ErrNoScan) {
		t.Errorf("Update without a scan = %v, want ErrNoScan", err)
	}
	server := inventory.MCPServer{Name: "colors", Command: "npx", Package: inventory.MCPPackage{Ecosystem: inventory.NPM, Name: "fake-colors", Version: "5.6.1"}, Source: ".cursor/mcp.json"}
	replaceInventory(t, s, &inventory.Result{
		Packages:   []inventory.Package{{Ecosystem: inventory.NPM, Name: "fake-stealer", Version: "4.2.0", Locations: []string{"shop/package-lock.json"}}},
		MCPServers: []inventory.MCPServer{server},
	})
	stealer := store.LocatedFinding{
		Finding:   store.Finding{Kind: store.Malicious, Ecosystem: inventory.NPM, Name: "fake-stealer", Version: "4.2.0", Report: "MAL-0000-1", Source: "openssf"},
		Locations: []string{"shop/package-lock.json"},
	}
	colors := store.LocatedFinding{
		Finding:    store.Finding{Kind: store.Malicious, Ecosystem: inventory.NPM, Name: "fake-colors", Version: "5.6.1", Report: "MAL-0000-2", Source: "openssf"},
		MCPServers: []inventory.MCPServer{server},
	}
	update := func(when string, dataTime int64, want []store.LocatedFinding, recs ...*datapb.Record) {
		t.Helper()
		if err := Update(t.Context(), s, dataDir(t, datatest.File(t, dataTime, recs...))); err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		if got := snapshot(t, s); got.Scan.DataTime != dataTime || !reflect.DeepEqual(got.Findings, want) {
			t.Errorf("%s: data of %d and findings %+v\nwant %d and %+v", when, got.Scan.DataTime, got.Findings, dataTime, want)
		}
	}
	update("before the reports", 100, nil, datatest.Record("npm", "other"))
	update("reported", 200, []store.LocatedFinding{colors, stealer}, fixtureReports()...)

	// Without a data file nothing is known, so what was there stays.
	if err := Update(t.Context(), s, t.TempDir()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Update without a data file = %v, want fs.ErrNotExist", err)
	}
	if got := snapshot(t, s); got.Scan.DataTime != 200 || len(got.Findings) != 2 {
		t.Errorf("after a failed match: %+v, want the findings from before", got)
	}

	stealer.Withdrawn = 250
	update("one is withdrawn", 300, []store.LocatedFinding{stealer},
		withdraw(report("MAL-0000-1", inventory.NPM, "fake-stealer"), 250))
}

// A package that was installed before anyone reported it is found once the data
// does, from what the last scan stored. The machine is deleted after the scan, so
// nothing of it can be read again.
func TestRetroactiveAlert(t *testing.T) {
	machine, storeDir := filepath.Join(t.TempDir(), "machine"), t.TempDir()
	if err := os.CopyFS(machine, os.DirFS(filepath.Join("..", "..", "testdata", "fixtures", "infected-npm"))); err != nil {
		t.Fatal(err)
	}
	s := openStore(t, storeDir)
	replaceInventory(t, s, scanDir(t, machine))
	dir := dataDir(t, datatest.File(t, 100, datatest.Record("npm", "other")))
	if err := Update(t.Context(), s, dir); err != nil {
		t.Fatal(err)
	}
	if got := snapshot(t, s); got.Scan.DataTime != 100 || len(got.Findings) != 0 {
		t.Fatalf("before the report: data of %d and findings %+v, want 100 and none", got.Scan.DataTime, got.Findings)
	}

	if err := os.RemoveAll(machine); err != nil {
		t.Fatal(err)
	}
	newer := datatest.File(t, 200, report("MAL-0000-1", inventory.NPM, "fake-stealer", every("openssf")))
	if err := os.WriteFile(filepath.Join(dir, data.FileName), newer, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil { // as when the service restarts
		t.Fatal(err)
	}
	s = openStore(t, storeDir)
	if err := Update(t.Context(), s, dir); err != nil {
		t.Fatal(err)
	}
	want := []store.LocatedFinding{{
		Finding:   store.Finding{Kind: store.Malicious, Ecosystem: inventory.NPM, Name: "fake-stealer", Version: "4.2.0", Report: "MAL-0000-1", Source: "openssf"},
		Locations: []string{"node_modules/fake-stealer/package.json", "package-lock.json"},
	}}
	if got := snapshot(t, s); got.Scan.DataTime != 200 || !reflect.DeepEqual(got.Findings, want) {
		t.Errorf("after the report: data of %d and findings %+v\nwant 200 and %+v", got.Scan.DataTime, got.Findings, want)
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
	found := func(version, id, source string) store.Finding {
		return store.Finding{Kind: store.Malicious, Ecosystem: inventory.NPM, Name: "fake", Version: version, Report: id, Source: source}
	}
	with := func(f store.Finding, edit func(*store.Finding)) store.Finding { edit(&f); return f }
	disagree := func(f *store.Finding) { f.SourcesDisagree = true }
	unclear := func(f *store.Finding) { f.VersionUnclear = true }

	tests := []struct {
		name      string
		installed []inventory.Package
		recs      []*datapb.Record
		want      []store.Finding
	}{
		{"nothing installed", nil, []*datapb.Record{report("MAL-1", inventory.NPM, "fake", every("a"))}, nil},
		{"several versions and reports, in order",
			[]inventory.Package{pkg(inventory.NPM, "fake", "2.0.0"), pkg(inventory.NPM, "fake", "1.0.0")},
			[]*datapb.Record{report("MAL-2", inventory.NPM, "fake", every("a")), report("MAL-1", inventory.NPM, "fake", versions("a", "1.0.0"))},
			[]store.Finding{found("1.0.0", "MAL-1", "a"), found("1.0.0", "MAL-2", "a"), found("2.0.0", "MAL-2", "a")}},
		{"PyPI spells the name in another way",
			[]inventory.Package{pkg(inventory.PyPI, "foo-bar", "1.0")},
			[]*datapb.Record{report("MAL-1", inventory.PyPI, "Foo__Bar", every("a"))},
			[]store.Finding{{Kind: store.Malicious, Ecosystem: inventory.PyPI, Name: "foo-bar", Version: "1.0", Report: "MAL-1", Source: "a"}}},
		{"npm doesn't", npm("1.0.0"), []*datapb.Record{report("MAL-1", inventory.NPM, "Fake", every("a"))}, nil},
		{"another ecosystem", npm("1.0.0"), []*datapb.Record{report("MAL-1", inventory.PyPI, "fake", every("a"))}, nil},
		{"one report about both registries of extensions",
			[]inventory.Package{pkg(inventory.VSCode, "pub.ext", "1.0.0"), pkg(inventory.VSCode, "pub.ext", "2.0.0"), pkg(inventory.VSCode, "pub.ext", "3.0.0")},
			[]*datapb.Record{report("MAL-1", inventory.VSCode, "pub.ext", versions("a", "1.0.0")), report("MAL-1", openVSX, "Pub.Ext", versions("a", "2.0.0"))},
			[]store.Finding{{Kind: store.Malicious, Ecosystem: inventory.VSCode, Name: "pub.ext", Version: "1.0.0", Report: "MAL-1", Source: "a"}, {Kind: store.Malicious, Ecosystem: inventory.VSCode, Name: "pub.ext", Version: "2.0.0", Report: "MAL-1", Source: "a"}}},
		// The builder splits a report with too many versions for one record.
		{"in the second part of a report", npm("2.0.0"),
			[]*datapb.Record{report("MAL-1", inventory.NPM, "fake", versions("a", "1.0.0")), report("MAL-1", inventory.NPM, "fake", versions("a", "2.0.0"))},
			[]store.Finding{found("2.0.0", "MAL-1", "a")}},
		{"in the first part of a report", npm("1.0.0"),
			[]*datapb.Record{report("MAL-1", inventory.NPM, "fake", versions("a", "1.0.0")), report("MAL-1", inventory.NPM, "fake", versions("a", "2.0.0"))},
			[]store.Finding{found("1.0.0", "MAL-1", "a")}},
		{"unclear in one part and certain in another", npm(""),
			[]*datapb.Record{report("MAL-1", inventory.NPM, "fake", versions("a", "1.0.0")), report("MAL-1", inventory.NPM, "fake", every("a"))},
			[]store.Finding{found("", "MAL-1", "a")}},
		{"only the first source lists it", npm("1.0.0"),
			[]*datapb.Record{report("MAL-1", inventory.NPM, "fake", every("a"), versions("b", "2.0.0"))},
			[]store.Finding{with(found("1.0.0", "MAL-1", "a"), disagree)}},
		{"only the second source lists it", npm("1.0.0"),
			[]*datapb.Record{report("MAL-1", inventory.NPM, "fake", versions("a", "2.0.0"), every("b"))},
			[]store.Finding{with(found("1.0.0", "MAL-1", "b"), disagree)}},
		{"both sources list it", npm("1.0.0"),
			[]*datapb.Record{report("MAL-1", inventory.NPM, "fake", versions("a", "1.0.0"), every("b"))},
			[]store.Finding{found("1.0.0", "MAL-1", "a")}},
		{"malicious and exploited", npm("1.0.0"),
			[]*datapb.Record{exploited("GHSA-1", inventory.NPM, "fake", every("ghsa")), report("MAL-1", inventory.NPM, "fake", every("a"))},
			[]store.Finding{with(found("1.0.0", "GHSA-1", "ghsa"), func(f *store.Finding) { f.Kind = store.Exploited }), found("1.0.0", "MAL-1", "a")}},
		{"the version isn't known", npm(""),
			[]*datapb.Record{report("MAL-1", inventory.NPM, "fake", versions("a", "2.0.0"))},
			[]store.Finding{with(found("", "MAL-1", "a"), unclear)}},
	}
	for _, tt := range tests {
		if got := find(t, &inventory.Result{Packages: tt.installed}, tt.recs...); !slices.Equal(got, tt.want) {
			t.Errorf("%s:\ngot  %+v\nwant %+v", tt.name, got, tt.want)
		}
	}
}

// Whatever goes wrong gives an error, so that it can't be taken for no findings.
func TestFindErrors(t *testing.T) {
	installed := []inventory.Package{{Ecosystem: inventory.NPM, Name: "fake", Version: "1.0.0"}}
	if _, err := matchAll(t.Context(), t.TempDir(), installed, nil, nil); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("without a file: %v, want fs.ErrNotExist", err)
	}
	file := datatest.File(t, 1, report("MAL-1", inventory.NPM, "fake", every("a")), datatest.Record("npm", "other"))
	for _, n := range []int{0, len(file) / 2, len(file) - 1} {
		if got, err := matchAll(t.Context(), dataDir(t, file[:n]), installed, nil, nil); !errors.Is(err, data.ErrInvalid) || got.Findings != nil {
			t.Errorf("cut to %d bytes: %v, %v; want data.ErrInvalid", n, got, err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := matchAll(ctx, dataDir(t, file), installed, nil, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v, want context.Canceled", err)
	}
}

// FuzzMatchReference compares matchAll with a much simpler matcher that reads
// every record for each package, on small generated inventories and data.
func FuzzMatchReference(f *testing.F) {
	for seed := range uint64(50) {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, seed uint64) {
		g := generator{rand.New(rand.NewPCG(seed, 0))} //nolint:gosec // reproducible test data
		installed, recs := g.installed(), g.records()
		packages, servers := g.split(installed)
		previous := g.previous(installed)
		match, err := matchAll(t.Context(), dataDir(t, datatest.File(t, 1, recs...)), packages, servers, previous)
		if err != nil {
			t.Fatal(err)
		}
		// Whether each finding is marked as withdrawn.
		got := map[string]bool{}
		for _, f := range match.Findings {
			got[fmt.Sprint(f.Ecosystem, f.Name, f.Version, f.Report)] = f.Withdrawn != 0
		}
		want := referenceFindings(installed, previous, recs)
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

// split makes some of the packages into what MCP servers ask for.
func (g generator) split(installed []inventory.Package) (packages []inventory.Package, servers []inventory.MCPServer) {
	for _, p := range installed {
		if g.IntN(3) == 0 {
			servers = append(servers, inventory.MCPServer{Package: inventory.MCPPackage{Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version}})
		} else {
			packages = append(packages, p)
		}
	}
	return packages, servers
}

// previous returns findings from before, one for each package.
func (g generator) previous(installed []inventory.Package) []store.Finding {
	findings := make([]store.Finding, len(installed))
	for i, p := range installed {
		findings[i] = store.Finding{Kind: store.Malicious, Ecosystem: p.Ecosystem, Name: p.Name, Version: p.Version, Report: fmt.Sprintf("MAL-%d", g.IntN(8))}
	}
	return findings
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

// referenceFindings returns the findings that there should be, and whether each is
// marked as withdrawn.
func referenceFindings(installed []inventory.Package, previous []store.Finding, recs []*datapb.Record) map[string]bool {
	want := map[string]bool{}
	for _, f := range previous {
		for _, rec := range recs {
			if rec.GetId() == f.Report && referenceSamePackage(f.Ecosystem, f.Name, rec) && rec.GetWithdrawn() != 0 {
				want[fmt.Sprint(f.Ecosystem, f.Name, f.Version, f.Report)] = true
			}
		}
	}
	for _, p := range installed {
		for _, rec := range recs {
			if referenceMatch(p, rec) {
				want[fmt.Sprint(p.Ecosystem, p.Name, p.Version, rec.GetId())] = false
			}
		}
	}
	return want
}

func referenceSamePackage(ecosystem inventory.Ecosystem, name string, rec *datapb.Record) bool {
	reported, _, _ := strings.Cut(rec.GetEcosystem(), ":")
	return string(ecosystem) == reported && name == ecosystem.Normalize(rec.GetName())
}

func referenceMatch(p inventory.Package, rec *datapb.Record) bool {
	return referenceSamePackage(p.Ecosystem, p.Name, rec) && rec.GetWithdrawn() == 0 &&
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
			if got, err := matchAll(ctx, dir, installed, nil, nil); err != nil || len(got.Findings) != 2 {
				t.Errorf("%d findings, %v; want 2", len(got.Findings), err)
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
				if got, err := matchAll(b.Context(), dir, installed, nil, nil); err != nil || len(got.Findings) != 2 {
					b.Fatalf("%d findings, %v; want 2", len(got.Findings), err)
				}
			}
		})
	}
}

const benchmarkReported = 100

// benchmarkMachine returns 10,000 packages, some of which are reported, and a
// folder with a data file of 250,000 records.
func benchmarkMachine(b *testing.B) (dir string, installed []inventory.Package) {
	b.Helper()
	const records, packages = 250_000, 10_000
	dir = dataDir(b, datatest.Synthetic(b, records))
	installed = make([]inventory.Package, 0, packages)
	left := map[inventory.Ecosystem]int{inventory.NPM: benchmarkReported / 2, inventory.PyPI: benchmarkReported / 2}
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
	return dir, installed
}

func BenchmarkMatch(b *testing.B) {
	dir, installed := benchmarkMachine(b)
	b.ReportAllocs()
	for b.Loop() {
		if got, err := matchAll(b.Context(), dir, installed, nil, nil); err != nil || len(got.Findings) != benchmarkReported {
			b.Fatalf("%d findings, %v; want %d", len(got.Findings), err, benchmarkReported)
		}
	}
}

// BenchmarkRematch is what each data update costs: BenchmarkMatch with reading the
// inventory from the store and saving the findings.
func BenchmarkRematch(b *testing.B) {
	dir, installed := benchmarkMachine(b)
	s := openStore(b, b.TempDir())
	replaceInventory(b, s, &inventory.Result{Packages: installed})
	b.ReportAllocs()
	for b.Loop() {
		if err := Update(b.Context(), s, dir); err != nil {
			b.Fatal(err)
		}
	}
	if got := snapshot(b, s); len(got.Findings) != benchmarkReported {
		b.Fatalf("%d findings, want %d", len(got.Findings), benchmarkReported)
	}
}
