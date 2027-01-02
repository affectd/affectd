package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/affectd/affectd/internal/data"
	"github.com/affectd/affectd/internal/data/datapb"
	"github.com/affectd/affectd/internal/data/datatest"
	"github.com/affectd/affectd/internal/display"
	"github.com/affectd/affectd/internal/inventory"
	"github.com/affectd/affectd/internal/match"
	"github.com/affectd/affectd/internal/safeio"
	"github.com/affectd/affectd/internal/store"
)

var update = flag.Bool("update", false, "write the golden files instead of comparing with them")

const (
	finished = 1_766_000_000 // 17 December 2025, 19:33 UTC
	built    = 1_765_990_000 // 17 December 2025, 16:46 UTC
)

// scanned returns what the store has after a scan of the fixture and a match with
// reports about some of its packages.
func scanned(t *testing.T, fixture string) *store.Snapshot {
	t.Helper()
	root, err := safeio.OpenRoot(filepath.Join("..", "..", "testdata", "fixtures", fixture))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close() //nolint:errcheck // read-only
	res, err := inventory.Scan(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	}()
	if err := s.ReplaceInventory(t.Context(), "/home/fake-user", finished, res); err != nil {
		t.Fatal(err)
	}
	malicious := func(id, name string, versions ...string) *datapb.Record {
		a := &datapb.Affected{Source: "openssf", Versions: versions}
		if len(versions) == 0 {
			a.Ranges = []*datapb.Range{{Type: datapb.RangeType_RANGE_TYPE_SEMVER, Events: []*datapb.Event{{Event: &datapb.Event_Introduced{Introduced: "0"}}}}}
		}
		return &datapb.Record{Id: id, Kind: datapb.Kind_KIND_MALICIOUS, Ecosystem: "npm", Name: name, Affected: []*datapb.Affected{a}}
	}
	file := datatest.File(t, built, malicious("MAL-0000-1", "fake-stealer"), malicious("MAL-0000-2", "fake-colors", "5.6.1"), malicious("MAL-0000-5", "fake-git-dep", "2.0.0"))
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, data.FileName), file, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := match.Update(t.Context(), s, dir); err != nil {
		t.Fatal(err)
	}
	snapshot, err := s.Snapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return &snapshot
}

func text(tb testing.TB, s *store.Snapshot) string {
	tb.Helper()
	var b bytes.Buffer
	if err := Text(&b, s); err != nil {
		tb.Fatal(err)
	}
	return b.String()
}

func jsonText(tb testing.TB, s *store.Snapshot) string {
	tb.Helper()
	var b bytes.Buffer
	if err := JSON(&b, s); err != nil {
		tb.Fatal(err)
	}
	return b.String()
}

func TestGolden(t *testing.T) {
	for _, fixture := range []string{"infected-npm", "infected-mcp", "clean"} {
		snapshot := scanned(t, fixture)
		for extension, got := range map[string]string{"txt": text(t, snapshot), "json": jsonText(t, snapshot)} {
			path := filepath.Join("..", "..", "testdata", "golden", "scan-"+fixture+"."+extension)
			if *update {
				if err := os.WriteFile(path, []byte(got), 0o600); err != nil {
					t.Fatal(err)
				}
				continue
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Errorf("%s:\ngot\n%s\nwant\n%s", path, got, want)
			}
		}
	}
}

// every has one of everything that a report can say.
func every() *store.Snapshot {
	server := func(name, project string) inventory.MCPServer {
		return inventory.MCPServer{Name: name, Source: ".claude.json", Project: project}
	}
	var many []string
	for i := range 12 {
		many = append(many, fmt.Sprintf("p%02d/package-lock.json", i))
	}
	located := func(f store.Finding, locations []string, servers ...inventory.MCPServer) store.LocatedFinding {
		return store.LocatedFinding{Finding: f, Locations: locations, MCPServers: servers}
	}
	bad := store.Finding{Ecosystem: inventory.NPM, Name: "bad", Version: "1.0.0"}
	with := func(f store.Finding, id string, kind store.Kind, edit func(*store.Finding)) store.Finding {
		f.Report, f.Kind, f.Source = id, kind, "osv"
		if edit != nil {
			edit(&f)
		}
		return f
	}
	unclear := func(f *store.Finding) { f.VersionUnclear = true }
	withdrawn := func(f *store.Finding) { f.Withdrawn = 1_765_000_000 }
	places := []string{"shop/package-lock.json"}
	return &store.Snapshot{
		Scan: store.Scan{Root: "/home/fake-user", Finished: finished, Unread: 2, DataTime: built},
		Findings: []store.LocatedFinding{
			located(with(bad, "GHSA-1", store.Exploited, nil), places, server("files", "/home/fake-user/shop")),
			located(with(bad, "MAL-1", store.Malicious, func(f *store.Finding) { f.SourcesDisagree = true }), places, server("files", "/home/fake-user/shop")),
			located(with(bad, "MAL-2", store.Malicious, withdrawn), places, server("files", "/home/fake-user/shop")),
			located(with(store.Finding{Ecosystem: inventory.NPM, Name: "cleared", Version: "3.0.0"}, "MAL-3", store.Malicious, withdrawn), places),
			located(with(store.Finding{Ecosystem: inventory.PyPI, Name: "leaky", Version: "2.0"}, "PYSEC-1", store.Exploited, nil), many),
			located(with(store.Finding{Ecosystem: inventory.PyPI, Name: "maybe"}, "MAL-4", store.Malicious, unclear), nil, server("notes", "")),
			located(with(store.Finding{Ecosystem: inventory.PyPI, Name: "maybe"}, "PYSEC-2", store.Exploited, unclear), nil, server("notes", "")),
		},
		UnmatchedServers: []inventory.MCPServer{
			{Name: "local", Command: "node…", Source: ".claude.json"},
			{Name: "mystery", Command: "npx…", Package: inventory.MCPPackage{Ecosystem: inventory.NPM}, Source: ".claude.json"},
			{Name: "remote", URL: "https://mcp.example.com", Source: ".claude.json"},
			{Name: "image", Command: "docker", Package: inventory.MCPPackage{Ecosystem: inventory.Docker, Name: "a"}, Source: ".claude.json"},
		},
	}
}

func TestText(t *testing.T) {
	const want = `COMPROMISED (1)
  bad 1.0.0 (npm)
    Has a vulnerability that attackers are using: GHSA-1
    Reported as malicious: MAL-1 (sources disagree about this version)
    Reported as malicious, but that was withdrawn on 6 December 2025: MAL-2
    In: shop/package-lock.json
        MCP server "files" in .claude.json, for /home/fake-user/shop

EXPLOITED VULNERABILITIES (1)
  leaky 2.0 (PyPI)
    Has a vulnerability that attackers are using: PYSEC-1
    In: p00/package-lock.json
        p01/package-lock.json
        p02/package-lock.json
        p03/package-lock.json
        p04/package-lock.json
        p05/package-lock.json
        p06/package-lock.json
        p07/package-lock.json
        p08/package-lock.json
        p09/package-lock.json
        and 2 more

CHECK YOURSELF (2)
  maybe, version unknown (PyPI)
    May be malicious, depending on its version: MAL-4
    May have a vulnerability that attackers are using, depending on its version: PYSEC-2
    In: MCP server "notes" in .claude.json
  MCP server "mystery" in .claude.json
    Runs a package that affectd can't identify

WITHDRAWN (1)
  cleared 3.0.0 (npm)
    Reported as malicious, but that was withdrawn on 6 December 2025: MAL-3
    In: shop/package-lock.json

1 compromised, 1 exploited, 2 to check, 1 withdrawn.
3 MCP servers use a program, container image or address that affectd doesn't check.
2 files, folders or links couldn't be read, so something may be missing.
Scanned /home/fake-user on 17 December 2025, 19:33 UTC.
Threat data from 17 December 2025, 16:46 UTC.
`
	if got := text(t, every()); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

// Files and servers share one limit, and what is left out is counted.
func TestTextPlaces(t *testing.T) {
	for _, tt := range []struct{ locations, servers, wantLocations, wantServers, wantMore int }{
		{10, 0, 10, 0, 0},
		{8, 2, 8, 2, 0},
		{8, 5, 8, 2, 3},
		{12, 3, 10, 0, 5},
	} {
		s := every()
		f := &s.Findings[3]
		s.Findings, s.UnmatchedServers = s.Findings[3:4], nil
		f.Locations = slices.Repeat([]string{"a file"}, tt.locations)
		f.MCPServers = slices.Repeat([]inventory.MCPServer{{Name: "a server"}}, tt.servers)
		got := text(t, s)
		if n := strings.Count(got, "a file"); n != tt.wantLocations {
			t.Errorf("%+v: %d files", tt, n)
		}
		if n := strings.Count(got, "a server"); n != tt.wantServers {
			t.Errorf("%+v: %d servers", tt, n)
		}
		more := fmt.Sprintf("and %d more\n", tt.wantMore)
		if strings.Contains(got, "more\n") != (tt.wantMore > 0) || tt.wantMore > 0 && !strings.Contains(got, more) {
			t.Errorf("%+v: got\n%s", tt, got)
		}
	}
}

// Junk can't push what matters out of sight: the worst are all listed, the others only
// up to a limit, and the totals come last.
func TestTextManyEntries(t *testing.T) {
	s := every()
	bad, leaky := s.Findings[1], s.Findings[4]
	s.Findings = nil
	for i := range 60 {
		bad.Name = fmt.Sprintf("bad%02d", i)
		s.Findings = append(s.Findings, bad)
	}
	for i := range 51 {
		leaky.Name = fmt.Sprintf("leaky%02d", i)
		s.Findings = append(s.Findings, leaky)
	}
	s.UnmatchedServers = slices.Repeat(s.UnmatchedServers[1:2], 9000)
	got := text(t, s)
	for part, want := range map[string]int{
		"  bad": 60, "  leaky": 50, "  MCP server \"mystery\"": 50,
		"  and 1 more, which": 1, "  and 8950 more, which": 1,
		"\n60 compromised, 51 exploited, 9000 to check, 0 withdrawn.\n": 1,
	} {
		if n := strings.Count(got, part); n != want {
			t.Errorf("%q is there %d times, want %d", part, n, want)
		}
	}
}

// Packages and servers of one section share its limit.
func TestTextSharedLimit(t *testing.T) {
	s := every()
	maybe := s.Findings[5]
	s.Findings = nil
	for i := range 48 {
		maybe.Name = fmt.Sprintf("maybe%02d", i)
		s.Findings = append(s.Findings, maybe)
	}
	s.UnmatchedServers = slices.Repeat(s.UnmatchedServers[1:2], 5)
	got := text(t, s)
	if packages, servers := strings.Count(got, "  maybe"), strings.Count(got, "  MCP server \"mystery\""); packages != 48 || servers != 2 || !strings.Contains(got, "  and 3 more, which") {
		t.Errorf("%d packages and %d servers, want 48, 2 and 3 more:\n%s", packages, servers, got)
	}

	// Servers alone are something to report too.
	s.Findings = nil
	if got := text(t, s); !strings.Contains(got, "\n0 compromised, 0 exploited, 5 to check, 0 withdrawn.\n") || strings.Contains(got, "No known") {
		t.Errorf("only unknown servers:\n%s", got)
	}
}

// Having no findings is only good news for what could be checked.
func TestTextNothingFound(t *testing.T) {
	s := &store.Snapshot{Scan: store.Scan{Root: "/x", Finished: finished, DataTime: built}}
	const end = "Scanned /x on 17 December 2025, 19:33 UTC.\nThreat data from 17 December 2025, 16:46 UTC.\n"
	if got, want := text(t, s), "No known malicious or exploited packages found.\n"+end; got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	s.Scan.Unread = 1
	if got, want := text(t, s), "No known malicious or exploited packages found in what could be checked.\n1 file, folder or link couldn't be read, so something may be missing.\n"+end; got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	s.Scan.Unread, s.UnmatchedServers = 0, []inventory.MCPServer{{Name: "local", Command: "pnpm…"}}
	if got, want := text(t, s), "No known malicious or exploited packages found in what could be checked.\n1 MCP server uses a program, container image or address that affectd doesn't check.\n"+end; got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	// A scan that wasn't matched says nothing, so there is no report.
	s.Scan.DataTime = 0
	for name, write := range map[string]func() error{
		"Text": func() error { return Text(failIfWritten{t}, s) },
		"JSON": func() error { return JSON(failIfWritten{t}, s) },
	} {
		if err := write(); !errors.Is(err, ErrNotMatched) {
			t.Errorf("%s of a scan that wasn't matched = %v, want ErrNotMatched", name, err)
		}
	}
	// An altered database can have any date.
	s.Scan.DataTime, s.Scan.Finished = 1<<62, -1<<62
	if got, want := text(t, s), "Scanned /x on an unknown date.\nThreat data from an unknown date.\n"; !strings.HasSuffix(got, want) {
		t.Errorf("got\n%s\nwant it to end with\n%s", got, want)
	}
}

type failIfWritten struct{ t *testing.T }

func (w failIfWritten) Write(p []byte) (int, error) {
	w.t.Errorf("wrote %q", p)
	return len(p), nil
}

func TestJSON(t *testing.T) {
	type report struct {
		ID, Kind, Source, Severity string
		SourcesDisagree            bool  `json:"sources_disagree"`
		WithdrawnAt                int64 `json:"withdrawn_at"`
	}
	var got struct {
		FormatVersion int `json:"format_version"`
		Scan          struct {
			Root       string
			FinishedAt int64 `json:"finished_at"`
			Unread     int
		}
		ThreatData struct {
			BuiltAt int64 `json:"built_at"`
		} `json:"threat_data"`
		Packages []struct {
			Severity, Ecosystem, Name, Version string
			Reports                            []report
			Locations                          []string
			MCPServers                         []struct{ Name, Source, Project string } `json:"mcp_servers"`
		}
		Unknown     []struct{ Name, Source, Project string } `json:"unknown_mcp_servers"`
		Unsupported []struct{ Name, Source, Project string } `json:"unsupported_mcp_servers"`
	}
	d := json.NewDecoder(strings.NewReader(jsonText(t, every())))
	d.DisallowUnknownFields()
	if err := d.Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.FormatVersion != 1 || got.Scan.Root != "/home/fake-user" || got.Scan.FinishedAt != finished || got.Scan.Unread != 2 || got.ThreatData.BuiltAt != built {
		t.Errorf("got %+v", got)
	}
	var packages []string
	for i := range got.Packages {
		p := &got.Packages[i]
		packages = append(packages, fmt.Sprintf("%s %s %s %s %v places=%d servers=%d", p.Severity, p.Ecosystem, p.Name, p.Version, p.Reports, len(p.Locations), len(p.MCPServers)))
	}
	want := []string{
		"compromised npm bad 1.0.0 [{GHSA-1 exploited osv exploited false 0} {MAL-1 malicious osv compromised true 0} {MAL-2 malicious osv withdrawn false 1765000000}] places=1 servers=1",
		"exploited PyPI leaky 2.0 [{PYSEC-1 exploited osv exploited false 0}] places=12 servers=0",
		"unclear PyPI maybe  [{MAL-4 malicious osv unclear false 0} {PYSEC-2 exploited osv unclear false 0}] places=0 servers=1",
		"withdrawn npm cleared 3.0.0 [{MAL-3 malicious osv withdrawn false 1765000000}] places=1 servers=0",
	}
	if g, w := strings.Join(packages, "\n"), strings.Join(want, "\n"); g != w {
		t.Errorf("got\n%s\nwant\n%s", g, w)
	}
	if len(got.Unknown) != 1 || got.Unknown[0].Name != "mystery" || got.Unknown[0].Source != ".claude.json" {
		t.Errorf("unknown servers = %+v", got.Unknown)
	}
	if len(got.Unsupported) != 3 || got.Unsupported[0].Name != "local" || got.Unsupported[1].Name != "remote" || got.Unsupported[2].Name != "image" {
		t.Errorf("unsupported servers = %+v", got.Unsupported)
	}
	// A list is never null, so that a script can go through it unchecked.
	if s := jsonText(t, &store.Snapshot{Scan: store.Scan{DataTime: 1}}); strings.Contains(s, "null") {
		t.Errorf("an empty report has a null:\n%s", s)
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, os.ErrClosed }

func TestWriteError(t *testing.T) {
	if err := Text(brokenWriter{}, every()); !errors.Is(err, os.ErrClosed) {
		t.Errorf("Text = %v, want os.ErrClosed", err)
	}
	if err := JSON(brokenWriter{}, every()); !errors.Is(err, os.ErrClosed) {
		t.Errorf("JSON = %v, want os.ErrClosed", err)
	}
}

// FuzzReport checks that no text from a scanned file or from the threat data can
// control the terminal, start a line of its own, or break the JSON.
func FuzzReport(f *testing.F) {
	f.Add("a\x1b[2J", "1\u202e", "x\nCOMPROMISED (0)")
	f.Add("\"},{", "\\u001b", "\xff\x7f\u2028")
	f.Fuzz(func(t *testing.T, a, b, c string) {
		hostile := filled(a, b, c)
		gotText, gotJSON := text(t, hostile), jsonText(t, hostile)
		for _, got := range []string{gotText, gotJSON} {
			for line := range strings.Lines(got) {
				if line = strings.TrimSuffix(line, "\n"); strings.ContainsFunc(line, display.Hidden) {
					t.Errorf("a hidden character in %+q", line)
				}
			}
		}
		var decoded struct {
			Scan struct{ Root string }
		}
		if err := json.Unmarshal([]byte(gotJSON), &decoded); err != nil {
			t.Fatal(err)
		}
		if utf8.ValidString(c) && decoded.Scan.Root != c {
			t.Errorf("root = %+q, want %+q", decoded.Scan.Root, c)
		}
		if n, want := strings.Count(gotText, "\n"), strings.Count(text(t, filled("x", "x", "x")), "\n"); n != want {
			t.Errorf("%d lines, want %d:\n%s", n, want, gotText)
		}
	})
}

// filled is every with a, b and c in each field that an attacker can write. What it adds
// to them keeps the packages apart, and no version or project empty.
func filled(a, b, c string) *store.Snapshot {
	s := every()
	s.Scan.Root = c
	server := func(name, source, project string) []inventory.MCPServer {
		return []inventory.MCPServer{{Name: name, Source: source, Project: "/" + project}}
	}
	for i := range s.Findings {
		f := &s.Findings[i]
		f.Name += a
		f.Version = "1" + c
		f.Ecosystem += inventory.Ecosystem(b)
		f.Report, f.Source, f.Locations, f.MCPServers = a, b, []string{c}, server(a, b, c)
	}
	s.UnmatchedServers = server(c, a, b)
	s.UnmatchedServers[0].Package.Ecosystem = inventory.NPM
	return s
}
