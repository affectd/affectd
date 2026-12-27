package build

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/affectd/affectd/internal/data"
	"github.com/affectd/affectd/internal/data/datapb"
	"github.com/affectd/affectd/internal/data/datatest"
)

func rangeOf(events ...*datapb.Event) *datapb.Range {
	return &datapb.Range{Type: datapb.RangeType_RANGE_TYPE_SEMVER, Events: events}
}

func from(v string) *datapb.Event {
	return &datapb.Event{Event: &datapb.Event_Introduced{Introduced: v}}
}

func fixedIn(v string) *datapb.Event {
	return &datapb.Event{Event: &datapb.Event_Fixed{Fixed: v}}
}

func lastIn(v string) *datapb.Event {
	return &datapb.Event{Event: &datapb.Event_LastAffected{LastAffected: v}}
}

// rec returns a malicious npm record of the package evil with one source.
func rec(id string, ranges []*datapb.Range, versions ...string) *datapb.Record {
	r := datatest.Record("npm", "evil")
	r.Id = id
	r.Affected = []*datapb.Affected{{Source: "openssf", Ranges: ranges, Versions: versions}}
	return r
}

func withdrawn(id string) *datapb.Record {
	r := rec(id, nil)
	r.Affected, r.Withdrawn = nil, 1
	return r
}

func named(r *datapb.Record, ecosystem, name string) *datapb.Record {
	r.Ecosystem, r.Name = ecosystem, name
	return r
}

func alias(r *datapb.Record, alias string) *datapb.Record {
	r.Aliases = []string{alias}
	return r
}

const openVSX = "VSCode:https://open-vsx.org"

// What counts as a lost report, and as what.
func TestCompare(t *testing.T) {
	every := []*datapb.Range{rangeOf(from("0"))}
	oneToTwo := []*datapb.Range{rangeOf(from("1.0.0"), fixedIn("2.0.0"))}
	lost := func(id string, change Change) []Loss {
		return []Loss{{Group: "npm malicious packages", ID: id, Change: change, Packages: 1}}
	}
	tests := []struct {
		name      string
		prev, now []*datapb.Record
		want      []Loss
	}{
		{"the same", []*datapb.Record{rec("MAL-1", oneToTwo, "3.0.0")}, []*datapb.Record{rec("MAL-1", oneToTwo, "3.0.0")}, nil},
		{"another order", []*datapb.Record{rec("MAL-1", nil, "1.0.0", "2.0.0")}, []*datapb.Record{rec("MAL-1", nil, "2.0.0", "1.0.0")}, nil},
		{"more versions", []*datapb.Record{rec("MAL-1", nil, "1.0.0")}, []*datapb.Record{rec("MAL-1", nil, "1.0.0", "2.0.0")}, nil},
		{"every version now", []*datapb.Record{rec("MAL-1", oneToTwo, "3.0.0")}, []*datapb.Record{rec("MAL-1", every)}, nil},
		{"no longer every version", []*datapb.Record{rec("MAL-1", every)}, []*datapb.Record{rec("MAL-1", nil, "1.0.0")}, lost("MAL-1", Narrowed)},
		{"every version, but up to a fix", []*datapb.Record{rec("MAL-1", every)}, []*datapb.Record{rec("MAL-1", []*datapb.Range{rangeOf(from("0"), fixedIn("0.0.1"))})}, lost("MAL-1", Narrowed)},
		{"one version less", []*datapb.Record{rec("MAL-1", nil, "1.0.0", "2.0.0")}, []*datapb.Record{rec("MAL-1", nil, "1.0.0")}, lost("MAL-1", Narrowed)},
		{"a list instead of a range", []*datapb.Record{rec("MAL-1", oneToTwo)}, []*datapb.Record{rec("MAL-1", nil, "1.0.0")}, lost("MAL-1", Narrowed)},
		{"a range that ends elsewhere", []*datapb.Record{rec("MAL-1", oneToTwo)}, []*datapb.Record{rec("MAL-1", []*datapb.Range{rangeOf(from("1.0.0"), fixedIn("1.0.1"))})}, lost("MAL-1", Narrowed)},
		{"the last affected version is now the fixed one", []*datapb.Record{rec("MAL-1", []*datapb.Range{rangeOf(from("1"), lastIn("2"))})}, []*datapb.Record{rec("MAL-1", []*datapb.Range{rangeOf(from("1"), fixedIn("2"))})}, lost("MAL-1", Narrowed)},
		{"gone", []*datapb.Record{rec("MAL-1", every)}, nil, lost("MAL-1", Gone)},
		{"withdrawn", []*datapb.Record{rec("MAL-1", every)}, []*datapb.Record{withdrawn("MAL-1")}, lost("MAL-1", Withdrawn)},
		{"gone, and another report of it is withdrawn", []*datapb.Record{rec("MAL-1", every)}, []*datapb.Record{withdrawn("MAL-2")}, lost("MAL-1", Gone)},
		{"already withdrawn", []*datapb.Record{withdrawn("MAL-1")}, nil, nil},
		{"gone, and another report covers less", []*datapb.Record{rec("MAL-1", every)}, []*datapb.Record{rec("MAL-2", nil, "9.9.9")}, lost("MAL-1", Gone)},
		{"another ID for the same report", []*datapb.Record{rec("GHSA-1", every)}, []*datapb.Record{alias(rec("PYSEC-1", nil, "1.0.0"), "GHSA-1")}, lost("GHSA-1", Narrowed)},
		{"another report covers it", []*datapb.Record{rec("MAL-1", nil, "1.0.0")}, []*datapb.Record{withdrawn("MAL-1"), rec("MAL-2", every)}, nil},
		{"two reports cover it together", []*datapb.Record{rec("MAL-1", nil, "1.0.0", "2.0.0")}, []*datapb.Record{rec("MAL-1", nil, "1.0.0"), rec("MAL-2", nil, "2.0.0")}, nil},
		// The builder splits a report with too many versions for one record.
		{"split in other places", []*datapb.Record{rec("MAL-1", nil, "1", "2"), rec("MAL-1", nil, "3")}, []*datapb.Record{rec("MAL-1", nil, "1"), rec("MAL-1", nil, "2", "3")}, nil},
		{"a part is gone", []*datapb.Record{rec("MAL-1", nil, "1"), rec("MAL-1", nil, "2")}, []*datapb.Record{rec("MAL-1", nil, "1")}, lost("MAL-1", Narrowed)},
		{
			"one package of a report is gone and one covers less",
			[]*datapb.Record{named(rec("MAL-1", every), "npm", "a"), named(rec("MAL-1", every), "npm", "b")},
			[]*datapb.Record{named(rec("MAL-1", nil, "1.0.0"), "npm", "b")},
			[]Loss{{Group: "npm malicious packages", ID: "MAL-1", Change: Gone, Packages: 2}},
		},
		{"PyPI's name is spelled in another way", []*datapb.Record{named(rec("MAL-1", every), "PyPI", "Evil.Py")}, []*datapb.Record{named(rec("MAL-1", every), "PyPI", "evil-py")}, nil},
		{"Open VSX ignores case", []*datapb.Record{named(rec("MAL-1", every), openVSX, "Evil.Ext")}, []*datapb.Record{named(rec("MAL-1", every), openVSX, "evil.ext")}, nil},
		{"npm's names are exact", []*datapb.Record{named(rec("MAL-1", every), "npm", "Evil")}, []*datapb.Record{rec("MAL-1", every)}, lost("MAL-1", Gone)},
		{
			"the worst first",
			[]*datapb.Record{named(rec("MAL-1", every), "npm", "a"), named(rec("MAL-2", every), "npm", "b"), named(rec("MAL-3", every), "npm", "c")},
			[]*datapb.Record{named(rec("MAL-1", nil, "1"), "npm", "a"), named(withdrawn("MAL-2"), "npm", "b")},
			slices.Concat(lost("MAL-3", Gone), lost("MAL-2", Withdrawn), lost("MAL-1", Narrowed)),
		},
	}
	for _, tt := range tests {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, data.FileName), datatest.File(t, testNow.Unix()-1, tt.prev...), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := compare(t.Context(), dir, testNow, tt.now, false)
		if err != nil || !slices.Equal(got, tt.want) {
			t.Errorf("%s: %+v, %v; want %+v", tt.name, got, err, tt.want)
		}
	}
}

// Moving packages into one report loses nothing, so withdrawing that one must
// count for all of them.
func TestCompareCountsPackages(t *testing.T) {
	const packages = 11
	every := []*datapb.Range{rangeOf(from("0"))}
	var own, moved, gone []*datapb.Record
	for i := range packages {
		name, id := fmt.Sprintf("evil-%d", i), fmt.Sprintf("MAL-%d", i)
		own = append(own, named(rec(id, every), "npm", name))
		moved = append(moved, named(rec("MAL-X", every), "npm", name), named(withdrawn(id), "npm", name))
		gone = append(gone, named(withdrawn("MAL-X"), "npm", name))
	}
	step := func(prev, now []*datapb.Record, allowDrop bool) ([]Loss, error) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, data.FileName), datatest.File(t, testNow.Unix()-1, prev...), 0o600); err != nil {
			t.Fatal(err)
		}
		return compare(t.Context(), dir, testNow, now, allowDrop)
	}
	if lost, err := step(own, moved, false); err != nil || len(lost) != 0 {
		t.Errorf("moving them: %+v, %v; want no loss", lost, err)
	}
	if _, err := step(moved, gone, false); err == nil || !strings.Contains(err.Error(), "11 of 11 npm malicious packages") {
		t.Errorf("withdrawing them: %v; want a refusal for 11 packages", err)
	}
	want := []Loss{{Group: "npm malicious packages", ID: "MAL-X", Change: Withdrawn, Packages: packages}}
	if lost, err := step(moved, gone, true); err != nil || !slices.Equal(lost, want) {
		t.Errorf("with the drop allowed: %+v, %v; want %+v", lost, err, want)
	}
}

// The build returns what it lost, so that it can be looked at.
func TestBuildReturnsLosses(t *testing.T) {
	prev := []*datapb.Record{datatest.Record("npm", "evil"), datatest.Record("npm", "other")}
	prev[0].Id = "MAL-2026-1" // as in newUpstream, which lists only version 1.0.0
	u := newUpstream()
	u.previous = datatest.File(t, testNow.Add(-time.Hour).Unix(), prev...)
	file, lost, err := u.serve(t).build(t.Context(), t.TempDir(), Options{})
	want := []Loss{
		{Group: "npm malicious packages", ID: "MAL-2026-other", Change: Gone, Packages: 1},
		{Group: "npm malicious packages", ID: "MAL-2026-1", Change: Narrowed, Packages: 1},
	}
	if err != nil || file == nil || !slices.Equal(lost, want) {
		t.Errorf("lost %+v, %v; want %+v and a file", lost, err, want)
	}
}

func TestLossReport(t *testing.T) {
	got := LossReport([]Loss{
		{Group: "npm malicious packages", ID: "MAL-3", Change: Gone, Packages: 1},
		{Group: "npm malicious packages", ID: "MAL-1", Change: Narrowed, Packages: 40},
		{Group: "PyPI malicious packages", ID: "MAL-2", Change: Narrowed, Packages: 1},
	})
	want := `The latest build reports less than the one before it. Check that each change is a real correction and not someone hiding a malicious package. A version range that was only rewritten is listed too, even if it covers more now.

## No longer reported, but not withdrawn

- [MAL-3](https://osv.dev/vulnerability/MAL-3) (npm malicious packages)

## Covers fewer versions

- [MAL-1](https://osv.dev/vulnerability/MAL-1) (npm malicious packages, 40 packages)
- [MAL-2](https://osv.dev/vulnerability/MAL-2) (PyPI malicious packages)
`
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

// GitHub refuses an issue of more than 65,536 characters.
func TestLossReportFitsInAnIssue(t *testing.T) {
	var lost []Loss
	for i := range 5000 {
		lost = append(lost, Loss{Group: "VSCode:https://open-vsx.org exploited vulnerabilities", ID: fmt.Sprintf("PYSEC-%0100d", i), Change: Gone, Packages: 100_000})
	}
	got := LossReport(lost)
	if len(got) > 65_536 || !strings.Contains(got, "4850 more are in the build's log") {
		t.Errorf("%d characters, ending in %q", len(got), got[max(0, len(got)-100):])
	}
}
