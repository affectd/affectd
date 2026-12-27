package data

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/affectd/affectd/internal/data/datapb"
	"github.com/affectd/affectd/internal/data/datatest"
)

func TestFit(t *testing.T) {
	introduced := func(v string) *datapb.Range {
		return &datapb.Range{Type: datapb.RangeType_RANGE_TYPE_SEMVER, Events: []*datapb.Event{{Event: &datapb.Event_Introduced{Introduced: v}}}}
	}
	long := strings.Repeat("1", maxVersionLen+1)
	manyEvents := introduced("0")
	for range maxEvents {
		manyEvents.Events = append(manyEvents.Events, manyEvents.Events[0])
	}
	tests := []struct {
		name        string
		change      func(*datapb.Record)
		want        func(*datapb.Record) // nil if nothing can be published
		wantDropped int
	}{
		{name: "within the limits", change: func(*datapb.Record) {}, want: func(*datapb.Record) {}},
		{
			name:   "summary cut between characters",
			change: func(r *datapb.Record) { r.Summary = "a" + strings.Repeat("é", 300) },
			want:   func(r *datapb.Record) { r.Summary = "a" + strings.Repeat("é", 255) },
		},
		{
			name:        "a version that is too long doesn't hide the others",
			change:      func(r *datapb.Record) { r.Affected[0].Versions = []string{"1.0.0", long, "1.0.1"} },
			want:        func(r *datapb.Record) { r.Affected[0].Versions = []string{"1.0.0", "1.0.1"} },
			wantDropped: 1,
		},
		{
			name: "ranges that can't be read don't hide the others",
			change: func(r *datapb.Record) {
				r.Affected[0].Ranges = []*datapb.Range{introduced(long), {Type: 99, Events: introduced("1").Events}, introduced("1"),
					{Type: datapb.RangeType_RANGE_TYPE_SEMVER}, {Type: datapb.RangeType_RANGE_TYPE_SEMVER, Events: []*datapb.Event{{}}}, manyEvents}
			},
			want:        func(r *datapb.Record) { r.Affected[0].Ranges = []*datapb.Range{introduced("1")} },
			wantDropped: 5,
		},
		{name: "a tombstone", change: func(r *datapb.Record) { r.Affected, r.Withdrawn = nil, 1 }, want: func(r *datapb.Record) { r.Affected, r.Withdrawn = nil, 1 }},
		{name: "name over the length", change: func(r *datapb.Record) { r.Name = strings.Repeat("n", maxNameLen+1) }},
		{
			name:        "nothing that can be read",
			change:      func(r *datapb.Record) { r.Affected[0].Ranges, r.Affected[0].Versions = nil, []string{long} },
			wantDropped: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := datatest.Record("npm", "x")
			tt.change(r)
			got, dropped, err := Fit(r)
			if dropped != tt.wantDropped {
				t.Errorf("dropped = %d, want %d", dropped, tt.wantDropped)
			}
			if tt.want == nil {
				if err == nil || got != nil {
					t.Errorf("Fit = %v, %v; want an error", got, err)
				}
				return
			}
			checkFitted(t, got, err)
			want := datatest.Record("npm", "x")
			tt.want(want)
			if len(got) != 1 || !proto.Equal(got[0], want) {
				t.Errorf("got %v\nwant %v", got, want)
			}
		})
	}
}

// checkFitted checks that Fit succeeded and that devices accept its records.
func checkFitted(t *testing.T, recs []*datapb.Record, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Encode(t.Context(), time.Unix(1, 0), nil, recs); err != nil {
		t.Errorf("devices refuse it: %v", err)
	}
}

// fullRecord returns a record with every field at its limit except the versions
// and ranges, of which it has the given numbers. Each version is length bytes.
func fullRecord(versions, ranges, length int) *datapb.Record {
	a := &datapb.Affected{Source: strings.Repeat("s", maxSourceLen)}
	for i := range versions {
		a.Versions = append(a.Versions, fmt.Sprintf("%0*d", length, i))
	}
	for i := range ranges {
		a.Ranges = append(a.Ranges, &datapb.Range{
			Type:   datapb.RangeType_RANGE_TYPE_SEMVER,
			Events: []*datapb.Event{{Event: &datapb.Event_Introduced{Introduced: fmt.Sprintf("%0*d", length, i)}}},
		})
	}
	r := &datapb.Record{
		Id: strings.Repeat("i", maxIDLen), Kind: datapb.Kind_KIND_MALICIOUS, Ecosystem: strings.Repeat("e", maxEcosystemLen),
		Name: strings.Repeat("n", maxNameLen), Summary: strings.Repeat("s", maxSummaryLen), Published: math.MaxInt64,
		Affected: []*datapb.Affected{a},
	}
	for i := range maxAliases {
		r.Aliases = append(r.Aliases, fmt.Sprintf("%0*d", maxIDLen, i))
	}
	return r
}

// A list that is too long for one record is split, and nothing is lost even when
// every other field is at its limit.
func TestFitSplits(t *testing.T) {
	tests := []struct {
		name             string
		versions, ranges int
		length           int // of each version
	}{
		{"by size", 2000, 0, maxVersionLen},
		{"by count", 2*maxVersions + 1, 0, 5},
		{"by number of ranges", 1, 2*maxRanges + 1, 5},
		{"by size of ranges", 1, 2000, maxVersionLen},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := fullRecord(tt.versions, tt.ranges, tt.length)
			want := proto.CloneOf(r.Affected[0])
			recs, dropped, err := Fit(r)
			checkFitted(t, recs, err)
			if dropped != 0 || len(recs) < 2 {
				t.Fatalf("Fit = %d records, %d dropped; want several records and nothing dropped", len(recs), dropped)
			}
			got := &datapb.Affected{Source: want.Source}
			for _, rec := range recs {
				got.Versions = append(got.Versions, rec.GetAffected()[0].GetVersions()...)
				got.Ranges = append(got.Ranges, rec.GetAffected()[0].GetRanges()...)
				if rec.GetId() != r.GetId() || rec.GetName() != r.GetName() || len(rec.GetAliases()) != maxAliases {
					t.Error("a part lacks the report's other fields")
				}
			}
			if !proto.Equal(got, want) {
				t.Error("the parts don't add up to the whole")
			}
		})
	}
}

func TestAliases(t *testing.T) {
	long := strings.Repeat("a", maxIDLen+1)
	if got, want := Aliases("GHSA-1", []string{"CVE-2", "GHSA-1", long, "CVE-1", "CVE-2"}), []string{"CVE-1", "CVE-2"}; !slices.Equal(got, want) {
		t.Errorf("Aliases = %v, want %v", got, want)
	}
	var many []string
	for i := range maxAliases + 1 {
		many = append(many, fmt.Sprintf("CVE-%04d", i))
	}
	if got := Aliases("GHSA-1", many); !slices.Equal(got, many[:maxAliases]) {
		t.Errorf("Aliases = %d aliases, want the first %d", len(got), maxAliases)
	}
}

func TestJoin(t *testing.T) {
	of := func(versions int) *datapb.Record {
		r := datatest.Record("npm", "x")
		r.Affected[0].Versions = slices.Repeat([]string{strings.Repeat("1", 98)}, versions) // 100 bytes each
		return r
	}
	r := of(300)
	if n := Join(r, []*datapb.Record{of(200), of(200), of(1)}); n != 1 || len(r.Affected) != 2 {
		t.Errorf("Join added %d, giving %d affected entries; want 1 and 2", n, len(r.Affected))
	}
	if err := checkRecord(r); err != nil || proto.Size(r) > maxMessage {
		t.Errorf("the joined record is %d bytes, %v", proto.Size(r), err)
	}
	r = of(1)
	if n := Join(r, slices.Repeat([]*datapb.Record{of(1)}, maxAffected)); n != maxAffected-1 {
		t.Errorf("Join added %d, want %d", n, maxAffected-1)
	}
}

func TestEncodeRefusesWhatDevicesRefuse(t *testing.T) {
	bad := datatest.Record("npm", strings.Repeat("n", maxNameLen+1))
	file, err := Encode(t.Context(), time.Unix(1, 0), nil, []*datapb.Record{datatest.Record("npm", "ok"), bad})
	if err == nil || file != nil {
		t.Errorf("Encode = %d bytes, %v; want an error and no file", len(file), err)
	}
}
