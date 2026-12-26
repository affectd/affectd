package build

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/osv-scalibr/extractor/filesystem/language/python/pypipurl"

	"github.com/affectd/affectd/internal/data"
	"github.com/affectd/affectd/internal/data/datapb"
)

// maxReportSize bounds one report. The largest was 1.1 MB in December 2026.
const maxReportSize = 16 << 20

// kevSource names CISA's Known Exploited Vulnerabilities catalogue in a file.
const kevSource = "cisa-kev"

// errLeftOut means that a report can't be used. Its text never quotes the report.
var errLeftOut = errors.New("the report was left out")

// reportFile is the name of a report's file: its ID, which starts with the
// database that it comes from. Only databases that NOTICE lists are used, and
// only malicious-package and advisory reports are, so the other databases that
// OSV collects are skipped.
var reportFile = regexp.MustCompile(`^((?:MAL|GHSA|PYSEC)-[0-9A-Za-z-]{1,100})\.json$`)

// sourceNames gives the name of each database in Affected.source.
var sourceNames = map[string]string{"MAL": "openssf", "GHSA": "ghsa", "PYSEC": "pypa"}

// reportID returns the ID of the report in a file, and whether affectd uses the
// database it comes from.
func reportID(file string) (string, bool) {
	m := reportFile.FindStringSubmatch(file)
	if m == nil {
		return "", false
	}
	return m[1], true
}

func database(id string) string {
	name, _, _ := strings.Cut(id, "-")
	return name
}

// report is the part of an OSV report that affectd uses. The format is described
// at https://ossf.github.io/osv-schema/.
type report struct {
	ID        string     `json:"id"`
	Aliases   []string   `json:"aliases"`
	Summary   string     `json:"summary"`
	Published *time.Time `json:"published"`
	Withdrawn *time.Time `json:"withdrawn"`
	Affected  []affected `json:"affected"`
}

type affected struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Ranges []struct {
		Type   string  `json:"type"`
		Events []event `json:"events"`
	} `json:"ranges"`
	Versions []string `json:"versions"`
}

type event struct {
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed"`
	LastAffected string `json:"last_affected"`
	Limit        string `json:"limit"`
}

// vulnerability is one exploited CVE in one package. Several databases can
// report it, and they can spell a PyPI name differently, so name is normalised.
type vulnerability struct {
	cve, ecosystem, name string
}

// collector turns reports into records.
type collector struct {
	kev       map[string]time.Time // when CISA listed each exploited CVE
	recs      []*datapb.Record
	exploited map[vulnerability][]*datapb.Record // the records of each report
	malicious int                                // malicious packages so far that aren't withdrawn
	leftOut   int
}

func newCollector(kev map[string]time.Time) *collector {
	return &collector{kev: kev, exploited: map[vulnerability][]*datapb.Record{}}
}

// logLeftOut records that something in the report with the given ID isn't in the
// file. err must not quote the report.
func (c *collector) logLeftOut(id string, err error) {
	c.leftOut++
	slog.Warn("left out part of a report", slog.String("id", id), slog.Any("err", err))
}

// add adds the report with the given ID, if it is about a malicious package or
// an exploited vulnerability in ecosystem.
func (c *collector) add(ecosystem ecosystem, id string, content []byte) error {
	var rep report
	if err := json.Unmarshal(content, &rep); err != nil {
		return fmt.Errorf("%w: it isn't a valid OSV report", errLeftOut) // err can quote the report
	}
	if rep.ID != id {
		return fmt.Errorf("%w: its ID isn't the file's name", errLeftOut)
	}
	if rep.Withdrawn != nil && rep.Withdrawn.Unix() == 0 {
		return fmt.Errorf("%w: its withdrawal time would mean that it isn't withdrawn", errLeftOut)
	}
	malicious := database(id) == "MAL"
	cve := c.exploitedCVE(&rep)
	if !malicious && cve == "" {
		return nil
	}
	rep.Aliases = data.Aliases(id, rep.Aliases)
	recs := rep.records(ecosystem)
	if len(recs) == 0 {
		return fmt.Errorf("%w: it names no package in an ecosystem that affectd covers", errLeftOut)
	}
	for _, r := range recs {
		if rep.Withdrawn == nil && len(r.Affected) == 0 {
			c.logLeftOut(id, errors.New("a package has no affected versions"))
			continue
		}
		if malicious {
			r.Kind = datapb.Kind_KIND_MALICIOUS
			c.addMalicious(r)
		} else {
			r.Kind = datapb.Kind_KIND_EXPLOITED_VULNERABILITY
			c.addExploited(ecosystem, cve, r)
		}
	}
	return nil
}

func (c *collector) addMalicious(r *datapb.Record) {
	fitted := c.fit(r)
	c.recs = append(c.recs, fitted...)
	if len(fitted) > 0 && r.GetWithdrawn() == 0 {
		c.malicious++
	}
}

func (c *collector) addExploited(ecosystem ecosystem, cve string, r *datapb.Record) {
	r.Exploited = []*datapb.Exploitation{{Source: kevSource, ReportedAt: c.kev[cve].Unix()}}
	v := vulnerability{cve: cve, ecosystem: r.GetEcosystem(), name: r.GetName()}
	if ecosystem.file == "PyPI" {
		v.name = pypipurl.MakePackageURL(r.GetName(), "").Name // the rule internal/inventory uses
	}
	if fitted := c.fit(r); len(fitted) > 0 {
		c.exploited[v] = append(c.exploited[v], fitted...)
	}
}

// fit returns the records to publish for r, and logs what devices can't read.
func (c *collector) fit(r *datapb.Record) []*datapb.Record {
	fitted, dropped, err := data.Fit(r)
	if err != nil {
		c.logLeftOut(r.GetId(), err)
	} else if dropped > 0 {
		c.logLeftOut(r.GetId(), fmt.Errorf("%d versions or ranges that devices can't read", dropped))
	}
	return fitted
}

// exploitedCVE returns the first of the report's CVEs that CISA lists, or "".
func (c *collector) exploitedCVE(rep *report) string {
	first := ""
	for _, a := range rep.Aliases {
		if _, ok := c.kev[a]; ok && (first == "" || a < first) {
			first = a
		}
	}
	return first
}

// records returns every record in the order that decision 0015 sets.
func (c *collector) records() []*datapb.Record {
	recs := slices.Clone(c.recs)
	for _, reports := range c.exploited {
		recs = append(recs, merge(reports)...)
	}
	// Stable, because the parts of one report have the same key.
	slices.SortStableFunc(recs, func(a, b *datapb.Record) int {
		return cmp.Or(cmp.Compare(a.GetEcosystem(), b.GetEcosystem()),
			cmp.Compare(a.GetName(), b.GetName()), cmp.Compare(a.GetId(), b.GetId()))
	})
	return recs
}

// records returns a record, without its kind, for each package in ecosystem that
// the report affects. One without affected versions has no Affected.
func (rep *report) records(ecosystem ecosystem) []*datapb.Record {
	var recs []*datapb.Record
	byPackage := map[[2]string]*datapb.Record{}
	for i := range rep.Affected {
		a := &rep.Affected[i]
		if !slices.Contains(ecosystem.names, a.Package.Ecosystem) {
			continue
		}
		key := [2]string{a.Package.Ecosystem, a.Package.Name}
		r := byPackage[key]
		if r == nil {
			r = rep.record(a.Package.Ecosystem, a.Package.Name)
			byPackage[key] = r
			recs = append(recs, r)
		}
		if rep.Withdrawn == nil { // a tombstone has no affected versions
			a.addTo(r, sourceNames[database(rep.ID)])
		}
	}
	return recs
}

// record returns a record for one package with everything but the versions.
func (rep *report) record(ecosystem, name string) *datapb.Record {
	r := &datapb.Record{
		Id:        rep.ID,
		Aliases:   rep.Aliases,
		Ecosystem: ecosystem,
		Name:      name,
		Summary:   rep.Summary,
	}
	if rep.Published != nil {
		r.Published = rep.Published.Unix()
	}
	if rep.Withdrawn != nil {
		r.Withdrawn = rep.Withdrawn.Unix()
	}
	return r
}

// addTo adds a's versions to r. The first Affected decides, so a package that the
// report lists several times still gets only one.
func (a *affected) addTo(r *datapb.Record, source string) {
	dst := &datapb.Affected{Source: source}
	if len(r.Affected) > 0 {
		dst = r.Affected[0]
	}
	for _, rng := range a.Ranges {
		if rng.Type == "GIT" {
			continue // an installed package has a version, not a commit
		}
		// A type that this release doesn't know stays unspecified, which data.Fit
		// drops and counts.
		out := &datapb.Range{}
		switch rng.Type {
		case "SEMVER":
			out.Type = datapb.RangeType_RANGE_TYPE_SEMVER
		case "ECOSYSTEM":
			out.Type = datapb.RangeType_RANGE_TYPE_ECOSYSTEM
		}
		for _, e := range rng.Events {
			out.Events = append(out.Events, e.proto())
		}
		dst.Ranges = append(dst.Ranges, out)
	}
	dst.Versions = append(dst.Versions, a.Versions...)
	// OSV also lists each version that a range covers, which adds nothing when a
	// range covers them all.
	if slices.ContainsFunc(dst.Ranges, everyVersion) {
		dst.Versions = nil
	}
	if len(dst.Ranges) > 0 || len(dst.Versions) > 0 {
		r.Affected = []*datapb.Affected{dst}
	}
}

func everyVersion(r *datapb.Range) bool {
	return len(r.GetEvents()) == 1 && r.GetEvents()[0].GetIntroduced() == "0"
}

func (e event) proto() *datapb.Event {
	switch {
	case e.Introduced != "":
		return &datapb.Event{Event: &datapb.Event_Introduced{Introduced: e.Introduced}}
	case e.Fixed != "":
		return &datapb.Event{Event: &datapb.Event_Fixed{Fixed: e.Fixed}}
	case e.LastAffected != "":
		return &datapb.Event{Event: &datapb.Event_LastAffected{LastAffected: e.LastAffected}}
	case e.Limit != "":
		return &datapb.Event{Event: &datapb.Event_Limit{Limit: e.Limit}}
	}
	return &datapb.Event{} // data.Fit drops a range with no version in an event
}

// merge returns one record for one vulnerability from the records of the reports
// about it. The order of the affected versions follows decision 0005 and
// .claude/rules/matching.md. The vulnerability is withdrawn only if every report
// is, because databases also withdraw duplicates (decision 0018).
//
// Whatever doesn't fit in one message stays a record of its own: telling a user
// twice is better than not telling them.
func merge(reports []*datapb.Record) []*datapb.Record {
	if live := slices.DeleteFunc(slices.Clone(reports), func(r *datapb.Record) bool { return r.GetWithdrawn() != 0 }); len(live) > 0 {
		reports = live
	}
	slices.SortStableFunc(reports, func(a, b *datapb.Record) int {
		return cmp.Or(cmp.Compare(authority(a), authority(b)), cmp.Compare(a.GetId(), b.GetId()))
	})
	first, others := reports[0], reports[1:]
	var aliases []string
	for _, r := range reports {
		aliases = append(append(aliases, r.GetId()), r.GetAliases()...)
		first.Summary = cmp.Or(first.GetSummary(), r.GetSummary()) // PyPA's reports often have none
	}
	first.Aliases = data.Aliases(first.GetId(), aliases)
	joined := data.Join(first, others)
	return append([]*datapb.Record{first}, others[joined:]...)
}

// authority orders reports of one vulnerability, lowest first: PyPI's own
// database before GitHub's, which is npm's own, and then versions that end
// before versions that don't.
func authority(r *datapb.Record) int {
	rank := 0
	if database(r.GetId()) != "PYSEC" {
		rank = 2
	}
	if len(r.GetAffected()) > 0 && slices.ContainsFunc(r.GetAffected()[0].GetRanges(), openEnded) {
		rank++
	}
	return rank
}

// openEnded reports whether a range has a start with no end.
func openEnded(r *datapb.Range) bool {
	starts := 0
	for _, e := range r.GetEvents() {
		if e.GetIntroduced() != "" {
			starts++
		} else {
			starts--
		}
	}
	return starts > 0
}
