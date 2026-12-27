// Package match finds the installed packages that the threat data reports. It is
// deterministic: the same packages and data always give the same findings, and
// nothing but the data can clear one (decision 0008).
//
// It reads the data file once for each match, and decodes only the reports about
// packages that are installed (decision 0019).
//
// Names, versions and report IDs are attacker-written. Strip control and
// invisible characters before display.
package match

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/affectd/affectd/internal/data"
	"github.com/affectd/affectd/internal/data/datapb"
	"github.com/affectd/affectd/internal/inventory"
)

// Finding is an installed version of a package that a report is about.
type Finding struct {
	// Kind tells whether the package is malicious itself, or has a vulnerability
	// that attackers are using.
	Kind datapb.Kind
	// Ecosystem, Name and Version are the installed package's, as in
	// [inventory.Package], so Version is empty if it isn't known.
	Ecosystem inventory.Ecosystem
	Name      string
	Version   string
	// Report is the report's ID, such as MAL-2025-1234 or GHSA-abcd-1234-efgh.
	Report string
	// Source is the first source that lists this version, or that can.
	Source string
	// VersionUnclear means that only some versions are affected, and it can't be
	// told whether the installed one is, because its version or theirs isn't known
	// or can't be read. The user has to check.
	VersionUnclear bool
	// SourcesDisagree means that another source doesn't list this version.
	SourcesDisagree bool
}

// Find returns a finding for each installed package and each report in the data
// file in dir that says it is malicious or has an exploited vulnerability, sorted
// by package and report. A withdrawn report gives none.
//
// If it returns an error, there are no findings, and that says nothing about the
// packages. The error wraps fs.ErrNotExist if there is no data file yet, and
// [data.ErrInvalid] if it is damaged.
func Find(ctx context.Context, dir string, installed []inventory.Package) ([]Finding, error) {
	byName := installedVersions{}
	for _, p := range installed {
		byName.add(p)
	}
	verdicts := map[subject][]verdict{}
	_, err := data.ReadWanted(ctx, dir, byName.wanted, func(r *datapb.Record) error {
		if r.GetWithdrawn() != 0 {
			return nil
		}
		return byName.judge(ctx, r, verdicts)
	})
	if err != nil {
		return nil, fmt.Errorf("match: %w", err)
	}
	var findings []Finding
	for _, s := range slices.SortedFunc(maps.Keys(verdicts), subject.compare) {
		if f, ok := s.finding(verdicts[s]); ok {
			findings = append(findings, f)
		}
	}
	return findings, nil
}

// installedVersions holds the installed versions of each package by its name.
type installedVersions map[inventory.Ecosystem]map[string][]installedVersion

type installedVersion struct {
	text   string
	parsed *version // nil until there is a report about the package
}

func (i installedVersions) add(p inventory.Package) {
	if i[p.Ecosystem] == nil {
		i[p.Ecosystem] = map[string][]installedVersion{}
	}
	i[p.Ecosystem][p.Name] = append(i[p.Ecosystem][p.Name], installedVersion{text: p.Version})
}

// wanted reports whether a version of the package is installed.
func (i installedVersions) wanted(ecosystem, name []byte) bool {
	e := inventory.Ecosystem(ecosystem)
	return i[e][e.Normalize(string(name))] != nil
}

// judge adds to verdicts what r says about each installed version of its package.
func (i installedVersions) judge(ctx context.Context, r *datapb.Record, verdicts map[subject][]verdict) error {
	ecosystem := inventory.Ecosystem(r.GetEcosystem())
	name := ecosystem.Normalize(r.GetName())
	listed := make([]versionSet, len(r.GetAffected()))
	for n, a := range r.GetAffected() {
		listed[n] = newVersionSet(ecosystem, a)
	}
	versions := i[ecosystem][name]
	for n, v := range versions {
		// A lockfile can name tens of thousands of versions.
		if err := ctx.Err(); err != nil {
			return err
		}
		if v.parsed == nil {
			v.parsed = newVersion(ecosystem, v.text)
			versions[n] = v // for the next report
		}
		s := subject{ecosystem, name, v.text, r.GetId(), r.GetKind()}
		for n, a := range r.GetAffected() {
			verdicts[s] = addVerdict(verdicts[s], a.GetSource(), listed[n].answer(v.parsed))
		}
	}
	return nil
}

// subject is what a finding is about: an installed version and a report.
type subject struct {
	ecosystem             inventory.Ecosystem
	name, version, report string
	kind                  datapb.Kind
}

func (s subject) compare(t subject) int {
	return cmp.Or(
		cmp.Compare(s.ecosystem, t.ecosystem),
		strings.Compare(s.name, t.name),
		strings.Compare(s.version, t.version),
		strings.Compare(s.report, t.report),
		cmp.Compare(s.kind, t.kind),
	)
}

// verdict is what one source in a report says about one version.
type verdict struct {
	source string
	answer answer
}

// addVerdict adds what one part of a report says. A report with too many versions
// for one record is several with the same ID, so a source that has a verdict
// already may list the version only in this part.
func addVerdict(all []verdict, source string, a answer) []verdict {
	for i := range all {
		if all[i].source == source {
			all[i].answer = max(all[i].answer, a)
			return all
		}
	}
	return append(all, verdict{source, a})
}

// finding returns the finding that the verdicts give, if any. One source is
// enough: if others say something else, the finding has a note, and is never
// dropped.
func (s subject) finding(verdicts []verdict) (Finding, bool) {
	byAnswer := func(a, b verdict) int { return cmp.Compare(a.answer, b.answer) }
	worst := slices.MaxFunc(verdicts, byAnswer) // the first of several
	if worst.answer == unaffected {
		return Finding{}, false
	}
	return Finding{
		Kind:            s.kind,
		Ecosystem:       s.ecosystem,
		Name:            s.name,
		Version:         s.version,
		Report:          s.report,
		Source:          worst.source,
		VersionUnclear:  worst.answer == unclear,
		SourcesDisagree: slices.MinFunc(verdicts, byAnswer).answer == unaffected,
	}, true
}
