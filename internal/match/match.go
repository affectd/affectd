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
	reports := map[reportKey]*packageReport{}
	_, err := data.ReadWanted(ctx, dir, byName.wanted, func(r *datapb.Record) error {
		if r.GetWithdrawn() != 0 {
			return nil
		}
		ecosystem := inventoryEcosystem(r.GetEcosystem())
		key := reportKey{ecosystem, ecosystem.Normalize(r.GetName()), r.GetId(), r.GetKind()}
		if reports[key] == nil {
			reports[key] = &packageReport{}
		}
		reports[key].add(ecosystem, r)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("match: %w", err)
	}
	var findings []Finding
	for key, r := range reports {
		found, err := r.findings(ctx, key, byName[key.ecosystem][key.name])
		if err != nil {
			return nil, fmt.Errorf("match: %w", err)
		}
		findings = append(findings, found...)
	}
	slices.SortFunc(findings, func(f, g Finding) int {
		return cmp.Or(
			cmp.Compare(f.Ecosystem, g.Ecosystem),
			strings.Compare(f.Name, g.Name),
			strings.Compare(f.Version, g.Version),
			strings.Compare(f.Report, g.Report),
			cmp.Compare(f.Kind, g.Kind),
		)
	})
	return slices.Compact(findings), nil // a package can be installed in several places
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
	e := inventoryEcosystem(string(ecosystem))
	return i[e][e.Normalize(string(name))] != nil
}

// inventoryEcosystem returns the inventory's name for a report's ecosystem. A
// report tells the two registries of editor extensions apart, and an installed
// extension doesn't, so a report about either one counts.
func inventoryEcosystem(reported string) inventory.Ecosystem {
	if reported == "VSCode:https://open-vsx.org" {
		return inventory.VSCode
	}
	return inventory.Ecosystem(reported)
}

// reportKey is what the records of one report have in common. A report with too
// many versions for one record is several.
type reportKey struct {
	ecosystem inventory.Ecosystem
	name, id  string
	kind      datapb.Kind
}

// packageReport is what the data file says about a package under one ID.
type packageReport struct {
	sources []*source // in the order of the data file
}

type source struct {
	name   string
	listed versionSet
}

func (r *packageReport) add(ecosystem inventory.Ecosystem, rec *datapb.Record) {
	for _, a := range rec.GetAffected() {
		i := slices.IndexFunc(r.sources, func(s *source) bool { return s.name == a.GetSource() })
		if i < 0 {
			i = len(r.sources)
			r.sources = append(r.sources, &source{name: a.GetSource()})
		}
		r.sources[i].listed.add(ecosystem, a)
	}
}

// findings returns a finding for each of the installed versions that a source
// lists or may list. It parses those that aren't yet.
func (r *packageReport) findings(ctx context.Context, key reportKey, installed []installedVersion) ([]Finding, error) {
	for _, s := range r.sources {
		s.listed.finish()
	}
	var findings []Finding
	for i := range installed {
		// A lockfile can name tens of thousands of versions.
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		v := &installed[i]
		if v.parsed == nil {
			v.parsed = newVersion(key.ecosystem, v.text)
		}
		if worst, by, disagree := r.judge(v.parsed); worst != unaffected {
			findings = append(findings, Finding{
				Kind:            key.kind,
				Ecosystem:       key.ecosystem,
				Name:            key.name,
				Version:         v.text,
				Report:          key.id,
				Source:          by,
				VersionUnclear:  worst == unclear,
				SourcesDisagree: disagree,
			})
		}
	}
	return findings, nil
}

// judge returns the worst answer about v and the first source that gives it. One
// source is enough: if another doesn't list v, they disagree, which is a note and
// never a reason to drop the finding.
func (r *packageReport) judge(v *version) (worst answer, by string, disagree bool) {
	best := affected
	for _, s := range r.sources {
		a := s.listed.answer(v)
		if a > worst {
			worst, by = a, s.name
		}
		best = min(best, a)
	}
	return worst, by, best == unaffected
}
