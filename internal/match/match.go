// Package match finds the packages in the inventory that the threat data reports:
// those that are installed, and those that MCP servers ask for. It is
// deterministic: the findings that stand depend only on the inventory and the data,
// and nothing else can clear one (decision 0008). Those from before only decide
// which withdrawn ones are kept.
//
// It reads the data file once for each match, and decodes only the reports about
// packages in the inventory (decision 0019).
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
	"github.com/affectd/affectd/internal/store"
)

// Update matches the inventory in s with the data file in dir, and saves the
// findings in s. There is one for each package and each report that says it is
// malicious or has an exploited vulnerability, sorted by package and report. If a
// report was withdrawn, the finding from it is marked, and it goes when the package
// does. One whose report is gone from the data, or no longer lists the version, goes
// at once.
//
// A server whose package isn't known can't be matched. No finding says so, so it
// must be shown as unknown and never as safe.
//
// If Update returns an error, the findings in s are as they were. The error wraps
// [store.ErrNoScan] if nothing was scanned yet, fs.ErrNotExist if there is no data
// file yet, and [data.ErrInvalid] if it is damaged.
func Update(ctx context.Context, s *store.Store, dir string) error {
	return s.UpdateFindings(ctx, func(packages []inventory.Package, servers []inventory.MCPServer, previous []store.Finding) (store.Match, error) {
		return matchAll(ctx, dir, packages, servers, previous)
	})
}

// matchAll is Update without the store. previous are the findings so far.
func matchAll(ctx context.Context, dir string, packages []inventory.Package, servers []inventory.MCPServer, previous []store.Finding) (store.Match, error) {
	installed := installedVersions{}
	for _, p := range packages {
		installed.add(p.Ecosystem, p.Name, p.Version)
	}
	seen := map[inventory.MCPPackage]bool{} // any number of servers can ask for one package
	for i := range servers {
		if p := servers[i].Package; p.Name != "" && !seen[p] {
			seen[p] = true
			installed.add(p.Ecosystem, p.Name, p.Version)
		}
	}
	reports := map[reportKey]*packageReport{}
	header, err := data.ReadWanted(ctx, dir, installed.wanted, func(r *datapb.Record) error {
		ecosystem := inventoryEcosystem(r.GetEcosystem())
		key := reportKey{ecosystem, ecosystem.Normalize(r.GetName()), r.GetId(), kinds[r.GetKind()]}
		if reports[key] == nil {
			reports[key] = &packageReport{}
		}
		reports[key].add(ecosystem, r)
		return nil
	})
	if err != nil {
		return store.Match{}, fmt.Errorf("match: %w", err)
	}
	known := make(map[findingKey]store.Finding, len(previous))
	for _, f := range previous {
		known[findingKey{reportKey{f.Ecosystem, f.Name, f.Report, f.Kind}, f.Version}] = f
	}
	var findings []store.Finding
	for key, r := range reports {
		found, err := r.findings(ctx, key, installed[key.ecosystem][key.name], known)
		if err != nil {
			return store.Match{}, fmt.Errorf("match: %w", err)
		}
		findings = append(findings, found...)
	}
	slices.SortFunc(findings, func(f, g store.Finding) int {
		return cmp.Or(
			cmp.Compare(f.Ecosystem, g.Ecosystem),
			strings.Compare(f.Name, g.Name),
			strings.Compare(f.Version, g.Version),
			strings.Compare(f.Report, g.Report),
			cmp.Compare(f.Kind, g.Kind),
		)
	})
	// A package can be installed, and a server can ask for it too.
	return store.Match{DataTime: header.GetGeneratedAt(), Findings: slices.Compact(findings)}, nil
}

// kinds has every kind of record that internal/data passes on.
var kinds = map[datapb.Kind]store.Kind{
	datapb.Kind_KIND_MALICIOUS:               store.Malicious,
	datapb.Kind_KIND_EXPLOITED_VULNERABILITY: store.Exploited,
}

// installedVersions holds the versions of each package by its name: those that are
// installed, and those that an MCP server asks for and may install when it starts.
type installedVersions map[inventory.Ecosystem]map[string][]installedVersion

type installedVersion struct {
	text   string
	parsed *version // nil until there is a report about the package
}

func (i installedVersions) add(ecosystem inventory.Ecosystem, name, version string) {
	if i[ecosystem] == nil {
		i[ecosystem] = map[string][]installedVersion{}
	}
	i[ecosystem][name] = append(i[ecosystem][name], installedVersion{text: version})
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
	kind      store.Kind
}

// findingKey tells the findings apart.
type findingKey struct {
	reportKey
	version string
}

// packageReport is what the data file says about a package under one ID.
type packageReport struct {
	sources []*source // in the order of the data file
	// withdrawn is when a record of the report was withdrawn, or 0. Others can
	// still stand, because the two registries of editor extensions count as one.
	withdrawn int64
}

type source struct {
	name   string
	listed versionSet
}

func (r *packageReport) add(ecosystem inventory.Ecosystem, rec *datapb.Record) {
	if rec.GetWithdrawn() != 0 {
		r.withdrawn = rec.GetWithdrawn()
		return
	}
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
// lists or may list. For the others it returns the one in known, marked, if the
// report was withdrawn. It parses the versions that aren't yet.
func (r *packageReport) findings(ctx context.Context, key reportKey, installed []installedVersion, known map[findingKey]store.Finding) ([]store.Finding, error) {
	for _, s := range r.sources {
		s.listed.finish()
	}
	var findings []store.Finding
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
			findings = append(findings, store.Finding{
				Kind:            key.kind,
				Ecosystem:       key.ecosystem,
				Name:            key.name,
				Version:         v.text,
				Report:          key.id,
				Source:          by,
				VersionUnclear:  worst == unclear,
				SourcesDisagree: disagree,
			})
		} else if f, ok := known[findingKey{key, v.text}]; ok && r.withdrawn != 0 {
			f.Withdrawn = r.withdrawn
			findings = append(findings, f)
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
