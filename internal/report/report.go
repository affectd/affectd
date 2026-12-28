// Package report writes what affectd found, as text for people and as JSON for
// scripts. Both have the same content, except that the text leaves out hidden
// characters and long lists of places. docs/scan-json.md describes the JSON.
package report

import (
	"errors"
	"slices"

	"github.com/affectd/affectd/internal/inventory"
	"github.com/affectd/affectd/internal/store"
)

// ErrNotMatched means that the scan wasn't matched with threat data yet. The
// findings are then not about it, and having none would look like good news.
var ErrNotMatched = errors.New("the scan wasn't checked against threat data yet")

// severity says how bad something is, and is the name of it in the JSON.
type severity string

const (
	compromised severity = "compromised" // reported as malicious
	exploited   severity = "exploited"   // has a vulnerability that attackers use
	unclear     severity = "unclear"     // may be one of those; the user has to check
	withdrawn   severity = "withdrawn"   // was one of those, but the report was withdrawn
)

// severities are all of them, the worst first.
var severities = []severity{compromised, exploited, unclear, withdrawn}

// severityOf returns the severity of one finding.
func severityOf(f *store.Finding) severity {
	switch {
	case f.Withdrawn != 0:
		return withdrawn
	case f.VersionUnclear:
		return unclear
	case f.Kind == store.Malicious:
		return compromised
	default:
		return exploited
	}
}

// group is everything that is reported about one version of a package. Its places,
// which can be many, are the same in all of them, and are written once.
type group []store.LocatedFinding

// groupBySeverity returns the packages with findings, in the order of the findings,
// which has those about one package next to each other.
func groupBySeverity(s *store.Snapshot) (map[severity][]group, error) {
	if s.Scan.DataTime == 0 {
		return nil, ErrNotMatched
	}
	groups := map[severity][]group{}
	for start := 0; start < len(s.Findings); {
		worst := len(severities) - 1
		end := start
		for end < len(s.Findings) && packageOf(&s.Findings[end]) == packageOf(&s.Findings[start]) {
			worst = min(worst, slices.Index(severities, severityOf(&s.Findings[end].Finding)))
			end++
		}
		sev := severities[worst]
		groups[sev] = append(groups[sev], s.Findings[start:end])
		start = end
	}
	return groups, nil
}

func packageOf(f *store.LocatedFinding) inventory.MCPPackage {
	return inventory.MCPPackage{Ecosystem: f.Ecosystem, Name: f.Name, Version: f.Version}
}

// splitServers splits the servers that weren't checked. unknown run a package that
// can't be told, which is unusual, so the user should look. The others are of a kind
// that affectd doesn't check at all, as many harmless ones are.
func splitServers(unmatched []inventory.MCPServer) (unknown, unsupported []inventory.MCPServer) {
	for i := range unmatched {
		if p := unmatched[i].Package; p.Ecosystem != "" && p.Name == "" {
			unknown = append(unknown, unmatched[i])
		} else {
			unsupported = append(unsupported, unmatched[i])
		}
	}
	return unknown, unsupported
}
