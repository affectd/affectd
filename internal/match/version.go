package match

import (
	"cmp"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/google/osv-scalibr/semantic"

	"github.com/affectd/affectd/internal/data/datapb"
	"github.com/affectd/affectd/internal/inventory"
)

// version is a version of a package in one ecosystem.
type version struct {
	text string
	// order is nil if text can't be compared by the ecosystem's rules. The
	// parsers accept anything, and put what they can't read before every real
	// version, where it would look unaffected.
	order semantic.Version
	// rebuilt is set for a PyPI version such as 1.0+cu118: a rebuild of 1.0, which
	// it is.
	rebuilt *version
}

var (
	// npmVersion matches what npm takes for a version, and the shorter forms that
	// reports use for the ends of a range.
	npmVersion = regexp.MustCompile(`^v?\d+(?:\.\d+){0,2}(?:[-+][0-9A-Za-z.+-]+)?$`)
	// negativePart matches npm versions such as 1.0.0--1. SCALIBR takes the -1 for
	// a number, and npm for a word, so they are ordered differently.
	negativePart = regexp.MustCompile(`^[^-+]*-(?:[^+]*\.)?-\d+(?:[.+]|$)`)
	// lowestPyPI is before every other version that PEP 440 allows. The parser
	// puts all that it doesn't allow before that.
	lowestPyPI, _ = semantic.ParsePyPIVersion("0.dev0")
)

// maxVersionLen is the longest version that npm allows and the data file can
// hold. SCALIBR takes seconds to parse one of a megabyte, which a lockfile can
// have.
const maxVersionLen = 256

func newVersion(ecosystem inventory.Ecosystem, text string) *version {
	v := &version{text: text}
	if len(text) > maxVersionLen {
		return v
	}
	switch ecosystem {
	case inventory.NPM:
		if npmVersion.MatchString(text) && !negativePart.MatchString(text) {
			v.order = semantic.ParseSemverVersion(text)
		}
	case inventory.PyPI:
		parsed, err := semantic.ParsePyPIVersion(text)
		if err != nil || order(parsed, lowestPyPI) < 0 {
			break
		}
		v.order = parsed
		if public, _, ok := strings.Cut(text, "+"); ok {
			v.rebuilt = newVersion(ecosystem, public)
		}
	}
	return v
}

// order compares two versions that were parsed by the same rules, for which
// Compare has no error.
func order(a, b semantic.Version) int {
	c, _ := a.Compare(b)
	return c
}

// answer is what a source says about one version. A higher one is worse, and
// counts if the parts of a report give several.
type answer int

const (
	unaffected answer = iota
	// unclear means that the source lists some versions as affected, and it
	// can't be told whether this is one of them.
	unclear
	affected
)

// versionSet holds the versions that one source in a report lists. Whoever
// publishes a malicious package can make it have thousands, and a lockfile can
// have as many, so each is parsed once and looked up with a binary search.
type versionSet struct {
	// edges are the places where being affected starts or stops, in order and in
	// turns, beginning with a start.
	edges []edge
	// unreadable are the listed versions that can't be compared.
	unreadable map[string]bool
	// unclear is set if a range has an end that can't be compared.
	unclear bool
}

func newVersionSet(ecosystem inventory.Ecosystem, a *datapb.Affected) versionSet {
	var s versionSet
	var edges []edge
	for _, r := range a.GetRanges() {
		inRange, ok := rangeEdges(ecosystem, r)
		if !ok {
			s.unclear = true
		}
		edges = append(edges, inRange...)
	}
	for _, text := range a.GetVersions() {
		v := newVersion(ecosystem, text)
		if v.order == nil {
			if s.unreadable == nil {
				s.unreadable = map[string]bool{}
			}
			s.unreadable[text] = true
			continue
		}
		edges = append(edges, edge{at: v.order, start: true}, edge{at: v.order, after: true})
	}
	s.edges = union(edges)
	return s
}

// answer returns what the source says about v.
func (s versionSet) answer(v *version) answer {
	switch {
	case s.unreadable[v.text]:
		return affected
	case v.order != nil && s.covers(v):
		return affected
	case v.order != nil && !s.unclear:
		return unaffected
	case len(s.edges) == 1 && s.edges[0].at == nil:
		return affected // every version is
	case len(s.edges) > 0 || len(s.unreadable) > 0 || s.unclear:
		return unclear
	default:
		return unaffected
	}
}

// covers reports whether v, or the version it is a rebuild of, is in s.
func (s versionSet) covers(v *version) bool {
	passed := sort.Search(len(s.edges), func(i int) bool {
		return s.edges[i].compare(edge{at: v.order}) > 0
	})
	return passed > 0 && s.edges[passed-1].start || v.rebuilt != nil && s.covers(v.rebuilt)
}

// edge is a place between versions where being affected starts or stops.
type edge struct {
	at    semantic.Version // nil for before every version
	after bool             // just after at instead of just before it
	start bool
}

// compare orders edges by their place only.
func (e edge) compare(f edge) int {
	switch {
	case e.at == nil && f.at == nil:
		return 0
	case e.at == nil:
		return -1
	case f.at == nil:
		return 1
	}
	return cmp.Or(order(e.at, f.at), falseFirst(e.after, f.after))
}

func falseFirst(a, b bool) int {
	switch {
	case a == b:
		return 0
	case b:
		return -1
	default:
		return 1
	}
}

// union returns the edges of all the versions between a start and its stop, for
// pairs of them that may overlap. A start may have no stop.
func union(edges []edge) []edge {
	slices.SortFunc(edges, edge.compare)
	var merged []edge
	open := 0
	for i, e := range edges {
		if e.start {
			open++
		} else {
			open--
		}
		if i+1 < len(edges) && e.compare(edges[i+1]) == 0 {
			continue // the last one at a place knows how many are open
		}
		if in := len(merged) > 0 && merged[len(merged)-1].start; in != (open > 0) {
			e.start = open > 0
			merged = append(merged, e)
		}
	}
	return merged
}

// rangeEdges returns the edges of the versions that r covers, by the rules of the
// OSV schema: the last event up to a version decides, and no version from the
// highest limit on is affected. ok is false if an event can't be compared.
func rangeEdges(ecosystem inventory.Ecosystem, r *datapb.Range) (edges []edge, ok bool) {
	var events, limits []edge
	unlimited := false
	for _, ev := range r.GetEvents() {
		e, ok := eventEdge(ecosystem, ev)
		switch {
		case ev.GetLimit() == "*":
			unlimited = true
		case !ok:
			return nil, false
		case ev.GetLimit() != "":
			limits = append(limits, e)
		default:
			events = append(events, e)
		}
	}
	// Of two events at one place, the start decides, so that no affected version is
	// missed.
	slices.SortFunc(events, func(e, f edge) int {
		return cmp.Or(e.compare(f), falseFirst(e.start, f.start))
	})
	if len(limits) > 0 && !unlimited {
		limit := slices.MaxFunc(limits, edge.compare)
		n, _ := slices.BinarySearchFunc(events, limit, edge.compare)
		events = append(events[:n], limit)
	}
	for i, e := range events {
		if i+1 < len(events) && e.compare(events[i+1]) == 0 {
			continue
		}
		if in := len(edges) > 0 && edges[len(edges)-1].start; in != e.start {
			edges = append(edges, e)
		}
	}
	return edges, true
}

// eventEdge returns the edge that e puts in a range. ok is false if its version
// can't be compared.
func eventEdge(ecosystem inventory.Ecosystem, e *datapb.Event) (_ edge, ok bool) {
	var text string
	var at edge
	switch e := e.GetEvent().(type) {
	case *datapb.Event_Introduced:
		if e.Introduced == "0" {
			return edge{start: true}, true // before every version, even 0.0.0-0
		}
		at.start, text = true, e.Introduced
	case *datapb.Event_Fixed:
		text = e.Fixed
	case *datapb.Event_LastAffected:
		at.after, text = true, e.LastAffected
	case *datapb.Event_Limit:
		text = e.Limit
	}
	at.at = newVersion(ecosystem, text).order
	return at, at.at != nil
}
