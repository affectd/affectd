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
	order order
	// rebuilt is set for a PyPI version such as 1.0+cu118: a rebuild of 1.0, which
	// it is.
	rebuilt *version
}

var (
	// npmVersion matches what npm takes for a version, and the shorter forms that
	// reports use for the ends of a range.
	npmVersion = regexp.MustCompile(`^v?\d+(?:\.\d+){0,2}(?:[-+][0-9A-Za-z.+-]+)?$`)
	// lowestPyPI is before every other version that PEP 440 allows. The parser
	// puts all that it doesn't allow before that.
	lowestPyPI, _ = semantic.ParsePyPIVersion("0.dev0")
	// localSeparators are the other separators that PEP 440 reads as a dot.
	localSeparators = strings.NewReplacer("-", ".", "_", ".")
)

// newVersion parses text, which internal/inventory and internal/data limit to 256
// characters.
func newVersion(ecosystem inventory.Ecosystem, text string) *version {
	v := &version{text: text}
	switch ecosystem {
	case inventory.NPM, inventory.VSCode: // extensions have semantic versions too
		if npmVersion.MatchString(text) {
			v.order = newNPMOrder(text)
		}
	case inventory.PyPI:
		parsed, err := semantic.ParsePyPIVersion(text)
		if err != nil || comparePyPI(&parsed, &lowestPyPI) < 0 {
			break
		}
		public, local, ok := strings.Cut(text, "+")
		if !ok {
			v.order = &pypiOrder{public: parsed}
			break
		}
		if parsed, err = semantic.ParsePyPIVersion(public); err != nil {
			break
		}
		v.order = &pypiOrder{parsed, localSeparators.Replace(strings.ToLower(strings.TrimSpace(local)))}
		v.rebuilt = &version{text: public, order: &pypiOrder{public: parsed}}
	}
	return v
}

// order is a version's place among those of its ecosystem. compare takes only
// another of the same type.
type order interface {
	compare(order) int
}

// SCALIBR reads the parts of a prerelease of npm, and of what follows the + in a
// PyPI version, as numbers again for each comparison. That takes far too long for
// a report with thousands of long versions, so those are compared here. SCALIBR
// also orders npm's 1.0.0--1 differently than npm does.

type pypiOrder struct {
	public semantic.PyPIVersion
	local  string // what follows the +, with dots as separators
}

func (o *pypiOrder) compare(other order) int {
	p := other.(*pypiOrder)
	return cmp.Or(
		comparePyPI(&o.public, &p.public),
		falseFirst(o.local != "", p.local != ""),
		compareDotted(o.local, p.local, false),
	)
}

func comparePyPI(a, b *semantic.PyPIVersion) int {
	c, _ := a.Compare(*b) // it has no error for two PyPI versions
	return c
}

type npmOrder struct {
	numbers    [3]string
	prerelease string // empty for a release
}

// newNPMOrder takes a text that npmVersion matches.
func newNPMOrder(text string) *npmOrder {
	text, _, _ = strings.Cut(strings.TrimPrefix(text, "v"), "+")
	numbers, prerelease, _ := strings.Cut(text, "-")
	o := &npmOrder{prerelease: prerelease}
	for i := range o.numbers {
		o.numbers[i], numbers, _ = strings.Cut(numbers, ".")
	}
	return o
}

func (o *npmOrder) compare(other order) int {
	p := other.(*npmOrder)
	for i := range o.numbers {
		if c := compareNumbers(o.numbers[i], p.numbers[i]); c != 0 {
			return c
		}
	}
	return cmp.Or(
		falseFirst(o.prerelease == "", p.prerelease == ""),
		compareDotted(o.prerelease, p.prerelease, true),
	)
}

// compareDotted compares texts part by part: numbers by value, words as text, and
// a number before a word if numbersFirst is set and after it if not. If one text
// is the start of the other, it comes first.
func compareDotted(a, b string, numbersFirst bool) int {
	for moreA, moreB := true, true; moreA && moreB; {
		var partA, partB string
		partA, a, moreA = strings.Cut(a, ".")
		partB, b, moreB = strings.Cut(b, ".")
		c := 0
		switch numA, numB := isNumber(partA), isNumber(partB); {
		case numA && numB:
			c = compareNumbers(partA, partB)
		case numA != numB:
			c = falseFirst(numA != numbersFirst, numB != numbersFirst)
		default:
			c = strings.Compare(partA, partB)
		}
		if c = cmp.Or(c, falseFirst(moreA, moreB)); c != 0 {
			return c
		}
	}
	return 0
}

func isNumber(s string) bool {
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

// compareNumbers compares numbers of any length. A missing one is 0.
func compareNumbers(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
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
	// edges are the places where being affected starts or stops. After finish they
	// are in order and in turns, beginning with a start.
	edges []edge
	// unreadable are the listed versions that can't be compared.
	unreadable map[string]bool
	// unclear is set if a range has an end that can't be compared.
	unclear bool
}

// add adds the versions that a lists. A report with too many for one record is
// several, so there can be more than one a.
func (s *versionSet) add(ecosystem inventory.Ecosystem, a *datapb.Affected) {
	for _, r := range a.GetRanges() {
		inRange, ok := rangeEdges(ecosystem, r)
		if !ok {
			s.unclear = true
		}
		s.edges = append(s.edges, inRange...)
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
		s.edges = append(s.edges, edge{at: v.order, start: true}, edge{at: v.order, after: true})
	}
}

// finish has to be called after the last add and before the first answer.
func (s *versionSet) finish() {
	s.edges = union(s.edges)
}

// answer returns what the source says about v.
func (s *versionSet) answer(v *version) answer {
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
func (s *versionSet) covers(v *version) bool {
	passed := sort.Search(len(s.edges), func(i int) bool {
		return s.edges[i].compare(edge{at: v.order}) > 0
	})
	return passed > 0 && s.edges[passed-1].start || v.rebuilt != nil && s.covers(v.rebuilt)
}

// edge is a place between versions where being affected starts or stops.
type edge struct {
	at    order // nil for before every version
	after bool  // just after at instead of just before it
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
	return cmp.Or(e.at.compare(f.at), falseFirst(e.after, f.after))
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
