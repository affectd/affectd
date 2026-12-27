package build

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/affectd/affectd/internal/data"
	"github.com/affectd/affectd/internal/data/datapb"
	"github.com/affectd/affectd/internal/inventory"
)

// group is what compare counts separately, so that losing a small ecosystem
// isn't hidden by a large one.
type group struct {
	ecosystem string
	kind      datapb.Kind
}

func (g group) String() string {
	if g.kind == datapb.Kind_KIND_MALICIOUS {
		return g.ecosystem + " malicious packages"
	}
	return g.ecosystem + " exploited vulnerabilities"
}

// Change is how a report covers less than it did in the latest release.
type Change int

// In this order, the more suspicious one is greater. OpenSSF withdraws or
// corrects its reports but never deletes one, so one that is gone comes last.
const (
	// Narrowed means that versions that were reported no longer are.
	Narrowed Change = iota + 1
	// Withdrawn means that the source took the report back.
	Withdrawn
	// Gone means that the report or one of its packages isn't there any more, and
	// nobody withdrew it.
	Gone
)

func (c Change) String() string {
	switch c {
	case Narrowed:
		return "covers fewer versions"
	case Withdrawn:
		return "withdrawn"
	default:
		return "no longer reported, but not withdrawn"
	}
}

// Loss is a report that covers less than it did in the latest release.
type Loss struct {
	Group  string // such as "npm malicious packages"
	ID     string
	Change Change
	// Packages is how many of the report's packages are affected.
	Packages int
}

// maxLost is how much of a group can be lost in one build. OpenSSF withdrew more
// at once three times in 2026 and never before (decision 0018).
const maxLost = 10

// compare returns the reports that cover less than in the file in previousDir,
// the most suspicious first, and logs them. It refuses a file that isn't later
// than that one, and unless allowDrop is set, one that loses too many reports:
// then a source is incomplete, or someone is removing reports to hide malicious
// packages. It looks for the packages and versions themselves, because new
// reports would hide lost ones in a total.
func compare(ctx context.Context, previousDir string, generatedAt time.Time, recs []*datapb.Record, allowDrop bool) ([]Loss, error) {
	now := index(recs)
	// One advisory can cover dozens of packages and withdrawing it is normal, so
	// exploited vulnerabilities are counted by report. Malicious packages are
	// counted one by one. Otherwise someone could move thousands into one report,
	// which loses nothing, and then withdraw that. Real reports name only one.
	type counted struct {
		groupReport
		name string // empty if the report counts as one
	}
	before, lost := map[counted]bool{}, map[counted]bool{}
	changes, packages := map[groupReport]Change{}, map[groupReport]map[string]bool{}
	h, err := data.Read(ctx, previousDir, func(r *datapb.Record) error {
		if r.GetWithdrawn() != 0 {
			return nil
		}
		p := reportedBy(r)
		rep := groupReport{p.group, r.GetId()}
		c := counted{groupReport: rep}
		if p.kind == datapb.Kind_KIND_MALICIOUS {
			c.name = p.name
		}
		before[c] = true
		change := now.change(r)
		if change == 0 {
			return nil
		}
		lost[c] = true
		changes[rep] = max(changes[rep], change)
		if packages[rep] == nil {
			packages[rep] = map[string]bool{}
		}
		packages[rep][p.name] = true
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("read the previous file: %w", err)
	}
	if generatedAt.Unix() <= h.GetGeneratedAt() {
		return nil, fmt.Errorf("the new file isn't later than the previous one, from %s", time.Unix(h.GetGeneratedAt(), 0).UTC().Format(time.RFC3339))
	}
	losses := make([]Loss, 0, len(changes))
	for rep, change := range changes {
		losses = append(losses, Loss{Group: rep.String(), ID: rep.id, Change: change, Packages: len(packages[rep])})
	}
	slices.SortFunc(losses, func(a, b Loss) int {
		return cmp.Or(cmp.Compare(b.Change, a.Change), strings.Compare(a.Group, b.Group), strings.Compare(a.ID, b.ID))
	})
	for _, l := range losses {
		slog.Warn("lost a report", slog.String("group", l.Group), slog.String("id", l.ID), slog.String("change", l.Change.String()), slog.Int("packages", l.Packages))
	}
	total, count := map[group]int{}, map[group]int{}
	for c := range before {
		total[c.group]++
	}
	for c := range lost {
		count[c.group]++
	}
	var refused []error
	for g, n := range count {
		if n > maxLost && !allowDrop {
			refused = append(refused, fmt.Errorf("%d of %d %s are gone or cover fewer versions", n, total[g], g))
		}
	}
	if len(refused) > 0 {
		return nil, errors.Join(refused...)
	}
	return losses, nil
}

// groupReport is a report in one group. The same ID can be in several.
type groupReport struct {
	group
	id string
}

// contents is what the new file reports.
type contents struct {
	packages        map[reported]*coverage
	live, withdrawn map[groupReport]bool
}

func index(recs []*datapb.Record) contents {
	c := contents{make(map[reported]*coverage, len(recs)), map[groupReport]bool{}, map[groupReport]bool{}}
	for _, r := range recs {
		p := reportedBy(r)
		if r.GetWithdrawn() != 0 {
			c.withdrawn[groupReport{p.group, r.GetId()}] = true
			continue
		}
		c.live[groupReport{p.group, r.GetId()}] = true
		for _, a := range r.GetAliases() { // merge can choose another ID for the same vulnerability
			c.live[groupReport{p.group, a}] = true
		}
		if c.packages[p] == nil {
			c.packages[p] = &coverage{}
		}
		c.packages[p].add(r)
	}
	return c
}

// change returns how c covers less than r, a record of the previous file, or 0
// if it doesn't.
func (c contents) change(r *datapb.Record) Change {
	p := reportedBy(r)
	rep := groupReport{p.group, r.GetId()}
	switch {
	case c.packages[p].covers(r):
		return 0
	case c.withdrawn[rep]:
		return Withdrawn
	case c.packages[p] == nil || !c.live[rep]:
		return Gone
	default:
		return Narrowed
	}
}

// reported is a package that a file has a report about.
type reported struct {
	group
	name string
}

func reportedBy(r *datapb.Record) reported {
	return reported{group{r.GetEcosystem(), r.GetKind()}, inventory.ReportedEcosystem(r.GetEcosystem()).Normalize(r.GetName())}
}

// coverage is the versions of one package that a file reports.
type coverage struct {
	every bool
	// listed are the versions and ranges as they are written. They aren't
	// compared as versions, so a range that is written in another way counts as
	// lost even if it covers the same: that is rare, and a mistake in comparing
	// them could hide a real loss.
	listed map[string]bool
}

func (c *coverage) add(r *datapb.Record) {
	for _, a := range r.GetAffected() {
		c.every = c.every || slices.ContainsFunc(a.GetRanges(), everyVersion)
		if c.every {
			return
		}
		if c.listed == nil {
			c.listed = map[string]bool{}
		}
		for text := range listed(a) {
			c.listed[text] = true
		}
	}
}

// covers reports whether all that r lists is in c, which is nil for a package
// that isn't reported.
func (c *coverage) covers(r *datapb.Record) bool {
	if c == nil {
		return false
	}
	if c.every {
		return true
	}
	for _, a := range r.GetAffected() {
		for text := range listed(a) {
			if !c.listed[text] {
				return false
			}
		}
	}
	return true
}

// listed yields a text for each version and range in a. Two are only equal if
// what they stand for is.
func listed(a *datapb.Affected) iter.Seq[string] {
	return func(yield func(string) bool) {
		for _, v := range a.GetVersions() {
			if !yield("=" + v) {
				return
			}
		}
		for _, r := range a.GetRanges() {
			text := []byte(r.GetType().String())
			for _, e := range r.GetEvents() {
				text = fmt.Appendf(text, " %q %q %q %q", e.GetIntroduced(), e.GetFixed(), e.GetLastAffected(), e.GetLimit())
			}
			if !yield(string(text)) {
				return
			}
		}
	}
}

// maxListed keeps a [LossReport] within the 65,536 characters of a GitHub issue.
const maxListed = 150

// LossReport describes losses, sorted as [File] returns them, in Markdown for a
// GitHub issue. It names reports only by ID: [reportFile] allows nothing in one
// that Markdown would interpret, and everything else in a report is
// attacker-written.
func LossReport(losses []Loss) string {
	var b strings.Builder
	b.WriteString("The latest build reports less than the one before it. Check that each change is a real correction and not someone hiding a malicious package. " +
		"A version range that was only rewritten is listed too, even if it covers more now.\n")
	var change Change
	for _, l := range losses[:min(len(losses), maxListed)] {
		if l.Change != change {
			change = l.Change
			title := change.String()
			fmt.Fprintf(&b, "\n## %s\n\n", strings.ToUpper(title[:1])+title[1:])
		}
		fmt.Fprintf(&b, "- [%s](https://osv.dev/vulnerability/%[1]s) (%s", l.ID, l.Group)
		if l.Packages > 1 {
			fmt.Fprintf(&b, ", %d packages", l.Packages)
		}
		b.WriteString(")\n")
	}
	if more := len(losses) - maxListed; more > 0 {
		fmt.Fprintf(&b, "\n%d more are in the build's log.\n", more)
	}
	return b.String()
}
