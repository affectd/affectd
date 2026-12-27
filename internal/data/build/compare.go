package build

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"time"

	"github.com/affectd/affectd/internal/data"
	"github.com/affectd/affectd/internal/data/datapb"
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

// reported is a package that a file has a report about.
type reported struct {
	group
	name string
}

// compare refuses a file that isn't later than the one in previousDir. It logs
// each report whose package was in that file and is no longer reported, and
// unless allowDrop is set it refuses a file that loses too many of them. It looks
// for the packages themselves, because new reports would hide lost ones in a
// total. Reports are withdrawn a few at a time, so losing many means that a source
// is incomplete, or that someone is removing reports to hide malicious packages.
func compare(ctx context.Context, previousDir string, generatedAt time.Time, recs []*datapb.Record, allowDrop bool) error {
	now := make(map[reported]bool, len(recs))
	for _, r := range recs {
		if r.GetWithdrawn() == 0 {
			now[reportedBy(r)] = true
		}
	}
	// Reports are counted rather than packages, because one advisory can cover
	// dozens of packages and withdrawing it is normal.
	before, lost := map[group]map[string]bool{}, map[group]map[string]bool{}
	h, err := data.Read(ctx, previousDir, func(r *datapb.Record) error {
		if r.GetWithdrawn() != 0 {
			return nil
		}
		p := reportedBy(r)
		add(before, p.group, r.GetId())
		if !now[p] {
			add(lost, p.group, r.GetId())
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("read the previous file: %w", err)
	}
	if generatedAt.Unix() <= h.GetGeneratedAt() {
		return fmt.Errorf("the new file isn't later than the previous one, from %s", time.Unix(h.GetGeneratedAt(), 0).UTC().Format(time.RFC3339))
	}
	var refused error
	for g, ids := range lost {
		for _, id := range slices.Sorted(maps.Keys(ids)) {
			slog.Warn("no longer reported", slog.String("group", g.String()), slog.String("id", id))
		}
		if len(ids) > max(10, len(before[g])/100) && !allowDrop {
			refused = fmt.Errorf("%d of %d reports of %v are gone", len(ids), len(before[g]), g)
		}
	}
	return refused
}

func reportedBy(r *datapb.Record) reported {
	return reported{group{r.GetEcosystem(), r.GetKind()}, r.GetName()}
}

func add(ids map[group]map[string]bool, g group, id string) {
	if ids[g] == nil {
		ids[g] = map[string]bool{}
	}
	ids[g][id] = true
}
