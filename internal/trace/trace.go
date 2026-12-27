// Package trace looks for the traces of known attacks, which campaign packs
// describe: files and folders that an attack made or changed.
//
// Names come first. A walk that lists every file anyway hands each one to a
// Search, which looks its name up in a table, so more packs hardly take longer
// (docs/decisions/0021). Only files with the right name in the right place are
// opened, through internal/safeio.
package trace

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/affectd/affectd/internal/campaign"
	"github.com/affectd/affectd/internal/inventory"
	"github.com/affectd/affectd/internal/safeio"
)

// Finding is a trace that is on the machine.
type Finding struct {
	Pack  *campaign.Pack
	Trace *campaign.Trace
	// Root is the scan root or place that Path is relative to, as it was opened.
	Root string
	// Path has forward slashes. It is attacker-written: strip control and
	// invisible characters before display.
	Path string
}

// Result is what a search found.
type Result struct {
	// Findings are sorted by root and path.
	Findings []Finding
	// Errors are the files and folders that couldn't be checked. They may be
	// traces, so a machine with errors isn't known to be clean.
	Errors []Error
}

// Error is a file or folder that couldn't be checked.
type Error struct {
	Root string
	inventory.FileError
}

// rule is a trace in the form that names are compared with.
type rule struct {
	pack  *campaign.Pack
	trace *campaign.Trace
	names []string // the parts of the trace's path
	keys  []string // names as key returns them
	// folder means that the trace is a folder, not a file.
	folder bool
}

// Search looks for the traces of some packs. It isn't safe for concurrent use.
type Search struct {
	ignoreCase bool
	// byName holds the rules for places that a walk finds, by the last key.
	byName map[string][]*rule
	// byPattern holds those whose last key has a *, so no table can.
	byPattern []*rule
	// throughLink holds them by each earlier key, because a walk doesn't follow
	// links.
	throughLink map[string][]*rule
	// direct holds the rules for places with a known path.
	direct map[campaign.Place][]*rule

	found  map[file][]*rule // what still has to be checked
	links  []link
	errors map[file]error
}

type file struct {
	root *safeio.Root
	path string
}

// link is a link in the middle of a trace's path.
type link struct {
	file
	rule *rule
	rest int // index of the first name below the link
}

// New returns a search for the traces that packs have on os.
func New(packs []*campaign.Pack, os campaign.OS) *Search {
	s := &Search{
		ignoreCase:  os != campaign.Linux,
		byName:      map[string][]*rule{},
		throughLink: map[string][]*rule{},
		direct:      map[campaign.Place][]*rule{},
		found:       map[file][]*rule{},
		errors:      map[file]error{},
	}
	for _, p := range packs {
		for i := range p.Traces {
			t := &p.Traces[i]
			if len(t.OS) == 0 || slices.Contains(t.OS, os) {
				s.addRule(p, t)
			}
		}
	}
	return s
}

func (s *Search) addRule(p *campaign.Pack, t *campaign.Trace) {
	trimmed, folder := strings.CutSuffix(t.Path, "/")
	r := &rule{pack: p, trace: t, names: strings.Split(trimmed, "/"), folder: folder}
	for _, n := range r.names {
		r.keys = append(r.keys, s.key(n))
	}
	if !walked(t.In) {
		s.direct[t.In] = append(s.direct[t.In], r)
		return
	}
	last := len(r.keys) - 1
	if strings.Contains(r.keys[last], "*") {
		s.byPattern = append(s.byPattern, r)
	} else {
		s.byName[r.keys[last]] = append(s.byName[r.keys[last]], r)
	}
	for i, k := range r.keys[:last] {
		// Package managers link whole packages, which a pattern stands for. The
		// walk finds the originals.
		if !strings.Contains(k, "*") && !slices.Contains(r.keys[:i], k) { // once for each rule
			s.throughLink[k] = append(s.throughLink[k], r)
		}
	}
}

// key returns the form in which names are compared: as they are on Linux, and
// without case elsewhere.
func (s *Search) key(name string) string {
	if s.ignoreCase {
		return strings.ToLower(name)
	}
	return name
}

// Visitor returns a function for a walk to call with each file, folder and link
// below root, such as [inventory.Scan] does. root has to stay open until Check
// returns.
func (s *Search) Visitor(root *safeio.Root) func(path string, d fs.DirEntry) {
	return func(p string, d fs.DirEntry) {
		name := s.key(d.Name())
		isLink := d.Type()&(fs.ModeSymlink|fs.ModeIrregular) != 0
		for _, r := range s.byName[name] {
			s.visit(root, p, r, d.IsDir(), isLink)
		}
		for _, r := range s.byPattern {
			s.visit(root, p, r, d.IsDir(), isLink)
		}
		if !isLink {
			return
		}
		for _, r := range s.throughLink[name] {
			for i, k := range r.keys[:len(r.keys)-1] {
				if k == name && s.matches(r, i+1, p) {
					s.links = append(s.links, link{file{root, p}, r, i + 1})
				}
			}
		}
	}
}

func (s *Search) visit(root *safeio.Root, p string, r *rule, isDir, isLink bool) {
	if (isDir == r.folder || isLink) && s.matches(r, len(r.keys), p) {
		s.add(file{root, p}, r)
	}
}

// add records that f has the name of r. A link can lead to a file that the walk
// finds too.
func (s *Search) add(f file, r *rule) {
	if !slices.Contains(s.found[f], r) {
		s.found[f] = append(s.found[f], r)
	}
}

// matches reports whether p ends with the first n names of r and is in r's place.
func (s *Search) matches(r *rule, n int, p string) bool {
	for i := n - 1; i >= 0; i-- {
		if p == "." || !match(r.keys[i], s.key(path.Base(p))) {
			return false
		}
		p = path.Dir(p)
	}
	return isPlace(r.trace.In, p)
}

// LookIn looks for the traces of a place that has a known path, such as
// [campaign.Home], in root. A place can have several roots. root has to stay open
// until Check returns.
func (s *Search) LookIn(ctx context.Context, place campaign.Place, root *safeio.Root) error {
	for _, r := range s.direct[place] {
		if err := ctx.Err(); err != nil {
			return err
		}
		s.look(root, ".", r, 0)
	}
	return nil
}

// look finds the names of r from the index i on, below the folder dir. It resolves
// one name at a time, so that os.Root never follows a link: on Windows it panics
// on some, and a crash would end the scan.
func (s *Search) look(root *safeio.Root, dir string, r *rule, i int) {
	names := []string{r.names[i]}
	if strings.Contains(r.names[i], "*") {
		entries, err := root.ReadDir(dir)
		if err != nil {
			s.fail(file{root, dir}, err)
			return
		}
		names = nil
		for _, e := range entries {
			if match(r.keys[i], s.key(e.Name())) {
				names = append(names, e.Name())
			}
		}
	}
	for _, n := range names {
		f := file{root, path.Join(dir, n)}
		info, err := root.Lstat(f.path)
		if err != nil {
			s.fail(f, err)
			continue
		}
		isLink := info.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0
		switch {
		case i == len(r.names)-1:
			if info.IsDir() == r.folder || isLink {
				s.add(f, r)
			}
		case isLink:
			s.follow(f, r, i+1)
		case info.IsDir():
			s.look(root, f.path, r, i+1)
		}
	}
}

// follow goes on with look in the folder that the link f leads to.
func (s *Search) follow(f file, r *rule, i int) {
	target, err := resolve(f)
	if err != nil {
		s.fail(f, err)
		return
	}
	s.look(f.root, target, r, i)
}

// resolve returns where f leads if it is a link, and its own path if not. A link
// out of the root, or to another link, is an error.
func resolve(f file) (string, error) {
	link, err := f.root.IsSymlink(f.path)
	if err != nil || !link {
		return f.path, err
	}
	target, err := f.root.LinkTarget(f.path)
	if err != nil {
		return "", err
	}
	if link, err = f.root.IsSymlink(target); err != nil {
		return "", err
	}
	if link {
		return "", fmt.Errorf("link %q: %w", f.path, safeio.ErrLinkTarget)
	}
	return target, nil
}

// fail records that f couldn't be checked, unless that is because it isn't there.
func (s *Search) fail(f file, err error) {
	if !errors.Is(err, fs.ErrNotExist) {
		s.errors[f] = err
	}
}

// Check opens the files that have a trace's name and returns what is a trace. It
// returns an error only if ctx is done, because the result would be incomplete.
func (s *Search) Check(ctx context.Context) (*Result, error) {
	for _, l := range s.links {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s.follow(l.file, l.rule, l.rest)
	}
	res := &Result{}
	for f, rules := range s.found {
		matched, err := check(ctx, f, rules)
		if cerr := ctx.Err(); cerr != nil {
			return nil, cerr
		}
		if err != nil {
			s.fail(f, err)
		}
		for _, r := range matched {
			res.Findings = append(res.Findings, Finding{r.pack, r.trace, f.root.Name(), f.path})
		}
	}
	for _, f := range slices.Collect(maps.Keys(s.errors)) {
		res.Errors = append(res.Errors, Error{f.root.Name(), inventory.FileError{Path: f.path, Err: s.errors[f]}})
	}
	slices.SortFunc(res.Findings, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(a.Root, b.Root), cmp.Compare(a.Path, b.Path), cmp.Compare(a.Pack.ID, b.Pack.ID),
			cmp.Compare(index(a), index(b)))
	})
	slices.SortFunc(res.Errors, func(a, b Error) int {
		return cmp.Or(cmp.Compare(a.Root, b.Root), cmp.Compare(a.Path, b.Path))
	})
	return res, nil
}

// index returns the position of f's trace in its pack.
func index(f Finding) int {
	for i := range f.Pack.Traces {
		if &f.Pack.Traces[i] == f.Trace {
			return i
		}
	}
	return -1
}
