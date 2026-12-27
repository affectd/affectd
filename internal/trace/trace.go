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
	"os"
	"path"
	"slices"
	"strings"

	"github.com/affectd/affectd/internal/campaign"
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
	// Errors are the files and folders that couldn't be checked, sorted the same
	// way. They may be traces, so a machine with errors isn't known to be clean.
	// Folders that the walk couldn't list aren't here but in the walk's own
	// errors, such as the Errors of an inventory.Result: show both.
	Errors []Error
}

// Error is a file or folder that couldn't be checked.
type Error struct {
	Root string
	Path string // attacker-written, as in [Finding]
	Err  error
}

func (e Error) Error() string {
	return fmt.Sprintf("%q in %q: %v", e.Path, e.Root, e.Err)
}

func (e Error) Unwrap() error { return e.Err }

// rule is a trace in the form that names are compared with.
type rule struct {
	pack  *campaign.Pack
	trace *campaign.Trace
	names []string // the parts of the trace's path
	keys  []string // names as key returns them
	// folder means that the trace is a folder, not a file.
	folder bool
}

// nameOnly reports whether a file with r's name is a trace, whatever is in it.
func (r *rule) nameOnly() bool {
	return len(r.trace.SHA256) == 0 && len(r.trace.Contains) == 0
}

// part is a rule of which the names before next are already found.
type part struct {
	rule *rule
	next int
}

type file struct {
	root *safeio.Root
	path string
}

func compareFiles(a, b file) int {
	return cmp.Or(cmp.Compare(a.root.Name(), b.root.Name()), cmp.Compare(a.path, b.path))
}

// Search looks for the traces of some packs. Pass its Visitor to a walk of each
// scan root, call LookIn for each place that has a known path, and then Check
// once. It isn't safe for concurrent use.
type Search struct {
	ignoreCase bool
	// byName holds the rules for places that a walk finds, by the last key.
	byName map[string][]*rule
	// byPattern holds those whose last key has a *, so no table can.
	byPattern []*rule
	// A walk doesn't follow links, so these hold what can be behind one: by the
	// link's key, by a key with a *, and all rules of a place if it is a link.
	behindName    map[string][]part
	behindPattern []part
	behindPlace   map[campaign.Place][]part
	// direct holds the rules for places with a known path.
	direct map[campaign.Place][]*rule

	found map[file][]*rule // what still has to be checked
	links map[file][]part
	// folders are the links that can lead to a project.
	folders []file
	looked  map[lookup][]fs.FileInfo
	errors  map[file]error
	budget  int64 // bytes that may still be read
}

// lookup is a folder in which the rest of a rule was looked for. Links can spell
// one folder in many ways, so its path is folded. Two folders can then have the
// same path on a disk that knows upper and lower case, so Search.looked holds
// which ones it was.
type lookup struct {
	file
	part
}

// errInPackage means that a link leads to where projects aren't looked for.
var errInPackage = errors.New("link to a folder of installed packages, where projects aren't looked for")

// New returns a search for the traces that packs have on system.
func New(packs []*campaign.Pack, system campaign.OS) *Search {
	s := &Search{
		ignoreCase:  system != campaign.Linux,
		byName:      map[string][]*rule{},
		behindName:  map[string][]part{},
		behindPlace: map[campaign.Place][]part{},
		direct:      map[campaign.Place][]*rule{},
		found:       map[file][]*rule{},
		links:       map[file][]part{},
		looked:      map[lookup][]fs.FileInfo{},
		errors:      map[file]error{},
		budget:      maxTotal,
	}
	for _, p := range packs {
		for i := range p.Traces {
			t := &p.Traces[i]
			if len(t.OS) == 0 || slices.Contains(t.OS, system) {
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
	s.behindPlace[t.In] = append(s.behindPlace[t.In], part{r, 0})
	for i, k := range r.keys[:last] {
		if strings.Contains(k, "*") {
			s.behindPattern = append(s.behindPattern, part{r, i + 1})
		} else {
			s.behindName[k] = append(s.behindName[k], part{r, i + 1})
		}
	}
}

// key returns the form in which names are compared: as they are on Linux, and
// without case elsewhere.
func (s *Search) key(name string) string {
	if s.ignoreCase {
		return fold(name)
	}
	return name
}

// Visitor returns a function for a walk to call with each file, folder and link
// below root, such as inventory.Scan does. root has to stay open until Check
// returns. It has to be above the places: one that is itself a .claude or
// extensions folder has a name that the walk doesn't see.
func (s *Search) Visitor(root *safeio.Root) func(path string, d fs.DirEntry) {
	return func(p string, d fs.DirEntry) {
		name := s.key(d.Name())
		isLink := safeio.IsLink(d.Type())
		for _, r := range s.byName[name] {
			s.visit(file{root, p}, r, d.IsDir(), isLink)
		}
		for _, r := range s.byPattern {
			s.visit(file{root, p}, r, d.IsDir(), isLink)
		}
		if isLink {
			s.visitLink(file{root, p}, name)
		}
	}
}

func (s *Search) visit(f file, r *rule, isDir, isLink bool) {
	if (isDir == r.folder || isLink) && s.matches(part{r, len(r.keys)}, f.path) {
		s.add(f, r)
	}
}

// visitLink records which traces can be behind the link f.
func (s *Search) visitLink(f file, name string) {
	for _, parts := range [][]part{s.behindName[name], s.behindPattern} {
		for _, p := range parts {
			if s.matches(p, f.path) {
				s.links[f] = append(s.links[f], p)
			}
		}
	}
	for place, parts := range s.behindPlace {
		if !isPlace(place, f.path) {
			continue
		}
		if place == campaign.Project {
			s.folders = append(s.folders, f)
		} else {
			s.links[f] = append(s.links[f], parts...)
		}
	}
}

// add records that f has the name of r. A link can lead to a file that the walk
// finds too.
func (s *Search) add(f file, r *rule) {
	if !slices.Contains(s.found[f], r) {
		s.found[f] = append(s.found[f], r)
	}
}

// matches reports whether path ends with the names of p that are already found,
// in the rule's place.
func (s *Search) matches(p part, name string) bool {
	for i := p.next - 1; i >= 0; i-- {
		if name == "." || !match(p.rule.keys[i], s.key(path.Base(name))) {
			return false
		}
		name = path.Dir(name)
	}
	return isPlace(p.rule.trace.In, name)
}

// LookIn looks for the traces of a place that has a known path, such as
// [campaign.Home], in root. A place can have several roots. Nothing reports a
// place that was never looked in, so the caller has to call this for each one
// that the system has. root has to stay open until Check returns.
func (s *Search) LookIn(ctx context.Context, place campaign.Place, root *safeio.Root) error {
	for _, r := range s.direct[place] {
		s.look(ctx, file{root, "."}, part{r, 0})
	}
	return ctx.Err()
}

// look finds the rest of p in the folder dir. It resolves one name at a time, so
// that os.Root never follows a link: on Windows it panics on some, and a crash
// would end the scan. It stops early if ctx is done, which the caller checks.
func (s *Search) look(ctx context.Context, dir file, p part) {
	// Links can lead back to a folder above them, in any number of ways.
	if ctx.Err() != nil {
		return
	}
	info, err := dir.root.Lstat(dir.path)
	if err != nil {
		s.fail(dir, err)
		return
	}
	l := lookup{file{dir.root, fold(dir.path)}, p}
	if slices.ContainsFunc(s.looked[l], func(i fs.FileInfo) bool { return os.SameFile(i, info) }) {
		return
	}
	s.looked[l] = append(s.looked[l], info)
	rest := part{p.rule, p.next + 1}
	for _, n := range s.namesIn(dir, p) {
		f := file{dir.root, path.Join(dir.path, n)}
		info, err := f.root.Lstat(f.path)
		if err != nil {
			s.fail(f, err)
			continue
		}
		isLink := safeio.IsLink(info.Mode())
		switch {
		case rest.next == len(p.rule.names):
			if info.IsDir() == p.rule.folder || isLink {
				s.add(f, p.rule)
			}
		case isLink:
			s.follow(ctx, f, rest)
		case info.IsDir():
			s.look(ctx, f, rest)
		}
	}
}

// namesIn returns the names in the folder dir that the next name of p can be. One
// without a * may not exist.
func (s *Search) namesIn(dir file, p part) []string {
	key := p.rule.keys[p.next]
	if !strings.Contains(key, "*") {
		return []string{p.rule.names[p.next]}
	}
	entries, err := dir.root.ReadDir(dir.path)
	if err != nil {
		s.fail(dir, err)
		return nil
	}
	var names []string
	for _, e := range entries {
		if match(key, s.key(e.Name())) {
			names = append(names, e.Name())
		}
	}
	return names
}

// follow looks for the rest of each part in the folder that the link f leads to.
func (s *Search) follow(ctx context.Context, f file, parts ...part) {
	target, err := resolve(f)
	if err != nil {
		s.errors[f] = err
		return
	}
	info, err := target.root.Lstat(target.path)
	if err != nil {
		s.fail(f, err)
		return
	}
	if !info.IsDir() {
		return
	}
	for _, p := range parts {
		// Package managers link most packages to a folder that the walk knows as
		// a package too. Looking there again would only take time.
		if walked(p.rule.trace.In) && s.matches(p, target.path) {
			continue
		}
		s.look(ctx, target, p)
	}
}

// checkFolder reports the link f if a project behind it would be missed. The walk
// finds what any other link in the root leads to.
func (s *Search) checkFolder(f file) {
	target, err := f.root.LinkTarget(f.path)
	if err != nil || !inPackage(target) {
		return
	}
	info, err := f.root.Lstat(target)
	if err != nil {
		s.fail(f, err)
	} else if info.IsDir() || safeio.IsLink(info.Mode()) {
		s.errors[f] = errInPackage
	}
}

// resolve returns where f leads if it is a link, and f if not. What a link leads
// to may not exist. A link out of the root, or to another link, is an error.
func resolve(f file) (file, error) {
	link, err := f.root.IsSymlink(f.path)
	if err != nil || !link {
		return f, err
	}
	target, err := f.root.LinkTarget(f.path)
	if err != nil {
		return file{}, err
	}
	link, err = f.root.IsSymlink(target)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return file{}, err
	}
	if link {
		return file{}, fmt.Errorf("link %q: %w", f.path, safeio.ErrLinkTarget)
	}
	return file{f.root, target}, nil
}

// fail records that f couldn't be checked, unless that is because it isn't there.
// It is for paths that were only a guess.
func (s *Search) fail(f file, err error) {
	if !errors.Is(err, fs.ErrNotExist) {
		s.errors[f] = err
	}
}

// Check opens the files that have a trace's name and returns what is a trace. It
// returns an error only if ctx is done, because the result would be incomplete.
func (s *Search) Check(ctx context.Context) (*Result, error) {
	for f, parts := range s.links {
		s.follow(ctx, f, parts...)
	}
	for _, f := range s.folders {
		s.checkFolder(f)
	}
	res := &Result{}
	// Many links can lead to one file, which is read once.
	names := map[file][]file{}
	sizes := map[file]int64{}
	for f, rules := range s.found {
		target, size, err := s.resolveFound(f)
		if err != nil {
			// The name alone is still a trace if the rule needs no more.
			s.errors[f] = err
			res.add(f, rules, func(r *rule) bool { return r.nameOnly() })
			continue
		}
		names[target] = append(names[target], f)
		sizes[target] = size
	}
	// The smallest first, so that large files can't use up the budget before a
	// real trace is read.
	bySize := func(a, b file) int { return cmp.Or(cmp.Compare(sizes[a], sizes[b]), compareFiles(a, b)) }
	for _, target := range slices.SortedFunc(maps.Keys(names), bySize) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s.check(ctx, target, names[target], res)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for f, err := range s.errors {
		res.Errors = append(res.Errors, Error{f.root.Name(), f.path, err})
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

// resolveFound returns the file or folder that f, which has the name of some
// rules, stands for, and its size. If f is a link, it drops the rules for the other kind. That
// f is gone by now is an error: a running attack may have moved it.
func (s *Search) resolveFound(f file) (file, int64, error) {
	target, err := resolve(f)
	if err != nil {
		return file{}, 0, err
	}
	info, err := target.root.Lstat(target.path)
	if err != nil {
		return file{}, 0, err
	}
	if target != f {
		s.found[f] = slices.DeleteFunc(s.found[f], func(r *rule) bool { return r.folder != info.IsDir() })
	}
	return target, info.Size(), nil
}

// check adds to res which of the files names, all of them target or links to it,
// are traces.
func (s *Search) check(ctx context.Context, target file, names []file, res *Result) {
	texts := map[string]bool{} // each once, however many links there are
	open := false
	for _, f := range names {
		for _, r := range s.found[f] {
			open = open || !r.nameOnly()
			for _, t := range r.trace.Contains {
				texts[t] = true
			}
		}
	}
	var c *content
	if open {
		var err error
		if c, err = s.read(ctx, target, slices.Collect(maps.Keys(texts))); err != nil {
			for _, f := range names {
				s.errors[f] = err
			}
		}
	}
	for _, f := range names {
		res.add(f, s.found[f], func(r *rule) bool { return r.nameOnly() || c != nil && c.has(r.trace) })
	}
}

// add adds a finding for each of rules that f is a trace of.
func (res *Result) add(f file, rules []*rule, matches func(*rule) bool) {
	for _, r := range rules {
		if matches(r) {
			res.Findings = append(res.Findings, Finding{r.pack, r.trace, f.root.Name(), f.path})
		}
	}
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
