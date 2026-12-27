package campaign

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

const (
	maxNameLen = 100
	maxPathLen = 512
	maxTextLen = 500
	maxEntries = 64 // in each list
	maxStars   = 4  // in a path, because each one multiplies the files to look at
	// minContainsLen is for the longest text of a trace. Shorter ones, such as
	// "function", are in ordinary files too.
	minContainsLen = 16

	emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

var (
	// idPattern is for a pack's ID and the names of its references.
	idPattern     = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)
	sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// windowsPattern matches names that Windows reads as something else: a drive
	// or stream, a device, or the name without the dots and spaces at its end.
	windowsPattern = regexp.MustCompile(`(?i)[:<>"|?]|[. ]$|^(?:con|prn|aux|nul|conin\$|conout\$|(?:com|lpt)[0-9¹²³]) *(?:\.|$)`)
)

// places holds the systems that have each place.
var places = map[Place][]OS{
	Home:         {MacOS, Linux, Windows},
	Project:      {MacOS, Linux, Windows},
	NodeModules:  {MacOS, Linux, Windows},
	SitePackages: {MacOS, Linux, Windows},
	Extensions:   {MacOS, Linux, Windows},
	Temp:         {MacOS, Linux, Windows},
	Library:      {MacOS},
	AppData:      {Windows},
	LocalAppData: {Windows},
	ProgramData:  {Windows},
}

// checkVisible refuses characters that would show a reviewer something else than
// what is read, in comments too.
func checkVisible(file []byte) error {
	if !utf8.Valid(file) {
		return errors.New("the file isn't UTF-8")
	}
	for i, line := range bytes.Split(file, []byte("\n")) {
		if bytes.ContainsFunc(line, invisible) {
			return fmt.Errorf("line %d: has a character that can't be seen, such as a tab or a Windows line break", i+1)
		}
	}
	return nil
}

func invisible(r rune) bool {
	const blankBraille = '\u2800'
	return !unicode.IsPrint(r) || r == blankBraille ||
		unicode.In(r, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point)
}

// checkNode refuses YAML that reads as something else than it seems to. An empty
// condition would be the same as none, and match more files.
func checkNode(n *yaml.Node) error {
	switch {
	case n.Kind == yaml.AliasNode, n.Anchor != "", n.Style&yaml.TaggedStyle != 0, n.Tag == "!!merge":
		return fmt.Errorf("line %d: anchors, aliases and tags aren't allowed", n.Line)
	case n.Tag == "!!null", n.Kind != yaml.ScalarNode && len(n.Content) == 0:
		return fmt.Errorf("line %d: empty; leave the field out instead", n.Line)
	case n.LineComment != "":
		return fmt.Errorf("line %d: a comment needs its own line, and a text with # needs quotes", n.Line)
	}
	for _, child := range n.Content {
		if err := checkNode(child); err != nil {
			return err
		}
	}
	return nil
}

func (p *Pack) check(name string) error {
	var errs []error
	if len(p.ID) > maxNameLen || !idPattern.MatchString(p.ID) {
		errs = append(errs, fmt.Errorf("id %+q isn't lower-case words with hyphens", p.ID))
	}
	// The id also names the pack's fixture folder, next to the clean machine's.
	if p.ID == "clean" || windowsPattern.MatchString(p.ID) {
		errs = append(errs, fmt.Errorf("id %+q can't be a pack's file and fixture folder", p.ID))
	}
	if name != p.ID+".yaml" {
		errs = append(errs, fmt.Errorf("the file %+q isn't named after the id %+q", name, p.ID))
	}
	if err := checkText(p.Name, maxNameLen); err != nil {
		errs = append(errs, fmt.Errorf("name: %w", err))
	}
	errs = append(errs, checkReferences(p.References), checkCount("traces", len(p.Traces)))
	if len(p.Traces) == 0 {
		errs = append(errs, errors.New("there are no traces"))
	} else if !slices.ContainsFunc(p.Traces, func(t Trace) bool { return len(t.SHA256) == 0 }) {
		errs = append(errs, errors.New("every trace has sha256, so no made-up fixture can test the pack"))
	}
	persistent := false
	for i := range p.Traces {
		t := &p.Traces[i]
		persistent = persistent || t.Persistence
		for _, err := range t.check(p.References) {
			errs = append(errs, fmt.Errorf("trace %d, %+q: %w", i+1, t.Path, err))
		}
	}
	errs = append(errs, p.Response.check(persistent))
	return errors.Join(errs...)
}

func checkReferences(references map[string]string) error {
	errs := []error{checkCount("references", len(references))}
	for _, name := range slices.Sorted(maps.Keys(references)) {
		if len(name) > maxNameLen || !idPattern.MatchString(name) {
			errs = append(errs, fmt.Errorf("reference %+q isn't lower-case words with hyphens", name))
		}
		if err := checkURL(references[name]); err != nil {
			errs = append(errs, fmt.Errorf("reference %+q: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

func (t *Trace) check(references map[string]string) []error {
	var errs []error
	if systems, ok := places[t.In]; !ok {
		errs = append(errs, fmt.Errorf("unknown place %+q", t.In))
	} else {
		for _, os := range t.OS {
			if !slices.Contains(systems, os) {
				errs = append(errs, fmt.Errorf("%+q isn't a system with the place %+q", os, t.In))
			}
		}
	}
	if err := checkPath(t.In, t.Path); err != nil {
		errs = append(errs, fmt.Errorf("path: %w", err))
	}
	errs = append(errs, t.checkHashes()...)
	errs = append(errs, t.checkContains()...)
	if err := t.checkConditions(); err != nil {
		errs = append(errs, err)
	}
	if len(t.Sources) == 0 {
		errs = append(errs, errors.New("there are no sources"))
	}
	for _, s := range t.Sources {
		if _, ok := references[s]; !ok {
			errs = append(errs, fmt.Errorf("source %+q isn't in references", s))
		}
	}
	for _, err := range []error{
		checkCount("os", len(t.OS)), checkCount("sha256", len(t.SHA256)),
		checkCount("contains", len(t.Contains)), checkCount("sources", len(t.Sources)),
	} {
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

func (t *Trace) checkHashes() []error {
	var errs []error
	for _, h := range t.SHA256 {
		switch {
		case !sha256Pattern.MatchString(h):
			errs = append(errs, fmt.Errorf("sha256 %+q isn't 64 lower-case hex digits", h))
		case h == emptySHA256:
			errs = append(errs, errors.New("sha256 is the hash of an empty file, which clean machines have too"))
		}
	}
	return errs
}

func (t *Trace) checkContains() []error {
	var errs []error
	longest := 0
	for _, text := range t.Contains {
		if err := checkText(text, maxTextLen); err != nil {
			errs = append(errs, fmt.Errorf("contains: %w", err))
		}
		longest = max(longest, utf8.RuneCountInString(text))
	}
	if len(t.Contains) > 0 && longest < minContainsLen {
		errs = append(errs, fmt.Errorf("contains: one text needs at least %d characters", minContainsLen))
	}
	return errs
}

// checkConditions checks that the fields that say something about the file fit
// together.
func (t *Trace) checkConditions() error {
	hasContent := len(t.SHA256) > 0 || len(t.Contains) > 0
	switch {
	case t.Change != Created && t.Change != Edited:
		return fmt.Errorf("change %+q isn't created or edited", t.Change)
	case strings.HasSuffix(t.Path, "/") && (hasContent || t.Change == Edited):
		return errors.New("a folder can only be created, and has no sha256 or contains")
	case t.Change == Edited && !hasContent:
		return errors.New("edited needs sha256 or contains")
	case strings.Contains(t.Path, "*") && !hasContent:
		return errors.New("a path with * needs sha256 or contains")
	}
	return nil
}

func checkPath(in Place, path string) error {
	if err := checkText(path, maxPathLen); err != nil {
		return err
	}
	if strings.Contains(path, `\`) {
		return errors.New(`has a \; use /`)
	}
	if strings.Contains(path, "**") {
		return errors.New("has **, but a * stays within one name")
	}
	if strings.Count(path, "*") > maxStars {
		return fmt.Errorf("has more than %d *", maxStars)
	}
	if strings.HasPrefix(path, "*/") && in != NodeModules && in != SitePackages && in != Extensions {
		return fmt.Errorf("starts with every folder of %+q", in)
	}
	for name := range strings.SplitSeq(strings.TrimSuffix(path, "/"), "/") {
		switch name {
		case "", ".", "..", "~":
			return fmt.Errorf("isn't below the place, or has the needless part %+q", name)
		}
		if windowsPattern.MatchString(name) {
			return fmt.Errorf("%+q means something else on Windows", name)
		}
	}
	return nil
}

func (r *Response) check(persistent bool) error {
	var errs []error
	for _, phase := range []struct {
		name     string
		steps    []string
		required bool
	}{
		{"remove_persistence", r.RemovePersistence, persistent},
		{"revoke_credentials", r.RevokeCredentials, false},
		{"look_for_abuse", r.LookForAbuse, false},
		{"clean_up", r.CleanUp, true},
		{"verify", r.Verify, true},
	} {
		if phase.required && len(phase.steps) == 0 {
			errs = append(errs, fmt.Errorf("%s has no steps", phase.name))
		}
		errs = append(errs, checkCount(phase.name, len(phase.steps)))
		for _, step := range phase.steps {
			if err := checkStep(step); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", phase.name, err))
			}
		}
	}
	return errors.Join(errs...)
}

func checkStep(step string) error {
	if strings.Contains(step, "://") {
		return fmt.Errorf("%+q has a link, and links belong in references", step)
	}
	return checkText(step, maxTextLen)
}

func checkCount(field string, n int) error {
	if n > maxEntries {
		return fmt.Errorf("%s: %d entries, and the limit is %d", field, n, maxEntries)
	}
	return nil
}

func checkURL(ref string) error {
	if err := checkText(ref, maxTextLen); err != nil {
		return err
	}
	// Letters outside ASCII can look like others, and never need to be in a URL.
	notASCII := strings.ContainsFunc(ref, func(r rune) bool { return r > unicode.MaxASCII })
	u, err := url.Parse(ref)
	if err != nil || notASCII || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return fmt.Errorf("%+q isn't an https URL", ref)
	}
	return nil
}

// checkText checks a text that users may see: one line, without characters that
// can't be seen.
func checkText(s string, limit int) error {
	switch {
	case strings.TrimSpace(s) == "":
		return errors.New("empty")
	case strings.TrimSpace(s) != s:
		return fmt.Errorf("%+q has spaces around it", s)
	case len(s) > limit:
		return fmt.Errorf("%d bytes, and the limit is %d", len(s), limit)
	case strings.ContainsFunc(s, invisible):
		return fmt.Errorf("%+q has a line break or a character that can't be seen", s)
	}
	return nil
}
