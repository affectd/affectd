package trace

import (
	"path"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"

	"github.com/affectd/affectd/internal/campaign"
)

// walked reports whether a walk finds the place, which can be anywhere. The other
// places have a known path.
func walked(p campaign.Place) bool {
	switch p {
	case campaign.Project, campaign.NodeModules, campaign.SitePackages, campaign.Extensions:
		return true
	default:
		return false
	}
}

// isPlace reports whether the folder dir, relative to a scan root, is a place of
// the kind p. Tools find these folders in any case on macOS and Windows, and a
// Linux folder that differs only in case is no reason to skip a trace.
func isPlace(p campaign.Place, dir string) bool {
	switch p {
	case campaign.NodeModules:
		return fold(path.Base(dir)) == "node_modules"
	case campaign.SitePackages:
		return isSitePackages(fold(path.Base(dir)))
	case campaign.Extensions:
		// Such as .vscode/extensions. Editors built on VS Code have their own, not
		// all of them in a folder that is easy to recognise.
		return fold(path.Base(dir)) == "extensions"
	default:
		return !inPackage(dir)
	}
}

func isSitePackages(name string) bool {
	return name == "site-packages" || name == "dist-packages"
}

// inPackage reports whether dir is a folder of installed packages or in one.
func inPackage(dir string) bool {
	for name := range strings.SplitSeq(dir, "/") {
		if name = fold(name); name == "node_modules" || isSitePackages(name) {
			return true
		}
	}
	return false
}

// fold returns a form of name that is the same for all names that macOS or
// Windows takes for one file. Lower case isn't enough: macOS also opens
// settings.json for a name with a long s (ſ), and for each way to write an é. If
// it goes further than a system does, a file is only checked for nothing.
func fold(name string) string {
	for i := range len(name) {
		if name[i] >= utf8.RuneSelf {
			return norm.NFD.String(cases.Fold().String(norm.NFD.String(name)))
		}
	}
	return strings.ToLower(name)
}

// match reports whether name is what pattern describes, where a * stands for any
// text. No other character is special. It never goes back in name, so a name
// can't make it slow.
func match(pattern, name string) bool {
	first, rest, star := strings.Cut(pattern, "*")
	if !star {
		return pattern == name
	}
	name, ok := strings.CutPrefix(name, first)
	if !ok {
		return false
	}
	for {
		part, after, more := strings.Cut(rest, "*")
		if !more {
			return strings.HasSuffix(name, part)
		}
		i := strings.Index(name, part)
		if i < 0 {
			return false
		}
		name, rest = name[i+len(part):], after
	}
}
