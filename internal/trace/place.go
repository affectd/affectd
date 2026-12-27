package trace

import (
	"path"
	"strings"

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
	base := strings.ToLower(path.Base(dir))
	switch p {
	case campaign.NodeModules:
		return base == "node_modules"
	case campaign.SitePackages:
		return base == "site-packages" || base == "dist-packages"
	case campaign.Extensions:
		// Such as .vscode/extensions. Every editor built on VS Code has its own.
		return base == "extensions" && strings.HasPrefix(path.Base(path.Dir(dir)), ".") && path.Dir(dir) != "."
	default:
		return !inPackage(dir)
	}
}

// inPackage reports whether dir is a folder of installed packages or in one.
func inPackage(dir string) bool {
	for name := range strings.SplitSeq(dir, "/") {
		switch strings.ToLower(name) {
		case "node_modules", "site-packages", "dist-packages":
			return true
		}
	}
	return false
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
