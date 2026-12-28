package report

import (
	"bytes"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/affectd/affectd/internal/display"
	"github.com/affectd/affectd/internal/inventory"
	"github.com/affectd/affectd/internal/store"
)

// maxPlaces is how many places of a package the text lists. A package can be in
// hundreds of projects, which would push the other findings off the screen.
const maxPlaces = 10

// maxEntries is how many entries each section lists, except for the compromised
// packages, which are all listed. One crafted file can hold thousands of the others,
// to push those off the screen.
const maxEntries = 50

var titles = map[severity]string{
	compromised: "COMPROMISED",
	exploited:   "EXPLOITED VULNERABILITIES",
	unclear:     "CHECK YOURSELF",
	withdrawn:   "WITHDRAWN",
}

// Text writes the report for a person to read. It returns [ErrNotMatched] if the
// scan wasn't matched yet, and then writes nothing.
func Text(w io.Writer, s *store.Snapshot) error {
	groups, err := groupBySeverity(s)
	if err != nil {
		return err
	}
	var b bytes.Buffer
	unknown, unsupported := splitServers(s.UnmatchedServers)
	for _, sev := range severities {
		limit, servers := maxEntries, []inventory.MCPServer(nil)
		switch sev {
		case compromised:
			limit = len(groups[sev])
		case unclear:
			servers = unknown // the user has to check these too
		}
		writeSection(&b, titles[sev], groups[sev], servers, limit)
	}
	if len(s.Findings)+len(unknown) > 0 {
		// The last lines are what is on the screen, however long the rest is.
		fmt.Fprintf(&b, "%d compromised, %d exploited, %d to check, %d withdrawn.\n",
			len(groups[compromised]), len(groups[exploited]), len(groups[unclear])+len(unknown), len(groups[withdrawn]))
	} else {
		where := ""
		if s.Scan.Unread+len(unsupported) > 0 {
			where = " in what could be checked"
		}
		fmt.Fprintf(&b, "No known malicious or exploited packages found%s.\n", where)
	}
	if n := len(unsupported); n > 0 {
		fmt.Fprintf(&b, "%s a program, container image or address that affectd doesn't check.\n", plural(n, "MCP server uses", "MCP servers use"))
	}
	if n := s.Scan.Unread; n > 0 {
		fmt.Fprintf(&b, "%s couldn't be read, so something may be missing.\n", plural(n, "file, folder or link", "files, folders or links"))
	}
	const minute = "2 January 2006, 15:04 UTC"
	fmt.Fprintf(&b, "Scanned %s on %s.\n", display.Line(s.Scan.Root), date(s.Scan.Finished, minute))
	fmt.Fprintf(&b, "Threat data from %s.\n", date(s.Scan.DataTime, minute))
	_, err = w.Write(b.Bytes())
	return err
}

// writeSection writes the packages of one severity and the servers whose package is
// unknown, if there are any, but no more than limit of them.
func writeSection(b *bytes.Buffer, title string, groups []group, servers []inventory.MCPServer, limit int) {
	count := len(groups) + len(servers)
	if count == 0 {
		return
	}
	fmt.Fprintf(b, "%s (%d)\n", title, count)
	groups = groups[:min(len(groups), limit)]
	for _, g := range groups {
		writePackage(b, g)
	}
	servers = servers[:min(len(servers), limit-len(groups))]
	for i := range servers {
		fmt.Fprintf(b, "  %s\n    Runs a package that affectd can't identify\n", serverText(&servers[i]))
	}
	if more := count - len(groups) - len(servers); more > 0 {
		fmt.Fprintf(b, "  and %d more, which are in the JSON report\n", more)
	}
	fmt.Fprintln(b)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func writePackage(b *bytes.Buffer, g group) {
	first := &g[0]
	version := " " + display.Line(first.Version)
	if first.Version == "" {
		version = ", version unknown"
	}
	fmt.Fprintf(b, "  %s%s (%s)\n", display.Line(first.Name), version, display.Line(string(first.Ecosystem)))
	for i := range g {
		f := &g[i].Finding
		fmt.Fprintf(b, "    %s: %s", reason(f), display.Line(f.Report))
		if f.SourcesDisagree {
			fmt.Fprint(b, " (sources disagree about this version)")
		}
		fmt.Fprintln(b)
	}
	label := "In: "
	place := func(text string) {
		fmt.Fprintf(b, "    %s%s\n", label, text)
		label = "    "
	}
	locations := first.Locations[:min(len(first.Locations), maxPlaces)]
	for _, l := range locations {
		place(display.Line(l))
	}
	servers := first.MCPServers[:min(len(first.MCPServers), maxPlaces-len(locations))]
	for i := range servers {
		place(serverText(&servers[i]))
	}
	if more := len(first.Locations) + len(first.MCPServers) - len(locations) - len(servers); more > 0 {
		place(fmt.Sprintf("and %d more", more))
	}
}

// reason says what a report means for the package.
func reason(f *store.Finding) string {
	malicious := f.Kind == store.Malicious
	switch {
	case f.Withdrawn != 0 && malicious:
		return "Reported as malicious, but that was withdrawn on " + date(f.Withdrawn, "2 January 2006")
	case f.Withdrawn != 0:
		return "Reported as having an exploited vulnerability, but that was withdrawn on " + date(f.Withdrawn, "2 January 2006")
	case f.VersionUnclear && malicious:
		return "May be malicious, depending on its version"
	case f.VersionUnclear:
		return "May have a vulnerability that attackers are using, depending on its version"
	case malicious:
		return "Reported as malicious"
	default:
		return "Has a vulnerability that attackers are using"
	}
}

func serverText(m *inventory.MCPServer) string {
	text := "MCP server " + strconv.Quote(display.Line(m.Name)) + " in " + display.Line(m.Source)
	if m.Project != "" {
		text += ", for " + display.Line(m.Project)
	}
	return text
}

// date formats a time in Unix seconds. One in the threat data or in an altered
// database can be any number.
func date(seconds int64, layout string) string {
	const year10000 = 253_402_300_800
	if seconds <= 0 || seconds >= year10000 {
		return "an unknown date"
	}
	return time.Unix(seconds, 0).UTC().Format(layout)
}
