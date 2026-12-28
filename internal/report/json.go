package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/affectd/affectd/internal/display"
	"github.com/affectd/affectd/internal/inventory"
	"github.com/affectd/affectd/internal/store"
)

// formatVersion changes only when a script that reads the format correctly could
// break. A new field or severity isn't such a change; see docs/scan-json.md.
const formatVersion = 1

type jsonReport struct {
	FormatVersion         int            `json:"format_version"`
	Scan                  jsonScan       `json:"scan"`
	ThreatData            jsonThreatData `json:"threat_data"`
	Packages              []jsonPackage  `json:"packages"`
	UnknownMCPServers     []jsonServer   `json:"unknown_mcp_servers"`
	UnsupportedMCPServers []jsonServer   `json:"unsupported_mcp_servers"`
}

type jsonScan struct {
	Root       string `json:"root"`
	FinishedAt int64  `json:"finished_at"`
	Unread     int    `json:"unread"`
}

type jsonThreatData struct {
	BuiltAt int64 `json:"built_at"`
}

type jsonPackage struct {
	Severity   severity            `json:"severity"`
	Ecosystem  inventory.Ecosystem `json:"ecosystem"`
	Name       string              `json:"name"`
	Version    string              `json:"version"`
	Reports    []jsonFinding       `json:"reports"`
	Locations  []string            `json:"locations"`
	MCPServers []jsonServer        `json:"mcp_servers"`
}

type jsonFinding struct {
	ID              string     `json:"id"`
	Kind            store.Kind `json:"kind"`
	Severity        severity   `json:"severity"`
	Source          string     `json:"source"`
	SourcesDisagree bool       `json:"sources_disagree"`
	WithdrawnAt     int64      `json:"withdrawn_at"`
}

type jsonServer struct {
	Name    string `json:"name"`
	Source  string `json:"source"`
	Project string `json:"project"`
}

// JSON writes the report as JSON. Hidden characters are escaped, so that it is safe
// to print. Only bytes that aren't UTF-8 are lost: they become U+FFFD. It returns [ErrNotMatched] if the scan wasn't
// matched yet, and then writes nothing.
func JSON(w io.Writer, s *store.Snapshot) error {
	groups, err := groupBySeverity(s)
	if err != nil {
		return err
	}
	unknown, unsupported := splitServers(s.UnmatchedServers)
	r := jsonReport{
		FormatVersion:         formatVersion,
		Scan:                  jsonScan{Root: s.Scan.Root, FinishedAt: s.Scan.Finished, Unread: s.Scan.Unread},
		ThreatData:            jsonThreatData{BuiltAt: s.Scan.DataTime},
		Packages:              []jsonPackage{},
		UnknownMCPServers:     jsonServers(unknown),
		UnsupportedMCPServers: jsonServers(unsupported),
	}
	for _, sev := range severities {
		for _, g := range groups[sev] {
			r.Packages = append(r.Packages, jsonPackageOf(sev, g))
		}
	}
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false) // this isn't put into a web page
	e.SetIndent("", "  ")
	if err := e.Encode(r); err != nil {
		return err
	}
	_, err = w.Write(escapeHidden(b.Bytes()))
	return err
}

func jsonPackageOf(sev severity, g group) jsonPackage {
	first := &g[0]
	p := jsonPackage{
		Severity: sev, Ecosystem: first.Ecosystem, Name: first.Name, Version: first.Version,
		Reports:    make([]jsonFinding, 0, len(g)),
		Locations:  append([]string{}, first.Locations...), // [] and not null
		MCPServers: jsonServers(first.MCPServers),
	}
	for i := range g {
		f := &g[i].Finding
		p.Reports = append(p.Reports, jsonFinding{f.Report, f.Kind, severityOf(f), f.Source, f.SourcesDisagree, f.Withdrawn})
	}
	return p
}

func jsonServers(servers []inventory.MCPServer) []jsonServer {
	list := make([]jsonServer, 0, len(servers))
	for i := range servers {
		list = append(list, jsonServer{servers[i].Name, servers[i].Source, servers[i].Project})
	}
	return list
}

// escapeHidden escapes the hidden characters that encoding/json leaves as they are:
// all but those below the space. In JSON, such characters are only in strings.
func escapeHidden(b []byte) []byte {
	escaped := make([]byte, 0, len(b))
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		switch {
		case r < 0x7f || !display.Hidden(r):
			escaped = append(escaped, b[:size]...)
		case r > 0xffff:
			high, low := utf16.EncodeRune(r)
			escaped = fmt.Appendf(escaped, `\u%04x\u%04x`, high, low)
		default:
			escaped = fmt.Appendf(escaped, `\u%04x`, r)
		}
		b = b[size:]
	}
	return escaped
}
