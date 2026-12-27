package build

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/affectd/affectd/internal/data"
	"github.com/affectd/affectd/internal/data/datapb"
	"github.com/affectd/affectd/internal/data/datatest"
)

var testNow = time.Date(2026, 12, 27, 12, 17, 0, 0, time.UTC)

// upstream is a fake of every source, with one valid report in each.
type upstream struct {
	npm, pypi, vscode map[string]string // file name in the ZIP file to content
	kev               string
	modified          map[string]time.Time // path to Last-Modified, if not an hour ago
	previous          []byte               // the latest release
	status            map[string]int       // path to the status to answer with
	truncate          string               // path whose body is cut short
	damage            string               // text to overwrite in the ZIP files
}

func newUpstream() *upstream {
	return &upstream{
		npm: map[string]string{
			"MAL-2026-1.json": malicious("MAL-2026-1", "npm", "evil"),
		},
		pypi: map[string]string{
			"MAL-2026-2.json": malicious("MAL-2026-2", "PyPI", "evil-py"),
		},
		vscode: map[string]string{
			"MAL-2026-3.json": malicious("MAL-2026-3", "VSCode:https://open-vsx.org", "evilpub.evil"),
		},
		kev:      `{"count":1,"vulnerabilities":[{"cveID":"CVE-2026-1000","dateAdded":"2026-12-01"}]}`,
		modified: map[string]time.Time{},
		status:   map[string]int{},
	}
}

func malicious(id, ecosystem, name string) string {
	return fmt.Sprintf(`{"id":%q,"published":"2026-12-20T00:00:00Z","summary":"Malicious code","affected":[`+
		`{"package":{"ecosystem":%q,"name":%q},"versions":["1.0.0"]}]}`, id, ecosystem, name)
}

func (u *upstream) serve(t *testing.T) *builder {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body []byte
		switch r.URL.Path {
		case "/npm/all.zip":
			body = zipOf(t, u.npm)
		case "/PyPI/all.zip":
			body = zipOf(t, u.pypi)
		case "/VSCode/all.zip":
			body = zipOf(t, u.vscode)
		case "/kev.json":
			body = []byte(u.kev)
		}
		modified, ok := u.modified[r.URL.Path]
		if !ok {
			modified = testNow.Add(-time.Hour)
		}
		w.Header().Set("Last-Modified", modified.Format(http.TimeFormat))
		if s := u.status[r.URL.Path]; s != 0 {
			w.Header().Set("Location", "/npm/all.zip")
			w.WriteHeader(s)
			return
		}
		if u.damage != "" {
			body = bytes.ReplaceAll(body, []byte(u.damage), bytes.Repeat([]byte("x"), len(u.damage)))
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		if u.truncate == r.URL.Path {
			body = body[:len(body)/2]
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return &builder{
		client: newClient(), osv: srv.URL, kev: srv.URL + "/kev.json",
		now: func() time.Time { return testNow },
		latest: func(_ context.Context, dir string) error {
			if u.previous == nil {
				return errors.New("no release")
			}
			if err := os.Mkdir(dir, 0o700); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(dir, data.FileName), u.previous, 0o600)
		},
	}
}

func zipOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for name, content := range files { // in map order, so tests also show that order doesn't matter
		f, err := w.CreateHeader(&zip.FileHeader{Name: name}) // stored, so that a test can damage it
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// decode reads file with the code devices use.
func decode(t *testing.T, file []byte) (*datapb.Header, []*datapb.Record) {
	t.Helper()
	var recs []*datapb.Record
	h, err := data.Decode(t.Context(), bytes.NewReader(file), func(r *datapb.Record) error {
		recs = append(recs, proto.CloneOf(r))
		return nil
	})
	if err != nil {
		t.Fatalf("devices refuse the file: %v", err)
	}
	return h, recs
}

// checkRecords compares recs with want, one protojson record for each.
func checkRecords(t *testing.T, recs []*datapb.Record, want ...string) {
	t.Helper()
	if len(recs) != len(want) {
		t.Errorf("got %d records, want %d: %v", len(recs), len(want), recs)
		return
	}
	for i, w := range want {
		r := new(datapb.Record)
		if err := protojson.Unmarshal([]byte(w), r); err != nil {
			t.Fatal(err)
		}
		if !proto.Equal(recs[i], r) {
			t.Errorf("record %d:\n got %v\nwant %v", i, recs[i], r)
		}
	}
}

// checkError checks that err contains want, or is nil if want is empty.
func checkError(t *testing.T, err error, want string) {
	t.Helper()
	if want == "" && err != nil {
		t.Errorf("error = %v, want none", err)
	}
	if want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
		t.Errorf("error = %v, want one containing %q", err, want)
	}
}

func TestBuild(t *testing.T) {
	u := newUpstream()
	b := u.serve(t)
	file, _, err := b.build(t.Context(), t.TempDir(), Options{First: true})
	if err != nil {
		t.Fatal(err)
	}
	h, recs := decode(t, file)
	want := &datapb.Header{
		FormatMajor: 1, GeneratedAt: testNow.Unix(), RecordCount: 3,
		Sources: []*datapb.Source{{Name: "osv", RetrievedAt: testNow.Unix()}, {Name: "cisa-kev", RetrievedAt: testNow.Unix()}},
	}
	if !proto.Equal(h, want) {
		t.Errorf("header = %v, want %v", h, want)
	}
	checkRecords(t, recs,
		`{"id":"MAL-2026-2","kind":"KIND_MALICIOUS","ecosystem":"PyPI","name":"evil-py","summary":"Malicious code","published":"1797724800","affected":[{"source":"openssf","versions":["1.0.0"]}]}`,
		`{"id":"MAL-2026-3","kind":"KIND_MALICIOUS","ecosystem":"VSCode:https://open-vsx.org","name":"evilpub.evil","summary":"Malicious code","published":"1797724800","affected":[{"source":"openssf","versions":["1.0.0"]}]}`,
		`{"id":"MAL-2026-1","kind":"KIND_MALICIOUS","ecosystem":"npm","name":"evil","summary":"Malicious code","published":"1797724800","affected":[{"source":"openssf","versions":["1.0.0"]}]}`,
	)

	again, _, err := b.build(t.Context(), t.TempDir(), Options{First: true})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(file, again) {
		t.Error("the same sources gave a different file")
	}
}

// Each case adds one or more reports to the npm or PyPI source and gives the
// records they become.
func TestBuildReports(t *testing.T) {
	const evil = `{"ecosystem":"npm","name":"x"}`
	tests := []struct {
		name string
		npm  map[string]string
		pypi map[string]string
		want []string
	}{
		{
			name: "every range event",
			npm: map[string]string{"MAL-1.json": `{"id":"MAL-1","affected":[{"package":` + evil + `,"ranges":[
				{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"1.2.0"},{"introduced":"2.0.0"},{"last_affected":"2.1.0"},{"limit":"3.0.0"}]},
				{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0.1"}]}]}]}`},
			want: []string{`{"id":"MAL-1","kind":"KIND_MALICIOUS","ecosystem":"npm","name":"x","affected":[{"source":"openssf","ranges":[
				{"type":"RANGE_TYPE_SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"1.2.0"},{"introduced":"2.0.0"},{"lastAffected":"2.1.0"},{"limit":"3.0.0"}]},
				{"type":"RANGE_TYPE_ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0.1"}]}]}]}`},
		},
		{
			name: "one package listed twice is one affected entry, because the first entry decides",
			npm: map[string]string{"MAL-1.json": `{"id":"MAL-1","affected":[
				{"package":` + evil + `,"versions":["1.0.0"]},{"package":` + evil + `,"versions":["2.0.0"]}]}`},
			want: []string{`{"id":"MAL-1","kind":"KIND_MALICIOUS","ecosystem":"npm","name":"x","affected":[{"source":"openssf","versions":["1.0.0","2.0.0"]}]}`},
		},
		{
			name: "two packages are two records",
			npm: map[string]string{"MAL-1.json": `{"id":"MAL-1","affected":[
				{"package":{"ecosystem":"npm","name":"y"},"versions":["2.0.0"]},{"package":` + evil + `,"versions":["1.0.0"]}]}`},
			want: []string{
				`{"id":"MAL-1","kind":"KIND_MALICIOUS","ecosystem":"npm","name":"x","affected":[{"source":"openssf","versions":["1.0.0"]}]}`,
				`{"id":"MAL-1","kind":"KIND_MALICIOUS","ecosystem":"npm","name":"y","affected":[{"source":"openssf","versions":["2.0.0"]}]}`,
			},
		},
		{
			name: "a withdrawn report is a tombstone",
			npm: map[string]string{"MAL-1.json": `{"id":"MAL-1","published":"2026-12-20T00:00:00Z","withdrawn":"2026-12-21T00:00:00Z","summary":"False positive",
				"affected":[{"package":` + evil + `,"versions":["1.0.0"]}]}`},
			want: []string{`{"id":"MAL-1","kind":"KIND_MALICIOUS","ecosystem":"npm","name":"x","summary":"False positive","published":"1797724800","withdrawn":"1797811200"}`},
		},
		{
			name: "a list of versions is dropped when the report covers every version",
			npm: map[string]string{"MAL-1.json": `{"id":"MAL-1","affected":[{"package":` + evil + `,"versions":[` + strings.Repeat(`"1.0.0",`, 20_000) + `"2.0.0"],
				"ranges":[{"type":"SEMVER","events":[{"introduced":"0"}]}]}]}`},
			want: []string{`{"id":"MAL-1","kind":"KIND_MALICIOUS","ecosystem":"npm","name":"x","affected":[{"source":"openssf","ranges":[{"type":"RANGE_TYPE_SEMVER","events":[{"introduced":"0"}]}]}]}`},
		},
		{
			name: "commit ranges are skipped, because no installed package has a commit",
			npm: map[string]string{"MAL-1.json": `{"id":"MAL-1","affected":[{"package":` + evil + `,"versions":["1.0.0"],
				"ranges":[{"type":"GIT","events":[{"introduced":"0"}]}]}]}`},
			want: []string{`{"id":"MAL-1","kind":"KIND_MALICIOUS","ecosystem":"npm","name":"x","affected":[{"source":"openssf","versions":["1.0.0"]}]}`},
		},
		{
			name: "a vulnerability that CISA lists, with the ecosystem's own database first",
			pypi: map[string]string{
				"GHSA-a.json": `{"id":"GHSA-a","aliases":["PYSEC-1","CVE-2026-1000"],"summary":"From GitHub","published":"2026-12-19T00:00:00Z","affected":[
					{"package":{"ecosystem":"PyPI","name":"lib"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]},
					{"package":{"ecosystem":"npm","name":"other"},"versions":["1.0.0"]}]}`,
				"PYSEC-1.json": `{"id":"PYSEC-1","aliases":["CVE-2026-1000","GHSA-a"],"published":"2026-12-20T00:00:00Z","affected":[
					{"package":{"ecosystem":"PyPI","name":"lib"},"versions":["1.0"]}]}`,
			},
			want: []string{`{"id":"PYSEC-1","aliases":["CVE-2026-1000","GHSA-a"],"kind":"KIND_EXPLOITED_VULNERABILITY","ecosystem":"PyPI","name":"lib","summary":"From GitHub","published":"1797724800",
				"affected":[{"source":"pypa","versions":["1.0"]},{"source":"ghsa","ranges":[{"type":"RANGE_TYPE_ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]}],
				"exploited":[{"source":"cisa-kev","reportedAt":"1796083200"}]}`},
		},
		{
			name: "a bounded range decides over an open-ended one from the same database",
			pypi: map[string]string{
				"PYSEC-1.json": `{"id":"PYSEC-1","aliases":["CVE-2026-1000"],"affected":[{"package":{"ecosystem":"PyPI","name":"lib"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`,
				"PYSEC-2.json": `{"id":"PYSEC-2","aliases":["CVE-2026-1000"],"affected":[{"package":{"ecosystem":"PyPI","name":"lib"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]}]}`,
			},
			want: []string{`{"id":"PYSEC-2","aliases":["CVE-2026-1000","PYSEC-1"],"kind":"KIND_EXPLOITED_VULNERABILITY","ecosystem":"PyPI","name":"lib",
				"affected":[{"source":"pypa","ranges":[{"type":"RANGE_TYPE_ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0"}]}]},{"source":"pypa","ranges":[{"type":"RANGE_TYPE_ECOSYSTEM","events":[{"introduced":"0"}]}]}],
				"exploited":[{"source":"cisa-kev","reportedAt":"1796083200"}]}`},
		},
		{
			name: "a withdrawn duplicate doesn't withdraw the vulnerability",
			pypi: map[string]string{
				"PYSEC-1.json": `{"id":"PYSEC-1","aliases":["CVE-2026-1000"],"withdrawn":"2026-12-21T00:00:00Z","affected":[{"package":{"ecosystem":"PyPI","name":"lib"},"versions":["1.0"]}]}`,
				"GHSA-a.json":  `{"id":"GHSA-a","aliases":["CVE-2026-1000"],"affected":[{"package":{"ecosystem":"PyPI","name":"lib"},"versions":["1.0"]}]}`,
			},
			want: []string{`{"id":"GHSA-a","aliases":["CVE-2026-1000"],"kind":"KIND_EXPLOITED_VULNERABILITY","ecosystem":"PyPI","name":"lib","affected":[{"source":"ghsa","versions":["1.0"]}],"exploited":[{"source":"cisa-kev","reportedAt":"1796083200"}]}`},
		},
		{
			name: "a vulnerability is withdrawn once every report of it is",
			npm: map[string]string{
				"GHSA-a.json": `{"id":"GHSA-a","aliases":["CVE-2026-1000"],"withdrawn":"2026-12-21T00:00:00Z","affected":[{"package":` + evil + `,"versions":["1.0"]}]}`,
			},
			want: []string{`{"id":"GHSA-a","aliases":["CVE-2026-1000"],"kind":"KIND_EXPLOITED_VULNERABILITY","ecosystem":"npm","name":"x","withdrawn":"1797811200","exploited":[{"source":"cisa-kev","reportedAt":"1796083200"}]}`},
		},
		{
			name: "left out: not exploited, and databases that NOTICE doesn't list",
			npm: map[string]string{
				"GHSA-a.json": `{"id":"GHSA-a","aliases":["CVE-2026-9"],"affected":[{"package":` + evil + `,"versions":["1.0"]}]}`,
				"SNYK-1.json": `{"id":"SNYK-1","aliases":["CVE-2026-1000"],"affected":[{"package":` + evil + `,"versions":["1.0"]}]}`,
			},
		},
		{
			name: "left out: reports that devices would refuse or couldn't use",
			npm: map[string]string{
				"MAL-1.json":  `not JSON`,
				"MAL-2.json":  malicious("MAL-99", "npm", "wrong-id"),
				"MAL-3.json":  malicious("MAL-3", "npm", strings.Repeat("n", 513)),
				"MAL-4.json":  malicious("MAL-4", "npm", ""),
				"MAL-5.json":  `{"id":"MAL-5","affected":[{"package":` + evil + `,"ranges":[{"type":"NEW","events":[{"introduced":"0"}]}]}]}`,
				"MAL-6.json":  `{"id":"MAL-6","affected":[{"package":` + evil + `,"ranges":[{"type":"SEMVER","events":[{}]}]}]}`,
				"MAL-7.json":  `{"id":"MAL-7","affected":[{"package":` + evil + `}]}`,
				"MAL-8.json":  `{"id":"MAL-8","withdrawn":"yesterday","affected":[{"package":` + evil + `,"versions":["1.0.0"]}]}`,
				"MAL-9.json":  `{"id":"MAL-9","affected":[{"package":` + evil + `,"versions":["` + strings.Repeat("1", 257) + `"]}]}`,
				"MAL-13.json": malicious("MAL-13", "npm:x", "x"),
				"MAL-10.json": `{"id":"MAL-10","summary":"` + strings.Repeat("a", maxReportSize) + `"}`,
				"MAL-11.json": malicious("MAL-11", "Go", "another-ecosystem"),
				"MAL-12.json": `{"id":"MAL-12","withdrawn":"1970-01-01T00:00:00Z","affected":[{"package":` + evil + `,"versions":["1.0.0"]}]}`,
			},
		},
		{
			name: "a package that can't be used doesn't take the report's others with it",
			npm: map[string]string{"MAL-1.json": `{"id":"MAL-1","affected":[
				{"package":{"ecosystem":"npm","name":"` + strings.Repeat("n", 513) + `"},"versions":["1.0.0"]},
				{"package":{"ecosystem":"npm","name":"no-versions"}},
				{"package":` + evil + `,"versions":["1.0.0"]}]}`},
			want: []string{`{"id":"MAL-1","kind":"KIND_MALICIOUS","ecosystem":"npm","name":"x","affected":[{"source":"openssf","versions":["1.0.0"]}]}`},
		},
		{
			name: "a version that is too long doesn't hide the others",
			npm:  map[string]string{"MAL-1.json": `{"id":"MAL-1","affected":[{"package":` + evil + `,"versions":["1.2.3","1.2.4-` + strings.Repeat("a", 256) + `"]}]}`},
			want: []string{`{"id":"MAL-1","kind":"KIND_MALICIOUS","ecosystem":"npm","name":"x","affected":[{"source":"openssf","versions":["1.2.3"]}]}`},
		},
		{
			name: "an unusable report of a vulnerability doesn't hide a good one",
			pypi: map[string]string{
				"PYSEC-1.json": `{"id":"PYSEC-1","aliases":["CVE-2026-1000"],"affected":[{"package":{"ecosystem":"PyPI","name":"lib"},"versions":["` + strings.Repeat("1", 257) + `"]}]}`,
				"GHSA-a.json":  `{"id":"GHSA-a","aliases":["CVE-2026-1000"],"affected":[{"package":{"ecosystem":"PyPI","name":"lib"},"versions":["1.0"]}]}`,
			},
			want: []string{`{"id":"GHSA-a","aliases":["CVE-2026-1000"],"kind":"KIND_EXPLOITED_VULNERABILITY","ecosystem":"PyPI","name":"lib","affected":[{"source":"ghsa","versions":["1.0"]}],"exploited":[{"source":"cisa-kev","reportedAt":"1796083200"}]}`},
		},
		{
			name: "two spellings of a PyPI name are one package",
			pypi: map[string]string{
				"PYSEC-1.json": `{"id":"PYSEC-1","aliases":["CVE-2026-1000"],"affected":[{"package":{"ecosystem":"PyPI","name":"my-lib"},"versions":["1.0"]}]}`,
				"GHSA-a.json":  `{"id":"GHSA-a","aliases":["CVE-2026-1000"],"affected":[{"package":{"ecosystem":"PyPI","name":"My_Lib"},"versions":["2.0"]}]}`,
			},
			want: []string{`{"id":"PYSEC-1","aliases":["CVE-2026-1000","GHSA-a"],"kind":"KIND_EXPLOITED_VULNERABILITY","ecosystem":"PyPI","name":"my-lib","affected":[{"source":"pypa","versions":["1.0"]},{"source":"ghsa","versions":["2.0"]}],"exploited":[{"source":"cisa-kev","reportedAt":"1796083200"}]}`},
		},
		{
			name: "a range that starts again after a fix is open-ended",
			pypi: map[string]string{
				"PYSEC-1.json": `{"id":"PYSEC-1","aliases":["CVE-2026-1000"],"affected":[{"package":{"ecosystem":"PyPI","name":"lib"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1"},{"fixed":"2"},{"introduced":"3"}]}]}]}`,
				"PYSEC-2.json": `{"id":"PYSEC-2","aliases":["CVE-2026-1000"],"affected":[{"package":{"ecosystem":"PyPI","name":"lib"},"versions":["1.0"]}]}`,
			},
			want: []string{`{"id":"PYSEC-2","aliases":["CVE-2026-1000","PYSEC-1"],"kind":"KIND_EXPLOITED_VULNERABILITY","ecosystem":"PyPI","name":"lib",
				"affected":[{"source":"pypa","versions":["1.0"]},{"source":"pypa","ranges":[{"type":"RANGE_TYPE_ECOSYSTEM","events":[{"introduced":"1"},{"fixed":"2"},{"introduced":"3"}]}]}],
				"exploited":[{"source":"cisa-kev","reportedAt":"1796083200"}]}`},
		},
		{
			name: "text over a limit is cut",
			npm: map[string]string{"MAL-1.json": `{"id":"MAL-1","aliases":["` + strings.Repeat("A", 129) + `","B"],"summary":"` + strings.Repeat("é", 400) + `",
				"affected":[{"package":` + evil + `,"versions":["1.0.0"]}]}`},
			want: []string{`{"id":"MAL-1","aliases":["B"],"kind":"KIND_MALICIOUS","ecosystem":"npm","name":"x","summary":"` + strings.Repeat("é", 256) + `","affected":[{"source":"openssf","versions":["1.0.0"]}]}`},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u := newUpstream()
			for name, content := range tt.npm {
				u.npm[name] = content
			}
			for name, content := range tt.pypi {
				u.pypi[name] = content
			}
			file, _, err := u.serve(t).build(t.Context(), t.TempDir(), Options{First: true})
			if err != nil {
				t.Fatal(err)
			}
			_, recs := decode(t, file)
			var added []*datapb.Record
			for _, r := range recs {
				if !strings.HasPrefix(r.GetId(), "MAL-2026-") {
					added = append(added, r)
				}
			}
			checkRecords(t, added, tt.want...)
		})
	}
}

func TestBuildRefuses(t *testing.T) {
	tests := []struct {
		name   string
		change func(*upstream)
		want   string
	}{
		{"a source that is down", func(u *upstream) { u.status["/PyPI/all.zip"] = http.StatusServiceUnavailable }, "status 503"},
		{"a source that redirects", func(u *upstream) { u.status["/kev.json"] = http.StatusFound }, "redirected the download"},
		{"a download that is cut short", func(u *upstream) { u.truncate = "/npm/all.zip" }, "unexpected EOF"},
		{"a source with no malicious packages", func(u *upstream) { u.vscode = map[string]string{"x.json": "{}"} }, "VSCode file has no malicious packages"},
		{"a source whose reports are all withdrawn", func(u *upstream) {
			u.pypi["MAL-2026-2.json"] = `{"id":"MAL-2026-2","withdrawn":"2026-12-21T00:00:00Z","affected":[{"package":{"ecosystem":"PyPI","name":"evil-py"}}]}`
		}, "PyPI file has no malicious packages"},
		{"npm reports that stopped updating", func(u *upstream) { u.modified["/npm/all.zip"] = testNow.Add(-49 * time.Hour) }, "npm file hasn't changed since"},
		{"PyPI reports that stopped updating", func(u *upstream) { u.modified["/PyPI/all.zip"] = testNow.Add(-49 * time.Hour) }, "PyPI file hasn't changed since"},
		{"a damaged file in a source", func(u *upstream) { u.damage = "evil-py" }, "PyPI file: zip: checksum error"},
		{"a CISA list that isn't JSON", func(u *upstream) { u.kev = "<html>" }, "CISA"},
		{"an empty CISA list", func(u *upstream) { u.kev = `{"count":0,"vulnerabilities":[]}` }, "CISA"},
		{"a CISA list with entries missing", func(u *upstream) {
			u.kev = `{"count":2,"vulnerabilities":[{"cveID":"CVE-2026-1000","dateAdded":"2026-12-01"}]}`
		}, "CISA"},
		{"a CISA entry without a date", func(u *upstream) { u.kev = `{"count":1,"vulnerabilities":[{"cveID":"CVE-2026-1000"}]}` }, "CISA"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u := newUpstream()
			tt.change(u)
			file, _, err := u.serve(t).build(t.Context(), t.TempDir(), Options{First: true})
			checkError(t, err, tt.want)
			if file != nil {
				t.Error("a file was returned with the error")
			}
		})
	}
}

// Reports that don't fit in one record together are published separately.
func TestBuildLargeReports(t *testing.T) {
	versions := func(first int) string {
		var v []string
		for i := range 4000 {
			v = append(v, strconv.Quote(fmt.Sprintf("%d.0.0", first+i)))
		}
		return strings.Join(v, ",")
	}
	u := newUpstream()
	u.npm["MAL-1.json"] = `{"id":"MAL-1","affected":[{"package":{"ecosystem":"npm","name":"big"},"versions":[` + versions(10_000) + "," + versions(20_000) + `]}]}`
	u.pypi["PYSEC-1.json"] = `{"id":"PYSEC-1","aliases":["CVE-2026-1000"],"affected":[{"package":{"ecosystem":"PyPI","name":"big"},"versions":[` + versions(10_000) + `]}]}`
	u.pypi["GHSA-a.json"] = `{"id":"GHSA-a","aliases":["CVE-2026-1000"],"affected":[{"package":{"ecosystem":"PyPI","name":"big"},"versions":[` + versions(20_000) + `]}]}`
	file, _, err := u.serve(t).build(t.Context(), t.TempDir(), Options{First: true})
	if err != nil {
		t.Fatal(err)
	}
	_, recs := decode(t, file)
	got := map[string][]string{}
	for _, r := range recs {
		if r.GetName() == "big" {
			got[r.GetId()] = append(got[r.GetId()], r.GetAffected()[0].GetVersions()...)
		}
	}
	for id, n := range map[string]int{"MAL-1": 8000, "PYSEC-1": 4000, "GHSA-a": 4000} {
		if len(got[id]) != n || !slices.IsSorted(got[id]) {
			t.Errorf("%s has %d versions, want all %d in order", id, len(got[id]), n)
		}
	}
}

func TestBuildComparesWithLatest(t *testing.T) {
	hourAgo := testNow.Add(-time.Hour)
	// npm returns malicious npm records numbered from first to last, and the
	// records that newUpstream has for the other ecosystems.
	npm := func(first, last int) []*datapb.Record {
		recs := []*datapb.Record{datatest.Record("PyPI", "evil-py"), datatest.Record("VSCode:https://open-vsx.org", "evilpub.evil")}
		for i := first; i <= last; i++ {
			recs = append(recs, datatest.Record("npm", fmt.Sprintf("evil-%d", i)))
		}
		for _, r := range recs {
			r.Affected[0].Ranges = nil // only version 1.0.0, as in newUpstream
		}
		return recs
	}
	// narrowed returns npm records of the same packages with more versions than
	// the new file has.
	narrowed := func(first, last int) []*datapb.Record {
		recs := npm(first, last)
		for _, r := range recs[2:] {
			r.Affected[0].Versions = append(r.Affected[0].Versions, "2.0.0")
		}
		return recs
	}
	exploited := func(ids, packages int) []*datapb.Record {
		var recs []*datapb.Record
		for i := range ids {
			for p := range packages {
				r := datatest.Record("npm", fmt.Sprintf("lib-%d-%d", i, p))
				r.Id, r.Kind = fmt.Sprintf("GHSA-%d", i), datapb.Kind_KIND_EXPLOITED_VULNERABILITY
				recs = append(recs, r)
			}
		}
		return recs
	}
	withdrawn := datatest.Record("npm", "withdrawn")
	withdrawn.Withdrawn, withdrawn.Affected = 1, nil
	// The new file always has the npm packages evil-1 to evil-2000.
	tests := []struct {
		name string
		at   time.Time
		prev []*datapb.Record // nil if there is no release
		opts Options
		want string // in the error; empty if the build succeeds
	}{
		{name: "more reports", at: hourAgo, prev: npm(1, 5)},
		{name: "a package that was already withdrawn", at: hourAgo, prev: append(npm(1, 5), withdrawn)},
		{name: "10 lost from a small group", at: hourAgo, prev: npm(1991, 2010)},
		{name: "11 lost from a small group", at: hourAgo, prev: npm(1991, 2011), want: "11 of 21 npm malicious packages are gone"},
		{name: "10 lost from a large group", at: hourAgo, prev: npm(11, 2010)},
		{name: "1% lost", at: hourAgo, prev: npm(21, 2020), want: "20 of 2000 npm malicious packages are gone"},
		{name: "10 that cover fewer versions", at: hourAgo, prev: narrowed(1, 10)},
		{name: "11 that cover fewer versions", at: hourAgo, prev: narrowed(1, 11), want: "11 of 11 npm malicious packages are gone or cover fewer versions"},
		{name: "some gone and some that cover fewer versions", at: hourAgo, prev: append(narrowed(1, 6), npm(2001, 2005)...), want: "11 of 11 npm malicious packages"},
		{name: "fewer versions, but allowed", at: hourAgo, prev: narrowed(1, 11), opts: Options{AllowDrop: true}},
		{name: "over 1% lost, hidden in the total by new reports", at: hourAgo, prev: npm(22, 2021), want: "21 of 2000 npm malicious packages are gone"},
		{name: "a drop that was allowed", at: hourAgo, prev: npm(22, 2021), opts: Options{AllowDrop: true}},
		{name: "one advisory that covers many packages", at: hourAgo, prev: append(npm(1, 5), exploited(1, 40)...)},
		{name: "exploited vulnerabilities lost while malicious reports grow", at: hourAgo, prev: append(npm(1, 5), exploited(11, 1)...), want: "11 of 11 npm exploited vulnerabilities are gone"},
		{name: "as new as the latest release", at: testNow, prev: npm(1, 5), want: "isn't later"},
		{name: "as new as the latest release, with a drop allowed", at: testNow, prev: npm(1, 5), opts: Options{AllowDrop: true}, want: "isn't later"},
		{name: "no release", want: "get the latest release"},
		{name: "no release yet", opts: Options{First: true}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u := newUpstream()
			u.npm = map[string]string{}
			for i := 1; i <= 2000; i++ {
				id := fmt.Sprintf("MAL-2026-%d", i)
				u.npm[id+".json"] = malicious(id, "npm", fmt.Sprintf("evil-%d", i))
			}
			if tt.prev != nil {
				u.previous = datatest.File(t, tt.at.Unix(), tt.prev...)
			}
			_, _, err := u.serve(t).build(t.Context(), t.TempDir(), tt.opts)
			checkError(t, err, tt.want)
		})
	}
}

// Reports are attacker-written, so the log may name them only by ID.
func TestBuildLogsNoReportText(t *testing.T) {
	var log bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	const text = "CRAFTED"
	u := newUpstream()
	u.npm["MAL-1.json"] = `{"id":"MAL-1","published":"` + text + `"}`
	u.npm["MAL-2.json"] = malicious(text, "npm", text)
	u.npm["MAL-3.json"] = malicious("MAL-3", text, text)
	u.npm["MAL-4.json"] = malicious("MAL-4", "npm", strings.Repeat(text, 100))
	u.npm["MAL-5.json"] = `{"id":"MAL-5","affected":[{"package":{"ecosystem":"npm","name":"` + text + `"},"ranges":[{"type":"` + text + `","events":[{"introduced":"` + text + `"}]}]}]}`
	u.npm["MAL-"+text+"\n.json"] = "{}"
	if _, _, err := u.serve(t).build(t.Context(), t.TempDir(), Options{First: true}); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 5; i++ {
		if !strings.Contains(log.String(), fmt.Sprintf("id=MAL-%d ", i)) {
			t.Errorf("the log doesn't name MAL-%d", i)
		}
	}
	if strings.Contains(log.String(), text) {
		t.Errorf("the log quotes a report:\n%s", log.String())
	}
}

func TestBuildCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := newUpstream().serve(t).build(ctx, t.TempDir(), Options{First: true}); err == nil {
		t.Error("a cancelled build succeeded")
	}
}

// Whatever a report holds, the file it ends up in must be one devices accept.
func FuzzReport(f *testing.F) {
	f.Add([]byte(malicious("MAL-1", "npm", "x")))
	f.Add([]byte(`{"id":"MAL-1","aliases":["CVE-2026-1000"],"withdrawn":"2026-12-21T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"x"}}]}`))
	f.Add([]byte(`{"id":"MAL-1","affected":[{"package":{"ecosystem":"npm","name":"x"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1"}]}]}]}`))
	f.Fuzz(func(t *testing.T, content []byte) {
		c := newCollector(map[string]time.Time{"CVE-2026-1000": testNow})
		for _, id := range []string{"MAL-1", "GHSA-1", "PYSEC-1"} {
			_ = c.add(ecosystems[0], id, bytes.ReplaceAll(content, []byte("MAL-1"), []byte(id)))
		}
		if _, err := data.Encode(t.Context(), testNow, nil, c.records()); err != nil {
			t.Errorf("devices refuse the file: %v", err)
		}
	})
}
