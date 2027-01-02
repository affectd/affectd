# affectd test plan

Status: Proposed, 6 December 2026

F01 built the skeleton and the quality gates, and F02 adds `internal/safeio`. Every feature after them still has its tests to write. This plan settles what each kind of test proves, where it lives, how it runs and which roadmap feature builds it. That way the tests each feature writes first, as `/feature` requires, all fit one design. It covers four layers: unit, integration, end-to-end and performance.

## The four layers

| Layer | Proves | Lives in | Runs | Gate |
| --- | --- | --- | --- | --- |
| Unit | One package keeps its contract, including on attacker-written input | `*_test.go` next to the code, with fuzz targets beside it | `make test` on Linux, macOS and Windows; fuzz smoke on every pull request and 10 minutes per target weekly; mutation testing weekly | Blocks merge |
| Integration | Real packages work together in one process: real files, the real SQLite store, a real socket, and real signature checks against a test trust root | The package that wires the parts together, such as `internal/replay` for detection and `internal/api` for the local API | `make test` on all three systems | Blocks merge |
| End-to-end | The `affectd` binary, built like a release, does what a user sees: output, exit codes, files written and the local API | `cmd/affectd`, in tests named `TestE2E…` | `make test` on all three systems; skipped with `-short` | Blocks merge |
| Performance | Hot paths stay within the budgets in `.claude/rules/matching.md` and don't regress | Benchmarks and budget tests next to the code they measure | `make bench-compare` on every pull request; `make budget` in its own CI job | Budget tests block merge; benchstat comparisons inform reviewers |

Fuzzing and mutation testing aren't separate layers. They check that the unit tests are strong enough.

## Rules for every test

These extend the test rules in `.claude/rules/go.md`.

- No network. The one exception is a loopback server the test starts itself with `net/http/httptest`.
- No wall clock and no map order: inject the clock and sort results. End-to-end tests can't inject a clock into the binary, so they build test data with timestamps relative to the moment the test runs.
- No test depends on another test's state. `make test` and CI run tests in random order with `-shuffle=on`.
- Never touch the real home directory. Copy fixtures into `t.TempDir()` and never write into `testdata/`.
- Use fake secrets only, such as `FAKE-npm-token-0000`.
- A test that takes more than about a second, or that builds the binary, skips when `testing.Short()` is true. That keeps `go test -short ./...` the fast loop. Every other test always runs.
- Platform-specific tests use build constraints such as `//go:build unix`, not runtime skips. A test that can't run on a system then doesn't exist there, and `scripts/test-integrity.py` keeps flagging every new `t.Skip` for a reviewer.
- One package's tests, end-to-end tests included, finish within 60 seconds under `-race`. The Stop hook re-tests changed packages with a 120-second timeout, so this leaves headroom.

## Unit tests

Unit tests are table-driven, sit next to the code and check actual values. Each package's unit tests also cover:

- **Every failure path.** Each error a function can return has a case that produces it.
- **Attacker-written input.** Every parser of user files or threat data has a fuzz target. In v0.1 that means `FuzzSafeIORead`, the npm and Python lockfile extractors run through our wrapper (a panic inside OSV-SCALIBR would stop protection), the editor-extension and MCP configuration parsers, the threat-data decoder, the campaign-pack loader, local API request handling, and the function that strips control and invisible characters before display. Fuzz targets check properties as well as "no panic". For example, the stripper's output never contains a control character, and stripping twice changes nothing.
- **Matching against a reference.** `FuzzMatchReference` compares the matcher with a deliberately simple one written in the test, which goes through every report for each package, on small generated inventories and data files. Any disagreement is a bug.
- **Package identity.** These cases cause missed or false findings: PyPI name normalisation (`Foo_Bar` and `foo-bar` are one package), npm scoped names and aliases, and the same name in two ecosystems, which must stay apart. Editor extensions' IDs ignore case, and reports for `VSCode:https://open-vsx.org` match the inventory's `VSCode` extensions too, because an installed extension doesn't record its registry.

When fuzzing finds a crash, Go saves the input under the package's `testdata/fuzz/`. Commit it so it becomes a regression case. Mutation testing stays weekly on the `CRITICAL` packages in the Makefile. A surviving mutant gets a new test, never an exclusion.

## Integration tests

Integration tests use the real implementation of every part of affectd, never a stand-in. Their job is to catch the bugs that only appear where the parts meet. They run under `-race` in `make test`, so this is the layer that catches data races in the service: the end-to-end binary is built like a release, with cgo off, and the race detector needs cgo.

| Flow | Test | Feature |
| --- | --- | --- |
| Fake machine → inventory → store → match → findings | `TestMatchMalicious`, `TestMatchExploited` | F09, F10 |
| Every detector and campaign pack stays quiet on `clean/` | `TestCleanMachineIsQuiet` in `internal/replay`, so a new detector is covered without anyone adding a case | F12 |
| Each campaign pack fires on its replay fixture | `TestReplay/<pack-id>` | F12 |
| New data is re-matched against the stored inventory without reading the disk | `TestRetroactiveAlert`: scan, delete the fake machine, load newer data, and the finding must still appear | F11 |
| Download, verify and load; a failed download or check keeps the last good copy | `TestDataFetch` (new) against an `httptest` TLS server | F08 |
| Local API server and generated client over a real socket | `TestLocalAPIListFindings` | F14 |
| The service and the command-line tool use the store at the same time | `TestStoreConcurrentAccess` (new) | F07 |

## End-to-end tests

### Harness

- **Build like a release.** The harness builds the binary once per test run, on first use through `sync.OnceValues`, so `-short` runs never pay for the build. It uses the settings in `.goreleaser.yaml` (`CGO_ENABLED=0`, `-trimpath`), so a dependency that needs cgo fails here rather than at release time.
- **One fake machine per test.** `internal/fakemachine` (new) copies a fixture into `t.TempDir()`. It also creates in code what git can't store portably: symlinks (Windows checkouts turn them into plain files), permission bits, FIFOs and oversized sparse files.
- **Isolated environment.** The binary gets only the fake home (`HOME`, and `USERPROFILE`, `APPDATA` and `LOCALAPPDATA` on Windows), a temporary directory and the variables the operating system needs (`SystemRoot` on Windows). Nothing leaks in from the developer's shell, such as `XDG_*` variables, proxies or affectd settings, so a test can never scan or write to the real machine.
- **Separate checks.** Each test checks stdout, stderr and the exit code separately. It also checks that every path in the JSON output is inside the fake home.
- **Normalised output.** Before comparing with golden files, the harness replaces the fake home with `$HOME` and backslashes with slashes. It resolves symlinks in the fake home's path first, because on macOS `t.TempDir()` is under `/var`, which links to `/private/var`. A `.gitattributes` entry, `testdata/** -text`, stops Windows checkouts from rewriting line endings in fixtures and golden files.
- **Test threat data.** `internal/data/datatest` (new) builds a data file from small readable source records in `testdata/threatdata/`. It signs the file at test time with a throwaway test trust root and serves it from an `httptest` TLS server. How the binary comes to trust that root is the first [open decision](#open-decisions).

The real trust root and live data are covered outside these tests. `data-watch.yml` checks the published data every three hours, and `verify-release.yml` checks each release the way a user would. Once F08 can fetch live data, a dogfood job (new) in `ci.yml` runs the binary against it on every pull request.

### Scenarios for v0.1

| Test | Checks | Feature |
| --- | --- | --- |
| `TestE2EScan` | `clean/`: exit 0 and no findings. `infected-npm/` with `--fail-on compromised`: a failing exit code, with text and JSON output identical to F13's golden files. Bad arguments: usage on stderr, nothing on stdout. | F16 |
| `TestE2EIsolation` | Every path the binary reports is inside the fake home | F16 |
| `TestE2ECanarySecret` | Fake secrets are planted where real ones turn up: an auth token in `.npmrc`, a token in a lockfile's `resolved` URL, and a GitHub token in an MCP server's `env` block. None of them appears in stdout, stderr, the log, the store's database files (including SQLite's `-wal` and `-journal` files) or local API responses. | F17 |
| `TestE2EHostileText` | Scanned names contain terminal escape sequences, bidirectional overrides, zero-width characters, newlines and invalid UTF-8. Text output shows them with those characters stripped, JSON output stays valid, and none of them can start a new log line. | F17 |
| `TestE2EHostileFiles` | A symlink out of the scan root is not followed. A symlink loop, a FIFO, an oversized file and an unreadable directory don't hang or stop the scan. | F17 |
| `TestE2EDataRefused` | Tampered, wrongly signed and older data files are refused, the last good copy is still used, and the user is told why | F17 |

### Later milestones

- `affectd watch`: newer data served while the binary is running produces an alert for a package installed before it. This is the headline flow, and it gets an end-to-end test once the service exists.
- macOS app: Swift Testing unit tests run in a CI job that the app's first commit adds, on `macos-latest`, to `ci.yml` and to the jobs that `ci-ok` needs. A contract test then runs the app's generated client against the real service over its socket.
- Local API compatibility: from the first release, CI runs `buf breaking` against the base branch, so a non-additive change to `proto/` fails. Apps and the service may come from different releases.
- Add `internal/respond` to `CRITICAL` for mutation testing when it's built, because it carries out the response order that protects against dead-man switches.

## Performance tests

**Benchmarks.** F15 names `BenchmarkMatch` (10,000 packages against 250,000 reports, including reading the data file), `BenchmarkRematch` and `BenchmarkInventoryNpmLarge`. The plan adds `BenchmarkDataLoad`, which decodes the full-size data file, since that happens whenever a new one is installed. Every benchmark calls `b.ReportAllocs()`.

**Synthetic data.** Benchmarks generate their data from a fixed seed with `math/rand/v2` instead of committing it. A file of 250,000 reports would add megabytes to git with every change, and a fixed seed keeps runs comparable. The generator lives in `internal/data/datatest`, shared with the tests. The generated inventory has a known number of real matches, and each benchmark checks it found exactly that many, so a change can't look faster by matching less.

**Budget tests.** `TestMatchBudget` runs `BenchmarkMatch` through `testing.Benchmark` and fails above 50 ms per operation. It also fails if one match allocates more than 100 MB, which bounds the memory it uses. The numbers come from `.claude/rules/matching.md`, which the test cites. Budget tests skip with `-short`, as F15 requires, and under the race detector, which a constant in a `//go:build race` file reports. The race detector makes code 2 to 20 times slower and uses 5 to 10 times more memory, so budgets measured under it mean nothing. Without that skip, `make test` and the Stop hook would fail every time.

**Where they run.** `make budget` (new) runs the budget tests without `-race`. A new `budgets` CI job runs it on every pull request and push to main, as part of **CI passed**. The Windows test step, which runs without `-race`, passes `-skip Budget`, so slow shared runners don't make it flaky.

**Two kinds of check.** Budgets are absolute and pass or fail. Benchstat comparisons against the base branch are for reviewers, because noise on shared runners makes them a poor hard gate. If a budget passes on laptops but not on CI runners, record that in a decision record. Never quietly raise the number.

**Not yet budgeted.** There is no budget yet for a full scan of a large machine, or for the service's idle CPU and memory. Once the command-line tool and service exist, measure them on a large generated fake machine, then propose budgets for `.claude/rules/matching.md`.

## Fake machines and test data

| Fixture | Holds | Used by |
| --- | --- | --- |
| `clean/` | A realistic machine with hundreds of popular packages. It deliberately includes a once-compromised package at a version that was never compromised, a malicious package's name in a different ecosystem, and names one character away from malicious ones. | Every detection test |
| `npm-project/`, `python-project/`, `editors/`, `mcp-configs/` | One inventory source each | F03 to F06 |
| `infected-npm/`, `kev-project/` | Known-malicious and actively exploited versions | F09, F10, F13 |
| `infected-mcp/` | MCP servers that ask for such packages | F09, F10 |
| `mini-shai-hulud/` | The first campaign's traces | F12 |
| `hostile/` (new) | Attacker-written names and fake secrets in realistic places, committed. The symlinks, FIFO, oversized file and unreadable directory are created in code by `internal/fakemachine`. | F17 and the inventory tests |
| `testdata/threatdata/` (new) | Small source records that `datatest` builds and signs into a test data file | Integration and end-to-end tests |

## How it runs

| Command | Runs |
| --- | --- |
| `go test -short ./...` | Unit tests and fast integration tests: the inner loop |
| `make test` | Unit, integration and end-to-end tests with the race detector; budget tests skip themselves |
| `make budget` (new) | Budget tests, without the race detector |
| `make bench`, `make bench-compare` | Benchmarks against a saved baseline |
| `make fuzz`, `make mutation` | As today |

Building this plan changes these files beyond the tests themselves:

- `Makefile`: the `budget` target.
- `.github/workflows/ci.yml`: the `budgets` job, added to `ci-ok`; `-skip Budget` in the Windows test step; the dogfood job, once F08 exists; and, if option A below is chosen, a check in `release-snapshot` that `go version -m` shows no `e2etest` tag in the built binary.
- `AGENTS.md`, `CONTRIBUTING.md` and `.claude/rules/go.md`: the new commands, the `-short` rule, build constraints for platform tests, and `internal/fakemachine`.

Changes to the Makefile, `.github/`, `AGENTS.md` and `.claude/` need both maintainers' review.

## What each feature brings

| Feature | Test infrastructure it adds |
| --- | --- |
| F01-skeleton (done) | The lint-rule violation tests its acceptance requires; `.gitattributes` |
| F02-safeio (in review) | `FuzzSafeIORead`; limit and symlink-escape tests that build their files in `t.TempDir()`; FIFO and symlink-swap tests on Unix; `BenchmarkSafeIOReadFile` |
| F03-inventory-npm | `internal/fakemachine`, since it is the first feature that scans a fake machine |
| F03 to F06 | Inventory fixtures; fuzz targets for each extractor and parser |
| F07-store | Round-trip, permission (`unix` constraint) and concurrent-access tests |
| F08-data-verify | `internal/data/datatest`: test trust root, signed test data and synthetic data generator; `testdata/threatdata/`; `TestDataFetch` |
| F09-match-malicious | `FuzzMatchReference`; the `clean/` near-miss cases |
| F11-retroactive | `TestRetroactiveAlert` with the fake machine deleted |
| F12-replay | The `internal/replay` harness; `TestCleanMachineIsQuiet` |
| F13-cli-report | Golden files and output normalisation |
| F14-local-api | Socket integration tests |
| F15-performance-budgets | Benchmarks, budget tests, `make budget` and the `budgets` CI job |
| F16-e2e-harness (proposed) | The end-to-end harness and `TestE2EScan`, `TestE2EIsolation` |
| F17-e2e-security-invariants (proposed) | `hostile/` and the four security end-to-end tests |

## Choices made

**Separating slow tests: `testing.Short()`.** The alternatives were build tags (`//go:build integration`) and a separate test directory. Tests behind a build tag aren't compiled, vetted or linted unless someone passes the tag, so they rot silently. A separate directory moves tests away from the code they check. F15 already specifies `-short`.

**End-to-end harness: build the real binary and run it with the standard library's `os/exec`.** The alternatives were `testscript` from `github.com/rogpeppe/go-internal`, and calling `main`'s logic in-process. `testscript` reads well, but it adds a dependency and a second test language. In-process calls can't see exit codes, the environment, build settings or what a release binary actually links. affectd has a handful of commands, so table-driven Go tests are enough.

**Budget measurement: `testing.Benchmark` inside a test.** The alternatives were a threshold on the benchstat comparison and timing a single run. Benchstat compares against the base branch rather than an absolute budget, and on shared runners it's noisy. A single timed run is flaky. `testing.Benchmark` repeats the operation until the timing is stable and reuses the benchmark's code.

## Open decisions

1. **How end-to-end tests make the binary trust test-signed data.** Hermetic end-to-end tests can't be signed by the real release workflow.
   - **A (recommended): an `e2etest` build tag.** A file that only exists in that build replaces the data URL, its TLS certificate pool and the Sigstore trust root with values the test supplies. Three guards stop it reaching users. The release test-build checks the binary's build information for the tag. A unit test in the normal build checks the trust settings are the production ones. One end-to-end test builds the normal binary as well and checks that it refuses test-signed data. This covers the full flow, including download and refusal of bad data.
   - **B: seed a verified data file into the fake machine's state directory.** The binary then never downloads in tests. No test code ships in any build, but this needs an offline mode, and the binary's download-and-verify path would only be tested in-process. `TestE2EDataRefused` would move to the integration layer.
   - Rejected: a runtime flag or environment variable that changes the trust root. Anything that can set it could make affectd accept forged data.
2. **The roadmap.** The tests in F16 and F17 aren't covered by any current feature's acceptance criteria.
   - **Add both to v0.1 (recommended).** These are the entries:

     ```json
     {
       "id": "F16-e2e-harness",
       "description": "End-to-end tests that run the affectd binary, built with the release settings, against fake machines in an isolated environment.",
       "acceptance": "TestE2EScan passes for testdata/fixtures/clean/ and testdata/fixtures/infected-npm/, checking exit codes for --fail-on compromised and matching F13's golden files; TestE2EIsolation confirms every path the binary reports is inside the fake home; the end-to-end tests finish in under 60 seconds.",
       "depends_on": ["F13-cli-report"],
       "passes": false
     },
     {
       "id": "F17-e2e-security-invariants",
       "description": "End-to-end tests for the rules that protect users: secrets are never recorded, attacker-written text can't control the terminal or forge logs, scans stay inside their roots, and bad threat data is refused.",
       "acceptance": "Against testdata/fixtures/hostile/: TestE2ECanarySecret finds none of its fake secrets in stdout, stderr, logs, the store's database files or local API responses; TestE2EHostileText finds no control or invisible characters from scanned names in text output, valid JSON output and no forged log lines; TestE2EHostileFiles shows a symlink out of the scan root is not followed and a symlink loop, FIFO, oversized file or unreadable directory doesn't stop the scan. TestE2EDataRefused shows tampered, wrongly signed and older data files are refused and the last good copy is still used.",
       "depends_on": ["F16-e2e-harness", "F14-local-api"],
       "passes": false
     }
     ```

   - **Fold the work into F13 and F14 without new entries.** The roadmap stays shorter, but `/feature` wouldn't track these tests, so they'd be easy to skip.
   - **Move them to a later milestone.** v0.1 would ship without end-to-end coverage of the rules that protect users.
