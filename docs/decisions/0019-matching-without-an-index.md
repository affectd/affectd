# 0019. Matching reads the data file once, without an index

Status: Proposed

## Context

F09 finds the installed packages that the threat data reports as malicious, and F10 those with a vulnerability that attackers are using. [0015](0015-threat-data-format.md) expected an index in memory and left the choice to F09. Matching runs after a scan and after each hourly data update, in a service that is idle the rest of the time.

## Decision

**Reading.** Each match reads the data file once, looks the package of each report up among the installed ones, and decodes only the reports that are about one. Nothing stays in memory afterwards. This is `data.ReadWanted`; if an index is needed later, it replaces that function, and neither the data file nor the matching rules change. Both kinds of report are matched in the same pass.

**Versions.** OSV-SCALIBR's `semantic` package reads and compares them, except for npm versions and the part of a PyPI version after the `+`, which affectd compares itself. `semantic` reads the numbers in those again for each comparison, which is slow for long versions, and orders npm's `1.0.0--1` differently than npm. Ranges follow the rules of the OSV schema. A version is affected if the report lists it or one of its ranges covers it. `v1.2.3` equals `1.2.3` and, for PyPI, `1.0` equals `1.0.0`. A PyPI version such as `1.0+cu118` is a rebuild of `1.0`, so it is affected if `1.0` is.

**Editor extensions.** A report says which registry it is about, Microsoft's (`VSCode`) or Open VSX (`VSCode:https://open-vsx.org`). An installed extension doesn't, so a report about either one counts. IDs ignore case, and versions are compared like npm's.

**Many versions.** Whoever publishes a malicious package decides how many versions a report lists and how long they are, and one cloned repository can name tens of thousands. So all the records of a report are put together into a sorted list of the points where being affected starts and stops, and each installed version is looked up in it with a binary search. Comparing every pair could keep a core busy for half an hour, and searching each record on its own for more than a minute.

**Unknown versions.** Some packages have no known version, such as those installed from Git, and some versions can't be compared. If every version is affected, that is reported as certain. Otherwise the finding says that it can't be told whether this version is, and the user has to check.

**Sources.** One source that lists the version is enough. If another one doesn't, the finding says that they disagree, and names the first source, in the order of the data file, that lists the version. Two reports from the same database count as one source. This replaces the rule in [0015](0015-threat-data-format.md) that the first entry decides, and narrows [0005](0005-source-authority.md), where the ecosystem's own database wins: following only that one would hide a version that another trusted database reports. A withdrawn report gives no new finding.

**MCP servers.** The package that a server asks for ([0017](0017-packages-that-mcp-servers-run.md)) is matched like an installed one, because it may be downloaded the next time the server starts. A server whose package isn't known can't be matched, and has to be shown that way.

**Withdrawn reports.** A withdrawn report is only its ID, package and date, so it can't tell which versions it was about. A finding from before is therefore kept and marked as withdrawn, until its package is gone or the report is back. A withdrawn report that never gave a finding stays quiet. A finding whose report is gone from the data, or no longer lists the version, goes without a mark: the sources corrected it, and the data doesn't say why.

**Damage.** If the file is missing or damaged, matching returns an error, never "nothing found".

## Consequences

- On an Apple M4, one match of 10,000 packages takes about 37 ms with the real file of 27 December 2026 and 35 ms in `BenchmarkMatch`, and allocates under 20 MB. With reading the inventory from the store and saving the findings, `BenchmarkRematch` takes about 38 ms and allocates 22 MB. The budget is 50 ms, so there isn't much room on slower laptops.
- Time grows with the file. Reports grew by about 8% in 2026, but 142,257 came in one month, November 2025.
- Reports about packages that aren't installed are counted but not checked again. The whole file was checked before it was installed.
- The index would be the better choice if affectd checked every install as it happens. Then many matches would share one load.
- F15's acceptance in the roadmap still limits the memory of an index. The maintainers should decide whether it becomes the limit in `.claude/rules/matching.md`, which is on what a match allocates.
- Of the 94 exploited vulnerabilities on 27 December 2026, 25 come from two databases, and 5 of those disagree about some versions.
- A few attacks are in both kinds of report, such as the one on TanStack's packages. Their users get two findings for one package, which reports can group.
- Users can get a finding for a package that is fine, when its version isn't known. Staying quiet would hide a real one.
- The same goes for an extension with the same ID and version as a malicious one in the other registry.

## Alternatives considered

Measured with a prototype on an Apple M4, with the 238,836 reports of 27 December 2026 and 10,000 installed packages:

- Decoding every report: the simplest, but 106 ms for each match.
- An index of the names in memory: about 1 ms for each match after 45 ms to load it, but it holds 30 MB all day to save time once an hour.
- Decompressing in a second goroutine: about a third faster, but it uses a second core. It stays an option if the budget gets tight.
- OSV-SCALIBR's own matcher: its range check is in an internal package, and it works on OSV's JSON files.
