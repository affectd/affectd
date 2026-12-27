# 0018. How the threat data is built

Status: Proposed

## Context

[0003](0003-signed-threat-data-file.md) settles that a workflow builds one signed file every hour, and [0015](0015-threat-data-format.md) settles its format. 0015 leaves open where the builder's code lives: the builder and devices must check records with the same code, but Go can't import `internal/` packages from another module, and the workflow runs in `affectd/data`.

## Decision

**Code.** The builder is `cmd/build-data` in this repository, using `internal/data/build`. `affectd/data` holds the workflow (`docs/ci/data-build.yml`) and a `go.mod` that names the builder as a tool at one commit, which `go.sum` pins. Changing the builder there is a pull request. The builder isn't part of affectd's releases, so the engine still makes no other network calls.

**Sources.** OSV's files for npm, PyPI and VS Code, which include Open VSX, and CISA's Known Exploited Vulnerabilities list (KEV).

- Every OpenSSF malicious-package report is included.
- A vulnerability is included when one of its aliases is a CVE in KEV. Only reports from GitHub's and PyPA's databases are used, because `NOTICE` must list each source.
- Reports of the same CVE in the same package become one record. PyPA's report comes first for PyPI, then GitHub's. Within one database, versions that end come before versions that don't. A report with several CVEs in KEV is grouped by the first of them.
- An exploited vulnerability is withdrawn only when every report of it is. This narrows [0005](0005-source-authority.md), where a withdrawal always wins, because databases also withdraw duplicates. For malicious packages 0005 is unchanged.

**One report can't stop or hide another.** Whoever publishes a malicious package chooses its name and versions, so the builder never drops more than the part that devices can't read, and logs each report it does this to by its ID.

- The limit on a version's length in 0015 rises from 128 to 256 bytes, the longest that npm allows. No release has shipped the old limit.
- A version or range that devices still can't read is dropped, and the rest of the report is kept.
- A report with too many versions for one message becomes several records with the same ID and package.
- Only the ecosystem names `npm`, `PyPI`, `VSCode` and `VSCode:https://open-vsx.org` are accepted.

**The build stops**, and devices keep the file they have, when:

- a download fails, redirects or is damaged;
- an ecosystem has no malicious packages, or KEV is empty or incomplete;
- OSV's npm or PyPI file is more than 48 hours old, because publishing it as new would hide that from devices;
- more than 10 of an ecosystem's malicious packages, or of its reports of exploited vulnerabilities, are lost, which means that less of them is reported than in the latest release;
- the new file isn't later than the latest release;
- the finished file doesn't pass a device's own checks.

The builder gets the latest release with the code devices use, signature check included. A maintainer starts the first release by hand with `first`, and one after a large drop that they have checked with `allow-drop`.

**Lost reports.** A report is lost when one of its packages is no longer reported, or no longer for all the versions that it was. Another report may cover them instead.

- Versions and ranges are compared as they are written. A range that is written in another way counts as lost, unless every version is now reported.
- Malicious packages are counted one by one, not by report. Otherwise someone could first move thousands of packages into one new report, which loses nothing, and then withdraw that. All 238,742 real reports name one package. An advisory for a vulnerability counts once, because it can cover dozens.
- Each lost report is logged. After publishing, the workflow opens an issue that lists them, with those that are gone without being withdrawn first. It names them only by ID and says how many packages each is about. The release notes hold the same list, in case the issue can't be opened.
- A build that stops opens no issue. Its log has the list, and `data-watch` opens an issue in this repository once the data is more than 6 hours old.
- The limit stops a broken source and removals in bulk. It can't stop someone who hides one package, and that is what the issue is for.

The limit and the issue follow from what OpenSSF really does. In the 30 days before 27 December 2026 it edited 1,817 published reports, and only 2 of those edits removed versions. It withdrew 3 reports and deleted none, and its rules say that it never does. It has withdrawn more than 10 at once three times, all in 2026: 157, 104 and 16.

**Workflow.** Building, signing, publishing and opening an issue are separate jobs, so the code that reads the reports can't sign. Before publishing, the signed file is checked with the device's code, because a latest release that doesn't verify would stop every later build.

## Consequences

- Built from the real sources on 27 December 2026: 238,836 records in a 4.8 MB file, from about 270 MB of downloads, in about 20 seconds and 500 MB of memory. Nothing was left out.
- A builder fix takes two pull requests: one here, and one in `affectd/data` to move to the new commit.
- Devices can meet several records with the same ID and package. Matching must check them all.
- If the latest release can't be downloaded or verified, no new one is published until someone looks.
- Someone who controls OSV can still add false reports, and can hide up to 10 packages an hour in each group, or 10 vulnerability reports with all their packages. Those are published before anyone looks at the issue.
- A maintainer has to look at about five issues a month for OpenSSF's reports, and to allow a large withdrawal by hand. Until then devices keep the file they have, without new reports.
- How often GitHub's and PyPA's reports change isn't measured. A changed range there counts as lost, so they can add issues that turn out to be harmless.

## Alternatives considered

- The builder in `affectd/data`, with `internal/data` made public: one pull request for a fix, but a public API to keep stable, or a second copy of the checks.
- The workflow checking out this repository at a commit: no `go.mod`, but no `go.sum` to verify what runs.
- OSV's file for all ecosystems: one download, but 3.5 GB every hour for ecosystems that affectd doesn't scan yet.
- Cloning `ossf/malicious-packages`: a few minutes fresher, but about 400 MB and a second format path, as OSV is needed for the vulnerabilities anyway.
- A limit of 1% of a group's reports, as this record first had it: about 2,260 npm reports in one build, so half of them within three days.
- Comparing the versions that ranges cover with the rules that matching uses: exact, but much more code, and none of the 1,817 edits needed it.
- Stopping the build for any lost report: a normal correction would hold back every new report until someone looks.
- Keeping what the latest release covered when a report is narrowed: users would still be told that versions are malicious after the source corrected it.
