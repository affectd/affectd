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
- An exploited vulnerability is withdrawn only when every report of it is. This narrows [0005](0005-source-authority.md), where a withdrawal always wins, because databases also withdraw duplicates. Then each of its reports stays a record of its own, because a device can have a finding under any of their IDs. For malicious packages 0005 is unchanged.

**One report can't stop or hide another.** Whoever publishes a malicious package chooses its name and versions, so the builder never drops more than the part that devices can't read, and logs each report it does this to by its ID.

- The limit on a version's length in 0015 rises from 128 to 256 bytes, the longest that npm allows. No release has shipped the old limit.
- A version or range that devices still can't read is dropped, and the rest of the report is kept.
- A report with too many versions for one message becomes several records with the same ID and package.
- Only the ecosystem names `npm`, `PyPI`, `VSCode` and `VSCode:https://open-vsx.org` are accepted.

**The build stops**, and devices keep the file they have, when:

- a download fails, redirects or is damaged;
- an ecosystem has no malicious packages, or KEV is empty or incomplete;
- OSV's npm or PyPI file is more than 48 hours old, because publishing it as new would hide that from devices;
- more than 1% of an ecosystem's malicious reports, or of its exploited vulnerabilities, and more than 10, name packages that were reported in the latest release and no longer are. Each lost report is logged;
- the new file isn't later than the latest release;
- the finished file doesn't pass a device's own checks.

The builder gets the latest release with the code devices use, signature check included. A maintainer starts the first release by hand with `first`, and one after a large drop that they have checked with `allow-drop`.

**Workflow.** Building, signing and publishing are three jobs, so the code that reads the reports can't sign. Before publishing, the signed file is checked with the device's code, because a latest release that doesn't verify would stop every later build.

## Consequences

- Built from the real sources on 27 December 2026: 238,836 records in a 4.8 MB file, from about 270 MB of downloads, in about 20 seconds and 500 MB of memory. Nothing was left out.
- A builder fix takes two pull requests: one here, and one in `affectd/data` to move to the new commit.
- Devices can meet several records with the same ID and package. Matching must check them all.
- If the latest release can't be downloaded or verified, no new one is published until someone looks.
- Someone who controls OSV can still add false reports, and can remove up to 1% an hour. The log shows what is lost.

## Alternatives considered

- The builder in `affectd/data`, with `internal/data` made public: one pull request for a fix, but a public API to keep stable, or a second copy of the checks.
- The workflow checking out this repository at a commit: no `go.mod`, but no `go.sum` to verify what runs.
- OSV's file for all ecosystems: one download, but 3.5 GB every hour for ecosystems that affectd doesn't scan yet.
- Cloning `ossf/malicious-packages`: a few minutes fresher, but about 400 MB and a second format path, as OSV is needed for the vulnerabilities anyway.
