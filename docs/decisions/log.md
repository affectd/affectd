# Decision log

The smaller decisions behind affectd, and why we made them. The big ones have [their own records](README.md).

Add an entry in the pull request that makes the decision, at the end of its area:

```markdown
- **What we decided** (day month year, #pull-request). Why, and what we rejected. What it costs, if anything.
```

- Log a choice if someone could later ask "why is it like this?": we picked between real options, set a limit, accepted a known gap, or changed our minds. Routine fixes, and choices that a comment in the code already explains in full, don't need an entry.
- Keep an entry to a few sentences. If it needs more, or is hard to reverse, write a record instead.
- Don't rewrite an old entry when a decision changes. Add a new one that says what changed and why, and put "Replaced on (date)." at the end of the old one.

## Scanning

- **Read scanned files through `os.Root`** (8 December 2026, #38). It opens each part of a path from a folder that is already open, so nobody can swap in a link between the check and the read. We rejected resolving links and then comparing paths, which has that gap, and our own walk with `O_NOFOLLOW`, which repeats the standard library. Absolute links are refused even if they stay inside the root.
- **An unknown version is stored as empty, never guessed** (26 December 2026, #47). A package with no usable version can still be installed, so leaving it out would hide it. Matching must treat an empty version as possibly affected.
- **If a package's folder and its `package.json` disagree on the name, list both** (26 December 2026, #47). An alias and a false name look the same on disk. The cost is sometimes an extra entry.
- **Refuse a lockfile that is over its size limit** (26 December 2026, #47). One crafted file mustn't exhaust memory or stall the scan. The scan reports an error and still finds installed packages in `node_modules`, but it misses a large lockfile in a project that isn't installed.
- **Refuse to scan from inside `node_modules`** (26 December 2026, #47). Installed packages are recognised by their path, so such a scan would find nothing and look clean.

## Storing the scan and the findings

- **A finding doesn't save where its package is** (28 December 2026, #78). The packages' locations and the MCP servers that ask for a package are already stored, so they are looked up when the findings are read, all in one read. We rejected a copy in each finding, which repeats one finding for every server and can be out of date, and a link to a server's row, because every scan replaces those. The cost: another server that starts using a package that is already reported is a new place in that finding, not a new finding.
- **A scan records the date of the threat data it was matched with** (28 December 2026, #78). Without one, it wasn't matched yet, so having no findings says nothing. We rejected a yes or no, which can't tell that newer data has arrived since.
- **A withdrawn finding stays until its package is gone** (28 December 2026, #79). The user has to learn why a finding was cleared, and matching doesn't know when they have seen it. We rejected showing it only until the next match, which can be an hour later while nobody looks, and keeping it for good, which only makes the list longer. The cost: someone who removed the package before the report was withdrawn isn't told.

## Reporting

- **The JSON report is our own small format** (28 December 2026, #82). Scripts will depend on it, so it has a version number, and [scan-json.md](../scan-json.md) says what can change without a new one. We rejected protobuf's JSON, whose exact text changes between builds on purpose, and SARIF, which is made for findings in source code and has no good place for an MCP server.
- **A report has one entry for each package, with all its reports** (28 December 2026, #82). One entry for each report would repeat all the package's places every time.
- **Text drops hidden characters and shortens long names, and JSON escapes and keeps them** (28 December 2026, #82). An attacker chooses these names, a terminal obeys some characters, and long runs of spaces can put a fake line on the screen. The cost: two names that differ only in what was left out look the same in the text. The JSON shows the difference.
- **The text lists every compromised package, but at most 50 entries of each other kind** (28 December 2026, #82). One crafted file can hold thousands of MCP servers, which would push a real finding off the screen. The totals come last, where they are always seen, and the JSON has everything.
- **A report counts the MCP servers that affectd can't check** (28 December 2026, #82). One started with `pnpm` or a script is never matched, so saying nothing would make it look safe. We rejected listing each one under "check yourself": most are harmless, and people would learn to skip that section.
- **No report without threat data** (28 December 2026, #82). An unmatched scan has no findings of its own, which would look like good news, so writing a report fails.

## The command line

- **A finished scan exits with 0 whatever it found, unless `--fail-on` asks otherwise** (28 December 2026, #83). Someone who runs it by hand isn't helped by a failure, and a script says what it cares about. A finding then gives 3 and not the 1 that some scanners use, because 1 already means that affectd itself failed, and a build has to tell the two apart.
- **`--fail-on` counts a version that can't be told, but not an MCP server whose package is unknown** (28 December 2026, #83). The first may be the reported one. The second has no report at all, and `bunx` servers are always unknown, so the option would fail for good on some machines. The cost: a script that wants to be stricter has to read the JSON.
- **`--fail-on` gives 4 if it found nothing but couldn't check everything** (28 December 2026, #83). Whoever wrote a project can make its lockfile unreadable to affectd, for example by making it too large, so a 0 would let that through. Old threat data and a refused update count too. We rejected 1, because the scan did finish and there is a report, and 3, because nothing was found. The cost: a home folder nearly always has files that can't be read, so there `--fail-on` seldom gives 0.
- **`scan` doesn't download threat data that is under an hour old** (28 December 2026, #83). It is built every hour, so there would hardly be newer data, and each download is 4.8 MB. The cost: a report published in the meantime is seen up to an hour later.
- **A copy of the threat data from the future is refused** (28 December 2026, #83). No signed file can have such a date, and genuine data would never replace it, so a forged one would stay for good. The cost: if the clock is over five minutes behind and there is no network, the scan fails. Replaced on 28 December 2026.
- **affectd keeps its data in the system's folder for local state** (28 December 2026, #83): `~/Library/Application Support/affectd`, `$XDG_STATE_HOME/affectd` or `~/.local/state/affectd`, and `%LocalAppData%\affectd`. We rejected the cache folders of macOS and Linux, because cleaners empty them, and Windows' roaming folder, because it can be copied to other computers.
- **Scanning one folder uses a database of its own, deleted afterwards** (28 December 2026, #83). The stored inventory is the home folder's, and another scan would replace it.
- **The signature is kept with the threat data and checked on every scan** (28 December 2026, #84). Someone who can write to affectd's folder, such as a pull request to a project that has it inside, could otherwise bring data of their own. The signature is in the same file, in a block that zstd decoders pass over, so one rename replaces both. We rejected a second file: a scan that reads while an update writes, or a crash between the two writes, would find a pair that doesn't match. The check takes about 2 ms. It also replaces refusing data from the future: signed data with such a date means that this computer's clock is behind, so the scan says that and `--fail-on` gives 4.

## CI and tooling

- **Don't use Allstar** (13 December 2026, #42). OpenSSF retired the hosted app, and its branch-protection check can't read GitHub rulesets. The "Protect main" ruleset covers those rules.
- **Check the lint fixtures as Linux on every machine** (13 December 2026, #44). One fixture uses a call that only Linux has, so `make check` failed on macOS. We rejected deleting that fixture, because part of a safety rule would then be untested.
