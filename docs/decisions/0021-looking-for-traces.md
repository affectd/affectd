# 0021. Traces are looked for during the package scan

Status: Proposed

## Context

Campaign packs ([0020](0020-campaign-pack-format.md)) describe files that an attack leaves behind. Some have a known path, such as one in the home folder. Others can be in any project or package, so affectd has to go through the disk to find them.

There may be hundreds of packs one day, and affectd runs on someone's laptop all day. So the time mustn't grow much with the number of packs.

## Decision

The package scan already lists every file. It passes each one on to `internal/trace`, which looks its name up in a table of the names that packs use. If the name is there, the rest of the path and the place are compared. Only then is the file opened, for its hash and text.

- The package scan knows nothing about attacks. It calls a function with each name.
- Traces with a known path are looked up directly.
- A name with a `*` can't be in the table, so those are compared one by one.
- The scan doesn't follow links. A link that could be on the way to a trace is followed if it stays in the scanned folder, and reported if not.
- A file that can't be checked, such as one over 64 MB, is reported. It is never taken for clean. A scan reads at most 1 GB, the smallest files first, and reports those that don't fit. Files with holes in them cost an attacker no space but would keep us reading for hours.
- On macOS and Windows, names are compared in a form that ignores case and the other differences that macOS ignores. It opens `settings.json` for a file whose name starts with a long s (`ſ`), so an attack could hide that way. This needs `golang.org/x/text`, which we already had through OSV-SCALIBR. The standard library can't do it.
- `project` means any folder outside installed packages. An attack could remove a `package.json` or `.git`, and a trace proves the attack without them.

We measured three designs on a folder with 273,600 files and folders, 167 projects and 6,372 packages. Listing it takes about 0.8 s. This is the time that each one adds, without opening files:

| Traces | Look up each path after the scan | Compare each file with each trace | Table |
| --- | --- | --- | --- |
| 25 | 94 ms | 47 ms | 6 ms |
| 250 | 519 ms | 149 ms | 7 ms |
| 2,500 | 4,145 ms | not measured | 11 ms |

## Consequences

- A new pack needs a new scan. That is different from new reports about packages, which are matched against the stored inventory. The store can't know about files that nobody looked for before.
- Many traces for one common file name, such as `index.js`, or with a `*` in the file name would make this slower. In the worst case, 250,000 files that all have a name from 100 traces, `BenchmarkVisitor` takes about 1.5 s. Without such a name it takes about 4 ms.
- Following links costs time: on that folder, the step after the scan went from 0.01 s to 0.5 s. The scan itself takes 4.6 s.
- Folders that the package scan can't list are in its own errors, so `affectd scan` has to show both lists. It also has to find out where places such as `temp` are on each system.
- A scan has to start above the places. One that starts in a folder such as `.claude` can't see that name, and misses its traces.
- Links with an absolute target are reported even if they stay in the scanned folder. On Windows, pnpm and npm make links like that for packages, so a clean project could give hundreds of errors there. That has to be solved before we support Windows.
- A text is compared with the file's bytes. An attack that writes the same setting in another way, such as with JSON escapes, isn't found by it.
- Fixtures only test the path of a trace that needs a hash, because we don't store malware. Tests with made-up files cover the hashing.

## Alternatives considered

- Looking up each path after the scan: the simplest code, but it takes one lookup for each trace in each folder.
- A scan of its own: fully separate, but goes through the disk twice.
- OSV-SCALIBR's detectors: they run after its scan and look for their own files, which is the first alternative again.
