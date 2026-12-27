# 0021. Traces are looked for during the package scan

Status: Proposed

## Context

Campaign packs ([0020](0020-campaign-pack-format.md)) describe files that an attack leaves behind. Some have a known path, such as one in the home folder. Others can be in any project or package, so affectd has to go through the disk to find them.

There may be hundreds of packs one day, and affectd runs on someone's laptop all day. So the time mustn't grow with the number of packs.

## Decision

The package scan already lists every file. It passes each one on to `internal/trace`, which looks its name up in a table of the names that packs use. If the name is there, the rest of the path and the place are compared. Only then is the file opened, for its hash and text.

- The package scan knows nothing about attacks. It calls a function with each name.
- Traces with a known path are looked up directly.
- A name with a `*` can't be in the table, so those are compared one by one.
- A file that can't be checked, such as one over 64 MB, is reported. It is never taken for clean.
- `project` means any folder outside installed packages. An attack could remove a `package.json` or `.git`, and a trace proves the attack without them.

We measured three designs on a folder with 273,600 files and folders, 167 projects and 6,372 packages. Listing it takes about 0.8 s. This is the time that each one adds, without opening files:

| Traces | Look up each path after the scan | Compare each file with each trace | Table |
| --- | --- | --- | --- |
| 25 | 94 ms | 47 ms | 6 ms |
| 250 | 519 ms | 149 ms | 7 ms |
| 2,500 | 4,145 ms | not measured | 11 ms |

## Consequences

- A new pack needs a new scan. That is different from new reports about packages, which are matched against the stored inventory. The store can't know about files that nobody looked for before.
- Many traces with a `*` in the file name would make this slower. None has one so far.
- A text is compared with the file's bytes. An attack that writes the same setting in another way, such as with JSON escapes, isn't found by it.
- Fixtures can't test the traces that need a hash, because we don't store malware. Tests with made-up files cover the hashing.

## Alternatives considered

- Looking up each path after the scan: the simplest code, but it takes one lookup for each trace in each folder.
- A scan of its own: fully separate, but goes through the disk twice.
- OSV-SCALIBR's detectors: they run after its scan and look for their own files, which is the first alternative again.
