# 0016. Our own readers for npm's lockfiles

Status: Proposed

## Context

[0001](0001-go-for-the-engine.md) chose OSV-SCALIBR for inventory. For `yarn.lock`, `pnpm-lock.yaml` and `package-lock.json`, its extractors didn't hold up against lockfiles written by an attacker:

- **Hidden packages.** A `yarn.lock` entry with two names was listed under the first only. pnpm 9's `snapshots`, which it installs from, weren't read.
- **Time.** A crafted 1 MiB `pnpm-lock.yaml` took over 17 seconds. For a `package-lock.json`, the time grows with the square of its size: 0.07 s for 1,286 packages and 1.4 s for 6,000, because the extractor searches the file for each package's line number. affectd doesn't use line numbers.

A 512 KiB limit kept that time down, but it also refused ordinary projects, such as one made with `react-scripts` 5 (1,286 entries, 645 KB).

## Decision

affectd reads these three formats itself. SCALIBR's extractors still choose the files, so the rules for lockfiles inside `node_modules` stay the same.

- Each reader accepts only the form that the package manager writes. Anything else is reported as an error, never left out silently. Packages that could still be read are listed beside the error.
- Each takes time in proportion to the file's size, and reads at most 4 MiB and 20,000 entries.
- `bun.lock` stays with SCALIBR, behind our own check of its form, at 512 KiB and 3,000 packages.
- Other ecosystems use SCALIBR's extractors unless one fails in the same way.

## Consequences

- A `package-lock.json` can list about 8,000 packages, as npm writes them, before it is refused.
- The rules for what npm installs from a `package-lock.json` are now ours to follow. npm 11 and older read an `npm-shrinkwrap.json` in place of a `package-lock.json`, and npm 12 ignores it, so affectd reads both and can list a package that isn't installed. npm also reads a `yarn.lock`, so that reader follows npm's rules for `resolved` as well as yarn's.
- We maintain three readers, and must update them when a package manager changes its format. Until then, a new format gives an error, possibly with a partial list.
- A large `bun.lock` is still refused.

## Alternatives considered

- Raise the limit and keep SCALIBR: no code of our own, but 6,000 packages take 1.4 s, and a crafted file longer.
- Fix it in SCALIBR: helps everyone and is still worth proposing, but we would wait for a release, and it wouldn't refuse files in an unusual form.
