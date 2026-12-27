# 0020. Campaign packs are YAML files that only describe

Status: Proposed

## Context

affectd matches installed packages against reports, but that isn't enough to find an attack. The one on axios in 2026 rewrote its own version to a clean one, and others leave startup items and editor hooks that stay after the package is gone. So affectd also has to look for the traces that a known attack leaves, and tell the user what to do.

A wrong pack does harm: a false alarm, or advice that sets off an attack's wiper. Packs also change often. [Bumblebee](https://github.com/perplexityai/bumblebee), a similar scanner, added about 20 attacks in 2026, most of them from May on.

We compared the traces of nine attacks: three Shai-Hulud waves, Nx, GlassWorm, LiteLLM, axios, SANDWORM_MODE and Miasma. A path, the file's hash and the text in it find at least one trace of each.

## Decision

**Format.** One YAML file for each attack in `campaigns/`, documented in [its README](../../campaigns/README.md). A pack holds traces and response steps. It has no regular expressions and nothing that affectd runs. The steps are text for the user, and only a reviewer can tell whether they are good advice.

**Traces.**

- Each trace proves the attack on its own. There are no weak traces and no rules that combine them.
- Traces are looked for on every scan, not only when a bad package is found.
- A path starts from a named place, never from the root of the disk. A `*` stays within one name and needs a hash or a text. The scanner needs a matcher that takes linear time.
- A path means the same on every system, so names that Windows reads differently aren't allowed.
- Each trace names its sources.
- Each trace says whether the attack created the file or edited it. There is no default, because a wrong one would tell users to delete their `.zshrc`.
- One trace of each pack has no hash. Fixtures have made-up contents, so they can't test a hash. A made-up pack tests the hashing itself, and reviewers check the real hashes.

**Response steps.** There are five fixed phases, and affectd shows them in the same order for every attack: remove persistence, revoke credentials, look for abuse, clean up, verify. Shai-Hulud 2.0 and Mini Shai-Hulud can wipe the home folder once their access is gone, and researchers disagree about which token sets off the second one.

**Checks.** `internal/campaign` refuses a pack with an unknown field, an empty one, a character that can't be seen, or YAML that is easy to misread, such as aliases.

**Delivery.** Packs will reach users as a new kind of record in the signed threat data ([0015](0015-threat-data-format.md)), so a new attack doesn't need a new release of affectd. The builder reads the YAML, and devices never do. This is a later change, and replaces the sentence in 0015 that packs aren't part of the file. These rules are settled here, because a device may be older than the pack it gets:

- A device skips a trace with a field or a value that it doesn't know, and says that an update is needed. The data reader drops unknown fields today, which would turn "this file with this text" into "this file".
- If it doesn't know something in the response steps, it shows none of them, only that an update is needed. A missing step could be the one that has to come first.
- If it doesn't know a field anywhere else in the pack, it uses the traces it knows, and says that an update is needed.
- The builder writes the systems of every trace out. An empty list is a mistake there, never "all systems".
- The builder checks the size of each encoded pack, because a device refuses the whole file if one message is over the limit.

## Consequences

- Both maintainers can review a pack without reading code.
- An attack that leaves only processes, network traffic or traces in a GitHub or npm account can't be found this way. The steps can still tell users where to look.
- Windows registry values are missing. GlassWorm, axios and Miasma start again through one. Their files are found, but the user isn't told about the leftover value. This is the first thing to add.
- Packs don't list packages, because the threat data does.
- `go.yaml.in/yaml/v3` becomes a direct dependency. It is the YAML organisation's own library, and was in the module graph already.

## Alternatives considered

- STIX 2.1: a standard, but its response object is only a stub, so it can't order steps, and it is far larger than what we need.
- ForensicArtifacts and osquery packs: they describe where to look, but have no sources for each path and no response steps.
- CACAO playbooks: they order steps, but need a whole workflow for a list, and describe no traces.
- Bumblebee's catalogs: only packages and versions.
- A Go detector for each attack: it can check anything, but is harder to review and reaches users only with a new release.
- Packs built into the binary: simpler, but users would wait for a release and its update.
- Traces marked as weak or strong: more traces, but weak ones are what causes false alarms.
