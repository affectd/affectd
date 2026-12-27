# Campaign packs

A campaign pack is a YAML file that describes one real attack: the traces it leaves on a developer's machine, and what to do about them. affectd looks for the traces and shows the steps. A pack can't run anything.

A pack is named after its `id`, such as `campaigns/fake-worm.yaml`, and so is its fixture folder. This one describes an attack that doesn't exist:

```yaml
id: fake-worm
name: Fake Worm
references:
  advisory: https://example.com/advisories/fake-worm
  research: https://example.com/blog/fake-worm-analysis
traces:
  # A startup item that exists only if the attack ran.
  - in: home
    os: [macos]
    path: Library/LaunchAgents/com.example.fake-worm.plist
    change: created
    persistence: true
    sources: [advisory, research]
  # The user's own file, with a line that the attack added.
  - in: home
    os: [macos, linux]
    path: .zshrc
    change: edited
    contains: ["node ~/.fake-worm/run.js"]
    persistence: true
    sources: [research]
  # A file in any package. Packages with a scope need the second one.
  - in: node_modules
    path: "*/fake_worm.js"
    change: created
    sha256:
      - 0000000000000000000000000000000000000000000000000000000000000000
      - 1111111111111111111111111111111111111111111111111111111111111111
    sources: [advisory]
  - in: node_modules
    path: "@*/*/fake_worm.js"
    change: created
    sha256:
      - 0000000000000000000000000000000000000000000000000000000000000000
      - 1111111111111111111111111111111111111111111111111111111111111111
    sources: [advisory]
  # A package that is only ever part of the attack. The / means a folder.
  - in: node_modules
    path: fake-worm-loader/
    change: created
    sources: [advisory]
response:
  remove_persistence:
    - Unload and delete com.example.fake-worm.plist, and remove the added line from .zshrc.
  revoke_credentials:
    - Revoke your npm and GitHub tokens, all at once.
  look_for_abuse:
    - Look for repositories and npm releases that you didn't make.
  clean_up:
    - Delete node_modules and install again from a clean lockfile.
  verify:
    - Scan again. There should be no findings.
```

## Traces

Each trace has to prove the attack on its own, because one match is enough for a finding. Leave out a trace that a clean machine could have, such as a file named `inventory.txt`. If a trace has several conditions, all of them have to match.

Every pack needs at least one trace without `sha256`. A test fixture has made-up contents, so a hash never matches it. The tests check the path of a trace with a hash, but nothing tests that the hash is right, so check each one against its source.

| Field | Meaning |
| --- | --- |
| `in` | The place that `path` starts from, from the table below. |
| `os` | `macos`, `linux` or `windows`. Without it, every system that has the place. |
| `path` | The file, with forward slashes. A `/` at the end means a folder. See below for `*`. |
| `change` | `created` if the attack made the file or folder. `edited` if the file is the user's or a package's own and the attack changed it: the advice is then to undo the change, never to delete the file. Always needed, and `edited` needs `sha256` or `contains`. |
| `sha256` | The hashes of the file's known versions. One has to match. |
| `contains` | Texts that all have to be in the file, exactly as it spells them. Each is part of one line, and one of them has at least 16 characters. |
| `persistence` | It starts the attack again, such as a startup item or an editor hook. |
| `sources` | The names of the `references` that describe this trace. At least one. |

In a path:

- `*` stands for any text within one name, also none, and also in names that start with a dot. No other character is special. A path with `*` needs `sha256` or `contains`, and can start with `*/` only in `node_modules`, `site-packages` and `extensions`.
- Upper and lower case are the same on macOS and Windows, and different on Linux.
- A link that leads out of the place, has an absolute target or leads to another link isn't followed. affectd reports that it couldn't check it. For `project` and the other places that can be anywhere, this is about the folder that is scanned: a link above the place, such as a project folder on another disk, isn't reported, and that disk needs a scan of its own. A link to a folder in `node_modules`, `site-packages` or `dist-packages` is reported, because projects aren't looked for there.
- A trace with only a path is found by its name, even if it is a link that isn't followed.
- Names that mean something else on Windows, such as `a:b`, `nul` or one that ends with a dot, aren't allowed on any system.

| Place | Where it is |
| --- | --- |
| `home` | The user's home folder |
| `project` | Any folder, except in `node_modules`, `site-packages` and `dist-packages` |
| `node_modules` | Any `node_modules` folder, so the path starts with a package's name |
| `site-packages` | Any Python `site-packages` or `dist-packages` folder |
| `extensions` | Any folder named `extensions`, such as `.vscode/extensions` |
| `temp` | `/tmp`, on macOS also the user's `$TMPDIR`, and `%TEMP%` on Windows |
| `library` | `/Library` (macOS) |
| `appdata`, `localappdata`, `programdata` | The Windows folder with that name |

## Response steps

The steps are always shown in this order, whatever order the file has them in: `remove_persistence`, `revoke_credentials`, `look_for_abuse`, `clean_up`, `verify`. Some attacks wipe the home folder when a stolen token is revoked, so what keeps the attack running has to go first.

`clean_up` and `verify` are always needed, and `remove_persistence` if a trace has `persistence`. Each step is one line of plain text, without links.

affectd never runs a step, but users will do what it says, and no check can tell good advice from bad. Reviewers have to read each step, and make sure that no step before `revoke_credentials` revokes or changes a token.

## YAML

Some YAML can be read in two ways, so a pack can't have:

- a field without a value, or an empty list. Leave the field out
- anchors, aliases or tags
- a comment on the same line as a value. A text with a `#` needs quotes
- characters that can't be seen, also in comments

A pack has at most 64 KiB, and a list at most 64 entries.

## Sources

Use the advisory or the analysis by the researchers who found the attack, and check each path and hash against it. See [CONTRIBUTING.md](../CONTRIBUTING.md#campaign-packs) for what else a pack needs. The reasons for this format are in [decision 0020](../docs/decisions/0020-campaign-pack-format.md).
