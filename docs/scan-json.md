# The JSON report

This describes the JSON form of affectd's report, for scripts that read it. It is written by `internal/report`, and [this is an example](../testdata/golden/scan-infected-npm.json).

```json
{
  "format_version": 1,
  "scan": { "root": "/home/fake-user", "finished_at": 1766000000, "unread": 0 },
  "threat_data": { "built_at": 1765990000 },
  "packages": [
    {
      "severity": "compromised",
      "ecosystem": "npm",
      "name": "fake-stealer",
      "version": "4.2.0",
      "reports": [
        {
          "id": "MAL-0000-1",
          "kind": "malicious",
          "severity": "compromised",
          "source": "openssf",
          "sources_disagree": false,
          "withdrawn_at": 0
        }
      ],
      "locations": ["shop/package-lock.json"],
      "mcp_servers": [{ "name": "files", "source": ".cursor/mcp.json", "project": "" }]
    }
  ],
  "unknown_mcp_servers": [],
  "unsupported_mcp_servers": []
}
```

Every field is always there, and a list is never `null`. Times are Unix seconds. Paths are relative to `scan.root`, with forward slashes, unless it says otherwise.

| Field | Meaning |
| --- | --- |
| `format_version` | See [Changes](#changes). |
| `scan.root` | The folder that was scanned, as an absolute path. |
| `scan.finished_at` | When the scan ended. |
| `scan.unread` | How many files, folders and links couldn't be read, or not fully. Unless it is 0, something may be missing from the report. |
| `threat_data.built_at` | When the threat data was built that the scan was checked against. |
| `packages` | One entry for each version of a package that something is reported about, the most severe first. |
| `packages[].severity` | The most severe one of its reports. |
| `packages[].ecosystem` | `npm`, `PyPI`, `VSCode` or `Docker`. |
| `packages[].version` | Empty if it isn't known. |
| `packages[].reports[].id` | The report's ID, such as `MAL-2025-1234` or `CVE-2025-0001`. |
| `packages[].reports[].kind` | What the report says: `malicious` or `exploited`, for a vulnerability that attackers are using. |
| `packages[].reports[].source` | The first source that lists this version, or that can. |
| `packages[].reports[].sources_disagree` | Whether another source doesn't list this version. |
| `packages[].reports[].withdrawn_at` | When the report was withdrawn, or 0 if it stands. |
| `packages[].locations` | The files and folders that show the package is installed. |
| `packages[].mcp_servers` | The MCP servers whose configuration asks for the package. |
| `unknown_mcp_servers` | The MCP servers that a launcher affectd knows, such as `npx` or `uvx`, starts from a package it can't identify. They couldn't be checked, so someone has to. |
| `unsupported_mcp_servers` | The MCP servers of a kind that affectd doesn't check: those that start another program, such as `pnpm` or a script, run a container image, or are reached at an address. |
| `name`, `source` and `project` of a server | What the configuration calls it, the configuration file, and the folder of the only project it is for, as the tool recorded it, or empty. |

The severities, from the most severe:

- `compromised`: this version is reported as malicious.
- `exploited`: this version has a vulnerability that attackers are using.
- `unclear`: it may be one of the two, but the version isn't known or can't be compared. Someone has to check.
- `withdrawn`: it was reported, but the report was withdrawn.

**An empty `packages` isn't enough to call a machine clean.** Look at `scan.unread`, `unknown_mcp_servers` and `unsupported_mcp_servers` too: they say what wasn't checked.

Names, paths, versions and IDs come from scanned files and from published reports, so an attacker can choose them. Characters that can't be seen or that control a terminal are escaped, as in `\u001b`, so the JSON is safe to print. A parser turns them back into the real characters, so strip them before you print a value. Bytes that aren't UTF-8, which a path on Linux can have, become U+FFFD.

## Changes

`format_version` goes up only for a change that could break a script, such as a field that is removed or means something else. New fields, severities, kinds and ecosystems can come without that, so ignore a field that you don't know, and treat an unknown severity as something to check.
