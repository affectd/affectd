# 0017. List the packages that MCP servers run

Status: Proposed

## Context

Many MCP servers are configured as `npx some-package` or `uvx some-package`. The inventory in #52 lists such a server as `npx …`, because the package is in the arguments, and arguments can also hold credentials ([0009](0009-credential-handling.md)). So when that package is reported as malicious, affectd can't say that an AI tool is set up to run it.

A copy that has already been downloaded is found in npm's or uv's cache like any other installed package. That doesn't cover a server that hasn't run yet or a cache that was cleared, and it doesn't say which configuration runs the package.

This has to be settled before #53 fixes how the inventory is stored.

## Decision

The scan lists a package that an MCP configuration runs as an ordinary `Package`, npm or PyPI, with the configuration file as its location. `MCPServer` doesn't change.

- **Launchers:** `npx` and `uvx`, also as `npm exec`, `uv tool run` and behind Windows' `cmd /c`. Others are added when real configurations use them.
- **Finding the package:** the scan reads the launcher's options as the launcher does, from a short list of known ones, up to the package. Packages in `--package`, `--from` and `--with` count too. Everything after the package belongs to the server and is never kept.
- **What is kept:** a name that the registry would accept, and an exact version. For a tag, a range or no version, the version is unknown, as it already is for other packages.
- **When the package can't be told**, such as after an unknown option or for a Git address, nothing from the arguments is kept, and the file is reported with `ErrIncomplete`.
- **`docker` stays `docker …`.** The threat data has no container images, so there is nothing to match them against, and its options often hold secrets (`-e KEY=value`).

## Consequences

- Matching works on these packages with no special case, and #53's stored format doesn't change.
- A finding names the configuration file but not the server in it. The file can list several servers, so the user may have to look for the package name.
- An unknown version can't be cleared. If only some versions of a package are malicious, the finding has to say that affectd can't tell which one runs.
- A user who puts a credential where the package belongs would have it recorded if it looks like a package name. The launcher would send it to the registry as a name too.
- The launchers' options change over time. An option that we don't know gives an error, not a wrong package.

## Alternatives considered

- Package fields on `MCPServer`: a finding could name the server. But one server can run several packages, matching would need a second path, and the stored format would grow.
- Keeping the arguments with secrets removed: shows the most, but it means guessing what a secret looks like, and one wrong guess stores it.
- Leaving it as it is: no new parser, but a malicious server is only noticed once it has been downloaded.
