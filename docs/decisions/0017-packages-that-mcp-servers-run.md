# 0017. Record the package that an MCP server runs

Status: Proposed

## Context

Many MCP servers are configured as `npx some-package` or `uvx some-package`. The package is in the arguments, which can also hold credentials ([0009](0009-credential-handling.md)). If the inventory lists such a server only as `npx`, a malicious one looks the same as a safe one.

A copy that has already been downloaded is found in npm's or uv's cache like any other installed package. That doesn't cover a server that hasn't run yet or a cache that was cleared, and it doesn't say which server runs the package.

This has to be settled before #53 fixes how the inventory is stored.

## Decision

The package is recorded on the MCP server, in `MCPServer.Package`: its ecosystem, name and version. #52 implements this.

- **Launchers:** `npx`, `uvx`, `uv run --with` and `docker run`, also behind Windows' `cmd /c`. `npm exec`, `uv tool run` and `bunx` are at least marked as running an unknown package.
- **Finding the package:** the launcher's options are read from a short list of known ones, up to the package. Everything after it belongs to the server and is never kept.
- **`--package`, `--from` and `--with`:** the package that they name is recorded, because it is downloaded even if another program runs. If there are several, the server is listed once for each.
- **What is kept:** a name that the registry would accept, and an exact version. For a range, no version or a tag such as `latest`, the version is empty. An image keeps its digest or tag. What looks like a credential is left out.
- **When the package can't be told**, such as after an unknown option or for a Git address, the ecosystem is recorded without a name. That means "runs a package, but we don't know which", and must be shown that way, never as safe.

## Consequences

- A finding can name the server and its configuration file.
- #53 has to store the package with the server, and matching has to check servers as well as installed packages.
- An empty version can't be cleared. If only some versions of a package are malicious, the finding has to say that affectd can't tell which one runs.
- A recorded package is what the configuration asks for, not proof of what runs. A project's own settings, for example, can change it.
- The threat data has no container images, so nothing matches a `docker` server yet.
- A credential in lower case that stands where the package belongs can be recorded as a name. The launcher would look it up as one too.
- The launchers' options change over time. An option that we don't know gives an unknown package, not a wrong one.

## Alternatives considered

- Listing it as an ordinary `Package` with the configuration file as its location, as this record first proposed: matching and #53 wouldn't change. But a finding couldn't say which server in the file runs it.
- Keeping the arguments with secrets removed: shows the most, but it means guessing what a secret looks like, and one wrong guess stores it.
- Leaving it as it is: no new parser, but a malicious server is only noticed once it has been downloaded.
