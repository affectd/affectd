# Decision records

Each file records one decision: what we chose, why, and what we rejected. When someone asks why affectd works a certain way, the answer should be here. Smaller decisions are in the [decision log](log.md), one short entry each.

To propose a change, copy `0000-template.md` to the next number, open a pull request, and link it from an issue. A record is accepted when the maintainers approve the pull request. Accepted records aren't edited later; a new record replaces an old one and says so.

| Record | Decision | Status |
| --- | --- | --- |
| [0001](0001-go-for-the-engine.md) | Go for the detection engine | Accepted |
| [0002](0002-native-desktop-apps.md) | Native desktop apps, no web views | Accepted |
| [0003](0003-signed-threat-data-file.md) | Threat data as a signed file built on GitHub | Accepted |
| [0004](0004-first-run-scope.md) | What the first run checks | Accepted |
| [0005](0005-source-authority.md) | Which source wins when sources disagree | Accepted |
| [0006](0006-updates-by-install-method.md) | Updates depend on how affectd was installed | Accepted |
| [0007](0007-release-and-pipeline-security.md) | How releases and pipelines are protected | Accepted |
| [0008](0008-deterministic-detection-ai-explains.md) | Detection is deterministic; AI only explains | Accepted |
| [0009](0009-credential-handling.md) | Record where credentials live, never their values | Accepted |
| [0010](0010-no-accounts.md) | No accounts; team features come later | Accepted |
| [0011](0011-macos-and-windows-distribution.md) | Homebrew first on macOS; SignPath for Windows | Accepted |
| [0012](0012-community-and-licensing.md) | Licence and community rules | Accepted |
| [0013](0013-no-ai-agents-in-ci.md) | No AI agents in CI | Accepted |
| [0014](0014-coderabbit-advisory-review.md) | CodeRabbit reviews as an advisor, never a gate | Accepted |
| [0015](0015-threat-data-format.md) | The threat-data file is a zstd stream of Protocol Buffers records | Accepted |
| [0016](0016-our-own-npm-lockfile-readers.md) | Our own readers for npm's lockfiles | Proposed |
| [0017](0017-packages-that-mcp-servers-run.md) | Record the package that an MCP server runs | Proposed |
| [0018](0018-threat-data-builder.md) | How the threat data is built | Proposed |
| [0019](0019-matching-without-an-index.md) | Matching reads the data file once, without an index | Proposed |
| [0020](0020-campaign-pack-format.md) | Campaign packs are YAML files that only describe | Proposed |
| [0021](0021-looking-for-traces.md) | Traces are looked for during the package scan | Proposed |
