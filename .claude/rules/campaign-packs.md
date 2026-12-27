---
paths:
  - "campaigns/**"
  - "internal/campaign/**"
---

# Campaign packs

A campaign pack describes one known attack: what it leaves behind, and how to respond. `campaigns/README.md` documents the format and decision 0020 the reasons for it. `internal/campaign` checks it.

- Every indicator (a path, with a hash or text) cites a public source in the pack's `references`. No source, no indicator: a wrong indicator causes false alarms for every user.
- Each indicator proves the attack on its own; leave out one that a clean machine could have. A file that the attack only changed has `change: edited`. Generic locations such as `~/.npmrc` are credential locations for the response steps, not evidence of infection.
- Each pack has a replay fixture in `testdata/fixtures/<pack-id>/` that triggers it, and it must stay quiet on `testdata/fixtures/clean/`.
- Response steps keep this order, because attackers plant dead-man switches that wipe the machine when a token is revoked: remove persistence first, then revoke all affected credentials at once, then look for abuse, then clean up, then verify.
