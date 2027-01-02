# 0015. Threat-data file format

Status: Accepted, 6 December 2026

## Context

[0003](0003-signed-threat-data-file.md) settles that one signed data file is built every hour and that devices only download it. This record settles what is inside it.

The file holds the full history of malicious-package reports ([0004](0004-first-run-scope.md)), about 250,000 records today, plus the vulnerabilities that a trusted source reports as exploited. The malicious-package feed keeps growing, and a single worm can add hundreds of reports in a day. Devices load each new file on someone else's laptop, and matching must stay within the budget in `.claude/rules/matching.md`: under 50 ms for 10,000 packages, with the index under 100 MB. Holding every decoded record in memory costs a few hundred bytes per record, so that budget would run out as the feed grows. The format has to let devices index by package and decode only the records they need.

Every field that comes from a source is attacker-written. Anyone can publish a package with a crafted name and get it reported.

## Decision

**Container.** The file is a single zstd stream named `affectd-data-v1.pb.zst`, signed with a Sigstore bundle as in `docs/ci/data-build.yml`. The major format version is part of the name, so a breaking change publishes `affectd-data-v2.pb.zst` alongside v1. Devices verify the bundle against the data repository's build workflow before they decompress a single byte.

**Layout.** The decompressed stream is a sequence of Protocol Buffers messages, each preceded by its length as a varint (the `protodelim` encoding). One `Header` comes first, then the `Record`s, sorted by ecosystem, name and ID. One record covers one package: a report that affects several packages becomes one record for each, sharing the report's ID. F08 adds the schema as `proto/affectd/data/v1/data.proto`, where `buf lint`'s standard rules expect the `affectd.data.v1` package, and generates its Go code into `internal/data/datapb`:

```proto
syntax = "proto3";

package affectd.data.v1;

option go_package = "github.com/affectd/affectd/internal/data/datapb";

// The first message in the stream.
message Header {
  uint32 format_major = 1;     // 1 for this format
  uint32 format_minor = 2;     // raised for additive changes
  int64 generated_at = 3;      // build time, Unix seconds; orders files and drives the 48-hour warning
  uint64 record_count = 4;     // number of records that follow
  repeated Source sources = 5;
}

message Source {
  string name = 1;             // for example "osv" or "cisa-kev"
  int64 retrieved_at = 2;      // when the builder fetched it, Unix seconds
}

enum Kind {
  KIND_UNSPECIFIED = 0;
  KIND_MALICIOUS = 1;
  KIND_EXPLOITED_VULNERABILITY = 2;
}

message Record {
  string id = 1;               // the authoritative report's ID, such as MAL-2025-1234
  repeated string aliases = 2; // other IDs for the same report, such as its CVE
  Kind kind = 3;
  string ecosystem = 4;        // OSV ecosystem name, such as "npm" or "PyPI"
  string name = 5;             // package name as the source publishes it
  repeated Affected affected = 6;    // in authority order: the first entry decides
  repeated Exploitation exploited = 7;
  string summary = 8;          // attacker-written text
  int64 published = 9;         // Unix seconds
  int64 withdrawn = 10;        // Unix seconds; 0 unless the report was withdrawn
}

message Affected {
  string source = 1;           // which source says this
  repeated Range ranges = 2;
  repeated string versions = 3;
}

enum RangeType {
  RANGE_TYPE_UNSPECIFIED = 0;
  RANGE_TYPE_SEMVER = 1;
  RANGE_TYPE_ECOSYSTEM = 2;
}

message Range {
  RangeType type = 1;
  repeated Event events = 2;
}

message Event {
  oneof event {
    string introduced = 1;
    string fixed = 2;
    string last_affected = 3;
    string limit = 4;
  }
}

message Exploitation {
  string source = 1;           // for example "cisa-kev" or a vendor
  int64 reported_at = 2;       // Unix seconds
}
```

**What the builder guarantees.**

- The builder orders `affected` entries by [0005](0005-source-authority.md) and the matching rules, so the first entry decides. Devices check the installed version against the other entries only to add a "sources disagree" note. Changing the precedence then needs a new builder, not a new release of affectd.
- A withdrawn report stays in the file as a tombstone: its ID, package and withdrawal time, with no `affected` entries. Devices remove the finding and say why, instead of guessing why a record disappeared.
- A vulnerability is included only when a trusted source reports it as exploited, and its record has at least one `exploited` entry. affectd isn't a general vulnerability scanner.
- The builder cuts strings to the limits below. A record that still can't meet them is left out and logged. A published file must never fail a device's checks because of something an attacker published, or one crafted package name would stop updates for every user.
- `generated_at` is later than the previous published file's, because devices install only a file newer than theirs. The builder checks the latest release before publishing. It sets `generated_at` before signing, so it is never later than the signature's timestamp.
- The output is sorted, so the same source data always gives the same decompressed bytes.

**What devices check.** A device refuses the whole file, keeps its last good copy and tells the user why when:

- the signature or signing identity doesn't verify;
- the download is over 64 MiB, or it decompresses to more than 1 GiB;
- the first message isn't a `Header`, or `format_major` isn't 1;
- `generated_at` is earlier than the stored copy's, or more than 5 minutes later than the earliest verified Sigstore timestamp on the signature;
- a message is over 64 KiB or isn't valid Protocol Buffers with valid UTF-8 strings;
- a record has no ID, ecosystem or name;
- a string or list is over its limit: IDs and versions 128 bytes, ecosystem and source names 64 bytes, names and summaries 512 bytes, at most 64 sources in the header, 64 aliases, 64 affected entries, 64 `exploited` entries, 64 ranges, 1,024 events per range and 10,000 versions per entry;
- a range type is unknown or unspecified, or an event has no value, because skipping a range could miss a detection;
- the number of records doesn't match `record_count`, or bytes follow the last record.

A file with the same `generated_at` as the stored copy is the one the device already has: it isn't installed again, and that isn't an error. The bound on `generated_at` comes from the transparency log or timestamp authority, never the device's clock, so one file with a wrong timestamp can't make devices refuse every later file.

A record with an unknown or unspecified `kind` is skipped, so a later minor version can add kinds without breaking older releases. Unknown fields are ignored. The builder and devices share these limits as constants, and raising one is a reviewed change. Files are ordered only by their own `generated_at`, never by the device's clock, so a wrong clock can only affect the 48-hour warning.

**How devices download and verify.**

- Devices resolve the latest release's tag first, then download the file and its bundle from that release. A release published between the two downloads then can't pair a file with another file's bundle.
- The bundle is at most 1 MiB. Devices verify it with sigstore-go against Sigstore's public-good trusted root, which is embedded in the binary and refreshed for each release. They make no TUF requests, keep no trust state on disk and work offline.
- The installed copy keeps its bundle, in a zstd skippable frame before the file as it was published, and is verified again whenever a scan starts.
- The signing identity must be exactly the data repository's `.github/workflows/build.yml` on `refs/heads/main`, issued by `https://token.actions.githubusercontent.com`, the same identity `data-watch.yml` checks.
- The builder signs only with signing services (Fulcio, Rekor, the timestamp authority) that the trusted roots in supported releases contain. Moving to a new one waits until the releases that trust it are the supported ones.
- zstd frames use a window of at most 8 MiB and no long-distance matching, so devices decode with a bounded window. The builder and devices share this setting with the other limits.

**Compatibility.**

- Adding a field, a kind or a source name raises `format_minor`. Older releases ignore what they don't know.
- Field numbers are never renumbered or reused, and removed fields are marked `reserved`, as for the local API (`.claude/rules/proto.md`).
- Any other change is a new major version, published under its own file name alongside the old one for at least six months.
- `testdata/threatdata/` keeps a test vector for every format version, and the tests keep decoding every vector of each major version a release supports.

**Dependencies.** `google.golang.org/protobuf` decodes the messages; the local API in `proto/` needs it too. `github.com/klauspost/compress` provides zstd, which Go's standard library doesn't have. `github.com/sigstore/sigstore-go` verifies the bundle offline; it is the verifier cosign and `gh attestation` use. F08 adds all three and confirms each is the intended module first.

## Consequences

- Devices can keep the verified stream on disk and hold only a key index in memory, decoding the records for installed packages on demand. The index takes a few bytes per record rather than a few hundred, so matching stays inside its budget as the feed grows. F09 chooses the index, and `BenchmarkDataLoad` in F08 measures loading.
- Each update downloads the full file, which 0003 estimates at about 4 MB. At hourly updates that is roughly 100 MB a day per device, which #26 will measure. Deltas can come later as another signed file of `Record` messages, without changing this format.
- The builder and devices must check records with the same code. Otherwise a builder that accepts something devices refuse would stop updates for everyone. Go can't import `internal/` packages across modules, so #22 decides where the builder's code lives.
- sigstore-go grows the binary from 7.5 MB to 18.3 MB (stripped, darwin/arm64), the largest dependency cost in v0.1. Verifying Sigstore bundles correctly by hand would take far more code than it saves.
- A Sigstore key rotation reaches devices only through a new affectd release. That is the price of verifying offline without a second host.
- The file isn't readable without tooling. Debugging takes a small decoder rather than `zstdcat | jq`.
- Campaign packs aren't part of this file; #20 decides how they ship.
- `docs/ci/data-build.yml` and `.github/workflows/data-watch.yml` use the new file name.

## Alternatives considered

- JSON Lines with OSV's field names: readable with standard tools and no new dependency. But by our estimate it decodes three to five times slower, with far more allocation, at about twice the raw size. Its compatibility rules would be conventions, where `buf breaking` can check a schema.
- A prebuilt SQLite database: devices would build no index. But every device would parse a downloaded database file, a large attack surface. The file is also bigger, and deltas can't update it.
- A zero-copy format such as FlatBuffers or Cap'n Proto: the fastest load. But Go's FlatBuffers library has no verifier, so a malformed file would crash the service, and Cap'n Proto's Go library is a heavier, less common dependency. Once devices index keys only, decoding speed is no longer the bottleneck.
- gzip from the standard library instead of zstd: no dependency, but a larger download, up to 24 times a day.
- A tar archive of several files, as the build template had: one more parser, for nothing a single stream needs.
- Fetching Sigstore's trusted root through TUF on each device: key rotation without a release, but a second host, trust state on disk, and failures on devices offline long enough for the metadata to expire.
- Writing our own bundle verifier on the standard library: no dependency, but 1,000 to 1,500 lines of certificate, transparency-log and timestamp checks that we would have to keep correct as Sigstore changes.
