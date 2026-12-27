---
paths:
  - "internal/match/**"
  - "internal/data/**"
---

# Matching and threat data

These decisions are settled; follow them rather than re-deriving them.

Which source wins when sources disagree:

- **Affected versions:** ecosystem databases (OSV, GitHub Advisory Database) for open-source packages; the vendor's own advisory for vendor products; NVD only as a fallback. Explicit fixed versions and bounded ranges beat open-ended ranges. This orders the sources in the data file; any one that lists the installed version is enough for a finding (decision 0019).
- **Exploited:** one trusted source is enough (CISA KEV, CISA's "active" exploitation rating, or a vendor's in-the-wild statement).
- **Malicious:** an OpenSSF report counts until it is withdrawn. A withdrawal always wins; remove the finding and tell the user why.
- If sources still disagree about the installed version, report the finding with a "sources disagree" note. Never drop it silently.

Other invariants:

- Re-matching new threat data runs against the stored inventory and must not read any scanned file. The data file is read again. That is what keeps retroactive alerts cheap.
- Reject a data file that fails the signature or signing-identity check, or that is older than the stored copy. Keep using the last good copy and warn the user once data is more than 48 hours old.
- Devices only download threat data. No code path may send a device's inventory anywhere.
- A match reads the data file once and decodes only the reports about installed packages; there is no index (decision 0019). If the file can't be read, return an error, never an empty result.
- An installed version that isn't known, or that can't be compared, is never "not affected". SCALIBR's comparison puts such versions before every real one, so check for them first.
- Whoever publishes a package controls how many versions a report lists, and any repository can name thousands. Never compare each installed version with each listed one, and keep a comparison cheap for versions of 256 characters.

Performance budget, checked by `BenchmarkMatch` and `BenchmarkRematch`: matching 10,000 installed packages against 250,000 reports, including reading the data file, takes under 50 ms on a laptop and allocates under 100 MB.
