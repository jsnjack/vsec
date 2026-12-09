# Matching

`scan` and `rescan` run inventories through the matchers below and merge their
output into findings. For saved inventories they also update the findings
history; an unsaved scan only prints its findings.

| Matcher | Ecosystems | Data | Notes |
|---|---|---|---|
| Grype (`internal/engine`) | PyPI, npm, Go modules and standard library, Fedora | Grype database | Fedora results are a cross-check only |
| Fedora matcher (`internal/fedora`) | Fedora RPM | Fedora advisory store | Primary for Fedora |
| govulncheck (`internal/govuln`) | Go | Go vulnerability database mirror | Decides whether vulnerable code is present |
| Vendored (`internal/vendored`) | Whatever the `[[vendored]]` entries map to | Grype database | The mapped packages go through Grype |

## Grype

- The database is opened once per `scan` or `rescan` and shared by all
  inventories, which are matched in parallel.
- Grype's default settings, except that matches from NVD data are kept but
  labelled (see [Labels](#labels)).
- Measured with Grype 0.122.1: 1 to 4 seconds per image, binary or repository,
  including cataloguing.
- RPMs of other distributions, such as AlmaLinux and RHEL, are matched by Grype
  alone. Syft writes an RPM's epoch into its version when it knows it
  (`2:1.35-9.el10_1`); vsec adds the epoch from the RPM header only when the
  version lacks one. The distribution's advisory (`ALSA-2026:100685`) is kept
  and shown next to the fix. Checked on 2026-12-08 with almalinux:10: 502 open
  findings, 59 with a fix.
- Grype's fixed versions of Go modules lack the `v` (`1.2.7`); vsec writes
  them as Go and govulncheck do: `v1.2.7`, and `go1.27.5` for the standard
  library.

## Fedora matcher

Which release's data applies: the image's `/etc/os-release` `VERSION_ID`,
checked against the release tags of its RPMs (`.fc44` in `8.18.0-6.fc44`).

- Rawhide images report the coming release (46) and hold builds of it and of
  the previous one; both are matched against the Rawhide data.
- ELN images say Fedora (42 on 2026-12-08) but none of their RPMs is a Fedora
  build (`.eln150`). They are not matched against Fedora data, with a warning;
  Grype's findings for them may not fit either.
- An image without `/etc/os-release` (built with `dnf --installroot`, for
  example) is matched as the release most of its RPMs were built for, with a
  warning. Grype cannot match its RPMs at all.
- An image of a release without synced data falls back to Grype's Fedora data
  with a warning, and the next `update` syncs that release.

Checked on 2026-12-08 with fedora 42, 43, 45 and rawhide, fedora-minimal
rawhide, fedora-toolbox 44, fedora-bootc 44, fedora-coreos stable and ELN.

1. Group the RPMs of an inventory by source package (`SOURCERPM`). The
   installed epoch comes from the binary package's EPOCH tag, because source RPM
   file names carry no epoch.
2. For every build in the advisory store with the same source package and
   Fedora release, compare versions with RPM's rules (epoch, version, release,
   tilde, caret), using Grype's RPM version comparison.
3. Every build newer than the installed one is a missed update. Its attributed
   CVE ids become findings; an update without CVE ids becomes one finding with
   its `FEDORA-…` id.
4. CVEs fixed in an update that the installed build already contains are
   recorded as "fixed in installed build". This is the evidence a customer
   needs when their scanner compares upstream version numbers and misses a
   backport.
5. Later: open CVE trackers with no fixing build become "known, no Fedora fix
   yet".

Cross-check: Grype's Fedora matches for the same inventory are compared on every
scan. A source package that only one of them flags is logged and counted in the
scan's result line. On the first test both flagged the same 28 source packages.

## govulncheck

- Image inventories: binary mode on each stored extract.
- Source inventories: the result stored at inventory time.
- Output is read as OpenVEX and JSON. A vulnerability whose package or function
  is not present becomes "not affected, vulnerable code not present"; one that
  is present becomes "affected".
- The Go result is the union of Grype and govulncheck, joined through the alias
  graph. govulncheck's reachability state wins when both report the same
  vulnerability.

## Alias graph

Advisories for one vulnerability carry different ids: CVE, GHSA, GO, PYSEC,
FEDORA. `findings.Merge` joins them from the aliases in each source, so a
finding is one vulnerability with all its ids, and the customer's CVE id always
finds it.

A new Go report and the GitHub advisory copied from it list no alias of each
other for days, as GO-2026-6905 and GHSA-8r27-mm5g-38ww did. The advisory links
to the golang/vulndb issue that the GO id is numbered after
(`github.com/golang/vulndb/issues/6905`), so that link joins them too.

## Filters

- Python packages whose files belong to an RPM (Syft's file ownership
  relationship, or a path under `/usr/lib*/python3*/`) are dropped; the
  Fedora matcher covers them.
- Later: accepted risks are applied last; the finding stays, with state
  "accepted" or "not affected" and a reference to the risk entry.

## Deduplication

One finding per inventory, package, version and vulnerability (after alias
merging), listing every file and path where the package was found. A runtime
and a test requirements file that pin the same package give one finding with
two locations.

## Labels

| Label | Values |
|---|---|
| shipped | shipped, not shipped (test, dev, build-only) |
| data | advisory, NVD (less precise), Fedora advisory store |
| reachability | called, present, not present, unknown |
| fix | fixed in version X, fixed in installed build, no fix yet |
| priority | act now, next release, track, not affected; see [Priority](#priority) |

Grype attaches severity, KEV and EPSS only to its own matches. A finding only
govulncheck reports carries none of them, and a Fedora finding Grype does not
confirm has Bodhi's severity but no KEV or EPSS. After merging,
`engine.Enrich` looks up such a finding's GitHub advisory and CVE ids in the
Grype database, GitHub's first, and fills in what is missing; it also fills in
the severity of any finding that has none. A Go vulnerability database id
(`GO-…`) has no record there, so a finding with no other id stays unknown.

## Vulnerability details

Each finding also carries what the report needs to judge an attack, from the
Grype database: the description, the CVSS vector with its score and who scored
it, the weakness types (CWE), the EPSS percentile, CISA's KEV dates and whether
the vulnerability is used in ransomware campaigns, and the CVE record's state
when it is rejected, disputed or still analysed. A Grype match takes them from
its own record; `engine.Enrich` fills in what that record lacks, as Fedora's
and Go's records lack CVSS vectors, from the NVD record of the CVE first, so
the vector is the one customers' scanners show. Of several CVSS vectors a
version 3 vector wins, then version 4.

Each finding also has the date its fix was released: Bodhi's push date for
the Fedora matcher, and for Grype's matches the date Grype records for the
fixed version.

The store keeps the details once per vulnerability id, in the `vulnerabilities`
table, as the newest data gave them ([data.md](data.md#the-local-store)).

## Priority

`findings.Assess` rates each finding by how likely an attack is, what it could
do and who can reach the image: CISA's SSVC decision tree reduced to the
signals vsec has. It prints the signals that decided it, so nobody has to
trust an opaque score.

| Priority | When |
|---|---|
| Act now | Known exploited (KEV), or EPSS at or above the policy's (10 % by default), in an image the internet may reach |
| Next release | Exploited, in an internal image; or anyone on the network can exploit it without a login or a user's help (CVSS `AV:N/PR:N/UI:N`) and it reads or changes data, or stops an internet-facing service; without a CVSS vector, critical, or high in an internet-facing image |
| Track | Everything else still open: fix it with the routine rebuild or upgrade, or accept the risk with a reason |
| Not affected | Not shipped, vulnerable code not used, or the CVE was rejected |

- A disputed CVE that is not known exploited is tracked at most.
- An image without an exposure setting counts as internet-facing, so a
  missing setting never hides an urgent finding.
- The EPSS threshold, the exposure of each image and the fix deadlines are
  settings ([config.md](config.md#priority)). Only the HTML report shows
  priorities ([reports.md](reports.md#the-html-report)).

## Findings history

Each saved scan and each rescan uses the newest data snapshot. A finding that appears for the first
time gets that snapshot as first seen; every finding still present gets it as last seen.
A finding that disappears keeps its last-seen snapshot, which with the release
history gives "fixed in release" and time to fix.
