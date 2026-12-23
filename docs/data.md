# Vulnerability data and the local store

vsec matches inventories against five kinds of data. Grype's database covers
most ecosystems; vsec keeps its own data where Grype's is incomplete or late.

| Data | Source | Used for | Size and speed (measured 2026-12-08) |
|---|---|---|---|
| Grype database | Anchore, rebuilt daily | PyPI, npm, Go modules, Go standard library; Fedora as a cross-check | 3.6 GB on disk, 35 s download |
| Fedora advisory store | Bodhi API | Fedora RPM matching | 1,553 F44 security updates; 100 rows per ~25 s |
| Fedora updates in testing | Bodhi API and feed | Which CVEs have a fix on its way, and when to expect it | 39 F44 updates naming CVEs, about 10 s |
| Fedora open CVE trackers | Red Hat Bugzilla | CVEs with no Fedora fix yet | 275 open trackers of 201 components in 16 requests, 4.9 s |
| Go vulnerability database mirror | vuln.go.dev | govulncheck | Not measured yet |
| Package releases | npm, PyPI and the Go module proxy | The stable version to name where an advisory names a pre-release | 367 packages, 11 s the first time (2026-12-22) |

`vsec update` refreshes all of it in parallel ([update.md](update.md)) and
ends by recording a data snapshot. Every finding refers to the snapshot that first and last produced it.

## Why Fedora needs its own data

Grype's database already includes Fedora 5 to 46, built by Anchore's vunnel
from Bodhi. Measured on Fedora 44 and on one product image, it has four gaps
that matter for answering customers:

- It takes CVE ids only from bug titles of bugs flagged as security bugs, then
  from the update title. For 706 of the 1,553 Fedora 44 security updates it
  finds no CVE id; reading the update notes as well leaves 415. On one image this
  meant about 15 missing (package, CVE) pairs.
- It reads only updates of type "security". Some CVE fixes are shipped as
  bugfix or enhancement updates.
- It gives every CVE of an update to every package in it. One Fedora 44 update
  contains 147 builds.
- Its Fedora data is captured around 00:20 UTC, and Fedora pushes stable
  updates around 01:00–01:30 UTC, so a new fix reaches Grype a day later.

Fedora also publishes fixes, not open problems: a CVE without a Fedora fix
appears nowhere in Bodhi. Red Hat Bugzilla has a tracker bug per CVE and
Fedora component, the only record Fedora keeps of that state; vsec adds
Fedora's fixes of other releases and Red Hat's data
([matching.md](matching.md#fedora-vulnerabilities-with-no-fix-yet)).

## Fedora advisory store

### What is stored

One row per Bodhi update and one row per build in it:

- update: alias (`FEDORA-2026-…`), release, type, severity, pushed date,
  notes, bug ids and titles, raw JSON;
- build: source package name, epoch, version, release, and the CVE ids
  attributed to this build.

### CVE attribution

1. CVE ids in a bug title belong to the component named after them
   (`CVE-2026-11352 curl: …` belongs to `curl`).
2. In an update with one build, CVE ids in the notes belong to that build.
3. In an update with several builds, CVE ids in the notes that cannot be tied
   to one build are attributed to the whole update and labelled as such.
4. An update with no CVE id at all is reported by its `FEDORA-…` id.

The store records the version of these rules and of the keep rule below
(`fedora.attributionVersion`). A vsec whose rules are newer computes every
stored update's builds and ids again from its raw JSON when it first opens
the store, and removes the updates it no longer keeps; the store's version in
the next snapshot changes with them, so `rescan` matches again. Updates an
older rule did not keep were never stored, and arrive only when Bodhi changes
them.

### Which updates are kept

All stable updates of type security, plus any stable update of another type
that names a CVE or has a security-flagged bug. Filtering on type alone misses
fixes: 21 of 3,132 non-security entries in the Fedora 44 `updateinfo.xml`
name a CVE.

### Sync

- Releases synced: the current Fedora releases, plus older releases that a
  saved inventory or a scan needs ([update.md](update.md#sources)).
- First sync of a release: its whole history, pages fetched in parallel and
  resumable. Security updates and every update pushed from 60 days before the
  GA are read as JSON; the older updates are read from Bodhi's RSS feed, and
  those whose notes name a CVE are fetched as JSON
  ([update.md](update.md#the-first-fedora-sync)). An older non-security update
  that names its CVEs only in a bug title is missed (1 of 1,098 kept Fedora 45
  updates); it cannot match an image of the release, whose GA compose has newer
  builds. Releases past end of life never change after that.
- Daily sync: updates pushed since the previous sync, with `pushed_since` set
  one day earlier to cover late writes. Per release that is a count, one page
  per 100 updates and a second count at the end to find updates that moved
  during the run: three requests for a day of updates (12–13 s measured). vunnel's audit of 22,077 updates
  found `date_pushed` is never earlier than `date_modified`, so edits are
  caught by the same query.
- Requests retry with backoff on connection resets and 5xx answers; a sync
  that fails keeps the previous data and does not advance the sync date.
- Run the daily sync after 02:00 UTC, when Fedora's daily push is done. Fixes
  then reach vsec the same day.

`updateinfo.xml` from a Fedora mirror is not used for history, because it drops
superseded updates (582 of 1,553 Fedora 44 security updates were present). It
can serve later as a fast check that the store is complete for current builds.

### Updates in testing

A Fedora update is submitted, enters testing with the next daily push
(01:00–02:30 UTC) and reaches stable when testers vote for it or after 7 days,
14 for a critical package. `vsec update` reads those on their way
(`Pool.fetchTesting`) into `fedora_testing` on every run, replacing the rows
of the release: the security updates as JSON, and those of other types whose
title or notes Bodhi's feed shows to name a CVE. Their CVEs are attributed as
those of stable updates are. They are not fixes: a CVE that one fixes stays
open with no fix yet, and the report says which build fixes it and when to
expect it ([matching.md](matching.md#when-the-fix-comes)).

They are part of each `fedora-N` source, read while its stable updates are, so
a failure to read them fails that source. A changed one changes the source's
version, and `rescan` matches again.

### Open CVE trackers

Red Hat files a tracker bug in Bugzilla for each CVE it finds in a Fedora
component, its summary ending in `[fedora-all]` or `[fedora-NN]`; Fedora's
maintainers close it when an update fixes the CVE. `vsec update` reads the
open trackers (`fedora.TrackerSource`) into `fedora_trackers`:

- Only of the components scans met: each scan records the source packages
  of its Fedora RPMs in `fedora_components` of `vsec.db`. `update` adds them
  to the table of the same name in `vulnerabilities.db`, reads the trackers of
  every component there, and forgets those no scan met for 180 days. All of Fedora has 10,460 open trackers, the oldest
  from 2016. A component a scan meets for the first time has no trackers
  until the next `update`.
- Bugzilla answers an anonymous search with 20 bugs at most, in REST and in
  CSV alike. `update` asks for 40 components at a time and pages by offset
  (`limit` must be set with `offset`), four searches in parallel.
- A tracker names the component Red Hat filed it on, which is not always
  the package the CVE is in: all 9 open trackers on GNU `tar` were node-tar's.
  The matcher compares versions only with the NVD products of the package's
  own name.

## Grype database

- `update` uses Grype's own database client (the code behind
  `grype db update`): it checks Anchore's listing, downloads the archive and
  verifies its SHA-256 checksum.
- vsec unpacks a new build into `~/.cache/vsec/grype/staging/` and switches
  only after checks pass (`engine.openChecked`): Grype reads its schema
  version, the expected providers are present (fedora, github, govulndb, nvd),
  and probe lookups find known records (CVE-2021-44228 from nvd,
  GHSA-jfh8-c2jp-5v3q from github, GO-2022-0969 from govulndb, and any Fedora
  advisory, as Fedora drops superseded ones). A failed download or check
  leaves the installed database in use and fails `update`.
- The switch moves the installed database from `grype/6/` to
  `grype/previous/6/` and the new one into its place. The previous database
  stays until the next update installs a build, for rollback:
  `cd ~/.cache/vsec/grype && rm -rf 6 && mv previous/6 6`. The next `update`
  installs Anchore's newest build again. Scans that already opened the
  database read on from the moved file.
- While a new build is checked, three databases are on disk (installed,
  previous and new), about 11 GB.
- One `update` at a time installs a database: it holds `grype/update.lock`,
  and a second one fails at once. It starts by removing what a stopped
  update left: `staging/`, and the `grype-db-download*` directories of
  Grype's own installer. Stopped during a download, `update` returns only
  after the download ends, so nothing is left writing.
- The snapshot records the database build time, checksum and schema version.

## Go vulnerability database mirror

govulncheck runs in-process against a local copy of vuln.go.dev
(`-db file://…`), so results are reproducible for a snapshot and scans need no
network. `update` downloads `vulndb.zip` and unpacks it into
`govulndb/db-<modified>/`; the file `current` names the directory in use and is
replaced by rename, and the previous directory is kept until the next update.
A published database older than the installed one is refused with a warning,
and the installed one stays in use.

## Package releases

GitHub's advisories name the first version with the fix, which can be a
pre-release, such as "fixed in 3.0.0-alpha.0", although a product should move
to 3.0.0. The advisory does not say which stable versions
exist, and dropping the suffix is no answer: of 426 such npm fixes checked, 130
have no stable release of that number, and of 343 Python ones 137 (2026-12-22).
Ansible's 2.11.2rc1 is followed by 3.0.0 on PyPI, and payload's
4.0.0-canary.34 by no stable release yet.

`vsec update` therefore asks npm (`registry.npmjs.org`), PyPI (`pypi.org`) and
the Go module proxy (`proxy.golang.org`) for the versions of every package
with such an advisory (`releases.Source`), and stores the stable ones. Matching
reads the store ([matching.md](matching.md#fixed-versions)), so a rescan
needs no network.

- It asks about all of these packages, not only those a scan met, so no
  request tells an index what a product uses.
- It runs after the Grype database of the same update is installed, whose
  advisories say which packages to ask about.
- A package without a stable fix is asked again when its answer is 20 hours
  old, any other after 30 days. A package the index does not have (404 or 410)
  has no stable versions. Any other refusal, such as 401, 403 or 451, is an
  error and keeps the versions stored before.
- Versions withdrawn from PyPI (yanked) and releases without files are left
  out. Go retractions are not read.
- Private registries are not asked: the packages are those of public
  advisories.
- When an index does not answer, the source keeps its answers and `vsec
  update` warns, but does not fail: the source only chooses which version to
  name. For the same reason it never stops a scan, however old it is. After 5
  packages in a row that an index did not answer, the rest of its packages are
  not asked in that run.

## Freshness

- `scan`, `diff`, `explain` and `rescan` first update data older than
  `max_age` (default 4 hours; [config.md](config.md);
  [update.md](update.md#updates-before-a-scan)). They refuse to work when a
  source other than a Fedora release or the package releases (the Grype and Go
  databases, the tracker bugs) still was never updated or was last updated successfully more than
  `max_age` ago, and when the Grype database itself was built more than 5
  days ago, Grype's own limit. A source that fails keeps the time of its last
  successful update. The error names the stale source and ends with
  `Fix: run vsec update`.
- A Fedora release that is stale or was never synced does not stop a scan,
  because it matters only to images of that release. Those images get a
  warning: stale data is still used, and a release without data falls back to
  Grype's Fedora data and is synced by the next `update`.
- `report` reads the findings history and needs no fresh data; its header says
  when the release was last matched.
- `update` prints the result of every source, with the Grype database's
  build time; the snapshot records each source's last successful update and
  the time of its data.
- Reports print the snapshot they were built from.

## The local store

Two SQLite files in `~/.local/share/vsec/`:

- `vsec.db` holds what only this machine knows: the saved inventories, the
  releases and the findings history. It cannot be downloaded again. Back it up
  with the archive.
- `vulnerabilities.db` holds data that `vsec update` downloads: the Fedora
  advisory store and the package releases. Deleting it loses no history; the
  next update downloads it again, which takes as long as the
  [first Fedora sync](update.md#the-first-fedora-sync).

The Grype database and the Go database mirror are files of their own under
`~/.cache/vsec/`.

| Table of `vsec.db` | Content |
|---|---|
| `inventories` | id, kind (image or source), image digest and the references it was fetched by, or product and commit; Fedora release, archive paths and SHA-256 of each file, tool versions, time taken |
| `releases` | product, release tag, commit, time of the scan, the priority settings the scan used ([config.md](config.md#priority)), and per image name the image inventory; the source inventory |
| `findings` | inventory, ecosystem, package, version, locations, vulnerability id and aliases, severity, fixed version and the date it was released, for an RPM no Fedora update fixes yet who names it and the upstream fix, matcher(s), data source label, reachability, shipped flag, KEV, EPSS, first-seen snapshot, last-seen snapshot, the snapshot it was marked gone in and the one it last came back in ([matching.md](matching.md#findings-history)) |
| `vulnerability_details` | per vulnerability id: description, CVSS vector, score and source, CWEs, EPSS percentile, KEV dates and ransomware use, CVE record state ([matching.md](matching.md#vulnerability-details)) |
| `wanted_fedora`, `fedora_components` | The Fedora releases without data and the source packages that scans met, for the next `update` to read |
| `snapshots`, `snapshot_sources` | Every snapshot the history can refer to |

| Table of `vulnerabilities.db` | Content |
|---|---|
| `fedora_updates`, `fedora_builds`, `fedora_cves` | Fedora advisory store (above) |
| `fedora_testing` | Updates on their way to stable, by build and CVE, with when they entered testing, whether they are queued for stable, the days and votes that push them |
| `fedora_trackers`, `fedora_components` | Open CVE trackers, by bug, component and CVE, with the releases they cover; the components they were read for |
| `package_releases` | The stable versions of the packages whose advisories name a pre-release as the fix, and when the index was asked |
| `snapshots`, `snapshot_sources` | The updates of this file: time, vsec version, and per source the version and time of its data and its last successful check |

Opening a store adds the columns a newer vsec needs to its tables
(`store.addedColumns`); `CREATE TABLE IF NOT EXISTS` alone would leave an older
store without them. Findings saved before a column existed get its value at
the next rescan with new data.

### Snapshots in two files

Each file numbers its snapshots itself, because a `vulnerabilities.db` from
another machine brings numbers this machine's history already uses. A snapshot
is the same in both files when its time, stored to the nanosecond, and its vsec
version are. `Snapshot.ID` is always the number in `vsec.db`, where SQLite
checks the findings' references. The history compares snapshots by time, never
by number: copied data can be older than the snapshot recorded before it.

`update` writes its snapshot to `vsec.db` first. So a newest snapshot of
`vulnerabilities.db` that `vsec.db` lacks was made on another machine, and
`Store.LatestSnapshot` adopts it: it adds it to `vsec.db`, and marks as never
updated each source whose data did not come with the file (`scan.Holds`): the
Grype or Go database when this machine has none or another version, and the
tracker bugs when this machine scanned Fedora packages that the other did not.
The next scan then runs an update first.

### Copying the data to another machine

A new machine needs no first Fedora sync when it starts from another one's
`vulnerabilities.db`:

1. Make sure no vsec runs on either machine.
2. On the new machine, delete `vulnerabilities.db`, `vulnerabilities.db-wal`
   and `vulnerabilities.db-shm` in `~/.local/share/vsec/`, if they exist.
3. Copy `~/.local/share/vsec/vulnerabilities.db` there from the other machine.
   If a `vulnerabilities.db-wal` lies beside it there, a vsec was killed: run
   `vsec update` there first, which writes that file into the database.
4. Run `vsec update` on the new machine. It downloads the Grype and Go
   databases and only what changed in the rest.

The new machine keeps its own `vsec.db`, or gets an empty one. The file names
the Fedora packages that the other machine scanned, but no product, image or
finding.

### Stores from before the split

Up to v0.15.10, `vsec.db` held everything. The first command of a newer vsec
moves the vulnerability data to `vulnerabilities.db` (`Store.split`): it copies
the data in one transaction, flushes it to disk, and only then removes it from
`vsec.db` in another. Stopped at any point, the next command finishes the
move. The history is not copied or changed. The move waits for a vsec that is
updating, and a `vulnerabilities.db` that already holds data keeps it.

An older vsec refuses the moved store with an error that ends in "a newer vsec
changed this file; upgrade this vsec". Without that, it would find no Fedora
data and mark every finding of it as gone. The error comes from a view called
`vulnerabilities`, a table that older versions read when they open the store.
To go back to an older version, remove it, and run `vsec update` before
anything else:

```
sqlite3 ~/.local/share/vsec/vsec.db 'DROP VIEW vulnerabilities; ALTER TABLE vulnerability_details RENAME TO vulnerabilities;'
vsec update
```
