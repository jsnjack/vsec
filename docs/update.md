# vsec update

`vsec update` refreshes every vulnerability data source, in parallel, and
records a data snapshot. `scan`, `diff`, `explain` and `rescan` run the same
update first when the data is older than 4 hours
([below](#updates-before-a-scan)); nothing else talks to Bodhi and the other
data sources, and `report` works from what is stored. It changes data only:
`vsec rescan` applies the new data to the saved inventories
([scan.md](scan.md#rescan)).

## Sources

| Source | Work | First run | Daily run (measured 2026-12-08) |
|---|---|---|---|
| Grype database | Check Anchore's listing; download, verify and install when a newer build exists | 35 s download, 3.6 GB on disk | Under 1 s when unchanged; 35 s when Anchore published a new build (daily) |
| Fedora, one per release | Bodhi updates pushed since the last sync | The release's whole history ([first sync](#the-first-fedora-sync)): 2 min 42 s for Fedora 45 | A count, one page per 100 updates and a count again: three requests per release, 12–13 s for a day of updates (58 for F44, 62 for F45) |
| Go vulnerability database | Index, then only entries modified since the last sync | Not measured yet | Not measured yet |
| Fedora tracker bugs | Every open tracker in Red Hat Bugzilla of the Fedora components scans met ([data.md](data.md#open-cve-trackers)) | Nothing until a scan meets a component | 4.9 s for 201 components (275 open trackers), 33 s for 1,635 (a workstation and 24 images) |
| Package releases | The stable versions of packages whose advisories name a pre-release as the fix, after the Grype database is in ([data.md](data.md#package-releases)) | 11 s for 367 packages (2026-12-22) | 5 s with nothing to ask |

Fedora releases synced, so that any Fedora image is matched on Bodhi data:

- every release Bodhi still supports: the current ones and Branched or Rawhide,
  which Bodhi lists as pending or frozen (F44, F45 and F46 Rawhide on
  2026-12-08);
- the newest archived release, because images stay on a release for months
  after its end of life (F43, end of life 2026-12-02);
- every other release found in a saved inventory or met by a scan.

Flatpak, container, EPEL and ELN releases are left out. The Fedora data itself
is described in [data.md](data.md#fedora-advisory-store).

When Bodhi's release list fails, the releases synced before and those a scan
met are synced, with a warning. When there are none, as on a new store, the
release list counts as a failed source and the update exits with status 1,
because it would sync no Fedora data at all.

### The first Fedora sync

A release's whole history is large: on 2026-12-08 Fedora 43 had 36,509 stable
updates, Fedora 44 31,763, Fedora 45 19,289 and Fedora 46 Rawhide 10,080. Bodhi's
JSON API spends about 0.12 s on each update it returns (a page of 100 takes
12 s, a page of 5 takes 1.5 s), so reading them all took 30 to 40 minutes. Most
of them cannot matter: only 5% are security updates, and about three quarters
are automatic Rawhide updates from before the release's GA, whose builds the GA
compose replaced. A first sync therefore reads, in parallel through the shared
pool:

| Part | Query | Fedora 45 |
|---|---|---|
| Security updates | JSON, `type=security`, the whole history | 825 updates, 9 pages |
| Every other update since the release could matter | JSON, one query per other type, `pushed_since` 60 days before the GA | 3,305 updates, 34 pages |
| The older history | Bodhi's RSS feed, 1,000 updates a page in 5 s; only the updates whose title or notes name a CVE are then fetched as JSON by alias | 19,289 updates, 20 pages |

Bodhi gives the GA date (`released_on`) only from Fedora 44 on; for an older
release vsec takes 15 months before its end of life, 1.5 to 2.5 months before
the GA for Fedora 40 to 43. A release before its GA, such as Rawhide, is read
whole as JSON.

Measured on 2026-12-08: Fedora 45 in 2 min 42 s with 85 requests, against about
20 minutes for every page as JSON. The result differed from the full read in one
update: a Rawhide-era update from June that names its CVEs only in a bug title,
which the feed cannot show. Expect about 10 minutes for Fedora 43 to 46.

### Updates in testing

Each run also reads the release's updates that are not stable yet, to say
which CVEs have a fix on its way ([data.md](data.md#updates-in-testing)). On
2026-12-16 Fedora 44 had 370, of which 61 were security updates: those take
about 10 s as JSON, read while the stable updates are, and the feed shows in
2 s which of the rest name a CVE. The release's line counts those that name
one: "39 with CVE fixes in testing", `testing=39`.

## Updates before a scan

`scan`, `diff`, `explain` and `rescan` match against the newest data, so they
first update it as `vsec update` does when:

- there is no data yet; the first Fedora sync then takes about 10 minutes;
- the last update was more than `max_age` ago (default 4 hours;
  [config.md](config.md));
- the last update failed for a source that a scan refuses when it is older
  than `max_age` ([data.md](data.md#freshness)): any but a Fedora release.

A scan on data that needs no update makes no request to the data sources. An
update in which nothing changed took 35 seconds on 2026-12-15, 33 of them for
the tracker bugs of 1,635 components. One vsec at a time updates: another
waits for it, showing "waiting for another vsec to finish updating it", and
then uses its data. `vsec update` waits for the same lock, `update.lock`
beside the store.

Any number of scans can run at once, also while one of them updates. A scan
keeps the Grype and Go databases it opened, even when an update replaces them,
and one that starts while a database is replaced waits for that moment. A
scan that ends after another one recorded newer data for the same image or
commit reports its own findings and leaves the history as it is. Give a CI job
time for the first update, which the others wait for too.

When a source fails to update, the scan still runs if that source is a Fedora
release, which only its images warn about, the package releases, or was updated within `max_age`;
otherwise it is refused with the source named. On a terminal the sources show
as in `vsec update`, followed by a "Vulnerability data" line with the time the
update took; without a terminal they are `task=` lines before the scan's, and
`task=data` gives the `reason=`.

## Parallelism

- Every source runs in its own goroutine from the start. One slow or failing
  source does not delay or stop the others.
- Bodhi pages are fetched by a shared pool of workers, 8 by default. A request
  for one row gives each query's page count; then every page is queued at once,
  in order. Measured:
  4 pages in parallel took 24.5 s and 8 pages 19.9 s, the same as one page
  alone, without errors. Raise the default only after measuring how Bodhi
  reacts.
- The Fedora sources share one HTTP client, the Bodhi pool, with keep-alive
  and compression; it keeps an idle connection for every worker. The Grype
  and Go databases use their own clients.
- Retries with exponential backoff and jitter on connection resets, 429 and 5xx;
  `Retry-After` is honoured. A 429 pauses every request of the Bodhi pool for
  that wait, not only the one that got it. A request that fails after its
  retries fails its source, not the run.
- A source that fails makes `vsec update` exit with status 1, except the
  package releases, which matching can do without (`datasync.Optional`): they
  end with `warning`, and so does the result line, with `warnings=1`.
- Ctrl-C cancels every source. Pages and entries already written are kept, so
  the next run resumes where this one stopped.

## Writes

- Each Fedora page is written in its own transaction as soon as it arrives, so
  a cancelled first sync resumes from the missing pages. Bodhi lists the newest
  submissions first, so updates pushed in between shift older ones to later
  pages: a resumed run keeps only the pages read without a gap, and every run
  counts the pages again at its end and reads the ones added. Pages are read
  in parallel, so a page read before a push and the page before it read after
  the push both miss the update between them. The run records every update its
  pages list, and a query whose pages listed fewer updates than Bodhi counts
  is read again whole, up to three times; after that the sync fails. The sync
  date moves forward only when every page of the run is in.
- The Grype database is installed into a new directory and switched in only
  after its checksum, schema version, providers (fedora, github, govulndb, nvd)
  and probe lookups pass. The previous database is kept until the next
  successful update.
- The snapshot is written last. It records, per source, the data time and
  checksum and whether this run updated it. A source that failed keeps its
  previous data and the time of its last successful check, and the snapshot
  says so; a source that has never succeeded stays never updated, so scans
  still say so. A Fedora sync that fails part-way keeps the pages it wrote,
  and the snapshot records the version of the store with them, so `rescan`
  matches the saved inventories again.

## Display on a terminal

The same live checklist as gh-mirror and the same symbols as grm: one line per
source, redrawn in place every 100 ms, with a shared counter line below. A
source that finishes becomes a fixed line with its result and duration.

```
  ✓ Grype database       build 2026-12-08 06:21 · unchanged                 0.4s
  ⠹ Fedora 44            ━━━━━━━━━━──────  63%  10/16 pages · 0.4/s · ETA 15s
  ✓ Fedora 45            +62 updates · 14 security · 37 CVEs                 13s
  ✓ Go vulnerability db  +4 entries                                         2.1s
    Bodhi workers 4/4 · 23 requests · 1 retry · 31s
```

When every source is done, the counter line is replaced by the result:

```
  ✓ Updated in 36s · snapshot 2026-12-08 12:40 UTC · 3 of 4 sources changed
```

A failed source shows its error and a fix on the next line, as in grm:

```
  ✗ Fedora 45            connection reset after 4 attempts                   41s
      Fix: run vsec update again; the pages already fetched are kept.
  ✗ Update failed for 1 of 4 sources after 41s · previous data kept · exit status 1
```

Ctrl-C ends with a yellow line:

```
  ■ Update cancelled after 12s; run vsec update again to resume
```

Rules shared with the other commands:

- Symbols keep one meaning everywhere: `✓` succeeded, `✗` failed, `!` warning
  that does not stop the command, `■` cancelled, `·` separates details.
- Lines are fitted to the terminal width; the source name is shortened first so
  the progress stays visible.
- Debug output from `--debug` is printed above the live block, never inside it.
- `NO_COLOR` turns colours off; the layout stays the same.

## Display without a terminal

In CI and pipes, and whenever `CI`, `WAKE_BUILD_ID` or `GITHUB_ACTIONS` is
set, there are no redraws and no colours. Each source prints one logfmt line
when it finishes, a `progress` line every 30 seconds while it runs, and the
command ends with a `result=` line ([ci.md](ci.md)):

```
ok task=fedora-releases releases=45,44 duration=0.3s
ok task=grype-db built=2026-12-08T06:21:00Z changed=false duration=0.4s
progress task=fedora-44 done=12 total=318 unit=pages elapsed=30s
ok task=govulndb entries=4890 changed=true duration=2.1s
ok task=fedora-trackers open=275 components=201 changed=true duration=4.9s
ok task=package-releases packages=367 asked=0 no_stable_fix=95 changed=false duration=4.9s
ok task=fedora-44 updates=58 security=9 cves=21 testing=39 changed=true duration=12s
result=ok sources=6 changed=4 failed=0 warnings=0 duration=13s snapshot=2026-12-08T12:40:00Z
```

The first sync of a Fedora release reads its whole Bodhi history
([above](#the-first-fedora-sync)): about 10 minutes for Fedora 43 to 46. Run it
once on the machine or CI workspace that keeps the store; later runs fetch one
page per release.

## Code

- `internal/datasync` runs the sources and owns the snapshot. Each source
  implements one small interface: start, report progress events, finish with a
  summary or an error.
- `internal/display` turns progress events into the live checklist or plain
  lines, and is shared with `scan` and `rescan`, which show image fetching,
  cataloguing and matching the same way. It follows gh-mirror's `internal/progress` and grm's
  `cmd/styles.go`, using `golang.org/x/term` for the terminal check and width.
