# secscan update

`secscan update` refreshes every vulnerability data source, in parallel, and
records a data snapshot. It is the only command that talks to Bodhi and the
other data sources; `scan`, `rescan` and `report` work from what it stored.
It changes data only: `secscan rescan` applies the new data to the saved
inventories ([scan.md](scan.md#rescan)).

## Sources

| Source | Work | First run | Daily run (measured 2026-12-08) |
|---|---|---|---|
| Grype database | Check Anchore's listing; download, verify and install when a newer build exists | 35 s download, 3.6 GB on disk | Under 1 s when unchanged; 35 s when Anchore published a new build (daily) |
| Fedora, one per release | Bodhi updates pushed since the last sync | Every stable update: 318 pages of 100 for Fedora 44 | One request per release: 12–13 s for a day of updates (58 for F44, 62 for F45) |
| Go vulnerability database | Index, then only entries modified since the last sync | Not measured yet | Not measured yet |

Fedora releases synced, so that any Fedora image is matched on Bodhi data:

- every release Bodhi still supports: the current ones and Branched or Rawhide,
  which Bodhi lists as pending or frozen (F44, F45 and F46 Rawhide on
  2026-12-08);
- the newest archived release, because images stay on a release for months
  after its end of life (F43, end of life 2026-12-02);
- every other release found in a saved inventory or met by a scan.

Flatpak, container, EPEL and ELN releases are left out. First syncs measured
on 2026-12-08: F44 318 pages, F43 366, F45 193, F46 Rawhide 101. The Fedora
data itself is described in [data.md](data.md#fedora-advisory-store).

## Parallelism

- Every source runs in its own goroutine from the start. One slow or failing
  source does not delay or stop the others.
- Bodhi pages are fetched by a shared pool of workers, 8 by default. The first
  page gives the page count; the remaining pages are queued at once. Measured:
  4 pages in parallel took 24.5 s and 8 pages 19.9 s, the same as one page
  alone, without errors. Raise the default only after measuring how Bodhi
  reacts.
- One HTTP client per source with keep-alive and compression.
- Retries with exponential backoff and jitter on connection resets, 429 and 5xx;
  `Retry-After` is honoured. A request that fails after its retries fails its
  source, not the run.
- Ctrl-C cancels every source. Pages and entries already written are kept, so
  the next run resumes where this one stopped.

## Writes

- Each Fedora page is written in its own transaction as soon as it arrives, so
  a cancelled first sync resumes from the missing pages. The sync date moves
  forward only when every page of the run is in.
- The Grype database is installed into a new directory and switched in only
  after its checksum, schema version, providers (fedora, github, govulndb, nvd)
  and probe lookups pass. The previous database is kept until the next
  successful update.
- The snapshot is written last. It records, per source, the data time and
  checksum and whether this run updated it. A source that failed keeps its
  previous data, and the snapshot says so.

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
      Fix: run secscan update again; the pages already fetched are kept.
  ✗ Update failed for 1 of 4 sources after 41s · previous data kept · exit status 1
```

Ctrl-C ends with a yellow line:

```
  ■ Update cancelled after 12s; run secscan update again to resume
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
ok task=fedora-44 updates=58 security=9 cves=21 changed=true duration=12s
result=ok sources=4 changed=3 failed=0 duration=13s snapshot=2026-12-08T12:40:00Z
```

The first sync of a Fedora release fetches its whole Bodhi history. With 4
workers, Fedora 44 and 45 took 29 minutes (measured 2026-12-08: 511 pages;
1,775 updates for Fedora 44, 1,098 for Fedora 45). With 8 workers and Fedora
43 and 46 added, expect about 30 to 40 minutes. Run it once on the machine or CI workspace
that keeps the store; later runs fetch one page per release.

## Code

- `internal/datasync` runs the sources and owns the snapshot. Each source
  implements one small interface: start, report progress events, finish with a
  summary or an error.
- `internal/display` turns progress events into the live checklist or plain
  lines, and is shared with `scan` and `rescan`, which show image fetching,
  cataloguing and matching the same way. It follows gh-mirror's `internal/progress` and grm's
  `cmd/styles.go`, using `golang.org/x/term` for the terminal check and width.
