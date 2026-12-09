# Running in CI

secscan runs mostly in CI, wakeci in particular. Without a terminal, or when
`CI`, `WAKE_BUILD_ID` or `GITHUB_ACTIONS` is set, every command switches to
output that a script, a log search or an agent can read without parsing
tables:

| Stream | Content |
|---|---|
| stderr | One logfmt line per finished task, a `progress` line every 30 s per running task, `warning` lines, and one `result=` line at the end |
| stdout | The findings as TSV with a header row (`scan`, `report`; the new findings for `rescan`) |
| `$WAKE_SUMMARY`, `$GITHUB_STEP_SUMMARY` | A short Markdown summary appended per command: counts by severity, failures and warnings, what a directory scan read, and the open critical and high findings with links |
| Exit status | 0 on success, also with open findings; 1 on any error, a failed source, an image that could not be read, or stale data |

wakeci runs tasks through pipes, so it always gets this output; a developer's
terminal gets the live checklist and tables. `NO_COLOR` is respected either way.

## stderr lines

Each line starts with its status, then logfmt `key=value` pairs; values with
spaces are quoted.

```
ok task=release product=app commit=aaa2dfb… images=20 stored=6 duration=48s
failed task=image:gateway error="401 unauthorized" fix="run podman login registry.example.com" duration=0.3s
warning msg="Fedora 43: no data, Grype's Fedora data used instead; run secscan update, then secscan rescan"
progress task=image:worker done=112 total=193 unit=MB status=cataloguing elapsed=30s
result=warning target="app v1.4.2" kind=release saved=true open=12 critical=0 high=3 medium=7 low=2 negligible=0 unknown=0 kev=0 not_shipped=4 not_present=9 new=2 gone=1 warnings=1 failures=0 snapshot=2026-12-08T12:40:00Z
```

| Status | Meaning |
|---|---|
| `ok` | The task or command succeeded; `result=ok` also means no open findings |
| `warning` | It finished with something to look at: open findings, or a missing image |
| `failed` | It failed; `error` says why and `fix` what to run. The command exits 1 |
| `cancelled` | Interrupted; the command exits 1 |
| `progress` | A long task is still running |

## stdout TSV

One row per finding, all ecosystems, sorted by severity. Columns:

```
severity id aliases ecosystem package version fixed_in fix_state advisory reachability shipped open kev epss data matchers location paths inventory url
```

`url` is the page that explains the id ([reports.md](reports.md#secscan-report)).
New columns are added at the end, so column numbers stay valid.

Lists are comma-separated; values never contain tabs or newlines. `open` is
`true` for findings that count (shipped, and for Go not ruled out by
govulncheck). Filter with `awk -F'\t' '$12 == "true"'`.

## wakeci job

The store and the archive must persist between runs: the first Fedora sync
takes about 10 minutes ([update.md](update.md#display-without-a-terminal)), and
`rescan` needs the saved inventories. Point `XDG_DATA_HOME` and
`XDG_CACHE_HOME` at persistent directories, or set `archive` in the user
config ([config.md](config.md)).

```
secscan update && secscan rescan > new-findings.tsv
```

A release job needs no clone: secscan fetches the tag from the product's
`remote` ([config.md](config.md#remotes)), so the job needs only git access to
it, such as a deploy key:

```
secscan scan "product-a@$TAG" > findings.tsv
```

A job that builds what a release ships can save it as it goes, with the
references it pushed or the binaries it built
([scan.md](scan.md#releases-named-with---as)):

```
secscan scan . "registry.example.com/project/web:$TAG" dist/cli_linux_amd64 --as "product-a@$TAG"
```

For a page to keep as a build artifact, add `--format html`; it writes the
HTML report to stdout instead of TSV ([reports.md](reports.md#the-html-report)):

```
secscan report "product-a@$TAG" --format html > findings.html
```

Registry credentials come from `podman login` with a pull-only robot account
([scan.md](scan.md#images-from-a-registry)).
