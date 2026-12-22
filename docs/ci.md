# Running in CI

vsec runs mostly in CI, wakeci in particular. Without a terminal, or when
`CI`, `WAKE_BUILD_ID` or `GITHUB_ACTIONS` is set, every command switches to
output that a script, a log search or an agent can read without parsing
tables:

| Stream | Content |
|---|---|
| stderr | One logfmt line per finished task, a `progress` line every 30 s per running task, `warning` lines, and one `result=` line at the end |
| stdout | The findings as TSV with a header row (`scan`, `report`; the new findings for `rescan`; the compared vulnerabilities for `diff`) |
| `$WAKE_SUMMARY`, `$GITHUB_STEP_SUMMARY` | A short Markdown summary appended by `scan`, `rescan` and `report`: how many vulnerabilities are fixable and how many have no fix yet, by severity, failures and warnings, what the scan read (every file of a directory scan, one line per ecosystem otherwise), the fix plan, and the packages with no fix yet ([reports.md](reports.md#vsec-report)). `diff` appends both sides, the counts and the new, fixed and still open rows ([diff.md](diff.md#the-html-page)); `update` appends none |
| Exit status | 0 on success, also with open findings; 1 with `--fail-on fixable` while anything is fixable, with `--fail-on new` when `diff`'s B added a vulnerability, with either when a base image could not be read, and on any error, a failed source (the package releases only warn), an image that could not be read, an inventory that could not be taken whole (a lockfile Syft cannot parse, a Go module or binary govulncheck cannot check), or stale data |

wakeci runs tasks through pipes, so it always gets this output; a developer's
terminal gets the live checklist and tables. `NO_COLOR` is respected either way.

A job that must not ship what it could fix adds `--fail-on fixable`
([reports.md](reports.md#failing-on-fixable-vulnerabilities)). A script or a
coding agent that needs to know what to change reads `--format json`, the fix
plan, instead of the TSV ([reports.md](reports.md#the-fix-plan-as-json)).

## stderr lines

Each line starts with its status, then logfmt `key=value` pairs; values with
spaces are quoted.

```
ok task=repo:github.com/acme/app@v1.4.2 repo=github.com/acme/app kind=tag ref=v1.4.2 commit=aaa2dfb… url=git@github.com:acme/app.git duration=1.2s
ok task=images:registry.example.com/app/*:v1.4.2 pattern=registry.example.com/app/*:v1.4.2 images=20 found_in="registry.example.com by tag v1.4.2" duration=0.9s
ok task=plan reads="github.com/acme/app at aaa2dfb · 20 images" images=20 files=0 duration=0.0s
ok task=image:registry.example.com/app/web-production:v1.4.2 digest=sha256:8f4c… sbom=archive inventory=image:sha256:8f4c… archive=~/.local/share/vsec/archive/images/sha256-8f4c… saved_at=2026-12-09T15:17:14Z duration=0.1s
ok task=matching findings=866 sboms=20 snapshot=2026-12-08T12:40:00Z new=2 gone=1 duration=9.3s
ok task=release product=app release=v1.4.2 commit=aaa2dfb… images=20 artifacts=0 duration=48s
ok task=output:findings.html format=html duration=0.1s
failed task=image:gateway error="401 unauthorized" fix="run podman login registry.example.com" duration=0.3s
warning msg="Fedora 43: no data, Grype's Fedora data used instead; run vsec update, then vsec rescan"
progress task=image:worker done=112 total=193 unit=MB status=cataloguing elapsed=30s
result=warning target="app v1.4.2" kind=release saved=true open=12 fixable=5 changes=2 no_fix_yet=7 critical=0 high=3 medium=7 low=2 negligible=0 unknown=0 found=58 locations=20 kev=0 not_shipped=4 not_used=0 not_present=9 rejected=0 new=2 gone=1 warnings=1 failures=0 snapshot=2026-12-08T12:40:00Z
```

| Status | Meaning |
|---|---|
| `ok` | The task or command succeeded; `result=ok` of a scan or report also means nothing is fixable: open vulnerabilities, if any, have no fix yet |
| `warning` | It finished with something to look at: fixable vulnerabilities, or a missing image |
| `failed` | It failed; `error` says why and `fix` what to run. The command exits 1. Also when `--fail-on fixable` found something fixable, which `error` then says |
| `cancelled` | Interrupted; the command exits 1 |
| `progress` | A long task is still running |

The `result=` line counts vulnerabilities, as the rows of the HTML report:
one package version and one vulnerability wherever it was found, an RPM
update's ids together ([reports.md](reports.md#vsec-report)). `open` and the
severities count the open ones. `fixable` counts those with a released fix
the product can take, the number to keep at 0, and `changes` how many
changes fix them; `no_fix_yet` counts the rest, so `fixable` plus
`no_fix_yet` is `open` ([reports.md](reports.md#vsec-report)). `found` counts them once in each location
where they are open, and `locations` counts those locations; `not_shipped`,
`not_used`, `not_present` and `rejected` (a rejected CVE) count the others by
why. The TSV still has one row per finding in each location.

With `--ecosystem`, the `result=` line counts the vulnerabilities of only
those ecosystems and adds `ecosystems` (the names shown, `go` with
`go-stdlib`) and `hidden_open`, the open vulnerabilities in other ecosystems. `new` and `gone` still
count every ecosystem, because they describe the saved history.

Each task that reads a place says where its SBOM came from
([scan.md](scan.md#what-is-saved)): `sbom=archive` (saved by an earlier
scan, with `saved_at`), `sbom=new` (taken and saved by this scan),
`sbom=unsaved` or `sbom=file`, and for a saved one the key (`inventory`) and
the directory (`archive`). The `matching` task says how many SBOMs it matched
(`sboms`) and against which data (`snapshot`): findings are never stored.

### diff

`vsec diff A B` ends with

```
result=ok a="registry.example.com/app/*:v1.4.1" b="registry.example.com/app/*:v1.4.2" fixed=32 new=0 still_open=42 snapshot=2026-12-08T12:40:00Z unread_bases=0 failures=0
```

`result=warning` when `new` or `unread_bases`, the base images of either side
that could not be read, is above 0, and `result=failed` with
`error="--fail-on new: B adds 2 vulnerabilities"` when `--fail-on new` is
set ([diff.md](diff.md#failing-a-check)). The counts follow
[diff.md](diff.md#what-it-prints): `new` plus `still_open` is B's `open`.
The task lines of both sides come first, A's then B's; the line that names
each side before its tasks is printed on a terminal only, so every line
starts with its status.
With `--html` the same line ends the run and stdout holds the page
instead of TSV.

### explain

`vsec explain ID TARGET...` ends with a `result=` line that counts places by
verdict (`open`, `set_aside`, `not_affected`, `fixed`, `not_named`) and the
third-party RPMs in them, of which only what vsec found inside is checked
(`third_party_rpms`), and stdout holds one row per package version and place
([explain.md](explain.md#output)). `result=warning` when the vulnerability
is open or set aside somewhere, or the data cannot tell, or vsec found
nothing inside a third-party RPM or did not read it.

## stdout TSV

One row per finding, sorted by severity: all ecosystems, or those
`--ecosystem` names ([reports.md](reports.md#showing-some-ecosystems)). Columns:

```
severity id aliases ecosystem package version fixed_in fix_state advisory reachability shipped open kev epss data matchers location paths inventory url rpm fixable
```

`url` is the page that explains the id ([reports.md](reports.md#vsec-report)).
`rpm` names the RPM that installs a language package, such as
`nodejs22-npm` for the npm packages it bundles: only an update of that RPM
fixes it ([matching.md](matching.md#filters)).
`fixable` is `true` for an open finding the product can fix now, with the
version in `fixed_in`: `awk -F'\t' '$22 == "true"'` lists what to fix.
New columns are added at the end, so column numbers stay valid.

Lists are comma-separated; values never contain tabs, newlines or other
control characters, which are printed as spaces. `open` is
`true` for findings that count, as the `result=` line counts them: shipped,
for Go not ruled out by govulncheck, on a host in a package that is used,
and not a rejected CVE. Filter with `awk -F'\t' '$12 == "true"'`.

### diff TSV

One row per compared vulnerability, fixed first, then new, then still open:

```
change severity id other_ids ecosystem package versions_a versions_b note kev advisory fix found_in url
```

`change` is `fixed`, `new` or `open`; `versions_a` and `versions_b` are empty
where a side has no such package.

## wakeci job

The store and the archive must persist between runs: the first Fedora sync
takes about 10 minutes ([update.md](update.md#display-without-a-terminal)), and
`rescan` needs the saved inventories. Point `XDG_DATA_HOME` and
`XDG_CACHE_HOME` at persistent directories, or set `archive` in the user
config ([config.md](config.md)).

```
vsec update && vsec rescan > new-findings.tsv
```

Every scan updates data older than 4 hours first
([update.md](update.md#updates-before-a-scan)), so a job needs no
`vsec update` step of its own, but it must reach Anchore, vuln.go.dev, Bodhi
and Bugzilla.

A release job in the checkout of the tag saves the checkout and the images
the build pushed as one release ([scan.md](scan.md#releases)). Quote the
pattern, so the shell passes on the `*`:

```
vsec . "registry.example.com/project/*-production:$TAG" --as "product-a@$TAG" > findings.tsv
```

A job without a checkout names the repository at the tag instead; vsec
fetches it over SSH into its own cache, so the job needs only git access to
it, such as a deploy key ([scan.md](scan.md#repositories-at-a-ref)):

```
vsec "github.com/acme/product-a@$TAG" "registry.example.com/project/*-production:$TAG" --as "product-a@$TAG"
```

Binaries the job built are named as files: add `dist/cli_linux_amd64` to
either command.

A check on every pull request compares the branch with where it left the
main branch and fails when it adds a vulnerability
([diff.md](diff.md#reviewing-a-branch)). The checkout needs the history of
both: a shallow one (GitHub Actions' default `fetch-depth: 1`) has no merge
base, and vsec says so.

```
git fetch --unshallow origin main 2>/dev/null || git fetch origin main
vsec diff --base origin/main --fail-on new > diff.tsv
```

For a page to keep as a build artifact, add `-o findings.html`: vsec writes
the HTML report to the file and still prints the TSV on stdout
([reports.md](reports.md#writing-the-findings-to-files)):

```
vsec report "product-a@$TAG" -o findings.html
```

Registry credentials come from `podman login` with a pull-only robot account
([scan.md](scan.md#images-from-a-registry)).
