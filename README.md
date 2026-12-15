<h1 align="center">vsec</h1>

<p align="center"><strong>Known vulnerabilities in every release.</strong><br>
Each release is inventoried once and rescanned daily, without pulling its images again.</p>

<p align="center">
  <a href="#install"><img src="https://img.shields.io/badge/runs%20on-Linux%20%C2%B7%20macOS-4380d0" alt="Runs on Linux and macOS"></a>
  <a href="docs/data.md"><img src="https://img.shields.io/badge/data-Grype%20%C2%B7%20Bodhi%20%C2%B7%20vuln.go.dev-3f9e6d" alt="Data from Grype, Fedora Bodhi and vuln.go.dev"></a>
  <a href="#in-ci"><img src="https://img.shields.io/badge/CI-wakeci%20%C2%B7%20GitHub%20Actions-c28a2f" alt="Runs in wakeci and GitHub Actions"></a>
</p>

<p align="center">
  <a href="#install">Install</a> · <a href="#set-up-a-product">Set up</a> · <a href="#everything-it-does">Features</a> ·
  <a href="docs/data.md">Data</a> · <a href="#in-ci">CI</a> · <a href="#building-from-source">Build</a>
</p>

```
$ vsec report product-a@v1.4.2
  product-a v1.4.2 · commit aaa2dfb · 20 images · scanned 2026-12-08 · stored findings, last matched 2026-12-08 12:40 UTC

  Fixable 24 · 4 changes
    Change                                                 Step     Fixes  Worst     Found in
    certifi 2026.6.17 → 2026.10.18                         minor        1  Critical  python · worker  GHSA-6q48-6c7w-9gw2
    Build with Go 1.27.5                                   patch       12  High      go-stdlib · gateway and 6 other images  CVE-2026-56857…
    Rebuild with the distribution's updates: curl, expat   rebuild     10  High      rpm · worker and 11 other images  FEDORA-2026-2f88b83676…
    glob 13.0.6 → 14.0.6                                   major        1  Medium    npm · web  CVE-2026-118773

  No fix yet 14 · 2 packages
    Package                 Waits for                                               Vulns  Worst  Found in
    libxml2 2.12.10-6.fc44  a Fedora update, fixed upstream in 2.15.4                   9  High   rpm · worker and 19 other images  CVE-2026-6732…
    tar 7.5.22              an RPM update of nodejs22-npm, fixed upstream in 8.0.2      5  High   npm · web  CVE-2026-59873…

  ! 24 fixable by 4 changes · 14 with no fix yet · 38 open vulnerabilities in 20 images · 8 not affected (vulnerable code not used)
```

vsec helps developers and support answer a customer's scan report: is this
CVE in the release the customer runs, is the vulnerable code used at all, and
is there a fix? It keeps every release's findings over time and records when
each finding first and last appeared, which is the history that ISO 27001
evidence needs. vsec scans a directory, a release tag, an image in a registry
or an SBOM. It links Grype and Syft as Go libraries and adds its own data and
matching where they fall short: Fedora RPMs from Bodhi, Go reachability from
govulncheck, and files vendored without a package manager.

## Features

| ▤ Every Release | ◆ Fedora From Bodhi | ◎ Go Reachability | ▲ Risk at a Glance |
| --- | --- | --- | --- |
| Save each release's inventory once and rescan it daily without the registry. | Match Fedora RPMs on Bodhi's own advisories, a day sooner and with more CVE ids than Grype's data. | Let govulncheck decide whether the vulnerable Go code is in the binary. | Show each finding's severity, impact and chance of exploitation, and map them all by severity × probability. |

## Why It Keeps Inventories

A release's images never change, so vsec reads each one once: an SBOM per
image, a small govulncheck extract of every Go binary, and the lockfiles at
the release commit. Images are stored by digest, so an image that several
releases ship is stored once. `vsec rescan` then matches every saved inventory
against the newest data without git, a registry or the network, so old
releases stay answerable after the registry has deleted their images. A
finding appears or goes away in a rescan only when the data changed. The daily
job is `vsec update && vsec rescan`.

## How It Compares to Grype Alone

| Area | Grype and Syft alone | vsec |
| --- | --- | --- |
| Fedora RPMs | Grype's Fedora data finds no CVE id for 706 of 1,553 Fedora 44 security updates, reads only updates of type security, and gets a new fix a day after Fedora pushes it. | Its own matcher reads Bodhi, also takes CVE ids from update notes and other update types, and keeps Grype's Fedora matches as a cross-check. [Fedora matcher](docs/matching.md#fedora-matcher) |
| Go reachability | Syft records no Go symbols, so Grype reports every advisory of a linked module, and silently leaves out those whose package is not linked. | govulncheck checks each saved Go binary and marks advisories whose code is absent "not affected", which answers a customer's scanner that still reports them. [govulncheck](docs/matching.md#govulncheck) |
| Fedora's Go toolchain | Version strings such as `go1.27.4-X:nodwarf5` hide every standard library vulnerability: 0 found instead of 68 for one release. | vsec cuts them to `go1.27.4` before matching. |
| Repositories | Syft ignores `.gitignore`, walks `node_modules`, and drops requirements without a pinned version and manifests without a lockfile. | vsec skips what git ignores and lists every lockfile and manifest it found, flagging those it cannot check. [Directory scans](docs/scan.md#directory-scans) |
| Vendored files | A file downloaded in a Containerfile has no package metadata, so no scanner sees it. | `[[vendored]]` entries map it to a package that Grype matches. The scan fails when a Containerfile downloads another version than its entry says, and warns about download hosts that no entry covers. [Vendored files](docs/inventory.md#vendored-files) |

## Install

```bash
grm install jsnjack/vsec
vsec update
```

Releases are built for Linux and macOS, on amd64 and arm64. `vsec update`
downloads the vulnerability data. The first run also reads the whole Fedora
advisory history from Bodhi, which takes about 10 minutes; later runs fetch
only what changed. [Updating data](docs/update.md)

## Scan

```
vsec update                       # refresh all vulnerability data, in parallel
vsec scan [TARGET...]             # directory (default .), REPO@REF, image, image pattern or file
vsec [TARGET...]                  # the same as vsec scan
vsec diff A B                     # what B fixed, added and still has, both matched against the newest data
vsec explain ID [TARGET...]       # whether a vulnerability affects the targets, and why
vsec rescan                       # match every saved inventory against the newest data
vsec report <product>@<release>   # open findings of a saved release
```

### Which command

vsec scans what the command line names, and nothing a config file adds. Files
on disk and a repository at a ref show what the code pulls in; images show
what customers run. A release is the two saved together with `--as`, and its
findings are the ones to answer a customer's report with.

| To find out | Run | Where | Saved |
| --- | --- | --- | --- |
| What the working copy contains | `vsec` | In a clone | As the commit, when the clone is clean |
| What a repository pulls in at a tag, branch or commit | `vsec github.com/acme/app@v1.2.0` | Anywhere | As the commit |
| What one image contains | `vsec registry.example.com/app/web:v1.2.0` | Anywhere | By digest |
| What every image of a release contains | `vsec 'registry.example.com/app/*:v1.2.0'` | Anywhere | Each by digest |
| Save a release: repository and images | `vsec github.com/acme/app@v1.2.0 'registry.example.com/app/*:v1.2.0' --as app@v1.2.0` | Anywhere | As release `app@v1.2.0` |
| The same, in CI | `vsec . 'registry.example.com/app/*:v1.2.0' --as app@v1.2.0` | In the checkout of the tag | As release `app@v1.2.0` |
| What one release fixed and added | `vsec diff 'registry.example.com/app/*:v1.1.0' 'registry.example.com/app/*:v1.2.0'` | Anywhere | Each by digest |
| Whether a customer's CVE affects a release, and why | `vsec explain CVE-2026-12345 'registry.example.com/app/*:v1.2.0'` | Anywhere | Not saved |
| A saved release's findings, again | `vsec report app@v1.2.0 --html` | Anywhere | Reads the store only |
| Whether new advisories affect saved scans | `vsec update && vsec rescan` | Anywhere, daily | Updates the history |

vsec decides what a target is from what was typed alone, by
[seven fixed rules](docs/scan.md#targets): a path that exists is a path,
`REPO@REF` is a repository, a reference with `*` is every matching image with
its tag, any other reference is one image. A bare word such as `v1.2.0` is an
error, never a guess. Before a release reads anything large, it prints what
it will hold, such as `github.com/acme/app at 86001d6 · 12 images`.

`vsec` alone scans the current directory and prints the findings: a table on
a terminal, TSV otherwise. `--html` on `scan`, `report` and `diff` writes the
HTML report instead, `--format tsv` prints TSV on a terminal too, and
`-o FILE.html`, `-o FILE.json` or `-o FILE.tsv` writes the findings to a file as well. The root
command also takes `--config`/`-c`, `--debug`/`-d`, `--trace` and `--version`;
`--debug` also shows the warnings of Syft, Grype and stereoscope, and `--trace`
records all their messages.

## Set Up a Product

A product needs no setup: the commands above work without any config. A
`.vsec.toml` at the top of its repository labels what a scan finds:

```toml
product = "app"
release_tags = "v*"
not_shipped = ["**/tests/**", "**/node_modules/.cache/**"]
```

The user config, `~/.config/vsec/config.toml`, can hold the same settings for
repositories that have no `.vsec.toml`, found by their address:

```toml
[products.app]
remote = "git@github.com:acme/app.git"
not_shipped = ["**/requirements_test.txt"]
```

[Every setting](docs/config.md)

## Everything It Does

### Scan targets

| Target | Example | What is scanned | Saved |
| --- | --- | --- | --- |
| Directory (the default) | `vsec`, `vsec src/` | Lockfiles, requirements files, Go binaries, installed Python packages, an RPM database, and the base images of its Containerfiles | Only the top of a clean clone, as its commit |
| Repository at a ref | `vsec github.com/acme/app@v1.2.0`, `@main`, `@<full commit>` | The same files at that commit, fetched into vsec's own cache | As the commit |
| Registry image | `vsec ghcr.io/acme/shop:1.4.2` | One image, fetched from its registry, never from a local daemon | By digest |
| Image pattern | `vsec 'registry.example.com/app/*:v1.2.0'` | Every image whose repository matches and that has the tag | Each by digest |
| Local image | `vsec podman:shop`, `vsec docker:shop` | An image exported from local Podman or Docker storage | No |
| File | `vsec web.cdx.json`, `vsec dist/app` | One SBOM, image archive, binary or lockfile, told apart by its content | No |

Several targets are scanned one after another and reported together;
`--as product@version` saves them as one release.
[Scan targets](docs/scan.md#targets)

### Repositories

A directory scan skips what git ignores and nested repositories such as
worktrees and submodules. The report starts with a Scanned section that lists
every lockfile, requirements file and manifest with its package count, and
flags requirements without a pinned version and manifests without a lockfile.
Base images named in `FROM` lines and compose files are pulled, matched and
saved by digest. npm development dependencies, Go modules that only tests
need, and the lockfiles that `not_shipped` names are labelled "not shipped" and
not counted as open.

### Releases and history

`REPO@REF` fetches only the commit, without history, into vsec's own bare
clone of the repository, and never touches other clones of it. A tag or commit
is fetched once and a branch on every scan; several vsec processes share the
clone, and a clone unused for 14 days is deleted. Images already in the
archive are not fetched again; the others are fetched 4 at a time.

A release is what one command saved with `--as`: at most one source (a clean
checkout or `REPO@REF`), images and files. It never changes afterwards.
[Releases](docs/scan.md#releases)

Only fixed states are saved: releases, clean commits, repositories at a ref,
and registry images. Other scans are printed only, so the history never mixes
in uncommitted work; the report header says `saved` or `not saved`.

vsec keeps its own state in these places:

| Path | Holds |
| --- | --- |
| `~/.local/share/vsec/vsec.db` | One SQLite file: data snapshots, the inventory index, releases, the findings history, vulnerability details and the Fedora advisory store |
| `~/.local/share/vsec/archive` | Inventories: Syft SBOMs, Go binary extracts, and manifests with the SHA-256 of every file (setting `archive`) |
| `~/.cache/vsec/grype`, `~/.cache/vsec/govulndb` | Grype's database and the Go database mirror |
| `~/.cache/vsec/layers` | Image layers by digest, shared by all images; layers unused for 14 days are removed |
| `~/.cache/vsec/git/<host>/<path>.git` | vsec's own bare clones of the repositories scanned at a ref; unused for 14 days, removed |
| `~/.cache/vsec/reports` | HTML reports |
| `~/.cache/vsec/vsec.log` | The `--trace` log, emptied at the start of each run |

vsec follows `XDG_DATA_HOME` and `XDG_CACHE_HOME`. Back up the store together
with the archive: everything else can be fetched again, but the history of
what was known when cannot.

## How It Works

```mermaid
flowchart LR
    sources["Grype database · Bodhi · vuln.go.dev"] -- "vsec update" --> data[("Local data")]
    target["Directory, REPO@REF,<br>image or file"] -- "vsec scan" --> inv["Inventories"]
    inv -- "fixed states" --> archive[("Archive")]
    inv --> match["Grype · Fedora matcher<br>govulncheck · vendored"]
    archive -- "vsec rescan" --> match
    data --> match
    match --> history[("Findings history")]
    history -- "vsec report" --> out["Table · TSV · HTML"]
```

vsec is one Go binary built without cgo. It links Grype, Syft and govulncheck
as libraries, and keeps its state in one SQLite file through the pure-Go
driver that Grype already uses. `update` downloads vulnerability data, `scan`
reads registries and git remotes, and `rescan` and `report` work offline.
[Architecture](AGENTS.md#architecture)

## In CI

Without a terminal, or with `CI`, `WAKE_BUILD_ID` or `GITHUB_ACTIONS` set,
vsec prints logfmt lines on stderr, the findings as TSV on stdout, and appends
a Markdown summary to `$WAKE_SUMMARY` and `$GITHUB_STEP_SUMMARY`. It exits 0
on success, also with open findings, and 1 on any error, including stale data,
a data source that failed to update and an image that could not be read.
`--fail-on fixable` also exits 1 while a vulnerability can be fixed.

```bash
vsec update && vsec rescan > new-findings.tsv
vsec . "registry.example.com/project/*-production:$TAG" --as "product-a@$TAG" > findings.tsv
vsec report "product-a@$TAG" -o findings.html
```

Keep the store and the archive on a persistent disk: the first Fedora sync
takes about 10 minutes, and `rescan` needs the saved inventories. A release job
needs no clone, only git access to the product's `remote`.
[CI guide](docs/ci.md)

## For Coding Agents

`vsec . --format json` prints the fix plan: each change with the version to
move to, the files it is in and the vulnerabilities it fixes, then what has no
fix yet. `vsec --help` describes the loop an agent follows: make the first
change, run the tests, scan again, until nothing is fixable. Both need no
setup, so an agent can be told "use vsec to fix what can be fixed".
[Format](docs/reports.md#the-fix-plan-as-json)

## Credentials and Network

vsec never stores credentials and only reads from registries. It uses the
logins that `podman login` and `docker login` saved; in CI, log in with a robot
account that can only pull. Git fetches use the credentials git already has
and never prompt for a password, so a CI job fails instead of waiting. The
HTML report loads nothing from the network.
[Images from a registry](docs/scan.md#images-from-a-registry)

## Building From Source

The build requires Go 1.27.4 or later and
[monova](https://github.com/jsnjack/monova), which sets the version.

```bash
make build   # bin/vsec
make check   # format, vet, build, test, lint
```

`make integration` runs the tests that need the network and an installed
Grype database, such as `~/.cache/vsec/grype` after `vsec update`.
[Build and run](AGENTS.md#build--run)

## License

vsec is licensed under the [Apache License 2.0](LICENSE). The CWE names
in `internal/report/cwe_list.go` are copied from MITRE's CWE list under
[its terms of use](https://cwe.mitre.org/about/termsofuse.html), quoted in
that file.
