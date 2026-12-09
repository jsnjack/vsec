<h1 align="center">vsec</h1>

<p align="center"><strong>Known vulnerabilities in every release you ship.</strong><br>
Each release is inventoried once and rescanned daily, without pulling its images again.</p>

<p align="center">
  <a href="#install"><img src="https://img.shields.io/badge/runs%20on-Linux%20%C2%B7%20macOS-4380d0" alt="Runs on Linux and macOS"></a>
  <a href="#vulnerability-data"><img src="https://img.shields.io/badge/data-Grype%20%C2%B7%20Bodhi%20%C2%B7%20vuln.go.dev-3f9e6d" alt="Data from Grype, Fedora Bodhi and vuln.go.dev"></a>
  <a href="#in-ci"><img src="https://img.shields.io/badge/CI-wakeci%20%C2%B7%20GitHub%20Actions-c28a2f" alt="Runs in wakeci and GitHub Actions"></a>
</p>

<p align="center">
  <a href="#install">Install</a> · <a href="#set-up-a-product">Set up</a> · <a href="#everything-it-does">Features</a> ·
  <a href="#vulnerability-data">Data</a> · <a href="#in-ci">CI</a> · <a href="#building-from-source">Build</a>
</p>

```
$ vsec report product-a@v1.4.2
  product-a v1.4.2 · commit aaa2dfb · 20 images · snapshot 2026-12-08 12:40 UTC

    Package                   Vulnerability            Status                  Found in

  Critical 1
    certifi 2026.6.17         GHSA-6q48-6c7w-9gw2      fixed in 2026.10.18     python · worker

  High 21
    curl 8.18.0-6.fc44        CVE-2026-11352 +8 more   fixed in 8.18.0-9.fc44  rpm · FEDORA-2026-2f88b83676 · worker and 11 other images
    golang.org/x/net v0.59.0  GO-2026-6603             not affected            go · gateway
    expat 2.7.3-2.fc44        CVE-2026-137992 +1 more  no fix yet              rpm · worker
    …

  ! 140 open findings in 20 images · 52 with a fix · 3 not shipped · 8 not affected (vulnerable code not used)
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
vsec scan [TARGET...]             # directory (default .), product@version, image or SBOM
vsec [TARGET...]                  # the same as vsec scan
vsec rescan                       # match every saved inventory against the newest data
vsec report <product>@<release>   # open findings of a saved release
```

`vsec` alone scans the current directory and prints the findings: a table on
a terminal, TSV otherwise. `--format html` on `scan` and `report` writes the
HTML report instead, and `--format tsv` prints TSV on a terminal too.
`--as product@version` on `scan` saves its targets as one release. The root
command also takes `--config`/`-c`, `--debug`/`-d`, `--trace` and `--version`.

## Set Up a Product

A product describes itself in `.vsec.toml` at the top of its repository:

```toml
product = "app"
release_tags = "v*"
images = ["registry.example.com/app/web:{version}", "registry.example.com/app/worker:{version}"]
not_shipped = ["**/tests/**", "**/node_modules/.cache/**"]
```

A product with many images, pushed by commit, lists their names in a file in
the repository instead, so each release reads its own list:

```toml
images = ["registry.example.com/app/{name}:{commit}"]
image_names = "container_images.txt"   # web, api, worker, … one per line
```

The user config, `~/.config/vsec/config.toml`, names where the repository is:

```toml
[products.app]
remote = "git@github.com:example/app.git"
```

`vsec scan app@v1.2.0` then fetches the tag, reads `.vsec.toml` at that
commit, scans the release's images and source, saves them and prints the
findings, from any directory. Inside a clone, `vsec scan v1.2.0` does the
same. Parts that no setting describes, such as a binary built in CI, are saved
with `--as`: `vsec scan . dist/app_linux_amd64 --as app@v1.2.0`.
[Every setting](docs/config.md)

## Everything It Does

### Scan targets

| Target | Example | What is scanned | Saved |
| --- | --- | --- | --- |
| Directory (the default) | `vsec`, `vsec src/` | Lockfiles, requirements files, Go binaries, installed Python packages, an RPM database, and the base images of its Containerfiles | Only the top of a clean repository of a known product, as its commit |
| Release | `vsec app@v1.2.0`, or `vsec v1.2.0` in a clone | Every image of the release from its registry, and the lockfiles at the release commit | Yes |
| Registry image | `vsec ghcr.io/acme/shop:1.4.2` | One image, fetched from its registry, never from a local daemon | Yes, by digest |
| Local image | `vsec podman:shop`, `vsec docker:shop` | An image exported from local Podman or Docker storage | No |
| File or SBOM | `vsec sbom:web.cdx.json`, `vsec dist/app` | One image archive, SBOM, binary or lockfile | No |

vsec detects each target's kind. The prefixes `dir:`, `file:`, `sbom:`,
`registry:`, `release:`, `podman:`, `docker:`, `docker-archive:`,
`oci-archive:` and `oci-dir:` force a kind when detection would guess wrong,
as for a directory named like a command (`vsec ./update`). Several targets are
scanned one after another and reported together.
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

A release scan fetches only the release tag, without history, into a bare
mirror of the product's `remote`. It reads `.vsec.toml` at the release commit,
so an old release uses the image list it shipped with. Images already in the
archive are not fetched again; the others are fetched 4 at a time. An image the
registry no longer has is reported as missing, and the release is saved with
the rest.

Only fixed states are saved: releases, clean commits, registry images and what
`--as` names. Other scans are printed only, so the history never mixes in
uncommitted work; the report header says `saved` or `not saved`.
[What is saved](docs/scan.md#what-is-saved)

### Fedora and other RPMs

vsec's Fedora matcher compares each source package of an image with every
Bodhi build for the same Fedora release, using RPM's version rules. Every
newer build is a missed update, and its CVE ids become findings; an update
without a CVE id is reported by its `FEDORA-…` id. The Fedora release comes
from `/etc/os-release` and the release tags of the RPMs together, so Rawhide,
ELN and images without `/etc/os-release` are handled. RPMs of other
distributions, such as AlmaLinux and RHEL, are matched by Grype, with the
distribution's advisory (`ALSA-…`) next to the fix. [Matching](docs/matching.md)

### Go

Go dependencies come from the build info in each binary, never from `go.sum`,
which lists module versions that are not linked. The Go result is the union of
Grype and govulncheck: govulncheck decides whether the vulnerable package or
function is present. Advisories for one vulnerability carry different ids
(CVE, GHSA, GO, PYSEC, FEDORA); vsec joins them into one finding, so the
customer's CVE id always finds it.

### The HTML report

`--format html` writes the findings as one self-contained page. On a terminal
it is saved as `~/.cache/vsec/reports/<target>.html` and opened in the
browser; otherwise it goes to stdout. It gives no verdict such as "act now":
each row shows the three facts a security engineer weighs, and how strongly
the product is affected.

| Column | Shows |
| --- | --- |
| Severity | The rating of the record that matched (Debian's for a Debian package, GitHub's for a GHSA, Bodhi's for Fedora), named on hover, with the CVSS base score; a score that disagrees names its source, such as "NVD 9.8" |
| Impact | What an attack does (full compromise, disclosure, tampering, denial of service) and who can attack, from the CVSS vector: the vulnerability in general |
| Affected | Whether your product uses the vulnerable code: confirmed when govulncheck finds your Go code calls it, likely when a Go binary contains it, "unknown" when nothing checked the code and only the version matches, as for every package but Go |
| Probability | "exploited" for a CISA KEV listing, otherwise the EPSS chance of exploitation in the next 30 days with its percentile |

The rows sort by probability, then severity. A risk map above the table counts
the open rows by severity and probability, and a click on a cell shows its
rows. The Fix column names the fixed version and its route (`rebuild`,
`patch`, `minor` or `major`), or says "mitigate or replace" when a serious
finding has no fix. A click on a row shows the evidence and the command that
installs the fix, such as `go get` or `dnf upgrade -y --advisory=…`.

A `[priority]` table sets the EPSS from which exploitation counts as likely,
deadlines that mark findings overdue, and each image's exposure.
[Risk](docs/matching.md#risk) · [Settings](docs/config.md#priority) ·
[HTML report](docs/reports.md#the-html-report)

### Reports

`vsec report <product>@<release>` prints the open findings of a saved release
as of the last scan or rescan. It needs no network and no fresh data, and its
header says when the release was last matched. Vulnerability ids link to NVD,
GitHub, pkg.go.dev, Bodhi, Red Hat or OSV on terminals that support links.
[Reports](docs/reports.md)

## Vulnerability Data

`vsec update` refreshes three sources in parallel and records a data snapshot.
It is the only command that talks to them; a scan never calls Bodhi.

| Source | What it is | What vsec uses it for | Stored in | Daily update |
| --- | --- | --- | --- | --- |
| Grype database | Anchore's vulnerability database, rebuilt daily from many sources | Matching PyPI, npm and Go packages, the Go standard library, and RPMs of AlmaLinux, RHEL and other distributions; Fedora as a cross-check; severity, CVSS, weakness types, KEV and EPSS for the findings of every matcher | `~/.cache/vsec/grype` (3.6 GB) | Under 1 s when unchanged; 35 s when Anchore published a new build |
| Fedora advisory store | Stable Fedora updates from Bodhi: every security update, and other updates that name a CVE or have a security bug | vsec's own Fedora RPM matcher, the primary result for Fedora | `fedora_updates` and `fedora_builds` tables in `~/.local/share/vsec/vsec.db` | One request per Fedora release, 12–13 s |
| Go vulnerability database | A local mirror of vuln.go.dev | govulncheck, in-process, so scans need no network and give the same result for the same snapshot | `~/.cache/vsec/govulndb` | The index, then only entries changed since the last sync |

From Grype's database vsec uses:

- GitHub Security Advisories (`GHSA-…`) for PyPI, npm and Go packages.
- The Go vulnerability database (`GO-…`) for Go modules and the standard library.
- NVD for CVSS vectors, which customers' scanners show. Matches from NVD data
  are kept but labelled "NVD", because they are less precise than advisories.
- Grype's own Fedora data, compared with vsec's Fedora matches on every scan.
- CISA's Known Exploited Vulnerabilities catalogue (KEV), with its dates and
  ransomware use, and EPSS, the chance of exploitation in the next 30 days.
  The HTML report sorts by them.

Grype attaches severity, KEV and EPSS only to its own matches, so vsec looks
up the CVE and GitHub ids of every other finding in the same database. vsec
installs a new Grype database only after its checksum, schema, providers and
probe lookups pass, and keeps the previous one until the next successful
update. It syncs every Fedora release that Bodhi still supports (Rawhide
included), the newest archived release, and any release that a scan needs.

`scan` and `rescan` refuse data older than `max_age` (36 hours by default) and
say `Fix: run vsec update`. Red Hat Bugzilla trackers, for Fedora CVEs without
a fix yet, are planned. [Data sources](docs/data.md) · [Roadmap](docs/roadmap.md)

vsec keeps its own state in these places:

| Path | Holds |
| --- | --- |
| `~/.local/share/vsec/vsec.db` | One SQLite file: data snapshots, the inventory index, releases, the findings history, vulnerability details and the Fedora advisory store |
| `~/.local/share/vsec/archive` | Inventories: Syft SBOMs, Go binary extracts, and manifests with the SHA-256 of every file (setting `archive`) |
| `~/.cache/vsec/grype`, `~/.cache/vsec/govulndb` | Grype's database and the Go database mirror |
| `~/.cache/vsec/layers` | Image layers by digest, shared by all images; layers unused for 14 days are removed |
| `~/.cache/vsec/git/<product>.git` | Bare mirrors of product repositories |
| `~/.cache/vsec/reports` | HTML reports |

vsec follows `XDG_DATA_HOME` and `XDG_CACHE_HOME`. Back up the store together
with the archive: everything else can be fetched again, but the history of
what was known when cannot.

## How It Works

```mermaid
flowchart LR
    sources["Grype database · Bodhi · vuln.go.dev"] -- "vsec update" --> data[("Local data")]
    target["Directory, release,<br>image or SBOM"] -- "vsec scan" --> inv["Inventories"]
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

```bash
vsec update && vsec rescan > new-findings.tsv
vsec scan "product-a@$TAG" > findings.tsv
vsec report "product-a@$TAG" --format html > findings.html
```

Keep the store and the archive on a persistent disk: the first Fedora sync
takes about 10 minutes, and `rescan` needs the saved inventories. A release job
needs no clone, only git access to the product's `remote`.
[CI guide](docs/ci.md)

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
