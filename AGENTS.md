# AGENTS.md

> See [AGENTS.universal.md](./AGENTS.universal.md) and [AGENTS.go.md](./AGENTS.go.md) for universal conventions.
> Refresh: `make standards`

---

## Overview

vsec finds known vulnerabilities in what a product ships and keeps the
result for every release over time. `vsec scan` takes any target: the
current directory, a repository at a tag, an image in a registry, every image
with a release tag, an SBOM. For a release it takes an inventory once: one
SBOM per container image, a compact extract of every Go binary, and the
lockfiles at the release commit.
`vsec rescan` later matches the saved inventories against fresh
vulnerability data, so old releases are rescanned without pulling their images
again.

Grype and Syft, used as Go libraries, catalogue packages and match the common
ecosystems. vsec builds its own data and matching where they fall short:
Fedora RPMs (from Bodhi), Go reachability (govulncheck), vendored files and
what third-party RPMs hold.
It is used by developers and support to answer customer scan reports and to
produce ISO 27001 evidence.

The documents below describe the system, and
[docs/roadmap.md](docs/roadmap.md) what comes later.

---

## Where the details are

| Working on | Read first |
|---|---|
| `vsec update`: data sources, parallel fetching, the live display | [docs/update.md](docs/update.md) |
| `vsec scan` and `rescan`: targets, directory walks, repositories at a ref, image patterns, releases, registries, what is saved | [docs/scan.md](docs/scan.md) |
| `vsec diff`: comparing two targets on the same data | [docs/diff.md](docs/diff.md) |
| `vsec explain`: whether one vulnerability affects targets, and why | [docs/explain.md](docs/explain.md) |
| The user config and the product's `.vsec.toml` | [docs/config.md](docs/config.md) |
| Vulnerability data, the Fedora advisory store, freshness, the local store | [docs/data.md](docs/data.md) |
| Inventories: images, lockfiles, Go extracts, vendored files | [docs/inventory.md](docs/inventory.md) |
| Matching: Grype, the Fedora matcher, govulncheck, filters, labels | [docs/matching.md](docs/matching.md) |
| `vsec report` and the report formats | [docs/reports.md](docs/reports.md) |
| Output in CI: logfmt, TSV, the wakeci summary, exit status | [docs/ci.md](docs/ci.md) |
| Commands and flags planned for later | [docs/roadmap.md](docs/roadmap.md) |

---

## Architecture

```
main.go               Entry point; calls cmd.Execute.
cmd/                  Cobra commands and flags; parsing, wiring and output choice only.
internal/diagnostics/ slog setup: --debug on stderr, --trace to the trace log.
internal/config/      Reads the user config and .vsec.toml, and merges them.
internal/display/     Live terminal display and logfmt output, shared by all commands.
internal/target/      Decides what a scan target is, by fixed rules: path, REPO@REF, image or image pattern.
internal/gitrepo/     git: top directory, ignored paths, tags, files at a commit, the shared cache clones.
internal/scan/        `scan`, `rescan`, `explain`: release plans, inventories, matching, history.
internal/registry/    Registry credentials, digest lookups, the shared layer cache.
internal/inventory/   Image and source inventories, their manifests and the archive.
internal/vendored/    Checks the [[vendored]] entries against Containerfiles.
internal/discover/    Base images, manifests without lockfiles and unpinned requirements.
internal/engine/      The only package that imports Grype, Syft and stereoscope.
internal/govuln/      govulncheck in-process: binary extracts, source mode, the Go database mirror.
internal/fedora/      Bodhi sync, Bugzilla trackers, Fedora advisory store, Fedora RPM matcher.
internal/releases/    Stable versions, for pre-release fixes.
internal/ranges/      Whether a Python or npm version range allows a version.
internal/findings/    Merges matcher output: alias graph, filters, deduplication, labels.
internal/datasync/    `update`: runs every data source in parallel and records a snapshot.
internal/store/       SQLite: inventories index, data snapshots, findings history, Fedora data.
internal/report/      Terminal table, TSV, the HTML report and the Markdown CI summary.
```

---

## Key Flows

1. `update` refreshes every vulnerability data source in parallel, shows a
   live status line per source, and records a data snapshot.
   See [docs/update.md](docs/update.md).
2. `scan [TARGET...]` decides what each target is, takes its inventories (only
   those the archive lacks), matches them through all matchers against the
   newest snapshot, updated first if over 4 h old, and prints the findings. A clean commit, a repository at a
   ref (`REPO@REF`, fetched into vsec's cache clone) or a registry image is
   saved and updates the findings history; any other target is printed only.
   `--as product@version` saves the targets together as one release, the only
   way a release is made. See [docs/scan.md](docs/scan.md),
   [docs/inventory.md](docs/inventory.md) and [docs/matching.md](docs/matching.md).
3. `diff A B` scans two targets against the same newest data and prints what
   B fixed, added and still has. See [docs/diff.md](docs/diff.md).
4. `explain ID [TARGET...]` matches the targets, or every saved inventory,
   and gives each package version the vulnerability's records name a
   verdict with its evidence. See [docs/explain.md](docs/explain.md).
5. `rescan` matches every saved inventory again against the newest snapshot
   and updates the findings history.
6. `report <product>@<release>` prints the open findings of a saved release
   from the store. See [docs/reports.md](docs/reports.md).

---

## Build & Run

Standard targets from the standards Makefile template: `make check`,
`make build`, `make test`, `make release` (via grm to jsnjack/vsec),
`make standards`.

Commands (later ones: [docs/roadmap.md](docs/roadmap.md)):

```
vsec update                       # refresh all vulnerability data, in parallel
vsec scan [TARGET...]             # directory (default .), REPO@REF, image, image pattern, file or / (the host)
vsec [TARGET...]                  # the same as vsec scan
vsec diff A B                     # what B fixed, added and still has, on the same data
vsec diff --base REF [B]          # B against where its branch left REF, as a PR
vsec explain ID [TARGET...]       # whether a vulnerability affects them, and why
vsec rescan                       # match every saved inventory against the newest data
vsec report <product>@<release>   # open findings of a saved release
```

Flags: the standard ones on the root command, `--config`/`-c`,
`--debug`/`-d`, `--trace` and `--version`; on `scan`, `report` and `diff`,
`--format html|tsv` or `--html`, and `--output`/`-o FILE.html|FILE.tsv` to
write the findings to a file as well; on `scan` and `report` also `json`, the
fix plan, `--fail-on fixable`, and `--ecosystem`, to show only some
([docs/reports.md](docs/reports.md)); `--base REF` and `--fail-on new` on
`diff`; and `--as product@version` on `scan`, to save its targets as one
release ([docs/scan.md](docs/scan.md#releases)).
`vsec` without a command is `vsec scan`, with the same targets and flags.

Exit status: 0 on success, also with open findings; 1 on any error, including
stale data, a failed source (package releases only warn), an unread
image and a partial inventory, with
`--fail-on fixable` while anything is fixable, and with `--fail-on new` when
B added one; both also on an unread base image. Without a terminal or in CI, output is logfmt on stderr, TSV on stdout
and a Markdown summary in `$WAKE_SUMMARY` ([docs/ci.md](docs/ci.md)).

---

## Configuration

Two TOML files ([docs/config.md](docs/config.md)): the user config
`~/.config/vsec/config.toml` holds machine settings and default product
settings, and `.vsec.toml` in the product repository holds product settings
and wins over the user config. Registry credentials are never stored there:
vsec reads the logins `podman login` and `docker login` already saved.

---

## Design Decisions

- Every new command or flag needs a real use first.
- `scan` decides each target's kind by seven fixed rules from what was typed
  alone ([docs/scan.md](docs/scan.md#targets)): no config, no git, no
  registry, so a target means the same in every directory, on every machine
  and in CI. Earlier versions guessed from the clone and the config
  (`product@version`, a bare tag, `images` templates, kind prefixes), and
  users could not tell which of several ways a scan had taken. A bare word is
  an error that lists the forms, never a guess. Ambiguous forms are refused
  with the form to use: an image pattern without a tag (it would read
  `latest`), github.com, gitlab.com or bitbucket.org without `@REF`,
  `host:port/path@REF` (git reads the port as part of the path), and a missing
  relative path whose first part exists (it would be looked up on Docker Hub,
  where anyone can publish). A prefix followed by a port is a registry host.
- `vsec /` scans the running system with Syft's catalogers for images,
  because a host ships installed packages, not lockfiles
  ([docs/scan.md](docs/scan.md#the-host)). It skips home directories, so
  every user gets the same result, and it is printed only, because a host
  changes with every upgrade.
- `--ecosystem` filters what is shown, never what is read: inventories
  are always taken whole, because `rescan` and releases need them whole, and
  skipping catalogers would save little next to walking the files. The
  output counts the open findings it left out, and the HTML page keeps every
  row with the filter preselected, so a filtered report never looks complete.
- `--output`/`-o FILE` writes the findings to a file besides stdout, so CI
  keeps the TSV in its log and the page as an artifact from one scan
  ([docs/reports.md](docs/reports.md#writing-the-findings-to-files)).
- `vsec` without a command is `vsec scan`, built from the same code
  (`cmd.addScan`), because scanning is the common use. A first argument that
  is no existing path and is one or two letters off a command name, such as
  `scna`, is refused with the command meant. A target named like a command
  needs a path prefix (`./update`).
- Only `--as product@version` makes a release, from the targets on the same
  command line. Config files label findings (`not_shipped`, `vendored`,
  `[priority]`) and never add targets, so the command shows everything a scan
  reads.
- A release's images are found by an image pattern with one `*`
  (`'registry/project/*-production:v1.4.2'`): the registry's catalog, then one
  HEAD request per matching repository for the tag. No product keeps a list
  of image names for vsec; registries without a catalog (Docker Hub, GHCR)
  need each image named.
- A release says what it will read (commit, how many images and where they
  were found) before reading it, and `vsec` in a clone says that it scanned
  the working copy and gives the full release command: the difference between
  scanning files and scanning shipped images confused every new user.
- `REPO@REF` is fetched into vsec's own bare, shallow clone
  (`~/.cache/vsec/git/<host>/<path>.git`), never from or into a user's clone
  but for the merge base of `diff --base`.
  One clone per repository is shared by processes, as in gdiff: a fetch takes
  an exclusive `flock`, the `.vsec.toml` read and the export take it shared
  for those reads only, never for a whole scan, and each scan exports the
  commit with `git archive` into its own temporary directory. Tags and commits
  are fetched once (they do not move), branches every time; a branch is saved
  as the commit it pointed to. Clones unused for 14 days are deleted.
- `github.com/org/repo` is fetched over SSH, because private repositories
  refuse HTTPS without a login and git must never prompt.
- `rescan` is its own command, so `update` only changes data. The daily job
  runs `vsec update && vsec rescan`.
- Only fixed states are saved: releases, clean commits, repositories at a ref,
  registry images by digest, and what `--as` names (files and SBOMs by their
  SHA-256). Other scans are printed only, so the history never mixes in
  work that was not committed or pushed.
- Directory scans skip what git ignores. Otherwise Syft would walk
  `node_modules`, virtual environments and build output.
- An image reference is fetched from its registry, never from a local Docker
  or Podman daemon unless the target says `podman:` or `docker:`, so the scan
  sees what was pushed.
- Settings are TOML in two files. A product's `.vsec.toml` is read at the
  scanned commit and wins; the user config supplies defaults and covers
  releases tagged before the file existed.
- `update` runs every data source in parallel and fetches pages within a source
  in parallel; a daily run should take under a minute. Matching commands run
  it first on data older than `max_age` (4 h), one vsec at a time
  (`update.lock`).
- Terminal output follows grm and gh-mirror: plain ANSI with a live checklist,
  the same symbols with the same meanings, plain lines without a terminal, and
  `NO_COLOR` respected. No TUI framework.
- Grype and Syft are linked as Go libraries, and only `internal/engine` imports
  them, because their Go API is 0.x and an upgrade should touch one package.
- vsec stores inventories, not images, so a rescan needs no registry. They are
  stored by digest: an image shared by releases is stored once.
- Findings are never stored as results, only SBOMs: every scan and every
  `diff` matches saved SBOMs against the newest data, and says for each place
  whether its SBOM came from the archive (with the date and key) or was taken
  now. A stored list of findings is out of date the next day, and a diff of
  two stored lists counted CVEs published between the scans as new in the
  later release; the findings history keeps first and last seen.
- `diff` reads both sides alike: beside a directory, `REPO@REF`'s base images
  too (`scan.Comparison`), each resolved once.
- `diff` matches a vulnerability by package and any id the two sides share
  (aliases, the golang/vulndb issue; for distribution packages the CVEs, not
  the per-release advisory), whatever the version, and
  counts as the report's rows do: fixed by A's rows, new and still open by
  B's, so they add up to `vsec B`'s open ones.
- Layers are cached by digest, because release images share base layers.
- Both lockfiles and images are scanned, because each sees packages the other
  cannot ([docs/inventory.md](docs/inventory.md#what-each-side-sees)).
- Fedora RPMs are matched by vsec's own Fedora matcher on its own Bodhi
  data; Grype's Fedora matches are kept as a cross-check. Grype's Fedora data
  misses CVE ids that appear only in update notes and lags Bodhi by a day.
- Only `update` asks package indexes for versions.
- vsec does not rebuild Grype's database; it owns only data it does better.
- Go dependencies come from binary build info, never from `go.sum`, which
  lists module versions that are not linked.
- Go findings are the union of Grype and govulncheck; govulncheck decides
  whether vulnerable code is present.
- The findings history stores first-seen and last-seen snapshots per finding,
  not daily copies. First seen never moves later: a finding that gains an id
  or comes back after it was gone keeps it, as ISO 27001 evidence needs.
- An inventory that cannot be taken whole fails the target and is never
  saved: a lockfile or package database Syft cannot read, a Go module or
  binary govulncheck cannot check, a cancel. The archive never takes an
  inventory again, so a gap saved once stayed for good and read as clean.
- A release saves the priority settings its scan used (`releases.policy`);
  `vsec report` uses them and rebuilds them only for releases saved before.
- The rescan data key holds the version of every source and of the vsec that
  matches (`Snapshot.MatchedBy`), so an upgrade matches every inventory again.
- `update` installs a Grype database into `grype/staging/` (Grype's
  `curator.Update` deletes the installed one first), checks its
  providers and a few probe lookups, then moves the installed one to
  `grype/previous/6` and the new one into place; a failed check keeps the
  installed one and fails `update`. `grype/update.lock` allows one at a time.
- The `--trace` log is `~/.cache/vsec/vsec.log`, not the standards'
  `/tmp/vsec.log`: a fixed name in the shared /tmp let one user's log refuse
  every other user's `--trace`.
- Every count is of vulnerabilities, the rows of the HTML report: one package
  version and one vulnerability wherever it was found (`report.Count`). The
  result line, the `result=` fields, the CI summary and every card, tab, chip
  and Where row of the page agree; only the `result=` line adds `found`, how
  often the open ones occur across locations.
- Every output leads with Fixable, the open vulnerabilities the product can
  fix now and the number to keep at 0, grouped by change (`report.planOf`)
  except on the page; No fix yet is the rest of Open. The result is a warning
  only while something is fixable: most open ones wait for a distribution,
  and a warning nobody can clear is ignored.
- Coding agents get `--format json` and the loop in `vsec --help`, no MCP
  server, skill or output that switches on an agent's variables, which the
  scripts it starts inherit. The JSON has no advisory text, which could hold
  instructions, and no install command, wrong for a transitive package.
- `explain` takes its verdicts from the matchers' own reads: Grype's
  matchers read every record of a package and then compare versions, so a
  provider wrapper records what they read and a record is in range when
  they matched it. No second version comparison can drift from Grype's.
  The scan page carries them, compressed, for its filter box.
- The HTML report gives no verdict or score for urgency: a rule-based "act
  now" label hid the facts it came from
  ([docs/matching.md](docs/matching.md#risk)). Impact holds only the CVSS facts, which
  describe the vulnerability anywhere; a separate Affected column holds the
  evidence about the product, because the two in one cell read as one claim.
- Company-specific settings (registries, products, customers) live in the
  product repository's `.vsec.toml` or the user config, never in this
  repository.

---

## Gotchas

- Bodhi's JSON API takes 12–25 s for a page of 100 updates and sometimes
  drops the connection, but parallel requests scale. Keep them bounded and
  back off on 429 and 5xx. Its RSS feed is 20 times faster but has no type,
  epochs or bugs ([data.md](docs/data.md)).
- ELN images claim Fedora 42 in `/etc/os-release` but ship `.eln` builds.
  Decide the Fedora release from os-release and the RPM release tags together
  (`scan.fedoraRelease`).
- Never call Bodhi or Bugzilla while matching; only `cmd.updateData` does.
- Fedora's data names fixes only, so Grype's CLI and Trivy miss what Fedora
  has not fixed (97 CVEs on 24 images). `fedora.Matcher.Unfixed` takes them
  from other releases' fixes, updates in testing, open Bugzilla trackers and
  Red Hat's data, and compares versions only with NVD products named like the
  package: Red Hat files Go's CVEs on skopeo, Bugzilla node-tar's on GNU tar.
  Anonymous Bugzilla searches give 20 bugs; page with `limit` and `offset`.
- Syft does not read `.gitignore`; pass git's ignored paths to it as
  exclusions. `git ls-files` does not descend into nested repositories
  (worktrees under `.claude/worktrees`, clones, submodules), so exclude those
  too (`gitrepo.Nested`), or Syft walks their `node_modules`.
- Grype's default for an image reference tries local daemons before the
  registry; vsec must not.
- Grype's Fedora data is captured around 00:20 UTC, and Fedora pushes stable
  updates around 01:00–01:30 UTC, so Grype sees them a day later.
- Fedora's `updateinfo.xml` drops superseded updates; it cannot provide
  history.
- Fedora patches CVEs and keeps the version, so a language package an RPM
  installs (Fedora's own Python packages, the npm `nodejs22-npm` bundles)
  matched by version alone gives false positives. But Fedora's updates do not
  name every CVE of what an RPM bundles (Fedora 44's nodejs22 update named
  none). `findings.Merge` lets Fedora's data decide the ids it names for the
  RPM (`fedoraNamed`), also those another release names for the same build
  (`fedora.Matcher.FixedElsewhere`) or the RPM's changelog names
  (`engine.rpmChangelogs`; Syft reads none), and the language advisories
  the rest; ownership goes by path, not name and version.
- Grype leaves out Go advisories whose vulnerable package or function is not
  linked, without listing them as ignored. Customers' scanners still report
  them, so govulncheck must record them as "not affected".
- Grype's database lacks some Go vulnerability database entries
  (GO-2026-6278); govulncheck covers them.
- A new GO id and the GHSA copied from it carry no alias of each other for
  days, so one vulnerability showed as two rows that disagreed. The merge
  joins them through the golang/vulndb issue the GHSA links to
  (`findings.GoReportOf`), which the GO id is numbered after.
- The report names CWE ids from MITRE's list, generated into
  `internal/report/cwe_list.go` by `go generate ./internal/report`. Since CWE
  5.0 the familiar names ("Cross-site Scripting", "Type Confusion") are
  alternate terms with the role Common-Name, no longer part of the name, and
  the old categories (CWE-189) are groupings.
- Grype attaches severity, KEV and EPSS only to its own matches. A finding only
  govulncheck reports would show unknown severity and no KEV even for a
  known-exploited CVE; `engine.Enrich` looks its ids up after merging.
- Fedora's own Go toolchain reports versions such as `go1.27.4-X:nodwarf5`.
  Grype then finds no standard library vulnerabilities at all (0 instead of 68
  for the same release), and govulncheck misreads them too.
  `engine.GoReleaseVersion` and `govuln.NormalizeGoVersion` cut them to
  `go1.27.4`; keep both when upgrading either library.
- Only Go advisories name the vulnerable functions (vuln.go.dev, for every
  entry). GitHub's `vulnerable_functions` field was empty in all of the 500
  newest reviewed pip and npm advisories (December 2026), and OSV has none for
  PyPI or npm, so vsec shows Python and npm findings as "Unknown, code not
  checked". osv-scanner's call analysis covers only Go and Rust.
- Syft pairs Python packages through extras nobody asked for;
  `engine.needsOf` drops those ([inventory.md](docs/inventory.md)).
- Syft does not record Go symbols in SBOMs, so Grype keeps every Go advisory
  of a linked module; govulncheck on the saved extracts decides reachability.
- `CREATE TABLE IF NOT EXISTS` adds no column to an existing store: list a new
  column in `store.addedColumns` as well as in the schema.
- Use only the `glebarez/go-sqlite` driver, which Grype already links (one
  SQLite, no cgo). `modernc.org/sqlite` registers the same driver name, and importing both
  panics at start.
- go-containerregistry's filesystem cache writes straight to the final path,
  so an interrupted or concurrent download leaves a broken layer. vsec's
  `registry.LayerCache` downloads to a temporary file, checks the digest and
  renames it, one download per digest at a time.
- Syft walks a directory without looking at the context, its sources hold a
  lock for the whole walk that `Close` waits for, and `Close` is not safe
  while `CreateSBOM` runs. A cataloguing run cancelled by the context returns
  an empty SBOM without an error, which read as a host with 0 RPMs and no
  findings. Open sources as `engine.syftSource`, whose `createSBOM` returns
  at a cancel with its error and whose `close` waits for Syft to finish.
- Grype opens its SQLite database with `cache=shared`, so all matching
  workers query it one at a time, and more workers do not help.
  `engine.cachedReader` answers repeated queries from memory instead; its key
  is the query's arguments as JSON, and `TestCacheKeysCoverEveryField` fails
  when a Grype upgrade adds an argument the key would leave out. Grype reaches
  the reader's `GetDB` by a type assertion, so the wrapper must pass it on.
- Grype's `curator.Status()` hashes the whole 3.6 GB database on every call.
  Scans open it with `v6.NewReader` and `v6.ReadDescription` instead; only
  `update` runs the installer, which verifies the checksum once.
- The first Fedora sync reads a release's whole history: about 10 minutes for
  the four default releases ([docs/update.md](docs/update.md#the-first-fedora-sync)).
  Keep the store on a persistent disk in CI.
- Bodhi's `pushed_before` drops updates without `date_pushed` (11 of 36,509 in
  Fedora 43); do not use it to freeze a query.
- Syft drops requirements without a version (`requests`, `boto3>=1.30`) and
  reads no manifest without a lockfile; `internal/discover` finds and counts
  them so the report can flag them.
- Syft's go.mod cataloguer loads the module's packages with their tests, so it
  lists modules the go.mod does not require (18 of 70 in one repository).
  No build links them; `scan.goTestOnly` labels them not shipped.
- Syft drops npm development dependencies by default and marks none when it
  includes them. `engine.CatalogDir` includes them and runs the lockfile
  cataloguer again without them to tell which they are. Syft's yarn.lock parser
  reads the scan root's `package.json` for every yarn.lock, so a yarn.lock below
  the root gets no development labels.
- Test requirements files often repeat every runtime pin; deduplicate.
- Findings from NVD data (`nvd:language:*`) are less precise than advisory
  data; label them.
- Syft's `ExcludeBinaryPackagesWithFileOwnershipOverlap` re-hashes every file
  relationship for each package it drops: 40% of an 8-minute host scan.
  `engine.CatalogHost` turns it off, and the kernel module cataloguer too
  (10%), and `slimHost` drops the same duplicates (the package notes in
  every ELF file) with one map lookup each: 52 seconds.
- RPMs list files through usrmerge symlinks (`/lib/modules/…/vmlinuz`), and
  Syft reports the real path (`/usr/lib/modules/…`). Compare RPM file paths
  only after resolving their directories (`engine.realDirs`).
- Bodhi gives epoch 0 for some builds of packages that have an epoch
  (cups-2.4.20-1.fc46, epoch 1). When any stored build of the name has an
  epoch, the Fedora matcher treats 0 as unknown and compares version and
  release only (`fix.EpochUnknown`), as Grype's MissingEpochStrategyAuto does.
- RPM subpackages can have an epoch of their own (perl-IO none, perl 4). The
  Fedora matcher groups RPMs by SOURCERPM and takes the source epoch from a
  binary with the source's version (`fedora.sourceEpoch`), never a subpackage.
- Bodhi's pages shift while a sync reads them in parallel, so an update can be
  on no page read. A run records every update its pages list
  (`fedora_sync_seen`) and reads a query again when Bodhi counts more.
- Raise `fedora.attributionVersion` whenever `attribute` or its keep rule
  changes; `Migrate` then recomputes the stored updates from their raw JSON.
- Syft drops what its binary classifiers find in files an RPM owns, as
  Grype's CLI does, so nginx built into a product's own RPM had no findings.
  vsec reads RPMs whose vendor is not that of the os-release owner
  (`engine.identifyThirdParty`) into `third-party-rpms.json`
  ([inventory.md](docs/inventory.md#third-party-rpms)).
- Syft records a lockfile or package database it cannot read or parse as an
  unknown and returns no error, so its packages are silently missing.
  `engine.unreadFiles` turns those into errors (`manifestCatalogers`,
  `noPackageReasons`); `TestCatalogersClassified` fails when a Syft upgrade
  adds a cataloger.
- Grype's library defaults differ from its CLI: the CLI matches binaries and
  JDKs by CPE and drops kernel CVEs on kernel-header packages. vsec copies the
  CLI (`engine.matcherConfig`, `ignoreKernelHeaders`), and
  `TestMatcherConfigIsGrypeCLIDefault` reads the CLI source to catch drift.
  With CPEs on, the stock matcher gives a kernel image found as a file every
  Linux CVE in NVD (9,231 for one rescue kernel); `engine.matchable` leaves
  kernel images and modules out, as vsec does not match kernel images.
- govulncheck 1.10 names the module of a binary's package by the first
  matching prefix in a map, so for nested modules (`go.opentelemetry.io/otel`
  and `…/otel/sdk`) it names either at random. `govuln.Parse` gives each
  frame the longest module path from govulncheck's own module list.
- Syft, Grype and stereoscope log through their own loggers; `engine` points
  them at `slog.Default()` once in `init`: warnings at debug, the rest at trace.
- `git archive` applies `export-ignore` and `export-subst`, which leave files
  out of a `REPO@REF` export; the cache clone's `info/attributes`
  (`* -export-ignore -export-subst`) turns them off.
- `git status` shows no change to skip-worktree or assume-unchanged files, nor
  the files a sparse checkout leaves out: a tree is clean only when
  `gitrepo.Hidden` is 0 as well.
- Targets reach git as arguments: put `--` before addresses and paths, and
  refuse an address starting with `-` and a ref `git check-ref-format` rejects
  (`v*` would fetch every matching tag).
- Never delete a flock lock file another process may wait for: the waiter
  locks the deleted file while the next process locks a new one.
- A finding's key (`findings.Finding.Key`) includes its primary id, which
  changes when a GHSA gains a CVE id. `store.RecordFindings` treats a stored
  row of the same package version that shares any id as the same finding.
- The findings history keeps one location per inventory, that of the scan
  that last recorded it. A release's report names its parts from
  `release_inventories.name` (`store.ReleaseFindings`), never from the history
  or the manifest.
