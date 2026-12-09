# vsec scan and rescan

`vsec scan [TARGET...]` finds the vulnerabilities in its targets and prints
them in the report layout ([reports.md](reports.md)). With no argument it scans
the current directory. `vsec` without a command is the same command, with the
same targets and flags: `vsec shop@v1.4.2` is `vsec scan shop@v1.4.2`. A
target named like a command, such as a directory called `update`, then needs a
prefix: `vsec ./update`. Several targets are scanned one after another and reported
together; `--as product@version` saves them as one release
([Releases named with --as](#releases-named-with---as)). It works from the data
`vsec update` stored and refuses stale data ([data.md](data.md#freshness)).

```
vsec scan                                  # the current directory
vsec                                       # the same, without the command
vsec scan shop@v1.4.2                      # a release, from any directory
vsec scan v1.4.2                           # a release, inside a clone of shop
vsec scan ghcr.io/acme/shop:1.4.2          # one image from its registry
vsec scan . ghcr.io/acme/shop:1.4.2 --as shop@1.4.2
```

`vsec rescan` matches every saved inventory again against the newest data
and updates the findings history. A daily job runs
`vsec update && vsec rescan`.

## Targets

vsec decides what each TARGET is in this order, and the first match wins:

| Order | TARGET | Detected as | What is scanned | Saved |
|---|---|---|---|---|
| 1 | `dir:path`, `registry:ref`, `release:product@version`, `podman:name`, … | The kind the prefix names | As below | As below |
| 2 | An existing directory, or nothing | Directory | Lockfiles, installed Python packages, Go binaries, an RPM database, found by walking the directory | Only a clean repository, as a commit |
| 3 | An existing file | Image archive, SBOM, binary or lockfile, from its content | That one file | No |
| 4 | `product@version` of a product in the user config | Release | Every image of the release from the registry, and the lockfiles at the release commit | Yes |
| 5 | A tag of the git repository around the current directory | Release | The same | Yes |
| 6 | Anything else | Image reference | One image, fetched from its registry | Yes, by digest |

Prefixes are Syft's (`dir:`, `file:`, `registry:`, `podman:`, `docker:`,
`docker-archive:`, `oci-archive:`, `oci-dir:`) plus `sbom:` and `release:`.
A prefix is needed only when detection would guess wrong, such as a directory
named like a tag. A digest reference such as `alpine@sha256:…` is never a
release: a version has no colon. `product@version` with a product vsec has
no settings for is an error that names the missing `[products.<name>]`
section, not an image.

An image reference always goes to the registry. Grype's default first asks a
local Docker or Podman daemon, which is slower and may hold an image that was
never pushed. Use `podman:name` to scan an image in local Podman storage, or
`docker:name` for Docker: vsec exports it with `podman image save` (or
`docker image save`) to a temporary archive and scans that, so no Podman
socket or Docker API access is needed. Local images are never saved.

## Directory scans

- Syft walks the directory and reads every file its directory catalogers know:
  `*requirements*.txt`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `pdm.lock`,
  `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `go.mod`, `*.dist-info`
  directories, Go binaries, and `var/lib/rpm` when the directory is a root
  filesystem. `go.sum` is ignored, because it lists module versions
  that are not linked.
- Syft does not read `.gitignore`. Inside a git repository, vsec asks git
  for the ignored paths (`git ls-files --others --ignored --exclude-standard
  --directory`) and passes them to Syft as exclusions, so `node_modules`,
  virtual environments and build output are skipped without configuration.
- Before Syft runs, vsec lists the repository's files (`git ls-files
  --cached --others --exclude-standard`, or a walk outside git) and finds every
  dependency, lock and container file by name, also those Syft cannot read.
  The report's Scanned section lists each with its package count
  ([reports.md](reports.md#the-scanned-section)):
  - A manifest that a lockfile pins (`requirements_test.in` beside
    `requirements_test.txt`, the `package.json` files of an npm workspace,
    `go.sum`) is named on its lockfile's line.
  - Requirements without a pinned version (`requests`, `boto3>=1.30`) are
    flagged: Syft drops them, and pip chooses their version at install time.
  - A manifest without a lockfile (`package.json`, `pyproject.toml`,
    `setup.cfg`, `Cargo.toml`, `Gemfile`, `composer.json`, Gradle files) is
    flagged with the number of dependencies it declares; their versions are not
    checked.
- Containerfiles (`Containerfile`, `Dockerfile`, `Containerfile.base`,
  `api.dockerfile`) and compose files: vsec reads the `FROM` lines, with
  `ARG` defaults and build stages resolved, and the `image:` keys of services
  that are not built. Every base image is pulled from its registry, catalogued
  and matched, in parallel with the source, and saved by digest like any
  registry image ([What is saved](#what-is-saved)).
  - A name without a registry or tag (`FROM app-base`) is taken to be built by
    another Containerfile and skipped. A name with a tag but no registry
    (`FROM app-base:1`) is looked up on Docker Hub; if it is not there, the
    Scanned section says it was probably built locally.
  - A base image from a variable without a default (`FROM ${BASE_IMAGE}`) is
    reported, not guessed.
- Repositories nested in the directory are skipped: git worktrees such as
  `.claude/worktrees/x`, clones, and checked-out submodules. They hold other
  branches or other projects, git lists none of their files (so none of their
  ignored `node_modules` either), and `git archive` leaves submodules out of a
  release scan, so a directory scan of a commit saves the same inventory.
- When the target directory is itself ignored by git, such as `bin/` or
  `.venv/`, it is walked in full: pointing at it means it should be scanned.
- Outside git, vsec skips `.git`, `node_modules`, `.venv`, `venv`,
  `__pycache__` and `.tox`. A repository it finds there, such as a project in a
  folder of projects, is listed through git from its own top, so its
  `.gitignore` files and its nested repositories are handled as above.
- Syft, the search for dependency files and the vendored-file check read the
  same list of files, so they agree on what was scanned. git applies the
  `.gitignore` files of every directory.
- A directory scan reads the product settings in the repository's
  `.vsec.toml` ([config.md](config.md)) for the shipped labels and the
  vendored entries.

## Release scans

A release is named `product@version`, such as `shop@v1.4.2`. The version is a
tag, or a commit for a product that deploys without tagging. Inside a clone of
the product, the bare tag (`v1.4.2`) names the same release.

1. **The commit.** `product@version` is read from vsec's own mirror of the
   product's `remote` (user config), a bare repository in
   `~/.cache/vsec/git/<product>.git`. vsec fetches only that tag, without
   history (`git fetch --depth=1`), so the first release of a large repository
   downloads one tree. A tag the mirror already holds is not fetched again,
   because release tags do not move. A commit must be given in full to be
   fetched; the remote cannot resolve an abbreviation. A bare tag is resolved
   in the clone around the current directory, which vsec does not fetch:
   if the tag is missing, `git fetch --tags` first.
2. **The product settings** are read from `.vsec.toml` at that commit,
   merged with the user config ([config.md](config.md)). Old releases
   therefore use their own settings. A `.vsec.toml` that names another
   product than the one asked for is an error.
3. **The images.** Each template in the product's `images` setting is filled
   with the release's values ([config.md](config.md#image-templates)). A
   template with `{name}` is filled once for each line of the `image_names`
   file at the release commit. Each reference resolves to a digest with one
   request to the registry. The digest is what is recorded, because a tag can
   be pushed again.
4. Images whose digest is already in the archive are not fetched again. The
   others are fetched and catalogued, 4 at a time.
5. The source inventory is taken from `git archive` of the commit, unless the
   archive already holds that commit from an earlier scan.
6. All inventories are matched, the findings history is updated, and the
   release is printed in the report layout.

An image that no longer exists in the registry is reported as missing; the
release is saved with the images that remain.

A product without images (a library, a command-line tool) leaves out
`images`; its release is its source alone.

## Releases named with --as

`--as product@version` saves the targets of one scan as a release, for parts
that no `images` setting describes: images from several repositories, a
version that is not a git tag, a binary built in CI, SBOMs from another tool.

```
vsec scan . ghcr.io/acme/shop:1.4.2 ghcr.io/acme/worker:1.4.2 --as shop@1.4.2
vsec scan dist/shop_linux_amd64 --as shop@1.4.2
vsec scan sbom:web.cdx.json sbom:worker.cdx.json --as shop@1.4.2
```

| Target | Saved as | Reported under |
|---|---|---|
| A directory | The release's source, at its commit. It must be the top of a clone with nothing to commit; at most one directory | `source` |
| A registry image | An image inventory, by digest | The image name |
| A file, local image (`podman:`, `docker:`, `oci-archive:`, `docker-archive:`) or SBOM | An artifact inventory, by the SHA-256 of the file, or the image id of a `podman:` or `docker:` image | The file's or image's name |

- A release target cannot be part of another release, and an `oci-dir:` or
  `containerd:` image cannot be saved: save it to an archive, or push it and
  give its registry reference.
- The product needs no settings. A `[products.<name>]` section or the clone's
  `.vsec.toml` adds `not_shipped`, `vendored` and `[priority]` as for any
  release; `images` is not read.
- Running the same command again changes nothing. A release saved already with
  other parts, or saved from its tag, is refused: give `--as` another version.
- An SBOM from another tool lacks vsec's Go binary extracts, so govulncheck
  cannot tell whether vulnerable Go code is reachable in it, and an image from
  a registry gives better results than its SBOM.

Without `--as`, several targets are scanned one after another and reported
together; each is saved or not as when it is scanned alone.

## Images from a registry

- **Credentials.** vsec reads the logins Podman and Docker already store,
  through go-containerregistry's default keychain: `$REGISTRY_AUTH_FILE`,
  `$XDG_RUNTIME_DIR/containers/auth.json` (where `podman login` writes),
  `~/.config/containers/auth.json`, and `$DOCKER_CONFIG` or
  `~/.docker/config.json`. Run `podman login <registry>` once; in CI, use a
  robot account that can only pull. vsec never stores credentials, and
  only reads from registries.
- **No daemon.** The image manifest and layers are downloaded over HTTPS
  directly. Nothing is written to local Podman or Docker storage.
- **Layer cache.** Every release image shares the same Fedora base layers, so
  layers are cached in `~/.cache/vsec/layers`, keyed by digest
  (go-containerregistry's `pkg/v1/cache`). The cached image is handed to
  stereoscope with `image.New`, so Syft reads layers from the cache. A layer
  that two images need at the same time is downloaded once. Layers unused for
  14 days are removed at the end of a scan.
- **Parallel.** 4 images are fetched and catalogued at a time. Stereoscope
  reads the layers of one image one after another.
- **Platform.** From a multi-platform image index, vsec takes linux/amd64.
- **Fetched once.** After an image's inventory is saved, rescans read the
  inventory and never contact the registry again. A reference that already
  names a stored digest (`@sha256:…`) needs no network at all.

When the registry refuses access, the image's line fails with a fix, and the
other images continue:

```
  ✗ gateway              401 unauthorized at registry.example.com             0.3s
      Fix: run podman login registry.example.com
```

## What is saved

Only scans of a fixed state are saved, so the history never mixes in work that
was not committed or pushed:

| Scan | Saved as |
|---|---|
| Release | The release, its image inventories and its source inventory |
| Targets named with `--as` | The release and an inventory of each target ([Releases named with --as](#releases-named-with---as)) |
| The top directory of a git repository with nothing to commit (`git status` empty) and a known product | A source inventory of the product's commit |
| An image from a registry | An image inventory, by digest |
| Anything else, without `--as`: changed files, a subdirectory, a local image, an archive, an SBOM, a single file | Nothing; the findings are printed only |

The report header says which applies, for example
`commit aaa2dfb · saved` or `3 changed files · not saved`.

When a scan meets a Fedora release that has no data yet, it prints
`! Fedora 43: no data` with `Fix: run vsec update, then vsec rescan`;
`update` then syncs that release too ([update.md](update.md#sources)).

## Display

The same live checklist as `update` ([update.md](update.md#display-on-a-terminal)).
A release scan shows one line per image and one for the source; the release
line finishes last, with how many images were already stored:

```
  ✓ worker               fedora 44 · 6 Go binaries · 3f9a0c1b2d4e               14s
  ⠹ gateway              ━━━━━━━━━──────  58%  112/193 MB · 18.0/s · ETA 4s
  ⠼ static               cataloguing
  ✓ Source               38 lockfiles · 1,903 packages · 3 Go modules           9s
  ⠸ Release v1.4.2       ━━━━━━━━━━━━━───  16/20 images
```

Then the warnings (`!`), and the findings: a table on a terminal, TSV on
stdout otherwise ([ci.md](ci.md)). A directory scan needs only one spinner
line while Syft walks, then the report.

## rescan

`vsec rescan` matches every saved inventory against the newest snapshot, in
parallel, and updates the findings history
([matching.md](matching.md#findings-history)). It reads only the archive and the
local data: no registry, no git, no network. When no data source changed since
the last rescan, it says so and stops.

```
  ✓ product-a            41 releases · 506 images · +3 findings · 1 gone       18s
  ⠹ product-b            ━━━━━━━──────  44%  9/20 releases · ETA 6s
  ✓ Images               12 images · no change                                  2s
  ✓ Rescanned 61 releases and 12 images in 21s · snapshot 2026-12-08 12:40 UTC
```

Because inventories never change, a finding appears or goes away in a rescan
only when the data changed: a new advisory, or an advisory that was corrected
or withdrawn.
