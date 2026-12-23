# vsec scan and rescan

`vsec scan [TARGET...]` finds the vulnerabilities in its targets and prints
them in the report layout ([reports.md](reports.md)). With no argument it scans
the current directory. `vsec` without a command is the same command, with the
same targets and flags. A target named like a command, such as a directory
called `update`, then needs a path prefix: `vsec ./update`. Several targets
are scanned one after another and reported together; `--as product@version`
saves them as one release ([Releases](#releases)). It matches against the
newest data, which it first updates as `vsec update` does when the last update
was more than 4 hours ago ([update.md](update.md#updates-before-a-scan)), and
refuses data it could not update ([data.md](data.md#freshness)).

```
vsec                                                   # the current directory
vsec github.com/acme/shop@v1.4.2                       # the repository at a tag
vsec registry.example.com/shop/web:v1.4.2              # one image
vsec 'registry.example.com/shop/*:v1.4.2'              # every image with the tag
vsec github.com/acme/shop@v1.4.2 'registry.example.com/shop/*:v1.4.2' --as shop@v1.4.2
vsec /                                                 # the running system
```

`vsec rescan` matches every saved inventory again against the newest data
and updates the findings history. A daily job runs
`vsec update && vsec rescan`.

## Targets

vsec decides what each TARGET is by these rules, in order, from what was typed
alone: it reads no config and asks neither git nor a registry, so a target
means the same in every directory and on every machine.

| Rule | TARGET | It is | Saved |
|---|---|---|---|
| 1 | Nothing, or `.` | The current directory | As a directory |
| 2 | `podman:NAME`, `docker:NAME`, `oci-dir:PATH` | A local image | No |
| 3 | A path that exists | A directory, or a file read by its content: SBOM, image archive, binary or lockfile. `/` is the running system ([The host](#the-host)) | A clean clone's top, as its commit; nothing else |
| 4 | `REPO@REF`, where REF has no colon | A git repository at a tag, branch or full commit ([Repositories at a ref](#repositories-at-a-ref)) | As the commit |
| 5 | A reference with `*` in its repository and a tag | Every image whose repository matches and that has the tag ([Image patterns](#image-patterns)) | Each by digest |
| 6 | An image reference | One image, from its registry | By digest |
| 7 | Anything else | An error that lists rules 1 to 6 | |

- `/`, however it is written (`/usr/..`, or `vsec` alone in `/`), is the
  running system; a directory below it, such as `/usr`, is a directory. A
  directory scan of `/` would read the whole disk as if it were a repository,
  with the clones of every user.
- A file is read by its content. An image archive is a tarball with an OCI
  layout or with the `manifest.json` of `docker image save`, a list of images
  each with its config; a tarball with another `manifest.json`, such as a web
  bundle, is scanned as one file. A pipe or any other file that is not a
  regular file, such as `<(syft …)`, is refused: vsec reads the start of a
  file to tell its kind and then reads it again to scan it. Save it to a file
  first.
- A path wins over everything after it: a directory named `v1.0` is a
  directory. A path that starts with `/`, `.` or `~` and does not exist is
  an error, never an image. So is a path whose first part exists, such as
  `dist/app` when the build made `dist` but not `dist/app`: otherwise it would
  be looked up on Docker Hub, where anyone can publish `dist/app`. An image of
  that name needs its registry: `docker.io/dist/app`.
- A digest always has a colon (`alpine@sha256:…`), so rule 4 never takes an
  image. REPO must name its host: `shop@v1.4.2` is refused with
  `name the repository with its host, such as github.com/<org>/shop@v1.4.2`.
  A path at a ref (`~/workspace/shop@v1.4.2`) is refused too, because vsec
  never reads a clone. So is a port without a URL
  (`git.example.com:2222/acme/shop@v1.4.2`), because git reads `2222` as part
  of the path: write `ssh://git@git.example.com:2222/acme/shop@v1.4.2`.
- A repository on `github.com`, `gitlab.com` or `bitbucket.org` without
  `@REF`, such as `github.com/acme/shop`, is refused with the advice to add
  one. Those hosts serve no images, so it would otherwise end in a registry
  error.
- A bare word such as `v1.4.2` is rule 7, with the list of forms: earlier
  versions read it as a tag of the clone around the current directory.
- The prefixes `dir:`, `file:`, `sbom:`, `registry:`, `release:`,
  `docker-archive:`, `oci-archive:`, `containerd:` and `singularity:` were
  needed while the kind was guessed. vsec refuses them now and says that the
  path or reference is enough.
- A prefix followed by a port is a registry host of that name:
  `registry:5000/app:v1` and `docker:5000/app:v1` are images on the hosts
  `registry` and `docker`, the names compose and GitLab CI give a registry
  service.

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
  registry image ([What is saved](#what-is-saved)). A scan of `REPO@REF` does
  not read them, except as the side of a `vsec diff` with a directory
  ([diff.md](diff.md#both-sides-read-the-same-way)).
  - A name without a registry or tag (`FROM app-base`) is taken to be built by
    another Containerfile and skipped. A name with a tag but no registry
    (`FROM app-base:1`) is looked up on Docker Hub; if it is not there, the
    Scanned section says it was probably built locally.
  - A base image from a variable without a default (`FROM ${BASE_IMAGE}`) is
    reported, not guessed.
- Repositories nested in the directory are skipped: git worktrees such as
  `.claude/worktrees/x`, clones, and checked-out submodules. They hold other
  branches or other projects, and git lists none of their files (so none of
  their ignored `node_modules` either). A scan of `REPO@REF` leaves the
  packages in submodules out too, so a directory scan of a commit saves the
  same inventory. The go command does read a checked-out submodule that a Go
  module needs ([Submodules](#submodules)). A clone with a submodule at another
  commit than recorded, or with changes in one, is not clean and is not saved,
  also when `.gitmodules` tells `git status` to ignore it.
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

## Repositories at a ref

`REPO@REF` scans a repository's lockfiles, requirements and Go modules at a
tag, a branch or a commit, without a local clone:

```
vsec github.com/acme/shop@v1.4.2          # a tag
vsec github.com/acme/shop@main            # a branch, at its commit now
vsec github.com/acme/shop@aaa2dfb5c0ffee…  # a commit, in full
vsec git@github.com:acme/shop.git@v1.4.2  # SSH, written out
vsec https://github.com/acme/shop@v1.4.2  # HTTPS, for a public repository
```

1. **The address.** `github.com/acme/shop` is fetched over SSH, as
   `git@github.com:acme/shop.git`, because a private repository refuses HTTPS
   without a login and git must not ask for one. An SSH address or a URL is
   fetched as written.
2. **vsec's own clone.** Each repository has one bare, shallow clone in
   `~/.cache/vsec/git/<host>/<path>.git`, such as
   `~/.cache/vsec/git/github.com/acme/shop.git`. vsec never reads, fetches into
   or changes other clones of it.
3. **The ref.** A tag is looked up before a branch of the same name. Only its
   commit is fetched, without history (`git fetch --depth=1`), so the first
   scan of a large repository downloads one tree. A tag or commit the clone
   holds is not fetched again, because neither moves; a branch is fetched on
   every scan. A commit must be given in full: a remote cannot resolve an
   abbreviation. REF must be a valid git ref name (`git check-ref-format`),
   so `v*` is refused rather than fetched as a pattern, and an address that
   starts with `-` is refused, so git never reads a target as an option.
4. **The settings** are the `.vsec.toml` at that commit, on top of the user
   config section whose `remote` is this repository
   ([config.md](config.md)). The product is the name `.vsec.toml` gives, or
   the user config's section name, or else the repository's last part
   (`shop`).
5. **The files.** Each scan exports the commit with `git archive` into a
   temporary directory of its own, catalogues it as a directory scan does,
   and deletes it. The clone's `info/attributes` turns off `export-ignore` and
   `export-subst`, which a `.gitattributes` may set for release tarballs, so
   the export holds every file as committed, as a clean clone does. The source
   inventory is saved as the product's commit, so a later scan of the same
   commit reads nothing. `git archive` leaves submodules out; vsec adds those a
   Go module needs ([Submodules](#submodules)).

The scan is saved as the commit, not as a release: only `--as` makes a
release. A branch is saved as the commit it pointed to when it was scanned,
and the header says `branch main · commit aaa2dfb · SBOM taken now and saved`:
the commit is its key.

**Several vsec processes** share a clone, as gdiff's processes share theirs: a
fetch locks it (`<clone>.lock`) for its few seconds, and reading `.vsec.toml`
and exporting the commit take the lock shared for theirs, so scans read in
parallel and a fetch waits only for those reads, never for a whole scan.
**Clones that no scan used for 14 days** are deleted at the start of the next
scan that fetches a repository, and so are the per-product mirrors of earlier
versions (`~/.cache/vsec/git/<product>.git`). Their lock files stay, because
another process may be waiting for one.

### Submodules

A Go module does not load without the submodules it is built from, so the
export of a commit, also as side A of `vsec diff --base`, holds them at the
commits it records. Only the go command reads their files. The packages a
submodule lists for itself, in a `requirements.txt` for example, stay out of
the inventory, as in a directory scan: a submodule is another project, with
releases of its own.

**Which ones.** A repository can have many large submodules, so vsec fetches
only those a Go module reads:

- the directory a `replace` line of its `go.mod` points to, or a directory
  above it. A replacement no build reads is left out: one of a module that
  `go.mod` does not require (Go 1.17 and later list every module a build
  needs), and any beside a `vendor/modules.txt`;
- its `vendor` directory, when that is a submodule;
- a package of the module itself that its code, tests aside, imports from a
  submodule without a `go.mod`, such as generated code;
- what such a submodule needs from submodules of its own.

`go.work` does not count, because Syft and govulncheck check each module
without it. vsec does not see other needs, such as the C headers cgo includes.
A module that lacks them does not load, so the scan fails and names the
submodules left out.

**From where.** The address is the one `.gitmodules` gives at that commit. A
relative one (`../lib.git`) starts from the repository's own address, for
`--base` from the clone's `origin`. The submodule is fetched into the cache
clone of its own repository, with the same locks and the same 14 days as any
other. For `--base`, vsec first fetches from the submodule the clone has
checked out, which needs no login, and never changes it.

**What is refused.** Whoever wrote the commit wrote `.gitmodules`, so vsec
accepts only `https`, `http`, `ssh` and `git` URLs and SSH addresses
(`git@host:path`). It refuses local paths, `file://`, remote helpers such as
`ext::`, which run commands, and characters a shell reads specially, and
drops a login in the address. git is held to the same transports
(`GIT_ALLOW_PROTOCOL`), also after a redirect or an `insteadOf`. Files are
extracted so that none is written outside the export, also through a symlink.

**A submodule that is needed and cannot be fetched fails the scan**, and
nothing is saved:

```
  ✗ Source               go.mod needs the git submodule third_party/lib, which vsec cannot fetch: https://git.example.com/acme/lib.git has no commit 1111111111111111111111111111111111111111   0.4s
      Fix: push the commit to the submodule's repository
```

## Image patterns

A reference with one `*` in its repository finds every image of a registry
whose repository matches and that has the tag:

```
vsec 'registry.example.com/project/*-production:v1.4.2'
```

vsec lists the registry's repositories (its catalog, `GET /v2/_catalog`),
keeps those the pattern matches (`project/web-production`,
`project/api-production`, …) and asks each for the tag with one `HEAD`
request, 4 at a time. The images that have the tag are scanned and reported
under what `*` stood for (`web`, `api`); each is saved by digest. An image
built from every commit but never tagged with a release (documentation, a
staging build) is left out by a release tag and found by a commit tag.

- `*` stands for one or more parts of a repository name, never for the
  registry or the tag, and appears once.
- The tag is required: `registry.example.com/project/*` is refused, because a
  forgotten tag would read whatever `latest` is, and `--as` would save it as
  the release. A digest names one image, so a pattern takes none.
- Quote the pattern: bash passes it on as written when no file matches, but
  zsh stops with `no matches found`.
- Registries that do not list their repositories, such as Docker Hub and
  GitHub's (`ghcr.io`), fail with that reason: name each image instead.

## Releases

A release is what one command scanned, saved together under a name with
`--as product@version`. It is the only way a release is made, and only a
release has a `vsec report`.

```
vsec github.com/acme/shop@v1.4.2 'registry.example.com/shop/*:v1.4.2' --as shop@v1.4.2
vsec . 'registry.example.com/shop/*:v1.4.2' --as shop@v1.4.2    # in CI, in the checkout of v1.4.2
vsec 'registry.example.com/shop/*:v1.4.2' --as shop@v1.4.2      # the images alone
vsec dist/shop_linux_amd64 --as shop@1.4.2                      # a binary built in CI
```

Before anything large is read, vsec fetches the ref, finds the images of each
pattern and prints what the release will hold:

```
  ✓ Repository           tag v1.4.2 at aaa2dfb · git@github.com:acme/shop.git     0.0s
  ✓ Images               12 images found in registry.example.com by tag v1.4.2      0.9s
  ✓ Plan shop@v1.4.2     github.com/acme/shop at aaa2dfb · 12 images                0.0s
```

| Target | Saved as | Reported under |
|---|---|---|
| A directory | The release's source, at its commit. It must be the top of a clone with nothing to commit | `source` |
| `REPO@REF` | The release's source, at the fetched commit | `source` |
| A registry image | An image inventory, by digest | The image name |
| An image pattern | An image inventory for each image found, by digest | What `*` stood for |
| A file, image archive, local image (`podman:`, `docker:`) or SBOM | An artifact inventory, by the SHA-256 of the file, or the image id of a `podman:` or `docker:` image | The file's or image's name |

- A release has at most one source: a directory or `REPO@REF`.
- Parts with the same name, such as `reg/a/web:v1` and `reg/b/web:v1`, are
  reported under names of their own: `web` and `web (2)`.
- An image that cannot be read fails the release, so a saved release always
  holds every part named.
- An `oci-dir:` image cannot be saved: save it to an archive, or push it and
  give its registry reference.
- The product needs no settings. A `[products.<name>]` section or the
  source's `.vsec.toml` adds `not_shipped`, `vendored` and `[priority]`.
- A saved release never changes. Running the same command again matches it
  again; a release saved at another commit, or with other parts, is refused
  before anything is read: give `--as` another version. vsec compares the
  commit, the number of files and each image's digest, which takes one
  manifest request per image and none for a digest the archive holds; a file
  whose content changed is refused once it was hashed.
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

## The host

`vsec /` scans the running system: the software installed on it, not the
lockfiles of the projects on its disk.

```
  ✓ Host cm             fedora 45 · 3,126 RPMs · 88 Go binaries, 25 not from an RPM   52s
  ✓ Matching            1,731 findings                                               22s
  ! 24 findings labelled not used: installed, not running: kernel 7.3.6-300.fc45.x86_64 runs
  ! 57 findings labelled not used: /usr/lib/node_modules.rpmmoved was left behind by an RPM upgrade
  ! not checked: ~/.local/bin is on $PATH and holds 6 files; scan it with vsec ~/.local/bin
  …
→ sudo dnf upgrade --refresh fixes 296 open findings in 69 packages, then reboot into the new kernel
```

- **What it reads.** Syft's catalogers for images, run on `/`: the RPM
  database, Python and npm packages installed outside RPMs, and Go and other
  binaries. A lockfile under `/usr/share/doc` is not installed software.
- **What it skips.** Home directories (`/home`, `/root`), container image
  storage, Flatpak, the disks of virtual machines (`/var/lib/libvirt`,
  `/var/lib/incus`), caches, logs, `/tmp`, `/mnt`, `/media`, and every
  network or FUSE mount listed in `/proc/self/mountinfo`. Syft itself skips
  `/proc`, `/sys`, `/dev` and tmpfs mounts. Skipping home directories gives
  every user the same result; a warning names each directory on `$PATH` in a
  home directory with the command to scan it, and counts Flatpak apps.
- **One package per thing installed.** A package that another cataloger
  finds in a file an RPM owns is dropped: Fedora's package notes in every
  ELF file name the RPM again, and a binary classifier recognises the
  python3 an RPM installed. RPM file lists are compared with their directory
  symlinks resolved (`/lib` → `/usr/lib`), then dropped, because no matcher
  reads them.
- **Go binaries** are checked by govulncheck where they are, several at a
  time; the warning on the Host line counts those no RPM owns, which `dnf`
  does not update.
- **Not used.** Findings in packages that are on disk but that nothing uses
  are labelled "not used" and not counted as open: kernels that are
  installed but do not run, a directory an RPM upgrade moved aside, and the
  site-packages of a Python version the host no longer has
  ([matching.md](matching.md#labels)).
- **Warnings** also name a kernel image no RPM owns (an old rescue image),
  a newer kernel that needs a reboot, and a toolbox or distrobox container,
  where `/` is the container's file system and the host's is at `/run/host`.
- **Hint.** On Fedora, RHEL and their rebuilds, the last line says how many
  open findings `dnf upgrade` fixes.
- **Not saved.** A host changes with every upgrade, so its findings are
  printed only ([roadmap.md](roadmap.md)).
- It runs as the user: everyone can read the RPM database. Directories the
  user cannot read are skipped.

Measured on a Fedora 45 workstation (3,126 RPMs, 418,000 files outside home
directories): 76 seconds and 2.4 GB of memory. With Syft's default settings
the same scan took 8 minutes; see the Gotchas in AGENTS.md.

## What is saved

Only scans of a fixed state are saved, so the history never mixes in work that
was not committed or pushed:

| Scan | Saved as |
|---|---|
| Targets named with `--as` | The release and an inventory of each target ([Releases](#releases)) |
| The top directory of a git repository with nothing to commit (`git status` empty, and no file hidden from it as assume-unchanged, skip-worktree or outside a sparse checkout) | A source inventory of the product's commit; the product is named as for `REPO@REF` |
| `REPO@REF` | A source inventory of the fetched commit |
| An image from a registry, or each image of a pattern | An image inventory, by digest |
| The host (`vsec /`) | Nothing; a host changes with every upgrade |
| Anything else, without `--as`: changed files, a subdirectory, a local image, an archive, an SBOM, a single file | Nothing; the findings are printed only |

Only SBOMs are saved, never findings: every scan matches its SBOMs against
the newest data again, so its findings are always worked out from the newest
data. Each SBOM is saved under a key that fixes its contents: the image
digest, the commit, or a file's SHA-256 (`image:sha256:…`,
`source:shop@<commit>`, `artifact:sha256:…`), in
`~/.local/share/vsec/archive/` ([inventory.md](inventory.md#archive-layout)).

Every place a scan reads says where its SBOM came from, in the task line, in
the Scanned section of the table and the HTML page, and in logfmt:

| Text | logfmt | Meaning |
|---|---|---|
| `SBOM from the archive, saved 2026-12-09` | `sbom=archive` | Saved by an earlier scan under the same key, and read from the archive: the image or files are not read again, except once for an image with third-party RPMs saved before vsec read inside them ([inventory.md](inventory.md#third-party-rpms)) |
| `SBOM taken now and saved` | `sbom=new` | Read by this scan and saved under its key |
| `SBOM taken now, not saved` | `sbom=unsaved` | Read by this scan; nothing keys its contents |
| `SBOM read from the file, not saved` | `sbom=file` | An SBOM given as the target |

The header sums them up and says when and against which data the findings
were matched, for example
`shop · branch main · commit aaa2dfb · SBOM from the archive, saved 2026-12-09 · matched 2026-12-10 14:35 UTC against the data of 2026-12-10 13:31 UTC`
or `… · 3 changed files · SBOM taken now, not saved · …`. Below the places,
the Scanned section names the archive directory, and the HTML page shows the
directory and key of each place's SBOM on hover. An image keeps the name the
current scan gives it, not that of the scan that saved its SBOM. `vsec
rescan` matches it under the name of the scan that last recorded its
findings, and `vsec report` names it as its release does
([reports.md](reports.md#vsec-report)).

When a scan meets a Fedora release that has no data yet, it prints
`! Fedora 43: no data` with `Fix: run vsec update, then vsec rescan`;
`update` then syncs that release too ([update.md](update.md#sources)).

## Display

The same live checklist as `update` ([update.md](update.md#display-on-a-terminal)).
A release first prints its plan ([Releases](#releases)), then one line per
image and one for the source; the release line finishes last:

```
  ✓ Plan shop@v1.4.2     github.com/acme/shop at aaa2dfb · 20 images              0.0s
  ✓ worker               SBOM taken now and saved · fedora 44 · 6 Go binaries · 3f9a0c1b2d4e  14s
  ✓ web                  SBOM from the archive, saved 2026-12-09 · 8f4c2eab6bd4         0.1s
  ⠹ gateway              ━━━━━━━━━──────  58%  112/193 MB · 18.0/s · ETA 4s
  ⠼ static               cataloguing
  ✓ Source               SBOM taken now and saved · 38 lockfiles · 1,903 packages · 3 Go modules  9s
  ⠸ Release shop@v1.4.2  ━━━━━━━━━━━━━───  16/20 images
```

Then the warnings (`!`), and the findings: a table on a terminal, TSV on
stdout otherwise ([ci.md](ci.md)). A directory scan needs only one spinner
line while Syft walks, then the report.

On a terminal, after `vsec` in a clone with an `origin`, a line starting with
`→` says that the working copy was scanned and gives the command for a
release at the clone's highest release tag by version:
`vsec github.com/acme/shop@v1.2.0 'REGISTRY/PATH/*:v1.2.0' --as shop@v1.2.0`.
CI gets no hint: its command is already chosen.

Ctrl-C stops a scan at once, also while Syft walks the files: the line of each
unfinished task and the result line end with `■` cancelled, and the command
exits 1. Nothing is saved. A second Ctrl-C ends the process even if a step
has not stopped yet.

## rescan

`vsec rescan` matches every saved inventory against the newest snapshot, in
parallel, and updates the findings history
([matching.md](matching.md#findings-history)). It reads only the archive and the
local data: no registry, no git, no network. When no data source changed since
the last rescan and vsec is the same version, it says so and stops; a new
vsec version matches every inventory again, because an upgrade may change
what matching finds.

```
  ✓ product-a            41 releases · 506 images · +3 findings · 1 gone       18s
  ⠹ product-b            ━━━━━━━──────  44%  9/20 releases · ETA 6s
  ✓ Images               12 images · no change                                  2s
  ✓ Rescanned 61 releases and 12 images in 21s · snapshot 2026-12-08 12:40 UTC
```

Because inventories never change, a finding appears or goes away in a rescan
only when the data changed: a new advisory, or an advisory that was corrected
or withdrawn.

- Rescan first lists in the store each inventory of the archive the store
  lacks, as a scan stopped between saving an inventory and listing it leaves
  one, so every saved inventory is matched.
- An inventory another `vsec` matched with newer data while the rescan ran,
  as when a long rescan overlaps `update` and a scan, keeps that newer
  history: the rescan records nothing for it and counts it as unchanged. A
  scan does the same, and still prints its own findings.
- An inventory that cannot be matched completely, such as a Go binary
  govulncheck fails on, fails the rescan (exit 1) and nothing is recorded for
  it, so the next rescan tries it again.
