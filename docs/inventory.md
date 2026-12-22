# Inventories

An inventory is the list of what one thing ships, taken once and never changed.
`scan` saves an inventory only for a fixed state ([scan.md](scan.md#what-is-saved)).
There are two kinds, and a release is a set of them:

| Kind | Taken by | Input | Stored |
|---|---|---|---|
| Image | A scan of an image reference or pattern, or a directory scan's base images | One image from the registry, by digest | One Syft SBOM, one govulncheck extract per Go binary |
| Source | A scan of `REPO@REF`, or a directory scan of a clean repository | The repository at one commit | One Syft SBOM of the lockfiles, govulncheck source results, the checked vendored entries |
| Release | `--as product@version` | The targets of one command | The version, its commit, and the digest of every image it ships |
| Base (later) | Daily | The product's base images | Image inventories; shows what the next release would ship |

Packages are grouped by ecosystem: `rpm`, `python`, `npm`, `go`, `go-stdlib`,
`rust`, `ruby`, `php`, `java`, `dotnet`, `dart`, `swift`, `elixir`, `actions`
(GitHub Actions a workflow uses) and `binary`. Other Syft package types keep
Syft's name, such as `terraform`.

Because inventories never change, a rescan only needs new vulnerability data.
It needs no registry access, and it still works after the registry has deleted
old images.

## What each side sees

| Ecosystem | Only the lockfile side sees | Only the image side sees |
|---|---|---|
| Fedora RPM | Nothing: there is no OS lockfile | Every OS package (`rpmdb.sqlite`) |
| Python | Test and dev packages; fixes merged but not released | What the venv really contains |
| Go | Fixes merged but not released | The standard library version; downloaded binaries with no `go.mod` in the repository |
| npm | Packages compiled into minified bundles | `node_modules` of Node services |
| Vendored files | Everything, through the vendored entries | Nothing usable: no package metadata |

How `REPO@REF` becomes a commit, and an image pattern a list of image digests,
is in [scan.md](scan.md#repositories-at-a-ref) and
[scan.md](scan.md#image-patterns).

## Image inventory

- Syft catalogues the image from the registry by digest, as a library, reading
  layers through vsec's layer cache ([scan.md](scan.md#images-from-a-registry)).
  The SBOM is stored in Syft's own JSON format, which keeps everything Grype needs;
  CycloneDX is exported from it on demand.
- The Fedora release comes from the image's `/etc/os-release`.
- Every Go binary the SBOM lists is copied out of the image and reduced with
  govulncheck's extract mode, which keeps the symbol information needed for
  later analysis in a small file. The binary itself is not stored.
- Language packages whose files belong to an RPM are kept in the SBOM and
  marked with the RPM, so the matcher can let Fedora's data decide them (see
  [matching.md](matching.md#filters)).
- The CVE ids that each RPM's changelog names are saved in
  `rpm-changelog-cves.json` (`{}` when there are none), read from the RPM
  database Syft read (SQLite, Fedora's format since Fedora 33), because
  Fedora names some patches only there and Syft does not read changelogs.
  vsec 0.4 and older saved them in `rpm-changelogs.json`, for the RPMs that
  own language packages only; a scan of such an image by its reference adds
  the new file once ([matching.md](matching.md#fedora-vulnerabilities-with-no-fix-yet)).
- RPMs the distribution did not build are saved in `third-party-rpms.json`,
  with the software vsec found inside them; see
  [Third-party RPMs](#third-party-rpms).

### Third-party RPMs

An RPM a product builds itself from upstream sources, or one from another
vendor's repository, is named by no distribution's data, so nothing matches
it: Fedora's data knows only Fedora's builds. Syft does see the software
inside such an RPM, for example nginx in `/usr/bin/nginx`, but drops what
its binary classifiers find in files an RPM owns, because a distribution's
RPM keeps its version while it backports fixes. Grype's CLI does the same,
so neither reports a vulnerability in an nginx that a product builds from
nginx.org.

vsec reads those RPMs itself:

- An RPM is third-party when its vendor differs from the vendor of the RPM
  that owns `/etc/os-release` (Fedora Project on Fedora), or, without one,
  the vendor most RPMs share. An RPM without a vendor, as `rpmbuild` leaves
  it, is third-party.
- Syft's binary classifiers run again on the files those RPMs own, and
  only on those, together with vsec's own: the modules an nginx binary was
  built with, from the configure arguments it keeps for `nginx -V`
  (`--add-dynamic-module=…/njs-1.0.2/nginx` is njs 1.0.2), and LuaJIT,
  whose 2.1 builds are named by the time of their last commit
  (`LuaJIT 2.1.1792727891`). OpenResty's fork of LuaJIT, which has the
  `thread.exdata` API, is luajit2 `2.1-20261023`, as its releases and NVD
  name it.
- The software found gets the CPEs NVD's data names it by, such as
  `cpe:2.3:a:f5:nginx` and `cpe:2.3:a:f5:njs`; a module NVD has no CPE for
  yet is looked up by its name under any vendor, so a record added later
  matches.

`third-party-rpms.json` holds the distribution's vendor, each such RPM and
what was found inside it, with the paths and the classifier. Every image
inventory has the file, with an empty list when all RPMs are the
distribution's. An image saved before vsec read third-party RPMs gets it
once, the next time a scan reads the image from its registry: from the SBOM
alone when it lists no third-party RPM, otherwise from the image's layers,
mostly from the layer cache. The archive adds the file and then rewrites the
manifest, each through a temporary file and a rename, so a reader sees the
old manifest or a whole new one. Until then, and for an image the registry
no longer has, the scan, `vsec rescan` and `vsec explain` warn that the RPM
was not read inside. An SBOM given as a target lists an RPM's files but not
what is inside them, so its third-party RPMs are never read inside.

## Source inventory

- A scan of `REPO@REF` exports the commit with `git archive` into a temporary
  directory of its own; a directory scan of a clean repository reads the
  working tree, which is the same commit.
- Syft catalogues the lockfiles in it ([scan.md](scan.md#directory-scans)).
  `go.sum` is ignored. A directory scan also lists the files Syft cannot read,
  such as unpinned requirements and manifests without a lockfile, and scans the
  base images of its Containerfiles.
- Each package gets a shipped label. Not shipped:
  - packages of lockfiles matching `not_shipped`
    ([config.md](config.md#product-settings));
  - Go modules that Syft lists under a `go.mod` which does not require them.
    Syft reads the module's packages with their tests, which brings in modules
    no build links, such as the test dependencies of dependencies;
  - npm development dependencies: packages a lockfile needs only for its
    `devDependencies`, such as `"dev": true` in `package-lock.json`. A package
    that a runtime dependency also needs stays shipped. They are catalogued so
    that every lockfile with a vulnerable package is named, as Dependabot names
    it, without counting build and test tools as open findings.

  The manifest records both (`test_only`), so a rescan labels them the same
  way. Syft marks no package as a development dependency, so vsec runs its
  lockfile cataloguer a second time without them and compares. For a
  `yarn.lock` below the root of the scan, Syft reads the root's `package.json`
  instead of the one beside the lockfile, so all its packages count as
  shipped.
- Later: for frontend projects whose bundles are built in the image, the webpack
  stats file lists the modules that went into the bundle. Packages in it are marked
  shipped even if the lockfile marks them dev, and packages not in it are marked
  build-only.
- govulncheck runs in source mode on each Go module and its result is stored
  with the inventory. It needs the module's dependencies, so it runs with
  network access at inventory time only. A module it cannot check (no `go`
  command, a dependency that cannot be downloaded, a cancelled scan) fails the
  scan with the module and the reason, and nothing is saved: an inventory is
  never taken again, so one saved without the result would lack for good the
  GO ids only govulncheck finds.
- Go modules are checked one at a time, also when `vsec diff` reads two
  commits, with Go's garbage collector at `GOGC=50` unless `GOGC` is set.
  A check holds a module and all its dependencies in memory.
- govulncheck checks each module without a `go.work` above it (`GOWORK=off`),
  with the versions its go.mod requires, which are the versions the inventory
  lists. In a workspace Go builds every module with the highest version any
  module of it requires, so a module that requires `golang.org/x/net v0.59.0`
  was checked with another module's `v0.65.0`, and the advisories of
  `v0.59.0` stayed open without a reachability verdict. A module that builds
  only inside its workspace, because it imports a module of it that its
  go.mod does not require, fails the scan with the `go.work` named.
- A lockfile, manifest or package database that Syft cannot read or parse
  (merge-conflict markers, a broken rpmdb) fails the target with the file and
  Syft's reason. Syft skips such a file without an error, so the inventory
  would read as clean. An SBOM file given as a target fails the same way when
  the Syft run that wrote it recorded such a file. A file that names no package
  Syft can version (an empty lockfile, unpinned requirements) is no failure.
- The vendored entries are read and checked (below).

## What needs a package

The fix plan says which packages need the one a change upgrades, and whether
they allow the new version ([reports.md](reports.md#the-fix-plan-as-json)).
It reads that from the SBOMs already saved (`engine.needsOf`):

| Source | The range each dependent declares |
|---|---|
| Python packages installed in an image | `Requires-Dist` in their metadata |
| `poetry.lock`, `pdm.lock` | Recorded |
| `uv.lock` | Not recorded, only who needs the package, the project itself included |
| `package-lock.json`, `yarn.lock`, `bun.lock` | Recorded |
| `pnpm-lock.yaml` | Not recorded: it holds the version it resolved |
| npm packages installed in an image | Nothing: Syft does not read their dependencies |
| Go | Not read: `go get` raises what the new version requires |

Syft pairs an installed Python package with every package its metadata names,
also for an optional extra nobody asked for: in 101 images that was a third of
2,512 pairs, such as a library and its own test tools. vsec keeps a
requirement of an extra only when another installed package asks for that
extra. An extra the product itself asks for is not recorded, so a package only
such an extra needs has no dependent.

A lockfile can hold several versions of one npm package, and Syft pairs a
dependent with all of them. vsec keeps the pair whose version the range
allows.

`internal/ranges` compares: Python ranges by PEP 440, npm ranges by semantic
versioning. An address, a tag such as `latest` and a range it cannot read
count as not known.

## Vendored files

Some files ship without any package manager: a release archive downloaded in a
Containerfile, or a library copied into the repository. They have no package
metadata, so no scanner can see them. The product describes them as
`[[vendored]]` entries in its `.vsec.toml`:

```toml
[[vendored]]
name = "pdfjs-dist"                           # package name in its ecosystem
ecosystem = "npm"
version = "6.4.299"
source = "containers/static/Containerfile"    # where it enters the image
url_pattern = "mozilla/pdf.js/releases/download/v{version}/"
patches = ["viewer-fix.patch"]
```

The check fails the inventory when a Containerfile downloads from a URL that
matches a pattern with a different version, so an entry cannot silently go
stale. It reads the URLs as the build does, with the values of `ARG`
defaults and `ENV` instructions put in (`.../v${PDFJS}/` with `ARG
PDFJS=6.5.1` is version 6.5.1), and fails too when a matching URL keeps its
version in a variable without a value, such as an `ARG` without a default
or a shell variable. A download from a host that no entry covers is
reported as a warning.

## Archive layout

Image inventories are stored by digest, so an image shipped unchanged in two
releases, or scanned on its own first, is stored once. Artifacts, the files,
local images and SBOMs a release named with `--as` holds, are stored the same
way: by the SHA-256 of the file, or the image id of a `podman:` or `docker:`
image ([scan.md](scan.md#releases)).

```
<archive>/images/<digest>/manifest.json
<archive>/images/<digest>/syft.json
<archive>/images/<digest>/go/<binary>.extract
<archive>/images/<digest>/rpm-changelog-cves.json # the CVE ids each RPM's changelog names
<archive>/images/<digest>/third-party-rpms.json # RPMs the distribution did not build, and what is inside them
<archive>/artifacts/<digest>/manifest.json      # and syft.json, go/<binary>.extract, rpm-changelog-cves.json, third-party-rpms.json
<archive>/<product>/commits/<commit>/manifest.json
<archive>/<product>/commits/<commit>/syft.json
<archive>/<product>/commits/<commit>/govulncheck.json
<archive>/<product>/releases/<release>.json     # tag, commit, image name → reference and digest, artifacts
<archive>/<product>/base/<date>.json            # later
```

Each manifest lists every file with its SHA-256, the references it was fetched
by (images) or the commit (sources), the Fedora release, and the versions of
vsec, Syft, Grype and govulncheck that produced it. An existing inventory is
never overwritten; the one exception is `third-party-rpms.json`, which is
added once to an image saved before vsec took it.

## Back-fill (later)

Back-fill walks every release tag matching the product's pattern,
oldest first, and takes image and source inventories for those that have none.
Missing images are recorded, not retried forever.

