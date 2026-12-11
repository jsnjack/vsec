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
  [matching.md](matching.md#filters)). For those RPMs, the CVE ids their
  changelogs name are saved in `rpm-changelogs.json`, read from the RPM
  database Syft read (SQLite, Fedora's format since Fedora 33), because
  Fedora names some patches only there and Syft does not read changelogs.
  Inventories taken before vsec read changelogs have no such file.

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
- A lockfile, manifest or package database that Syft cannot read or parse
  (merge-conflict markers, a broken rpmdb) fails the target with the file and
  Syft's reason. Syft skips such a file without an error, so the inventory
  would read as clean. An SBOM file given as a target fails the same way when
  the Syft run that wrote it recorded such a file. A file that names no package
  Syft can version (an empty lockfile, unpinned requirements) is no failure.
- The vendored entries are read and checked (below).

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
<archive>/images/<digest>/rpm-changelogs.json   # when an RPM that owns language packages names CVEs in its changelog
<archive>/artifacts/<digest>/manifest.json      # and syft.json, go/<binary>.extract, rpm-changelogs.json
<archive>/<product>/commits/<commit>/manifest.json
<archive>/<product>/commits/<commit>/syft.json
<archive>/<product>/commits/<commit>/govulncheck.json
<archive>/<product>/releases/<release>.json     # tag, commit, image name → reference and digest, artifacts
<archive>/<product>/base/<date>.json            # later
```

Each manifest lists every file with its SHA-256, the references it was fetched
by (images) or the commit (sources), the Fedora release, and the versions of
vsec, Syft, Grype and govulncheck that produced it. An existing inventory is
never overwritten.

## Back-fill (later)

Back-fill walks every release tag matching the product's pattern,
oldest first, and takes image and source inventories for those that have none.
Missing images are recorded, not retried forever.

