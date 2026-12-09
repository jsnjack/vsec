# vsec

vsec finds known vulnerabilities in what a product ships (Fedora and
AlmaLinux RPMs, Go, Python and npm packages, in images and in lockfiles) and
keeps the result for every release, so old releases are rescanned against new
data without pulling their images again.

It uses Grype and Syft as Go libraries and adds what they lack: Fedora
advisories straight from Bodhi, govulncheck for Go reachability, Fedora's Go
version strings, and checks of files vendored without a package manager. A
scan of a repository finds every lockfile, requirements file, manifest and
Containerfile in it, scans the base images too, and flags dependencies whose
versions are not pinned.

## Install

```
grm install jsnjack/vsec
```

## Use

```
vsec update                       # refresh all vulnerability data, in parallel
vsec scan [TARGET...]             # directory (default .), product@version, image or SBOM
vsec                              # the same as vsec scan: the current directory
vsec rescan                       # match every saved inventory against the newest data
vsec report <product>@<release>   # open findings of a saved release
```

The first `update` syncs the whole Fedora advisory history from Bodhi, which
takes about 10 minutes; later runs take seconds. Registry images are read with
the logins `podman login` and `docker login` saved.

A product describes itself in `.vsec.toml` at the top of its repository:

```toml
product = "app"
release_tags = "v*"
images = ["registry.example.com/app/web:{version}", "registry.example.com/app/worker:{version}"]
not_shipped = ["**/tests/**", "**/node_modules/.cache/**"]
```

and the user config names where its repository is:

```toml
[products.app]
remote = "git@github.com:example/app.git"
```

`vsec scan app@v1.2.0` then fetches the tag, scans the release's images and
source, saves them, and prints the findings, from any directory; inside a clone
`vsec scan v1.2.0` does the same. Parts that no setting describes, such as
a binary built in CI, are saved with `--as`:
`vsec scan . dist/app_linux_amd64 --as app@v1.2.0`. See
[docs/config.md](docs/config.md) for every setting and
[docs/scan.md](docs/scan.md) for every target.

## In CI

Without a terminal, or with `CI` or `WAKE_BUILD_ID` set, vsec prints logfmt
lines on stderr, the findings as TSV on stdout, and appends a Markdown summary
to `$WAKE_SUMMARY` and `$GITHUB_STEP_SUMMARY`. It exits 1 on any error. See
[docs/ci.md](docs/ci.md).

## Build

```
make build   # bin/vsec
make check   # format, vet, build, test, lint
```
