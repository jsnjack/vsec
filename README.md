# secscan

secscan finds known vulnerabilities in what a product ships (Fedora and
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
grm install jsnjack/secscan
```

## Use

```
secscan update                       # refresh all vulnerability data, in parallel
secscan scan [TARGET]                # directory (default .), release tag, image or SBOM
secscan rescan                       # match every saved inventory against the newest data
secscan report <product> <release>   # open findings of a saved release
```

The first `update` syncs the whole Fedora advisory history from Bodhi, which
takes about 10 minutes; later runs take seconds. Registry images are read with
the logins `podman login` and `docker login` saved.

A product describes itself in `.secscan.toml` at the top of its repository:

```toml
product = "app"
release_tags = "v*"
images_file = "container_images.txt"
image_ref = "registry.example.com/app/{image}:{commit}"
not_shipped = ["**/tests/**", "**/node_modules/.cache/**"]
```

`secscan scan v1.2.0` in a clone of the product then scans the release's images
and source, saves them, and prints the findings. See
[docs/config.md](docs/config.md) for every setting.

## In CI

Without a terminal, or with `CI` or `WAKE_BUILD_ID` set, secscan prints logfmt
lines on stderr, the findings as TSV on stdout, and appends a Markdown summary
to `$WAKE_SUMMARY` and `$GITHUB_STEP_SUMMARY`. It exits 1 on any error. See
[docs/ci.md](docs/ci.md).

## Build

```
make build   # bin/secscan
make check   # format, vet, build, test, lint
```
