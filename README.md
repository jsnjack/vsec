# vsec

vsec is a command-line tool for Linux and macOS that checks software releases
for known vulnerabilities without having to pull their images on every scan.

<!-- TODO: Add a screenshot of the HTML report at docs/report.png. -->

```console
$ vsec
  …
  Fixable 3 · 1 change
    Change                    Step     Fixes  Worst         Found in
    requests 2.31.0 → 2.33.0  minor        3  Medium        python  CVE-2024-35195, …

  ! 3 fixable by 1 change · 3 open vulnerabilities
```

Running `vsec` scans the current directory. The terminal report groups findings
by the upgrade or rebuild that fixes them. **No fix yet** lists the rest and
shows what each package is waiting for, such as a distribution update.

## Install

Download the [release archive](https://github.com/jsnjack/vsec/releases) for
your system (amd64 or arm64) and extract `vsec` into a directory on your `PATH`.
You can also install it with [grm](https://github.com/jsnjack/grm).

```sh
grm install jsnjack/vsec
```

To build from a checkout, use Go 1.27.4 or later and
[monova](https://github.com/jsnjack/monova).

```sh
make build
./bin/vsec --help
```

Directory and repository scans need Git. Checking Go source also requires
the `go` command and access to the module's dependencies.

The first scan downloads vulnerability data. Allow several gigabytes of disk
space for the [initial update](docs/update.md#sources).
By default, `scan`, `diff`, `explain` and `rescan` refresh data older than four hours.

## Scan and investigate

`vsec` and `vsec scan` take the same [targets](docs/scan.md#targets) and flags.
You can pass several targets to get one report.

| Task | Command |
| --- | --- |
| Scan an image from a registry | `vsec registry.example.com/shop/web:v1.4.2` |
| Scan a software bill of materials (SBOM) | `vsec ./web.cdx.json` |
| Check installed software on the host | `vsec /` |
| [Compare a tag with the working copy](docs/diff.md) | `vsec diff github.com/acme/shop@v1.4.1 .` |
| [Review a branch or pull request](docs/diff.md#reviewing-a-branch) | `vsec diff --base main` |
| [Check a CVE and see the evidence](docs/explain.md) | `vsec explain CVE-2024-35195 .` |

`diff` checks both targets against the same advisories and lists what the
second target fixed, added or left open. With `--base main`, it compares the
current branch with the commit where it left `main`, and `--fail-on new`
fails a CI check when the branch adds a vulnerability. Omit the target from
`explain` to check every saved inventory.

Directory scans skip files ignored by Git and nested repositories. They can
also pull base images named in Dockerfiles, Containerfiles and Compose files.
The **Scanned** section flags unpinned requirements and missing lockfiles.

For private images, vsec uses existing Docker or Podman logins, with Docker's
configuration taking precedence. For [multi-platform images](docs/scan.md#images-from-a-registry),
vsec selects `linux/amd64`. Use `podman:shop` or `docker:shop` to scan a local
image with the corresponding CLI.

## Save and recheck a release

Use `--as product@version` to save one or more targets as a [release](docs/scan.md#releases).
This example checks the lockfiles at a Git tag and the software installed in
each image published under `shop/` with that tag.

```sh
vsec github.com/acme/shop@v1.4.2 'registry.example.com/shop/*:v1.4.2' --as shop@v1.4.2
vsec report shop@v1.4.2 -o shop.html
```

The GitHub shorthand uses SSH. From the root of a clean checkout of the tag,
you can replace `github.com/acme/shop@v1.4.2` with `.`. Quote the image pattern
so the shell passes the `*` to vsec. On registries without a catalog, such as
Docker Hub and GHCR, name each image separately.

vsec saves an [inventory](docs/inventory.md) for each commit and image digest.
It uses [Bodhi advisories](docs/matching.md#fedora-matcher) for Fedora RPMs
and [govulncheck](docs/matching.md#govulncheck) to check whether a Go binary
contains vulnerable code.

`report` reads the last saved findings offline. To check for new advisories
even after the images leave the registry, schedule this command daily.

```sh
vsec update && vsec rescan
```

`update` refreshes the advisories. `rescan` checks saved inventories, records
when each finding first and last appeared, and prints new findings. It also
covers [commits and registry images](docs/scan.md#what-is-saved) that vsec
saved without `--as`.

## Reports and CI

```sh
vsec . --fail-on fixable -o findings.html -o fixes.json
```

In [CI](docs/ci.md) or without a terminal, vsec prints tab-separated findings
on stdout and progress in logfmt on stderr. Each `-o` writes an additional file.

- The [HTML report](docs/reports.md#the-html-report) lets you filter by package,
  severity or likelihood of exploitation. Use `--html` in a terminal to open it
  in your browser.
- The [JSON fix plan](docs/reports.md#the-fix-plan-as-json) lists changes,
  affected files and dependencies that block an upgrade. Use `--format json`
  on `scan` or `report` to send the plan to stdout.

A successful scan exits 0 even with open findings. Errors and incomplete scans
exit 1; a base image that could not be read is only a warning. On `scan` and `report`, `--fail-on fixable` also exits 1 if a fix is
available or a base image could not be read. With `--ecosystem rpm,go`, only RPM and Go findings count toward
that exit status. The scan still collects the full inventory.

## Configuration and storage

Both [configuration files](docs/config.md) are optional. A `.vsec.toml` at
the repository root overrides user defaults for that product. For example,
`not_shipped = ["**/requirements_test.txt"]` excludes findings from the open
count when the package appears only in those files.

| Default path | Contents |
| --- | --- |
| `~/.config/vsec/config.toml` | User settings, including `max_age` and `archive` |
| `~/.local/share/vsec/vsec.db` | Releases, saved inventories and findings history; cannot be downloaded again |
| `~/.local/share/vsec/vulnerabilities.db` | Fedora advisories and package releases; can be [copied to another machine](docs/data.md#copying-the-data-to-another-machine) |
| `~/.local/share/vsec/archive/` | Saved inventories, including SBOMs and Go binary extracts |
| `~/.cache/vsec/` | Downloaded databases, image layers, Git clones and HTML reports |

On macOS the config and cache directories are `~/Library/Application Support/vsec/`
and `~/Library/Caches/vsec/`. On Linux, `XDG_CONFIG_HOME` and `XDG_CACHE_HOME`
override their parent directories. Both platforms honor `XDG_DATA_HOME`.
Keep both databases and the archive together on persistent storage in CI.

## License

vsec is licensed under the [Apache License 2.0](LICENSE). MITRE's terms for
the CWE names appear in [`cwe_list.go`](internal/report/cwe_list.go).
