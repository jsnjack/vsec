# vsec explain

`vsec explain ID [TARGET...]` says whether one vulnerability affects each
place the targets hold, and why. A customer's scanner report or an advisory
names a CVE, and the question is whether a release ships it. A report cannot
answer that: a vulnerability missing from its rows may be fixed, may not
apply to anything shipped, or may be newer than the data.

```
vsec explain CVE-2026-12345 'registry.example.com/shop/*:v1.4.2'
vsec explain GHSA-xxxx-xxxx-xxxx github.com/acme/shop@v1.4.2
vsec explain CVE-2026-12345 .            # the working copy
vsec explain CVE-2026-12345              # every saved inventory
```

[TOC]

## What it answers

`ID` is a CVE, GitHub (GHSA), Go (GO), PyPI (PYSEC) or other id, in any
case. Its aliases count too: vsec follows them through Grype's database and
the Go vulnerability database, but not through a record that names more
than one CVE, as a distribution's advisory fixes several vulnerabilities. A
Fedora update that names CVEs is refused with their list, as it is several
vulnerabilities; one that names none is the vulnerability itself, as
findings name it.

The targets are any targets `vsec scan` takes, read the same way
([scan.md](scan.md#targets)): an SBOM saved by an earlier scan comes from
the archive, the rest is read now, and the targets are matched by the same
matchers against the same newest data. Nothing is saved. Without a target,
every saved inventory is matched from the archive, offline, and the
findings history is not changed; each is named by its image reference or
`product@commit`, with the releases that hold it.

For each package version that a finding, a record or a match set aside
names, it gives one verdict:

| Verdict | Meaning |
|---|---|
| open | reported and open, as `vsec scan` reports it |
| set aside, shown as "Listed as affected, but excluded" | the version is in a record's range, but vsec excluded it; the reason is given |
| cannot tell, shown as "Possibly affected" | a source lists the package as affected, but NVD does not list the affected versions, or a Fedora release vsec does not read may have fixed it ([matching.md](matching.md#fedora-vulnerabilities-with-no-fix-yet)) |
| not affected, not shipped, not used | reported, but it does not count, as in the report's tabs ([matching.md](matching.md#labels)) |
| outside the affected range | a record names the package, but the installed version is outside its range: the fix, or a distribution's backport, is in it |

A place whose packages no record names is listed apart, and so is what the
data names elsewhere: the packages of other distributions and NVD's CPE
ranges, which scanners that compare upstream versions use. A place's verdict
is that of its worst package.

## How it decides

The verdicts come from the matchers' own work, so they cannot disagree with
`vsec scan`. Grype's matchers read every record of a package's name from
the database and then compare versions; vsec runs them again on each
package with a provider that records what they read, and a record is in
range when the matcher matched it. No second version comparison exists to
drift from Grype's.

vsec's own Fedora data decides the RPMs of Fedora images it has data for:
its records come from the Fedora matcher, from another release's update of
the same build and from the RPM's changelog ([matching.md](matching.md#fedora-matcher)).
Grype's copy of Fedora's data then only cross-checks, and the output says
whether it agrees. Fedora's data names fixes only, so for a CVE that Fedora
has not fixed, the record comes from what Fedora's other releases, its
open tracker bugs and Red Hat's data name, compared with NVD's range:

```
  Open · 1 image
    openssl-libs 1:3.5.9-1.fc44
      no Fedora fix yet, fixed upstream in 3.5.10
      No Fedora 44 update fixes it yet. NVD lists versions >= 3.5.0, < 3.5.10 as affected. Fedora 46 fixed it in openssl-4.0.4-1.fc46. Fedora bug 2578093 is open.
      No fix is in testing yet. Fedora 44 usually fixes openssl CVEs 13 days after NVD publishes them (median of the last 4 updates).
```

The last line says when to expect the fix
([matching.md](matching.md#when-the-fix-comes)). With one in testing it reads:

```
      Fix in testing: sudo-1.9.17-11.p2.fc44 since 2026-12-16 (FEDORA-2026-0123456789, 1 of 3 votes). Expected in stable about 2026-12-18, and by 2026-12-31 at the latest, unless testers vote against it. Updates of sudo usually spend 2 days in testing (median of the last 4).
```
 Matches that `findings.Merge` or Grype's ignore rules
set aside carry the rule's reason, such as an RPM that installs the
language package.

## What it cannot tell

- A vulnerability newer than the data: an id in none of the sources is
  reported as such, with the data's date ("It may be newer than the data,
  or mistyped."). Run `vsec update` first.
- A CVE whose records name no package yet, as when NVD is still analysing
  it: vsec says it is known but cannot tell.
- A CVE that a source lists for a Fedora RPM and that no Fedora update fixes,
  when NVD gives no range for the package's product, or only Red Hat's data
  names it and NVD published it before the Fedora updates vsec reads begin:
  the verdict is "cannot tell", and the result says so.
- A CVE that distributions name for a program that only NVD's versions are
  compared with, such as an nginx in a third-party RPM, while NVD gives none
  ([matching.md](matching.md#software-nvd-gives-no-versions-for-yet)): "cannot
  tell" as well.
- A package Syft does not catalogue, such as a binary built without
  version information. The inventory is the limit, as for `vsec scan`.
- Software inside an RPM the distribution did not build that vsec does not
  identify ([inventory.md](inventory.md#third-party-rpms)). No
  distribution's data names such an RPM, so an all-clear for places that
  have one adds which RPMs, and a section lists what vsec found inside each
  and checked:

  ```
    Third-party RPMs · 2 images · not covered by any distribution's data
      nginx-custom 1.31.9-1.fc44 (no vendor, not Fedora Project)
        checked: luajit2 2.1-20261023, nginx 1.31.9, njs 1.0.2; its other files are not checked
        in proxy, web

    ✓ CVE-2026-12345 affects none of 12 images: 12 ship a version outside the affected range; only the software vsec found inside the third-party RPM nginx-custom in 2 images is checked
  ```

  The result is marked `!` when vsec found nothing it knows inside such an
  RPM, or did not read it, as for an image saved before vsec read
  third-party RPMs that the registry no longer has.

## Output

On a terminal:

```
  CVE-2026-12345 · High (NVD) · A crafted response makes libcurl read past a buffer.
  also GHSA-xxxx-xxxx-xxxx and 12 advisories of distributions and image vendors · NVD is still analysing it
  registry.example.com/shop/*:v1.4.2 · 12 images found in registry.example.com by tag v1.4.2 · 12 SBOMs from the archive · matched …

  Outside the affected range · 12 images
    curl, libcurl 8.18.0-9.fc44
      Fedora 44 updates: affected < 8.18.0-8.fc44 · fixed in 8.18.0-8.fc44 · FEDORA-2026-0123456789 · released 2026-12-01
      Grype's copy of Fedora 44's data agrees
      in api, web, worker and 9 other images

  Packages listed in the data
    haxx curl (CPE)  NVD: >= 8.17.0, < 8.20.2
    curl             Alpine 3, Debian 12, 13, Fedora 44, 45, Red Hat 8, 9, 10, Ubuntu 22, 24
                     and 16 other packages

  ✓ CVE-2026-12345 affects none of 12 images: 12 ship a version outside the affected range
```

The result line is marked `!` when the vulnerability is open or set aside
somewhere, or when the data cannot tell. Without a terminal, as in CI,
stdout is TSV with one row per package version and place, and one per place
no record names:

```
vulnerability location verdict ecosystem package version why source range fixed_in advisory url
```

and stderr ends with

```
result=ok vulnerability=CVE-2026-12345 target=registry.example.com/shop/*:v1.4.2 found=true open=0 set_aside=0 not_affected=0 fixed=12 not_named=0 third_party_rpms=0 failures=0 snapshot=…
```

The exit status is 0 also when the vulnerability is open, and 1 on any
error, as for `vsec scan`.

## In the HTML report

The page `vsec scan` writes answers the same question in its filter box:
typed alone, a CVE, GHSA, GO, PYSEC or RUSTSEC id that no row shows gets
the answer below the box, from the same records
([reports.md](reports.md#looking-up-a-vulnerability)).
