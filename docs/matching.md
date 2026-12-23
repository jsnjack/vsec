# Matching

`scan` and `rescan` run inventories through the matchers below and merge their
output into findings. For saved inventories they also update the findings
history; an unsaved scan only prints its findings.

| Matcher | Ecosystems | Data | Notes |
|---|---|---|---|
| Grype (`internal/engine`) | PyPI, npm, Go modules and standard library, Fedora | Grype database | Fedora results are a cross-check only |
| Fedora matcher (`internal/fedora`) | Fedora RPM | Fedora advisory store | Primary for Fedora |
| govulncheck (`internal/govuln`) | Go | Go vulnerability database mirror | Decides whether vulnerable code is present |
| Vendored (`internal/vendored`) | Whatever the `[[vendored]]` entries map to | Grype database | The mapped packages go through Grype |
| Third-party RPMs (`internal/engine`) | Software found inside RPMs the distribution did not build | Grype database, NVD's CPEs | The found software goes through Grype |

## Grype

- The database is opened once per `scan` or `rescan` and shared by all
  inventories, which are matched in parallel.
- The Grype CLI's default settings (`engine.matcherConfig`), except that
  matches from NVD data are kept but labelled (see [Labels](#labels)). Only
  the stock matcher uses CPEs: it matches the packages that have no ecosystem
  in the database, such as binaries Syft's classifier recognises (Node.js,
  OpenSSL) and JDKs. `TestMatcherConfigIsGrypeCLIDefault` reads the CLI's
  defaults from the Grype module and fails when an upgrade changes them.
- The CLI's default ignore rules apply too: a kernel CVE found through the
  kernel's source package is not reported on kernel-headers (RPM) or on
  linux-libc-dev, linux-headers-* and linux-kbuild-* (Debian, Ubuntu), which
  ship none of the kernel's code.
- Measured with Grype 0.122.1: 1 to 4 seconds per image, binary or repository,
  including cataloguing.
- Grype asks its database the same questions for every copy of a package,
  and the images of a release share their base: 24 images held 4,701
  packages but 883 distinct ones. vsec answers a repeated question from
  memory for the rest of the command (`engine.cachedReader`), which cut
  matching those 24 images from 9.4 to 3.3 seconds with the same findings.
  Grype's own filters and ignore rules still run for every package.
- More parallel matching does not help: Grype opens SQLite with a shared
  page cache, which runs the queries of all workers one at a time. 24 workers
  were slower than 4.
- RPMs of other distributions, such as AlmaLinux and RHEL, are matched by Grype
  alone. Syft writes an RPM's epoch into its version when it knows it
  (`2:1.35-9.el10_1`); vsec adds the epoch from the RPM header only when the
  version lacks one. The distribution's advisory (`ALSA-2026:100685`) is kept
  and shown next to the fix. Checked on 2026-12-08 with almalinux:10: 502 open
  findings, 59 with a fix.
- Grype's fixed versions of Go modules lack the `v` (`1.2.7`); vsec writes
  them as Go and govulncheck do: `v1.2.7`, and `go1.27.5` for the standard
  library.

## Third-party RPMs

The software found inside an RPM the distribution did not build
([inventory.md](inventory.md#third-party-rpms)) goes through Grype as binary
packages with CPEs, like vendored files, so the stock matcher reads NVD's
ranges. Grype compares the version a CPE carries, so OpenResty's luajit2
`2.1-20261023` is compared with its date-named releases, and the same build
as LuaJIT `2.1.1792727891` with LuaJIT's.

- No rule for RPMs sets these findings aside (`findings.Input.ThirdParty`):
  no distribution's data names such an RPM, and no one backports into it.
- A finding names its RPM and is marked third-party: "in third-party RPM
  nginx-custom, fixed upstream in 1.31.10". Unlike a language package a
  distribution's RPM installs, it has a fix route, the step to the release
  the RPM is rebuilt from.
- The data label is NVD, as for any CPE match.
- Checked on 2026-12-14 with the 24 images of a release, one of which ships
  nginx 1.31.9 in its own RPM: the scan gained CVE-2026-132779 on that nginx
  in the two images that have it, and nothing else. Grype's CLI and Trivy
  report neither; Trivy matches no Fedora RPM at all.

## Fedora matcher

Which release's data applies: the image's `/etc/os-release` `VERSION_ID`,
checked against the release tags of its RPMs (`.fc44` in `8.18.0-6.fc44`).

- Rawhide images report the coming release (46) and hold builds of it and of
  the previous one; both are matched against the Rawhide data.
- ELN images say Fedora (42 on 2026-12-08) but their RPMs are ELN builds
  (`.eln150`), with at most a few Fedora builds among them. An image is
  matched against Fedora data only when most of its RPMs are Fedora builds
  (`.fcN` of any release); otherwise it gets a warning and Grype's Fedora
  data, whose findings for it may not fit either.
- An image without `/etc/os-release` (built with `dnf --installroot`, for
  example) is matched as the release most of its RPMs were built for, with a
  warning. Grype cannot match its RPMs at all.
- An image of a release without synced data falls back to Grype's Fedora data
  with a warning, and the next `update` syncs that release.

Checked on 2026-12-08 with fedora 42, 43, 45 and rawhide, fedora-minimal
rawhide, fedora-toolbox 44, fedora-bootc 44, fedora-coreos stable and ELN.

1. Group the RPMs of an inventory by source package (`SOURCERPM`). Source RPM
   file names carry no epoch, and a subpackage can have an epoch of its own
   (perl-IO has none while perl has 4; nodejs22-npm has 2 while nodejs22 has
   1). So the installed source package's epoch is the EPOCH tag of a binary
   with the source package's version, else the epoch of Bodhi's build of that
   version, else the highest epoch Bodhi gives the source package; never a
   subpackage's own.
2. For every build in the advisory store with the same source package and
   Fedora release, compare versions with RPM's rules (epoch, version, release,
   tilde, caret), using vsec's port of rpm's `rpmvercmp` (`fedora.CompareEVR`).
   Bodhi gives epoch 0 for some builds of packages that have an epoch
   (`cups-2.4.20-1.fc46` of epoch 1, `bind-9.18.51-12.fc46` of epoch 32). So a
   build with epoch 0 whose package has an epoch in another stored build, of
   any release, counts as having the installed epoch and is compared by version
   and release alone, as Grype's `MissingEpochStrategyAuto` compares a version
   without an epoch.
3. Every build newer than the installed one is a missed update. Its attributed
   CVE ids become findings; an update without CVE ids becomes one finding with
   its `FEDORA-…` id.
4. CVEs fixed in an update that the installed build already contains are
   recorded as "fixed in installed build". This is the evidence a customer
   needs when their scanner compares upstream version numbers and misses a
   backport.
5. CVEs that someone names for the package and no Fedora update for the
   release fixes are open, "no Fedora fix yet"
   ([below](#fedora-vulnerabilities-with-no-fix-yet)).

Cross-check: Grype's Fedora matches for the same inventory are compared on every
scan. A source package that only one of them flags is logged and counted in the
scan's result line. On the first test both flagged the same 28 source packages.

### Fedora vulnerabilities with no fix yet

Fedora's data names fixes only, so a CVE that Fedora has not fixed in a
release appears nowhere in it, and Grype's CLI and Trivy report nothing for
it. On 24 Fedora 44 images they reported none of 97 CVEs in 20 source
packages, among them 14 of openssl 3.5.9, which OpenSSL fixed in 3.5.10 and
Fedora 46 had shipped. `fedora.Matcher.Unfixed` finds them in four steps,
for each source package (SOURCERPM) installed:

1. **Who names a CVE for the package.** Fedora's update of another release
   that names it for a build of the package; an update of this release that is
   still in testing ([data.md](data.md#updates-in-testing)); an open Fedora tracker bug in
   Bugzilla that covers the release ([data.md](data.md#open-cve-trackers));
   Red Hat's data for the source package of the same name, for RHEL 9 and
   later, from Grype's database.
2. **Fedora decides first.** A CVE that Fedora's update for the release
   names is left to the matcher above. A CVE fixed in another release in a
   build of the installed version whose release is not above the installed
   one, or named by the installed build's changelog, counts as fixed. A CVE
   that an update in testing ties to a newer build of the package is open
   whatever NVD's range says, as it will be once that update is stable; NVD's
   range of glibc's CVE-2026-121757 ends at 2.41, and Fedora fixes it in 2.43.
   An update of several packages that names the CVE for none of them, as
   nginx's with its rebuilt modules, counts for each of them unless NVD's range
   leaves the version out, as it will once stable. An installed build that came
   from testing has the fix.
3. **NVD's range decides the rest.** The installed upstream version (sudo's
   `1.9.17-10.p2` as `1.9.17p2`) is compared with NVD's affected ranges for
   the products named like the package (`libexpat` for expat, `node.js` for
   nodejs22, `postgresql` for libpq) that NVD gives the CVEs Fedora's own
   fixes of the package name, or else Red Hat's. Only those: Red Hat files Go's
   CVEs on skopeo, with Go's versions, and NVD gives libxslt's CVEs Java's.
   NVD's pre-releases (`0.9-rc1`) sort before the release, as RPM's tilde does.
4. **When vsec cannot tell.** No range for those products, or a CVE that only
   Red Hat's data names and that NVD published before the stored Fedora
   updates begin, is undecided: an older Fedora release may have fixed it, as
   Fedora 39 fixed avahi's CVEs of 2023, which NVD's range of avahi before 0.9
   still gives Fedora's `0.9~rc2`.

A CVE in range is an open finding of every binary RPM of the source
package, with no fixed version: the Fix column says "no Fedora fix yet" and,
when NVD gives one, "fixed upstream in 3.5.10"; the details name who names
it ("Fedora 46 fixed it in openssl-4.0.4-1.fc46; Fedora bug 2578093 is
open"). `vsec explain` gives each CVE named this way a verdict: open,
outside the range, or "cannot tell" ([explain.md](explain.md)).

#### When the fix comes

Each such CVE says when to expect its fix (`fedora.testingOutlook`,
`waitOutlook`), also one whose verdict is "cannot tell":

- **In testing:** the build, its update, the votes it has, and a date. The date
  is when the update entered testing plus the median time the package's last
  10 security updates spent there, at most Bodhi's own 7 or 14 days. Over 852
  updates of Fedora 43 and 44 that was 2.0 days off on average, and Bodhi's
  days alone 3.7. With fewer than 3 past updates, or once the usual time has
  passed, it is Bodhi's date; an update queued for stable comes with the next
  daily push. Testers can vote an update down, so the date is an estimate.
- **Not in testing:** no date, because nothing says when a maintainer starts.
  As a guide, the text gives how long after NVD published them the release's
  last 10 updates of the package fixed their CVEs, as a median.

An update that fixes a CVE without naming it, such as a new upstream version,
is not recognised, in testing or in stable.

An image saved before vsec 0.5 has the changelogs of the RPMs that own a
language package only. A scan of the image by its reference reads every
RPM's changelog once (`rpm-changelog-cves.json`); until then, and for an
SBOM, the scan warns that its findings with no Fedora fix yet are not
checked against the changelogs.

## Software NVD gives no versions for yet

A program no package manager installed, such as an nginx inside a third-party
RPM, is matched by NVD's version ranges alone, and NVD publishes a CVE days to
months before it adds them. Such a CVE matched nothing, so a lookup called the
program not affected: nginx 1.31.10 was cleared of six CVEs that nginx fixed
in 1.31.11. Now, when a distribution's data names a CVE for a package of the
same name and NVD gives no range for it, the verdict is "cannot tell"
(`engine.DB.Unranged`, `scan.unrangedNote`), with the newest version a
distribution fixed it in and whether Fedora is testing one. That version is a
hint only: 1.30.9 says nothing about nginx's 1.31 branch. It is no finding and
is not counted; `vsec explain` and the page's filter box show it. The names must
be the same, so Python found as `python` is not tied to Fedora's `python3.14`.

## govulncheck

- Image inventories: binary mode on each stored extract.
- Source inventories: the result stored at inventory time.
- A binary govulncheck cannot check fails the scan or rescan of its
  inventory, and nothing is recorded for it, so its findings are not marked
  gone and the next rescan tries again.
- Output is read as OpenVEX and JSON. A vulnerability whose package or function
  is not present becomes "not affected, vulnerable code not present"; one that
  is present becomes "affected".
- The Go result is the union of Grype and govulncheck, joined through the alias
  graph. govulncheck's reachability state wins when both report the same
  vulnerability.

## Alias graph

Advisories for one vulnerability carry different ids: CVE, GHSA, GO, PYSEC,
FEDORA. `findings.Merge` joins them from the aliases in each source, so a
finding is one vulnerability with all its ids, and the customer's CVE id always
finds it.

A new Go report and the GitHub advisory copied from it list no alias of each
other for days, as GO-2026-6905 and GHSA-8r27-mm5g-38ww did. The advisory links
to the golang/vulndb issue that the GO id is numbered after
(`github.com/golang/vulndb/issues/6905`), so that link joins them too.

## Filters

- A language package whose files belong to an RPM (Syft's file ownership
  relationship), such as Fedora's own Python packages or the npm packages
  `nodejs22-npm` bundles, is matched against its language advisories unless
  Fedora's data for the image's release names the vulnerability for that RPM,
  as open or as fixed in the installed build, or names it in another
  release for the same build or an earlier one of the same version (Fedora
  46's update of nodejs22 22.23.4-5 names pacote's CVE-2026-9496, which
  22.23.4-4 patched; Fedora 45's does not), or the installed RPM's changelog
  names it (python3-pillow 12.3.0-6 "Backport fix for CVE-2026-112403", which
  no update names). Fedora's data then decides,
  because Fedora often fixes a CVE with a patch and keeps the version
  (`python3-pip` 26.0.1-3.fc44 fixed CVE-2026-13346). Otherwise the language
  advisory is the only evidence: Fedora 44's nodejs22 22.23.4-5 update names
  no CVE, while the same build for Fedora 45 names the tar and
  brace-expansion CVEs of the npm it bundles, and dropping them hid 55
  vulnerabilities, two of them critical. Such a finding names the RPM
  (`rpm` in TSV, "in RPM …" in the fix column) and has no fix route, as only
  an update of the RPM brings the fix. Ownership goes by path, so another
  copy of the same version, such as pip in a virtual environment, is a
  package of its own. Without Fedora data for the release, as for other RPM
  distributions, the package is dropped and the RPM's findings stand for it.
  A false positive remains where Fedora patched the package and names the
  CVE neither in an update vsec has nor in the changelog: on one Fedora 45
  host 2 of 164 such findings, python3-crypto's patches from 2017 and 2018,
  whose changelog entries Fedora has trimmed. Inventories saved before vsec
  read changelogs lack that evidence.
- Software found inside a third-party RPM is not such a package: see
  [Third-party RPMs](#third-party-rpms).
- Later: accepted risks are applied last; the finding stays, with state
  "accepted" or "not affected" and a reference to the risk entry.

## Fixed versions

A finding names the fixed versions of its advisory. When they are
pre-releases, vsec names the lowest stable version with the fix instead
(`scan.stableFixes`), here and in the fix plan, the TSV and the HTML report:

1. A stable version the advisory also names, above the installed one.
2. Otherwise the lowest stable release at or above the pre-release that Grype
   does not match for the vulnerability, from the versions `vsec update`
   stored ([data.md](data.md#package-releases)). `widget 2.6.3` with a fix in
   3.0.0-alpha.0 is fixed in 3.0.0. The date of the pre-release is left out.

The pre-release stays when the installed version is a pre-release itself, when
no stable release has the fix yet, and for ecosystems other than npm, Python
and Go. `vsec explain` shows the advisory's own version with its record.

## Deduplication

One finding per inventory, package, version and vulnerability (after alias
merging), listing every file and path where the package was found. A runtime
and a test requirements file that pin the same package give one finding with
two locations.

## Labels

| Label | Values |
|---|---|
| shipped | shipped, not shipped (test, dev, build-only) |
| used | used, not used (on a host: a kernel that does not run, a leftover directory) |
| data | advisory, NVD (less precise), Fedora advisory store |
| reachability | called, present, not present, unknown |
| fix | fixed in version X, fixed in installed build, no fix yet |

On a host (`vsec /`), a finding in a package that is on disk but not used is
labelled not used: shown and filterable, but not open.

- A kernel RPM whose version-release is not the one `uname -r` names, such as
  7.3.4-300.fc45 when 7.3.6-300.fc45.x86_64 runs. dnf keeps three kernels
  installed, and only one runs.
- A package in a directory an RPM upgrade moved aside
  (`/usr/lib/node_modules.rpmmoved`).
- A Python package in the site-packages of a version the host has no
  interpreter for: `/usr/local/lib/python3.12` without `python3.12` in
  `/usr/bin` or `/usr/local/bin`.

A finding is labelled only when every file it was found in qualifies, and a
warning counts the findings of each reason.

Grype attaches severity, KEV and EPSS only to its own matches. A finding only
govulncheck reports carries none of them, and a Fedora finding Grype does not
confirm has Bodhi's severity but no KEV or EPSS. After merging,
`engine.Enrich` looks up such a finding's GitHub advisory and CVE ids in the
Grype database, GitHub's first, and fills in what is missing; it also fills in
the severity of any finding that has none. A Go vulnerability database id
(`GO-…`) has no record there, so a finding with no other id stays unknown.

Red Hat rates and describes many CVEs before NVD does, so its record, also in
the Grype database, fills in a severity, score or description that is then
still missing, marked as Red Hat's. While NVD does not have a CVE at all, its
page there says only that, so the reports link Red Hat's page instead
(`Details.Page`).

## Vulnerability details

Each finding also carries what the report needs to judge an attack, from the
Grype database: the description, the CVSS vector with its score and who scored
it, the weakness types (CWE), the EPSS percentile, CISA's KEV dates and whether
the vulnerability is used in ransomware campaigns, and the CVE record's state
when it is rejected, disputed or still analysed. A Grype match takes them from
its own record; `engine.Enrich` fills in what that record lacks, as Fedora's
and Go's records lack CVSS vectors: from the record of the finding's own id
first, then its other CVEs' NVD records, so the vector is the one customers'
scanners show, then GitHub's advisory. A finding with several CVEs, such as
GO-2023-2102, keeps the description and score of its own CVE. Of several CVSS
vectors a version 3 vector wins, then version 4.

Each finding also has the date its fix was released: Bodhi's push date for
the Fedora matcher, and for Grype's matches the date Grype records for the
fixed version.

The store keeps the details once per vulnerability id, in the
`vulnerability_details` table, as the newest data gave them ([data.md](data.md#the-local-store)).

## Risk

vsec gives a finding no verdict such as "act now". The HTML report shows the
three facts a security engineer weighs, and orders the rows by them:

| Signal | From | Shown as |
|---|---|---|
| Severity | The rating of the record that matched: the distribution's own for its packages (Debian, AlmaLinux, Fedora's Bodhi), GitHub's for a GHSA, NVD's for a CPE match; the highest when several match. vsec computes none | The Severity column, with who rated it on hover, and the CVSS base score |
| Impact | The CVSS vector: what an attack does to confidentiality, integrity and availability, and who can attack (network or local, login, a user's help). It describes the vulnerability, not the product | The Impact column, such as "full compromise, remote, unauthenticated", with "hard to exploit" for high attack complexity; the details add the levels and a changed scope |
| Probability | EPSS, the chance of exploitation anywhere in the next 30 days, and CISA's KEV catalog | The Probability column: "exploited" for KEV, otherwise EPSS with its percentile and a bar |

Beside them, the Affected column says how strongly the product itself is
affected, from govulncheck's reachability for Go: confirmed when the source
calls the vulnerable function, likely when a binary contains it, and
unknown when nothing checked the code and only the version matches, which
is all there is for every other package: Python and npm advisories do not
name the vulnerable function. It is evidence, not a verdict, and it does not change the
order of the rows.

The rows sort by probability: known exploited first, then by EPSS, then by
severity. A risk map above the table counts the rows of the chosen status, the
fixable ones by default, by severity and probability, and a click on a cell
shows its rows:

| Probability | When |
|---|---|
| Likely | Known exploited, or EPSS at or above the policy's threshold (10 % by default) |
| Possible | EPSS from 1 % up to the threshold |
| Unlikely | EPSS below 1 % |
| Not scored | No EPSS: the vulnerability has no CVE id, such as a GO id without one, or FIRST has not scored it yet |

Earlier versions labelled each row act now, act soon or track by a rule over
these signals and the image's exposure. The label was louder than the facts
it came from and asked readers to learn the rule, so the report now shows the
facts.

- The CVSS score is a second rater's, usually NVD's or the CNA's, and can
  disagree with the severity: Debian rates negligible some CVEs that NVD
  scores 6.5 or even 9.8, judging them for its own packages
  (security-tracker.debian.org gives its reasons). The page then names the
  score's source, "NVD 9.8", so the mismatch explains itself.
- Rows without a score sort last, because EPSS scores only CVE ids. Sort by
  severity or impact, or use the map's last column, to see them.
- A finding is not affected when its package is not shipped, govulncheck
  found its code not used, or its CVE was rejected. A disputed CVE stays open
  with a "disputed" badge.
- The EPSS threshold, the exposure of each image and the fix deadlines are
  settings ([config.md](config.md#priority)). Exposure shows in a row's
  details and in Where; it does not change the order.

## Findings history

Each saved scan and each rescan uses the newest data snapshot. A finding that appears for the first
time gets that snapshot as first seen; every finding still present gets it as last seen.
A finding that disappears keeps its last-seen snapshot, which with the release
history gives "fixed in release" and time to fix.

First seen never moves later, because deadlines count from it. A finding is
one the history already holds when a stored finding of the same package
version shares an id with it, open or gone: a GHSA that gains a CVE id, which
becomes its primary id, keeps its first seen and replaces the stored row, and
a GHSA split into two CVEs gives both its first seen. A finding that comes
back after it was marked gone keeps its first seen too; the history records
the snapshot it came back in, and the rescan line counts it as reopened, not
new.
