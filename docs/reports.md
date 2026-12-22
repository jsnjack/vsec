# Reports

## vsec report

`vsec report <product>@<release>` (or `vsec report <product> <release>`)
prints the open findings of one saved release from the findings history in the
store. It reads nothing from the
network and needs no vulnerability data: it shows the findings as of the last
scan or rescan, and the header says when that was (`matched 2026-12-08 12:40
UTC`). Run `vsec update && vsec rescan` first for current findings. `vsec scan` prints the same layout for
any target ([scan.md](scan.md)), with a header that names the target and
whether it was saved. Each part of the release is named as the release
names it ([scan.md](scan.md#releases)), also when another release or an
image pattern read the same image under another name.

The report leads with what the product can fix. *Fixable* is an open
vulnerability with a released fix the product can take: an upgrade of a
package it pins, a newer Go toolchain, a rebuild of an RPM it builds itself,
or a rebuild of the image with the distribution's updates. That is the number
to keep at 0. *No fix yet* is every other open vulnerability: the
distribution has not shipped its fix, the package is bundled in someone
else's RPM and waits for that RPM's update, or nobody has released a fix.
Together they are the open vulnerabilities, in every output.

Layout, in grm's style: a header with the release and data snapshot, the fix
plan, what has no fix yet, what does not count, then the result line.

```
  product-a v1.4.2 · commit aaa2dfb · 20 images · snapshot 2026-12-08 12:40 UTC

  Fixable 24 · 4 changes
    Change                                                 Step     Fixes  Worst     Found in
    certifi 2026.6.17 → 2026.10.18                         minor        1  Critical  python · worker  GHSA-6q48-6c7w-9gw2
    Build with Go 1.27.5                                   patch       12  High      go-stdlib · gateway and 6 other images  CVE-2026-56857…
    Rebuild with the distribution's updates: curl, expat   rebuild     10  High      rpm · worker and 11 other images  FEDORA-2026-2f88b83676…
    glob 13.0.6 → 14.0.6                                   major        1  Medium    npm · web  CVE-2026-118773

  No fix yet 14 · 2 packages
    Package                 Waits for                                               Vulns  Worst  Found in
    libxml2 2.12.10-6.fc44  a Fedora update, fixed upstream in 2.15.4                   9  High   rpm · worker and 19 other images  CVE-2026-6732…
    tar 7.5.22              an RPM update of nodejs22-npm, fixed upstream in 8.0.2      5  High   npm · web  CVE-2026-59873…

  Not counted 1 · not shipped, not used or not affected
    Package                   Vulnerability  Status        Found in
    golang.org/x/net v0.59.0  GO-2026-6603   not affected  go · gateway

  ! 24 fixable by 4 changes · 14 with no fix yet · 38 open vulnerabilities in 20 images · 1 not affected (vulnerable code not used)
```

- A change is one thing to do, with every vulnerability it fixes. It names
  the version that fixes all of them, the highest of their fixed versions.
  One upgrade of a package covers each version of it found, and one newer Go
  every binary built with an older one. All distribution updates are one
  change, because one rebuild installs them.
- "held back by rimraf 5.0.5, which needs ^10.3.7" under a change to glob
  means that rimraf does not allow the new version: the upgrade fails, or
  leaves the old copy in place, until both move. vsec knows it for Python
  packages installed in an image or pinned in `poetry.lock` or `pdm.lock`, and
  for npm packages in `package-lock.json`, `yarn.lock` and `bun.lock`
  ([inventory.md](inventory.md#what-needs-a-package)).
- Step says how far the version moves: `patch`, `minor` or `major`, the
  largest of the versions found, or `rebuild`.
- No fix yet has one line per package version, with what the fix waits for:
  a Fedora update, an update of the RPM that bundles the package, a release
  (the fix is a Go commit no release contains), or a fix nobody has
  published. "fixed upstream in" names the upstream version when the data
  has one, and "N won't fix" counts those the distribution has decided not
  to fix.
- Both are ordered by known exploited, then the worst severity, then how
  many vulnerabilities they hold.
- Every count is of the HTML report's rows: one package version and one
  vulnerability wherever it was found, an RPM update's ids together and the
  binary packages of one source package together. The CI summary and the
  `result=` line count the same way.
- The result line is a pass (✓) when nothing is fixable, also with
  vulnerabilities that have no fix yet, and a warning (!) otherwise.
- Ids link to their explanation, on terminals that support links (OSC 8) and
  in the Markdown summary: CVE ids to NVD, or to Red Hat while NVD
  does not have them, `GHSA-` to GitHub, `GO-` to
  pkg.go.dev, `FEDORA-` to Bodhi, Red Hat errata to Red Hat, any other id to
  OSV.
- "no Fedora fix yet" in the HTML report is a CVE that someone names for a
  Fedora RPM and no Fedora update for the release fixes
  ([matching.md](matching.md#fedora-vulnerabilities-with-no-fix-yet)); the
  TSV has `fix_state` `no-fix` with `data` `fedora` for it. When Fedora is
  testing an update that fixes it, the page shows "fix in testing" and the
  date to expect it, and "Waits for" says "a Fedora update, in testing,
  expected about 2026-12-18"
  ([matching.md](matching.md#when-the-fix-comes)). It counts as fixable only
  once the update is stable.
- Not counted: "not affected" is govulncheck's finding that the vulnerable
  code is not used, "not shipped" a package only tests or development use,
  and "not used" a package on a host that nothing uses, such as a kernel that
  does not run ([matching.md](matching.md#labels)).
- Found in: the ecosystem and the files or images: two by name, or the first
  and how many other files or images, then the ids, an RPM fix's advisory
  first. When every finding has the same place, as in a scan of one image, it
  is left out, because the header names it.
- A vulnerability open in one image and not open in another, such as one
  whose code govulncheck found unused there, is open: its status, advisory
  and places are those of its open findings, and only those places count in
  the result line.
- On a terminal, rows longer than its width are cut with `…` instead of
  wrapping.
- Names, versions and paths come from the scanned files, so every report
  prints a control character in them, such as the escape that starts a
  terminal sequence, as a space.
- Without a terminal or in CI: one TSV row per finding with a header row on
  stdout, a `result=` logfmt line on stderr, and a Markdown summary appended to
  `$WAKE_SUMMARY` and `$GITHUB_STEP_SUMMARY` ([ci.md](ci.md)). TSV
  (tab-separated values) is for scripts and spreadsheets;
  `--format tsv` prints it on a terminal too.

### Showing some ecosystems

`--ecosystem` on `scan` (or `vsec` without a command) and `report` shows only
the findings of the named ecosystems, such as the OS packages of an image
when a customer's report covers only those:

```
vsec registry.example.com/shop/web:v1.4.2 --ecosystem rpm
vsec report shop@v1.4.2 --ecosystem go,python
```

- It changes what is shown, never what is read: a scan reads and saves the
  same inventories with or without it, because `rescan` and releases need
  them whole.
- The table, the TSV and the CI summary hold only those ecosystems. The
  result line counts the open vulnerabilities left out
  (`412 open vulnerabilities in other ecosystems not shown`), and so do the
  summary and the `result=` line (`ecosystems=rpm hidden_open=412`), so a
  filtered report never looks complete.
- The HTML report holds every row and opens with those ecosystems selected
  in its Ecosystem filter; Clear filters shows the others. Its cards,
  risk map and Where table count the ecosystems the filter shows, so they open
  with the result line's numbers.
- The names are those of the ecosystem column: `rpm`, `python`, `npm`, `go`,
  `go-stdlib` and the others in [inventory.md](inventory.md), or a Syft
  package type such as `terraform`. `go` includes `go-stdlib`. Several are
  separated by commas or given in several flags; an unknown name is an error
  that lists them.

### Writing the findings to files

`--output FILE` (`-o`) on `scan` (or `vsec` without a command), `report` and
`diff` also writes the findings to FILE, whatever stdout gets: the table or
the TSV is printed as before. The name gives the format: `FILE.html` the HTML
page, `FILE.json` the [fix plan](#the-fix-plan-as-json), `FILE.tsv` the TSV.
The flag can be repeated.

```
vsec registry.example.com/shop/web:v1.4.2 -o web.html            # the table, and the page in web.html
vsec report shop@v1.4.2 -o shop-v1.4.2.html -o shop-v1.4.2.tsv  # both files
```

- Each file holds what its format holds on stdout: a TSV file the
  ecosystems `--ecosystem` shows, a page every row with those preselected.
- The names are checked before anything is read: a name that does not end in
  `.html`, `.json` or `.tsv`, a directory or a missing directory is an error. A format
  name such as `html` or `json` is refused as well, because Grype and Syft
  take `-o` for the format; `--html` or `--format` chooses what stdout gets.
- Each file is written to a temporary file beside it and renamed when
  complete, so a failed or cancelled run keeps the earlier file whole, where
  `> file` empties it before vsec starts. A new file gets the permissions `>`
  would give, an existing one keeps its own, and a symbolic link keeps
  pointing to the file it names.
- On a terminal each file is named after the findings, as a link, and is not
  opened in the browser. Without one, each is a task line before the result
  line: `ok task=output:web.html format=html`. A file that cannot be written
  fails the command after the findings are printed: exit status 1.

### The fix plan as JSON

`--format json` on `scan` (or `vsec` without a command) and `report`, and
`-o FILE.json`, print the fix plan for scripts and coding agents: the same two
lists as the table, with each vulnerability once. The TSV has every finding in
every image, which for a release of 24 images was 964 KB and more than an
agent can read; its JSON was 17 KB.

```
{
"target": "shop v1.4.2",
"complete": true,
"data_as_of": "2026-12-08T12:40:00Z",
"counts": {"fixable":3,"changes":2,"no_fix_yet":1,"open":4},
"fix": [
{"change":"glob 13.0.6 → 14.0.6","ecosystem":"npm","package":"glob","from":["13.0.6"],"to":"14.0.6","step":"major","found_in":[{"location":"web","files":["/node_modules/glob/package.json"]}],"fixes":[{"id":"CVE-2026-118773","other_ids":["GHSA-3g3m-2fjr-6pw4"],"severity":"high","epss":0.00465}]},
…
],
"no_fix_yet": [
{"package":"glibc","version":"2.43-9.fc44","ecosystem":"rpm","waits_for":"a Fedora update, fixed upstream in 2.45","severity":"high","vulnerabilities":["CVE-2026-84243"]}
],
"warnings": [],
"failures": []
}
```

- `complete` is false when a part of the target could not be read; `failures`
  says which, and the exit status is 1. A base image that could not be read
  makes it false too, but `warnings` names it and the exit status stays 0.
- `data_as_of` is when the vulnerability data is from; for `report`, when the
  release was last matched.
- `counts` count as every output does, one package version and one
  vulnerability. `fixes` names each vulnerability once, also when the change
  replaces two versions that both have it, so it can be shorter.
- `fix` holds the changes in the order of the table, known exploited and most
  severe first. `to` is the lowest version that fixes everything in `fixes`; a
  newer one is fine, such as one that another change requires. It is a stable
  release unless the installed version is a pre-release or no stable one has
  the fix ([matching.md](matching.md#fixed-versions)). `step` is `rebuild`,
  `patch`, `minor`, `major`, or `upgrade` when the versions do not compare. A
  rebuild has `packages` instead of `package`, `from` and `to`. `rpm` names the
  RPM of the product that the package is built into.
- `found_in` names the places as the TSV's `location` does, `source` for the
  repository, with the files the package was found in: the lockfile or
  `go.mod` for a repository, the installed file for an image.
- `needed_by` names the packages that need the one the change upgrades, with
  the range each declares in `requires` (`*` for any version).
  `"allows_fix": false` means the range does not allow `to`, so that package
  has to be upgraded as well. `allows_fix` is left out when it is not known:
  `uv.lock` and `pnpm-lock.yaml` record no range, and a `marker` limits a
  requirement to some environments. Without `needed_by`, nothing recorded
  what needs the package, as for npm packages in an image; Go needs none,
  because `go get` raises what the new version requires.
- `no_fix_yet` holds the packages no change can fix yet. `severity` is the
  worst of their vulnerabilities.
- `kev`, `epss`, `other_ids`, `rpm`, `files` and `needed_by` are left out
  when empty.
- With `--ecosystem`, `ecosystems` names those shown and `hidden_open` counts
  the open vulnerabilities left out.
- Each change and each package is one line, so `head`, `grep` and tools that
  cut long files keep whole entries.
- It has no advisory text: anyone can publish an advisory, and an agent could
  take instructions in one for its own. It has no install command either,
  because which one is right depends on the project's package manager and on
  what needs the package.

`vsec --help` tells an agent how to work through it: make the first change,
run the tests, scan again, until `fix` is empty. `vsec diff` has no JSON,
because a comparison has no fix plan.

### Failing on fixable vulnerabilities

`--fail-on fixable` on `scan` and `report` exits with status 1 while anything
is fixable, after printing everything as usual. The `result=` line is then
`result=failed` with `error="--fail-on fixable: 3 fixable by 2 changes"`.
It also fails when a base image could not be read
(`could not read 1 base image: …`), because what is fixable in it is then
unknown. Vulnerabilities with no fix yet never fail it, because nothing the product
changes would clear them. With `--ecosystem` it counts only those ecosystems.
Without the flag the exit status is 0 also with fixable vulnerabilities.

### The HTML report

`--html` (or `--format html`) on `scan` (or `vsec` without a command) or
`report` writes the findings as one page to read in a browser. On a terminal it is saved as
`~/.cache/vsec/reports/<target>.html`, such as `product-a-v1.4.2.html`, and
opened in the desktop's browser; the result line and the page's path follow.
Without a desktop, as over SSH, the path is printed to open by hand. When
stdout is not a terminal the page is written to stdout, as in CI:
`vsec report product-a v1.4.2 --html > report.html`. `vsec diff --html A B`
writes the same page for a comparison ([diff.md](diff.md#the-html-page)). To
keep the page and still see the table, write it to a file with `-o`
([Writing the findings to files](#writing-the-findings-to-files)).

The page is for security engineers deciding what to fix first. From the top:

- Cards: Fixable, with the goal 0; No fix yet; Overdue (with deadlines); and
  Not affected, each with its rows by severity. A click shows a card's rows in
  the table.
- A risk map: the rows of the chosen status by severity and probability
  (likely, possible, unlikely, not scored; [matching.md](matching.md#risk)),
  so the fixable ones unless another status is chosen. A click on a cell
  shows its rows.
- The table of vulnerabilities, which opens with the fixable ones. The page
  has no fix plan: an opened row says how to fix it, which packages need the
  one to upgrade and which of them hold it back. The terminal, the CI summary
  and the JSON group the rows by change.
- No fix yet: the packages that wait for a fix, and for what. A click shows
  their vulnerabilities.
- Where, Packages, Scanned and How to read this page, described below.

Cards, statuses, chips and risk map all count table rows, so each number
matches the rows a click shows. They count the ecosystems the Ecosystem
filter shows, and change with it.

Each row of the table answers what the vulnerability is, what an attack does,
how likely an attack is and how to fix it; a click opens the evidence behind
it. It gives no verdict such as "act now" ([matching.md](matching.md#risk)).
The binary packages of one distribution source package share a row (curl and
libcurl4), because one update fixes them. The columns and the sections below
the table:

- Severity, as the record that matched rates it, with who rated it on hover
  (Debian, GitHub, Fedora, NVD), and the CVSS base score. When the score
  falls in another band, it names its source: "Negligible NVD 6.5", or
  "CNA" for the CVE's own numbering authority.
- The vulnerability's id and the first sentence of its description.
- Impact: what an attack could do (full compromise, disclosure, tampering,
  denial of service, partial or not) and who can attack (remote and
  unauthenticated, remote with a login or a user's action, adjacent network,
  local, physical), with "hard to exploit" for high attack complexity. It
  comes from the CVSS vector, so it describes the vulnerability wherever it
  occurs, not the product; a hover explains each word.
- Affected: how strongly the product is affected, from the strongest
  evidence there is. "Confirmed, code called" when govulncheck traced a call
  from the Go source to the vulnerable function; "Likely, code in the binary"
  when a Go binary contains it, which the Go linker keeps only when something
  can reach it; "Unknown, code not checked" when only the installed version
  is in the vulnerable range, which is all vsec knows for packages other
  than Go and for Go advisories missing from the Go vulnerability database.
  Python and npm advisories do not name the vulnerable function, so no tool
  can check calls for them without rules of its own. The other tabs show "Not affected, code not used", "Not
  affected, CVE rejected" and "Not shipped".
- Probability: "exploited" when CISA lists the vulnerability as known
  exploited; otherwise EPSS, the chance of exploitation anywhere in the next
  30 days, with its percentile among all scored CVEs and a bar. A
  vulnerability without a CVE id shows "not scored". The table sorts by it:
  known exploited first, then by EPSS, then by severity.
- Fix: the fixed version and its route, `rebuild` for a distribution package,
  which rebuilding the image with today's updates fixes, or `patch`, `minor`
  or `major` for the smallest upgrade. An open finding without a fix that is
  likely exploited, or critical or high, says "mitigate or replace".
- Found in: where it was found, one line for each kind of scan, such as
  "repo src/proxy/go.mod +2" and "image proxy +1". repo is the
  repository's lockfiles and go.mod files at the scanned commit, what the
  code requires; image is a container image, what is shipped, with the
  distribution's packages; file is one file or SBOM. An open row names only
  where it is open. Left out when the header names the only location.
- With deadlines set ([config.md](config.md#priority)), the deadline of each
  open finding of a saved scan, counted from when the findings history first
  had it, and whether it is overdue.
- Where: each image and the source files with their exposure, fixable and
  open rows, and the open ones by severity, the worst first, then by name; a
  click shows only that location. An image is named by
  the end of its path, `web:1`, or by as much more of it as tells apart
  images whose names end the same, `a/web:1` and `b/web:1`, here and in
  Found in.
- How to read this page: what each column means, and the EPSS threshold,
  exposure and deadlines in force.
- Filters by text, status (Fixable by default, No fix yet, All open, Not
  shipped, Not affected, All), probability, severity,
  affected, kind of scan (Repo, Images, Files, Host; when the scan read more than
  one), ecosystem, fix route, known exploited, overdue and location, with
  counts. A click on a chip shows only its rows, such as only rpm; more
  clicks add or remove chips of that filter, and removing the last shows all
  rows again. A count keeps the width of its largest value, so the chips stay
  in place while the filters change. They are kept in the page's URL, so a
  reload or a shared link keeps them. Columns sort on a click. A search word
  matches the start of a word, so "ws" finds the ws package and not "allows";
  a click on a package name shows only that package (`package:ws` in the
  search box).
- A click on a row shows the whole description, then:
  - Risk: whether the product is affected and the evidence; the severity
    and who rated it; the impact in the row's words with the CVSS levels
    behind them (confidentiality, integrity, availability); the attack in
    plain words, with what else it needs (a login, a user's action, high
    attack complexity as "hard to exploit") and whether it reaches beyond
    the vulnerable component; the CVSS vector and who scored it; KEV dates
    and ransomware use; EPSS with its percentile; the weakness types, named from
    MITRE's CWE list; a disputed CVE; and every id with its link.
  - Fix: what fixes it and when that fix was released, with the command that
    installs it (`go get`, `npm install`, `dnf upgrade -y --advisory=…`,
    `apt-get update && apt-get install -y --only-upgrade`) and a copy button.
    The command is left out when a package name, version or advisory in it
    holds anything but letters, digits and `. _ + : @ / ~ -`, or starts with
    another character than a letter, a digit or `@`: names come from the
    scanned images, and a crafted one must not add a shell command.
    Distribution commands run unattended in a Containerfile: dnf without a
    terminal answers no unless given `-y`, and container images ship without
    apt's package lists. For a distribution package, where to run it: in the
    Containerfile, by rebuilding on the current base image, or, for an image
    someone else builds, by moving to a newer tag. Without a fix, how to
    mitigate it or that the risk can be accepted; the deadline.
  - Where: each finding behind the row, with only the columns that add
    something: location, exposure, package, files (package databases are
    named as such, not listed), matchers and less precise data, whether the
    vulnerable code is used and, for a saved scan, when it was first seen.
- The Packages section: every package the scan read
  ([below](#the-packages-section)).
- The Scanned section: what the scan read and what it found there.

The page is self-contained: styles, script and data are inline, nothing loads
from the network, and it follows the system's light or dark theme. Package
names and paths come from scanned files, so the script puts them on the page
as text only.

### Looking up a vulnerability

A CVE, GHSA, GO, PYSEC or RUSTSEC id typed alone in the filter box filters
the rows like any other word. When no row has it, the page says why, as
`vsec explain` does ([explain.md](explain.md)). The answer begins with what
the vulnerability is: its severity and who rated it, the CVSS score, what an
attack does and needs, the description, and a link to the page that explains
it, NVD's or, while NVD does not have it, Red Hat's. The description is left
out, for the page's size, when every version is outside the affected range.

- The filters hide its rows: the page names how many, to clear the filters.
- On a page of `vsec scan`: the package versions its records name in each
  place, outside the affected range or in it but set aside by a rule, with
  the records that decided; or that no record of the data names it for a
  package these places ship, at any version. That can also mean the data
  does not know the id yet, so the page offers the `vsec explain` command
  that tells which. Where a place has a third-party RPM, the answer says
  that only what vsec found inside is checked, as a warning when it found
  nothing there or did not read it
  ([explain.md](explain.md#what-it-cannot-tell)).
- On a page of `vsec report` or `vsec diff`: the `vsec explain` command
  that answers it, for each side of a comparison, whose images share their
  names. A report's page shows the findings as of its last scan, without the
  records behind them.

For this, `vsec scan --html` and `-o FILE.html` keep every record the
matchers read for a package the scan found, at any version, and the page
carries them: two dozen images name about 1,500 vulnerabilities this way.
They are gzip-compressed in base64, about 60 KB where the JSON takes
500 KB, and unpacked with the browser's `DecompressionStream` at the first
search for an id. Only the page needs them: a scan that writes no page reads
no records, and so takes no longer.

### The Packages section

The page lists every package the scan read, in every ecosystem: the
packages each image installs, each lockfile pins and each Go binary links,
and the software vsec found inside third-party RPMs. Each package version
is one row, with its ecosystem, the RPM that installed it for a language
package, whether only tests, development or the build use it, its open
vulnerabilities (a click shows them in the table), where it was found and
the files it was read from. 24 images shipped 4,657 packages but only 868
package versions, so the list adds about 130 KB to the page.

Filters by words in the name, version, RPM or a file, by ecosystem, by
location and to the versions with open vulnerabilities; columns sort on a
click. A file's package count in the Scanned section lists the packages
read from that file, such as everything a `package-lock.json` pins. The
list shows 300 rows until asked for all. `vsec report` rebuilds it from the
release's saved inventories; `vsec diff` has none.

### The Scanned section

Every report says what the scan read, so a reader can tell whether something
was missed: each place it read, what it skipped there, and every file it
found packages in. `vsec report` rebuilds it from the release's saved
inventories.

A place is the host, an image with its digest, a repository at a commit, a
directory or a file. Skipped are the paths a host scan leaves out that exist
on the machine, such as `/home` and network mounts
([scan.md](scan.md#the-host)), and what git ignores in a directory. Each
place says where its SBOM came from: from the archive with the date it was
saved, or taken by this scan, saved or not; the HTML page shows its archive
directory and key on hover ([scan.md](scan.md#what-is-saved)).

The files are the distribution's package database (RPM, dpkg or apk), each
Go binary, each lockfile, each npm `package.json` and each Python package's
metadata directory, with the packages found in each; a Go binary's standard library counts among its Go
packages. A package whose files belong to an RPM names it: Fedora's data
decides the vulnerabilities it names for the RPM, the package's own
advisories the rest ([matching.md](matching.md#filters)), and govulncheck
still checks a Go binary. The files of one RPM share a line under their common
directory, such as the 196 `package.json` files Fedora's `nodejs22-npm`
bundles in `/usr/lib/node_modules_22/npm/`, and still count as files.

Each RPM the distribution did not build has a line of its own, `RPM
nginx-custom 1.31.9-1.fc44`, that names its vendor, the software vsec found
inside it and the packages its files hold; it is marked when vsec found
nothing it knows there or did not read it
([inventory.md](inventory.md#third-party-rpms)). A file such an RPM owns is
checked like any other, not "only the RPM": no distribution's data names
the RPM to stand for it.

On a host, an image or a release the files are hundreds, so the terminal and
the CI summary give one line per ecosystem, and the HTML report lists every
file in a collapsed section per ecosystem, its directory (such as the
`node_modules` or `site-packages` that holds it) in grey. The browser's
find-in-page opens the section with the match.

```
  Scanned 905 files · 7,333 packages
    host  / · skipped /home, /root, /var/lib/containers and 16 more
    rpm           1 file · 3,126 packages
    python        256 files · 256 packages
    npm           553 files · 553 packages
    go            88 files · 3,388 packages
```

A scan of directories and repositories lists every file instead, grouped by
ecosystem ([scan.md](scan.md#directory-scans)): languages first, then other
ecosystems such as GitHub Actions, then base images, then one line for the
Containerfiles and compose files.

```
  Scanned 49 files, 4 base images · 4,499 packages
    source  ~/src/shop · skipped bin, dist, node_modules
    python       src/api/requirements_runtime.txt   93 packages    pins requirements_runtime.in
               ! tools/requirements.txt             1 package      1 not pinned, versions chosen at install time: boto3
    npm          src/package-lock.json              263 packages   45 more for development only, not shipped · pins console_ui/package.json, package.json
    go           src/proxy/app/go.mod               38 packages    checksums in go.sum
    actions      .github/workflows/codeql.yml       5 packages
    image        quay.io/fedora/fedora:44           147 packages   base image of src/api/Containerfile
    container    98 Containerfiles                                 4 base images read · 45 images built locally
```

Each lockfile shows its package count and the manifests it pins. The count
covers shipped packages; npm development dependencies and the modules only a Go
module's tests need follow as "more … not shipped". `!` marks
what the scan cannot check: requirements without a pinned version, manifests
without a lockfile, a base image that could not be read or comes from a
variable without a default.

Other formats (CSV, OpenVEX) and other filters come later
([roadmap.md](roadmap.md)).

## Later

The designs below describe how later commands fit; none is in the first
version.

### Answering a customer's scan

Input: the customer's report as CSV or Trivy JSON, with at least a
vulnerability id and a package per row. Each row gets one answer with its
evidence:

| Answer | Evidence |
|---|---|
| Present, fix planned | The finding, its fixed version, and whether the fix is already merged on the main branch |
| Fixed in release X | The first release without it |
| Fixed by backport in the installed build | The Fedora update and build that fixed it, although the upstream version number is older |
| Not affected | govulncheck: vulnerable code not present; or an accepted risk with its justification |
| Not found in this release | The package or version is not in any inventory of the release |

The output is a table for support and an OpenVEX document for the customer.
`vsec explain` gives these answers for one id ([explain.md](explain.md)).

### Accepted risks

A TOML file in a repository that the company controls, changed only by
reviewed pull requests, so each entry has an author, an approver and a date:

```toml
[[accepted]]
vulnerability = "CVE-2026-8932"
scope = { product = "product-a", package = "curl", releases = ">=v5.70" }
status = "not_affected"           # OpenVEX status
justification = "vulnerable_code_not_in_execute_path"
reason = "curl is installed but never executed at runtime."
expires = 2027-03-31
```

Expired entries stop applying.

### Evidence bundle

CSV and JSON of all findings in a period with first seen, last seen, fixed in
release, time to fix and severity; the accepted risks in force; the data
snapshots used; and a manifest with the SHA-256 of every file.

### Static site

Built after each daily scan. Pages: products and releases with counts, one
page per release, one per vulnerability, trends, evidence downloads. No
server-side code; it is served behind an SSO proxy on the internal network.

Staff see everything. Customer sites come after that: the same build writes a
separate site per customer, containing only the releases that customer runs
and only shipped findings, without internal fields such as file paths and
Containerfile lines. The proxy gives each customer access to their own site.
