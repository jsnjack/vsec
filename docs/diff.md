# vsec diff

`vsec diff A B` scans two targets and prints the vulnerabilities B fixed,
those it added and those still open. A and B are any targets `vsec scan`
takes ([scan.md](scan.md#targets)):

```
vsec diff --base main                         # this branch against where it left main
vsec diff 'registry.example.com/shop/*:v1.4.1' 'registry.example.com/shop/*:v1.4.2'
vsec diff github.com/acme/shop@v1.4.1 github.com/acme/shop@v1.4.2
vsec diff github.com/acme/shop@main .        # the working copy against main as it is now
vsec diff --html 'registry.example.com/shop/*:v1.4.1' 'registry.example.com/shop/*:v1.4.2'
```

[TOC]

## Reviewing a branch

`vsec diff --base REF [B]` compares a branch with the commit where it left
REF, as a pull request's changes are shown: what the branch fixed, what it
added and what it still has. B is a directory of a clone, the current
directory when left out, and REF a branch, tag or commit of that clone.

```
gh pr checkout 123 && vsec diff --base main   # review a pull request
vsec diff --base origin/main --fail-on new    # a check on every pull request
vsec diff --base HEAD                         # what the uncommitted changes do
```

- **A is the merge base** of B's HEAD and REF (`git merge-base REF HEAD`),
  not REF's tip. Against the tip, every fix merged into REF after the branch
  was cut would read as new in B until the branch was rebased, and every
  vulnerability REF gained as fixed. After REF is merged into the branch, the
  merge base is the merged commit.
- **REF is read from the clone as it is.** vsec never fetches into it: run
  `git fetch` first, or the branch's merges of newer REF commits count as
  its own. A shallow clone, as CI checks out by default, may lack the
  history: vsec says so, and `git fetch --unshallow` (or `fetch-depth: 0` in
  GitHub Actions) fixes it.
- **A is the origin's commit.** It is scanned and saved as
  `REPO@COMMIT` of the clone's `origin` (`github.com/acme/shop@3f2a1bc…`),
  so the next branch from the same commit reads its SBOM from the archive.
  It is fetched into vsec's cache clone from B's clone, which holds it,
  never from the remote: a commit is the same wherever it is read, and a CI
  checkout keeps its login in its own config, where vsec's clone cannot use
  it. The git submodules its Go modules need come from the clone's own
  checkouts of them, or else from their addresses in `.gitmodules`
  ([scan.md](scan.md#submodules)). A clone without an `origin` is refused
  with the `REPO@COMMIT` to name instead.
- **B is the working copy**, uncommitted changes included, as `vsec .` scans
  it, and saved only when the clone is clean.
- The header names A with `merge base of B and main`.

## Failing a check

The exit status is 0 also when B added vulnerabilities. `--fail-on new`
makes it 1 then, after the rows are printed, so a pull request's check fails
on what the branch added and passes on what it only kept: the vulnerabilities
it shares with main are main's to fix. Without a terminal the result line
says `result=failed` with `error="--fail-on new: B adds 2 vulnerabilities"`.

It also fails when a base image of either side could not be read, with
`error="--fail-on new: could not read 1 base image: registry.example.com/shop/base:2"`.
The comparison then misses that image's vulnerabilities: with only the new
image of a changed `FROM` line unread, those of the old one count as fixed and
nothing as new. This holds also when both sides name the same unread image. A
base image that is built locally and never pushed is no such case when its
name has no registry and no tag, because vsec does not look it up
([scan.md](scan.md)). With a tag it is looked up on Docker Hub, which answers
401 both for a private image and for one it does not have, so it counts as
unread.

A base image from a variable without a default (`FROM ${BASE_IMAGE}`) counts as
unread when B uses it in more files than A, because a branch could otherwise
hide an image behind it. One that A has too does not count: a repository whose
build always gives the argument could never pass.

## Both sides on the same data

Findings are never stored. A scan keeps each target's SBOM when the target
has a key that fixes its contents (an image digest, a commit, a file's
SHA-256), and every scan matches the SBOMs against the newest vulnerability
data again. `diff` scans A, then B, with the same data, so each difference is
in what the targets contain, not in what was known when each was first
scanned: a CVE published between the two releases is open in both, not new
in B.

A side whose SBOMs are saved is read from the archive: two releases of 24
images each take about 10 seconds, registry lookups included. Anything else
is read now, as `vsec scan` reads it.

Stored results were considered and dropped: a stored list of findings is out
of date the day after, and comparing two stored lists mixes the data's
changes into the product's.

## Both sides read the same way

`vsec .` reads the base images that Containerfiles and compose files pull, and
`vsec REPO@REF` reads lockfiles only. When `diff` compares a repository at a
ref with a directory, as `--base` does, it reads the repository's base images
too. Otherwise every vulnerability of a base image would be new in B on a
branch that changed nothing.

- **They are read, not left out of B**, because a branch that changes a `FROM`
  line changes what the product ships: the old image's vulnerabilities are
  fixed and the new one's are new.
- **Each image reference is resolved once for both sides.** A tag such as
  `:44` that moves while `diff` runs names the same digest in A and B, so a
  rebuilt base image is never a difference. The base image is the one the tag
  names now, not the one it named when A was committed.
- **A base image the registry refuses** is a warning and missing on both sides
  that name it. When only one side names it, its vulnerabilities are missing
  there, so read the warning before the counts. `--fail-on new` fails in both
  cases ([Failing a check](#failing-a-check)).
- Two repositories (`diff REPO@A REPO@B`) are both read without base images,
  so a changed `FROM` line does not show there: compare with a directory, or
  compare the built images.

## What it prints

```
  Diff · both matched 2026-12-10 16:20 UTC against the data of 2026-12-10 13:31 UTC
  A  images.example.com/shop/*-production:v1.4.1 · 24 images found in images.example.com by tag v1.4.1 · 24 SBOMs from the archive
  B  images.example.com/shop/*-production:v1.4.2 · 24 images found in images.example.com by tag v1.4.2 · 24 SBOMs from the archive

    Severity  Package              A → B                          Vulnerability            Found in

  Fixed in B 32
    High      aiohttp              3.14.3 → 3.14.4                CVE-2026-111064          python · console_api, django
    Medium    rpm-sequoia          1.10.3-1.fc44 → 1.10.3-2.fc44  CVE-2026-115835 +5 more  rpm · FEDORA-2026-7f01dfa506 · frontend and 23 other images

  New in B 0

  Still open 42
    Critical  golang.org/x/net     v0.59.0 → same                 CVE-2026-78663           go · proxy and 4 other images

  ✓ 32 fixed · 0 new · 42 still open
```

- **A vulnerability is matched by its package and any of its ids**,
  whatever the package's version, so an upgrade that still has it is still
  open, with both versions. Ids include aliases and the golang/vulndb issue
  a Go report is numbered after, so a GHSA on one side matches its GO id on
  the other. An RPM row holds the CVEs of one advisory and matches by them,
  not by the advisory, because each Fedora release has its own: the same
  CVE in Fedora 43 and 44 is still open. The binary packages of one source
  package (curl and libcurl) match together, as the report groups them.
- **Counts are of vulnerabilities**, the rows of the HTML report: one
  package version and one vulnerability. A fixed one counts by its versions
  in A; a new or still open one by those in B, so new and still open add up
  to what `vsec B` reports as open.
- **`A → B`** gives the package's versions on each side: `none` where the
  side has no such package, `same` where both have the version.
- **Found in** names the locations: in A for a fixed vulnerability,
  otherwise in B. It adds why one that is not open on the other side is not:
  `not shipped in B`, `not affected in B`, or `no such package in B`.
- The result line is `!` when B added a vulnerability, `✓` otherwise. Still
  open ones are dim.

### The HTML page

`--html` (or `--format html`) writes the comparison as the HTML report's page
([reports.md](reports.md#the-html-report)), with the same rows as the table.
On a terminal it is saved as `~/.cache/vsec/reports/diff-<A>-<B>.html`,
named by each side's tag or ref (`diff-v1.4.1-v1.4.2.html`), and opened in
the browser; otherwise it is written to stdout. `-o diff.html` writes the
page to a file and keeps the table or the TSV
([reports.md](reports.md#writing-the-findings-to-files)).

- The header names A and B with their SBOMs, and the data both were matched
  against.
- Three cards count Fixed in B, New in B and Still open, by severity; a click
  on one, or the tabs above the table, shows only its rows.
- A Change column comes first, and the table opens sorted by it: new, then
  fixed, then still open. The Package column gives the versions in A → B.
- A fixed row is A's: Found in names A's locations, and Fix says why B no
  longer has it (`fixed by the upgrade`, `not shipped in B`, `no such package
  in B`). The other rows are B's, with B's fix.
- The filters, the details of each row and the Scanned section work as in a
  scan's page; Scanned lists the places of both sides with their SBOMs.

Without a terminal, as in CI, `diff` prints TSV on stdout, one row per
vulnerability with the column `change` (`fixed`, `new`, `open`), and the
result as logfmt on stderr ([ci.md](ci.md#diff)). `--format tsv` prints TSV
on a terminal too. It appends a Markdown summary to `$WAKE_SUMMARY` and
`$GITHUB_STEP_SUMMARY`: both sides, the counts, the new and fixed rows, and
the still open ones folded. The exit status is 0 also when B added
vulnerabilities, unless `--fail-on new` is set ([Failing a check](#failing-a-check)).

## Later

- A Where table that sets each image of A beside the same image of B.
- A release saved with `--as` as a side (`shop@v1.4.1`); until then, name its
  repository and images.
