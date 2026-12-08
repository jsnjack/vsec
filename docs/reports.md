# Reports

## secscan report

`secscan report <product> <release>` prints the open findings of one saved
release from the findings history in the store. It reads nothing from the
network and needs no vulnerability data: it shows the findings as of the last
scan or rescan, and the header says when that was (`matched 2026-12-08 12:40
UTC`). Run `secscan update && secscan rescan` first for current findings. `secscan scan` prints the same layout for
any target ([scan.md](scan.md)), with a header that names the target and
whether it was saved.

Layout, in grm's style: a header with the release and data snapshot, then one
section per severity with its count, then the result line.

```
  product-a v1.4.2 · commit aaa2dfb · 20 images · snapshot 2026-12-08 12:40 UTC

  Critical 1
    certifi 2026.6.17          GHSA-6q48-6c7w-9gw2   → 2026.10.18   python · worker
  High 21
    curl 8.18.0-6.fc44         CVE-2026-11352 +8      → 8.18.0-9     rpm · FEDORA-2026-2f88b83676 · 12 images
    golang.org/x/net v0.59.0   GO-2026-6603           not present    go · gateway
    …
  Medium 40
    …

  ! 140 findings in 20 images · 3 not shipped · 8 not affected (Go code not present)
```

- One line per vulnerability and package version; `+8` counts the other ids of
  the same Fedora update, listed in `--debug` output for now.
- `→ version` is the fixed version; "not present" marks govulncheck's
  not-affected result, shown but not counted as open.
- Where a finding comes from: ecosystem, the Fedora update id for RPMs, and the
  images or files it was found in.
- Without a terminal or in CI: one TSV row per finding with a header row on
  stdout, a `result=` logfmt line on stderr, and a Markdown summary appended to
  `$WAKE_SUMMARY` and `$GITHUB_STEP_SUMMARY` ([ci.md](ci.md)).

Other formats (JSON, CSV, OpenVEX) and filters come later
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
