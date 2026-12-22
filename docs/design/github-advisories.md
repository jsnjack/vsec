# Design: GitHub advisories as a direct source

Status: for review, not built. [Decisions to make](#decisions-to-make) are at
the end.

vsec learns about npm, Python and most other language advisories from Grype's
database, which Anchore builds once a day. A repository on GitHub gets its
alert the same day. This source closes that gap by reading what GitHub
published since Grype's copy was taken.

[TOC]

## The gap, measured on 2026-12-22

- The newest Grype build was of 06:20 UTC, but its GitHub data was captured at
  00:19 UTC. An advisory published at 00:26 missed it by seven minutes, and
  five more came between 18:48 and 19:48. vsec knew none of the six at 20:28.
- The delay is therefore up to a day plus the build time of about six hours.
- Between the capture and about 20:50 GitHub changed 121 reviewed advisories;
  88 of them were not in Grype's database at all.
- Of the 1,026 active advisories changed in the five weeks before the capture,
  Grype had every one. The gap is only delay, so the source needs only the
  newest advisories, never GitHub's whole list.

## Incremental updates

`GET https://api.github.com/advisories` returns reviewed advisories with
their packages, affected ranges, first patched versions, CVSS, CWEs, EPSS and
CVE id.

- **From when.** Grype's database records when it captured each provider
  (`providers.date_captured`). `vsec update` asks for
  `type=reviewed&sort=updated&direction=asc&modified=>=<capture − 1 hour>`,
  after the Grype database of the same update is installed. The hour covers
  changes made during the capture.
- **Between Grype builds** it continues from the newest `updated_at` it holds,
  again less an hour. `modified` covers new and changed advisories.
- **Clean-up.** When a new Grype build arrives, stored advisories not changed
  since its capture are deleted. The store holds a day or two of advisories.
- **Pages** hold 100 and follow the `Link` header's cursor. The position moves
  forward only when every page is read, so a failed run repeats rather than
  skips.
- **Size.** 100 advisories took 1 to 1.7 seconds and 0.6 to 0.8 MB. A normal
  run reads one or two pages. The busiest of the last 36 days changed 124.
  Grype data at its five-day limit would need a handful.
- **Withdrawn** advisories arrive as changes with `withdrawn_at`, and remove
  the finding, also when Grype still has it as active.

## Rate limits and authentication

| | Requests an hour |
|---|---|
| Without a login, per IP address | 60 |
| With a token | 5,000 |

An update takes one to three requests and runs at most every four hours on
one machine, so no token is needed. vsec uses `GITHUB_TOKEN` or `GH_TOKEN` when
set, for CI machines that share an address. It never runs `gh` or reads its
saved login: a scanner should not use a person's credentials without being
told to. A token needs no permissions, because the data is public, and is sent
only to `api.github.com`.

On 403 or 429 the source reads `Retry-After` and `X-RateLimit-Reset`. A wait
of up to a minute is taken; a longer one fails the source with the reset time
and "set GITHUB_TOKEN" as the fix.

## Matching

The advisories are written into a small database in Grype's own format beside
the main one, with Grype's writer, and Grype's matchers read both through one
provider. Version comparison, aliases, `explain` and the page's lookup then
work as they do now. The alternative, comparing GitHub's ranges in vsec, would
be a second version comparison that can disagree with Grype's.

## Duplicates with Grype

- The GHSA id is the key. When both have an advisory, the one with the later
  change wins whole: ranges are never merged, because a corrected range must
  replace the wrong one.
- A GHSA with a CVE id joins NVD's and Go's records through the alias graph,
  as now. A new Go advisory without aliases is joined through its
  golang/vulndb link (`findings.GoReportOf`).
- When Grype's next build brings the advisory, the finding has the same ids,
  so the history keeps its first seen date and nothing is reported as new.
- For Go, govulncheck still decides whether the code is present. Until
  vuln.go.dev has the entry, reachability is "unknown".
- GitHub lists some advisories without a fixed version. They are "no fix yet",
  as from Grype.

## Failure

The source is an addition to a complete base, so a failure must not stop
scans. `vsec update` reports it as failed and exits 1, as for the other advisory sources; a
scan goes on with a warning that names the time up to which GitHub's
advisories are known. Its version is part of the data key, so `rescan`
matches again when an advisory changed.

The delay is at most the time between two updates: up to six hours with a job
that runs every six hours. Running it more often is a matter of `max_age` and
the schedule, not of this design.

## Decisions to make

1. Reviewed advisories only, as proposed? GitHub also lists malware packages
   separately (`type=malware`); Grype's copy has them a day later.
2. All ecosystems, as proposed, or npm, Python and Go first? All cost the same
   requests, but only those three have been checked against real products.
3. Is a delay of up to six hours enough, or should this source alone refresh
   hourly?
