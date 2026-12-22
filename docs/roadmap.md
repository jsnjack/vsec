# Later commands and flags

Each of these waits for a real use before it is built. The designs in the other
documents describe how they fit; this list keeps them in one place.

| Command or flag | Purpose |
|---|---|
| `report --format csv\|openvex` | CSV and VEX statements |
| GitHub advisories as a source | Those newer than Grype's daily build ([design](design/github-advisories.md)) |
| `report --as-of DATE` | What was known about a release on a date |
| `report --shipped` | Only findings in what ships |
| `explain` over time | When each release gained and lost a vulnerability, from the findings history ([explain.md](explain.md)) |
| `diff` of saved releases | `vsec diff shop@v1.4.1 shop@v1.4.2`; [diff.md](diff.md#later) |
| `answer <product> <release> <scan-file>` | One answer with evidence per row of a customer's scanner report |
| `drift <product> <release>` | Differences between images and lockfiles at the same commit |
| `trend <product>` | Open findings per release over time |
| `evidence <product>` | ISO 27001 bundle with SHA-256 manifest |
| `site build` | Static report site; per-customer sites after that |
| `status` | Data ages and expired accepted risks without updating |
| Base image inventories | Daily scan of what the next release would ship |
| Source inventories on every push | CI runs `vsec scan` in each clean checkout of the main branch, for fixes merged but not released; needs a shared store |
| Back-fill | Inventories of every release still in the registry |
| Saved host history | `vsec /` saved per host (machine-id) by the hash of its inventory, rescanned and reported, for ISO 27001 evidence of fix times |
| Remote hosts | `vsec ssh://host`: os-release, `uname -r` and `rpm -qa` over SSH, matched where the data is, without vsec or its 3.6 GB database on the server |
| Processes on old libraries | After an upgrade, the processes still running a replaced library, as `dnf needs-restarting` finds them; needs root |
| Accepted risks | Reviewed TOML file, applied during matching, exported as OpenVEX |
| npm bundle contents from webpack stats | Exact shipped/build-only labels for bundled packages |
| `--fail-on SEVERITY` | Exit status 1 when findings reach a severity; `--fail-on fixable` exists |
| What needs an npm package in an image | Its `package.json` files name their dependencies, but Syft does not record them, so the fix plan cannot say what holds such a package back |
| MCP server | For agents without a shell; coding agents run the command and read `--format json` |
| `--allow-stale` | Report from stale data, marked as stale |
| `update --source NAME` | Refresh one source only |
| `scan --format csv\|cyclonedx` | Findings as CSV, or the SBOM of any target |
| `rescan <product>` | Rescan one product only |
| Other image platforms | Scan every platform of a multi-platform image, not only linux/amd64 |
| Settings for the layer cache and workers | Cache age and parallel image count, once the defaults are measured |
| Go call paths | govulncheck's source mode at the release commit: the call path to each vulnerable function, as evidence for "called but the input is trusted" |
| Direct or transitive dependency | Whether the product itself asks for a package, from its manifest; the fix plan knows only which other packages need it |
| Identifiers for third-party RPMs | vsec's own, where Syft's classifiers miss what an RPM holds: Chrome 159 and FFmpeg 9 builds were not recognised on a host with 55 such RPMs ([inventory.md](inventory.md#third-party-rpms)) |
| Package origin | Base image, our Containerfile or our lockfile, from Syft's layers: rebuild, or change our files |
| CISA Vulnrichment | SSVC exploitation (none, proof of concept, active) and automatable, for the priority |
| Red Hat VEX statements | Red Hat's "not affected" decisions and impact statements, which often apply to Fedora and AlmaLinux builds |
| Priority in the TSV and the CI summary | Once the HTML report's priorities have proved right |
