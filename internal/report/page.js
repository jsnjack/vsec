(function () {
  "use strict";

  // Everything from DATA is put on the page as text: package names and paths
  // come from scanned images and files.
  const D = DATA;
  const SEV = ["critical", "high", "medium", "low", "negligible", "unknown"];
  const SEV_RANK = { critical: 5, high: 4, medium: 3, low: 2, negligible: 1, unknown: 0 };
  const SEV_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", negligible: "Negligible", unknown: "Unknown" };
  const SEV_VAR = { critical: "--critical", high: "--high", medium: "--medium", low: "--low", negligible: "--unknown", unknown: "--unknown" };
  const PRI = ["act-now", "next-release", "track", "not-affected"];
  const PRI_RANK = { "act-now": 3, "next-release": 2, track: 1, "not-affected": 0 };
  const PRI_LABEL = { "act-now": "Act now", "next-release": "Next release", track: "Track", "not-affected": "Not affected" };
  const PRI_VAR = { "act-now": "--critical", "next-release": "--high", track: "--low", "not-affected": "--unknown" };
  const PRI_HINT = {
    "act-now": "Exploited, in an image the internet may reach: fix and release outside the normal schedule",
    "next-release": "Fix before the next release",
    track: "Fix with the routine rebuild or upgrade, or accept the risk with a reason",
    "not-affected": "No action: not shipped, vulnerable code not used, or CVE rejected",
  };
  const STATES = [["open", "Open"], ["not-shipped", "Not shipped"], ["not-affected", "Not affected"], ["all", "All"]];
  const EPSS_STEPS = [[0, "any"], [0.001, "≥ 0.1%"], [0.01, "≥ 1%"], [0.1, "≥ 10%"], [0.5, "≥ 50%"]];
  const FIXES = [["", "Any fix state"], ["released", "Released fix"], ["rebuild", "Rebuild with updates"], ["patch", "Patch upgrade"],
    ["minor", "Minor upgrade"], ["major", "Major upgrade"], ["none", "No released fix"]];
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
        else if (k === "sev") e.style.setProperty("--c", "var(" + SEV_VAR[v] + ")");
        else if (k === "pri") e.style.setProperty("--c", "var(" + PRI_VAR[v] + ")");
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
  const priColor = (p) => "var(" + PRI_VAR[p] + ")";
  function percent(p) {
    const v = 100 * p + 1e-9; // 0.29 is 28.999… in floating point
    if (v >= 10) return Math.floor(v) + "%"; // rounded down: 0.9998 is not 100%
    if (v >= 1) return v.toFixed(1).replace(/\.0$/, "") + "%";
    if (v < 0.01) return "<0.01%";
    return v.toFixed(2) + "%";
  }
  function ordinal(n) {
    const s = ["th", "st", "nd", "rd"], v = n % 100;
    return n + (s[(v - 20) % 10] || s[v] || s[0]);
  }
  const percentile = (p) => ordinal(Math.floor(100 * p)) + " percentile";

  function link(id, cls) {
    const url = D.urls[id];
    if (!url) return el("span", { class: cls, text: id });
    return el("a", { class: cls, href: url, target: "_blank", rel: "noopener noreferrer", text: id, onclick: (e) => e.stopPropagation() });
  }
  function extLink(url, text) {
    return el("a", { href: url, target: "_blank", rel: "noopener noreferrer", text: text, onclick: (e) => e.stopPropagation() });
  }
  function pill(sev) {
    return el("span", { class: "sev-pill", sev: sev, text: SEV_LABEL[sev] });
  }
  function priPill(r) {
    return el("span", { class: "pri-pill pri-" + r.priority, pri: r.priority, title: PRI_HINT[r.priority] + (r.reasons && r.reasons.length ? "\n\nWhy: " + r.reasons.join(" · ") : ""), text: PRI_LABEL[r.priority] });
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

  // Rows with what filtering and sorting need.
  const rows = D.rows.map((r, i) => Object.assign({}, r, {
    index: i,
    rank: SEV_RANK[r.severity] ?? 0,
    prank: PRI_RANK[r.priority] ?? 0,
    text: [r.package, r.version, r.ecosystem, r.status, r.advisory || "", PRI_LABEL[r.priority] || "", ...(r.reasons || []),
      ...(r.details.cwes || []), ...r.ids, ...r.found, ...r.locations].join("\n").toLowerCase(),
  }));
  const ecosystems = [...new Set(rows.map((r) => r.ecosystem))].sort();
  const locations = D.locations;
  const locationLabel = Object.fromEntries(locations.map((l) => [l.name, l.label]));

  const defaults = () => ({ q: "", state: "open", pri: new Set(PRI), sev: new Set(SEV), eco: new Set(ecosystems), kev: false, overdue: false,
    epss: 0, fix: "", loc: "", sort: "priority", dir: -1 });
  let state = defaults();
  const expanded = new Set();

  // The filters live in the URL's fragment, so a reload or a shared link keeps them.
  function saveHash() {
    const p = new URLSearchParams();
    const d = defaults();
    if (state.q) p.set("q", state.q);
    if (state.state !== d.state) p.set("state", state.state);
    if (state.pri.size !== PRI.length) p.set("pri", [...state.pri].join(","));
    if (state.sev.size !== SEV.length) p.set("sev", [...state.sev].join(","));
    if (state.eco.size !== ecosystems.length) p.set("eco", [...state.eco].join(","));
    if (state.kev) p.set("kev", "1");
    if (state.overdue) p.set("due", "1");
    if (state.epss) p.set("epss", String(state.epss));
    if (state.fix) p.set("fix", state.fix);
    if (state.loc) p.set("loc", state.loc);
    if (state.sort !== d.sort || state.dir !== d.dir) p.set("sort", (state.dir < 0 ? "-" : "") + state.sort);
    const s = p.toString();
    history.replaceState(null, "", s ? "#" + s : location.pathname + location.search);
  }
  function loadHash() {
    const p = new URLSearchParams(location.hash.slice(1));
    const s = defaults();
    if (p.has("q")) s.q = p.get("q");
    if (STATES.some(([k]) => k === p.get("state"))) s.state = p.get("state");
    if (p.has("pri")) s.pri = new Set(p.get("pri").split(",").filter((x) => PRI.includes(x)));
    if (p.has("sev")) s.sev = new Set(p.get("sev").split(",").filter((x) => SEV.includes(x)));
    if (p.has("eco")) s.eco = new Set(p.get("eco").split(",").filter((x) => ecosystems.includes(x)));
    s.kev = p.get("kev") === "1";
    s.overdue = p.get("due") === "1" && hasDeadlines;
    if (p.has("epss")) {
      const v = Number(p.get("epss"));
      if (EPSS_STEPS.some(([x]) => x === v)) s.epss = v;
    }
    if (p.has("fix")) {
      const v = p.get("fix") === "1" ? "released" : p.get("fix"); // fix=1: links from before the fix routes
      if (FIXES.some(([k]) => k === v)) s.fix = v;
    }
    if (p.has("loc") && locationLabel[p.get("loc")] !== undefined) s.loc = p.get("loc");
    if (p.has("sort")) {
      const v = p.get("sort");
      s.dir = v.startsWith("-") ? -1 : 1;
      s.sort = v.replace(/^-/, "");
    }
    state = s;
  }

  function fixPasses(r, fix) {
    switch (fix) {
      case "": return true;
      case "released": return r.fixable;
      case "none": return r.state === "open" && !r.fixable;
      default: return r.fix_route === fix;
    }
  }

  // passes reports whether r shows under the filters, leaving one out: the
  // chips of that filter count the rows each of its choices would show.
  function passes(r, skip) {
    if (skip !== "state" && state.state !== "all" && r.state !== state.state) return false;
    if (skip !== "pri" && !state.pri.has(r.priority)) return false;
    if (skip !== "sev" && !state.sev.has(r.severity)) return false;
    if (skip !== "eco" && !state.eco.has(r.ecosystem)) return false;
    if (skip !== "kev" && state.kev && !r.kev) return false;
    if (skip !== "overdue" && state.overdue && !r.overdue) return false;
    if (skip !== "epss" && state.epss && !((r.epss || 0) >= state.epss)) return false;
    if (skip !== "fix" && !fixPasses(r, state.fix)) return false;
    if (skip !== "loc" && state.loc && !r.locations.includes(state.loc)) return false;
    if (skip !== "q" && state.q) {
      for (const word of state.q.toLowerCase().split(/\s+/)) {
        if (word && !r.text.includes(word)) return false;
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
      case "found": c = a.found.length - b.found.length; break;
      case "epss": c = (a.epss || 0) - (b.epss || 0); break;
      case "severity": c = a.rank - b.rank || (a.state === "open") - (b.state === "open") || a.kev - b.kev; break;
      default: c = a.prank - b.prank || a.rank - b.rank || (a.epss || 0) - (b.epss || 0);
    }
    c *= state.dir;
    return c || b.prank - a.prank || b.rank - a.rank || a.package.localeCompare(b.package) || a.id.localeCompare(b.id);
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

  // Header, summary and the panels that do not change with the filters.
  function renderStatic() {
    $("title").textContent = D.title;
    $("details").replaceChildren(...D.details.map((d) => el("span", { text: d })));
    if (D.notes && D.notes.length) {
      $("notes").hidden = false;
      $("notes").replaceChildren(...D.notes.map((n) => el("li", { text: n })));
    }
    const c = D.counts;
    const legend = el("div", { class: "legend" });
    for (const s of SEV) {
      const n = c.by_severity[s] || 0;
      if (!n) continue;
      const dot = el("span", { class: "dot" });
      dot.style.background = sevColor(s);
      legend.append(el("button", { title: "Show only " + SEV_LABEL[s].toLowerCase() + " findings", onclick: changed(() => { state.sev = new Set([s]); state.state = "open"; }) }, dot, SEV_LABEL[s], el("b", { text: fmt(n) })));
    }
    const where = D.unit && c.open > 0 ? "in " + plural(c.locations, D.unit.replace(/s$/, ""), D.unit) + ", counted once in each" : "";
    const main = el("div", { class: "card main" + (c.open ? "" : " good") },
      el("span", { class: "label", text: "Open findings" }),
      el("span", { class: "value", text: fmt(c.open) }),
      where ? el("span", { class: "hint", text: where }) : el("span", { class: "hint", text: c.open ? "" : "Nothing to fix." }),
      c.open ? bar(c.by_severity, SEV, c.open, sevColor) : null, legend);
    const card = (label, value, hint, cls, onclick, pressed) => {
      const b = el("button", { class: "card " + (value ? cls : "zero"), onclick: changed(onclick), title: hint },
        el("span", { class: "label", text: label }), el("span", { class: "value", text: fmt(value) }), el("span", { class: "hint", text: hint }));
      cards.push([b, pressed]);
      return b;
    };
    const onlyPriority = (p) => () => {
      const on = state.pri.size === 1 && state.pri.has(p);
      state.pri = on ? new Set(PRI) : new Set([p]);
      if (!on) state.state = "open";
    };
    const pri = c.by_priority || {};
    const list = [
      card("Act now", pri["act-now"] || 0, "exploited, and the internet may reach the image", "act-now", onlyPriority("act-now"), () => state.pri.size === 1 && state.pri.has("act-now")),
      card("Next release", pri["next-release"] || 0, "fix before the next release ships", "next-release", onlyPriority("next-release"), () => state.pri.size === 1 && state.pri.has("next-release")),
      card("Known exploited", c.kev, "in CISA's catalog of exploited vulnerabilities", "kev", () => { state.kev = !state.kev; if (state.kev) state.state = "open"; }, () => state.kev),
    ];
    if (hasDeadlines) {
      list.push(card("Overdue", c.overdue, "open past the deadline for their severity", "overdue", () => { state.overdue = !state.overdue; if (state.overdue) state.state = "open"; }, () => state.overdue));
    }
    list.push(
      card("With a released fix", c.fixable, "of the open findings", "", () => { state.fix = state.fix === "released" ? "" : "released"; if (state.fix) state.state = "open"; }, () => state.fix === "released"),
      card("Not affected", c.not_shipped + c.not_present, plural(c.not_shipped, "not shipped", "not shipped") + " · " + fmt(c.not_present) + " vulnerable code not used", "",
        () => { state.state = state.state === "all" ? "open" : "all"; state.pri = state.state === "all" ? new Set(["not-affected"]) : new Set(PRI); }, () => state.state === "all" && state.pri.size === 1 && state.pri.has("not-affected")));
    $("summary").style.setProperty("--n", list.length);
    $("summary").replaceChildren(main, ...list);

    if (locations.length > 1) {
      $("locations-panel").hidden = false;
      const worst = locations[0];
      $("locations-hint").textContent = plural(locations.length, "location", "locations") + (worst.open ? " · most severe first: " + worst.label : "");
      const head = el("thead", null, el("tr", null, el("th", { text: "Location" }), el("th", { text: "Exposure" }), el("th", { class: "num", text: "Open" }), el("th", { text: "" }),
        ...["critical", "high", "medium", "low"].map((s) => el("th", { class: "num", text: SEV_LABEL[s] })), el("th", { class: "num", text: "KEV" })));
      const body = el("tbody");
      for (const l of locations) {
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
        body.append(el("tr", { class: "pick", title: "Show the findings in " + l.label, onclick: changed(() => { state.loc = l.name; $("findings").scrollIntoView({ behavior: "smooth" }); }) },
          el("td", { text: l.label }), el("td", { class: l.exposure ? "exposure-" + l.exposure : "muted", text: EXPOSURE_LABEL[l.exposure] || "not set" }), num(l.open), el("td", { class: "loc-bar-cell" }, lb),
          ...["critical", "high", "medium", "low"].map((s) => num(l.by_severity[s] || 0)), num(l.kev || 0)));
      }
      $("locations").replaceChildren(head, body);
    }

    renderPolicy();

    if (D.files && D.files.length) {
      $("files-panel").hidden = false;
      const files = D.files.filter((f) => f.ecosystem !== "container" && f.ecosystem !== "image").length;
      const pkgs = D.files.reduce((n, f) => n + Math.max(f.packages, 0), 0);
      $("files-hint").textContent = plural(files, "file", "files") + " · " + plural(pkgs, "package", "packages");
      const body = el("tbody");
      let last = "";
      for (const f of D.files) {
        body.append(el("tr", { class: f.warn ? "warn" : "" },
          el("td", { class: "muted", text: f.ecosystem === last ? "" : f.ecosystem }),
          el("td", { class: "file", text: f.path }),
          el("td", { class: "num", text: f.packages >= 0 ? fmt(f.packages) : "" }),
          el("td", { class: "muted", text: f.note || "" })));
        last = f.ecosystem;
      }
      $("files").replaceChildren(el("thead", null, el("tr", null, el("th", { text: "Ecosystem" }), el("th", { text: "File" }), el("th", { class: "num", text: "Packages" }), el("th", { text: "" }))), body);
    }

    $("footer").textContent = "Generated " + D.generated + (D.version ? " by secscan " + D.version : "") +
      ". The cards count each finding once per location; a table row is one package version and vulnerability, wherever it was found.";
  }

  // renderPolicy explains how priorities are decided, with the settings in force.
  function renderPolicy() {
    const p = D.policy || {};
    const threshold = p.epss ? percent(p.epss) : "";
    const exposure = p.exposure || {};
    const names = Object.keys(exposure).filter((k) => k !== "*").sort();
    $("policy-hint").textContent = "EPSS " + (threshold ? "≥ " + threshold : "not used") + " · " +
      (names.length || exposure["*"] ? plural(names.length, "image", "images") + " with an exposure" + (exposure["*"] ? ", the rest " + exposure["*"] : "") : "exposure not set") +
      " · " + (hasDeadlines ? "deadlines set" : "no deadlines");
    const rule = (pri, text) => el("li", null, el("span", { class: "pri-pill pri-" + pri, pri: pri, text: PRI_LABEL[pri] }), " ", text);
    const rules = el("ul", { class: "rules" },
      rule("act-now", "Known exploited (in CISA's KEV catalog)" + (threshold ? ", or EPSS at or above " + threshold : "") + ", in an image the internet may reach."),
      rule("next-release", "Exploited but in an internal image; or anyone on the network can exploit it without a login or a user's help, and it reads or changes data, or stops an internet-facing service. Without a CVSS vector: critical, or high in an image the internet may reach."),
      rule("track", "Everything else still open: no known exploitation, local access or a login needed, or partial impact. Fix it with the routine rebuild or upgrade, or accept the risk with a reason. A disputed CVE that is not known exploited stays here."),
      rule("not-affected", "Not shipped, vulnerable code not used (govulncheck), or the CVE was rejected."));
    const settings = el("dl", { class: "detail-grid" });
    const add = (term, ...value) => settings.append(el("dt", { text: term }), el("dd", null, ...value));
    add("Likely exploited", threshold ? "EPSS ≥ " + threshold + ": the chance of exploitation anywhere in the next 30 days" : "EPSS not used");
    if (names.length || exposure["*"]) {
      add("Exposure", names.map((n) => n + ": " + exposure[n]).join(" · ") + (exposure["*"] ? (names.length ? " · " : "") + "every other image: " + exposure["*"] : ""));
    } else {
      add("Exposure", "Not set, so every image counts as reachable from the internet. Set [priority.exposure] in .secscan.toml.");
    }
    if (hasDeadlines) {
      add("Deadlines", SEV.filter((s) => p.deadlines[s]).map((s) => SEV_LABEL[s] + " " + plural(p.deadlines[s], "day", "days")).join(" · ") + ", counted from when a saved release first had the finding");
    } else {
      add("Deadlines", "None. Set [priority.deadlines] to see what is overdue.");
    }
    $("policy").replaceChildren(rules, settings);
  }

  function renderControls() {
    $("q").value = state.q;
    $("states").replaceChildren(...STATES.map(([k, label]) => {
      const n = rows.filter((r) => (k === "all" || r.state === k) && passes(r, "state")).length;
      return el("button", { role: "radio", "aria-checked": String(state.state === k), onclick: changed(() => { state.state = k; }) }, label, el("span", { class: "n", text: fmt(n) }));
    }));
    $("priorities").replaceChildren(...PRI.map((p) => {
      const n = rows.filter((r) => r.priority === p && passes(r, "pri")).length;
      if (!n && !rows.some((r) => r.priority === p)) return null;
      return el("button", { class: "chip toggle", pri: p, "aria-pressed": String(state.pri.has(p)), title: PRI_HINT[p] + "\nClick: show or hide. Double-click: only this.",
        onclick: changed(() => { state.pri.has(p) ? state.pri.delete(p) : state.pri.add(p); }),
        ondblclick: changed(() => { state.pri = new Set([p]); }) },
      el("span", { class: "dot", style: "background: " + priColor(p) }), PRI_LABEL[p], el("span", { class: "n", text: fmt(n) }));
    }).filter(Boolean));
    $("severities").replaceChildren(...SEV.map((s) => {
      const n = rows.filter((r) => r.severity === s && passes(r, "sev")).length;
      if (!n && !rows.some((r) => r.severity === s)) return null;
      return el("button", { class: "chip toggle sev", sev: s, "aria-pressed": String(state.sev.has(s)), title: "Click: show or hide. Double-click: only this.",
        onclick: changed(() => { state.sev.has(s) ? state.sev.delete(s) : state.sev.add(s); }),
        ondblclick: changed(() => { state.sev = new Set([s]); }) },
      el("span", { class: "dot", style: "background: " + sevColor(s) }), SEV_LABEL[s], el("span", { class: "n", text: fmt(n) }));
    }).filter(Boolean));
    $("ecosystems").replaceChildren(...(ecosystems.length > 1 ? ecosystems.map((e) => {
      const n = rows.filter((r) => r.ecosystem === e && passes(r, "eco")).length;
      return el("button", { class: "chip toggle", "aria-pressed": String(state.eco.has(e)), title: "Click: show or hide. Double-click: only this.",
        onclick: changed(() => { state.eco.has(e) ? state.eco.delete(e) : state.eco.add(e); }),
        ondblclick: changed(() => { state.eco = new Set([e]); }) },
      e, el("span", { class: "n", text: fmt(n) }));
    }) : []));
    $("kev").setAttribute("aria-pressed", String(state.kev));
    $("kev").hidden = !rows.some((r) => r.kev);
    $("overdue").hidden = !hasDeadlines;
    $("overdue").setAttribute("aria-pressed", String(state.overdue));
    const epss = $("epss");
    epss.replaceChildren(...EPSS_STEPS.map(([v, label]) => {
      const n = rows.filter((r) => (!v || (r.epss || 0) >= v) && passes(r, "epss")).length;
      return el("option", { value: String(v), text: "EPSS " + label + "  (" + fmt(n) + ")" });
    }));
    epss.value = String(state.epss);
    epss.classList.toggle("active", !!state.epss);
    const fix = $("fix");
    fix.replaceChildren(...FIXES.map(([k, label]) => {
      const n = rows.filter((r) => fixPasses(r, k) && passes(r, "fix")).length;
      if (k && k !== "released" && k !== "none" && !rows.some((r) => r.fix_route === k)) return null;
      return el("option", { value: k, text: label + "  (" + fmt(n) + ")" });
    }).filter(Boolean));
    fix.value = state.fix;
    fix.classList.toggle("active", !!state.fix);
    const sel = $("location");
    sel.hidden = locations.length < 2;
    sel.replaceChildren(el("option", { value: "", text: "All locations" }),
      ...locations.map((l) => el("option", { value: l.name, text: l.label + (l.open ? "  (" + fmt(l.open) + " open)" : "") })));
    sel.value = state.loc;
    sel.classList.toggle("active", !!state.loc);
    for (const th of document.querySelectorAll("#findings th")) {
      if (th.dataset.sort === state.sort) th.setAttribute("aria-sort", state.dir < 0 ? "descending" : "ascending");
      else th.removeAttribute("aria-sort");
    }
    for (const [b, pressed] of cards) b.setAttribute("aria-pressed", String(!!pressed()));
  }

  function statusCell(r) {
    const td = el("td");
    if (r.status.startsWith("fixed in ")) {
      td.append(el("span", { class: "status-fix" }, el("span", { class: "muted", text: "fixed in " }), el("span", { class: "v", text: r.status.slice(9) })));
    } else if (r.state !== "open") {
      td.append(el("span", { class: "status-quiet", text: r.status }));
    } else {
      td.append(el("span", { class: "status-other", text: r.status }));
    }
    if (r.fix_route) td.append(el("span", { class: "route route-" + r.fix_route, title: ROUTE_HINT[r.fix_route], text: ROUTE_LABEL[r.fix_route] }));
    if (r.advisory) td.append(el("span", { class: "via muted" }, "via ", link(r.advisory)));
    if (r.due && r.state === "open") td.append(el("span", { class: "due" + (r.overdue ? " overdue" : ""), title: "Deadline " + r.due, text: dueText(r) }));
    return td;
  }

  function foundCell(r) {
    const td = el("td", { class: "found" });
    if (!r.found.length) return td;
    td.append(r.found[0]);
    if (r.found.length > 1) td.append(el("span", { class: "plus", title: r.found.join("\n"), text: "+" + fmt(r.found.length - 1) }));
    return td;
  }

  function epssCell(r) {
    const td = el("td", { class: "num epss" });
    if (!r.epss) {
      td.append(el("span", { class: "zero", title: "No EPSS score: the vulnerability has no CVE id, or FIRST has not scored it", text: "–" }));
      return td;
    }
    const p = r.details.epss_percentile;
    td.title = "Chance of exploitation in the next 30 days" + (p ? "; higher than " + Math.floor(100 * p) + "% of scored CVEs" : "");
    td.append(el("span", { class: "epss-v" + (r.epss >= (D.policy.epss || 1) ? " high" : ""), text: percent(r.epss) }));
    if (p) td.append(el("span", { class: "pct", text: ordinal(Math.floor(100 * p)) }));
    return td;
  }

  function detailRow(r) {
    const x = r.details || {};
    const dl = el("dl", { class: "detail-grid" });
    const add = (term, ...value) => dl.append(el("dt", { text: term }), el("dd", null, ...value));
    add("Priority", el("span", { class: "pri-pill pri-" + r.priority, pri: r.priority, text: PRI_LABEL[r.priority] }), " ", (r.reasons || []).join(" · "));
    if (x.description) add("Description", el("span", { class: "desc", text: x.description }));
    add("Identifiers", el("div", { class: "idlist" }, ...r.ids.map((id) => link(id))));
    if (x.status) add("CVE status", el("b", { text: x.status }), x.status === "disputed" ? ": the vendor or others dispute that this is a vulnerability" : "");
    if (x.attack) add("Attack", x.attack);
    if (x.impact) add("Impact", x.impact);
    if (x.cvss) add("CVSS", el("b", { text: String(x.cvss_score || "") }), " ", el("span", { class: "mono", text: x.cvss }), x.cvss_source ? el("span", { class: "muted", text: " · scored by " + x.cvss_source }) : null);
    if (x.cwes && x.cwes.length) {
      add("Weakness", el("div", { class: "idlist" }, ...x.cwes.map((c) => {
        const m = /^CWE-(\d+)/.exec(c);
        return m ? extLink("https://cwe.mitre.org/data/definitions/" + m[1] + ".html", c) : el("span", { text: c });
      })));
    }
    if (r.kev) {
      add("Known exploited", "Listed in ", extLink(KEV_URL, "CISA's Known Exploited Vulnerabilities catalog"),
        x.kev_added ? " since " + x.kev_added : "", x.kev_due ? " · CISA's deadline " + x.kev_due : "",
        x.ransomware ? el("b", { class: "ransom", text: " · used in ransomware campaigns" }) : "");
    }
    if (r.epss) add("EPSS", percent(r.epss) + " chance of exploitation in the next 30 days" + (x.epss_percentile ? ", higher than " + Math.floor(100 * x.epss_percentile) + "% of scored CVEs (" + percentile(x.epss_percentile) + ")" : ""));
    add("Status", r.status, r.advisory ? [" · ", link(r.advisory)] : null,
      r.fix_route ? el("span", { class: "muted", text: " · " + ROUTE_HINT[r.fix_route] }) : null);
    if (r.fix_date) add("Fix released", r.fix_date + " (" + daysAgo(r.fix_date) + ")");
    if (r.due) add("Deadline", r.due + " (" + dueText(r) + ")");
    const seen = r.findings.some((f) => f.first_seen);
    const due = r.findings.some((f) => f.due);
    const head = el("tr", null, ...["Location", "Exposure", "Files", "Priority", "Status", "Matched by", "Data", "Code", seen ? "First seen" : null, due ? "Deadline" : null]
      .filter(Boolean).map((h) => el("th", { text: h })));
    const body = el("tbody");
    for (const f of r.findings) {
      body.append(el("tr", null,
        el("td", { text: locationLabel[f.location] || f.location }),
        el("td", { class: f.exposure ? "" : "muted", text: EXPOSURE_LABEL[f.exposure] || "not set" }),
        el("td", { class: "paths", text: (f.paths || []).join("\n") }),
        el("td", { text: PRI_LABEL[f.priority] || "" }),
        el("td", { text: f.status + (f.id !== r.id ? " (" + f.id + ")" : "") }),
        el("td", { text: (f.matchers || []).join(", ") }),
        el("td", { text: DATA_LABEL[f.data] || f.data || "" }),
        el("td", { text: REACH[f.reachability] || "–" }),
        seen ? el("td", { text: f.first_seen || "" }) : null,
        due ? el("td", { text: f.due || "" }) : null));
    }
    const table = el("table", { class: "sub" }, el("thead", null, head), body);
    return el("tr", { class: "detail" }, el("td", { colspan: "7" }, dl, table));
  }

  function renderRows() {
    const shown = rows.filter((r) => passes(r)).sort(compare);
    const body = el("tbody");
    for (const r of shown) {
      const open = expanded.has(r.index);
      const vuln = el("td", null, link(r.id, "vid"));
      if (r.ids.length > 1) vuln.append(el("span", { class: "more", title: r.ids.slice(1).join("\n"), text: "+" + (r.ids.length - 1) + " more" }));
      if (r.kev) vuln.append(el("span", { class: "badge kev", title: "In CISA's Known Exploited Vulnerabilities catalog" + (r.details.ransomware ? "; used in ransomware campaigns" : ""), text: r.details.ransomware ? "KEV · ransomware" : "KEV" }));
      if (r.details.status === "disputed") vuln.append(el("span", { class: "badge nvd", title: "The vendor or others dispute that this is a vulnerability", text: "disputed" }));
      if (r.nvd) vuln.append(el("span", { class: "badge nvd", title: "Matched by NVD data, which is less precise than advisories", text: "NVD" }));
      const tr = el("tr", { class: "row" + (open ? " open-row" : "") + (r.state === "open" ? "" : " dim"), "aria-expanded": String(open),
        onclick: () => { open ? expanded.delete(r.index) : expanded.add(r.index); renderRows(); } },
      el("td", null, el("span", { class: "caret", text: "▶" }), " ", priPill(r)),
      el("td", null, pill(r.severity)),
      el("td", null, el("span", { class: "pkg", text: r.package }), el("span", { class: "ver", text: r.version }), el("span", { class: "eco", text: r.ecosystem })),
      vuln, epssCell(r), statusCell(r), foundCell(r));
      body.append(tr);
      if (open) body.append(detailRow(r));
    }
    $("findings").tBodies[0].replaceWith(body);
    $("showing").textContent = shown.length === rows.length ? "Showing all " + plural(rows.length, "row", "rows") : "Showing " + fmt(shown.length) + " of " + plural(rows.length, "row", "rows");
    const d = defaults();
    $("reset").hidden = !(state.q || state.state !== d.state || state.pri.size !== PRI.length || state.sev.size !== SEV.length || state.eco.size !== ecosystems.length ||
      state.kev || state.overdue || state.epss || state.fix || state.loc);
    const empty = $("empty");
    empty.hidden = shown.length > 0;
    if (!shown.length) {
      const none = state.state === "open" && D.counts.open === 0;
      empty.replaceChildren(el("b", { text: none ? "No open findings" : "No findings match these filters" }),
        none ? "Nothing shipped has a known vulnerability." : "Clear the filters to see every finding.");
    }
  }

  function render() {
    renderControls();
    renderRows();
  }

  $("q").addEventListener("input", () => { state.q = $("q").value.trim(); saveHash(); render(); });
  $("q").addEventListener("keydown", (e) => { if (e.key === "Escape") { $("q").value = ""; state.q = ""; saveHash(); render(); $("q").blur(); } });
  $("kev").addEventListener("click", changed(() => { state.kev = !state.kev; }));
  $("overdue").addEventListener("click", changed(() => { state.overdue = !state.overdue; }));
  $("epss").addEventListener("change", changed(() => { state.epss = Number($("epss").value) || 0; }));
  $("fix").addEventListener("change", changed(() => { state.fix = $("fix").value; }));
  $("location").addEventListener("change", changed(() => { state.loc = $("location").value; }));
  $("reset").addEventListener("click", changed(() => { const s = defaults(); s.sort = state.sort; s.dir = state.dir; state = s; }));
  for (const th of document.querySelectorAll("#findings th")) {
    th.addEventListener("click", changed(() => {
      const k = th.dataset.sort;
      if (state.sort === k) state.dir = -state.dir;
      else { state.sort = k; state.dir = ["priority", "severity", "found", "epss"].includes(k) ? -1 : 1; }
    }));
  }
  document.addEventListener("keydown", (e) => {
    if (e.key === "/" && document.activeElement !== $("q") && !e.ctrlKey && !e.metaKey) {
      e.preventDefault();
      $("q").focus();
    }
  });
  window.addEventListener("hashchange", () => { loadHash(); render(); });

  loadHash();
  renderStatic();
  render();
})();
