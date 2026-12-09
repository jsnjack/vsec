(function () {
  "use strict";

  // Everything from DATA is put on the page as text: package names and paths
  // come from scanned images and files.
  const D = DATA;
  const SEV = ["critical", "high", "medium", "low", "negligible", "unknown"];
  const SEV_RANK = { critical: 5, high: 4, medium: 3, low: 2, negligible: 1, unknown: 0 };
  const SEV_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", negligible: "Negligible", unknown: "Unknown" };
  const SEV_VAR = { critical: "--critical", high: "--high", medium: "--medium", low: "--low", negligible: "--unknown", unknown: "--unknown" };
  const STATES = [["open", "Open"], ["not-shipped", "Not shipped"], ["not-affected", "Not affected"], ["all", "All"]];
  const KEV_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog";
  const REACH = { called: "vulnerable code called", present: "vulnerable code linked", "not-present": "vulnerable code not used" };
  const DATA_LABEL = { advisory: "advisory", nvd: "NVD (less precise)", fedora: "Fedora updates" };

  function el(tag, props, ...kids) {
    const e = document.createElement(tag);
    if (props) {
      for (const [k, v] of Object.entries(props)) {
        if (v === null || v === undefined || v === false) continue;
        if (k === "class") e.className = v;
        else if (k === "text") e.textContent = v;
        else if (k === "sev") e.style.setProperty("--c", "var(" + SEV_VAR[v] + ")");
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

  function link(id, cls) {
    const url = D.urls[id];
    if (!url) return el("span", { class: cls, text: id });
    return el("a", { class: cls, href: url, target: "_blank", rel: "noopener noreferrer", text: id, onclick: (e) => e.stopPropagation() });
  }
  function pill(sev) {
    return el("span", { class: "sev-pill", sev: sev, text: SEV_LABEL[sev] });
  }

  // Rows with what filtering and sorting need.
  const rows = D.rows.map((r, i) => Object.assign({}, r, {
    index: i,
    rank: SEV_RANK[r.severity] ?? 0,
    text: [r.package, r.version, r.ecosystem, r.status, r.advisory || "", ...r.ids, ...r.found, ...r.locations].join("\n").toLowerCase(),
  }));
  const ecosystems = [...new Set(rows.map((r) => r.ecosystem))].sort();
  const locations = D.locations;
  const locationLabel = Object.fromEntries(locations.map((l) => [l.name, l.label]));

  const defaults = () => ({ q: "", state: "open", sev: new Set(SEV), eco: new Set(ecosystems), kev: false, fixable: false, loc: "", sort: "severity", dir: -1 });
  let state = defaults();
  const expanded = new Set();

  // The filters live in the URL's fragment, so a reload or a shared link keeps them.
  function saveHash() {
    const p = new URLSearchParams();
    const d = defaults();
    if (state.q) p.set("q", state.q);
    if (state.state !== d.state) p.set("state", state.state);
    if (state.sev.size !== SEV.length) p.set("sev", [...state.sev].join(","));
    if (state.eco.size !== ecosystems.length) p.set("eco", [...state.eco].join(","));
    if (state.kev) p.set("kev", "1");
    if (state.fixable) p.set("fix", "1");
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
    if (p.has("sev")) s.sev = new Set(p.get("sev").split(",").filter((x) => SEV.includes(x)));
    if (p.has("eco")) s.eco = new Set(p.get("eco").split(",").filter((x) => ecosystems.includes(x)));
    s.kev = p.get("kev") === "1";
    s.fixable = p.get("fix") === "1";
    if (p.has("loc") && locationLabel[p.get("loc")] !== undefined) s.loc = p.get("loc");
    if (p.has("sort")) {
      const v = p.get("sort");
      s.dir = v.startsWith("-") ? -1 : 1;
      s.sort = v.replace(/^-/, "");
    }
    state = s;
  }

  // passes reports whether r shows under the filters, leaving one out: the
  // chips of that filter count the rows each of its choices would show.
  function passes(r, skip) {
    if (skip !== "state" && state.state !== "all" && r.state !== state.state) return false;
    if (skip !== "sev" && !state.sev.has(r.severity)) return false;
    if (skip !== "eco" && !state.eco.has(r.ecosystem)) return false;
    if (skip !== "kev" && state.kev && !r.kev) return false;
    if (skip !== "fixable" && state.fixable && !r.fixable) return false;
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
      default: c = a.rank - b.rank || (a.state === "open") - (b.state === "open") || a.kev - b.kev;
    }
    c *= state.dir;
    return c || b.rank - a.rank || a.package.localeCompare(b.package) || a.id.localeCompare(b.id);
  }

  function changed(fn) {
    return (...args) => {
      fn(...args);
      saveHash();
      render();
    };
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
    const bar = el("div", { class: "bar", title: "Open findings by severity" });
    const legend = el("div", { class: "legend" });
    for (const s of SEV) {
      const n = c.by_severity[s] || 0;
      if (!n) continue;
      bar.append(el("span", { style: "", title: SEV_LABEL[s] + ": " + fmt(n) }));
      bar.lastChild.style.width = (100 * n / c.open) + "%";
      bar.lastChild.style.background = sevColor(s);
      const dot = el("span", { class: "dot" });
      dot.style.background = sevColor(s);
      legend.append(el("button", { title: "Show only " + SEV_LABEL[s].toLowerCase() + " findings", onclick: changed(() => { state.sev = new Set([s]); state.state = "open"; }) }, dot, SEV_LABEL[s], el("b", { text: fmt(n) })));
    }
    const where = D.unit && c.open > 0 ? "in " + plural(c.locations, D.unit.replace(/s$/, ""), D.unit) + ", counted once in each" : "";
    const main = el("div", { class: "card main" + (c.open ? "" : " good") },
      el("span", { class: "label", text: "Open findings" }),
      el("span", { class: "value", text: fmt(c.open) }),
      where ? el("span", { class: "hint", text: where }) : el("span", { class: "hint", text: c.open ? "" : "Nothing to fix." }),
      c.open ? bar : null, legend);
    const card = (label, value, hint, cls, onclick, pressed) =>
      el("button", { class: "card " + (value ? cls : "zero"), onclick: changed(onclick), "aria-pressed": String(!!pressed()) },
        el("span", { class: "label", text: label }), el("span", { class: "value", text: fmt(value) }), el("span", { class: "hint", text: hint }));
    $("summary").replaceChildren(main,
      card("Known exploited", c.kev, "in CISA's catalog of exploited vulnerabilities", "kev", () => { state.kev = !state.kev; if (state.kev) state.state = "open"; }, () => state.kev),
      card("With a released fix", c.fixable, "of the open findings", "", () => { state.fixable = !state.fixable; if (state.fixable) state.state = "open"; }, () => state.fixable),
      card("Not shipped", c.not_shipped, "used only for development and tests", "", () => { state.state = state.state === "not-shipped" ? "open" : "not-shipped"; }, () => state.state === "not-shipped"),
      card("Not affected", c.not_present, "vulnerable code not used", "", () => { state.state = state.state === "not-affected" ? "open" : "not-affected"; }, () => state.state === "not-affected"));

    if (locations.length > 1) {
      $("locations-panel").hidden = false;
      const worst = locations[0];
      $("locations-hint").textContent = plural(locations.length, "location", "locations") + (worst.open ? " · most severe first: " + worst.label : "");
      const head = el("thead", null, el("tr", null, el("th", { text: "Location" }), el("th", { class: "num", text: "Open" }), el("th", { text: "" }),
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
          el("td", { text: l.label }), num(l.open), el("td", { class: "loc-bar-cell" }, lb),
          ...["critical", "high", "medium", "low"].map((s) => num(l.by_severity[s] || 0)), num(l.kev || 0)));
      }
      $("locations").replaceChildren(head, body);
    }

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

  function renderControls() {
    $("q").value = state.q;
    $("states").replaceChildren(...STATES.map(([k, label]) => {
      const n = rows.filter((r) => (k === "all" || r.state === k) && passes(r, "state")).length;
      return el("button", { role: "radio", "aria-checked": String(state.state === k), onclick: changed(() => { state.state = k; }) }, label, el("span", { class: "n", text: fmt(n) }));
    }));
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
    $("fixable").setAttribute("aria-pressed", String(state.fixable));
    const sel = $("location");
    sel.hidden = locations.length < 2;
    sel.replaceChildren(el("option", { value: "", text: "All locations" }),
      ...locations.map((l) => el("option", { value: l.name, text: l.label + (l.open ? "  (" + fmt(l.open) + " open)" : "") })));
    sel.value = state.loc;
    for (const th of document.querySelectorAll("#findings th")) {
      if (th.dataset.sort === state.sort) th.setAttribute("aria-sort", state.dir < 0 ? "descending" : "ascending");
      else th.removeAttribute("aria-sort");
    }
    document.querySelectorAll("#summary button.card").forEach((b, i) => {
      const pressed = [state.kev, state.fixable, state.state === "not-shipped", state.state === "not-affected"][i];
      b.setAttribute("aria-pressed", String(!!pressed));
    });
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
    if (r.advisory) td.append(el("span", { class: "via muted" }, "via ", link(r.advisory)));
    return td;
  }

  function foundCell(r) {
    const td = el("td", { class: "found" });
    if (!r.found.length) return td;
    td.append(r.found[0]);
    if (r.found.length > 1) td.append(el("span", { class: "plus", title: r.found.join("\n"), text: "+" + fmt(r.found.length - 1) }));
    return td;
  }

  function detailRow(r) {
    const dl = el("dl", { class: "detail-grid" });
    const add = (term, ...value) => dl.append(el("dt", { text: term }), el("dd", null, ...value));
    add("Identifiers", el("div", { class: "idlist" }, ...r.ids.map((id) => link(id))));
    add("Status", r.status, r.advisory ? [" · ", link(r.advisory)] : null);
    if (r.kev) add("Known exploited", "Listed in ", el("a", { href: KEV_URL, target: "_blank", rel: "noopener noreferrer", text: "CISA's Known Exploited Vulnerabilities catalog" }));
    if (r.epss) add("EPSS", (100 * r.epss).toFixed(r.epss < 0.01 ? 2 : 1) + "% chance of exploitation in the next 30 days");
    const seen = r.findings.some((f) => f.first_seen);
    const head = el("tr", null, ...["Location", "Files", "Status", "Matched by", "Data", "Code", seen ? "First seen" : null].filter(Boolean).map((h) => el("th", { text: h })));
    const body = el("tbody");
    for (const f of r.findings) {
      body.append(el("tr", null,
        el("td", { text: locationLabel[f.location] || f.location }),
        el("td", { class: "paths", text: (f.paths || []).join("\n") }),
        el("td", { text: f.status + (f.id !== r.id ? " (" + f.id + ")" : "") }),
        el("td", { text: (f.matchers || []).join(", ") }),
        el("td", { text: DATA_LABEL[f.data] || f.data || "" }),
        el("td", { text: REACH[f.reachability] || "–" }),
        seen ? el("td", { text: f.first_seen || "" }) : null));
    }
    const table = el("table", { class: "sub" }, el("thead", null, head), body);
    return el("tr", { class: "detail" }, el("td", { colspan: "5" }, dl, table));
  }

  function renderRows() {
    const shown = rows.filter((r) => passes(r)).sort(compare);
    const body = el("tbody");
    for (const r of shown) {
      const open = expanded.has(r.index);
      const vuln = el("td", null, link(r.id, "vid"));
      if (r.ids.length > 1) vuln.append(el("span", { class: "more", title: r.ids.slice(1).join("\n"), text: "+" + (r.ids.length - 1) + " more" }));
      if (r.kev) vuln.append(el("span", { class: "badge kev", title: "In CISA's Known Exploited Vulnerabilities catalog", text: "KEV" }));
      if (r.epss >= 0.01) vuln.append(el("span", { class: "badge epss", title: "EPSS: chance of exploitation in the next 30 days", text: "EPSS " + Math.round(100 * r.epss) + "%" }));
      if (r.nvd) vuln.append(el("span", { class: "badge nvd", title: "Matched by NVD data, which is less precise than advisories", text: "NVD" }));
      const tr = el("tr", { class: "row" + (open ? " open-row" : "") + (r.state === "open" ? "" : " dim"), "aria-expanded": String(open),
        onclick: () => { open ? expanded.delete(r.index) : expanded.add(r.index); renderRows(); } },
      el("td", null, el("span", { class: "caret", text: "▶" }), " ", pill(r.severity)),
      el("td", null, el("span", { class: "pkg", text: r.package }), el("span", { class: "ver", text: r.version }), el("span", { class: "eco", text: r.ecosystem })),
      vuln, statusCell(r), foundCell(r));
      body.append(tr);
      if (open) body.append(detailRow(r));
    }
    $("findings").tBodies[0].replaceWith(body);
    $("showing").textContent = shown.length === rows.length ? "Showing all " + plural(rows.length, "row", "rows") : "Showing " + fmt(shown.length) + " of " + plural(rows.length, "row", "rows");
    const d = defaults();
    $("reset").hidden = !(state.q || state.state !== d.state || state.sev.size !== SEV.length || state.eco.size !== ecosystems.length || state.kev || state.fixable || state.loc);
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
  $("fixable").addEventListener("click", changed(() => { state.fixable = !state.fixable; }));
  $("location").addEventListener("change", changed(() => { state.loc = $("location").value; }));
  $("reset").addEventListener("click", changed(() => { const s = defaults(); s.sort = state.sort; s.dir = state.dir; state = s; }));
  for (const th of document.querySelectorAll("#findings th")) {
    th.addEventListener("click", changed(() => {
      const k = th.dataset.sort;
      if (state.sort === k) state.dir = -state.dir;
      else { state.sort = k; state.dir = k === "severity" || k === "found" ? -1 : 1; }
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
