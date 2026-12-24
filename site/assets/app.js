// PatchSight explorer. Reads the JSON that `site-build` writes beside this page and shows it.
// Every value from the database is inserted as text, never as HTML: anyone can write an
// advisory's title, and rationales are model output written from advisory text.
"use strict";

const REPO = "https://github.com/professor3333/PatchSight";
const ISSUES = REPO + "/issues/new";
const LOW_NOTE =
  "A low-confidence record can mark an alert CALLED, but never IMPORTED, NOT CALLED: " +
  "it lists every changed definition, so missing a use is never silent.";
const WITHHELD = REPO + "/blob/main/docs/adr/0008-withhold-high-confidence.md";
const EXAMPLES = [
  ["GHSA-8q59-q68h-6hv4", "#/vuln/GHSA-8q59-q68h-6hv4"],
  ["CVE-2018-18074", "#/id/CVE-2018-18074"],
  ["pillow", "#/package/pillow"],
];
const SEVERITY_CLASS = { CRITICAL: "critical", HIGH: "high", MODERATE: "moderate", LOW: "low" };

const cache = new Map();
const view = document.getElementById("view");
const status = document.getElementById("status");

function load(path) {
  if (!cache.has(path)) {
    cache.set(
      path,
      fetch(path, { credentials: "omit" }).then((response) => {
        if (!response.ok) throw new Error(`${path}: HTTP ${response.status}`);
        return response.json();
      }),
    );
  }
  return cache.get(path);
}

// h("a", {href: ...}, "text", child, ...): an element; strings become text nodes.
function h(tag, attributes, ...children) {
  const element = document.createElement(tag);
  for (const [key, value] of Object.entries(attributes || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key === "class") element.className = value;
    else element.setAttribute(key, value === true ? "" : String(value));
  }
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    element.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return element;
}

// Text with `backtick` spans shown as code, as the model writes them; still text only.
function withCode(text) {
  return String(text).split(/`([^`\n]+)`/).map((part, i) => (i % 2 ? h("code", {}, part) : part));
}

const number = (n) => Number(n).toLocaleString("en-GB");
const plural = (n, one, many) => `${number(n)} ${n === 1 ? one : many || one + "s"}`;
const percent = (n, total) => {
  const share = (100 * n) / total;
  return share > 0 && share < 0.5 ? "<1%" : `${Math.round(share)}%`;
};
const severityName = (severity) => (severity ? severity.toLowerCase() : "not rated");
// A build status in words, as site-build writes them from the scanner's reasons.
const statusText = (meta, status) => (meta.status_text || {})[status] || status.replace(/_/g, " ");

// A severity as a word with a swatch beside it: the word carries the meaning, not the colour.
function severityTag(severity) {
  return h("span", { class: "sev" },
    h("span", { class: `dot sev-${SEVERITY_CLASS[severity] || "none"}`, "aria-hidden": "true" }),
    severityName(severity));
}

function normaliseId(text) {
  const t = text.trim();
  return /^ghsa-/i.test(t) ? "GHSA-" + t.slice(5).toLowerCase() : t.toUpperCase();
}

const normalisePackage = (text) => text.trim().toLowerCase().replace(/[-_.]+/g, "-");

const safeRepo = (repo) => typeof repo === "string" && /^[\w.-]+\/[\w.-]+$/.test(repo);
const safeSha = (sha) => typeof sha === "string" && /^[0-9a-f]{7,40}$/.test(sha);

function commitLink(repo, sha, anchor, text) {
  if (!safeRepo(repo) || !safeSha(sha)) return h("span", { class: "mono" }, text || sha);
  const url = `https://github.com/${repo}/commit/${sha}` + (anchor ? `#${anchor}` : "");
  return h("a", { href: url, class: "mono" }, text || `${repo}@${sha.slice(0, 10)}`);
}

function osvLink(id) {
  return h("a", { href: `https://osv.dev/vulnerability/${encodeURIComponent(id)}` }, id);
}

function show(title, ...nodes) {
  document.title = title ? `${title} · PatchSight explorer` : "PatchSight explorer";
  status.textContent = "";
  // replaceChildren would show a skipped part as the word "null".
  view.replaceChildren(...nodes.flat(Infinity).filter(Boolean));
  const heading = view.querySelector("h1");
  if (heading) {
    heading.setAttribute("tabindex", "-1");
    heading.focus({ preventScroll: true });
  }
  window.scrollTo(0, 0);
}

function searchForm(value) {
  const input = h("input", {
    id: "q", name: "q", type: "search", value: value || "", autocomplete: "off",
    spellcheck: "false", placeholder: "GHSA-…, PYSEC-…, CVE-… or a package name",
  });
  const form = h("form", { class: "search", role: "search" },
    h("label", { for: "q" }, "Advisory ID or package"), input,
    h("button", { type: "submit" }, "Search"));
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const query = input.value.trim();
    if (query) location.hash = `#/search/${encodeURIComponent(query)}`;
  });
  return form;
}

async function home() {
  const meta = await load("data/meta.json");
  const stat = (value, label) => h("div", { class: "stat" }, h("b", {}, number(value)), h("span", {}, label));
  show(null,
    h("h1", {}, "Which functions carry each PyPI vulnerability?"),
    h("p", { class: "lead" },
      "PatchSight reads each advisory's fix commit and records the functions and classes " +
      "that carry the bug, with the evidence. Its scanner then checks whether your code " +
      "references them. Look up an advisory or a package:"),
    searchForm(),
    h("p", { class: "examples" }, "Examples: ",
      EXAMPLES.map(([text, href]) => h("a", { href }, text))),
    h("div", { class: "stats" },
      stat(meta.vulnerabilities, "PyPI vulnerabilities considered"),
      stat(meta.records, "records with symbols"),
      stat(meta.packages, "packages"),
      stat(meta.symbols, "symbols"),
      stat(meta.with_picks, "records with the model's picks"),
      stat(meta.with_callers, "records with stored callers")),
    meta.severities && meta.severities.length
      ? [h("h2", {}, "How severe they are"),
         h("p", { class: "muted" },
           "Each vulnerability once, at the severity its advisories give: GitHub's rating, " +
           "the worst where they differ, or else the band of the CVSS v3 score."),
         severityFigure(meta.severities)]
      : null,
    meta.top_packages && meta.top_packages.length
      ? [h("h2", {}, "Packages with the most vulnerabilities"),
         h("p", { class: "muted" },
           "A record names the functions that carry a vulnerability. Without one, a scan " +
           "reports the alert as UNKNOWN: the fix is not on GitHub, or changes no Python code."),
         packageRanking(meta.top_packages)]
      : null,
    h("h2", {}, "Reading a record"),
    h("p", {},
      "Every published record is low confidence for now: it lists every definition the fix " +
      "changed, and marks the ones the model judged vulnerable, with its reason and the lines " +
      "it cited. High-confidence records are ",
      h("a", { href: WITHHELD }, "withheld"),
      " until the confidence rule meets its safety target, so a scan never says " +
      "\"imported, not called\" from this data."),
    h("p", {},
      "Callers are the package's own functions that reach the vulnerable code, read from the " +
      "source of an affected release: a reference to one marks an alert CALLED too. " +
      "Entry points are public names the model says lead to it."));
}

// One bar of the whole, a segment per severity, worst first; the legend gives every number.
function severityFigure(severities) {
  const total = severities.reduce((sum, [, n]) => sum + n, 0);
  const bar = h("div", { class: "sevbar", "aria-hidden": "true" }, severities.map(([severity, n]) => {
    const segment = h("span", {
      class: `sev-${SEVERITY_CLASS[severity] || "none"}`,
      title: `${severityName(severity)}: ${number(n)} (${percent(n, total)})`,
    });
    segment.style.flexGrow = String(n);
    return segment;
  }));
  return h("figure", { class: "figure" }, bar,
    h("ul", { class: "legend" }, severities.map(([severity, n]) =>
      h("li", {}, severityTag(severity), " ", h("b", {}, number(n)), " ",
        h("span", { class: "muted" }, percent(n, total))))));
}

// Each package's vulnerabilities as a bar against the longest, split into those with a
// record and those without. The whole row links to the package.
function packageRanking(rows) {
  const most = Math.max(...rows.map(([, n]) => n));
  const part = (kind, n) => {
    const segment = h("span", { class: kind });
    segment.style.flexGrow = String(n);
    return segment;
  };
  return h("figure", { class: "figure" },
    h("ul", { class: "legend" },
      h("li", {}, h("span", { class: "dot record", "aria-hidden": "true" }), "with a record"),
      h("li", {}, h("span", { class: "dot rest", "aria-hidden": "true" }), "without a record")),
    h("ol", { class: "ranking" }, rows.map(([name, n, recorded]) => {
      const bar = h("span", { class: "bar" },
        recorded ? part("record", recorded) : null, n > recorded ? part("rest", n - recorded) : null);
      bar.style.width = `${(100 * n) / most}%`;
      return h("li", {}, h("a", {
        href: `#/package/${encodeURIComponent(name)}`,
        title: `${name}: ${plural(n, "vulnerability", "vulnerabilities")}, ${number(recorded)} with a record`,
      },
        h("span", { class: "name" }, name),
        h("span", { class: "track", "aria-hidden": "true" }, bar),
        h("span", { class: "value" }, `${number(n)} · ${number(recorded)} with a record`)));
    })));
}

// Counts as bars against the largest, each with its label and number in text.
function breakdown(rows) {
  const most = Math.max(...rows.map(([, n]) => n), 1);
  return h("figure", { class: "figure" }, h("ol", { class: "ranking breakdown" }, rows.map(([label, n]) => {
    const bar = h("span", { class: "bar" }, h("span", { class: "count" }));
    bar.style.width = `${(100 * n) / most}%`;
    return h("li", {}, h("div", { class: "row" },
      h("span", { class: "label" }, label),
      h("span", { class: "track", "aria-hidden": "true" }, bar),
      h("span", { class: "value" }, number(n))));
  })));
}

function packageMatches(packages, query) {
  const q = normalisePackage(query);
  if (!q) return [];
  const names = Object.keys(packages);
  const starts = names.filter((n) => n.startsWith(q));
  const contains = names.filter((n) => !n.startsWith(q) && n.includes(q));
  return [...starts.sort(), ...contains.sort()].slice(0, 30);
}

async function search(query) {
  const [ids, packages] = await Promise.all([load("data/ids.json"), load("data/packages.json")]);
  const id = normaliseId(query);
  if (ids[id]) return void (location.replace(`#/vuln/${encodeURIComponent(ids[id][0])}?q=${encodeURIComponent(id)}`));
  const name = normalisePackage(query);
  if (packages[name]) return void location.replace(`#/package/${encodeURIComponent(name)}`);
  const matches = packageMatches(packages, query);
  show(`No match for ${query}`,
    h("h1", {}, `No advisory or package “${query}”`),
    searchForm(query),
    matches.length
      ? [h("p", {}, "Packages whose names match:"),
         h("ul", { class: "names" }, matches.map((n) =>
           h("li", {}, h("a", { href: `#/package/${encodeURIComponent(n)}` }, n))))]
      : h("p", { class: "muted" },
          "Nothing matches. The database covers PyPI advisories in OSV; an advisory it has " +
          "never seen is not evidence that a package is safe."));
}

async function byId(identifier) {
  const ids = await load("data/ids.json");
  const id = normaliseId(identifier);
  if (ids[id]) location.replace(`#/vuln/${encodeURIComponent(ids[id][0])}?q=${encodeURIComponent(id)}`);
  else search(identifier);
}

async function packagePage(name) {
  const packages = await load("data/packages.json");
  const rows = packages[name];
  if (!rows) return search(name);
  const recorded = rows.filter((row) => row[2]).length;
  // A release from before the advisories' facts were stored lists only the records.
  const described = rows.some((row) => row[7]);
  show(name,
    h("h1", {}, name),
    h("p", { class: "muted" },
      described
        ? `${plural(rows.length, "vulnerability", "vulnerabilities")}, ${number(recorded)} with a record. ` +
          "The rest have no symbols (no fix on GitHub, no Python change): a scan reports them as UNKNOWN."
        : `${plural(rows.length, "vulnerability", "vulnerabilities")} with a record. ` +
          "Advisories without a record (no fix on GitHub, no Python change) are found by their ID."),
    h("div", { class: "table-wrap" },
      h("table", {},
        h("thead", {}, h("tr", {},
          h("th", {}, "Advisory"), described ? h("th", {}, "Severity") : null,
          h("th", {}, "Confidence"), h("th", { class: "num" }, "Symbols"),
          h("th", { class: "num" }, "Model's picks"), h("th", { class: "num" }, "Entry points"))),
        h("tbody", {}, rows.map(([vulnerability, , confidence, symbols, picks, entries, severity, title]) =>
          h("tr", {},
            h("td", {}, h("a", { href: `#/vuln/${encodeURIComponent(vulnerability)}`, class: "mono" }, vulnerability),
              title ? h("div", { class: "title" }, withCode(title)) : null),
            described ? h("td", {}, severityTag(severity)) : null,
            h("td", {}, confidence ? h("span", { class: `badge ${confidence}` }, confidence) : "no record"),
            h("td", { class: "num" }, symbols ? number(symbols) : "—"),
            h("td", { class: "num" }, picks ? number(picks) : "—"),
            h("td", { class: "num" }, entries ? number(entries) : "—")))))));
}

function hunkText(hunk) {
  const [oldStart, oldCount] = hunk.before;
  const [newStart, newCount] = hunk.after;
  if (oldCount) return `${hunk.path}, lines ${oldStart}–${oldStart + oldCount - 1} before the fix`;
  return `${hunk.path}, lines ${newStart}–${newStart + Math.max(newCount, 1) - 1} after the fix (added)`;
}

function callersSection(record) {
  const callers = record.callers;
  if (!callers) return null;
  if (callers.status !== "ok")
    return h("p", {}, h("strong", {}, "Callers: "), `none stored (${callers.status}).`);
  if (!callers.used)
    return h("p", {}, h("strong", {}, "Callers: "),
      "stored for other symbols than these, so a scan does not use them.");
  if (!callers.count)
    return h("p", {}, h("strong", {}, "Callers: "),
      `no other definition reaches these symbols (read from ${record.package} ${callers.version}).`);
  const more = callers.count - callers.shown.length;
  return h("details", {},
    h("summary", {}, `Callers (${number(callers.count)}), read from ${record.package} ${callers.version}`),
    h("p", { class: "muted" }, "A reference to any of these marks an alert CALLED, with the call path as evidence."),
    h("ul", { class: "names" }, callers.shown.map((n) => h("li", {}, n))),
    more > 0 ? h("p", { class: "muted" }, `and ${number(more)} more; patchsight explain lists them.`) : null);
}

function recordCard(vulnerability, record, dbVersion) {
  const flaggedNames = new Set(record.flagged.map((f) => f.name));
  const others = record.symbols.filter((s) => !flaggedNames.has(s.name));
  const reason = record.tier_reason ||
    (record.source === "fallback" ? "fallback: every changed definition" : record.source);
  const facts = [
    ["Confidence", reason],
    record.model && ["Extracted by", record.model + (record.second_opinion_model ? `; second opinion ${record.second_opinion_model}` : "")],
    record.prompt_version && ["Prompt", record.prompt_version],
    ["Advisory modified", record.advisory_modified.slice(0, 10)],
    record.truncated && ["Prompt", "truncated to the token budget"],
    record.import_roots.length && ["Imported as", record.import_roots.join(", ")],
  ].filter(Boolean);
  const reportUrl = `${ISSUES}?` + new URLSearchParams({
    template: "wrong_symbols.yml",
    title: `Wrong symbol data: ${vulnerability}`,
    advisory: vulnerability,
    explain: `Seen in the explorer (database ${dbVersion}): ${location.href.split("#")[0]}#/vuln/${vulnerability}\n` +
      `Package: ${record.package}. Run \`patchsight explain ${vulnerability}\` for the full record.`,
  });
  return h("section", { class: "card", "aria-label": `${record.package} record` },
    h("div", { class: "card-head" },
      h("h2", {}, h("a", { href: `#/package/${encodeURIComponent(record.package)}` }, record.package)),
      h("span", { class: `badge ${record.confidence}` }, `${record.confidence} confidence`),
      h("span", { class: "muted" }, plural(record.symbols.length, "symbol"))),
    h("div", { class: "card-body" },
      h("dl", { class: "facts" }, facts.map(([k, v]) => [h("dt", {}, k), h("dd", {}, v)])),
      record.confidence === "low" ? h("p", { class: "muted" }, LOW_NOTE) : null,
      record.flagged.length
        ? [h("h3", {}, record.confidence === "high" ? `Vulnerable symbols (${record.flagged.length})` : `The model flagged (${record.flagged.length})`),
           h("ul", { class: "plain symbols" }, record.flagged.map((f) =>
             h("li", {},
               h("div", { class: "symbol" }, f.name),
               h("p", { class: "why" }, withCode(f.rationale)),
               f.hunks.map((hunk) => h("div", { class: "hunk" }, "changed: ", hunkText(hunk), " · ",
                 commitLink(hunk.repo, hunk.commit, hunk.anchor, "view in the fix commit"))))))]
        : null,
      others.length
        ? h("details", { open: !record.flagged.length && others.length <= 12 },
            h("summary", {}, `${record.flagged.length ? "Other changed definitions" : "Symbols"} (${number(others.length)})`),
            h("ul", { class: "names" }, others.map((s) =>
              h("li", {}, s.name, h("span", { class: "path" }, s.path)))))
        : null,
      record.entry_points.length
        ? [h("h3", {}, `Entry points (${record.entry_points.length})`),
           h("ul", { class: "names" }, record.entry_points.map((e) => h("li", {}, e)))]
        : null,
      callersSection(record),
      h("h3", {}, "Fix commits"),
      record.fix_commits.length
        ? h("ul", { class: "plain" }, record.fix_commits.map((c) => h("li", {}, commitLink(c.repo, c.sha))))
        : h("p", { class: "muted" }, "None: this symbol data comes from a manual override a person reviewed."),
      h("p", { class: "report" }, h("a", { href: reportUrl }, "Report wrong symbol data"),
        " (opens a draft issue on GitHub; nothing is sent until you submit it)")));
}

// What the advisories say: which versions are affected, and which fix it.
function versionsTable(advisories) {
  return h("div", { class: "table-wrap" },
    h("table", {},
      h("thead", {}, h("tr", {},
        h("th", {}, "Package"), h("th", {}, "Affected versions"), h("th", {}, "Fixed in"))),
      h("tbody", {}, advisories.map((a) => {
        const listed = a.affected_versions;
        const affected = [...a.affected,
          ...(listed.length ? [listed.slice(0, 8).join(", ") + (listed.length > 8 ? ` and ${number(listed.length - 8)} more` : "")] : [])];
        return h("tr", {},
          h("td", {}, h("a", { href: `#/package/${encodeURIComponent(a.package)}` }, a.package)),
          h("td", { class: "versions" }, affected.map((r) => h("div", {}, r))),
          h("td", { class: "versions" }, a.fixed.length ? a.fixed.map((v) => h("div", {}, v)) : "none named"));
      }))));
}

async function vulnerabilityPage(vulnerability, typed) {
  const [ids, meta] = await Promise.all([load("data/ids.json"), load("data/meta.json")]);
  const known = ids[vulnerability] || ids[normaliseId(vulnerability)];
  if (!known) return search(vulnerability);
  const [key, shard] = known;
  const entry = (await load(`data/v/${shard}.json`))[key];
  if (!entry) throw new Error(`${key} is missing from shard ${shard}`);
  const others = entry.ids.filter((i) => i !== key);
  const nodes = [
    h("h1", { class: "mono" }, key),
    others.length ? h("div", { class: "ids" }, h("span", { class: "muted" }, "also"), others.map(osvLink)) : null,
    entry.title ? h("p", { class: "lead" }, withCode(entry.title)) : null,
    h("p", { class: "muted" },
      entry.advisories ? ["Severity: ", severityTag(entry.severity), " · "] : "",
      "Advisory on ", osvLink(key),
      entry.status ? ` · build status: ${statusText(meta, entry.status)}` : ""),
    entry.advisories ? versionsTable(entry.advisories) : null,
  ];
  if (typed && typed !== key) nodes.splice(1, 0, h("p", { class: "muted" }, `You searched for ${typed}.`));
  if (!entry.records.length) {
    const reason = entry.reason || "no symbol data";
    nodes.push(h("p", { class: "notice" },
      `${reason[0].toUpperCase()}${reason.slice(1)}. A scan reports this advisory's alerts as UNKNOWN; ` +
      "missing data is not evidence of safety."));
  } else {
    nodes.push(...entry.records.map((r) => recordCard(key, r, meta.db_version)));
  }
  show(key, ...nodes);
}

async function about() {
  const meta = await load("data/meta.json");
  const statuses = Object.entries(meta.statuses).sort((a, b) => b[1] - a[1]);
  const recorded = new Set(meta.recorded || ["built"]);
  const built = statuses.filter(([s]) => recorded.has(s));
  const missing = statuses.filter(([s]) => !recorded.has(s));
  const total = (rows) => rows.reduce((sum, [, n]) => sum + n, 0);
  show("About the data",
    h("h1", {}, "About the data"),
    h("p", {}, `Database ${meta.db_version}, built ${String(meta.built_at || "").slice(0, 10)} ` +
      `by ${meta.builder}. It covers ${number(meta.vulnerabilities)} PyPI vulnerabilities from OSV ` +
      `under ${number(meta.identifiers)} IDs (GHSA, PYSEC, CVE and others).`),
    meta.with_facts
      ? h("p", {}, "Titles, severities and affected versions are the advisories' own. Where two " +
          "advisories of one vulnerability differ, the page shows the worst severity and every " +
          "version either lists, so a fixed version is one that neither lists as affected.")
      : null,
    h("h2", {}, "Why some vulnerabilities have no record"),
    h("p", {},
      `Records exist for ${number(total(built))} of the ${number(total(statuses))} ` +
      "vulnerabilities the builder considered: " +
      built.map(([s, n]) => `${number(n)} ${statusText(meta, s)}`).join(", ") + ". " +
      `The other ${number(total(missing))} have none, and a scan reports their alerts as ` +
      "UNKNOWN:"),
    breakdown(missing.map(([s, n]) => [statusText(meta, s), n])),
    h("h2", {}, "How it is made"),
    h("p", {}, "The offline pipeline resolves each advisory's fix commit on GitHub, maps the " +
      "changed lines to definitions with tree-sitter, and asks an open-weight model which of " +
      "them carry the bug. Deterministic checks validate every answer: the model answers with " +
      "candidate IDs, every pick must cite a changed hunk inside it, and entry points must " +
      "resolve in the package. Uncertain cases keep every changed definition."),
    h("ul", {},
      h("li", {}, h("a", { href: REPO + "#how-it-works" }, "How it works"), ", with the architecture"),
      h("li", {}, h("a", { href: REPO + "/blob/main/docs/evaluation.md" }, "Evaluation"), ": every target, met or missed"),
      h("li", {}, h("a", { href: REPO + "/blob/main/docs/dataset_card.md" }, "Dataset card")),
      h("li", {}, h("a", { href: REPO + "/releases" }, "Database releases"), " and the ",
        h("a", { href: "https://huggingface.co/datasets/professor3333/patchsight" }, "Hugging Face dataset"))));
}

async function route() {
  const hash = location.hash.replace(/^#\/?/, "");
  const [path, query] = hash.split("?");
  const [page, ...rest] = path.split("/");
  const argument = decodeURIComponent(rest.join("/"));
  const typed = new URLSearchParams(query || "").get("q");
  status.textContent = "Loading…";
  try {
    if (page === "vuln" && argument) await vulnerabilityPage(argument, typed);
    else if (page === "package" && argument) await packagePage(normalisePackage(argument));
    else if (page === "search" && argument) await search(argument);
    else if (page === "id" && argument) await byId(argument);
    else if (page === "about") await about();
    else await home();
  } catch (error) {
    show("Error", h("h1", {}, "Something went wrong"),
      h("p", { class: "notice" }, `The data could not be loaded: ${error.message}. Reload to try again.`));
  }
}

load("data/meta.json").then((meta) => {
  document.getElementById("db-version").textContent = meta.db_version;
}).catch(() => {});
window.addEventListener("hashchange", route);
route();
