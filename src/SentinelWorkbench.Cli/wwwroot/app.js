"use strict";

// Every value from the tenant is added with textContent, never innerHTML. Incident titles, comments and log rows
// can be written by an attacker.

const main = document.getElementById("main");
const KEY = "workbench-key";
const HISTORY = "workbench-kql-history";

/* ---------- helpers ---------- */

function h(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(props || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (name.startsWith("on")) node.addEventListener(name.slice(2), value);
    else if (name === "class") node.className = value;
    else if (name === "value") node.value = value;
    else node.setAttribute(name, value === true ? "" : value);
  }
  return render(node, ...children);
}

// Replaces what is inside a node. Children can be nested lists, and empty values are skipped.
function render(node, ...children) {
  node.replaceChildren(...children.flat(Infinity).filter(c => c !== null && c !== undefined && c !== false && c !== ""));
  return node;
}

class ApiError extends Error {
  constructor(status, body) {
    super(body.error || `The request failed (HTTP ${status}).`);
    this.status = status;
    this.fix = body.fix;
  }
}

async function api(path, options = {}) {
  let response;
  try {
    response = await fetch("/api" + path, {
      method: options.method || "GET",
      signal: options.signal,
      headers: { "X-Workbench-Key": options.key || sessionStorage.getItem(KEY) || "", ...(options.body ? { "Content-Type": "application/json" } : {}) },
      body: options.body ? JSON.stringify(options.body) : undefined,
    });
  } catch (error) {
    if (error.name === "AbortError") throw error;
    throw new ApiError(0, { error: "The workbench is not running.", fix: "Start it again with 'sentinel-workbench serve' and open the new link." });
  }
  const text = await response.text();
  let body = {};
  try { body = text ? JSON.parse(text) : {}; } catch { /* handled by the status below */ }
  if (!response.ok) throw new ApiError(response.status, body);
  return body;
}

// Many incidents or rules can be open at once, so each tab says which one it holds.
const title = text => { document.title = `${text} - Sentinel Workbench`; };

const toasts = document.getElementById("toasts");

function toast(message, action) {
  const node = h("div", { class: "toast" }, h("span", { class: "grow" }, message),
    action && h("button", { type: "button", onclick: () => { node.remove(); action.run(); } }, action.label));
  toasts.append(node);
  setTimeout(() => node.remove(), action ? 9000 : 5000);
}

// A failure stays on screen until it is dismissed, so it cannot be missed.
function toastError(error) {
  const node = h("div", { class: "toast error", role: "alert" }, h("span", { class: "grow" }, error.message, error.fix && [h("br"), h("strong", {}, "Fix: "), error.fix]),
    h("button", { type: "button", onclick: () => node.remove() }, "Dismiss"));
  toasts.append(node);
}

// The change was made, and only reading it back failed. An error would look as if it has to be made again.
function toastUnread(message) {
  const node = h("div", { class: "toast" }, h("span", { class: "grow" }, `${message} This page could not be refreshed after that, so other parts of it may be out of date. Reload it in a moment.`),
    h("button", { type: "button", onclick: () => node.remove() }, "Dismiss"));
  toasts.append(node);
}

function problem(error, title) {
  return h("div", { class: "note error", role: "alert" },
    h("p", {}, h("strong", {}, title ? title + " " : ""), error.message || error.error),
    error.fix && h("p", {}, h("strong", {}, "Fix: "), error.fix));
}

// Plain rows in the shape of the table that is coming, so the page does not jump when it arrives.
const ghost = (what, rows = 8) => h("div", { class: "table ghost", role: "status" }, h("span", { class: "unseen" }, `Loading ${what}`), Array.from({ length: rows }, () => h("div", {}, h("i"), h("i"), h("i"))));

// Turns API values such as "inProgress" into "In progress".
function words(value) {
  if (!value || value === "unknown") return "Not set";
  const text = value.replace(/([A-Z])/g, " $1").toLowerCase();
  return text[0].toUpperCase() + text.slice(1);
}

// Only a state that needs attention gets a badge. Everything else is plain text, so the badge stands out.
const state = value => h("span", { class: ["autoDisabled", "fail", "malicious"].includes(value) ? "badge" : `state ${value}` }, words(value));
const severity = value => h("span", { class: `severity ${value || "unknown"}` }, words(value));

// Tables show local time, while query results and the APIs use UTC. The zone is in each heading and both are in the tooltip.
// It changes with daylight saving, so a time from the other half of the year names its own.
let zones;
const zone = (date = new Date()) => (zones ??= new Intl.DateTimeFormat(undefined, { timeZoneName: "short" })).formatToParts(date).find(p => p.type === "timeZoneName").value;

function when(value) {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return h("time", { datetime: value, title: `${date.toLocaleString()} ${zone(date)}\n${date.toISOString()} UTC` },
    date.toLocaleString(undefined, { day: "numeric", month: "short", year: date.getFullYear() === new Date().getFullYear() ? undefined : "numeric", hour: "2-digit", minute: "2-digit" }) + (zone(date) === zone() ? "" : ` ${zone(date)}`));
}

function select(options, value, onchange, label) {
  const node = h("select", { onchange, "aria-label": label }, options.map(([v, text]) => h("option", { value: v }, text)));
  node.value = value;
  return node;
}

const field = (label, control, cls) => h("label", { class: cls }, label, control);

// Keeps a list page's filters in the address, so a refresh or the back button returns to the same view.
const lists = { rules: "#/rules", incidents: "#/incidents", library: "#/library" };

function readFilters(defaults) {
  const query = new URLSearchParams(location.hash.split("?")[1] || "");
  return Object.fromEntries(Object.entries(defaults).map(([key, value]) => [key, query.get(key) ?? value]));
}

// The address that is on the screen. A click changes location.hash at once, and the page follows a moment later.
let address = null;

function writeFilters(page, filters, defaults) {
  const query = new URLSearchParams(Object.entries(filters).filter(([key, value]) => value !== defaults[key])).toString();
  lists[page] = `#/${page}${query ? "?" + query : ""}`;

  // Someone who has just clicked a link would be sent back.
  if (location.hash !== address) return;
  history.replaceState(null, "", lists[page]);
  address = location.hash;
}

// A drop-down for one filter. A value in the address that is not an option falls back to the first one.
function filterSelect(filters, key, options, changed) {
  const node = select(options, filters[key], () => { filters[key] = node.value; changed(); });
  if (node.selectedIndex < 0) { node.selectedIndex = 0; filters[key] = node.value; }
  return node;
}

// The whole row opens the page. The link inside it still works for the keyboard and for new tabs.
const openRow = (href, ...cells) => h("tr", { class: "open", onclick: e => { if (!e.target.closest("a, button") && !String(getSelection())) location.hash = href; } }, cells, h("td", { class: "go", "aria-hidden": "true" }));

// Adds long lists to the page a part at a time.
function capped(items, size, wrap) {
  const holder = h("div");
  const draw = count => render(holder, wrap(items.slice(0, count)), items.length > count && h("button", { type: "button", class: "show-more", onclick: () => draw(count + size) }, `Show ${Math.min(size, items.length - count)} more`));
  draw(size);
  return holder;
}

async function busy(button, work) {
  button.disabled = true;
  try { return await work(); }
  catch (error) { toastError(error); }
  finally { button.disabled = false; }
}

function safeLink(url) {
  try { return new URL(url).protocol === "https:" ? url : null; } catch { return null; }
}

function download(name, type, content) {
  const url = URL.createObjectURL(new Blob([content], { type }));
  h("a", { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/* ---------- KQL editor ---------- */

const TOKENS = /(\/\/[^\n]*)|(@?"(?:[^"\\\n]|\\.)*"?|@?'(?:[^'\\\n]|\\.)*'?)|\b(\d+(?:\.\d+)?(?:ms|[smhd])?)\b|\b(let|where|project(?:-away|-keep|-rename|-reorder)?|extend|summarize|by|join|kind|on|union|order|sort|top|take|limit|distinct|count|parse|mv-expand|mv-apply|make-series|evaluate|lookup|render|search|asc|desc|and|or|not|in|has|has_any|has_all|contains|startswith|endswith|matches|regex|between|ago|now|bin|datetime|dynamic|true|false)\b/g;

function highlight(target, text) {
  const nodes = [];
  let last = 0;
  for (const match of text.matchAll(TOKENS)) {
    nodes.push(text.slice(last, match.index));
    nodes.push(h("span", { class: match[1] ? "c" : match[2] ? "s" : match[3] ? "n" : "k" }, match[0]));
    last = match.index + match[0].length;
  }
  render(target, nodes, text.slice(last), "\n");
}

function editor(value, label) {
  const code = h("code");
  const back = h("pre", { "aria-hidden": "true" }, code);
  const input = h("textarea", { spellcheck: "false", autocapitalize: "off", autocomplete: "off", "aria-label": label, wrap: "off", value });
  const paint = () => highlight(code, input.value);
  input.addEventListener("input", paint);
  input.addEventListener("scroll", () => { back.scrollTop = input.scrollTop; back.scrollLeft = input.scrollLeft; });
  paint();
  // Tall enough for the query, within reason, so what follows it stays in view.
  input.rows = Math.min(24, Math.max(6, value.split("\n").length + 1));
  return { node: h("div", { class: "editor" }, back, input), input, set(text) { input.value = text; paint(); } };
}

async function issuesFor(query) {
  const { issues } = await api("/kql/validate", { method: "POST", body: { query, engine: "logs" } });
  return issues;
}

/* ---------- rules ---------- */

const ruleDefaults = { q: "", source: "", status: "", severity: "", sort: "status", order: "asc" };
let ruleData = null;
const severityRank = { high: 0, medium: 1, low: 2, informational: 3 };
const statusRank = { autoDisabled: 0, disabled: 1, enabled: 2 };

// How the runs of the last week went. This is a query and can take a while, so the page does not wait for it.
let runCheck = null;
let runs = { issues: [], warning: null, templates: null };

async function readRuns(force, then) {
  const before = runs;
  if (!runCheck || force) runCheck = api("/rules/runs");
  const mine = runCheck;
  try {
    const answer = await mine;
    if (runCheck === mine) runs = answer;
  } catch (error) {
    // Without a word, the page would look as if every rule ran well.
    if (runCheck === mine) { runCheck = null; runs = { ...runs, warning: [error.message, error.fix].filter(Boolean).join(" ") }; }
  }
  if (runs !== before) then();
}

const problemsOf = rule => [...(rule.source === "sentinel" ? runs.issues.filter(i => i.ruleId === rule.id) : []), ...rule.problems, ...(twinIsOn(rule) ? [{ title: "On in both products", detail: rule.alsoOn.note }] : [])];

// The other one may have been turned off here since.
const twinIsOn = ({ alsoOn }) => !!alsoOn && (ruleData?.rules.find(r => r.source === alsoOn.source && r.id === alsoOn.id)?.status ?? "enabled") === "enabled";

async function rulesView() {
  const filters = readFilters(ruleDefaults);
  const body = h("div");
  const count = h("span", { class: "count" });
  const refresh = h("button", { type: "button", onclick: () => load(true) }, "Refresh");
  const search = h("input", { type: "search", value: filters.q, title: "Press / to search", "data-search": true, oninput: () => { filters.q = search.value; draw(); } });
  const pick = (key, options) => filterSelect(filters, key, options, draw);

  // Called again when "Show these rules" changes a filter, so the drop-downs match.
  const tools = h("div", { class: "tools" });
  const drawTools = () => render(tools,
    field("Search name, ID or query", search, "search"),
    field("Source", pick("source", [["", "Any"], ["sentinel", "Sentinel"], ["defender", "Defender"]])),
    field("Status", pick("status", [["", "Any"], ["enabled", "Enabled"], ["disabled", "Disabled"], ["autoDisabled", "Auto disabled"], ["attention", "On, needs attention"]])),
    field("Severity", pick("severity", [["", "Any"], ["high", "High"], ["medium", "Medium"], ["low", "Low"], ["informational", "Informational"]])));
  drawTools();
  render(main, h("div", { class: "head" }, h("h1", {}, "Rules"), count, h("span", { class: "grow" }), refresh), tools, body);

  async function load(force) {
    if (!ruleData || force) {
      if (ruleData) body.setAttribute("aria-busy", "true"); else render(body, ghost("rules"));
      refresh.disabled = true;
      try { ruleData = await api("/rules"); }
      catch (error) { render(body, problem(error)); return; }
      finally { refresh.disabled = false; body.removeAttribute("aria-busy"); }
    }
    draw();
    readRuns(force, draw);
  }

  function draw() {
    if (!body.isConnected) return;
    writeFilters("rules", filters, ruleDefaults);
    if (!ruleData) return;
    const text = filters.q.trim().toLowerCase();
    const { rules, problems } = ruleData;
    const shown = rules.filter(r =>
      (!filters.source || r.source === filters.source) &&
      (!filters.status || (filters.status === "attention" ? needsAttention(r) : r.status === filters.status)) &&
      (!filters.severity || r.severity === filters.severity) &&
      (!text || [r.name, r.id, r.query].some(v => v && v.toLowerCase().includes(text))));
    const keys = { status: r => statusRank[r.status] ?? 3, severity: r => severityRank[r.severity] ?? 4, modified: r => r.modified || "", name: r => r.name.toLowerCase(), source: r => r.source, kind: r => r.kind };
    const key = Object.hasOwn(keys, filters.sort) ? keys[filters.sort] : keys.status;
    const down = filters.order === "desc";
    shown.sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0) * (down ? -1 : 1) || a.name.localeCompare(b.name));

    const off = rules.filter(r => r.status === "autoDisabled").length, doubtful = rules.filter(needsAttention).length;
    const failing = rules.filter(r => r.status === "enabled" && problemsOf(r).some(p => p.stopped)).length;
    // A count of rules that are not doing their job, with a button that lists them.
    const alarm = (kind, status, message) => filters.status !== status && h("div", { class: `note ${kind} row` }, h("strong", { class: "grow" }, message),
      h("button", { type: "button", onclick: () => { filters.status = status; drawTools(); draw(); } }, "Show these rules"));
    count.textContent = shown.length === rules.length ? `${rules.length} rules` : `${shown.length} of ${rules.length} rules`;
    const column = (id, title) => h("th", { class: ["source", "kind", "modified"].includes(id) && "more", "aria-sort": filters.sort === id ? (down ? "descending" : "ascending") : undefined },
      h("button", { type: "button", class: "sort", onclick: () => { filters.order = filters.sort === id && !down ? "desc" : "asc"; filters.sort = id; draw(); } }, title));

    render(body,
      ...problems.map(p => h("div", { class: `note ${p.fix ? "error" : "warning"}` }, h("p", {}, h("strong", {}, p.source === "sentinel" ? "Sentinel: " : "Defender: "), p.error), p.fix && h("p", {}, h("strong", {}, "Fix: "), p.fix))),
      off > 0 && alarm("error", "autoDisabled", `${off} ${off === 1 ? "rule is" : "rules are"} auto disabled and not detecting anything.`),
      doubtful > 0 && alarm(failing ? "error" : "warning", "attention", `${doubtful} ${doubtful === 1 ? "rule is" : "rules are"} on, but may miss events or hide alerts.${failing ? ` ${failing} of them ${failing === 1 ? "detects" : "detect"} nothing, because every run fails.` : ""}`),
      runs.warning && rules.some(r => r.source === "sentinel") && h("p", { class: "aside" }, `Whether the rules run without errors was not checked. ${runs.warning}`),
      runs.templates && rules.some(r => r.source === "sentinel") && h("p", { class: "aside" }, runs.templates),
      shown.length === 0
        ? h("p", { class: "empty" }, rules.length ? "No rules match these filters." : "Sentinel analytics rules and Defender custom detections appear here once the workspace has some.")
        : capped(shown, 200, part => h("div", { class: "table list" }, h("table", {},
            h("thead", {}, h("tr", {}, column("status", "Status"), column("severity", "Severity"), column("name", "Name"), column("source", "Source"), column("kind", "Kind"), column("modified", `Modified (${zone()})`), h("th", { class: "more" }, h("span", { class: "unseen" }, "Action")), h("th"))),
            h("tbody", {}, part.map(r => openRow(ruleLink(r),
              h("td", { class: "tight" }, state(r.status)),
              h("td", { class: "tight" }, severity(r.severity)),
              h("td", { class: "name" }, h("a", { href: ruleLink(r) }, r.name), filters.status === "attention" && h("small", {}, problemsOf(r).map(p => p.title).join(", "))),
              h("td", { class: "more" }, r.source === "sentinel" ? "Sentinel" : "Defender"),
              h("td", { class: "more" }, r.kind),
              h("td", { class: "more" }, when(r.modified)),
              h("td", { class: "tight more" }, toggle(r, draw)))))))));
  }

  await load(false);
}

const needsAttention = rule => rule.status === "enabled" && problemsOf(rule).length > 0;
const ruleLink = rule => `#/rules/${rule.source}/${encodeURIComponent(rule.id)}`;

function toggle(rule, after, noun = "") {
  const verb = rule.status === "enabled" ? "Disable" : "Enable";
  const button = h("button", { type: "button", "aria-label": `${verb} ${rule.name}` }, verb + noun);
  button.addEventListener("click", () => busy(button, () => setEnabled(rule, verb === "Enable", after)));
  return button;
}

async function setEnabled(rule, enabled, after) {
  const updated = await api(`/rules/${rule.source}/${encodeURIComponent(rule.id)}/enabled`, { method: "POST", body: { enabled } });
  Object.assign(rule, updated);
  const cached = ruleData?.rules.find(r => r.source === rule.source && r.id === rule.id);
  if (cached) Object.assign(cached, updated);
  const message = `${rule.name} is ${words(rule.status).toLowerCase()}.${updated.unchecked ? " " + updated.unchecked : ""}${updated.alsoOn ? " " + updated.alsoOn.note : ""}`;
  try { await after(rule); } catch { toastUnread(message); return; }
  toast(message, {
    label: "Undo",
    run: () => setEnabled(rule, !enabled, after).catch(toastError),
  });
}

// Queries that were edited and are not saved, by rule. They outlive the page, so trying one in KQL or looking something up
// does not lose it.
const drafts = new Map();

// The same for an incident: a comment, a closing note and a classification that were not sent.
const notes = new Map();
window.addEventListener("beforeunload", e => { if (drafts.size || notes.size) e.preventDefault(); });

// A text box turns every line ending into \n, so a query has to be compared the same way.
const sameQuery = (a, b) => a.replace(/\r\n?/g, "\n") === b.replace(/\r\n?/g, "\n");

async function ruleView(source, id) {
  const mine = visit;
  const key = `${source}/${id}`;
  render(main, back("rules", "Rules"), ghost("the rule", 5));
  let rule;
  try { rule = await api(`/rules/${source}/${encodeURIComponent(id)}`); }
  catch (error) { if (mine === visit) render(main, back("rules", "Rules"), problem(error)); return; }
  if (mine !== visit) return;
  title(rule.name);

  const definition = h("pre", { class: "block", tabindex: "0" });
  const modified = h("span");
  const problems = h("div");
  const status = h("span");
  const switcher = h("span");
  const messages = h("div");
  const overtaken = h("div");
  const unsaved = h("span", { class: "count", role: "status" });
  const save = h("button", { type: "button", class: "primary" }, "Save query to tenant");
  const revert = h("button", { type: "button" }, "Discard changes");
  let saving = false;

  // The version an edit started from. It is sent with the edit, so that nothing someone else did since then is replaced.
  let base = drafts.get(key)?.base || { query: rule.query, etag: rule.etag };
  const kql = rule.query === null || rule.query === undefined ? null : editor(drafts.get(key)?.text ?? rule.query, "Rule query");
  const edited = () => !sameQuery(kql.input.value, base.query);

  function showProblems() {
    render(problems, (rule.status === "enabled" ? problemsOf(rule) : rule.problems).map(p => h("div", { class: `note ${p.stopped ? "error" : "warning"}` }, h("p", {}, h("strong", {}, p.title + ". "), p.detail))));
  }

  function show() {
    render(status, state(rule.status));
    render(switcher, toggle(rule, () => reload().catch(error => { show(); throw error; }), " rule"));
    render(modified, when(rule.modified) || "Not known");
    showProblems();
    definition.textContent = rule.yaml;
    if (!kql) return;

    // An edit only moves on to the latest version of the rule while the query in it is still the one that was edited.
    const untouched = !edited() || sameQuery(kql.input.value, rule.query);
    if (untouched || sameQuery(rule.query, base.query)) base = { query: rule.query, etag: rule.etag };
    if (untouched) kql.set(rule.query);
    changed();
  }

  function changed() {
    const dirty = edited(), theirs = dirty && !sameQuery(rule.query, base.query);
    if (dirty) drafts.set(key, { text: kql.input.value, base }); else drafts.delete(key);
    save.disabled = saving || !dirty || theirs;
    revert.disabled = saving || !dirty;
    unsaved.textContent = dirty ? "Not saved" : "";
    render(overtaken, theirs && h("div", { class: "note warning" }, h("p", {}, h("strong", {}, "Someone else changed this query after you started. "),
      "Yours cannot be saved over it. Copy what you want to keep, then discard your changes to see theirs.")));
  }

  // Reads the rule back after every change, so the status, definition and version tag always agree.
  async function reload() {
    const latest = await api(`/rules/${source}/${encodeURIComponent(id)}`);
    if (mine !== visit) return;
    Object.assign(rule, latest);
    show();
    findTwin();
  }

  // Reads every rule of the other product, so the page does not wait for it.
  async function findTwin() {
    const { alsoOn } = rule.status === "enabled" ? await api(`/rules/${source}/${encodeURIComponent(id)}/twin`).catch(() => ({})) : {};
    if (mine !== visit) return;
    rule.alsoOn = alsoOn;
    showProblems();
  }

  show();
  findTwin();
  if (source === "sentinel") readRuns(false, () => { if (mine === visit) showProblems(); });
  if (kql) {
    kql.input.addEventListener("input", changed);
    revert.addEventListener("click", () => { base = { query: rule.query, etag: rule.etag }; kql.set(rule.query); render(messages); changed(); });
    save.addEventListener("click", async () => {
      const query = kql.input.value;
      saving = true;
      changed();
      try {
        const saved = await api(`/rules/${source}/${encodeURIComponent(id)}/query`, { method: "PUT", body: { query, etag: base.etag, original: base.query } });
        base = { query: saved.query ?? query, etag: saved.etag };
        ruleData = null;
        // Anything typed in the meantime stays, as an edit of what was just saved.
        if (kql.input.value === query) kql.set(base.query);
        render(messages);
        const message = `Query saved. ${saved.unchecked ? saved.unchecked + " " : ""}Run 'gitops pull' to bring this change into Git.`;
        await reload().then(() => toast(message), () => toastUnread(message));
      } catch (error) {
        render(messages, problem(error));
        if (error.status === 409) {
          await reload().catch(() => {});
          render(messages, sameQuery(rule.query, base.query) && problem({ message: "Someone else changed this rule after you opened it, but not its query. Nothing was saved yet. Save again to keep their change and yours." }));
        }
      }
      saving = false;
      changed();
    });
  }

  render(main, 
    back("rules", "Rules"),
    h("div", { class: "head" }, h("h1", {}, rule.name), h("span", { class: "grow" }), switcher),
    h("dl", { class: "facts" },
      fact("Status", status), fact("Severity", severity(rule.severity)), fact("Source", source === "sentinel" ? "Microsoft Sentinel" : "Defender custom detection"),
      fact("Kind", rule.kind), fact(`Modified (${zone()})`, modified), fact("ID", rule.id),
      rule.automatedActions?.length ? fact("Acts without an analyst", rule.automatedActions.join(", ")) : null),
    rule.description && h("p", { class: "text" }, rule.description),
    problems,
    kql && [
      h("h2", {}, "Query"), overtaken, messages, kql.node,
      h("div", { class: "row tools" }, save, revert,
        h("button", { type: "button", onclick: () => { pending = { query: kql.input.value, engine: source === "sentinel" ? "logs" : "hunting", ...(rule.window && { since: rule.window }) }; location.hash = "#/kql"; } }, "Open in KQL"), unsaved)],
    h("h2", {}, "Settings"),
    definition);
}

const back = (page, text) => h("p", { class: "back" }, h("a", { href: lists[page] }, text));
const fact = (name, value) => h("div", {}, h("dt", {}, name), h("dd", {}, value));

/* ---------- incidents ---------- */

const incidentDefaults = { q: "", status: "open", severity: "", owner: "", since: "7d", limit: "100" };
// How many more to load at a time, and the most the server returns.
const INCIDENT_STEP = 100, INCIDENT_MOST = 1000;
const classifications = [["", "Not set"], ["truePositive", "True positive"], ["falsePositive", "False positive"], ["informationalExpectedActivity", "Informational, expected activity"]];
const determinations = {
  truePositive: ["multiStagedAttack", "maliciousUserActivity", "compromisedAccount", "phishing", "malware", "unwantedSoftware", "apt", "other"],
  falsePositive: ["notMalicious", "notEnoughDataToValidate", "other"],
  informationalExpectedActivity: ["securityTesting", "confirmedActivity", "lineOfBusinessApplication", "other"],
};

// Microsoft's own tags come first, such as "Attack disruption", and then the ones the team has set.
const tagsOf = incident => [...new Set([...(incident.systemTags || []), ...(incident.customTags || [])])];
// The bounds are from https://learn.microsoft.com/graph/api/resources/security-incident.
const priority = score => `${score > 85 ? "Top" : score < 15 ? "Low" : "Medium"} (${score}/100)`;

// What a rule attached to its alert. Sentinel writes each value as a list, such as ["NL","DE"].
function customDetails(alert) {
  const list = value => { try { const parsed = JSON.parse(value); return Array.isArray(parsed) ? parsed : [value]; } catch { return [value]; } };
  return Object.entries(alert.customDetails || {}).filter(([key, value]) => !key.includes("@odata.") && value !== null && value !== "").map(([key, value]) => [key, [].concat(typeof value === "string" ? list(value) : value).join(", ")]);
}

// Two table rows for one alert. The second holds what the alert says, and is shown when asked for. "opened" has the IDs of
// those that are shown, so that they stay open when the page is drawn again.
function alertRows(alert, opened) {
  const url = safeLink(alert.alertWebUrl), details = customDetails(alert);
  const has = alert.description || alert.recommendedActions || details.length > 0;
  const more = has && h("tr", { class: "detail", hidden: !opened.has(alert.id) }, h("td", { colspan: 6 },
    alert.description && h("p", { class: "text" }, alert.description),
    (alert.firstActivityDateTime || alert.lastActivityDateTime) && h("dl", { class: "facts" },
      alert.firstActivityDateTime && fact(`First activity (${zone()})`, when(alert.firstActivityDateTime)), alert.lastActivityDateTime && fact(`Last activity (${zone()})`, when(alert.lastActivityDateTime))),
    // Under a heading, so that a value from a rule is not taken for one from Microsoft.
    details.length > 0 && [h("strong", {}, "Custom details"), h("dl", { class: "facts" }, details.map(([key, value]) => fact(key, value)))],
    alert.recommendedActions && [h("strong", {}, "Recommended actions"), h("p", { class: "text" }, alert.recommendedActions)]));
  const button = has && h("button", { type: "button", class: "plain", "aria-expanded": String(opened.has(alert.id)), "aria-label": `Details of ${alert.title}`, onclick: () => {
    more.hidden = !more.hidden;
    button.setAttribute("aria-expanded", String(!more.hidden));
    if (more.hidden) opened.delete(alert.id); else opened.add(alert.id);
  } }, "Details");
  return [h("tr", {}, h("td", { class: "tight" }, severity(alert.severity)), h("td", { class: "tight more" }, words(alert.status)),
    h("td", {}, url ? h("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, alert.title) : alert.title, button),
    h("td", { class: "more" }, alert.productName || words(alert.serviceSource)), h("td", {}, (alert.mitreTechniques || []).join(", ")), h("td", { class: "tight" }, when(alert.createdDateTime))), more];
}

async function incidentsView() {
  const page = visit;
  const filters = readFilters(incidentDefaults);
  const arrived = h("div"), lost = h("div");
  const body = h("div");
  const count = h("span", { class: "count" });
  const refresh = h("button", { type: "button", onclick: () => load() }, "Refresh");
  // A new search starts from the first page again. The limit is in the address too, so the back button returns to a list of the same length.
  const search = () => { filters.limit = incidentDefaults.limit; load(); };
  const pick = (key, options) => filterSelect(filters, key, options, search);
  const periods = [["24h", "Last 24 hours"], ["7d", "Last 7 days"], ["30d", "Last 30 days"], ["90d", "Last 90 days"], ["any", "Any time"]];
  const since = pick("since", periods);
  // Microsoft Graph cannot search names, so this looks through the list that is shown. A number can also be opened directly.
  const find = h("input", { type: "search", value: filters.q, title: "Press / to search", "data-search": true, oninput: () => { filters.q = find.value; draw(); },
    onkeydown: e => { if (e.key === "Enter" && only) location.hash = only; } });
  // Where the Enter key goes: to the one incident that the search leaves, or to the number when it is not in the list.
  let only = null;
  const owner = h("input", { value: filters.owner, placeholder: "Anyone", list: "owners", onchange: () => { filters.owner = owner.value.trim(); search(); } });

  render(main,
    h("div", { class: "head" }, h("h1", {}, "Incidents"), count, h("span", { class: "grow" }), refresh),
    h("div", { class: "tools four" },
      field("Search this list by name, tag or ID", find, "search"),
      field("Status", pick("status", [["open", "Open"], ["active", "Active"], ["inProgress", "In progress"], ["awaitingAction", "Awaiting action"], ["resolved", "Resolved"], ["redirected", "Redirected"], ["any", "Any"]])),
      field("Severity", pick("severity", [["", "Any"], ["high", "High"], ["medium", "Medium"], ["low", "Low"], ["informational", "Informational"]])),
      field("Owner", owner), h("datalist", { id: "owners" }, h("option", { value: "me" }, "Assigned to me"), h("option", { value: "none" }, "Unassigned")),
      field("Created", since)),
    h("div", { role: "status" }, arrived, lost), body);

  // When the queue was last asked for, and how often that has failed since.
  let checked = Date.now(), missed = 0;
  const lookedAt = () => { checked = Date.now(); missed = 0; render(lost); };

  let turn = 0;
  // What the list shows: its search, its incidents, and when the newest of them was created.
  let shown = null;
  async function load(more) {
    const mine = ++turn;
    const limit = Math.min(INCIDENT_MOST, Math.max(INCIDENT_STEP, Math.ceil(Number(filters.limit) / INCIDENT_STEP) * INCIDENT_STEP || 0));
    filters.limit = String(limit);
    writeFilters("incidents", filters, incidentDefaults);
    if (body.querySelector("table")) body.setAttribute("aria-busy", "true"); else render(body, ghost("incidents"));
    const query = new URLSearchParams(Object.entries(filters).filter(([k, v]) => k !== "q" && v && v !== "any"));
    try {
      const { incidents, warning } = await api("/incidents?" + query);
      if (mine !== turn) return;
      shown = { query, incidents, warning, limit, ids: new Set(incidents.map(i => i.id)), newest: Math.max(0, ...incidents.map(i => Date.parse(i.createdDateTime))) };
      render(arrived);
      lookedAt();
      if (page === visit) title("Incidents");
      draw();
      // Carry on from the first new row, because the button that had the focus is gone.
      if (more && !filters.q.trim()) body.querySelectorAll("tbody a")[limit - INCIDENT_STEP]?.focus({ preventScroll: true });
    } catch (error) { if (mine === turn) { shown = null; render(lost); render(body, problem(error)); } }
    finally { if (mine === turn) body.removeAttribute("aria-busy"); }
  }

  function draw() {
    if (!body.isConnected) return;
    writeFilters("incidents", filters, incidentDefaults);
    if (!shown) return;
    const { incidents, warning, limit } = shown;
    const text = filters.q.trim().toLowerCase();
    const found = incidents.filter(i => !text || [i.id, i.displayName, ...tagsOf(i)].some(v => v && v.toLowerCase().includes(text)));
    const full = incidents.length === limit;
    const all = `${incidents.length} ${incidents.length === 1 ? "incident" : "incidents"}`;
    count.textContent = text ? `${found.length} of ${full ? "the first " : ""}${all}` : full ? `First ${limit}` : all;
    const unlisted = found.length === 0 && /^\d+$/.test(text);
    const exact = found.find(i => i.id === text) || (text && found.length === 1 && found[0]);
    only = exact || unlisted ? `#/incidents/${encodeURIComponent(exact ? exact.id : text)}` : null;
    const next = h("button", { type: "button", class: "show-more", onclick: () => { filters.limit = String(limit + INCIDENT_STEP); next.disabled = true; load(true); } }, `Show ${INCIDENT_STEP} more`);
    // Something that has been open for longer is easily forgotten, so the list says where it ends.
    const older = filters.since !== "any" && !full && !unlisted && h("div", { class: "after" }, h("p", {}, `Only incidents created in the ${since.selectedOptions[0].textContent.toLowerCase()} are shown.`),
      h("button", { type: "button", onclick: () => { filters.since = since.value = "any"; search(); } }, "Show older ones"));
    render(body, warning && h("div", { class: "note warning" }, h("p", {}, warning)), found.length === 0
      ? h("div", { class: "empty" }, h("p", {}, unlisted ? `Incident ${text} is not in this list. The filters may be hiding it.` : incidents.length === 0 ? "No incidents match these filters." : "No incident in this list has that in its name or tags. The filters may be hiding it."),
          unlisted && h("a", { class: "button", href: only }, `Open incident ${text}`))
      : h("div", { class: "table list" }, h("table", {},
          h("thead", {}, h("tr", {}, ["ID", "Severity", "Status", "Name", "Owner", "Classification", `Created (${zone()})`, ""].map((t, i) => h("th", { class: i === 0 ? "num" : i > 3 && t && "more" }, t)))),
          h("tbody", {}, found.map(i => {
            const href = `#/incidents/${encodeURIComponent(i.id)}`;
            return openRow(href,
              h("td", { class: "tight num" }, i.id), h("td", { class: "tight" }, severity(i.severity)), h("td", { class: "tight" }, state(i.status)),
              h("td", { class: "name" }, h("a", { href }, i.displayName || `Incident ${i.id}`), tagsOf(i).length > 0 && h("small", {}, "Tags: " + tagsOf(i).join(", "))),
              h("td", { class: "more" }, i.assignedTo || h("span", { class: "none" }, "Unassigned")),
              h("td", { class: "more" }, i.classification && i.classification !== "unknown" ? words(i.classification) : ""),
              h("td", { class: "more" }, when(i.createdDateTime)));
          })))),
      full && (limit < INCIDENT_MOST ? next : h("p", { class: "after" }, `These are the newest ${INCIDENT_MOST.toLocaleString()}. Use the filters to find older ones.`)), older);
  }

  // A queue stays open all day. New incidents are counted, and only added when asked for, so the list does not move under the
  // pointer. Nothing is asked for while the tab is in the background, and it looks again when it comes back.
  async function look() {
    if (page !== visit) { clearInterval(timer); document.removeEventListener("visibilitychange", look); return; }
    if (document.hidden || !shown) return;
    const before = shown;
    let incidents;
    try { ({ incidents } = await api("/incidents?" + before.query)); }
    catch (error) {
      if (page !== visit || shown !== before) return;
      // A quiet queue looks the same as one that is not checked any more. A single failure is left out, unless nobody asked for long.
      if (++missed > 1 || Date.now() - checked > 300_000) render(lost, h("div", { class: "note warning" }, h("p", {}, "No check for new incidents has worked since ", when(new Date(checked).toISOString()), `. ${[error.message, error.fix].filter(Boolean).join(" ")}`)));
      return;
    }
    if (page !== visit || shown !== before) return;
    lookedAt();
    // An older one can also turn up, when another left the list. That is not news.
    const count = incidents.filter(i => !before.ids.has(i.id) && Date.parse(i.createdDateTime) > before.newest).length;
    if (!count) return;
    title(`(${count}) Incidents`);
    render(arrived, h("div", { class: "note row" }, h("strong", { class: "grow" }, count === 1 ? "There is 1 new incident." : `There are ${count} new incidents.`),
      h("button", { type: "button", onclick: () => load() }, count === 1 ? "Show it" : "Show them")));
  }
  const timer = setInterval(look, 60_000);
  document.addEventListener("visibilitychange", look);

  await load();
}

// The sign-in name of the person, asked for once. An app has none, and then there is no button for it.
let me;
async function whoAmI() {
  if (me !== undefined) return;
  // After a failure it is asked again with the next incident.
  try { me = (await api("/me")).user || null; } catch { /* only the button is missing */ }
}

// Defender saves any text as the owner, and an incident with a misspelt one is in nobody's queue.
const ownerSaved = name => name.includes("@") || name.toLowerCase() === "none" ? "Owner saved." : `Owner saved. '${name}' does not look like a sign-in name, such as sam@example.com.`;

async function incidentView(id) {
  const mine = visit;
  render(main, back("incidents", "Incidents"), ghost("the incident", 5));
  let incident;
  // Kept outside draw(), which rebuilds the page after each change, so half-written text is never lost.
  const kept = notes.get(id);
  const comment = h("textarea", { rows: 3, value: kept?.comment, oninput: () => keep() });
  const reason = h("input", { value: kept?.reason, oninput: () => keep() });
  let draft = kept?.draft || null;
  const opened = new Set();
  const keep = () => { if (comment.value || reason.value || draft) notes.set(id, { comment: comment.value, reason: reason.value, draft }); else notes.delete(id); };
  try { [incident] = await Promise.all([api(`/incidents/${encodeURIComponent(id)}`), whoAmI()]); }
  catch (error) { if (mine === visit) render(main, back("incidents", "Incidents"), problem(error)); return; }
  // With only one alert there is nothing to choose from.
  if (incident.alerts?.length === 1) opened.add(incident.alerts[0].id);
  draw();

  async function update(button, change, message, saved) {
    const { assignedTo, status, classification, determination } = incident;
    await busy(button, async () => {
      let answer;
      try {
        answer = await api(`/incidents/${encodeURIComponent(id)}`, { method: "PATCH", body: { unassign: false, ...change, seen: { assignedTo, status, classification, determination } } });
      } catch (error) {
        // Someone else got there first, so show what they did next to the message.
        if (error.status === 409) { incident = await api(`/incidents/${encodeURIComponent(id)}`).catch(() => incident); draw(); }
        throw error;
      }
      saved?.();
      keep();
      // The answer has the incident as it is now, but not its alerts and comments.
      const { alerts, evidence, comments } = incident;
      await reread({ ...incident, ...answer, alerts, evidence, comments }, message);
    });
  }

  // Shows the incident after a change, or what is known of it when it cannot be read.
  async function reread(known, message) {
    const fresh = await api(`/incidents/${encodeURIComponent(id)}`).catch(() => null);
    incident = fresh || known;
    draw();
    if (fresh) toast(message); else toastUnread(message);
  }

  function draw() {
    if (mine !== visit) return;
    title(`${incident.id} ${incident.displayName || "Incident"}`);
    const owner = h("input", { value: incident.assignedTo || "", placeholder: "Unassigned" });
    const assign = h("button", { type: "submit" }, "Assign");
    const clear = h("button", { type: "button" }, "Unassign");
    clear.addEventListener("click", () => update(clear, { unassign: true }, "Incident unassigned."));

    const take = h("button", { type: "button" }, "Assign to me");
    take.addEventListener("click", () => update(take, { assignedTo: me }, "Incident assigned to you."));

    const closed = incident.status === "resolved";
    reason.placeholder = incident.resolvingComment ? "Leave blank to keep the current note" : "";
    const known = value => value && value !== "unknown" ? value : "";
    const value = draft || { classification: known(incident.classification), determination: known(incident.determination) };
    const outcome = h("select");
    const hint = h("p", { class: "hint", role: "alert" });
    const fill = chosen => {
      // Microsoft adds values over time, so one that is already saved is always offered.
      const options = [...new Set([...(determinations[chosen] || []), chosen === incident.classification && known(incident.determination)])].filter(Boolean);
      render(outcome, h("option", { value: "" }, "Not set"), options.map(d => h("option", { value: d }, words(d))));
      if (options.includes(value.determination)) outcome.value = value.determination;
    };
    const remember = () => { draft = { classification: verdict.value, determination: outcome.value }; keep(); };
    const verdict = select([...classifications, ...(value.classification && !determinations[value.classification] ? [[value.classification, words(value.classification)]] : [])], value.classification, e => { fill(e.target.value); remember(); render(hint); verdict.removeAttribute("aria-invalid"); });
    outcome.addEventListener("change", remember);
    fill(value.classification);
    const chosen = () => {
      if (verdict.value) return { classification: verdict.value, determination: outcome.value || null };
      render(hint, "Choose a classification first.");
      verdict.setAttribute("aria-invalid", "true");
      verdict.focus();
      return null;
    };
    const close = h("button", { type: "submit", class: "primary" }, closed ? "Update outcome" : "Classify and close");
    const classify = h("button", { type: "button" }, "Classify only");
    classify.addEventListener("click", () => { const c = chosen(); if (c) update(classify, c, "Classification saved.", () => { draft = null; }); });
    const send = h("button", { type: "submit" }, "Add comment");
    const link = safeLink(incident.incidentWebUrl);
    // What is done to a merged incident is not seen by anybody, so nothing is offered.
    const merged = !!incident.redirectIncidentId;
    const alerts = incident.alerts || [], tags = tagsOf(incident);
    const reopen = h("button", { type: "button" }, "Reopen");
    reopen.addEventListener("click", () => update(reopen, { status: "active" }, "Incident reopened."));
    const start = h("button", { type: "button" }, "Mark as in progress");
    start.addEventListener("click", () => update(start, { status: "inProgress" }, "Incident marked as in progress."));

    render(main,
      back("incidents", "Incidents"),
      h("div", { class: "head" }, h("h1", {}, incident.displayName || `Incident ${incident.id}`), h("span", { class: "grow" }),
        closed ? reopen : !merged && incident.status !== "inProgress" && start,
        link && h("a", { class: "button", href: link, target: "_blank", rel: "noopener noreferrer" }, "Open in Defender")),
      // What is saved. The form beside it can hold choices that are not saved yet, so both are shown.
      h("dl", { class: "facts" },
        fact("Status", state(incident.status)), fact("Severity", severity(incident.severity)), typeof incident.priorityScore === "number" && fact("Priority", priority(incident.priorityScore)), fact("Owner", incident.assignedTo || "Unassigned"),
        fact("Classification", words(incident.classification)), known(incident.determination) && fact("Determination", words(incident.determination)),
        tags.length > 0 && fact("Tags", tags.join(", ")),
        fact(`Created (${zone()})`, when(incident.createdDateTime)), fact(`Updated (${zone()})`, when(incident.lastUpdateDateTime)), fact("ID", incident.id)),
      incident.description && h("p", { class: "text" }, incident.description),
      incident.resolvingComment && h("p", { class: "text" }, h("strong", {}, "Closing note: "), incident.resolvingComment),
      incident.redirectIncidentId && h("div", { class: "note warning" }, h("p", {}, "Defender merged this incident into ", h("a", { href: `#/incidents/${encodeURIComponent(incident.redirectIncidentId)}` }, `incident ${incident.redirectIncidentId}`), ", which has the alerts of both. Work on that one.")),
      h("div", { class: !merged && "split wide" },
        h("div", {},
          // Beside the form, because it can be long, and what an analyst does next should stay in sight.
          incident.summary && [h("h2", {}, "Attack summary"), h("p", { class: "text" }, incident.summary)],
          h("h2", {}, "Alerts"),
          alerts.length === 0 ? h("p", {}, "This incident has no alerts you can see.") : capped(alerts, 20, part => h("div", { class: "table" }, h("table", {},
            h("thead", {}, h("tr", {}, ["Severity", "Status", "Title", "Product", "Techniques", `Created (${zone()})`].map(t => h("th", { class: (t === "Status" || t === "Product") && "more" }, t)))),
            h("tbody", {}, part.map(a => alertRows(a, opened)))))),
          incident.evidence?.length > 0 && [h("h2", {}, "Evidence"), capped(incident.evidence, 20, part => h("div", { class: "table" }, h("table", {},
            h("thead", {}, h("tr", {}, ["Type", "Name", "Verdict", "Role", "Details"].map((t, i) => h("th", { class: i > 2 && "more" }, t)))),
            h("tbody", {}, part.map(e => h("tr", {}, h("td", { class: "tight" }, e.type), h("td", { class: "value" }, e.name),
              h("td", { class: "tight" }, e.verdict !== "unknown" && state(e.verdict), e.remediation && h("small", { class: e.open ? "open" : "" }, e.remediation === "active" ? "Not remediated yet" : words(e.remediation))), h("td", { class: "more" }, e.roles.map(words).join(", ")),
              h("td", { class: "value more" }, e.detail && h("span", { class: "clip", title: e.detail }, e.detail))))))))],
          h("h2", {}, "Comments"),
          (incident.comments || []).map(c => h("div", { class: "comment" }, h("small", {}, c.createdByDisplayName || "Unknown", ", ", when(c.createdDateTime)), h("p", {}, c.comment))),
          // Text that was not sent stays, so that it can be copied.
          (!merged || comment.value) && h("form", { class: "form", onsubmit: e => {
            e.preventDefault();
            if (!comment.value.trim()) { comment.focus(); return; }
            busy(send, async () => {
              const text = comment.value.trim();
              await api(`/incidents/${encodeURIComponent(id)}/comments`, { method: "POST", body: { comment: text } });
              comment.value = "";
              keep();
              await reread({ ...incident, comments: [...(incident.comments || []), { comment: text, createdByDisplayName: me, createdDateTime: new Date().toISOString() }] }, "Comment added.");
            });
          } }, field("New comment", comment), h("div", { class: "row" }, send))),
        !merged && h("div", { class: "panel" },
          h("form", { class: "form", onsubmit: e => { e.preventDefault(); if (owner.value.trim()) update(assign, { assignedTo: owner.value.trim() }, ownerSaved(owner.value.trim())); else owner.focus(); } },
            field("Owner", owner), h("div", { class: "row" }, assign, me && me.toLowerCase() !== incident.assignedTo?.toLowerCase() && take, incident.assignedTo && clear)),
          h("form", { class: "form", onsubmit: e => { e.preventDefault(); const c = chosen(); if (c) update(close, { ...c, status: "resolved", resolvingComment: reason.value.trim() || null }, closed ? "Outcome updated." : "Incident closed.", () => { draft = null; reason.value = ""; }); } },
            field("Classification", verdict), hint, field("Determination", outcome), field("Closing note", reason), h("div", { class: "row" }, close, !closed && classify)))));
  }
}

/* ---------- KQL ---------- */

let pending = null;
const kqlState = { query: "SecurityIncident\n| summarize Incidents = dcount(IncidentNumber) by Severity\n| order by Incidents desc", engine: "logs", since: "24h", result: null, failed: null, running: null };
let showKql = null;

const ranges = [["1h", "Last hour"], ["24h", "Last 24 hours"], ["7d", "Last 7 days"], ["30d", "Last 30 days"], ["90d", "Last 90 days"]];

// Picks a time range. One that a rule brought along, such as 14d, is added to the list first.
function setRange(node, value) {
  if (![...node.options].some(o => o.value === value)) {
    const [, count, unit] = value.match(/^(\d+)([mhd])$/) || [];
    node.append(h("option", { value }, count ? `Last ${count} ${{ m: "minutes", h: "hours", d: "days" }[unit]}` : value));
  }
  node.value = value;
}

function readHistory() {
  try { return JSON.parse(localStorage.getItem(HISTORY)) || []; } catch { return []; }
}

function kqlView() {
  // A query brought from another page takes the place of one that is still running.
  if (pending) { kqlState.running?.abort(); Object.assign(kqlState, pending, { result: null, failed: null, running: null }); pending = null; }
  const kql = editor(kqlState.query, "KQL query");
  const output = h("div");
  const past = h("div", { class: "history" });
  const clear = h("button", { type: "button", class: "quiet", onclick: () => { localStorage.removeItem(HISTORY); drawHistory(); } }, "Clear history");
  const run = h("button", { type: "button", class: "primary", title: "Ctrl+Enter or Cmd+Enter" }, "Run query");
  const stop = h("button", { type: "button", class: "idle" }, "Stop");
  const engine = select([["logs", "Log Analytics"], ["hunting", "Advanced hunting"]], kqlState.engine, e => { kqlState.engine = e.target.value; });
  const since = select(ranges, kqlState.since, e => { kqlState.since = e.target.value; });
  setRange(since, kqlState.since);

  kql.input.addEventListener("input", () => { kqlState.query = kql.input.value; });
  kql.input.addEventListener("keydown", e => { if ((e.metaKey || e.ctrlKey) && e.key === "Enter") { e.preventDefault(); execute(); } });
  run.addEventListener("click", execute);
  stop.addEventListener("click", () => kqlState.running?.abort());

  render(main,
    h("div", { class: "head" }, h("h1", {}, "KQL")),
    h("div", { class: "split" },
      h("div", {}, kql.node, h("div", { class: "tools" }, field("Run against", engine), field("Time range", since), run, stop), output),
      h("section", {}, h("div", { class: "row" }, h("h2", {}, "History"), h("span", { class: "grow" }), clear), past)));
  const mine = visit;
  showKql = () => { if (mine !== visit) return false; drawHistory(); drawResult(); return true; };
  showKql();

  function drawHistory() {
    const items = readHistory();
    clear.classList.toggle("idle", items.length === 0);
    render(past, ...(items.length === 0 ? [h("p", { class: "empty" }, "Queries you run appear here, so you can run them again. They stay in this browser.")] : items.map(item =>
      h("button", { type: "button", title: item.query, onclick: () => {
        kqlState.query = item.query; kqlState.engine = engine.value = item.engine; kqlState.since = item.since; setRange(since, item.since); kql.set(item.query); kql.input.focus();
      } }, h("small", {}, item.engine === "logs" ? "Log Analytics, " : "Advanced hunting, ", when(new Date(item.at).toISOString())), item.query.split("\n").slice(0, 2).join("\n")))));
  }

  function drawResult() {
    const { result, failed, running } = kqlState;
    run.disabled = !!running;
    stop.classList.toggle("idle", !running);
    if (running) { render(output, ghost("results", 5)); return; }
    if (failed) {
      render(output, failed.name === "AbortError" ? h("p", { class: "empty" }, "The query was stopped.") : failed.issues
        ? h("div", { class: "note error", role: "alert" }, failed.issues.map(i => h("p", {}, `Line ${i.line}, column ${i.column}: ${i.message}`))) : problem(failed));
      return;
    }
    if (!result) return;
    const show = value => value === null || value === undefined ? "" : typeof value === "object" ? JSON.stringify(value) : String(value);
    const limit = 1000;
    // The server sends a whole number that is too large for JavaScript as text.
    const isNumber = (value, i) => typeof value === "number" || (/^(long|int64|uint64)$/i.test(result.columns[i].type) && /^-?\d+$/.test(value));
    render(output, 
      h("div", { class: "head" }, h("strong", { title: `Took ${(result.milliseconds / 1000).toFixed(1)} seconds` }, `${result.rows.length} ${result.rows.length === 1 ? "row" : "rows"}`), result.rows.length > limit && h("span", { class: "count" }, `Showing the first ${limit}`), h("span", { class: "grow" }),
        h("button", { type: "button", onclick: () => download("results.csv", "text/csv", forExcel(toCsv(result, show, isNumber))) }, "Export CSV"),
        h("button", { type: "button", onclick: () => download("results.json", "application/json", JSON.stringify(result.rows.map(r => Object.fromEntries(result.columns.map((c, i) => [c.name, r[i]]))), null, 2)) }, "Export JSON")),
      result.warning ? h("div", { class: "note warning" }, h("p", {}, result.warning)) : "",
      result.rows.length === 0 ? h("p", { class: "empty" }, "The query ran and returned no rows.") :
        h("div", { class: "table results" }, h("table", {},
          h("thead", {}, h("tr", {}, result.columns.map((c, i) => h("th", { title: c.type, class: result.rows.some(r => isNumber(r[i], i)) && "num" }, c.name)))),
          h("tbody", { onclick: e => e.target.closest("td")?.classList.toggle("open") }, result.rows.slice(0, limit).map(r => h("tr", {}, r.map((v, i) => h("td", { class: isNumber(v, i) ? "num" : undefined }, show(v)))))))));
  }
}

// Runs on when the page is left, because a query can take minutes. The page picks it up again, and a message says when it is done.
async function execute() {
  if (kqlState.running) return;
  const { query, engine, since } = kqlState;
  const controller = new AbortController();
  Object.assign(kqlState, { running: controller, result: null, failed: null });
  showKql();
  let result = null, failed = null;
  try {
    const issues = (await issuesFor(query)).filter(i => i.error);
    if (issues.length) failed = { issues };
    else result = await api("/kql", { method: "POST", signal: controller.signal, body: { query, engine, since } });
  } catch (error) { failed = error; }
  if (kqlState.running !== controller) return;
  Object.assign(kqlState, { running: null, result, failed });
  if (result) {
    const items = readHistory().filter(i => i.query !== query || i.engine !== engine);
    localStorage.setItem(HISTORY, JSON.stringify([{ query, engine, since, at: Date.now() }, ...items].slice(0, 50)));
  }
  if (!showKql()) toast(result ? `Your query finished with ${result.rows.length} ${result.rows.length === 1 ? "row" : "rows"}.` : "Your query failed.", { label: "Show", run: () => { location.hash = "#/kql"; } });
}

// Text that starts like a formula gets an apostrophe, so a spreadsheet does not run attacker-written log data.
function toCsv(result, show, isNumber) {
  const cell = (value, isText) => {
    let text = show(value);
    if (isText && /^[=+\-@\t\r]/.test(text)) text = "'" + text;
    return /[",\r\n]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
  };
  return [result.columns.map(c => cell(c.name, true)), ...result.rows.map(r => r.map((v, i) => cell(v, !isNumber(v, i))))].map(r => r.join(",")).join("\r\n") + "\r\n";
}

// Excel on Windows takes a CSV file for an old encoding, unless it starts with this mark. It is left out where it changes nothing.
const forExcel = csv => (/[^\0-\x7F]/.test(csv) ? "\uFEFF" : "") + csv;

/* ---------- library ---------- */

const libraryDefaults = { q: "", kind: "", severity: "", runs: "" };
let library = null;

const runsIn = item => item.kind === "hunting" ? (item.engine === "logs" ? "Log Analytics" : "Advanced hunting") : item.targets.map(t => t === "sentinel" ? "Sentinel" : "Defender").join(", ");
// "Update available" and "Edited" need a decision. A file that matches the library does not.
const localState = files => files.some(f => f.state === "update") ? "Update available" : files.some(f => f.state === "edited") ? "Edited" : files.length ? "Saved" : "";

async function loadLibrary(refresh) {
  if (!library || refresh) library = await api("/library" + (refresh ? "?refresh=true" : ""));
  return library;
}

async function libraryView() {
  const filters = readFilters(libraryDefaults);
  const body = h("div");
  const count = h("span", { class: "count" });
  const refresh = h("button", { type: "button", onclick: () => load(true) }, "Refresh");
  const search = h("input", { type: "search", value: filters.q, title: "Press / to search", "data-search": true, oninput: () => { filters.q = search.value; draw(); } });
  const pick = (key, options) => filterSelect(filters, key, options, draw);
  render(main, h("div", { class: "head" }, h("h1", {}, "Library"), count, h("span", { class: "grow" }), refresh),
    h("div", { class: "tools" },
      field("Search name, technique, ISM control, advisory or query", search, "search"),
      field("Kind", pick("kind", [["", "Any"], ["rule", "Rules"], ["hunting", "Hunting queries"]])),
      field("Severity", pick("severity", [["", "Any"], ["high", "High"], ["medium", "Medium"], ["low", "Low"], ["informational", "Informational"]])),
      field("Runs in", pick("runs", [["", "Any"], ["sentinel", "Sentinel"], ["defender", "Defender"]]))),
    body);

  async function load(force) {
    if (!library || force) {
      if (body.querySelector("table")) body.setAttribute("aria-busy", "true"); else render(body, ghost("the library"));
      refresh.disabled = true;
      try { await loadLibrary(force); }
      catch (error) { render(body, problem(error)); return; }
      finally { refresh.disabled = false; body.removeAttribute("aria-busy"); }
    }
    draw();
  }

  function draw() {
    if (!body.isConnected) return;
    writeFilters("library", filters, libraryDefaults);
    if (!library) return;
    const text = filters.q.trim().toLowerCase();
    const inTarget = item => item.kind === "rule" ? item.targets.includes(filters.runs) : (item.engine === "logs" ? "sentinel" : "defender") === filters.runs;
    const shown = library.items.filter(i =>
      (!filters.kind || i.kind === filters.kind) && (!filters.severity || i.severity === filters.severity) && (!filters.runs || inTarget(i)) &&
      (!text || [i.name, i.description, i.query, i.file, ...i.techniques, ...i.tactics, ...i.ismControls, ...i.advisories].some(v => v && v.toLowerCase().includes(text))));
    count.textContent = shown.length === library.items.length ? `${shown.length} from ${library.name}` : `${shown.length} of ${library.items.length} from ${library.name}`;
    render(body,
      library.problems.map(p => h("div", { class: "note warning" }, h("p", {}, p))),
      shown.length === 0 ? h("p", { class: "empty" }, "Nothing in the library matches these filters.")
        : capped(shown, 200, part => h("div", { class: "table list" }, h("table", {},
            h("thead", {}, h("tr", {}, ["Severity", "Name", "Kind", "Runs in", "Status", "This repository", ""].map((t, i) => h("th", { class: i > 1 && i < 5 && "more" }, t)))),
            h("tbody", {}, part.map(i => openRow(`#/library/${i.id}`,
              h("td", { class: "tight" }, i.severity ? severity(i.severity) : ""),
              h("td", { class: "name" }, h("a", { href: `#/library/${i.id}` }, i.name)),
              h("td", { class: "more" }, i.kind === "hunting" ? "Hunting query" : "Rule"),
              h("td", { class: "more" }, runsIn(i)),
              h("td", { class: "more" }, i.status && i.status !== "production" ? words(i.status) : ""),
              h("td", { class: "tight" }, localState(i.local)))))))));
  }

  await load(false);
}

async function libraryItemView(id) {
  const mine = visit;
  if (!library) render(main, back("library", "Library"), ghost("the detection", 5));
  try { await loadLibrary(false); }
  catch (error) { if (mine === visit) render(main, back("library", "Library"), problem(error)); return; }
  if (mine !== visit) return;
  const item = library.items.find(i => i.id === id);
  if (!item) { render(main, back("library", "Library"), h("p", { class: "empty" }, "This is not in the library any more.")); return; }
  title(item.name);
  const messages = h("div");
  const code = h("code");
  highlight(code, item.query);
  const where = { sentinel: "Sentinel", defender: "Defender" };

  // A file that was edited here has no button, because replacing it would lose that work.
  const saveButton = (target, main) => {
    const file = item.local.find(f => (f.target || null) === target);
    if (file && file.state !== "update") return null;
    const label = file ? `Update ${where[target] || "saved"} file` : target ? `Save for ${where[target]}` : "Save to repository";
    const button = h("button", { type: "button", class: main && "primary" }, label);
    button.addEventListener("click", () => busy(button, async () => {
      const saved = await api("/library/import", { method: "POST", body: { id: item.id, target } });
      item.local = [...item.local.filter(f => (f.target || null) !== target), saved];
      if (mine === visit) draw();
      toast(target && !file ? `Saved ${saved.file}. The rule is off until you turn it on in that file.` : `Saved ${saved.file}.`);
    }));
    return button;
  };
  const test = main => h("button", { type: "button", class: main && "primary", onclick: () => { pending = { query: item.query, engine: item.engine }; location.hash = "#/kql"; } }, "Open in KQL");

  function draw() {
    const links = item.references.map(safeLink).filter(Boolean);
    render(main, back("library", "Library"),
      h("div", { class: "head" }, h("h1", {}, item.name), h("span", { class: "grow" }),
        item.kind === "hunting" ? [saveButton(null, false), test(true)] : [test(false), item.targets.toReversed().map(t => saveButton(t, t === item.targets[0]))]),
      messages,
      h("dl", { class: "facts" },
        item.severity && fact("Severity", severity(item.severity)), item.status && fact("Status", words(item.status)), fact("Runs in", runsIn(item)),
        fact("Tactics", item.tactics.map(t => t.replace(/([a-z])([A-Z])/g, "$1 $2")).join(", ")), fact("Techniques", item.techniques.join(", ")), fact("ISM controls", item.ismControls.join(", ")),
        item.advisories.length > 0 && fact("Advisories", item.advisories.join(", "))),
      h("p", { class: "text" }, item.description),
      item.local.length > 0 && [h("h2", {}, "In this repository"), item.local.map(f => h("p", {}, h("code", {}, f.file), f.state === "update" ? " has an update available." : f.state === "edited" ? `. ${f.note}` : ""))],
      h("h2", {}, "Query"), h("pre", { class: "block", tabindex: "0" }, code),
      item.falsePositives.length > 0 && [h("h2", {}, "False positives"), h("ul", {}, item.falsePositives.map(f => h("li", {}, f)))],
      links.length > 0 && [h("h2", {}, "References"), h("ul", {}, links.map(l => h("li", {}, h("a", { href: l, target: "_blank", rel: "noopener noreferrer" }, l))))]);
  }

  draw();
}

/* ---------- drift ---------- */

const changeText = {
  added: "In Git, not in the tenant", modified: "Changed in Git", drifted: "Changed in the tenant", autoDisabled: "Auto disabled",
  deleted: "Removed from Git", unmanaged: "Only in the tenant",
};
async function driftView() {
  const body = h("div");
  const refresh = h("button", { type: "button", onclick: () => load() }, "Check again");
  render(main, h("div", { class: "head" }, h("h1", {}, "Drift"), h("span", { class: "grow" }), refresh), body);
  await load();

  async function load() {
    refresh.disabled = true;
    render(body, ghost("differences", 4));
    try {
      const plan = await api("/plan");
      const { changes } = plan, same = plan.summary.inSync;
      const rules = n => `${n} ${n === 1 ? "rule" : "rules"}`;
      render(body,
        plan.warnings.map(w => h("div", { class: "note warning" }, h("p", {}, w))),
        changes.length === 0
          ? h("p", { class: "empty" }, same ? `Git and the tenant match, across ${rules(same)}.` : "There are no rules in Git or in the tenant.")
          : [h("p", {}, h("strong", {}, `${rules(changes.length)} ${changes.length === 1 ? "differs" : "differ"} between Git and the tenant.`), same > 0 && ` ${same} ${same === 1 ? "matches" : "match"}.`),
              capped(changes, 50, part => h("div", { class: "table" }, part.map(c => change(c, changes.length <= 5)))),
              h("p", { class: "after" }, "To deploy what is in Git, run ", h("code", {}, "sentinel-workbench gitops apply"), ". To bring tenant changes into Git, run ", h("code", {}, "sentinel-workbench gitops pull"), ".")]);
    } catch (error) { render(body, problem(error)); }
    finally { refresh.disabled = false; }
  }

  function change(item, few) {
    const isQuery = f => f.path === "query" || f.path === "queryCondition.queryText";
    const fields = item.fields.filter(f => !isQuery(f));
    // In the heading, because the rest is folded when there are many. The last one repeats "Changed in the tenant".
    const effects = item.change === "drifted" && !item.unclear ? item.consequences.slice(0, -1) : item.consequences;
    return h("details", { class: "change", open: few },
      h("summary", {}, h("span", { class: item.change === "autoDisabled" ? "badge" : `kind ${item.change}` }, item.unclear ? "Different in the tenant" : changeText[item.change]), h("strong", {}, item.displayName),
        effects.length > 0 && h("span", { class: "effects" }, effects.map((e, i) => [i > 0 && " ", e === "Apply turns it off." ? h("strong", {}, e) : e])), h("span", { class: "file" }, item.file || (item.source === "sentinel" ? "Sentinel" : "Defender"))),
      h("div", { class: "body" },
        item.note && h("p", {}, item.note),
        item.changed && h("p", {}, `${item.changed.deleted ? "Deleted" : "Last changed"} in the tenant on `, when(item.changed.at), item.changed.by ? ` by ${item.changed.by}.` : "."),
        fields.length ? h("div", { class: "scroll" }, h("table", {}, h("thead", {}, h("tr", {}, ["Setting", "Tenant", "Git"].map(t => h("th", {}, t)))),
          h("tbody", {}, fields.map(f => h("tr", {}, h("td", { class: "tight" }, h("code", {}, f.path)), h("td", {}, marked(f.live, f.desired, "del")), h("td", {}, marked(f.desired, f.live, "add"))))))) : null,
        item.fields.filter(isQuery).map(f => [h("p", { class: "legend" }, h("span", { class: "del" }, "Query in the tenant"), h("span", { class: "add" }, "Query in Git")), diff(f.live || "", f.desired || "")]),
        !item.note && !item.changed && !item.fields.length && h("p", {}, "The whole rule is new.")));
  }
}

// Characters that cannot be seen are shown, so a rule cannot look different from what runs. As in Text.cs.
function reveal(text) {
  return text.replace(/[\u202A-\u202E\u2066-\u2069\u00AD\u115F\u1160\u180E\u200B\u2060-\u2064\u3164\uFEFF\uFFA0\u{E0000}-\u{E007F}]|(?<![^\0-\x7F])[\u061C\u200C-\u200F](?![^\0-\x7F])/gu,
    c => `[U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}]`);
}

// One side of a setting that changed. In a long value, such as a list of entity mappings, the part that is different is marked.
function marked(value, other, kind) {
  if (value === null || value === undefined) return "not set";
  const text = reveal(value), against = reveal(other ?? "");
  if (!other || Math.max(text.length, against.length) <= 60) return text;
  let start = 0, end = 0;
  const shorter = Math.min(text.length, against.length);
  while (start < shorter && text[start] === against[start]) start++;
  while (end < shorter - start && text.at(-1 - end) === against.at(-1 - end)) end++;
  // Whole words are easier to read, and an emoji is never cut in half.
  while (start > 0 && /[\w\uD800-\uDFFF]/.test(text[start - 1])) start--;
  while (end > 0 && /[\w\uD800-\uDFFF]/.test(text.at(-end))) end--;
  return [text.slice(0, start), start < text.length - end && h("span", { class: kind }, text.slice(start, text.length - end)), text.slice(text.length - end)];
}

function diff(before, after) {
  const a = reveal(before).split("\n"), b = reveal(after).split("\n");
  if (a.length * b.length > 4e6) return h("p", {}, "The queries are too long to compare here. Use 'gitops plan' instead.");
  const common = Array.from({ length: a.length + 1 }, () => new Uint16Array(b.length + 1));
  for (let i = a.length - 1; i >= 0; i--) for (let j = b.length - 1; j >= 0; j--) common[i][j] = a[i] === b[j] ? common[i + 1][j + 1] + 1 : Math.max(common[i + 1][j], common[i][j + 1]);
  const lines = [];
  for (let i = 0, j = 0; i < a.length || j < b.length;) {
    if (i < a.length && j < b.length && a[i] === b[j]) { lines.push(h("div", {}, "  " + a[i++])); j++; }
    else if (j === b.length || (i < a.length && common[i + 1][j] >= common[i][j + 1])) lines.push(h("div", { class: "del" }, "- " + a[i++]));
    else lines.push(h("div", { class: "add" }, "+ " + b[j++]));
  }
  return h("div", { class: "diff" }, lines);
}

/* ---------- access ---------- */

let canSignIn = false;

async function accessView() {
  const body = h("div");
  const refresh = h("button", { type: "button", title: "Tests each Microsoft API with your sign-in. Nothing is changed.", onclick: () => load() }, "Check again");
  const signIn = h("button", { type: "button", class: "primary" }, "Sign in with Entra ID");
  signIn.addEventListener("click", () => busy(signIn, async () => {
    toast("Finish signing in in the browser tab that opens.");
    const { user } = await api("/sign-in", { method: "POST" });
    me = undefined;
    ruleData = runCheck = null;
    toast(`Signed in as ${user || "unknown user"}.`);
    await load();
  }));
  render(main, h("div", { class: "head" }, h("h1", {}, "Access"), h("span", { class: "grow" }), refresh, canSignIn && signIn), body);
  await load();

  async function load() {
    refresh.disabled = true;
    if (body.firstChild) body.setAttribute("aria-busy", "true"); else render(body, ghost("access checks", 12));
    try {
      const { checks } = await api("/doctor");
      // It can be somebody else by now, after a sign-in in a terminal.
      me = undefined;
      // A check that passed needs no explanation, apart from who is signed in.
      const quiet = c => c.status === "pass" && c.name !== "Sign-in";
      render(body, [...new Set(checks.map(c => c.area))].map(area => h("section", {}, h("h2", {}, area),
        h("div", { class: "table" }, checks.filter(c => c.area === area).map(c => h("div", { class: "check", title: quiet(c) ? c.detail : undefined },
          state(c.status), h("div", { class: "what" }, h("strong", {}, c.name), !quiet(c) && h("span", {}, c.detail)),
          c.fix && h("p", { class: "fix" }, h("strong", {}, "Fix: "), c.fix)))))));
    } catch (error) { render(body, problem(error)); }
    finally { refresh.disabled = false; body.removeAttribute("aria-busy"); }
  }
}

/* ---------- start ---------- */

// Counts page changes, so a slow response for a page the analyst has left is dropped.
let visit = 0;

// An address that was typed or cut off can hold a broken escape.
const decode = text => { try { return decodeURIComponent(text); } catch { return text; } };

function route() {
  visit++;
  address = location.hash;
  for (const old of toasts.querySelectorAll(".toast:not(.error)")) old.remove();
  const parts = location.hash.replace(/^#\/?/, "").split("?")[0].split("/").map(decode);
  const [page, a, b] = parts;
  for (const link of document.querySelectorAll(".bar nav a")) {
    if (link.getAttribute("href") === `#/${page || "rules"}`) { link.setAttribute("aria-current", "page"); title(link.textContent); }
    else link.removeAttribute("aria-current");
  }
  window.scrollTo(0, 0);
  const views = { incidents: incidentsView, kql: kqlView, library: libraryView, drift: driftView, access: accessView };
  const view = page === "rules" && a && b ? () => ruleView(a, b)
    : page === "incidents" && a ? () => incidentView(a)
    : page === "library" && a ? () => libraryItemView(a)
    : views[page] || rulesView;

  // A value that this page cannot show, such as one that Microsoft added later, would otherwise leave it loading forever.
  const mine = visit;
  (async () => view())().catch(error => {
    console.error(error);
    if (mine === visit) render(main, h("div", { class: "head" }, h("h1", {}, "This page could not be shown")),
      problem({ message: `Something in the answer was not as expected: ${error.message}.`, fix: "Refresh the page. If that does not help, 'incidents show' and 'rules get' print the same data in a terminal." }));
  });
}

function theme(value) {
  document.documentElement.dataset.theme = value;
  document.getElementById("theme").textContent = value === "dark" ? "Light theme" : "Dark theme";
}

theme(localStorage.getItem("workbench-theme") || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"));
document.getElementById("theme").addEventListener("click", () => {
  const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  localStorage.setItem("workbench-theme", next);
  theme(next);
});

document.addEventListener("keydown", e => {
  if (e.key === "/" && !e.target.closest("input, textarea, select")) {
    const box = document.querySelector("[data-search]");
    if (box) { e.preventDefault(); box.focus(); }
  }
});

// Its address would be taken for a page of the workbench.
document.querySelector(".skip-link").addEventListener("click", e => { e.preventDefault(); main.focus(); });

// The key is kept for each tab, and a browser gives a tab that was opened with a middle click nothing of the first one. So a
// new tab asks the others. Only pages from this very address and port can hear it.
const tabs = new BroadcastChannel("workbench-key");
tabs.addEventListener("message", e => { if (e.data === "ask" && sessionStorage.getItem(KEY)) tabs.postMessage({ key: sessionStorage.getItem(KEY) }); });

function askOtherTabs() {
  return new Promise(resolve => {
    let found = false, late = false;
    const refused = new Set();
    // A tab from before a restart answers with a key that has expired, so each one is tried.
    const hear = async ({ data }) => {
      if (!/^[0-9a-f]{64}$/.test(data?.key) || refused.has(data.key)) return;
      const status = await api("/status", { key: data.key }).catch(error => { if (error.status === 401) refused.add(data.key); });
      if (!status || found) return;
      found = true;
      clearTimeout(limit);
      clearInterval(again);
      tabs.removeEventListener("message", hear);
      sessionStorage.setItem(KEY, data.key);
      if (late) start(); else resolve(status);
    };
    // On a busy computer the answer can take longer. The page then says that it has no key, and still opens when one comes.
    const limit = setTimeout(() => { late = true; resolve(null); }, 5000);
    tabs.addEventListener("message", hear);
    // An answer can get lost, and a tab with a good key can also be opened later.
    const again = setInterval(() => tabs.postMessage("ask"), 2000);
    tabs.postMessage("ask");
  });
}

async function start() {
  const key = location.hash.match(/^#key=([0-9a-f]{64})$/);
  if (key) {
    sessionStorage.setItem(KEY, key[1]);
    history.replaceState(null, "", "#/rules");
  }
  try {
    const status = await api("/status").catch(async error => {
      const answer = error.status === 401 ? await askOtherTabs() : null;
      if (answer) return answer;
      throw error;
    });
    document.getElementById("workspace").textContent = status.workspace || "No workspace configured";
    canSignIn = status.canSignIn;
  } catch (error) {
    render(main, problem(error));
    return;
  }
  window.addEventListener("hashchange", route);
  route();
}

start();
