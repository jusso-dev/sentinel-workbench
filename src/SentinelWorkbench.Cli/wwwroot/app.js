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
      headers: { "X-Workbench-Key": sessionStorage.getItem(KEY) || "", ...(options.body ? { "Content-Type": "application/json" } : {}) },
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

function problem(error, title) {
  return h("div", { class: "note error", role: "alert" },
    h("p", {}, h("strong", {}, title ? title + " " : ""), error.message || error.error),
    error.fix && h("p", {}, h("strong", {}, "Fix: "), error.fix));
}

const loading = text => h("p", { class: "loading" }, text);
// Turns API values such as "inProgress" into "In progress".
function words(value) {
  if (!value || value === "unknown") return "Not set";
  if (value === "autoDisabled") return "AUTO DISABLED";
  const text = value.replace(/([A-Z])/g, " $1").toLowerCase();
  return text[0].toUpperCase() + text.slice(1);
}

const tag = (value, style) => h("span", { class: `tag ${style || value}` }, words(value));
const severity = value => h("span", { class: `severity ${value || "unknown"}` }, words(value));

// Tables show local time, while query results and the APIs use UTC. The zone is in each heading and both are in the tooltip.
const zone = new Intl.DateTimeFormat(undefined, { timeZoneName: "short" }).formatToParts(new Date()).find(p => p.type === "timeZoneName").value;

function when(value) {
  if (!value) return "";
  const date = new Date(value);
  return h("time", { datetime: value, title: `${date.toLocaleString()} ${zone}\n${date.toISOString()} UTC` },
    date.toLocaleString(undefined, { day: "numeric", month: "short", year: date.getFullYear() === new Date().getFullYear() ? undefined : "numeric", hour: "2-digit", minute: "2-digit" }));
}

function select(options, value, onchange, label) {
  const node = h("select", { onchange, "aria-label": label }, options.map(([v, text]) => h("option", { value: v }, text)));
  node.value = value;
  return node;
}

const field = (label, control, cls) => h("label", { class: cls }, label, control);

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

function editor(value, label, tall) {
  const code = h("code");
  const back = h("pre", { "aria-hidden": "true" }, code);
  const input = h("textarea", { spellcheck: "false", autocapitalize: "off", autocomplete: "off", "aria-label": label, wrap: "off", value });
  const paint = () => highlight(code, input.value);
  input.addEventListener("input", paint);
  input.addEventListener("scroll", () => { back.scrollTop = input.scrollTop; back.scrollLeft = input.scrollLeft; });
  paint();
  return { node: h("div", { class: tall ? "editor tall" : "editor" }, back, input), input, set(text) { input.value = text; paint(); } };
}

async function issuesFor(query) {
  const { issues } = await api("/kql/validate", { method: "POST", body: { query, engine: "logs" } });
  return issues;
}

/* ---------- rules ---------- */

const ruleState = { text: "", source: "", status: "", severity: "", sort: "status", down: false, data: null };
const severityRank = { high: 0, medium: 1, low: 2, informational: 3 };
const statusRank = { autoDisabled: 0, disabled: 1, enabled: 2 };

async function rulesView() {
  const body = h("div");
  const count = h("span", { class: "count" });
  const refresh = h("button", { type: "button", onclick: () => load(true) }, "Refresh");
  const search = h("input", { type: "search", placeholder: "Name, ID or query text", value: ruleState.text, "data-search": true, oninput: e => { ruleState.text = e.target.value; draw(); } });
  const pick = (key, options) => select(options, ruleState[key], e => { ruleState[key] = e.target.value; draw(); });

  render(main, 
    h("div", { class: "head" }, h("h1", {}, "Rules"), count, h("span", { class: "grow" }), refresh),
    h("div", { class: "tools" },
      field("Search ( / )", search, "search"),
      field("Source", pick("source", [["", "Sentinel and Defender"], ["sentinel", "Sentinel"], ["defender", "Defender"]])),
      field("Status", pick("status", [["", "Any"], ["enabled", "Enabled"], ["disabled", "Disabled"], ["autoDisabled", "AUTO DISABLED"]])),
      field("Severity", pick("severity", [["", "Any"], ["high", "High"], ["medium", "Medium"], ["low", "Low"], ["informational", "Informational"]]))),
    body);

  async function load(force) {
    if (!ruleState.data || force) {
      render(body, loading("Loading rules..."));
      refresh.disabled = true;
      try { ruleState.data = await api("/rules"); }
      catch (error) { render(body, problem(error)); return; }
      finally { refresh.disabled = false; }
    }
    draw();
  }

  function draw() {
    if (!ruleState.data) return;
    const text = ruleState.text.trim().toLowerCase();
    const { rules, problems } = ruleState.data;
    const shown = rules.filter(r =>
      (!ruleState.source || r.source === ruleState.source) &&
      (!ruleState.status || r.status === ruleState.status) &&
      (!ruleState.severity || r.severity === ruleState.severity) &&
      (!text || [r.name, r.id, r.query].some(v => v && v.toLowerCase().includes(text))));
    const keys = { status: r => statusRank[r.status] ?? 3, severity: r => severityRank[r.severity] ?? 4, modified: r => r.modified || "", name: r => r.name.toLowerCase(), source: r => r.source, kind: r => r.kind };
    const key = keys[ruleState.sort];
    shown.sort((a, b) => (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0) * (ruleState.down ? -1 : 1) || a.name.localeCompare(b.name));

    const off = rules.filter(r => r.status === "autoDisabled");
    count.textContent = shown.length === rules.length ? `${rules.length} rules` : `${shown.length} of ${rules.length} rules`;
    const column = (id, title) => h("th", { class: ["source", "kind", "modified"].includes(id) && "more", "aria-sort": ruleState.sort === id ? (ruleState.down ? "descending" : "ascending") : undefined },
      h("button", { type: "button", onclick: () => { ruleState.down = ruleState.sort === id && !ruleState.down; ruleState.sort = id; draw(); } },
        title, ruleState.sort === id ? (ruleState.down ? " \u2193" : " \u2191") : ""));

    render(body, 
      ...problems.map(p => h("div", { class: `note ${p.fix ? "error" : "warning"}` }, h("p", {}, h("strong", {}, p.source === "sentinel" ? "Sentinel: " : "Defender: "), p.error), p.fix && h("p", {}, h("strong", {}, "Fix: "), p.fix))),
      off.length && ruleState.status !== "autoDisabled"
        ? h("div", { class: "note error row" }, h("strong", {}, `${off.length} ${off.length === 1 ? "rule is" : "rules are"} AUTO DISABLED and not detecting anything.`), h("span", { class: "grow" }),
            h("button", { type: "button", onclick: () => { ruleState.status = "autoDisabled"; rulesView(); } }, "Show them"))
        : "",
      shown.length === 0
        ? h("div", { class: "empty" }, h("p", {}, rules.length ? "No rules match these filters." : "No rules were found."))
        : h("div", { class: "table list" }, h("table", {},
            h("thead", {}, h("tr", {}, column("status", "Status"), column("severity", "Severity"), column("name", "Name"), column("source", "Source"), column("kind", "Kind"), column("modified", `Modified (${zone})`), h("th", { class: "more" }, "Action"))),
            h("tbody", {}, shown.map(r => h("tr", {},
              h("td", { class: "tight" }, tag(r.status)),
              h("td", { class: "tight" }, severity(r.severity)),
              h("td", { class: "name" }, h("a", { href: `#/rules/${r.source}/${encodeURIComponent(r.id)}` }, r.name)),
              h("td", { class: "more" }, r.source === "sentinel" ? "Sentinel" : "Defender"),
              h("td", { class: "more" }, r.kind),
              h("td", { class: "more" }, when(r.modified)),
              h("td", { class: "tight more" }, toggle(r, draw))))))));
  }

  await load(false);
}

function toggle(rule, after) {
  const on = rule.status === "enabled";
  const button = h("button", { type: "button", "aria-label": `${on ? "Disable" : "Enable"} ${rule.name}` }, on ? "Disable" : "Enable");
  button.addEventListener("click", () => busy(button, () => setEnabled(rule, !on, after)));
  return button;
}

async function setEnabled(rule, enabled, after) {
  const updated = await api(`/rules/${rule.source}/${encodeURIComponent(rule.id)}/enabled`, { method: "POST", body: { enabled } });
  Object.assign(rule, updated);
  const cached = ruleState.data?.rules.find(r => r.source === rule.source && r.id === rule.id);
  if (cached) Object.assign(cached, updated);
  await after(rule);
  toast(`${rule.name} is ${rule.status === "autoDisabled" ? "AUTO DISABLED" : rule.status}.`, {
    label: "Undo",
    run: () => setEnabled(rule, !enabled, after).catch(toastError),
  });
}

async function ruleView(source, id) {
  const mine = visit;
  render(main, loading("Loading rule..."));
  let rule;
  try { rule = await api(`/rules/${source}/${encodeURIComponent(id)}`); }
  catch (error) { if (mine === visit) render(main, back("#/rules", "Rules"), problem(error)); return; }
  if (mine !== visit) return;

  const definition = h("pre", { class: "block", tabindex: "0" });
  const modified = h("span");
  const kql = rule.query === null || rule.query === undefined ? null : editor(rule.query, "Rule query", false);
  const messages = h("div");
  const status = h("span");
  const switcher = h("span");
  const show = () => {
    render(status, tag(rule.status));
    render(switcher, toggle(rule, reload));
    render(modified, when(rule.modified) || "Not known");
    definition.textContent = rule.yaml;
  };
  // Reads the rule back after every change, so the status, definition and version tag always agree.
  async function reload() {
    Object.assign(rule, await api(`/rules/${source}/${encodeURIComponent(id)}`));
    show();
  }
  show();

  const save = h("button", { type: "button", class: "primary", disabled: true }, "Save query to tenant");
  const revert = h("button", { type: "button", disabled: true }, "Revert");
  if (kql) {
    const changed = () => { save.disabled = revert.disabled = kql.input.value === rule.query; };
    kql.input.addEventListener("input", changed);
    revert.addEventListener("click", () => { kql.set(rule.query); render(messages); changed(); });
    save.addEventListener("click", async () => {
      save.disabled = true;
      try {
        const query = kql.input.value;
        await api(`/rules/${source}/${encodeURIComponent(id)}/query`, { method: "PUT", body: { query, etag: rule.etag } });
        await reload();
        ruleState.data = null;
        kql.set(rule.query);
        render(messages);
        toast("Query saved. Run 'gitops pull' to bring this change into Git.");
      } catch (error) { render(messages, problem(error)); }
      changed();
    });
  }

  render(main, 
    back("#/rules", "Rules"),
    h("div", { class: "head" }, h("h1", {}, rule.name), status, h("span", { class: "grow" }), switcher),
    h("dl", { class: "facts" },
      fact("Severity", severity(rule.severity)), fact("Source", source === "sentinel" ? "Microsoft Sentinel" : "Defender custom detection"),
      fact("Kind", rule.kind), fact(`Modified (${zone})`, modified), fact("ID", rule.id),
      rule.automatedActions?.length ? fact("Acts without an analyst", rule.automatedActions.join(", ")) : null),
    rule.description && h("p", { class: "text" }, rule.description),
    kql && [
      h("h2", {}, "Query"), messages, kql.node,
      h("div", { class: "row tools" }, save, revert,
        h("button", { type: "button", onclick: () => { pending = { query: kql.input.value, engine: source === "sentinel" ? "logs" : "hunting" }; location.hash = "#/kql"; } }, "Open in KQL workbench"))],
    h("h2", {}, "Definition"),
    definition);
}

const back = (href, text) => h("p", {}, h("a", { href }, `\u2190 ${text}`));
const fact = (name, value) => h("div", {}, h("dt", {}, name), h("dd", {}, value));

/* ---------- incidents ---------- */

const incidentState = { status: "active", severity: "", owner: "", since: "7d" };
const classifications = [["", "Choose..."], ["truePositive", "True positive"], ["falsePositive", "False positive"], ["informationalExpectedActivity", "Informational, expected activity"]];
const determinations = {
  truePositive: ["multiStagedAttack", "maliciousUserActivity", "compromisedAccount", "phishing", "malware", "unwantedSoftware", "apt", "other"],
  falsePositive: ["notMalicious", "notEnoughDataToValidate", "other"],
  informationalExpectedActivity: ["securityTesting", "confirmedActivity", "lineOfBusinessApplication", "other"],
};

async function incidentsView() {
  const body = h("div");
  const count = h("span", { class: "count" });
  const refresh = h("button", { type: "button", onclick: () => load() }, "Refresh");
  const pick = (key, options) => select(options, incidentState[key], e => { incidentState[key] = e.target.value; load(); });
  const owner = h("input", { value: incidentState.owner, placeholder: "Anyone", list: "owners", onchange: e => { incidentState.owner = e.target.value; load(); } });

  render(main, 
    h("div", { class: "head" }, h("h1", {}, "Incidents"), count, h("span", { class: "grow" }), refresh),
    h("div", { class: "tools" },
      field("Status", pick("status", [["", "Any"], ["active", "Active"], ["inProgress", "In progress"], ["awaitingAction", "Awaiting action"], ["resolved", "Resolved"], ["redirected", "Redirected"]])),
      field("Severity", pick("severity", [["", "Any"], ["high", "High"], ["medium", "Medium"], ["low", "Low"], ["informational", "Informational"]])),
      field("Owner", owner), h("datalist", { id: "owners" }, h("option", { value: "none" }, "Unassigned")),
      field("Created in the last", pick("since", [["24h", "24 hours"], ["7d", "7 days"], ["30d", "30 days"], ["90d", "90 days"]]))),
    body);

  let turn = 0;
  async function load() {
    const mine = ++turn;
    render(body, loading("Loading incidents..."));
    count.textContent = "";
    const query = new URLSearchParams(Object.entries(incidentState).filter(([, v]) => v));
    try {
      const { incidents } = await api("/incidents?" + query);
      if (mine !== turn) return;
      count.textContent = incidents.length === 100 ? "First 100" : `${incidents.length} ${incidents.length === 1 ? "incident" : "incidents"}`;
      render(body, incidents.length === 0
        ? h("div", { class: "empty" }, h("p", {}, "No incidents match these filters."))
        : h("div", { class: "table list" }, h("table", {},
            h("thead", {}, h("tr", {}, ["ID", "Severity", "Status", "Name", "Owner", "Classification", `Created (${zone})`, `Updated (${zone})`].map((t, i) => h("th", { class: i === 0 ? "num" : i > 3 && "more" }, t)))),
            h("tbody", {}, incidents.map(i => h("tr", {},
              h("td", { class: "tight num" }, i.id), h("td", { class: "tight" }, severity(i.severity)), h("td", { class: "tight" }, tag(i.status)),
              h("td", { class: "name" }, h("a", { href: `#/incidents/${encodeURIComponent(i.id)}` }, i.displayName || `Incident ${i.id}`)),
              h("td", { class: "more" }, i.assignedTo || "Unassigned"),
              h("td", { class: "more" }, words(i.classification)),
              h("td", { class: "more" }, when(i.createdDateTime)), h("td", { class: "more" }, when(i.lastUpdateDateTime))))))));
    } catch (error) { if (mine === turn) render(body, problem(error)); }
  }

  await load();
}

async function incidentView(id) {
  const mine = visit;
  render(main, loading("Loading incident..."));
  let incident;
  // Kept outside draw(), which rebuilds the page after each change, so half-written text is never lost.
  const comment = h("textarea", { rows: 3, placeholder: "What did you find?" });
  const reason = h("input", { placeholder: "Saved with the incident" });
  let draft = null;
  try { incident = await api(`/incidents/${encodeURIComponent(id)}`); }
  catch (error) { if (mine === visit) render(main, back("#/incidents", "Incidents"), problem(error)); return; }
  draw();

  async function update(button, change, message, saved) {
    await busy(button, async () => {
      await api(`/incidents/${encodeURIComponent(id)}`, { method: "PATCH", body: { unassign: false, ...change } });
      saved?.();
      incident = await api(`/incidents/${encodeURIComponent(id)}`);
      draw();
      toast(message);
    });
  }

  function draw() {
    if (mine !== visit) return;
    const owner = h("input", { value: incident.assignedTo || "", placeholder: "name@example.com" });
    const assign = h("button", { type: "submit" }, "Assign");
    const clear = h("button", { type: "button", disabled: !incident.assignedTo }, "Clear");
    clear.addEventListener("click", () => update(clear, { unassign: true }, "Owner cleared."));

    const closed = incident.status === "resolved";
    const value = draft || { classification: determinations[incident.classification] ? incident.classification : "", determination: incident.determination };
    const outcome = select([["", "Choose..."]], "");
    const hint = h("p", { class: "hint", role: "alert" });
    const fill = chosen => {
      const options = determinations[chosen] || [];
      render(outcome, h("option", { value: "" }, "Choose..."), options.map(d => h("option", { value: d }, words(d))));
      if (options.includes(value.determination)) outcome.value = value.determination;
    };
    const remember = () => { draft = { classification: verdict.value, determination: outcome.value }; };
    const verdict = select(classifications, value.classification, e => { fill(e.target.value); remember(); render(hint); verdict.removeAttribute("aria-invalid"); });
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
    const alerts = incident.alerts || [];
    const reopen = h("button", { type: "button" }, "Reopen");
    reopen.addEventListener("click", () => update(reopen, { status: "active" }, "Incident reopened."));

    render(main, 
      back("#/incidents", "Incidents"),
      h("div", { class: "head" }, h("h1", {}, incident.displayName || `Incident ${incident.id}`), tag(incident.status), h("span", { class: "grow" }),
        closed && reopen,
        link && h("a", { class: "button", href: link, target: "_blank", rel: "noopener noreferrer" }, "Open in Defender")),
      h("dl", { class: "facts" },
        fact("Severity", severity(incident.severity)), fact("Owner", incident.assignedTo || "Unassigned"),
        fact("Classification", words(incident.classification)), fact("Determination", words(incident.determination)),
        fact(`Created (${zone})`, when(incident.createdDateTime)), fact(`Updated (${zone})`, when(incident.lastUpdateDateTime)), fact("ID", incident.id)),
      incident.description && h("p", { class: "text" }, incident.description),
      incident.redirectIncidentId && h("div", { class: "note warning" }, h("p", {}, "This incident was merged into ", h("a", { href: `#/incidents/${encodeURIComponent(incident.redirectIncidentId)}` }, `incident ${incident.redirectIncidentId}`), ".")),
      h("div", { class: "split wide" },
        h("div", {},
      h("h2", {}, `Alerts (${alerts.length})`),
      alerts.length === 0 ? h("p", {}, "This incident has no alerts you can see.") : h("div", { class: "table" }, h("table", {},
        h("thead", {}, h("tr", {}, ["Severity", "Status", "Title", "Product", "Techniques", `Created (${zone})`].map(t => h("th", {}, t)))),
        h("tbody", {}, alerts.map(a => {
          const url = safeLink(a.alertWebUrl);
          return h("tr", {}, h("td", { class: "tight" }, severity(a.severity)), h("td", { class: "tight" }, words(a.status)),
            h("td", { class: "name" }, url ? h("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, a.title) : a.title),
            h("td", { class: "tight" }, a.productName || words(a.serviceSource)), h("td", {}, (a.mitreTechniques || []).join(", ")), h("td", { class: "tight" }, when(a.createdDateTime)));
        })))),
      h("h2", {}, `Comments (${(incident.comments || []).length})`),
      (incident.comments || []).length === 0 ? h("p", {}, "No comments yet.") : incident.comments.map(c =>
        h("div", { class: "comment" }, h("small", {}, c.createdByDisplayName || "Unknown", ", ", when(c.createdDateTime)), h("p", {}, c.comment)))),
      h("div", { class: "actions" },
        h("form", { class: "form", onsubmit: e => { e.preventDefault(); if (owner.value.trim()) update(assign, { assignedTo: owner.value.trim() }, "Owner saved."); else owner.focus(); } },
          h("h2", {}, "Owner"), field("Assign to", owner), h("div", { class: "row" }, assign, clear)),
        h("form", { class: "form", onsubmit: e => { e.preventDefault(); const c = chosen(); if (c) update(close, { ...c, status: "resolved", resolvingComment: reason.value.trim() || null }, closed ? "Outcome updated." : "Incident closed.", () => { draft = null; reason.value = ""; }); } },
          h("h2", {}, "Outcome"), field("Classification", verdict), hint, field("Determination", outcome), field("Closing note", reason), h("div", { class: "row" }, close, !closed && classify)),
        h("form", { class: "form", onsubmit: e => {
          e.preventDefault();
          if (!comment.value.trim()) { comment.focus(); return; }
          busy(send, async () => { incident = await api(`/incidents/${encodeURIComponent(id)}/comments`, { method: "POST", body: { comment: comment.value.trim() } }); comment.value = ""; draw(); toast("Comment added."); });
        } }, h("h2", {}, "Comment"), field("New comment", comment), h("div", { class: "row" }, send)))));
  }
}

/* ---------- KQL workbench ---------- */

let pending = null;
const kqlState = { query: "SecurityIncident\n| summarize Incidents = dcount(IncidentNumber) by Severity\n| order by Incidents desc", engine: "logs", since: "24h", result: null };

function readHistory() {
  try { return JSON.parse(localStorage.getItem(HISTORY)) || []; } catch { return []; }
}

function kqlView() {
  if (pending) { Object.assign(kqlState, pending, { result: null }); pending = null; }
  const kql = editor(kqlState.query, "KQL query", false);
  const output = h("div");
  const past = h("div", { class: "history" });
  const run = h("button", { type: "button", class: "primary" }, "Run");
  const stop = h("button", { type: "button", disabled: true }, "Stop");
  const engine = select([["logs", "Log Analytics"], ["hunting", "Advanced hunting"]], kqlState.engine, e => { kqlState.engine = e.target.value; });
  const since = select([["1h", "Last hour"], ["24h", "Last 24 hours"], ["7d", "Last 7 days"], ["30d", "Last 30 days"], ["90d", "Last 90 days"]], kqlState.since, e => { kqlState.since = e.target.value; });
  let controller = null;

  kql.input.addEventListener("input", () => { kqlState.query = kql.input.value; });
  kql.input.addEventListener("keydown", e => { if ((e.metaKey || e.ctrlKey) && e.key === "Enter") { e.preventDefault(); execute(); } });
  run.addEventListener("click", execute);
  stop.addEventListener("click", () => controller?.abort());

  render(main, 
    h("div", { class: "head" }, h("h1", {}, "KQL workbench")),
    h("div", { class: "split" },
      h("div", {}, kql.node, h("div", { class: "tools row" }, field("Run against", engine), field("Time range", since), run, stop, h("span", { class: "count" }, "Ctrl+Enter or Cmd+Enter runs the query")), output),
      h("section", { "aria-label": "History" },
        h("div", { class: "row" }, h("h2", {}, "History"), h("span", { class: "grow" }), h("button", { type: "button", class: "quiet", onclick: () => { localStorage.removeItem(HISTORY); drawHistory(); } }, "Clear")), past)));
  drawHistory();
  drawResult();

  function drawHistory() {
    const items = readHistory();
    render(past, ...(items.length === 0 ? [h("p", { class: "empty" }, "Queries you run are listed here and kept in this browser only.")] : items.map(item =>
      h("button", { type: "button", title: item.query, onclick: () => {
        kqlState.query = item.query; kqlState.engine = engine.value = item.engine; kqlState.since = since.value = item.since; kql.set(item.query); kql.input.focus();
      } }, h("small", {}, `${item.engine === "logs" ? "Log Analytics" : "Hunting"}, ${new Date(item.at).toLocaleString()}`), item.query.split("\n").slice(0, 2).join("\n")))));
  }

  async function execute() {
    if (controller) return;
    const { query } = kqlState;
    controller = new AbortController();
    run.disabled = true;
    stop.disabled = false;
    render(output, loading("Running..."));
    try {
      const errors = (await issuesFor(query)).filter(i => i.error);
      if (errors.length) {
        render(output, h("div", { class: "note error", role: "alert" }, errors.map(i => h("p", {}, `Line ${i.line}, column ${i.column}: ${i.message}`))));
        return;
      }
      kqlState.result = await api("/kql", { method: "POST", signal: controller.signal, body: { query, engine: kqlState.engine, since: kqlState.since } });
      const items = readHistory().filter(i => i.query !== query || i.engine !== kqlState.engine);
      localStorage.setItem(HISTORY, JSON.stringify([{ query, engine: kqlState.engine, since: kqlState.since, at: Date.now() }, ...items].slice(0, 50)));
      drawHistory();
      drawResult();
    } catch (error) {
      kqlState.result = null;
      render(output, error.name === "AbortError" ? loading("Stopped.") : problem(error));
    } finally {
      controller = null;
      run.disabled = false;
      stop.disabled = true;
    }
  }

  function drawResult() {
    const { result } = kqlState;
    if (!result) return;
    const show = value => value === null || value === undefined ? "" : typeof value === "object" ? JSON.stringify(value) : String(value);
    const limit = 1000;
    render(output, 
      h("div", { class: "head" }, h("strong", {}, `${result.rows.length} rows`), h("span", { class: "count" }, `${(result.milliseconds / 1000).toFixed(1)} s${result.rows.length > limit ? `, showing the first ${limit}` : ""}`), h("span", { class: "grow" }),
        h("button", { type: "button", onclick: () => download("results.csv", "text/csv", toCsv(result, show)) }, "Export CSV"),
        h("button", { type: "button", onclick: () => download("results.json", "application/json", JSON.stringify(result.rows.map(r => Object.fromEntries(result.columns.map((c, i) => [c.name, r[i]]))), null, 2)) }, "Export JSON")),
      result.warning ? h("div", { class: "note warning" }, h("p", {}, result.warning)) : "",
      result.rows.length === 0 ? h("div", { class: "empty" }, h("p", {}, "The query ran and returned no rows.")) :
        h("div", { class: "table results" }, h("table", {},
          h("thead", {}, h("tr", {}, result.columns.map((c, i) => h("th", { title: c.type, class: result.rows.some(r => typeof r[i] === "number") && "num" }, c.name)))),
          h("tbody", { onclick: e => e.target.closest("td")?.classList.toggle("open") }, result.rows.slice(0, limit).map(r => h("tr", {}, r.map(v => h("td", { class: typeof v === "number" ? "num" : undefined }, show(v)))))))));
  }
}

// Text that starts like a formula gets an apostrophe, so a spreadsheet does not run attacker-written log data.
function toCsv(result, show) {
  const cell = value => {
    let text = show(value);
    if (typeof value !== "number" && /^[=+\-@\t\r]/.test(text)) text = "'" + text;
    return /[",\r\n]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
  };
  return [result.columns.map(c => cell(c.name)), ...result.rows.map(r => r.map(cell))].map(r => r.join(",")).join("\r\n") + "\r\n";
}

/* ---------- drift ---------- */

const changeText = {
  added: "In Git, not in the tenant", modified: "Changed in Git", drifted: "Changed in the tenant", autoDisabled: "AUTO DISABLED",
  deleted: "Removed from Git", unmanaged: "Only in the tenant",
};
const changeStyle = { added: "enabled", modified: "active", drifted: "warn", autoDisabled: "autoDisabled", deleted: "warn", unmanaged: "disabled" };

async function driftView() {
  const body = h("div");
  const refresh = h("button", { type: "button", onclick: () => load() }, "Check again");
  render(main, h("div", { class: "head" }, h("h1", {}, "Drift between Git and the tenant"), h("span", { class: "grow" }), refresh), body);
  await load();

  async function load() {
    refresh.disabled = true;
    render(body, loading("Comparing rule files with the tenant..."));
    try {
      const plan = await api("/plan");
      const total = Object.values(plan.summary).reduce((a, b) => a + b, 0);
      render(body, 
        ...plan.warnings.map(w => h("div", { class: "note warning" }, h("p", {}, w))),
        h("dl", { class: "facts" }, Object.entries(changeText).map(([key, text]) => fact(text, h("span", { class: plan.summary[key] ? "some" : "none" }, String(plan.summary[key])))), fact("In sync", String(plan.summary.inSync))),
        ...(plan.changes.length ? plan.changes.map(c => change(c, plan.changes.length <= 5)) : [h("div", { class: "empty" }, h("p", {}, total ? "Git and the tenant match." : "There are no rules in Git or in the tenant."))]),
        plan.changes.length ? h("p", {}, "To deploy what is in Git, run ", h("code", {}, "sentinel-workbench gitops apply"), ". To bring tenant changes into Git, run ", h("code", {}, "sentinel-workbench gitops pull"), ".") : "");
    } catch (error) { render(body, problem(error)); }
    finally { refresh.disabled = false; }
  }

  function change(item, few) {
    const isQuery = f => f.path === "query" || f.path === "queryCondition.queryText";
    const fields = item.fields.filter(f => !isQuery(f));
    return h("details", { class: "change", open: few },
      h("summary", {}, tag(item.change, changeStyle[item.change]), h("strong", {}, item.displayName), h("span", {}, item.source === "sentinel" ? "Sentinel" : "Defender"), item.file && h("span", { class: "file" }, item.file)),
      h("div", { class: "body" },
        item.note && h("p", {}, item.note),
        item.automatedActions.length ? h("p", {}, h("strong", {}, "Acts without an analyst: "), item.automatedActions.join(", ")) : null,
        fields.length ? h("div", { class: "table" }, h("table", {}, h("thead", {}, h("tr", {}, ["Setting", "Tenant", "Git"].map(t => h("th", {}, t)))),
          h("tbody", {}, fields.map(f => h("tr", {}, h("td", { class: "tight" }, f.path), h("td", {}, f.live ?? "not set"), h("td", {}, f.desired ?? "not set")))))) : null,
        item.fields.filter(isQuery).map(f => [h("h2", {}, "Query (- in the tenant now, + in Git)"), diff(f.live || "", f.desired || "")]),
        !item.note && !item.fields.length && h("p", {}, "The whole rule is new.")));
  }
}

function diff(before, after) {
  const a = before.split("\n"), b = after.split("\n");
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
  const refresh = h("button", { type: "button", onclick: () => load() }, "Check again");
  const signIn = h("button", { type: "button", class: "primary" }, "Sign in with Entra ID");
  signIn.addEventListener("click", () => busy(signIn, async () => {
    toast("Finish signing in in the browser tab that opens.");
    const { user } = await api("/sign-in", { method: "POST" });
    ruleState.data = null;
    toast(`Signed in as ${user || "unknown user"}.`);
    await load();
  }));
  render(main, h("div", { class: "head" }, h("h1", {}, "Access"), h("span", { class: "grow" }), canSignIn && signIn, refresh),
    h("p", {}, "Tests each Microsoft API with your sign-in and names any missing role. Nothing is changed."), body);
  await load();

  async function load() {
    refresh.disabled = true;
    render(body, loading("Checking Azure, Log Analytics and Microsoft Graph..."));
    try {
      const { checks } = await api("/doctor");
      render(body, ...[...new Set(checks.map(c => c.area))].map(area => h("section", {}, h("h2", {}, area),
        h("div", { class: "table" }, checks.filter(c => c.area === area).map(c => h("div", { class: "check" },
          h("span", {}, tag(c.status)), h("div", {}, h("strong", {}, c.name), h("div", {}, c.detail)),
          c.fix && h("p", { class: "fix" }, h("strong", {}, "Fix: "), c.fix)))))));
    } catch (error) { render(body, problem(error)); }
    finally { refresh.disabled = false; }
  }
}

/* ---------- start ---------- */

// Counts page changes, so a slow response for a page the analyst has left is dropped.
let visit = 0;

function route() {
  visit++;
  for (const old of toasts.querySelectorAll(".toast:not(.error)")) old.remove();
  const parts = location.hash.replace(/^#\/?/, "").split("/").map(decodeURIComponent);
  const [page, a, b] = parts;
  for (const link of document.querySelectorAll(".bar nav a")) {
    if (link.getAttribute("href") === `#/${page || "rules"}`) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  window.scrollTo(0, 0);
  if (page === "rules" && a && b) return ruleView(a, b);
  if (page === "incidents" && a) return incidentView(a);
  const views = { incidents: incidentsView, kql: kqlView, drift: driftView, access: accessView };
  return (views[page] || rulesView)();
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

async function start() {
  const key = location.hash.match(/^#key=([0-9a-f]{64})$/);
  if (key) {
    sessionStorage.setItem(KEY, key[1]);
    history.replaceState(null, "", "#/rules");
  }
  try {
    const status = await api("/status");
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
