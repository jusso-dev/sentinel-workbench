// What the web page does with an analyst's work, and with text that an attacker can write.
// Run with: node --test tests/browser/workbench.test.mjs
import assert from "node:assert/strict";
import { after, test } from "node:test";
import { closeBrowser, until, workbench } from "./browser.mjs";

const SPRAY = "73e01a99-5cd7-4139-a149-9f2736ff2ab5";
const RULE = `#/rules/sentinel/${SPRAY}`;
const INCIDENT = "#/incidents/4821";

after(closeBrowser);

const normal = query => query.replaceAll("\r\n", "\n");

test("every page loads, is named after what it shows, and fits a phone", async t => {
  const { page } = await workbench(t);
  const pages = {
    "#/rules": "Rules", "#/incidents?status=any&since=any": "Incidents", "#/kql": "KQL", "#/library": "Library", "#/drift": "Drift", "#/access": "Access",
    [RULE]: "Password spray against Entra ID accounts", [INCIDENT]: "4821 Password spray followed by successful sign-in for one user",
  };
  for (const width of [1440, 420]) {
    await page.size(width, 900);
    for (const [hash, name] of Object.entries(pages)) {
      await page.go(hash);
      assert.equal(await page.run(() => document.title), `${name} - Sentinel Workbench`);
      assert.equal(await page.text("main .note.error[role=alert]"), null, hash);
      const [content, screen] = await page.run(() => [document.documentElement.scrollWidth, window.innerWidth]);
      assert.ok(content <= screen, `${hash} is ${content} wide on a screen of ${screen}`);

      // The least that https://www.w3.org/TR/WCAG22/#target-size-minimum asks for, so that a finger hits it.
      const small = await page.run(() => [...document.querySelectorAll("button")].map(b => [b.textContent, b.getBoundingClientRect()]).filter(([, r]) => r.width > 0 && Math.min(r.width, r.height) < 24).map(([name]) => name));
      assert.deepEqual(small, [], hash);
    }
  }
  assert.deepEqual(page.faults, []);
});

test("text from the tenant is never taken for markup", async t => {
  const { page, rule } = await workbench(t);
  const hostile = "<img src=x onerror=alert(1)><script>alert(2)</script>";
  await rule(SPRAY, { displayName: hostile, description: hostile, query: `SigninLogs // ${hostile}` });
  await page.click("Refresh");
  for (const hash of ["#/rules", RULE, "#/incidents?status=any&since=any", "#/incidents/4817", "#/drift"]) {
    await page.go(hash);
    assert.match(await page.text("main"), /<img src=x onerror=alert\(1\)>/, hash);
    assert.equal(await page.run(() => document.querySelectorAll("main img, main script").length), 0, hash);
  }
  await page.go("#/kql");
  await page.click("Run query");
  await page.wait("the result", () => document.querySelector("main .results"));
  assert.match(await page.text("main .results"), /<img src=x onerror=alert\(1\)>/);
  assert.deepEqual(page.faults, []);
});

test("a query that a colleague changed is not replaced", async t => {
  const { page, rule } = await workbench(t);
  const before = normal((await rule(SPRAY)).query);
  await page.go(RULE);
  await page.fill(null, `${before}\n| where Mine == 1`);
  await rule(SPRAY, { query: `${before}\n| where Theirs == 1` });

  // Switching the rule reads it back, which must not make the older edit look up to date.
  await page.click("Disable rule");
  await page.wait("the warning", () => document.querySelector("main .note.warning")?.textContent.includes("Someone else changed this query"));
  assert.equal(await page.enabled("Save query to tenant"), false);
  assert.match(await page.value(null), /Mine == 1/);
  assert.match((await rule(SPRAY)).query, /Theirs == 1/);

  await page.click("Discard changes");
  assert.match(await page.value(null), /Theirs == 1/);
  assert.equal(await page.asksBeforeClosing(), false);
});

test("a rule that is on in both products says so, until one is turned off", async t => {
  const { page, rule } = await workbench(t);
  const DEFENDER = "#/rules/defender/office-encoded-powershell";
  await rule(SPRAY, { displayName: "Encoded PowerShell launched by Office" });
  await page.go("#/rules?status=attention");
  const names = () => page.run(() => [...document.querySelectorAll("tbody .name")].filter(n => n.textContent.includes("On in both products")).map(n => n.querySelector("a").hash).sort());
  // The list was read before the rule got this name.
  await page.click("Refresh");
  await page.wait("both rules", () => [...document.querySelectorAll("tbody .name")].filter(n => n.textContent.includes("On in both products")).length === 2);
  assert.deepEqual(await names(), [DEFENDER, RULE]);

  await page.go(DEFENDER);
  await page.wait("the note", () => document.querySelector("main .note.warning")?.textContent.includes("The Sentinel rule 'Encoded PowerShell launched by Office' is on too"));
  await page.click("Disable rule");
  await page.wait("the note to go", () => !document.querySelector("main .note.warning"));

  // Turning it back on is when it matters most.
  await page.click("Enable rule");
  await page.wait("the message", () => [...document.querySelectorAll(".toast")].some(n => n.textContent.includes("is enabled. The Sentinel rule")));
  await page.wait("the note", () => document.querySelector("main .note.warning")?.textContent.startsWith("On in both products."));

  await page.go(RULE);
  await page.wait("the note", () => document.querySelector("main .note.warning")?.textContent.includes("The custom detection"));
  await page.click("Disable rule");
  await page.wait("the change", () => [...document.querySelectorAll("button")].some(b => b.textContent === "Enable rule"));
  await page.go("#/rules?status=attention");
  assert.deepEqual(await names(), []);
  assert.deepEqual(page.faults, []);
});

test("a colleague's change to another setting does not cost the edit", async t => {
  const { page, rule } = await workbench(t);
  await page.go(RULE);
  await page.fill(null, "SigninLogs\n| summarize Failures = count() by IPAddress");
  await rule(SPRAY, { severity: "Low" });
  await page.click("Save query to tenant");
  await page.wait("the explanation", () => document.querySelector("main .note.error")?.textContent.includes("but not its query"));
  await page.click("Save query to tenant");
  await page.wait("the save", () => document.querySelector(".toast")?.textContent.includes("Query saved"));
  const saved = await rule(SPRAY);
  assert.deepEqual([saved.severity, saved.query], ["Low", "SigninLogs\n| summarize Failures = count() by IPAddress"]);
});

test("an edited query outlives a look at another page", async t => {
  const { page, rule } = await workbench(t);
  await page.go(RULE);
  const edited = `${await page.value(null)}\n| where Mine == 1`;
  await page.fill(null, edited);
  await page.click("Open in KQL");
  await page.wait("the KQL page", () => document.querySelector("h1")?.textContent === "KQL");
  assert.equal(await page.value(null), edited);
  await page.go(RULE);
  assert.equal(await page.value(null), edited);
  assert.equal(await page.enabled("Save query to tenant"), true);
  assert.equal(await page.asksBeforeClosing(), true);
  assert.doesNotMatch((await rule(SPRAY)).query, /Mine/);
});

test("a rule whose runs failed is pointed out while it is on", async t => {
  const { page, rule } = await workbench(t);
  const DOWNLOAD = "a4b7e2d1-93c6-4f0b-8f0f-6b7c8d9e0003", missed = () => document.querySelector("main").innerText.includes("Missed time windows");
  await page.go("#/rules?status=attention");
  await page.wait("the runs", missed);
  await page.go(`#/rules/sentinel/${DOWNLOAD}`);
  await page.wait("the runs", missed);
  assert.match(await page.text("main .note.warning"), /2 time windows were never searched in the last 7 days.*The last error was: The query execution timed out\./);

  // An edit that is not saved yet is not touched when they arrive.
  await page.fill(null, "OfficeActivity | where Mine == 1");
  await page.go("#/rules");
  await page.click("Refresh");
  await page.go(`#/rules/sentinel/${DOWNLOAD}`);
  assert.equal(await page.value(null), "OfficeActivity | where Mine == 1");

  await page.click("Disable rule");
  await page.wait("the runs to go", () => !document.querySelector("main").innerText.includes("Missed time windows"));
  assert.equal((await rule(DOWNLOAD)).enabled, false);
  assert.deepEqual(page.faults, []);
});

test("an answer that comes late does not undo a click", async t => {
  const { page } = await workbench(t);
  await page.run(() => {
    const real = window.fetch;
    window.fetch = (url, options) => !String(url).endsWith("/rules/runs") ? real(url, options)
      : new Promise(resolve => { window.answer = () => resolve({ ok: true, status: 200, text: async () => JSON.stringify({ issues: [], warning: "Late" }) }); });
  });
  await page.click("Refresh");
  await page.wait("the question", () => window.answer);
  await page.loaded();

  // The answer is there before the browser tells the page that its address changed.
  await page.run(() => { location.hash = "#/incidents?status=any&since=any"; window.answer(); });
  await page.wait("the incidents", () => document.querySelector("h1")?.textContent === "Incidents");
  assert.equal(await page.run(() => location.hash), "#/incidents?status=any&since=any");
  await page.go("#/rules?source=sentinel");
  await page.wait("the late answer", () => document.querySelector("main .aside")?.textContent.includes("Late"));
  assert.equal(await page.run(() => location.hash), "#/rules?source=sentinel");
});

test("line endings alone are not a change", async t => {
  const { page, rule } = await workbench(t);
  await rule(SPRAY, { query: "SigninLogs\r\n| summarize count() by IPAddress" });
  await page.go(RULE);
  await page.fill(null, await page.value(null));
  assert.deepEqual([await page.enabled("Save query to tenant"), await page.asksBeforeClosing()], [false, false]);
});

test("what was written on an incident is kept until it is sent", async t => {
  const { page } = await workbench(t);
  const form = async () => [await page.value("New comment"), await page.value("Closing note"), await page.value("Classification"), await page.value("Determination")];
  await page.go(INCIDENT);
  await page.fill("New comment", "Asked the user");
  await page.fill("Closing note", "Known account");
  await page.fill("Classification", "truePositive");
  await page.fill("Determination", "phishing");
  await page.go("#/kql");
  await page.go("#/incidents/4820");
  assert.deepEqual(await form(), ["", "", "", ""]);
  await page.go(INCIDENT);
  assert.deepEqual(await form(), ["Asked the user", "Known account", "truePositive", "phishing"]);
  assert.equal(await page.asksBeforeClosing(), true);

  await page.click("Add comment");
  await page.wait("the comment", () => document.querySelector("main .comment")?.textContent.includes("Asked the user"));
  assert.deepEqual(await form(), ["", "Known account", "truePositive", "phishing"]);
  await page.click("Classify and close");
  await page.wait("the incident to close", () => [...document.querySelectorAll("button")].some(b => b.textContent === "Reopen"));
  assert.equal(await page.asksBeforeClosing(), false);
});

test("a change that was saved is never shown as failed", async t => {
  const { page, rule } = await workbench(t, { person: true });
  // Reading fails from the first change on, as it does when Microsoft starts to limit requests.
  const failReads = () => page.run(() => {
    const real = window.fetch;
    window.changed = false;
    window.sent = [];
    window.fetch = (url, options) => {
      if (options.method !== "GET" && !url.endsWith("/validate")) { window.changed = true; window.sent.push(options.method); }
      return window.changed && options.method === "GET" && /^\/api\/(incidents|rules)\//.test(url)
        ? Promise.resolve(new Response(JSON.stringify({ error: "HTTP 429" }), { status: 429 })) : real(url, options);
    };
  });
  const message = async () => { await page.wait("the message", () => document.querySelector(".toast")); return page.text(".toast"); };

  await page.go(INCIDENT);
  await failReads();
  await page.fill("New comment", "Asked the user");
  await page.click("Add comment");
  assert.match(await message(), /^Comment added\. This page could not be refreshed/);
  assert.equal(await page.value("New comment"), "");
  assert.match(await page.text("main .comment"), /alex@example\.com[^]*Asked the user/);

  await page.click("Dismiss");
  await page.click("Assign to me");
  assert.match(await message(), /^Incident assigned to you\. This page could not be refreshed/);
  assert.equal(await page.enabled("Assign to me"), false);

  // The page knows its own change, so the next one is not refused as if a colleague had made it.
  await page.click("Dismiss");
  await page.click("Unassign");
  assert.match(await message(), /^Incident unassigned\. This page could not be refreshed/);
  assert.deepEqual(await page.run(() => window.sent), ["POST", "PATCH", "PATCH"]);

  await page.run(() => { window.changed = false; });
  await page.go(RULE);
  const query = `${normal((await rule(SPRAY)).query)}\n| where Mine == 1`;
  await page.fill(null, query);
  await page.click("Save query to tenant");
  assert.match(await message(), /^Query saved\. .*This page could not be refreshed/);
  assert.equal(normal((await rule(SPRAY)).query), query);

  await page.click("Dismiss");
  await page.click("Disable rule");
  assert.match(await message(), /^Password spray against Entra ID accounts is disabled\. This page could not be refreshed/);
  assert.equal(await page.enabled("Enable rule"), true);
  assert.deepEqual(page.faults, []);
});

test("an incident can be taken with one click, and found again", async t => {
  const { page } = await workbench(t, { person: true });
  const owner = () => page.run(() => [...document.querySelectorAll("main dt")].find(d => d.textContent === "Owner").nextSibling.textContent);
  await page.go(INCIDENT);
  assert.equal(await owner(), "Unassigned");
  await page.click("Assign to me");
  await page.wait("the new owner", () => document.querySelector(".toast")?.textContent === "Incident assigned to you.");
  assert.equal(await owner(), "alex@example.com");
  assert.equal(await page.enabled("Assign to me"), false);
  await page.go("#/incidents?status=any&since=any&owner=me");
  // The other one was theirs from the start.
  assert.deepEqual(await page.run(() => [...document.querySelectorAll("tbody a")].map(a => a.hash)), [INCIDENT, "#/incidents/4809"]);
});

test("a time says so when its zone is not the one in the heading", async t => {
  const { page } = await workbench(t);
  // Sydney is 11 hours ahead in December and 10 in July.
  await page.send("Emulation.setTimezoneOverride", { timezoneId: "Australia/Sydney" });
  await page.reload();
  await page.run(() => {
    const RealDate = Date;
    const now = RealDate.UTC(2026, 11, 29);
    window.Date = class extends RealDate { constructor(...given) { super(...(given.length ? given : [now])); } static now() { return now; } };
  });
  const times = ["2026-12-25T06:41:00Z", "2026-07-15T06:41:00Z"];
  await page.run(created => {
    const real = window.fetch;
    const incidents = created.map((createdDateTime, i) => ({ id: String(i + 1), displayName: `Incident ${i + 1}`, status: "active", severity: "high", createdDateTime, lastUpdateDateTime: createdDateTime }));
    window.fetch = (url, options) => url.startsWith("/api/incidents?") ? Promise.resolve(new Response(JSON.stringify({ incidents, warning: null }))) : real(url, options);
  }, times);
  await page.go("#/incidents?status=any&since=any");
  await page.wait("both", () => document.querySelectorAll("tbody time").length === 2);
  const shown = await page.run(() => [...document.querySelectorAll("tbody time")].map(n => [n.dateTime, n.textContent, n.title]));
  const [december, july] = times.map(time => shown.find(s => s[0] === time));
  assert.doesNotMatch(december[1], /GMT|AE[DS]T/);
  assert.match(july[1], /(GMT\+10|AEST)$/);
  assert.match(july[2], /(GMT\+10|AEST)\n/);
  assert.match(december[2], /(GMT\+11|AEDT)\n/);
});

test("an incident goes to whoever is signed in now", async t => {
  const { page } = await workbench(t, { person: true });
  await page.go(INCIDENT);
  assert.equal(await page.enabled("Assign to me"), true);
  // Somebody else signs in, in a terminal, while the page is open.
  await page.run(() => {
    const real = window.fetch;
    window.fetch = (url, options) => url === "/api/me" ? Promise.resolve(new Response(JSON.stringify({ user: "sam@example.com" }))) : real(url, options);
  });
  await page.go("#/access");
  await page.click("Check again");
  await page.wait("the checks", () => !document.querySelector("main [aria-busy], main .ghost") && document.querySelector("main .check"));
  await page.go(INCIDENT);
  await page.click("Assign to me");
  await page.wait("the new owner", () => document.querySelector(".toast")?.textContent === "Incident assigned to you.");
  assert.equal(await page.value("Owner"), "sam@example.com");
});

test("an incident can be marked as in progress, closed and reopened", async t => {
  const { page } = await workbench(t);
  const fact = name => page.run(n => [...document.querySelectorAll("main dt")].find(d => d.textContent === n).nextSibling.textContent, name);
  const said = text => page.wait(text, t => [...document.querySelectorAll(".toast")].some(n => n.textContent.includes(t)), text);
  const offered = () => page.run(() => [...document.querySelectorAll("main .head button")].map(b => b.textContent));
  await page.go(INCIDENT);
  assert.deepEqual(await offered(), ["Mark as in progress"]);
  await page.click("Mark as in progress");
  await said("Incident marked as in progress.");
  assert.deepEqual([await fact("Status"), await offered()], ["In progress", []]);

  await page.fill("Classification", "falsePositive");
  await page.click("Classify and close");
  await said("Incident closed.");
  assert.deepEqual(await offered(), ["Reopen"]);
  await page.click("Reopen");
  await said("Incident reopened.");
  assert.deepEqual(await offered(), ["Mark as in progress"]);

  await page.fill("Owner", "sam");
  await page.click("Assign");
  await said("'sam' does not look like a sign-in name");
  await page.fill("Owner", "none");
  await page.click("Assign");
  await page.wait("no owner", () => [...document.querySelectorAll("main dt")].find(d => d.textContent === "Owner")?.nextSibling.textContent === "Unassigned");
  assert.deepEqual(page.faults, []);
});

test("the list starts with every incident that is still open", async t => {
  const { page } = await workbench(t);
  await page.go("#/incidents?since=any");
  const rows = await page.run(() => [...document.querySelectorAll("tbody tr")].map(r => [r.cells[0].textContent, r.cells[2].textContent]));
  assert.deepEqual(rows, [["4821", "Active"], ["4820", "In progress"], ["4817", "Active"]]);
  assert.equal(await page.value("Status"), "open");
});

test("the list says when there are new incidents, and waits to be asked", async t => {
  const { page } = await workbench(t);
  await page.go("#/incidents?since=any");
  // The mock tenant makes no incidents, so the answers get two more: a new one, and an old one that only now fits the search.
  await page.run(() => {
    const real = window.fetch;
    window.asked = 0;
    window.fetch = async (address, options) => {
      const answer = await real(address, options);
      if (!address.startsWith("/api/incidents?")) return answer;
      window.asked++;
      const body = await answer.json();
      const extra = (id, createdDateTime) => ({ id, displayName: `Extra ${id}`, status: "active", severity: "high", createdDateTime });
      body.incidents = [extra("9001", new Date().toISOString()), ...body.incidents, extra("1", "2020-01-01T00:00:00Z")];
      return new Response(JSON.stringify(body));
    };
  });
  const comeBack = () => page.run(() => { document.dispatchEvent(new Event("visibilitychange")); });
  const rows = () => page.run(() => document.querySelectorAll("tbody tr").length);
  await comeBack();
  await page.wait("the message", () => document.querySelector("main [role=status]")?.textContent.startsWith("There is 1 new incident."));
  assert.deepEqual([await rows(), await page.run(() => document.title)], [3, "(1) Incidents - Sentinel Workbench"]);

  await page.click("Show it");
  await page.wait("the new incident", () => document.querySelector("tbody a")?.textContent === "Extra 9001");
  assert.deepEqual([await rows(), await page.text("main [role=status]"), await page.run(() => document.title)], [5, "", "Incidents - Sentinel Workbench"]);

  // Another page does not go on asking.
  await page.go(INCIDENT);
  const asked = await page.run(() => window.asked);
  await comeBack();
  await page.go("#/kql");
  assert.equal(await page.run(() => window.asked), asked);
});

test("a queue that cannot be checked for new incidents says so", async t => {
  const { page } = await workbench(t);
  await page.go("#/incidents?since=any");
  await page.run(() => {
    const real = window.fetch;
    window.down = true;
    window.asked = 0;
    window.fetch = (address, options) => {
      if (!address.startsWith("/api/incidents?")) return real(address, options);
      window.asked++;
      return window.down ? Promise.resolve(new Response(JSON.stringify({ error: "The sign-in has expired.", fix: "Sign in again." }), { status: 403 })) : real(address, options);
    };
  });
  const comeBack = async () => {
    const asked = await page.run(() => { const before = window.asked; document.dispatchEvent(new Event("visibilitychange")); return before; });
    await page.wait("the question", n => window.asked > n, asked);
    await page.run(() => new Promise(resolve => setTimeout(resolve, 50)));
    return page.text("main [role=status]");
  };

  // Once can be chance, and the next time is a minute later.
  assert.equal(await comeBack(), "");
  assert.match(await comeBack(), /^No check for new incidents has worked since .+\. The sign-in has expired\. Sign in again\./);
  assert.equal(await page.run(() => document.querySelectorAll("tbody tr").length), 3);

  await page.run(() => { window.down = false; });
  assert.equal(await comeBack(), "");

  // After a night in the background, once is enough.
  await page.run(() => { window.down = true; const now = Date.now(); Date.now = () => now + 8 * 3600_000; });
  assert.match(await comeBack(), /^No check for new incidents has worked since /);
});

test("the rules page says when the runs of rules could not be checked", async t => {
  const { page } = await workbench(t);
  await page.go("#/kql");
  await page.run(() => {
    const real = window.fetch;
    window.fetch = (url, options) => url === "/api/rules/runs" ? Promise.resolve(new Response(JSON.stringify({ error: "HTTP 503: Busy.", fix: "Try again in a few minutes." }), { status: 502 })) : real(url, options);
  });
  await page.go("#/rules");
  await page.click("Refresh");
  await page.wait("the note", () => document.querySelector("main .aside"));
  assert.equal(await page.text("main .aside"), "Whether the rules run without errors was not checked. HTTP 503: Busy. Try again in a few minutes.");
});

test("one failure does not take the button to assign an incident away for good", async t => {
  const { page } = await workbench(t, { person: true });
  await page.go("#/kql");
  await page.run(() => {
    const real = window.fetch;
    window.fetch = (url, options) => url === "/api/me" && !window.failed ? (window.failed = true, Promise.resolve(new Response("{}", { status: 502 }))) : real(url, options);
  });
  await page.go(INCIDENT);
  assert.equal(await page.enabled("Assign to me"), false);
  await page.go("#/kql");
  await page.go(INCIDENT);
  assert.equal(await page.enabled("Assign to me"), true);
});

test("the page passes on what was not checked", async t => {
  const { page, rule } = await workbench(t);
  await page.go("#/kql");
  await page.run(() => {
    const real = window.fetch;
    window.fetch = async (url, options) => {
      if (url === "/api/rules/runs") return new Response(JSON.stringify({ issues: [], warning: null, templates: "The templates could not be read." }));
      const answer = await real(url, options);
      return /\/(query|enabled)$/.test(url) ? new Response(JSON.stringify({ ...await answer.json(), unchecked: "Its query was not checked." }), { status: answer.status }) : answer;
    };
  });
  await page.go("#/rules");
  await page.click("Refresh");
  await page.wait("the note", () => document.querySelector("main .aside")?.textContent === "The templates could not be read.");
  await page.go(RULE);
  await page.click("Disable rule");
  await page.wait("the message", () => document.querySelector(".toast")?.textContent.includes("is disabled. Its query was not checked."));
  await page.go("#/kql");
  await page.go(RULE);
  await page.fill(null, `${normal((await rule(SPRAY)).query)}\n| where Mine == 1`);
  await page.click("Save query to tenant");
  await page.wait("the other message", () => document.querySelector(".toast")?.textContent.startsWith("Query saved. Its query was not checked."));
});

test("a list of incidents says where it ends", async t => {
  const { page } = await workbench(t);
  const rows = () => page.run(() => document.querySelectorAll("tbody tr").length);
  // The invented incidents are all older than a day.
  await page.go("#/incidents?status=any&since=24h");
  assert.equal(await rows(), 0);
  assert.match(await page.text("main .after"), /^Only incidents created in the last 24 hours are shown\./);
  await page.click("Show older ones");
  await page.wait("the older incidents", () => document.querySelectorAll("tbody tr").length === 4);
  assert.deepEqual([await page.value("Created"), await page.text("main .after"), await page.run(() => location.hash)], ["any", null, "#/incidents?status=any&since=any"]);
});

test("an incident is found by its name or number", async t => {
  const { page } = await workbench(t);
  const rows = () => page.run(() => [...document.querySelectorAll("tbody a")].map(a => a.hash.split("/").pop()));
  await page.go("#/incidents?status=any&since=any");
  const all = await rows();
  await page.fill("Search this list by name, tag or ID", "SPRAY");
  assert.deepEqual(await rows(), ["4821"]);
  assert.equal(await page.text("main .count"), `1 of ${all.length} incidents`);

  await page.fill("Search this list by name, tag or ID", "disruption");
  assert.deepEqual(await rows(), ["4821"]);
  assert.equal(await page.text("tbody small"), "Tags: Attack disruption, VIP");
  await page.fill("Search this list by name, tag or ID", "SPRAY");

  // The list comes back as it was left.
  await page.go(INCIDENT);
  await page.run(() => document.querySelector(".back a").click());
  await page.wait("the list", () => document.querySelectorAll("tbody tr").length === 1);
  assert.equal(await page.value("Search this list by name, tag or ID"), "SPRAY");

  await page.fill("Search this list by name, tag or ID", "no such name");
  assert.match(await page.text("main .empty"), /^No incident in this list/);
  assert.equal(await page.run(() => document.querySelector("main .empty a")), null);
  await page.run(() => document.querySelector("[data-search]").dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true })));
  assert.match(await page.run(() => location.hash), /^#\/incidents\?/);

  // Half a number is not taken for the number of another incident.
  await page.fill("Search this list by name, tag or ID", "48");
  assert.equal(await page.run(() => document.querySelector("main .empty")), null);
  await page.run(() => document.querySelector("[data-search]").dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true })));
  assert.match(await page.run(() => location.hash), /^#\/incidents\?/);

  // One that the filters leave out can still be opened by its number.
  await page.go("#/incidents?status=resolved&since=any");
  assert.ok(!(await rows()).includes("4821"));
  await page.fill("Search this list by name, tag or ID", " 4821 ");
  assert.equal(await page.text("main .empty"), "Incident 4821 is not in this list. The filters may be hiding it.\n\nOpen incident 4821");
  await page.run(() => document.querySelector("[data-search]").dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true })));
  await page.wait("the incident", () => document.querySelector("h1")?.textContent.startsWith("Password spray followed by"));

  // A number from a ticket can be Sentinel's own.
  await page.run(() => { location.hash = "#/incidents/99999"; });
  await page.wait("the message", () => document.querySelector("main .note.error"));
  assert.match(await page.text("main .note.error"), /Defender has no incident 99999\.[\s\S]+IncidentNumber == 99999/);
  assert.deepEqual(page.faults, []);
});

test("an incident shows its tags, its priority and what others wrote", async t => {
  const { page } = await workbench(t);
  const facts = () => page.run(() => Object.fromEntries([...document.querySelectorAll(".facts > div")].map(d => [d.querySelector("dt").textContent, d.querySelector("dd").textContent])));
  await page.go(INCIDENT);
  const spray = await facts();
  assert.deepEqual([spray.Tags, spray.Priority], ["Attack disruption, VIP", "Top (92/100)"]);
  assert.match(await page.text("main"), /Attack summary\s+One address failed to sign in to 63 accounts/);

  // Microsoft gives no score to some incidents, and that is not a score of zero.
  await page.go("#/incidents/4817");
  assert.equal((await facts()).Priority, undefined);
  assert.equal((await facts()).Tags, "<img src=x onerror=alert(1)>");
  await page.go("#/incidents/4809");
  assert.equal((await facts()).Priority, "Low (8/100)");
  assert.match(await page.text("main"), /Closing note: Alex was moving the project files/);

  // An empty note in the form does not remove the one that is there.
  assert.equal(await page.run(() => [...document.querySelectorAll(".panel input")].at(-1).placeholder), "Leave blank to keep the current note");
  await page.click("Update outcome");
  await page.wait("the answer", () => document.body.textContent.includes("Outcome updated."));
  assert.match(await page.text("main"), /Closing note: Alex was moving the project files/);
  assert.deepEqual(page.faults, []);
});

test("a merged incident leads to the other one, and offers no changes", async t => {
  const { page } = await workbench(t);
  // The mock tenant merges nothing, so the answers say that Defender did.
  const merge = () => page.run(() => {
    const real = window.fetch;
    window.fetch = async (address, options) => {
      if (!address.startsWith("/api/incidents/4820")) return real(address, options);
      if (options.method !== "GET") return new Response(JSON.stringify({ error: "Nothing was saved, because Defender merged incident 4820 into incident 4821.", fix: null }), { status: 409 });
      return new Response(JSON.stringify({ ...await (await real(address, options)).json(), status: "redirected", redirectIncidentId: "4821" }));
    };
  });
  const forms = () => page.run(() => document.querySelectorAll("main form").length);

  // It happens while the page is open. What was typed stays, so that it can be used for the other one.
  await page.go("#/incidents/4820");
  assert.equal(await forms(), 3);
  await merge();
  await page.fill("New comment", "Asked the user");
  await page.fill("Owner", "sam@example.com");
  await page.click("Assign");
  await page.wait("the note", () => document.querySelector("main .note.warning")?.textContent.startsWith("Defender merged this incident into incident 4821"));
  assert.deepEqual([await forms(), await page.value("New comment")], [1, "Asked the user"]);

  await page.fill("New comment", "");
  await page.go("#/kql");
  await page.go("#/incidents/4820");
  assert.equal(await forms(), 0);
  assert.equal(await page.run(() => document.querySelector("main .note.warning a").hash), INCIDENT);
  assert.deepEqual(page.faults, []);
});

test("an alert says what happened and what to do", async t => {
  const { page } = await workbench(t);
  await page.go(INCIDENT);
  const detail = () => page.run(() => document.querySelector("tr.detail").hidden ? null : document.querySelector("tr.detail").innerText);
  assert.equal(await detail(), null);
  assert.equal(await page.run(() => document.querySelectorAll("button.plain").length), 1, "only for an alert that says more");
  await page.run(() => document.querySelector("button.plain").click());
  const text = await detail();
  for (const part of [/^203\.0\.113\.24 failed to sign in to 63 accounts/, /Custom details\s+FailedAccounts\s+63/, /Countries\s+NL, DE/, /Note\s+<img src=x onerror=alert\(1\)>/, /First activity/, /Recommended actions\s+1\. Block the address\.\s+2\./]) assert.match(text, part);
  assert.doesNotMatch(text, /odata/);
  assert.equal(await page.run(() => document.querySelectorAll("main img").length), 0);

  // It stays open when something else on the page is saved.
  await page.fill("Owner", "sam@example.com");
  await page.click("Assign");
  await page.wait("the answer", () => document.body.textContent.includes("Owner saved."));
  assert.match(await detail(), /Block the address/);
  await page.run(() => document.querySelector("button.plain").click());
  assert.equal(await detail(), null);

  // With one alert there is nothing to choose, so it is open.
  await page.go("#/incidents/4820");
  assert.match(await detail(), /winword\.exe started PowerShell/);

  // Malicious and blocked is another matter than malicious and waiting for someone.
  const evidence = await page.run(() => [...document.querySelectorAll("table")].at(-1).innerText);
  assert.match(evidence, /Malicious\s+Pending approval[\s\S]+Malicious\s+Blocked[\s\S]+Suspicious\s+Not remediated yet/);
  assert.equal(await page.run(() => document.querySelectorAll("small.open").length), 2);
  assert.deepEqual(page.faults, []);
});

test("an app is not offered incidents of its own", async t => {
  const { page } = await workbench(t);
  await page.go(INCIDENT);
  assert.equal(await page.enabled("Assign"), true);
  assert.equal(await page.enabled("Assign to me"), false);
});

test("a query goes on while another page is open", async t => {
  const { page } = await workbench(t);
  // Answers wait until the test lets them go.
  await page.run(() => {
    const real = window.fetch;
    window.fetch = async (address, options) => {
      if (address === "/api/kql") await new Promise(resolve => { window.answer = resolve; });
      return real(address, options);
    };
  });
  const running = () => page.wait("the query to be running", () => window.answer && document.querySelector("main .ghost") && !document.querySelector("main .results"));
  const open = async (hash, heading) => { await page.run(h => { location.hash = h; }, hash); await page.wait(heading, n => document.querySelector("h1")?.textContent === n, heading); };

  await page.go("#/kql");
  await page.click("Run query");
  await open("#/access", "Access");
  await open("#/kql", "KQL");
  await running();
  assert.equal(await page.enabled("Run query"), false);
  await page.run(() => { window.answer(); window.answer = null; });
  await page.wait("the result", () => document.querySelector("main .results"));

  await page.click("Run query");
  await running();
  await open("#/rules", "Rules");
  await page.run(() => window.answer());
  await page.wait("the message", () => document.querySelector(".toast")?.textContent.includes("Your query finished with 3 rows."));
  await page.click("Show");
  await page.wait("the result", () => document.querySelector("main .results"));
});

test("a new tab works while another one is open", async t => {
  const { page, newTab, adopt } = await workbench(t);
  await page.go("#/incidents?status=any&since=any");
  const { x, y } = await page.run(() => { const r = [...document.querySelectorAll("tbody a")].find(a => a.hash === "#/incidents/4821").getBoundingClientRect(); return { x: r.x + 8, y: r.y + 8 }; });
  for (const type of ["mousePressed", "mouseReleased"]) await page.send("Input.dispatchMouseEvent", { type, x, y, button: "middle", clickCount: 1 });
  const second = await adopt([page.id]);
  await second.loaded();
  assert.match(await second.text("h1"), /^Password spray followed by/);

  // One left over from before a restart answers too, with a key that is no longer good.
  await page.run(() => { window.old = new BroadcastChannel("workbench-key"); window.old.onmessage = e => { if (e.data === "ask") window.old.postMessage({ key: "0".repeat(64) }); }; });
  const third = await newTab(RULE);
  await third.loaded();
  assert.equal(await third.text("h1"), "Password spray against Entra ID accounts");

  for (const tab of [page, second, third]) await tab.run(() => sessionStorage.clear());
  const last = await newTab("#/rules");
  assert.match(await until("the refusal", () => last.text("main .note.error")), /no valid session key/);
});

test("a new tab waits for one that is busy", async t => {
  const { page, newTab } = await workbench(t);
  // Nothing in the first tab can answer for a while, as on a computer with too much to do. That is longer than the page waits.
  await page.run(() => { setTimeout(() => { const end = Date.now() + 8000; while (Date.now() < end); }); });
  const second = await newTab(RULE);
  assert.match(await until("the message", () => second.text("main .note.error")), /no valid session key/);
  await second.loaded();
  assert.equal(await second.text("h1"), "Password spray against Entra ID accounts");
});

test("a new tab asks again when an answer gets lost", async t => {
  const { page, newTab } = await workbench(t);
  await page.run(() => {
    const real = BroadcastChannel.prototype.postMessage;
    let lost = 0;
    BroadcastChannel.prototype.postMessage = function (message) { if (message.key && lost++ === 0) return; real.call(this, message); };
  });
  const second = await newTab(RULE);
  await second.loaded();
  assert.equal(await second.text("h1"), "Password spray against Entra ID accounts");
});

test("a page that cannot be drawn says so", async t => {
  const { page } = await workbench(t);
  await page.run(() => {
    const real = window.fetch;
    window.fetch = async (url, options) => {
      const answer = await real(url, options);
      if (!/incidents\/48\d\d$/.test(url)) return answer;
      const incident = await answer.json();
      if (incident.id === "4821") incident.customTags = 5; else incident.createdDateTime = "soon";
      return new Response(JSON.stringify(incident), { headers: { "Content-Type": "application/json" } });
    };
  });
  await page.go(INCIDENT);
  assert.equal(await page.text("h1"), "This page could not be shown");
  assert.match(await page.text("main .note.error"), /not as expected: .*customTags.*Refresh the page/s);

  // It is about that one incident, and a date that cannot be read does not matter at all.
  await page.go("#/incidents/4820");
  assert.equal(await page.text("main .note.error"), null);
  assert.match(await page.text("main"), /soon/);
  assert.deepEqual(page.faults, []);
});

test("a folded change still says what it does", async t => {
  const { page } = await workbench(t);
  await page.go("#/rules");
  await page.run(() => {
    const real = window.fetch;
    const item = (change, displayName, consequences = []) => ({ change, source: "sentinel", id: displayName, displayName, file: null, note: null, automatedActions: [], consequences, fields: [{ path: "severity", live: "High", desired: "Low" }] });
    const undoes = "Apply undoes a change made in the tenant.";
    const changes = [item("modified", "A", ["Apply turns it off.", "Apply lets it act without an analyst (isolateDevices)."]), item("drifted", "B", [undoes]), item("drifted", "C", ["Apply turns it on.", undoes]), item("modified", "D"), item("added", "E"), item("modified", "F"),
      { ...item("drifted", "G", ["Apply may undo a change made in the tenant."]), unclear: true }];
    window.fetch = (address, options) => address === "/api/plan" ? Promise.resolve(new Response(JSON.stringify({ hasChanges: true, summary: { inSync: 0 }, changes, warnings: [] }))) : real(address, options);
  });
  await page.go("#/drift");
  await page.wait("the changes", () => document.querySelectorAll(".change").length === 7);
  assert.equal(await page.run(() => document.querySelectorAll(".change[open]").length), 0);
  assert.deepEqual(await page.run(() => [...document.querySelectorAll(".change")].map(c => c.querySelector("summary .effects")?.textContent ?? "")),
    ["Apply turns it off. Apply lets it act without an analyst (isolateDevices).", "", "Apply turns it on.", "", "", "", "Apply may undo a change made in the tenant."]);
  assert.deepEqual(await page.run(() => [...document.querySelectorAll(".kind.drifted")].map(k => k.textContent)), ["Changed in the tenant", "Changed in the tenant", "Different in the tenant"]);
  assert.deepEqual(await page.run(() => [...document.querySelectorAll(".effects strong")].map(e => e.textContent)), ["Apply turns it off."]);
  assert.deepEqual(page.faults, []);
});

test("the part of a long setting that changed is marked", async t => {
  const { page } = await workbench(t);
  await page.go("#/rules");
  await page.run(() => {
    const real = window.fetch;
    const map = column => JSON.stringify(["Account", "Host", "IP"].map(entityType => ({ entityType, fieldMappings: [{ columnName: entityType === "Host" ? column : "Name", identifier: "Name" }] })));
    const long = "Finds accounts that download far more files than before, which can be theft";
    const fields = [["entityMappings", map("DeviceId"), map("DeviceName")], ["description", `${long}.`, `${long}. Ask first.`], ["note", `${long} \u{1F525}!`, `${long} \u{1F527}!`], ["severity", "High", "Low"], ["tactics", null, long], ["name", "Pay\u200Bload", "Payload"]]
      .map(([path, live, desired]) => ({ path, live, desired }));
    const changes = [{ change: "drifted", source: "sentinel", id: "A", displayName: "A", file: null, note: null, automatedActions: [], consequences: ["Apply undoes a change made in the tenant."], fields }];
    window.fetch = (address, options) => address === "/api/plan" ? Promise.resolve(new Response(JSON.stringify({ hasChanges: true, summary: { inSync: 0 }, changes, warnings: [] }))) : real(address, options);
  });
  await page.go("#/drift");
  await page.wait("the settings", () => document.querySelectorAll(".change tbody tr").length === 6);
  const marks = await page.run(() => [...document.querySelectorAll(".change tbody tr")].map(r => [...r.querySelectorAll("span")].map(s => [s.className, s.textContent])));
  assert.deepEqual(marks, [[["del", "DeviceId"], ["add", "DeviceName"]], [["add", " Ask first."]], [["del", "\u{1F525}"], ["add", "\u{1F527}"]], [], [], []]);

  // Nothing is left out of a value, and nothing in it is hidden.
  const cells = await page.run(() => [...document.querySelectorAll(".change tbody tr")].map(r => [r.cells[1].textContent, r.cells[2].textContent]));
  assert.deepEqual(JSON.parse(cells[0][0]).map(m => m.fieldMappings[0].columnName), ["Name", "DeviceId", "Name"]);
  assert.deepEqual([cells[3], cells[4][0], cells[5]], [["High", "Low"], "not set", ["Pay[U+200B]load", "Payload"]]);
  assert.deepEqual(page.faults, []);
});

test("a large number keeps all of its digits", async t => {
  const { page } = await workbench(t);
  await page.go("#/kql");
  await page.fill(null, "DeviceProcessEvents\n| project ProcessUniqueId, ProcessId, AdditionalFields");
  await page.run(() => { const e = [...document.querySelectorAll("select")].find(s => [...s.options].some(o => o.value === "hunting")); e.value = "hunting"; e.dispatchEvent(new Event("change", { bubbles: true })); });
  await page.click("Run query");
  await page.wait("the result", () => document.querySelector("main .results td"));
  assert.deepEqual(await page.run(() => [...document.querySelectorAll("main .results td")].map(c => [c.textContent, c.className])),
    [["10133099161583617", "num"], ["4242", "num"], ['{"ParentId":"-10133099161583619","Score":0.5}', ""]]);

  // The same in both files.
  const files = await page.run(async () => {
    const saved = [];
    URL.createObjectURL = blob => { saved.push(blob); return "#/kql"; };
    HTMLAnchorElement.prototype.click = () => {};
    for (const name of ["Export CSV", "Export JSON"]) [...document.querySelectorAll("button")].find(b => b.textContent === name).click();
    return Promise.all(saved.map(b => b.text()));
  });
  assert.match(files[0], /\r\n10133099161583617,4242,/);
  assert.equal(JSON.parse(files[1])[0].ProcessUniqueId, "10133099161583617");
  assert.equal(JSON.parse(files[1])[0].ProcessId, 4242);
});

test("an exported file with accents can be opened in Excel", async t => {
  const { page } = await workbench(t);
  await page.go("#/kql");
  // The first bytes of the file. Reading it as text would leave the mark out.
  const start = async user => {
    await page.run(u => {
      window.real ??= window.fetch;
      window.fetch = async (a, o) => a === "/api/kql" ? new Response(JSON.stringify({ columns: [{ name: "User", type: "string" }], rows: [[u]], warning: null, milliseconds: 5 })) : window.real(a, o);
    }, user);
    await page.click("Run query");
    await page.wait(user, u => document.querySelector("main .results td")?.textContent === u, user);
    return page.run(async () => {
      let saved;
      URL.createObjectURL = blob => { saved = blob; return "#/kql"; };
      HTMLAnchorElement.prototype.click = () => {};
      [...document.querySelectorAll("button")].find(b => b.textContent === "Export CSV").click();
      return [...new Uint8Array(await saved.arrayBuffer())].slice(0, 5);
    });
  };
  assert.deepEqual(await start("m\u00FCller@example.com"), [0xEF, 0xBB, 0xBF, 0x55, 0x73]);
  assert.deepEqual(await start("miller@example.com"), [0x55, 0x73, 0x65, 0x72, 0x0D]);
  assert.deepEqual(page.faults, []);
});

test("a character that cannot be seen is shown", async t => {
  const { page } = await workbench(t);
  await page.go("#/kql");
  await page.fill(null, "SigninLogs\n| where UserPrincipalName == 'alex@example.com\u200B'");
  await page.click("Run query");
  await page.wait("the warning", () => document.querySelector("main .note.warning"));
  assert.match(await page.text("main .note.warning"), /^Line 2: This text has a character that cannot be seen \(U\+200B\)/);

  await page.run(() => {
    const real = window.fetch;
    const field = { path: "query", live: "T | where a == 'x\u200B' and b == '\u{1F468}\u200D\u{1F4BB}'", desired: "T | where a == 'x'" };
    const changes = [{ change: "modified", source: "sentinel", id: "A", displayName: "A", file: null, note: null, automatedActions: [], consequences: [], fields: [field] }];
    window.fetch = (address, options) => address === "/api/plan" ? Promise.resolve(new Response(JSON.stringify({ hasChanges: true, summary: { inSync: 0 }, changes, warnings: [] }))) : real(address, options);
  });
  await page.go("#/drift");
  await page.wait("the difference", () => document.querySelector(".diff .del"));
  assert.equal(await page.text(".diff .del"), "- T | where a == 'x[U+200B]' and b == '\u{1F468}\u200D\u{1F4BB}'");
  assert.deepEqual(page.faults, []);
});

test("the keyboard link goes to the content, and a damaged address does no harm", async t => {
  const { page } = await workbench(t);
  await page.go(INCIDENT);
  await page.run(() => document.querySelector(".skip-link").click());
  assert.deepEqual(await page.run(() => [location.hash, document.activeElement.id]), [INCIDENT, "main"]);
  await page.run(() => { location.hash = "#/incidents/%E0%A4%A"; });
  await page.wait("the refusal", () => document.querySelector("main .note.error"));
  assert.deepEqual(page.faults, []);
});
