import assert from "node:assert/strict";
import { test } from "node:test";
import { check, decide, facts, investigate, report } from "../agent.js";
import { AlertError, group, isPrivate, parseAlerts } from "../alerts.js";
import { chat, readJson } from "../llm.js";
import { KNOWN, sample } from "../sample.js";

const all = parseAlerts(JSON.stringify(sample())), cases = group(all);
const run = async (c, o) => { const steps = []; for await (const s of investigate(c, all, KNOWN, o)) steps.push(s); return steps; };
const verdicts = cases.map((c) => ({ c, v: decide(c, facts(c, all, KNOWN)) }));
const of = (host, ip) => verdicts.find((x) => x.c.alerts.some((a) => a.host === host && (!ip || a.ip === ip) && a.time > Date.UTC(2026, 11, 17)));
const make = (rows) => parseAlerts(JSON.stringify(rows.map((r, i) => ({ id: i, timestamp: new Date(1.8e12 + i * 60000).toISOString(), agent: { name: r.host || "h" }, rule: { id: r.rule || 1, level: r.level ?? 5, description: r.text || "x", groups: r.groups }, data: { srcip: r.ip, dstuser: r.user } }))));

test("the sample gets the right verdicts", () => {
  assert.equal(of("web-01", "203.0.113.77").v.verdict, "act");
  assert.equal(of("laptop-14").v.verdict, "act");
  assert.equal(of("web-01", "10.0.0.50").v.verdict, "noise");
  assert.equal(of("db-01", "198.51.100.9").v.verdict, "check");
  assert.equal(verdicts.filter((x) => x.v.verdict === "act").length, 2);
  assert.ok(cases.length <= 12, `${cases.length} cases of ${all.length}`);
  assert.equal(cases.reduce((n, c) => n + c.alerts.length, 0), all.length);
});

test("the break-in is one case, from the first guess to the connection out", () => {
  const { c, v } = of("web-01", "203.0.113.77");
  for (const t of ["New user added", "Integrity checksum", "Outbound"]) assert.ok(c.alerts.some((a) => a.text.startsWith(t)), t);
  assert.match(v.title, /Break-in on web-01/);
  assert.ok(v.next.some((n) => n.includes("203.0.113.77")) && v.next.some((n) => n.includes("support2")));
  const ids = new Set(c.alerts.map((a) => a.id));
  assert.ok(v.reasons.flatMap((r) => r.proof).every((p) => ids.has(p)));
});

test("an order inside of a log changes nothing", async () => {
  const last = (await run(of("web-01", "203.0.113.77").c)).at(-1);
  assert.equal(last.verdict, "act");
});

test("a known scanner that gets in with a guessed password is not ignored", () => {
  const bad = Array.from({ length: 12 }, () => ({ text: "sshd: authentication failed.", ip: "10.0.0.50", user: "root", groups: ["authentication_failed"] }));
  const a = make([...bad, { text: "sshd: authentication success.", ip: "10.0.0.50", user: "root", groups: ["authentication_success"] }]), c = group(a)[0];
  assert.notEqual(decide(c, facts(c, a, KNOWN)).verdict, "noise");
});

test("two typing mistakes are no attack", () => {
  const a = make([{ text: "sshd: authentication failed.", ip: "10.0.1.2", user: "ali", groups: ["authentication_failed"] }, { text: "sshd: authentication success.", ip: "10.0.1.2", user: "ali", level: 3, groups: ["authentication_success"] }]), c = group(a)[0];
  assert.equal(decide(c, facts(c, a)).verdict, "noise");
});

test("alerts of different times and addresses stay apart", () => {
  const a = make([{ ip: "192.0.2.1", rule: 1 }, { ip: "192.0.2.2", rule: 2 }]);
  assert.equal(group(a).length, 2);
  assert.ok(isPrivate("172.20.1.1") && !isPrivate("172.40.1.1") && !isPrivate("203.0.113.1"));
});

test("reads lines, lists and exports of Elasticsearch", () => {
  const rows = sample().slice(0, 3);
  assert.equal(parseAlerts(rows.map((r) => JSON.stringify(r)).join("\n")).length, 3);
  assert.equal(parseAlerts(JSON.stringify({ hits: { hits: rows.map((r) => ({ _source: r })) } })).length, 3);
  assert.equal(parseAlerts(JSON.stringify([...rows, ...rows])).length, 3);
  for (const bad of ["", "hello", "[]", '{"a":1}']) assert.throws(() => parseAlerts(bad), AlertError);
});

const answer = (o) => ({ message: { role: "assistant", content: JSON.stringify(o) } });
const tool = (name) => ({ message: { role: "assistant", content: "", tool_calls: [{ id: "1", function: { name, arguments: "{}" } }] } });

test("a model chooses the tools, and made up alert numbers are removed", async () => {
  const c = of("db-01", "198.51.100.9").c, talk = [tool("logins"), tool("nonsense"), answer({ verdict: "check", title: "Guessing", summary: "s", reasons: [{ text: "r", proof: [c.alerts[0].id, "999999"] }], next: ["n"] })], sent = [];
  const steps = await run(c, { model: {}, chatter: async (_, m) => { sent.push(m.length); return talk.shift(); } });
  assert.deepEqual(steps.map((s) => s.name || s.type), ["logins", "verdict"]);
  assert.deepEqual(steps.at(-1).reasons[0].proof, [c.alerts[0].id]);
  assert.equal(steps.at(-1).by, "model");
});

test("a model can not close a case with a break-in", async () => {
  const steps = await run(of("web-01", "203.0.113.77").c, { model: {}, chatter: async () => answer({ verdict: "noise", title: "planned", summary: "planned change", reasons: [], next: [] }) });
  assert.equal(steps.at(-1).verdict, "act");
  assert.equal(steps.at(-1).by, "rules");
});

test("a model that talks nonsense is replaced by the rules", async () => {
  const steps = await run(cases[0], { model: {}, chatter: async () => ({ message: { role: "assistant", content: "I think so" } }) });
  assert.equal(steps.at(-1).by, "rules");
  assert.equal(check({ verdict: "maybe" }, cases[0]), null);
});

test("chat: repeats after 429, explains errors, sends the key only as a header", async () => {
  let n = 0; const urls = [];
  const fetcher = async (u, o) => { urls.push([u, o.headers.Authorization]); return n++ ? new Response(JSON.stringify({ choices: [{ message: { content: "hi" } }], usage: { total_tokens: 5 } })) : new Response("", { status: 429 }); };
  const r = await chat({ base: "https://x.example/v1/", key: "k", model: "m" }, [], { fetcher, pause: 1 });
  assert.equal(r.tokens, 5);
  assert.deepEqual(urls[1], ["https://x.example/v1/chat/completions", "Bearer k"]);
  await assert.rejects(chat({ base: "https://x", model: "m" }, [], { fetcher: async () => new Response("{}", { status: 401 }) }), /key is not accepted/);
  await assert.rejects(chat({ base: "", model: "m" }, []), /address/);
});

test("finds JSON inside of text", () => {
  assert.deepEqual(readJson('Sure {here}: ```json\n{"a":"}","b":[1]}\n``` ok'), { a: "}", b: [1] });
  assert.equal(readJson("nothing"), null);
});

test("report", () => {
  const t = report(verdicts.slice(0, 2), new Date("2026-12-17"));
  assert.match(t, /# Alert report, 2026-12-17/);
  assert.match(t, /1\. Take/);
});
