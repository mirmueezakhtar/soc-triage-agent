import { AlertError, group, parseAlerts } from "./alerts.js";
import { investigate, report, VERDICTS } from "./agent.js";
import { chat, ModelError, PRESETS } from "./llm.js";
import { KNOWN, sample } from "./sample.js";
import { Sky } from "./sky.js";

const $ = (id) => document.getElementById(id), NS = "http://www.w3.org/2000/svg";
const put = (n, a, kids) => { for (const [k, v] of Object.entries(a)) k.startsWith("on") ? (n[k] = v) : v === true ? n.setAttribute(k, "") : v != null && v !== false && n.setAttribute(k, v); n.append(...kids.flat(9).filter((k) => k != null && k !== "")); return n; };
const el = (t, a = {}, ...k) => put(document.createElement(t), a, k), sv = (t, a = {}, ...k) => put(document.createElementNS(NS, t), a, k);
const calm = matchMedia("(prefers-reduced-motion:reduce)"), clock = (t) => new Date(t).toISOString().slice(11, 16), day = (t) => new Date(t).toLocaleDateString("en", { day: "numeric", month: "short", timeZone: "UTC" });
const ICON = { timeline: "M4 6h10M4 12h16M4 18h7", address: "M12 21s7-6 7-11.500A7 7 0 0 0 5 9.500C5 15 12 21 12 21zM12 7v5", logins: "M6 11h12v9H6zM9 11V8a3 3 0 0 1 6 0v3", changes: "M5 19h4L19 9l-4-4L5 15zM13 7l4 4", stages: "M4 20V14h5V9h5V4h6", history: "M5 5h14v15H5zM5 10h14M9 3v4M15 3v4", thought: "M12 4a6.500 6.500 0 0 0-3.500 12v2h7v-2A6.500 6.500 0 0 0 12 4zM10 21h4" };

const S = { alerts: [], cases: [], known: KNOWN.map((k) => ({ ...k })), model: null, now: "", run: 0, fast: false };
const sky = new Sky($("sky"), (id) => choose(id));
sky.idle();

const pause = (ms) => (S.fast || calm.matches ? Promise.resolve() : new Promise((ok) => setTimeout(ok, ms)));
function countTo(node, to) {
  const from = Number(node.textContent) || 0, start = performance.now();
  if (calm.matches || document.hidden) { node.textContent = to; return; }
  const step = (t) => { const p = Math.min(1, (t - start) / 700); node.textContent = Math.round(from + (to - from) * (1 - (1 - p) ** 3)); if (p < 1) requestAnimationFrame(step); };
  requestAnimationFrame(step);
}

async function open(text) {
  let alerts;
  try { alerts = parseAlerts(text); } catch (e) { $("error").textContent = e instanceof AlertError ? e.message : "This file could not be read."; return; }
  const run = ++S.run;
  Object.assign(S, { alerts, cases: group(alerts).map((c) => ({ ...c, steps: [], v: null })), now: "", fast: false });
  $("error").textContent = ""; $("intro").hidden = true; $("funnel").hidden = false; $("again").hidden = false; $("report").hidden = true; $("skip").hidden = calm.matches;
  document.body.classList.remove("start");
  for (const n of ["n1", "n2", "n3"]) $(n).textContent = "0";
  sky.rain(alerts, S.cases); countTo($("n1"), alerts.length);
  await pause(1500); if (run !== S.run) return;
  sky.gather(); countTo($("n2"), S.cases.length);
  await pause(1300); if (run !== S.run) return;
  document.querySelector("main").hidden = false;
  let follow = true; S.unfollow = () => { follow = false; };
  for (const c of S.cases) {
    if (follow) choose(c.id, true);
    await work(c, run); if (run !== S.run) return;
    countTo($("n3"), S.cases.filter((x) => x.v && x.v.verdict !== "noise").length);
    await pause(c.v?.verdict === "act" ? 1500 : 500); if (run !== S.run) return;
  }
  $("skip").hidden = true; $("report").hidden = false;
  if (follow) choose(S.cases.find((c) => c.v?.verdict === "act")?.id || S.cases[0].id, true);
}

async function work(c, run) {
  c.busy = true; list();
  try {
    for await (const s of investigate(c, S.alerts, S.known, { model: S.model })) {
      if (run !== S.run) return;
      if (s.type === "verdict") { c.v = s; c.fresh = true; } else { c.steps.push(s); if (S.now === c.id) addStep(s, c); await pause(430); }
    }
  } catch (e) {
    // without the model, the work goes on with the rules
    c.steps.push({ type: "thought", text: `${e instanceof ModelError ? e.message : "The model could not be used."} The built-in rules take over.` });
    for await (const s of investigate(c, S.alerts, S.known)) if (s.type === "verdict") c.v = s; else c.steps.push(s);
  }
  c.busy = false;
  if (run !== S.run) return;
  sky.verdict(c.id, c.v.verdict); list(); if (S.now === c.id) detail();
}

function list() {
  const parts = [["act", "Act now"], ["check", "Look into it"], ["open", "Waiting"], ["noise", "False alarms"]];
  const kind = (c) => c.v?.verdict || "open", y = $("list").scrollTop;
  $("list").replaceChildren(...parts.flatMap(([k, name]) => { const cs = S.cases.filter((c) => kind(c) === k); return cs.length ? [el("h2", {}, `${name} (${cs.length})`), ...cs.map((c) => el("button", { type: "button", class: `${k}${c.busy ? " busy" : ""}`, "aria-current": String(c.id === S.now), onclick() { S.unfollow?.(); choose(c.id); } },
    el("span", { class: "t" }, c.v?.title || (c.busy ? "The agent is looking" : "Case " + c.id.slice(1))), el("small", {}, `${day(c.alerts.at(-1).time)}, ${clock(c.alerts[0].time)}, highest level ${c.level}`), el("span", { class: "n", title: "alerts" }, String(c.alerts.length))))] : []; }));
  $("list").scrollTop = y;
}
function choose(id, auto) {
  if (!auto) { S.unfollow?.(); }
  if (!S.cases.some((c) => c.id === id)) return;
  S.now = id; sky.select(id); list(); detail();
}

const icon = (d) => sv("svg", { viewBox: "0 0 24 24", "aria-hidden": "true" }, sv("path", { d }));
const stepNode = (s, now) => el("li", { class: now ? "now" : null }, el("span", { class: "ic" }, icon(ICON[s.name] || ICON.thought)), s.type === "tool" ? el("div", {}, el("span", { class: "why" }, s.why), el("b", {}, s.say[0].toUpperCase() + s.say.slice(1))) : el("div", { class: "thought" }, s.text));
function addStep(s) { const o = $("steps"); if (!o) return; o.querySelector(".now")?.classList.remove("now"); o.append(stepNode(s, true)); }

function detail() {
  const c = S.cases.find((x) => x.id === S.now), v = c.v, still = c.shown || !v; c.shown = Boolean(v);
  const steps = el("ol", { id: "steps" }, c.steps.map((s, i) => stepNode(s, c.busy && i === c.steps.length - 1)));
  if (v && still) steps.querySelectorAll("li").forEach((l) => { l.style.animation = "none"; });
  $("case").className = v?.verdict || "open";
  $("case").replaceChildren(
    el("div", { class: "head" }, el("span", { class: "badge" + (v && c.fresh ? " pop" : "") }, v ? VERDICTS[v.verdict] : "Under investigation"), el("h2", {}, v?.title || `Case ${c.id.slice(1)}`), el("p", {}, v?.summary || `${c.alerts.length} alerts, the highest has level ${c.level} of 15.`)),
    el("div", { class: "two" },
      ...(v ? [el("div", { class: "box" }, el("h3", {}, "What to do"), el("ol", { class: "next" }, v.next.map((n) => el("li", {}, el("label", {}, el("input", { type: "checkbox", checked: c.done?.has(n), onchange(e) { (c.done ||= new Set())[e.target.checked ? "add" : "delete"](n); } }), el("span", {}, n)))))),
        el("div", { class: "box" }, el("h3", {}, "Why"), el("ul", { class: "why" }, v.reasons.map((r) => el("li", {}, r.text, r.proof.length ? el("button", { type: "button", onclick() { flash(r.proof); } }, r.proof.length > 1 ? `Show ${r.proof.length} alerts` : "Show the alert") : ""))))] : []),
      el("div", { class: "box" }, el("h3", {}, v ? `How the agent looked into it` : "The agent asks"), steps),
      el("div", { class: "box" }, el("h3", {}, "Who touched what"), net(c)),
      el("div", { class: "box wide" }, el("h3", {}, "Timeline"), line(c))));
  c.fresh = false;
}

function line(c) {
  const rows = [];
  for (const a of c.alerts) { const l = rows.at(-1); l && l.a.text === a.text && l.a.host === a.host && l.a.ip === a.ip ? l.all.push(a) : rows.push({ a, all: [a] }); }
  const node = ({ a, all }) => el("li", { class: a.level >= 10 ? "l3" : a.level >= 7 ? "l2" : "l1", "data-ids": all.map((x) => x.id).join(" ") }, el("time", { datetime: new Date(a.time).toISOString(), title: new Date(a.time).toUTCString() }, clock(a.time)), el("i"), el("span", {}, a.text, " ", el("small", {}, [all.length > 1 && `${all.length} times`, a.host, a.user, a.ip, a.target].filter(Boolean).join(", "))));
  return el("div", {}, el("ul", { class: "line" }, rows.slice(0, 60).map(node)), rows.length > 60 ? el("p", {}, `${rows.length - 60} more steps are not shown.`) : "",
    el("details", {}, el("summary", {}, "Raw alerts for the report"), el("pre", {}, c.alerts.slice(0, 40).map((a) => JSON.stringify({ id: a.id, time: new Date(a.time).toISOString(), level: a.level, rule: a.rule, text: a.text, host: a.host, user: a.user || undefined, ip: a.ip || undefined, target: a.target || undefined, log: a.log || undefined })).join("\n"))));
}
function flash(ids) {
  const rows = [...document.querySelectorAll(".line li")].filter((l) => l.dataset.ids.split(" ").some((i) => ids.includes(i)));
  rows[0]?.scrollIntoView({ block: "center", behavior: calm.matches ? "auto" : "smooth" });
  for (const r of rows) { r.classList.remove("flash"); void r.offsetWidth; r.classList.add("flash"); }
}

// address -> user -> host
function net(c) {
  const col = (f) => { const m = new Map(); for (const a of c.alerts) { const k = f(a); if (k) m.set(k, (m.get(k) || 0) + 1); } return [...m].sort((a, b) => b[1] - a[1]).slice(0, 5); };
  const cols = [col((a) => a.ip), col((a) => a.user), col((a) => a.host)], names = ["Address", "User", "Host"], H = Math.max(...cols.map((x) => x.length)) * 58 + 58, X = [70, 270, 470];
  const place = (i, name) => { const l = cols[i], k = l.findIndex(([n]) => n === name); return k < 0 ? null : [X[i], 48 + ((H - 48) / l.length) * (k + 0.5)]; };
  const links = new Map();
  for (const a of c.alerts) { const p = [[0, a.ip], [1, a.user], [2, a.host]].filter(([i, n]) => n && place(i, n)); for (let i = 1; i < p.length; i++) { const k = p[i - 1].join("\t") + "\n" + p[i].join("\t"); links.set(k, Math.max(links.get(k) || 0, a.level)); } }
  const known = (ip) => S.known.find((k) => k.ip === ip), act = c.v?.verdict === "act", paths = [...links].map(([k, level], n) => {
    const [a, b] = k.split("\n").map((s) => { const [i, name] = s.split("\t"); return place(Number(i), name); }), d = `M${a[0] + 11} ${a[1]}C${(a[0] + b[0]) / 2} ${a[1]} ${(a[0] + b[0]) / 2} ${b[1]} ${b[0] - 11} ${b[1]}`, hot = act && level >= 7;
    return [sv("path", { d, class: hot ? "hot" : null, pathLength: 1, style: `animation-delay:${n * 70}ms` }), hot && !calm.matches ? sv("circle", { r: 4, class: "run" }, sv("animateMotion", { dur: "1.900s", repeatCount: "indefinite", path: d, begin: `${n * 0.3}s` })) : null];
  });
  return sv("svg", { id: "net", viewBox: `0 0 540 ${H + 12}`, role: "img", "aria-label": "Addresses, users and hosts of this case" }, names.map((n, i) => (cols[i].length ? sv("text", { x: X[i], y: 24, "text-anchor": "middle", class: "k" }, n) : null)), paths,
    cols.map((l, i) => l.map(([name, n]) => { const [x, y] = place(i, name); return sv("g", { class: i === 0 ? (known(name) ? "ok" : act ? "bad" : "") : "" }, sv("title", {}, `${name}: ${n} alerts${known(name) ? `, ${known(name).name}` : ""}`), sv("circle", { cx: x, cy: y, r: 10 }), sv("text", { x, y: y + 28, "text-anchor": "middle" }, name.length > 19 ? name.slice(0, 18) + "…" : name)); })));
}

// ---- files and settings ----
$("demo").onclick = () => open(JSON.stringify(sample()));
$("file").onchange = async (e) => { const f = e.target.files[0]; e.target.value = ""; if (f) f.size > 60e6 ? ($("error").textContent = "This file is larger than 60 MB. Take a shorter time.") : open(await f.text()); };
addEventListener("dragover", (e) => { e.preventDefault(); $("drop").classList.add("over"); });
addEventListener("dragleave", () => $("drop").classList.remove("over"));
addEventListener("drop", async (e) => { e.preventDefault(); $("drop").classList.remove("over"); const f = e.dataTransfer.files[0]; if (f) open(await f.text()); });
$("skip").onclick = () => { S.fast = true; $("skip").hidden = true; sky.finish(); };
$("again").onclick = () => { S.run++; S.cases = []; document.querySelector("main").hidden = true; $("intro").hidden = false; $("funnel").hidden = true; $("again").hidden = $("report").hidden = true; document.body.classList.add("start"); sky.idle(); $("demo").focus(); };
$("report").onclick = () => { const url = URL.createObjectURL(new Blob([report(S.cases.map((c) => ({ c, v: c.v })))], { type: "text/markdown" })); el("a", { href: url, download: "alert-report.md" }).click(); setTimeout(() => URL.revokeObjectURL(url), 3000); };

for (const [k, p] of Object.entries(PRESETS)) $("preset").append(el("option", { value: k }, p.label));
const typed = () => ({ base: $("base").value.trim(), model: $("mname").value.trim(), key: $("key").value.trim() });
$("preset").onchange = () => { const p = PRESETS[$("preset").value]; $("model").hidden = $("try").hidden = !p; $("tryout").textContent = ""; if (p) { $("base").value = p.base; $("mname").value = p.model; $("keyrow").hidden = !p.key; $("key").value = ""; } };
$("who").onclick = () => { $("known").value = S.known.map((k) => `${k.ip} ${k.name}`).join("\n"); $("tryout").textContent = ""; $("settings").showModal(); };
$("try").onclick = async () => { $("tryout").textContent = "Asking the model"; try { const r = await chat(typed(), [{ role: "user", content: "Answer with the word ready." }]); $("tryout").textContent = `It works: ${String(r.message.content).slice(0, 40)}`; } catch (e) { $("tryout").textContent = e.message; } };
$("settings").onclose = () => {
  if ($("settings").returnValue !== "ok") return;
  S.model = $("preset").value ? typed() : null;
  $("who").querySelector("span").textContent = S.model ? S.model.model || "Model" : "Built-in rules";
  S.known = $("known").value.split("\n").map((l) => l.trim().match(/^(\S+)\s*(.*)$/)).filter(Boolean).map(([, ip, name]) => ({ ip, name: name || "a known address" }));
};
