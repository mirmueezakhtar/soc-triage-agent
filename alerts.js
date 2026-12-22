// Reads alerts of Wazuh and puts alerts that belong together into cases.

export class AlertError extends Error {}

const pick = (o, ...paths) => { for (const p of paths) { let v = o; for (const k of p.split(".")) v = v?.[k]; if (v != null && v !== "") return Array.isArray(v) ? v[0] : v; } return ""; };

export function toAlert(d, n) {
  d = d?._source ?? d;                       // export of Elasticsearch or OpenSearch
  if (!d || typeof d !== "object" || !d.rule) return null;
  const time = Date.parse(pick(d, "timestamp", "@timestamp"));
  if (Number.isNaN(time)) return null;
  const list = (v) => (v == null ? [] : Array.isArray(v) ? v : [v]);
  return {
    id: String(d.id ?? `a${n}`), time, level: Number(d.rule.level) || 0, rule: String(d.rule.id ?? ""), text: String(d.rule.description ?? "alert"),
    groups: list(d.rule.groups), tactics: list(d.rule.mitre?.tactic), techniques: list(d.rule.mitre?.id),
    host: String(pick(d, "agent.name", "predecoder.hostname")), ip: String(pick(d, "data.srcip", "data.src_ip", "data.win.eventdata.ipAddress")).replace(/^::ffff:/, "").replace(/^-$/, ""),
    user: String(pick(d, "data.dstuser", "data.srcuser", "data.win.eventdata.targetUserName", "syscheck.uname_after")).toLowerCase(),
    target: String(pick(d, "data.dstip", "data.url", "syscheck.path", "data.win.eventdata.image")), log: String(d.full_log ?? ""),
  };
}

export function parseAlerts(text) {
  text = text.replace(/^\uFEFF/, "").trim();
  if (!text) throw new AlertError("The file is empty.");
  let rows;
  try { const d = JSON.parse(text); rows = Array.isArray(d) ? d : d.hits?.hits ?? d.data?.affected_items ?? [d]; } catch {
    rows = []; let bad = 0;
    for (const line of text.split("\n")) if (line.trim()) try { rows.push(JSON.parse(line)); } catch { bad++; }
    if (!rows.length) throw new AlertError("This is not JSON. Use alerts.json of Wazuh or an export from the dashboard.");
    if (bad > rows.length) throw new AlertError(`${bad} lines could not be read.`);
  }
  const out = rows.map(toAlert).filter(Boolean);
  if (!out.length) throw new AlertError("No Wazuh alerts found. Each one needs a rule and a timestamp.");
  const seen = new Set();
  return out.filter((a) => !seen.has(a.id) && seen.add(a.id)).sort((a, b) => a.time - b.time);
}

export const isPrivate = (ip) => /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|fe80:|f[cd]|::1$)/i.test(ip);

// Alerts belong together when they share an address, or a user on the same host, within one hour.
export function group(alerts, gapMinutes = 60) {
  const parent = alerts.map((_, i) => i);
  const root = (i) => { while (parent[i] !== i) i = parent[i] = parent[parent[i]]; return i; };
  const last = new Map();
  const everyday = /^(root|system|local service|network service|)$/;       // on every host, so they connect nothing
  alerts.forEach((a, i) => {
    const keys = [a.ip && `ip ${a.ip}`, a.user && !everyday.test(a.user) && `user ${a.user} ${a.host}`, `rule ${a.rule} ${a.host}`];
    // a program or file on a host where an attack is going on belongs to it
    if (a.level >= 7) keys.push(`hot ${a.host}`);
    for (const k of keys) if (k) {
      const j = last.get(k);
      if (j != null && a.time - alerts[j].time <= gapMinutes * 60000) parent[root(i)] = root(j);
      last.set(k, i);
    }
  });
  // Small alerts of one kind that come again and again are one case and not one per day.
  const parts = new Map();
  alerts.forEach((_, i) => { const r = root(i); parts.has(r) ? parts.get(r).push(i) : parts.set(r, [i]); });
  const kinds = new Map();
  for (const list of parts.values()) {
    const a = alerts[list[0]];
    if (list.some((i) => alerts[i].rule !== a.rule || alerts[i].ip !== a.ip || alerts[i].level >= 10)) continue;
    const kind = `${a.rule} ${a.ip} ${a.level >= 5 ? a.host : ""}`;
    kinds.has(kind) ? (parent[root(list[0])] = root(kinds.get(kind))) : kinds.set(kind, list[0]);
  }
  const cases = new Map();
  alerts.forEach((a, i) => { const r = root(i); cases.has(r) ? cases.get(r).push(a) : cases.set(r, [a]); });
  return [...cases.values()].map((list) => ({ alerts: list, level: Math.max(...list.map((a) => a.level)) }))
    .sort((a, b) => b.level - a.level || b.alerts.length - a.alerts.length).map((c, i) => ({ id: `C${i + 1}`, ...c }));
}
