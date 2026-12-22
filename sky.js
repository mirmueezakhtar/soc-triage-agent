// The picture at the top. Every dot is one alert. Dots fall in by time and then fly together into cases.
const COLOR = { act: "#ff7272", check: "#ffc44d", noise: "#6f86ae", open: "#7cb8ff" };
const still = matchMedia("(prefers-reduced-motion:reduce)");

export class Sky {
  constructor(canvas, onpick) {
    this.c = canvas; this.g = canvas.getContext("2d"); this.dots = []; this.cases = []; this.mode = "idle"; this.last = 0;
    new ResizeObserver(() => { this.size(); this.layout(); this.kick(); }).observe(canvas);
    canvas.onclick = (e) => { const k = this.at(e); if (k) onpick(k.id); };
    canvas.onmousemove = (e) => { const k = this.at(e)?.id || ""; if (k !== this.over) { this.over = k; canvas.style.cursor = k ? "pointer" : ""; this.kick(); } };
    document.addEventListener("visibilitychange", () => this.kick());
    this.size();
  }
  size() { const r = this.c.getBoundingClientRect(), d = Math.min(2, devicePixelRatio || 1); this.w = r.width; this.h = r.height; this.c.width = r.width * d; this.c.height = r.height * d; this.g.setTransform(d, 0, 0, d, 0, 0); }
  at(e) { if (this.mode !== "cases") return null; const r = this.c.getBoundingClientRect(), x = e.clientX - r.left, y = e.clientY - r.top; return this.cases.find((k) => Math.hypot(k.x - x, k.y - y) < k.r + 14); }
  idle() {
    this.mode = "idle"; this.cases = [];
    this.dots = Array.from({ length: 170 }, (_, i) => ({ x: Math.random() * this.w, y: Math.random() * this.h, vx: 0, vy: 0, s: 0.25 + Math.random() * 0.7, r: 1.5 + Math.random() * 2.6, k: i % 23 === 0 ? "act" : i % 9 === 0 ? "check" : "noise" }));
    this.kick();
  }
  rain(alerts, cases) {
    this.mode = "rain"; const home = new Map(cases.flatMap((c) => c.alerts.map((a) => [a, c.id])));
    this.cases = cases.map((c) => ({ id: c.id, n: c.alerts.length, state: "open", glow: 0 }));
    const show = alerts.length > 900 ? alerts.filter((_, i) => i % Math.ceil(alerts.length / 900) === 0) : alerts, t0 = alerts[0].time, t1 = alerts.at(-1).time || t0 + 1;
    this.dots = show.map((a, i) => { const x = 30 + ((a.time - t0) / (t1 - t0 || 1)) * (this.w - 60); return { x, y: -10 - Math.random() * 260, vx: 0, vy: 0, tx: x + (Math.random() - 0.5) * 26, ty: this.h * 0.93 - a.level * this.h * 0.045 - Math.random() * 16, r: 2 + a.level / 5, id: home.get(a), k: a.level >= 10 ? "act" : a.level >= 7 ? "check" : "noise", i }; });
    this.kick();
  }
  gather() { this.mode = "cases"; this.layout(); this.kick(); }
  layout() {
    if (this.mode === "rain") { for (const d of this.dots) d.ty = Math.min(d.ty, this.h - 12); return; }
    if (this.mode !== "cases") return;
    const top = 62, usable = this.w - 40, shown = this.cases.length;
    let size = Math.min(7.5, (this.h - top) / 21); const radius = (k) => Math.max(13, Math.sqrt(k.n) * size);
    let sum = this.cases.reduce((s, k) => s + radius(k) * 2 + 18, 0);
    const scale = Math.min(1, usable / sum); let x = 20 + Math.max(0, (usable - sum * scale) / 2);
    this.cases.forEach((k, i) => { k.r = Math.max(5, radius(k) * scale); x += k.r + 9 * scale; k.x = x; k.y = top + (this.h - top) * (shown > 3 ? 0.44 + (i % 2 ? 0.1 : -0.06) : 0.45); x += k.r + 9 * scale; k.seat = 0; k.dots = this.dots.filter((d) => d.id === k.id).length || 1; });
    const by = new Map(this.cases.map((k) => [k.id, k]));
    for (const d of this.dots) { const k = by.get(d.id), n = k.seat++, count = k.dots, a = n * 2.39996, q = Math.sqrt((n + 0.5) / count) * k.r; d.tx = k.x + Math.cos(a) * q; d.ty = k.y + Math.sin(a) * q; }
  }
  verdict(id, state) { const k = this.cases.find((x) => x.id === id); if (k) { k.state = state; k.glow = 1; this.kick(); } }
  select(id) { this.now = id; this.kick(); }
  finish() { if (this.mode === "rain") this.gather(); for (const d of this.dots) { d.x = d.tx; d.y = d.ty; d.vx = d.vy = 0; } this.kick(); }
  kick() { if (!this.on && !document.hidden) { this.on = true; this.last = performance.now(); requestAnimationFrame((t) => this.frame(t)); } }
  frame(t) {
    this.on = false; const dt = Math.min(0.04, Math.max(0.001, (t - this.last) / 1000)); this.last = t; const g = this.g; let busy = false;
    g.clearRect(0, 0, this.w, this.h);
    if (this.mode === "cases") for (const k of this.cases) {
      const c = COLOR[k.state], on = k.id === this.now;
      if (k.glow > 0) { g.globalAlpha = k.glow * 0.5; g.fillStyle = c; g.beginPath(); g.arc(k.x, k.y, k.r + 10 + (1 - k.glow) * 44, 0, 7); g.fill(); k.glow = Math.max(0, k.glow - dt * 1.3); busy = true; }
      g.globalAlpha = on ? 0.3 : this.over === k.id ? 0.22 : 0.12; g.fillStyle = c; g.beginPath(); g.arc(k.x, k.y, k.r + 9, 0, 7); g.fill();
      if (on) { g.globalAlpha = 1; g.strokeStyle = c; g.lineWidth = 2.5; g.stroke(); }
      if (k.r > 9) { g.globalAlpha = 1; g.fillStyle = "#c6d3ea"; g.font = "500 14px Barlow, sans-serif"; g.textAlign = "center"; g.fillText(k.n + (k.r > 26 ? " alerts" : ""), k.x, k.y + k.r + 29); }
    }
    const by = this.mode === "cases" ? new Map(this.cases.map((k) => [k.id, k])) : null;
    for (const d of this.dots) {
      if (this.mode === "idle") { if (!still.matches) { d.y += d.s * 26 * dt; d.x += Math.sin(t / 2600 + d.s * 9) * 5 * dt; if (d.y > this.h + 6) { d.y = -6; d.x = Math.random() * this.w; } busy = true; } }
      else if (still.matches) { d.x = d.tx; d.y = d.ty; }
      else { const p = this.mode === "rain" ? 16 : 26; d.vx += ((d.tx - d.x) * p - d.vx * 7.5) * dt; d.vy += ((d.ty - d.y) * p - d.vy * 7.5) * dt; d.x += d.vx * dt; d.y += d.vy * dt; if (Math.abs(d.tx - d.x) + Math.abs(d.ty - d.y) + Math.abs(d.vx) + Math.abs(d.vy) > 0.5) busy = true; }
      const s = by?.get(d.id)?.state; g.globalAlpha = this.mode === "idle" ? (this.w < 700 ? 0.2 : d.x < this.w * 0.55 ? 0.22 : 0.6) : 0.95; g.fillStyle = COLOR[s && s !== "open" ? s : d.k]; g.beginPath(); g.arc(d.x, d.y, d.r, 0, 7); g.fill();
    }
    g.globalAlpha = 1; if (busy) this.kick();
  }
}
