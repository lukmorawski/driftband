import { api } from "../api.js";
import { h, clear, toast, modal, confirmDialog, isWide, setWide, chartStyle, setChartStyle } from "../ui.js";
import { buildChartCard } from "../chart.js";
import { hostMenu, findNode } from "./hostmenu.js";
import { openTraces } from "./trace.js";
import { openReport } from "./report.js";

function toLocalInput(unix) { const d = new Date(unix * 1000), p = (n) => String(n).padStart(2, "0"); return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`; }
function fromLocalInput(v) { if (!v) return null; const t = new Date(v).getTime(); return isNaN(t) ? null : Math.floor(t / 1000); }

const RANGES = [
  { w: 3600, label: "1h" }, { w: 21600, label: "6h" }, { w: 86400, label: "24h" },
  { w: 604800, label: "7d" }, { w: 0, label: "max" },
];

export function renderDashboard(mount, ctx) {
  clear(mount);
  let tree = [], profiles = [], selectedId = null;
  let windowSec = 86400, live = false, liveTimer = null;
  let charts = [];
  let customRange = null; // {from, to} unix, or null for the rolling window

  // The host menu (hostmenu.js) owns the tree's look, order and state; the
  // dashboard owns the data and what a selection shows.
  const menu = hostMenu({
    me: ctx.me,
    onSelect: (node) => { selectedId = node ? node.id : null; showSelection(); },
    onAdd: (parentId, kind) => openNodeModal({ parentId, kind }),
    onEdit: (node) => openNodeModal({ node, parentId: node.parent_id }),
    onDelete: (node) => delNode(node),
    onMove: async (id, parentId, position) => {
      try { await api.moveNode(id, parentId, position); await load(); }
      catch (e) { toast(e.message, "err"); }
    },
  });
  const treePanel = menu.el;

  // ---- toolbar ----
  const rangeSeg = h("div.seg", ...RANGES.map((r) =>
    h("button", { class: r.w === windowSec ? "active" : "", onclick: () => setRange(r.w) }, r.label)));

  const pill = (label, active, onClick, dot) =>
    h("button.pill" + (active ? ".on" : ""), { onclick: onClick }, dot ? h("span.pdot") : null, label);

  const liveToggle = pill("Live", live, () => setLiveOn(!live), true);
  const wideToggle = pill("Wide", isWide(), () => { const on = !isWide(); setWide(on); wideToggle.classList.toggle("on", on); });
  const styleToggle = pill("Old style", chartStyle() === "classic", () => { const on = chartStyle() !== "classic"; setChartStyle(on ? "classic" : "modern"); styleToggle.classList.toggle("on", on); });
  // the route to the selected host: recent traces, and tracing it now
  const routeBtn = pill("Route", false, () => { const n = selectedId ? findNode(tree, selectedId) : null; if (n && n.kind === "host") openTraces(n); });
  routeBtn.hidden = true;
  routeBtn.title = "Which routers answer on the way to this host";
  // a report of the selected host, for the period shown if it is a custom one
  const reportBtn = pill("Report", false, () => { const n = selectedId ? findNode(tree, selectedId) : null; if (n && n.kind === "host") openReport(n, customRange, ctx.navigate); });
  reportBtn.hidden = true;
  reportBtn.title = "What happened to this host over a period you choose";

  // custom from-to range
  const fromIn = h("input", { type: "datetime-local" });
  const toIn = h("input", { type: "datetime-local" });
  const pop = h("div.range-pop",
    h("label.field", h("span.lbl", "From"), fromIn),
    h("label.field", h("span.lbl", "To"), toIn),
    h("div", { style: "display:flex;gap:8px;justify-content:flex-end" },
      h("button.btn.sm.ghost", { onclick: clearCustom }, "Clear"),
      h("button.btn.sm.primary", { onclick: applyCustom }, "Apply")));
  pop.style.display = "none";
  const customBtn = pill("Custom", false, () => {
    const open = pop.style.display === "none";
    if (open) {
      const now = Math.floor(Date.now() / 1000);
      fromIn.value = toLocalInput(customRange ? customRange.from : now - (windowSec > 0 ? windowSec : 86400));
      toIn.value = toLocalInput(customRange ? customRange.to : now);
    }
    pop.style.display = open ? "" : "none";
  });
  const customWrap = h("div.range-wrap", customBtn, pop);

  const chartsHost = h("div.charts", h("div.placeholder", h("div.big", "Select a host or folder"), "Pick one from the tree to see its smoke graph."));
  const chartsCol = h("div",
    h("div.toolbar",
      h("div.tb-group", rangeSeg, customWrap),
      h("div.tb-spacer"),
      h("div.tb-group", reportBtn, routeBtn, liveToggle, wideToggle, styleToggle)),
    h("div.tb-hint", "drag to zoom · double-click resets · click a host title to open it"),
    chartsHost,
  );

  mount.append(h("div.dash", treePanel, chartsCol));
  load();

  function applyCustom() {
    const f = fromLocalInput(fromIn.value), t = fromLocalInput(toIn.value);
    if (f == null || t == null || f >= t) { toast("Pick a valid From / To range", "err"); return; }
    customRange = { from: f, to: t };
    [...rangeSeg.children].forEach((b) => b.classList.remove("active"));
    customBtn.classList.add("on");
    pop.style.display = "none";
    loadSeries();
  }
  function clearCustom() {
    customRange = null;
    customBtn.classList.remove("on");
    [...rangeSeg.children].forEach((b, i) => b.classList.toggle("active", RANGES[i].w === windowSec));
    pop.style.display = "none";
    loadSeries();
  }

  async function load() {
    try {
      const [t, p] = await Promise.all([api.tree(), api.profiles()]);
      tree = t; profiles = p;
    } catch (e) { toast(e.message, "err"); return; }
    // The menu draws at once; health dots fill in when /api/status lands.
    // On the first load it restores the node visited last.
    menu.setData(tree, profiles);
    const sel = menu.selected();
    selectedId = sel ? sel.id : null;
    showSelection();
    refreshStatus();
  }

  // ---- selection -> charts ----
  function collectHosts(node) {
    if (node.kind === "host") return [node];
    let out = [];
    for (const c of node.children || []) out = out.concat(collectHosts(c));
    return out;
  }
  const FIXED = [[3600, "Last 1 hour"], [21600, "Last 6 hours"], [86400, "Last 24 hours"]];

  function samplingFor(hn) {
    const prof = profiles.find((p) => p.id === hn.profile_id);
    return `${prof ? prof.ping_count : "?"} pings / ${prof ? prof.interval_s : "?"}s · ICMP`;
  }
  function intervalFor(hn) { const p = profiles.find((p) => p.id === hn.profile_id); return p ? p.interval_s : 60; }
  function probeFor(hn) { const p = profiles.find((x) => x.id === hn.profile_id); return { interval: p ? p.interval_s : 60, pings: p ? p.ping_count : 20, packet: p ? p.packet_size : 56 }; }

  function addChart(meta, hostId, win, rangeControlled) {
    const c = buildChartCard({ ...meta, fetch: (from, to, opts) => api.series(hostId, from, to, opts) });
    c._hostId = hostId; c._window = win; c._range = rangeControlled;
    charts.push(c); chartsHost.append(c.el);
  }

  function showSelection() {
    destroyCharts();
    clear(chartsHost);
    const node = selectedId ? findNode(tree, selectedId) : null;
    routeBtn.hidden = reportBtn.hidden = !node || node.kind !== "host";
    if (!node) {
      chartsHost.append(h("div.placeholder", h("div.big", "Select a host or folder"), "Pick one from the tree to see its smoke graph."));
      return;
    }
    if (node.kind === "host") {
      // Main chart follows the range selector; below it a fixed 1h/6h/24h stack.
      addChart({ title: node.name, ip: node.host, sampling: samplingFor(node), description: node.description, ...probeFor(node), height: 300 }, node.id, windowSec, true);
      for (const [w, label] of FIXED) {
        addChart({ title: label, ...probeFor(node), height: 300 }, node.id, w, false);
      }
    } else {
      const hosts = collectHosts(node);
      if (!hosts.length) {
        chartsHost.append(h("div.placeholder", h("div.big", "No hosts here"), "This folder has no hosts yet. Add one with the host button."));
        return;
      }
      for (const hn of hosts) {
        addChart({ title: hn.name, ip: hn.host, sampling: samplingFor(hn), description: hn.description, ...probeFor(hn), height: 220, onTitle: () => selectHost(hn.id) }, hn.id, windowSec, true);
      }
    }
    loadSeries();
  }
  function selectHost(id) {
    menu.select(id);
    window.scrollTo({ top: 0, behavior: "smooth" });
  }
  // incremental (Live ticks): charts fetch only their newest columns.
  async function loadSeries(incremental = false) {
    const now = Math.floor(Date.now() / 1000);
    await Promise.all(charts.map(async (c) => {
      let from, to;
      if (c._range && customRange) { from = customRange.from; to = customRange.to; }
      else { to = now; from = c._window > 0 ? now - c._window : 0; }
      try { await c.load(from, to, incremental); } catch (e) {}
    }));
    refreshStatus();
  }
  function destroyCharts() { charts.forEach((c) => c.destroy()); charts = []; }

  // ---- health of the hosts, shown by the menu ----
  async function refreshStatus() {
    try { const st = await api.status(); const map = {}; for (const s of st) map[s.host_id] = s; menu.setStatus(map); }
    catch (e) {}
  }

  function setRange(w) {
    windowSec = w;
    customRange = null;
    customBtn.classList.remove("on");
    [...rangeSeg.children].forEach((b, i) => b.className = RANGES[i].w === w ? "active" : "");
    for (const c of charts) if (c._range) c._window = w;
    loadSeries();
  }
  function setLiveOn(on) {
    live = on;
    liveToggle.classList.toggle("on", on);
    if (liveTimer) { clearInterval(liveTimer); liveTimer = null; }
    if (on) { liveTimer = setInterval(() => loadSeries(true), 15000); loadSeries(true); }
  }

  // ---- node create/edit modal ----
  function openNodeModal({ parentId = null, node = null, kind = null }) {
    const editing = !!node;
    let curKind = node ? node.kind : (kind || "host");

    const kindSeg = h("div.seg",
      h("button", { class: curKind === "folder" ? "active" : "", onclick: () => setKind("folder") }, "Folder"),
      h("button", { class: curKind === "host" ? "active" : "", onclick: () => setKind("host") }, "Host"),
    );
    const name = h("input", { type: "text", placeholder: curKind === "folder" ? "Group name" : "My server", value: node ? node.name : "" });
    const host = h("input", { type: "text", placeholder: "IP or hostname", value: node && node.host ? node.host : "" });
    const desc = h("input", { type: "text", placeholder: "Optional description", value: node && node.description ? node.description : "" });
    const profSel = h("select", ...profiles.map((p) =>
      h("option", { value: p.id, selected: node ? node.profile_id === p.id : p.is_default }, profileLabel(p))));
    const err = h("p.error-text");

    const hostFields = h("div",
      h("label.field", h("span.lbl", "Address (IP or hostname)"), host),
      h("label.field", h("span.lbl", "Description"), desc),
      h("label.field", h("span.lbl", "Probe profile"), profSel),
    );

    function setKind(k) {
      curKind = k;
      kindSeg.children[0].className = k === "folder" ? "active" : "";
      kindSeg.children[1].className = k === "host" ? "active" : "";
      hostFields.style.display = k === "host" ? "" : "none";
    }
    setKind(curKind);

    const body = [
      editing ? null : h("label.field", h("span.lbl", "Type"), kindSeg),
      h("label.field", h("span.lbl", "Name"), name),
      hostFields,
      err,
    ];
    const m = modal(editing ? "Edit " + curKind : "Add host or folder",
      editing ? null : "It will be added " + (parentId ? "inside the selected folder." : "at the top level."),
      body,
      [
        h("button.btn.ghost", { onclick: () => m.close() }, "Cancel"),
        h("button.btn.primary", { onclick: save }, editing ? "Save" : "Create"),
      ]);

    async function save() {
      err.textContent = "";
      const payload = {
        parent_id: editing ? node.parent_id : parentId,
        kind: curKind, name: name.value,
        host: curKind === "host" ? host.value : "",
        description: curKind === "host" ? desc.value : "",
        profile_id: curKind === "host" ? Number(profSel.value) : null,
      };
      try {
        if (editing) await api.updateNode(node.id, payload);
        else await api.createNode(payload);
        m.close();
        toast(editing ? "Saved" : "Created", "ok");
        await load();
        if (!editing) menu.open(parentId); // show where the new node went
      } catch (e) { err.textContent = e.message; }
    }
  }

  function delNode(n) {
    const extra = n.kind === "folder" ? " All nested hosts and their history will be removed." : " Its history will be removed.";
    confirmDialog("Delete " + n.kind + "?", `"${n.name}" will be deleted.` + extra, async () => {
      try { await api.deleteNode(n.id); toast("Deleted", "ok"); await load(); }
      catch (e) { toast(e.message, "err"); }
    });
  }
}

function profileLabel(p) {
  return `${p.name} (${p.interval_s}s · ${p.ping_count}p · ${p.packet_size}B)${p.is_default ? " · default" : ""}`;
}
