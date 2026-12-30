// The host menu of the dashboard: folders and hosts with their health, in
// one of three layouts, sorted, filtered, collapsed until asked for.
//
//   tree       folders nest and open independently
//   accordion  like the tree, but opening a folder closes its neighbours
//   list       every folder is one flat group under its full path
//
// The layout and the order it starts in are the user's preferences
// (me.prefs, kept with the account). Which folders are open is remembered
// for the browser session; the node visited last is remembered in the
// browser (localStorage), so the next visit opens that branch again.
import { h, clear, icons, loadJSON, saveJSON } from "../ui.js";

export const MENU_STYLES = [
  { id: "tree", label: "Tree", hint: "Folders nest inside each other and open one by one. The classic view." },
  { id: "accordion", label: "Accordion", hint: "Like the tree, but opening a folder closes the ones next to it, so the menu stays short." },
  { id: "list", label: "List", hint: "Every folder is one group under its full path, with each host's address. Good for finding a host fast." },
];
export const MENU_SORTS = [
  { id: "manual", label: "My order", hint: "The order you arranged by drag and drop." },
  { id: "name", label: "Name A-Z" },
  { id: "name_desc", label: "Name Z-A" },
  { id: "health", label: "Problems first", hint: "Hosts losing packets come first, then hosts without fresh data." },
  { id: "address", label: "Address", hint: "By IP address or host name." },
];

const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
export const byName = (a, b) => collator.compare(a.name, b.name) || a.id - b.id;

// IPv4 addresses compare by their numbers, everything else as text; plain
// addresses come before names.
export function compareAddress(a, b) {
  const ip = (s) => { const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s || ""); return m ? m.slice(1).map(Number) : null; };
  const x = ip(a), y = ip(b);
  if (x && y) { for (let i = 0; i < 4; i++) if (x[i] !== y[i]) return x[i] - y[i]; return 0; }
  if (x || y) return x ? -1 : 1;
  return collator.compare(a || "", b || "");
}

// sortNodes orders the entries of one level. health(node) returns the
// node's rank: higher is worse. Folders come first except in "manual",
// which is the stored order, and in "health", where trouble leads.
export function sortNodes(nodes, mode, health) {
  const list = [...nodes];
  const foldersFirst = (a, b) => (a.kind === b.kind ? 0 : a.kind === "folder" ? -1 : 1);
  switch (mode) {
    case "name": return list.sort((a, b) => foldersFirst(a, b) || byName(a, b));
    case "name_desc": return list.sort((a, b) => foldersFirst(a, b) || byName(b, a));
    case "address": return list.sort((a, b) => foldersFirst(a, b) || (a.kind === "host" ? compareAddress(a.host, b.host) : 0) || byName(a, b));
    case "health": return list.sort((a, b) => health(b) - health(a) || foldersFirst(a, b) || byName(a, b));
  }
  return list; // manual: as stored
}

export function lossColor(frac) {
  const stops = [[0, [74, 222, 128]], [0.05, [163, 230, 53]], [0.2, [250, 204, 21]], [0.5, [251, 146, 60]], [1, [248, 113, 113]]];
  if (frac <= 0) return "rgb(74,222,128)";
  for (let i = 1; i < stops.length; i++) {
    const [q1, c1] = stops[i - 1], [q2, c2] = stops[i];
    if (frac <= q2) { const t = (frac - q1) / (q2 - q1); return `rgb(${[0, 1, 2].map((k) => Math.round(c1[k] + (c2[k] - c1[k]) * t)).join(",")})`; }
  }
  return "rgb(248,113,113)";
}
const GREY = "var(--text-mute)";

export function findNode(nodes, id) {
  for (const n of nodes) {
    if (n.id === id) return n;
    if (n.children) { const f = findNode(n.children, id); if (f) return f; }
  }
  return null;
}
function hostsOf(node) {
  if (node.kind === "host") return [node];
  return (node.children || []).flatMap(hostsOf);
}

// hostMenu(opts) -> { el, setData, setStatus, select, selected, open }
// opts: me, onSelect(node|null), onAdd(parentId, kind), onEdit(node),
// onDelete(node), onMove(id, parentId, position)
export function hostMenu({ me, onSelect, onAdd, onEdit, onDelete, onMove }) {
  const uid = me.id;
  const prefs = me.prefs || {};
  const style = MENU_STYLES.some((s) => s.id === prefs.menu_style) ? prefs.menu_style : "tree";
  const LAST = `driftband-last-node:${uid}`, OPEN = `driftband-menu-open:${uid}`, SORT = `driftband-menu-sort:${uid}`;
  const session = {
    get(k, d) { try { const v = sessionStorage.getItem(k); return v ? JSON.parse(v) : d; } catch (e) { return d; } },
    set(k, v) { try { sessionStorage.setItem(k, JSON.stringify(v)); } catch (e) {} },
  };

  let tree = [], profiles = [], statusMap = {};
  let selectedId = null, dragId = null, filter = "";
  let sort = session.get(SORT, null);
  if (!MENU_SORTS.some((s) => s.id === sort)) sort = MENU_SORTS.some((s) => s.id === prefs.menu_sort) ? prefs.menu_sort : "manual";
  let open = null;       // Set of open folder ids; filled on the first data
  let dots = [];         // { node, el } to recolour when the status arrives

  const quota = h("span.badge.muted", { hidden: true, style: "margin-left:8px;font-weight:500" });
  const filterIn = h("input.menu-filter", { type: "search", placeholder: "Filter hosts", "aria-label": "Filter hosts", autocomplete: "off",
    oninput: () => { filter = filterIn.value.trim().toLowerCase(); draw(); } });
  const sortSel = h("select.menu-sort", { "aria-label": "Sort the menu", title: "Sort", onchange: () => { sort = sortSel.value; session.set(SORT, sort); draw(); } },
    ...MENU_SORTS.map((s) => h("option", { value: s.id }, s.label)));
  sortSel.value = sort;
  const collapseBtn = h("button.btn.sm.icon.ghost", { type: "button", title: "Collapse all", "aria-label": "Collapse all folders",
    onclick: () => { open.clear(); saveOpen(); draw(); } }, h("span.ico", { html: icons.collapse }));
  const hint = h("p.menu-hint", { hidden: true });
  const host = h("ul.tree", { role: "tree" });
  const el = h("div.tree-panel.card", { class: "menu-" + style },
    h("div.tree-head",
      h("h2", "Hosts", quota),
      h("button.btn.sm.primary", { onclick: () => onAdd(null, null) }, h("span.ico", { html: icons.plus }), "Add")),
    h("div.menu-tools", filterIn, sortSel, collapseBtn),
    hint,
    host);

  // ---- health ----
  const interval = (n) => { const p = profiles.find((x) => x.id === n.profile_id); return p ? p.interval_s : 60; };
  // loss fraction of a host's newest cycle; null without fresh data
  function lossOf(n) {
    const s = statusMap[n.id];
    if (!s || Date.now() / 1000 - s.ts > interval(n) * 3) return null;
    return s.sent ? s.loss / s.sent : 0;
  }
  // rank for "problems first": losing hosts (2 to 3), no fresh data (1), fine (0)
  function rank(n) {
    if (n.kind === "host") { const l = lossOf(n); return l == null ? 1 : l > 0 ? 2 + l : 0; }
    return hostsOf(n).reduce((m, x) => Math.max(m, rank(x)), 0);
  }
  function hostColor(n) { const l = lossOf(n); return l == null ? GREY : lossColor(l); }
  // a folder shows its worst host; grey while none of them has fresh data
  function folderHealth(n) {
    const hs = hostsOf(n);
    let worst = null, trouble = 0;
    for (const x of hs) { const l = lossOf(x); if (l == null) continue; if (l > 0) trouble++; if (worst == null || l > worst) worst = l; }
    return { color: worst == null ? GREY : lossColor(worst), trouble, total: hs.length };
  }
  function paint(d) {
    if (d.node.kind === "host") {
      const c = hostColor(d.node);
      d.el.style.background = c;
      d.el.style.boxShadow = c === GREY ? "none" : `0 0 5px 0 ${c}`;
      d.el.title = lossOf(d.node) == null ? "No fresh data" : lossOf(d.node) > 0 ? `Packet loss ${Math.round(lossOf(d.node) * 100)}%` : "No packet loss";
    } else {
      const f = folderHealth(d.node);
      d.el.style.background = f.color;
      d.el.style.boxShadow = f.color === GREY ? "none" : `0 0 5px 0 ${f.color}`;
      d.el.title = f.trouble ? `${f.trouble} of ${f.total} hosts losing packets` : f.total ? "Worst host of this folder" : "No hosts";
      if (d.count) {
        d.count.textContent = f.trouble ? `${f.trouble} / ${f.total}` : String(f.total);
        d.count.classList.toggle("bad", f.trouble > 0);
        d.count.title = f.trouble ? `${f.trouble} of ${f.total} hosts losing packets` : `${f.total} host${f.total === 1 ? "" : "s"}`;
      }
    }
  }

  // ---- state ----
  function saveOpen() { session.set(OPEN, [...open]); }
  function ancestors(id) {
    const out = [];
    let n = findNode(tree, id);
    while (n && n.parent_id != null) { out.push(n.parent_id); n = findNode(tree, n.parent_id); }
    return out;
  }
  // openBranch(id): the folders above a node; with self, a folder itself
  // too. The list is flat: there only the group a host sits in matters.
  function openBranch(id, self = true) {
    const n = findNode(tree, id);
    if (!n) return;
    const above = style !== "list" ? ancestors(id).reverse() : n.kind === "host" ? ancestors(id).slice(0, 1) : [];
    for (const a of above) openFolder(a, false);
    if (self && n.kind === "folder") openFolder(id, false);
    saveOpen();
  }
  // In the accordion, a folder that opens closes its neighbours.
  function openFolder(id, save = true) {
    if (style === "accordion") {
      const n = findNode(tree, id);
      const sibs = n && n.parent_id != null ? (findNode(tree, n.parent_id) || {}).children || [] : tree;
      const close = (x) => { open.delete(x.id); (x.children || []).forEach(close); };
      for (const s of sibs) if (s.id !== id && s.kind === "folder") close(s);
    }
    open.add(id);
    if (save) saveOpen();
  }
  function toggle(id) {
    if (open.has(id)) { open.delete(id); saveOpen(); } else openFolder(id);
  }
  function select(id, { notify = true } = {}) {
    const n = id == null ? null : findNode(tree, id);
    selectedId = n ? n.id : null;
    if (n) { saveJSON(LAST, n.id); openBranch(n.id, false); }
    draw();
    if (notify) onSelect(n);
  }

  // ---- drawing ----
  const sorted = (nodes) => sortNodes(nodes, sort, rank);
  const matches = (n) => !filter || [n.name, n.host, n.description].some((v) => v && v.toLowerCase().includes(filter));
  // with a filter: a host that matches, or a folder that does or holds one
  function visible(n) {
    if (!filter) return true;
    if (matches(n)) return true;
    return n.kind === "folder" && (n.children || []).some(visible);
  }
  const canDrag = () => style !== "list" && sort === "manual" && !filter;

  function draw() {
    clear(host);
    dots = [];
    const limit = me.limits ? me.limits.host_limit : 0;
    const n = tree.flatMap(hostsOf).length;
    quota.hidden = !limit;
    if (limit) { quota.textContent = `${n} / ${limit}`; quota.title = `Your organization can have up to ${limit} hosts`; quota.className = "badge " + (n >= limit ? "bad" : "muted"); }
    collapseBtn.hidden = !open || open.size === 0 || !!filter;
    hint.hidden = style === "list" || sort === "manual" || !tree.length;
    if (!hint.hidden) hint.textContent = "Drag and drop arranges the menu in \"My order\".";
    if (!tree.length) {
      host.append(h("li", h("div.tree-empty", "No hosts yet. Click Add to create a folder or host.")));
      return;
    }
    const shown = tree.filter(visible);
    if (!shown.length) {
      host.append(h("li", h("div.tree-empty", `No host matches "${filterIn.value.trim()}".`)));
      return;
    }
    if (style === "list") drawList(); else for (const x of sorted(shown)) host.append(nodeLi(x, 0));
    for (const d of dots) paint(d);
  }

  function iconBtn(svg, title, fn) {
    return h("button.btn.sm.icon.ghost", { type: "button", title, "aria-label": title, onclick: (e) => { e.stopPropagation(); fn(); } }, h("span.ico", { html: svg }));
  }
  function actionsFor(n, depth) {
    const isFolder = n.kind === "folder";
    const canNest = isFolder && depth < 2; // three levels at most
    return h("div.trow-actions",
      canNest ? iconBtn(icons.folder, "Add folder", () => onAdd(n.id, "folder")) : null,
      isFolder ? iconBtn(icons.host, "Add host", () => onAdd(n.id, "host")) : null,
      iconBtn(icons.edit, "Edit", () => onEdit(n)),
      // deleting takes the history along: for owners and admins
      me.role === "owner" || me.role === "admin" ? iconBtn(icons.trash, "Delete", () => onDelete(n)) : null);
  }
  // one row of the menu; label is what stands for the name (the list
  // layout shows a folder's whole path)
  function rowFor(n, depth, label) {
    const isFolder = n.kind === "folder";
    const isOpen = isFolder && (open.has(n.id) || !!filter);
    const dot = h("span.hdot");
    const count = isFolder ? h("span.tcount") : null;
    dots.push({ node: n, el: dot, count });
    // A click selects. A closed folder opens with it; a second click on
    // the selected folder closes it again.
    const activate = () => {
      if (isFolder && !filter && (selectedId === n.id || !open.has(n.id))) toggle(n.id);
      select(n.id);
    };
    const row = h("div.tree-row" + (n.id === selectedId ? ".selected" : "") + (isFolder ? ".is-folder" : ".is-host"), {
      role: "treeitem", tabindex: "0", "data-id": String(n.id), draggable: canDrag(),
      "aria-expanded": isFolder ? String(isOpen) : null, "aria-selected": String(n.id === selectedId),
      title: isFolder ? (label || n.name) : n.host + (n.description ? " - " + n.description : ""),
      onclick: activate,
      onkeydown: (e) => { if (e.target === row && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); activate(); } },
    },
      isFolder
        ? h("span.tchev.ico", { html: icons.chevron, class: isOpen ? "open" : "", title: isOpen ? "Collapse" : "Expand",
            onclick: (e) => { e.stopPropagation(); if (!filter) { toggle(n.id); draw(); } } })
        : h("span.tchev"),
      isFolder ? h("span.ticon", { html: icons.folder }) : null,
      dot,
      h("span.tname", label || n.name),
      !isFolder && style === "list" ? h("span.thost", n.host) : null,
      count,
      actionsFor(n, depth));
    if (canDrag()) dragAndDrop(row, n);
    return row;
  }
  function nodeLi(n, depth) {
    const li = h("li.tnode", { role: "none" }, rowFor(n, depth));
    const kids = n.kind === "folder" ? (n.children || []).filter(visible) : [];
    if (kids.length && (open.has(n.id) || filter)) li.append(h("ul.tree-children", { role: "group" }, ...sorted(kids).map((c) => nodeLi(c, depth + 1))));
    return li;
  }
  // The list layout: hosts of the top level first, then one group per
  // folder, named by its path, holding the hosts directly inside it.
  function drawList() {
    const top = tree.filter((x) => x.kind === "host" && visible(x));
    for (const x of sorted(top)) host.append(h("li.tnode", { role: "none" }, rowFor(x, 0)));
    const walk = (nodes, path, depth) => {
      for (const f of sorted(nodes.filter((x) => x.kind === "folder" && visible(x)))) {
        const here = [...path, f.name];
        const hosts = (f.children || []).filter((x) => x.kind === "host" && visible(x));
        // while filtering, a group shows when it has a match of its own
        if (!filter || hosts.length || matches(f)) {
          const li = h("li.tnode.menu-group", { role: "none" }, rowFor(f, depth, here.join(" / ")));
          if (hosts.length && (open.has(f.id) || filter)) li.append(h("ul.tree-children", { role: "group" }, ...sorted(hosts).map((x) => h("li.tnode", { role: "none" }, rowFor(x, depth + 1)))));
          host.append(li);
        }
        walk(f.children || [], here, depth + 1);
      }
    };
    walk(tree, [], 0);
  }

  // ---- drag and drop (in "My order" only) ----
  function dropMode(e, row, isFolder) {
    const r = row.getBoundingClientRect();
    const frac = (e.clientY - r.top) / r.height;
    if (isFolder) { if (frac < 0.30) return "before"; if (frac > 0.70) return "after"; return "into"; }
    return frac < 0.5 ? "before" : "after";
  }
  const clearMark = (row) => row.classList.remove("drop-into", "drop-before", "drop-after");
  const clearMarks = () => host.querySelectorAll(".tree-row").forEach(clearMark);
  function dragAndDrop(row, n) {
    const isFolder = n.kind === "folder";
    row.addEventListener("dragstart", (e) => { dragId = n.id; e.dataTransfer.effectAllowed = "move"; try { e.dataTransfer.setData("text/plain", String(n.id)); } catch (_) {} row.classList.add("dragging"); });
    row.addEventListener("dragend", () => { dragId = null; row.classList.remove("dragging"); clearMarks(); });
    row.addEventListener("dragover", (e) => {
      if (dragId == null || dragId === n.id) return;
      e.preventDefault(); e.dataTransfer.dropEffect = "move";
      clearMarks();
      const mode = dropMode(e, row, isFolder);
      row.classList.add(mode === "into" ? "drop-into" : mode === "before" ? "drop-before" : "drop-after");
    });
    row.addEventListener("dragleave", (e) => { if (!row.contains(e.relatedTarget)) clearMark(row); });
    row.addEventListener("drop", (e) => {
      if (dragId == null || dragId === n.id) return;
      e.preventDefault();
      const mode = dropMode(e, row, isFolder);
      const moved = dragId; dragId = null; clearMarks();
      let parentId, position;
      if (mode === "into") {
        parentId = n.id;
        position = (n.children || []).filter((c) => c.id !== moved).length;
      } else {
        parentId = n.parent_id != null ? n.parent_id : null;
        const parent = parentId == null ? null : findNode(tree, parentId);
        const sibs = (parentId == null ? tree : (parent ? parent.children || [] : [])).filter((c) => c.id !== moved);
        let idx = sibs.findIndex((c) => c.id === n.id);
        if (idx < 0) idx = sibs.length;
        position = mode === "after" ? idx + 1 : idx;
      }
      if (parentId != null) openFolder(parentId);
      onMove(moved, parentId, position);
    });
  }

  return {
    el,
    // setData(tree, profiles): new data from the server. The first call
    // restores where the user was: the open folders of this session, or
    // the branch of the node visited last.
    setData(t, p) {
      tree = t; profiles = p;
      const first = open == null;
      if (first) {
        const kept = session.get(OPEN, null);
        open = new Set(Array.isArray(kept) ? kept : []);
        const last = loadJSON(LAST, null);
        if (findNode(tree, last)) {
          selectedId = last;
          if (!Array.isArray(kept)) openBranch(last);
        }
      }
      for (const id of [...open]) { const n = findNode(tree, id); if (!n || n.kind !== "folder") open.delete(id); }
      if (selectedId != null && !findNode(tree, selectedId)) selectedId = null;
      draw();
      return first;
    },
    setStatus(map) {
      statusMap = map;
      // "Problems first" follows the health, so the order may have changed.
      if (sort === "health") { draw(); return; }
      for (const d of dots) paint(d);
    },
    select,
    selected: () => (selectedId == null ? null : findNode(tree, selectedId)),
    // open(id): show a folder's content, for example after adding to it
    open(id) { if (id != null && findNode(tree, id)) { openBranch(id); draw(); } },
  };
}
