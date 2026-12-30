// Report of a host. A period is chosen in a dialog on the dashboard; the
// report then opens as a page of its own (#/report?host=..&from=..&to=..)
// with the way back above it. The server builds the report as markup
// (backend/report.go, report.html.tmpl): every stored text in it is escaped
// there, and it holds no script and no style attribute, so it is shown as
// it comes. The same report can be saved as a file that stands on its own.
import { api } from "../api.js";
import { h, clear, modal, toast, icons } from "../ui.js";

const DAY = 86400;
const pad = (n) => String(n).padStart(2, "0");
function toLocalInput(unix) { const d = new Date(unix * 1000); return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`; }
function fromLocalInput(v) { if (!v) return null; const t = new Date(v).getTime(); return isNaN(t) ? null : Math.floor(t / 1000); }
const zone = () => Intl.DateTimeFormat().resolvedOptions().timeZone || "";

// Periods offered with one click: [label, (now) => [from, to]] in unix seconds.
const PRESETS = [
  ["Last 24 hours", (now) => [now - DAY, now]],
  ["Last 7 days", (now) => [now - 7 * DAY, now]],
  ["Last 30 days", (now) => [now - 30 * DAY, now]],
  ["Previous month", () => {
    const d = new Date();
    return [new Date(d.getFullYear(), d.getMonth() - 1, 1).getTime() / 1000, new Date(d.getFullYear(), d.getMonth(), 1).getTime() / 1000];
  }],
];

// The report the dialog has just built, kept for the page that shows it
// so that it is not built a second time: { key, data }.
let fresh = null;
const keyOf = (host, from, to) => `${host}:${from}:${to}`;

// openReport(host, range, navigate): host is { id, name }; range, when
// given, is the { from, to } the dialog starts with (what the charts show).
export function openReport(host, range, navigate) {
  const now = Math.floor(Date.now() / 1000);
  // The fields show minutes. A period that was not typed (the one the
  // dialog opens with, a preset) is kept to the second, so "until now"
  // includes the measurement that has just arrived.
  let exact = range ? { from: range.from, to: range.to } : { from: now - 7 * DAY, to: now };
  const typed = () => { exact = null; };
  const fromIn = h("input", { type: "datetime-local", value: toLocalInput(exact.from), oninput: typed });
  const toIn = h("input", { type: "datetime-local", value: toLocalInput(exact.to), oninput: typed });
  const err = h("p.error-text");
  const presets = h("div.seg.report-presets", ...PRESETS.map(([label, pick]) => h("button", { type: "button", onclick: () => {
    const [from, to] = pick(Math.floor(Date.now() / 1000));
    exact = { from, to };
    fromIn.value = toLocalInput(from); toIn.value = toLocalInput(to); err.textContent = "";
  } }, label)));
  const go = h("button.btn.primary", { onclick: create }, "Create report");
  const m = modal(`Report for ${host.name}`,
    "What happened to this host in the period you choose: availability, packet loss and round-trip times, how long each kind of problem lasted, every incident with its start and end, a chart and a breakdown by hour, day or week.",
    [presets,
      h("div.report-range",
        h("label.field", h("span.lbl", "From"), fromIn),
        h("label.field", h("span.lbl", "To"), toIn)),
      err],
    [h("button.btn.ghost", { onclick: () => m.close() }, "Cancel"), go]);
  m.back.querySelector(".modal").classList.add("report-dialog");

  async function create() {
    const from = exact ? exact.from : fromLocalInput(fromIn.value), to = exact ? exact.to : fromLocalInput(toIn.value);
    if (from == null || to == null || from >= to) { err.textContent = "Pick a valid From / To range"; return; }
    err.textContent = "";
    go.disabled = true; go.textContent = "Creating...";
    try {
      const data = await api.hostReport(host.id, { from, to, tz: zone() });
      fresh = { key: keyOf(host.id, from, to), data };
      m.close();
      navigate(`/report?host=${host.id}&from=${from}&to=${to}`);
    } catch (e) {
      err.textContent = e.message;
      go.disabled = false; go.textContent = "Create report";
    }
  }
}

// save hands a file to the browser's downloads.
function save(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = h("a", { href: url, download: filename, hidden: true });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}

// renderReport shows the report named by the address. Opened from the
// dialog it is already there; opened from a link or reloaded, it is built
// again once the reader asks for it.
export async function renderReport(mount, { params, navigate }) {
  clear(mount);
  const host = Number(params.get("host")), from = Number(params.get("from")), to = Number(params.get("to"));
  const print = h("button.btn.ghost", { disabled: true, onclick: () => window.print() }, "Print");
  const file = h("button.btn.ghost", { disabled: true, title: "The same report as one HTML file that opens on its own", onclick: saveFile }, "Save as file");
  const page = h("div.report-page", h("p.muted", "Creating the report..."));
  mount.append(
    h("div.report-bar",
      h("button.btn.report-back", { onclick: () => navigate("/dashboard") }, h("span.ico", { html: icons.back }), "Back to dashboard"),
      h("div.tb-spacer"), print, file),
    page);

  async function saveFile() {
    file.disabled = true;
    try {
      const { blob, filename } = await api.hostReportFile(host, { from, to, tz: zone(), file: true });
      save(blob, filename);
      toast("Report saved: " + filename, "ok");
    } catch (e) { toast(e.message, "err"); }
    file.disabled = false;
  }

  let data = null;
  // The report created last stays at hand while the page is open, so that
  // going back to it does not ask again.
  if (fresh && fresh.key === keyOf(host, from, to)) data = fresh.data;
  if (!data) {
    if (!host || !from || !to || from >= to) { clear(page).append(h("p.error-text", "This address does not name a report.")); return; }
    // Opened from a link or reloaded: the report is built when asked for,
    // not by the address alone. Building one costs something and is noted
    // in the audit log under the name of whoever is signed in.
    await new Promise((resolve) => {
      clear(page).append(
        h("p.muted", "This address names a report. It is created when you ask for it."),
        h("button.btn.primary", { id: "report-create", onclick: resolve }, "Create report"));
    });
    if (!page.isConnected) return;
    clear(page).append(h("p.muted", "Creating the report..."));
    try { data = await api.hostReport(host, { from, to, tz: zone() }); }
    catch (e) { if (page.isConnected) clear(page).append(h("p.error-text", e.message)); return; }
    fresh = { key: keyOf(host, from, to), data };
  }
  if (!page.isConnected) return; // the user has moved on
  clear(page).append(h("div.report", { html: data.html }));
  print.disabled = file.disabled = false;
}
