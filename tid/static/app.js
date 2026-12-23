// No framework and no build step. Everything shown comes from GET /api/state.
// Text is only ever set through textContent: process names and notes are untrusted.

const $ = (id) => document.getElementById(id);
const POLL_MS = 5000;
const WORLD = [-144, -84, 288, 142];

const BAYS = [
  ["decide", "Needs a decision", "Nothing is waiting for you."],
  ["working", "In hand", "Endpoints you investigate or confirm as hostile stay here."],
  ["quiet", "Everything else", "No other public endpoints in the last 24 hours."],
];
const VERDICTS = { hostile: "Hostile", suspect: "Suspect", clear: "Clear", unchecked: "Unchecked" };
const DECISIONS = { investigate: "Investigate", hostile: "Confirm hostile", expected: "Mark expected" };
const DECIDED = { investigate: "Under investigation", hostile: "Confirmed hostile", expected: "Marked expected" };
const PORTS = {
  20: "FTP", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 123: "NTP",
  143: "IMAP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "SMTP", 636: "LDAPS", 853: "DNS over TLS",
  993: "IMAPS", 995: "POP3S", 1194: "OpenVPN", 1433: "SQL Server", 3306: "MySQL", 3389: "RDP", 5222: "XMPP",
  5228: "Google push", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 6667: "IRC", 51820: "WireGuard",
};

let state = null;
let selected = null;
let zoomed = false;
let offline = false;
let problem = "";
const drafts = new Map(); // ip -> note being typed
const drawn = {};         // part -> signature of what is on screen

// Helpers

function h(tag, props = {}, ...children) {
  const svg = ["svg", "path", "circle", "line", "title", "g"].includes(tag);
  const node = svg ? document.createElementNS("http://www.w3.org/2000/svg", tag) : document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === null || value === undefined || value === false) continue;
    if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value === true ? "" : value);
  }
  node.append(...children.flat().filter((c) => c !== null && c !== undefined && c !== false));
  return node;
}

const plural = (n, word) => `${n.toLocaleString("en")} ${word}${n === 1 ? "" : "s"}`;
const unique = (list) => [...new Set(list)];

function age(seconds) {
  const s = Math.max(0, seconds);
  if (s < 60) return `${Math.floor(s)} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min`;
  if (s < 172800) return `${Math.floor(s / 3600)} h`;
  return `${Math.floor(s / 86400)} d`;
}
const ago = (time) => `${age(state.now - time)} ago`;
const exact = (time) => new Date(time * 1000).toLocaleString();

// Coarse enough that a redraw happens once a minute, not on every poll.
const minute = () => Math.floor(state.now / 60);

function changed(part, value) {
  const signature = JSON.stringify(value);
  if (drawn[part] === signature) return false;
  drawn[part] = signature;
  return true;
}

async function api(path, data) {
  const options = data === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json", "X-TID": "1" }, body: JSON.stringify(data),
  };
  const response = await fetch(path, options);
  const result = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(result.error || `The request failed with HTTP ${response.status}.`);
  return result;
}

async function act(button, work) {
  button.disabled = true;
  problem = "";
  try { await work(); } catch (error) { problem = error.message; }
  button.disabled = false;
  render();
}

function copyButton(text) {
  const button = h("button", { type: "button" }, "Copy");
  button.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(text); button.textContent = "Copied"; }
    catch { button.textContent = "Select and copy"; }
    setTimeout(() => { button.textContent = "Copy"; }, 1600);
  });
  return button;
}

// Describing an endpoint

const processes = (row) => {
  const names = unique(row.flows.map((f) => f.process).filter(Boolean));
  return names.length ? names : ["Unknown process"];
};
const users = (row) => unique(row.flows.map((f) => f.user).filter(Boolean));
const place = (row) => [row.city, row.country].filter(Boolean).join(", ");
const portName = (f) => (PORTS[f.port] ? `${f.port} ${PORTS[f.port]}` : `${f.proto} ${f.port}`);
const loadedLists = () => state.sources.feeds.filter((f) => f.state !== "missing").length;

function ports(row) {
  const text = (way) => unique(row.flows.filter((f) => f.direction === way).map(portName)).join(", ");
  const out = text("out"), into = text("in");
  return [out && `to ${out}`, into && `inbound to ${into}`].filter(Boolean).join("; ");
}

function finding(row) {
  if (row.reasons.length) return row.reasons.map((r) => r.text).join(". ");
  if (row.rhythms?.length) return row.rhythms.map((r) => r.text).join(". ");
  if (row.verdict === "unchecked") return "No source has been loaded";
  const [ready, all] = [loadedLists(), state.sources.feeds.length];
  return ready === all ? `Not on any of ${all} lists` : `Not on the ${ready} of ${all} lists loaded`;
}

// Board

function strip(row) {
  return h("button", {
    type: "button", class: `strip${row.live ? "" : " closed"}`, "data-ip": row.ip,
    "aria-current": row.ip === selected ? "true" : null, onclick: () => select(row.ip, true),
  },
    h("span", { class: `verdict ${row.verdict}` }, VERDICTS[row.verdict]),
    h("span", {}, h("b", {}, processes(row).join(", ")), h("small", {}, users(row).join(", ") || "Owner not visible")),
    h("span", { class: "remote" }, h("b", { class: "address" }, row.ip), h("small", {}, ports(row))),
    h("span", { class: "org" }, h("b", {}, row.org || "Unknown network"), h("small", {}, place(row) || "No location")),
    h("span", { class: "why-box" }, h("span", { class: "why" }, row.decision && row.bay !== "decide"
      ? DECIDED[row.decision.state] + (row.decision.note ? `: ${row.decision.note}` : "") : finding(row))),
    h("span", { class: "age", title: `First seen ${exact(row.first_seen)}` },
      h("b", {}, row.live ? "Open" : "Closed"), h("small", {}, row.live ? `first ${ago(row.first_seen)}` : `last ${ago(row.last_seen)}`)),
  );
}

function visible() {
  const words = $("filter").value.toLowerCase().split(/\s+/).filter(Boolean);
  return state.endpoints.filter((row) => {
    if ($("live-only").checked && !row.live) return false;
    const text = [row.ip, row.org, row.city, row.country, row.asn && `as${row.asn}`, VERDICTS[row.verdict],
      row.rhythms.length && "regular", ...row.flows.flatMap((f) => [f.process, f.exe, f.user, portName(f)])].join(" ").toLowerCase();
    return words.every((word) => text.includes(word));
  });
}

function renderBoard() {
  const rows = visible(), filtered = rows.length < state.endpoints.length;
  if (!changed("board", [rows, selected, filtered, minute(), loadedLists()])) return;
  const focused = document.activeElement?.dataset?.ip;
  $("bays").replaceChildren(...BAYS.map(([id, title, empty]) => {
    const inBay = rows.filter((row) => row.bay === id);
    return h("section", { class: "bay" },
      h("header", {}, h("h2", {}, title), h("span", {}, String(inBay.length))),
      h("div", { class: "rack" }, inBay.length ? inBay.map(strip)
        : h("p", {}, filtered ? "Nothing here matches the filter." : empty)));
  }));
  if (focused) document.querySelector(`.strip[data-ip="${CSS.escape(focused)}"]`)?.focus({ preventScroll: true });
}

function select(ip, open) {
  selected = ip;
  if (open) document.querySelector(".side").classList.add("open");
  render();
  if (open && matchMedia("(max-width: 960px)").matches) $("detail").focus();
}

function closeDetail() {
  document.querySelector(".side").classList.remove("open");
  document.querySelector(`.strip[data-ip="${CSS.escape(selected ?? "")}"]`)?.focus();
}

// Map

function drawWorld(path) {
  $("map").replaceChildren(h("path", { class: "land", d: path }), h("g", { id: "marks" }));
}

function renderMap() {
  const placed = visible().filter((row) => row.lat !== null && row.lon !== null).reverse();
  const current = placed.find((row) => row.ip === selected);
  if (!$("marks") || !changed("map", [placed.map((r) => [r.ip, r.lat, r.lon, r.verdict]), selected, zoomed,
    state.sources.geo.state, state.endpoints.length])) return;
  const xy = (row) => [row.lon * 0.8, -row.lat];
  const zoom = zoomed && current ? 5 : 1;
  const [w, tall] = [WORLD[2] / zoom, WORLD[3] / zoom];
  const box = zoom === 1 ? WORLD : [xy(current)[0] - w / 2, xy(current)[1] - tall / 2, w, tall];
  $("map").setAttribute("viewBox", box.join(" "));
  const marks = [];
  if (current) {
    const [x, y] = xy(current);
    marks.push(h("line", { class: "cross", x1: -200, x2: 200, y1: y, y2: y }),
      h("line", { class: "cross", x1: x, x2: x, y1: -120, y2: 120 }));
  }
  for (const row of [...placed.filter((r) => r !== current), ...(current ? [current] : [])]) {
    const [cx, cy] = xy(row);
    marks.push(h("circle", { class: `dot ${row.verdict}`, cx, cy, r: (row === current ? 4.2 : 3) / zoom,
      onclick: () => select(row.ip, true) }, h("title", {}, `${row.ip}, ${place(row) || row.org}`)));
  }
  $("marks").replaceChildren(...marks);
  const lost = visible().length - placed.length;
  $("map-note").textContent = state.sources.geo.state !== "ready" ? "Location data is not downloaded. See Sources."
    : current ? `${place(current)}, approximate` : lost ? `${plural(lost, "endpoint")} without a location` : "Locations are approximate";
  $("zoom").hidden = !current;
  $("zoom").textContent = zoomed ? "Show the world" : "Zoom in";
}

// Selected endpoint

function decisionSection(row) {
  const note = h("textarea", { id: "note", rows: 2, maxlength: 2000 });
  note.value = drafts.get(row.ip) ?? row.decision?.note ?? "";
  note.addEventListener("input", () => drafts.set(row.ip, note.value));
  const send = (choice) => (event) => act(event.currentTarget, async () => {
    state = await api(`/api/endpoints/${encodeURIComponent(row.ip)}/decision`, { state: choice, note: note.value });
    drafts.delete(row.ip);
  });
  return h("section", {}, h("h3", {}, "Decision"),
    row.decision && h("p", {}, row.bay === "decide"
      ? `You marked this expected ${ago(row.decision.decided)}, but the evidence has become worse since.`
      : `${DECIDED[row.decision.state]} ${ago(row.decision.decided)}.`),
    h("div", { class: "choices" }, Object.entries(DECISIONS).map(([id, label]) =>
      h("button", { type: "button", "aria-pressed": String(row.decision?.state === id), onclick: send(id) }, label))),
    h("label", { for: "note" }, "Note, saved with the decision"), note,
    row.decision && h("button", { type: "button", class: "plain", onclick: send(null) }, "Clear decision and note"));
}

function rhythmEntry(r) {
  const start = r.times[0], span = Math.max(1, r.times.at(-1) - start);
  const ticks = h("svg", { class: "ticks", viewBox: "0 0 380 26", preserveAspectRatio: "none", role: "img",
    "aria-label": `${r.times.length} contacts from ${exact(start)} to ${exact(r.times.at(-1))}` },
  r.times.map((t) => h("line", { x1: 2 + (t - start) / span * 376, x2: 2 + (t - start) / span * 376, y1: 3, y2: 23 })));
  return h("div", { class: "rhythm" },
    h("p", {}, `${r.text} on port ${r.port}, usually within ${Math.max(1, Math.round(r.spread * 100))}% of that.`),
    ticks, h("p", { class: "ends quiet" }, h("span", {}, ago(start)), h("span", {}, ago(r.times.at(-1)))),
    h("p", { class: "quiet" }, r.flagged
      ? "Malware reports to its server like this. So do monitoring scripts and self-installed tools."
      : "Not flagged, because the program is signed or from a system package. Mail, chat and update checks look the same."));
}

const ORIGINS = {
  signed: (by) => `Signed by ${by || "an unnamed publisher"}`,
  adhoc: () => "Signed without an identity, so the publisher is unknown",
  packaged: (by) => `Installed by the system package ${by}`,
  unsigned: () => "Not signed",
  unpackaged: () => "Not installed by a system package",
  invalid: () => "Changed after it was signed",
  unknown: () => "Origin could not be checked",
};

function processEntry(flows, row) {
  const { process, exe } = flows[0];
  const file = row.executables[exe];
  const running = row.sockets.filter((s) => s.exe === exe && s.process === process && s.pid);
  const byPid = [...new Map(running.map((s) => [s.pid, s])).values()];
  return h("div", { class: "process" },
    h("b", {}, process || "Unknown process"),
    exe && h("p", { class: "mono" }, exe),
    file ? h("p", {}, ORIGINS[file.origin.state](file.origin.by))
      : exe && h("p", { class: "quiet" }, "The file has not been inspected"),
    byPid.map((s) => h("div", { class: "instance" },
      h("p", {}, `PID ${s.pid}${s.started ? `, started ${ago(s.started)}` : ""}`
        + (s.parents.length ? ` by ${s.parents.join(", from ")}` : "")),
      s.deleted && h("p", {}, "Its file was replaced or deleted since. This is usual after an update."),
      s.command && h("code", {}, s.command))),
    file?.sha256 && h("div", { class: "hash" },
      h("p", {}, "SHA-256 ", h("a", { href: `https://www.virustotal.com/gui/file/${file.sha256}`,
        target: "_blank", rel: "noopener noreferrer" }, "Look up on VirusTotal")),
      h("div", { class: "command" }, h("code", {}, file.sha256), copyButton(file.sha256))),
    flows.map(flowEntry));
}

function flowEntry(flow) {
  return h("div", { class: "flow" },
    h("span", {}, `${flow.direction === "in" ? "Accepts connections on" : "Connects to"} port ${flow.port}/${flow.proto}`
      + (flow.user ? ` as ${flow.user}` : "")),
    h("span", { class: "quiet" }, `First seen ${exact(flow.first_seen)}, last seen ${ago(flow.last_seen)}, in ${plural(flow.scans, "scan")}`));
}

function renderDetail() {
  const row = state.endpoints.find((r) => r.ip === selected);
  const { last_seen, sockets, flows, ...stable } = row ?? {};
  const key = row && [stable, flows.map((f) => [f.process, f.exe, f.user, f.port, f.direction]),
    unique(sockets.map((s) => `${s.pid} ${s.deleted}`)), minute(), loadedLists()];
  if (!changed("detail", key ?? null)) return;
  const typing = document.activeElement?.id === "note" ? document.activeElement.selectionStart : null;
  if (!row) {
    $("detail").replaceChildren(h("p", {}, state.endpoints.length
      ? "Select a strip to see its evidence, the process behind it and what you can do."
      : "When this machine connects to a public address, it appears on the board."));
    return;
  }
  const ip = encodeURIComponent(row.ip);
  const links = [["VirusTotal", `https://www.virustotal.com/gui/ip-address/${ip}`],
    ["AbuseIPDB", `https://www.abuseipdb.com/check/${ip}`], ["Shodan", `https://www.shodan.io/host/${ip}`],
    ["GreyNoise", `https://viz.greynoise.io/ip/${ip}`]];
  $("detail").replaceChildren(...[
    h("button", { type: "button", class: "back", onclick: closeDetail }, "Back to the board"),
    h("div", { class: "head" }, h("h2", {}, row.ip), copyButton(row.ip)),
    h("p", { class: "where" }, [row.org || "Unknown network", row.asn && `AS${row.asn}`, place(row)].filter(Boolean).join(", ")),
    h("p", {}, h("span", { class: `tag verdict ${row.verdict}` }, VERDICTS[row.verdict])),
    h("section", {}, h("h3", {}, "Evidence"),
      row.reasons.length
        ? h("ul", { class: "reasons" }, row.reasons.map((r) => h("li", {}, h("b", {}, r.source), h("br"), r.text)))
        : h("p", {}, `${finding(row)}. ${row.verdict === "clear" ? "That is not proof of safety." : "Update them under Sources."}`),
      row.reputation && h("p", { class: "quiet" }, `AbuseIPDB answer is ${age(state.now - row.reputation.checked)} old`
        + (row.reputation.allowlisted ? "; the address is on its allowlist." : "."))),
    decisionSection(row),
    row.rhythms.length > 0 && h("section", {}, h("h3", {}, "Regular contact"), row.rhythms.map(rhythmEntry)),
    h("section", {}, h("h3", {}, "Process"), [...Map.groupBy(flows, (f) => JSON.stringify([f.process, f.exe])).values()]
      .map((group) => processEntry(group, row))),
    h("section", {}, h("h3", {}, "Block this address"),
      h("p", {}, "Run this yourself in a terminal. It lasts until the firewall or routes are reset."),
      h("div", { class: "command" }, h("code", {}, row.block), copyButton(row.block))),
    h("section", {}, h("h3", {}, "Look further"), h("p", {}, "These sites will see the address."),
      h("p", { class: "links" }, links.map(([name, href]) => h("a", { href, target: "_blank", rel: "noopener noreferrer" }, name)))),
  ].filter(Boolean));
  if (typing !== null) { $("note").focus({ preventScroll: true }); $("note").setSelectionRange(typing, typing); }
}

// Sources

const STATES = { ready: "Up to date", stale: "Older than 3 days", missing: "Not downloaded", off: "No key set", error: "Not working" };

function renderSources() {
  const { feeds, geo, abuse, updating } = state.sources;
  if (!changed("sources", [state.sources, minute()])) return;
  const update = (what) => (event) => act(event.currentTarget, async () => { state = await api(`/api/update/${what}`, {}); });
  const status = (s) => [STATES[s.state], s.error && h("small", { class: "problem" }, s.error)];
  const button = (what, label) => h("button", { type: "button", disabled: updating.includes(what) || state.demo, onclick: update(what) },
    updating.includes(what) ? "Downloading" : label);
  $("sources").replaceChildren(
    h("h3", {}, "Blocklists"), h("p", {}, "Refreshed every 12 hours while the dashboard runs."),
    h("div", { class: "scroll" }, h("table", {},
      h("thead", {}, h("tr", {}, ["List", "Entries", "Downloaded", "State"].map((t) => h("th", { scope: "col" }, t)))),
      h("tbody", {}, feeds.map((f) => h("tr", {},
        h("td", {}, h("a", { href: f.homepage, target: "_blank", rel: "noopener noreferrer" }, f.name), h("small", {}, f.about)),
        h("td", { class: "number" }, f.entries.toLocaleString("en")),
        h("td", {}, f.updated ? ago(f.updated) : "Never"), h("td", {}, status(f))))))),
    button("feeds", "Update blocklists"),
    h("div", { class: "scroll" }, h("table", {},
      h("thead", {}, h("tr", {}, ["Other source", "Used for", "State"].map((t) => h("th", { scope: "col" }, t)))),
      h("tbody", {},
        h("tr", {}, h("td", {}, "Location and network data", h("small", {}, "DB-IP City Lite, CC BY 4.0, and RouteViews")),
          h("td", {}, "City, country and network owner. Matched on this machine."), h("td", {}, status(geo))),
        h("tr", {}, h("td", {}, "AbuseIPDB"), h("td", {}, "Abuse reports. Set ABUSEIPDB_API_KEY in the .env file and restart."),
          h("td", {}, status(abuse)))))),
    button("geo", "Download location data (76 MB)"));
}

// Checking pasted text

async function check(event) {
  event.preventDefault();
  await act(event.submitter ?? event.target.querySelector("button"), async () => {
    const { results, ignored, truncated } = await api("/api/check", { text: $("check-text").value });
    const flagged = results.filter((r) => r.reasons.some((x) => ["suspect", "hostile"].includes(x.level))).length;
    $("check-results").replaceChildren(...[
      h("h3", {}, results.length ? `${results.length} ${results.length === 1 ? "address" : "addresses"} checked, ${flagged} flagged` : "No public addresses found"),
      ignored > 0 && h("p", {}, `${ignored} private or reserved left out.`),
      truncated > 0 && h("p", {}, `${truncated} more were not checked. Paste a smaller excerpt.`),
      results.length > 0 && h("div", { class: "scroll" }, h("table", {},
        h("thead", {}, h("tr", {}, ["Verdict", "Address", "Network", "Evidence", "Seen on this host"].map((t) => h("th", { scope: "col" }, t)))),
        h("tbody", {}, results.map((r) => h("tr", {},
          h("td", { class: `verdict ${r.verdict}` }, VERDICTS[r.verdict]), h("td", {}, r.ip),
          h("td", {}, r.org || "Unknown network", h("small", {}, place(r))), h("td", {}, finding(r)),
          h("td", {}, r.seen ? "Yes" : "No")))))),
    ].filter(Boolean));
  });
}

// Page

function renderStatus() {
  const { scan, host } = state;
  $("status").textContent = offline ? "Disconnected"
    : scan.at ? `${plural(scan.connections, "connection")} on ${host}, scanned ${ago(scan.at)}` : `Scanning ${host}`;
  const missing = state.sources.feeds.length - loadedLists();
  const notices = [
    offline && ["bad", "The dashboard has stopped, so this page is out of date. Start it again with: tid serve"],
    problem && ["bad", problem],
    scan.error && ["bad", scan.error],
    state.demo && ["", "Demo. The hosts, addresses and organisations are invented."],
    missing > 0 && ["", state.sources.updating.includes("feeds") ? "Downloading blocklists."
      : `${missing} of ${state.sources.feeds.length} blocklists are not loaded, so “Clear” means less than it should. See Sources.`],
    scan.limitation && ["", scan.limitation],
  ].filter(Boolean);
  if (changed("notices", notices)) $("notices").replaceChildren(...notices.map(([kind, text]) => h("p", { class: kind || null }, text)));
}

function render() {
  if (!state) return;
  renderStatus(); renderBoard(); renderMap(); renderDetail(); renderSources();
}

function route() {
  const view = ["board", "check", "sources"].find((v) => `#${v}` === location.hash) ?? "board";
  for (const id of ["board", "check", "sources"]) $(`view-${id}`).hidden = id !== view;
  for (const link of document.querySelectorAll("nav a")) {
    if (link.hash === `#${view}`) link.setAttribute("aria-current", "page"); else link.removeAttribute("aria-current");
  }
}

async function poll() {
  try {
    if (!document.hidden) { state = await api("/api/state"); offline = false; }
  } catch { offline = true; }
  if (state) render(); else if (offline) $("status").textContent = "Cannot reach the dashboard. Start it with: tid serve";
  setTimeout(poll, state?.scan.at ? POLL_MS : 1000);
}

$("scan").addEventListener("click", (e) => act(e.currentTarget, async () => { state = await api("/api/scan", {}); }));
$("filter").addEventListener("input", render);
$("live-only").addEventListener("change", render);
$("zoom").addEventListener("click", () => { zoomed = !zoomed; render(); });
$("check-form").addEventListener("submit", check);
$("bays").addEventListener("keydown", (event) => {
  const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
  if (!step || !event.target.dataset.ip) return;
  event.preventDefault();
  const strips = [...document.querySelectorAll(".strip")];
  const next = strips[strips.indexOf(event.target) + step];
  if (next) { next.focus(); select(next.dataset.ip, false); }
});
document.addEventListener("click", (event) => {
  const menu = document.querySelector(".menu");
  if (menu.open && (!menu.contains(event.target) || event.target.closest(".menu a"))) menu.open = false;
});
document.addEventListener("keydown", (event) => {
  if (event.key !== "Escape") return;
  document.querySelector(".menu").open = false;
  if (document.querySelector(".side").classList.contains("open")) closeDetail();
});
window.addEventListener("hashchange", route);
document.addEventListener("visibilitychange", async () => {
  if (!document.hidden && state) { try { state = await api("/api/state"); offline = false; } catch { offline = true; } render(); }
});

route();
fetch("/static/world.json").then((r) => r.json()).then(({ path }) => { drawWorld(path); render(); }).catch(() => {
  $("map-note").textContent = "The map could not be loaded.";
});
poll();
