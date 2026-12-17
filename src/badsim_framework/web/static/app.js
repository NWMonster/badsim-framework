"use strict";

// The web front end of the bridge: the TUI's panels in a plain DOM, no libraries.
// The server keeps the state (badsim_framework/web/state.py); everything arrives on one event
// stream, and the controls only post commands.

const $ = (id) => document.getElementById(id);
const MAX_APDUS = 5000; // the server remembers no more rows than that
const MAX_LOG_LINES = 1000;
const OVERSCAN = 8; // rows kept above and below the visible ones, so that scrolling shows no gap
const LISTED_FETCHES = 100; // a command's FETCHes a page lists, the newest: the server sends no more
const NO_COMMAND = -1; // what a FETCH that brought no command is filed under (fetch_log.py)
const UNREADABLE = -2; // and one whose bytes are no proactive command

// Short names of the peers, as in the TUI's Flow column.
const PEER_SHORT = { Reader: "Reader", swSIM: "swSIM", RealCard: "Real", Card: "Card", TUI: "TUI" };
const NO_APDU_TEXT =
  "No APDU selected\n\nClick any row in the APDU table, or move there with the arrow keys, " +
  "to inspect CLA/INS/P1/P2/P3, command & response hex dumps, and status word details.";

const records = new Map(); // the APDU records by index, oldest first
let view = []; // the records that pass the filter, oldest first
let selected = null; // index of the record the inspector shows
const fileEntries = new Map(); // the card's files by path, as the server parsed the traffic
let filesSelected = null; // path of the file the inspector lists, when it lists one
let opDetail = null; // the flow's number of the exchange whose own decode is shown
let opDetailToken = 0; // the detail fetch in flight: a later ask supersedes it
const fetchEntries = new Map(); // the proactive commands by type, as the server filed the FETCHes
let proactiveSelected = null; // type of the command the inspector lists, when it lists one
let fetchDetail = null; // the flow's number of the FETCH whose own decode is shown
let inspectorFace = "record"; // what the inspector shows: a record, a file, or a command
const filesCollapsed = new Set(); // the directories the user has folded by hand
let kindFilter = "ALL";
let query = "";
let follow = true;
let stopped = false;
let shownAtr = null; // the custom ATR the ATR box shows; rewritten only once another one is in effect
let shownCurrentAtr = null; // the card ATR shown in the ATR tab; rewritten only once another one arrived
let shownProactive = null; // the armed command the proactive box shows; same as above
let shownTpKey = undefined; // key of the latest TERMINAL PROFILE rendered in the Profile tab
let currentTp = null; // latest TERMINAL PROFILE payload received from the bridge
let tpQuery = ""; // live filter inside the Profile tab
let tpSelectedByte = null; // 1-based byte selected from the Profile tab's byte map
let lastState = null; // the latest bridge state snapshot, for tabs registered after sync

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

// One line out of styled spans: [className, text] pairs.  Text only ever goes in through
// textContent, so nothing a device or a card sent can end up as markup.
function line(...parts) {
  const div = el("div");
  for (const [className, text] of parts) div.append(el("span", className, text));
  return div;
}

// -- What the server reports -----------------------------------------------------

const events = new EventSource("/api/events");

events.addEventListener("sync", ({ data }) => {
  const { state, apdus, logs, files, bip, proactive } = JSON.parse(data);
  records.clear();
  for (const apdu of apdus) records.set(apdu.index, apdu);
  rebuildView();
  // The tree comes whole on a sync: the page is new here, or fell behind and reconnected.
  fileEntries.clear();
  for (const entry of files.entries) fileEntries.set(entry.path.join("/"), entry);
  if (filesSelected && !fileEntries.has(filesSelected)) filesSelected = null;
  renderFiles();
  if (filesSelected && inspectorFace !== "command") showFile(fileEntries.get(filesSelected)); // as it was listing
  // The commands too, each with the newest of its FETCHes, which the page keeps newest first.
  fetchEntries.clear();
  for (const entry of proactive.entries) {
    fetchEntries.set(String(entry.type), { ...entry, fetches: [...entry.fetches].reverse() });
  }
  if (proactiveSelected && !fetchEntries.has(proactiveSelected)) proactiveSelected = null;
  renderProactive();
  if (proactiveSelected && inspectorFace === "command") showCommand(fetchEntries.get(proactiveSelected));
  const log = $("event-log");
  log.replaceChildren(...logs.map(logLine));
  log.scrollTop = log.scrollHeight;
  renderBip(bip);
  applyState(state);
});
events.addEventListener("state", ({ data }) => applyState(JSON.parse(data)));
events.addEventListener("apdu", ({ data }) => addRecord(JSON.parse(data)));
events.addEventListener("files", ({ data }) => {
  const { entries } = JSON.parse(data);
  for (const entry of entries) fileEntries.set(entry.path.join("/"), entry);
  renderFiles();
  if (
    inspectorFace !== "command" &&
    filesSelected &&
    entries.some((entry) => entry.path.join("/") === filesSelected)
  ) {
    // Its reads and writes grew, or its name came with the rest: it is listed again.
    showFile(fileEntries.get(filesSelected));
  }
});
// A FETCH came: the command it delivered is heard of with its count — of all its FETCHes —
// and the one that came.  The command's other FETCHes are the page's already.
events.addEventListener("proactive", ({ data }) => {
  const heard = JSON.parse(data);
  const key = String(heard.type);
  const entry = fetchEntries.get(key);
  if (entry) {
    entry.count = heard.count;
    entry.fetches.unshift(...heard.fetches);
    entry.fetches.length = Math.min(entry.fetches.length, LISTED_FETCHES);
  } else {
    fetchEntries.set(key, { ...heard, fetches: [...heard.fetches].reverse() });
  }
  renderProactive();
  if (inspectorFace === "command" && proactiveSelected === key) {
    // Its FETCHes grew: the inspector's list of them is remade.
    showCommand(fetchEntries.get(key));
  }
});
events.addEventListener("log", ({ data }) => addLog(JSON.parse(data)));
events.addEventListener("bip", ({ data }) => addBipEntry(JSON.parse(data)));
events.addEventListener("bip_cleared", () => renderBip([]));
events.addEventListener("cleared", ({ data }) => {
  // Which of the two was cleared, on this page or in another.
  const { apdus, log } = JSON.parse(data);
  if (apdus) clearRecords();
  if (log) clearLog();
});
events.addEventListener("stopped", () => onStopped());
events.onopen = () => setConnection(stopped ? "stopped" : "connected");
events.onerror = () => setConnection(stopped ? "stopped" : "reconnecting");

function applyState(state) {
  lastState = state;
  renderStatus(state);
  renderControls(state);
  renderDevices(state);
  syncMenuChecks();
}

function renderStatus(s) {
  const busy = ["CHOOSING", "SCANNING", "RECONNECTING"].includes(s.ble_state);
  const connected = s.ble_state === "CONNECTED";
  const offline = s.ble_state === "OFFLINE";
  const bleMark = connected
    ? ["ok", "● CONNECTED "]
    : busy
      ? ["warn", `◐ ${s.ble_state} `]
      : offline
        ? ["dim", "○ OFFLINE "]
        : ["err", `○ ${s.ble_state} `];
  const frag = connected && s.ble_frag_cap ? ` frag ${s.ble_frag_cap}B` : "";
  // It is the address that tells two devices of one name apart; its end is enough to see which.
  const tail =
    s.ble_address && s.ble_address !== s.ble_device ? ` (${s.ble_address.slice(-8)})` : "";
  const bleLine = line(
    ["label", "BLE "],
    bleMark,
    [connected ? "" : "dim", (s.ble_device || (offline ? "no link wanted" : "no device chosen")) + tail + frag],
  );
  if (!connected && s.ble_error) {
    // Said here in short; the event log has it whole.
    bleLine.append(el("span", "", " — "), el("span", "err", s.ble_error));
  }
  $("stat-ble").replaceChildren(bleLine);

  const swsimMark = s.swsim_connected
    ? ["ok", "● ONLINE "]
    : s.server_running
      ? ["warn", "○ WAITING "]
      : s.swsim_error
        ? ["err", "○ OFFLINE "]
        : ["err", "○ STOPPED "];
  const swsimDetail = s.swsim_connected ? s.swsim_peer : `${s.server_host}:${s.server_port}`;
  const swsimLine = line(
    ["label", `swSIM [slot ${s.slot}] `],
    swsimMark,
    [s.swsim_connected ? "" : "dim", swsimDetail],
  );
  if (!s.server_running && s.swsim_error) {
    // Said here in short; the event log has it whole.
    swsimLine.append(el("span", "err", ` — ${s.swsim_error}`));
  }
  $("stat-swsim").replaceChildren(swsimLine);

  $("stat-card").replaceChildren(modeCardLine(s));

  renderTrafficLine(s);
  // The APDU toolbar holds one of Save and Load at a time: Save while the capture
  // has packets to save, Load while it is empty.  Either is dead while a `-o`
  // capture streams — nothing is left to save, and a live recording holds this
  // session's traffic only.
  const captureEmpty = s.capture_packets === 0;
  $("act-save").hidden = captureEmpty;
  $("act-load").hidden = !captureEmpty;
  $("act-save").disabled = s.capture_path !== null;
  $("act-load").disabled = s.capture_path !== null;
}

function modeCardLine(s) {
  const div = line(["label", "MODE "], [`mode-${s.mode}`, s.mode_label]);
  if (s.fallback_passthrough) div.append(el("span", "fb", " FB:PASS"));
  if (s.atr || s.sess_id !== null || s.clk_hz) {
    const clock = s.clk_hz ? `${(s.clk_hz / 1e6).toFixed(2)}MHz` : "--";
    div.append(el("span", "session", ` s=${s.sess_id ?? "-"} ${clock}`));
  }
  return div;
}

// The second status row's right cell: the traffic counters, and with them the session
// capture's state (live `-o` target, or buffered / unsaved / saved), as the TUI's.
function renderTrafficLine(s) {
  const t = s.stats;
  const parts = [
    ["label", "APDUs "],
    ["", String(t.total)],
    ["dim", " OK "],
    ["ok", String(t.ok)],
    ["dim", " W "],
    ["warn", String(t.warn)],
    ["dim", " E "],
    ["err", String(t.err)],
    ["kind-proxy", "  PRX "],
    ["", String(t.proxy)],
    ["kind-pass", " PASS "],
    ["", String(t.passthrough)],
    ["kind-direct", " DIR "],
    ["", String(t.direct)],
    ["label", "  CAP "],
    ["", String(s.capture_packets)],
  ];
  if (s.capture_path !== null) {
    const name = s.capture_path.split(/[\\/]/).pop();
    parts.push(["err", ` ● ${name.length > 16 ? `${name.slice(0, 15)}…` : name}`]);
  } else if (s.capture_packets === 0) {
    parts.push(["dim", " · empty"]);
  } else if (s.capture_unsaved) {
    parts.push(["warn", " ● unsaved"]);
  } else {
    parts.push(["ok", " ✓ saved"]);
  }
  $("stat-traffic").replaceChildren(line(...parts));
}

// -- The controls' functional tabs -----------------------------------------------
//
// Each tab is registered in one ordered list: declarative tabs in index.html are picked up
// on load, and registerControlTab() lets future sections add a tab with its own pane, live
// badge and state updater without touching the switcher or the 1..9 shortcut wiring.

const CONTROL_TAB_STORAGE = "swicc.controlsTab";
const controlTabs = []; // ordered list of { id, button, pane, badgeEl, renderBadge, onState }
let activeControlTab = null;

function findControlTab(id) {
  return controlTabs.find((tab) => tab.id === id) || null;
}

function updateControlTabKeys() {
  controlTabs.forEach((tab, index) => {
    const key = tab.button.querySelector(".tab-key");
    if (key) key.textContent = index < 9 ? String(index + 1) : "";
  });
}

function renderControlTabBadge(tab, state) {
  if (!tab.renderBadge) return;
  const parts = tab.renderBadge(state) || [];
  tab.badgeEl.replaceChildren(...parts);
}

function selectControlTab(id, { remember = true } = {}) {
  const target = findControlTab(id);
  if (!target) return false;
  activeControlTab = id;
  for (const tab of controlTabs) {
    const selected = tab.id === id;
    tab.button.classList.toggle("selected", selected);
    tab.button.setAttribute("aria-selected", String(selected));
    tab.pane.hidden = !selected;
  }
  if (remember) {
    try {
      sessionStorage.setItem(CONTROL_TAB_STORAGE, id);
    } catch {
      // Ignore restricted storage contexts.
    }
  }
  applySizes();
  return true;
}

function selectControlTabIndex(index, options = {}) {
  const tab = controlTabs[index - 1];
  return tab ? selectControlTab(tab.id, options) : false;
}

function registerControlTab({ id, label = id, pane = null, renderBadge = null, onState = null }) {
  const existing = findControlTab(id);
  if (existing) {
    if (renderBadge) existing.renderBadge = renderBadge;
    if (onState) existing.onState = onState;
    if (lastState) {
      existing.onState?.(lastState);
      renderControlTabBadge(existing, lastState);
    }
    return existing;
  }
  let button = document.querySelector(`#ctrl-tabs .ctrl-tab[data-tab="${id}"]`);
  let panel = pane || document.querySelector(`#ctrl-pages .ctrl-pane[data-tab="${id}"]`);
  if (!panel) {
    panel = el("div", "ctrl-pane");
    panel.id = `ctrl-pane-${id}`;
    panel.setAttribute("role", "tabpanel");
    panel.dataset.tab = id;
    panel.hidden = true;
    $("ctrl-pages").append(panel);
  } else if (!panel.parentElement) {
    panel.classList.add("ctrl-pane");
    panel.id ||= `ctrl-pane-${id}`;
    panel.setAttribute("role", "tabpanel");
    panel.dataset.tab = id;
    panel.hidden = true;
    $("ctrl-pages").append(panel);
  }
  if (!button) {
    button = el("button", "ctrl-tab");
    button.type = "button";
    button.id = `ctrl-tab-${id}`;
    button.setAttribute("role", "tab");
    button.setAttribute("aria-selected", "false");
    button.setAttribute("aria-controls", panel.id);
    button.dataset.tab = id;
    button.append(
      el("span", "tab-key", ""),
      document.createTextNode(label),
      el("span", "tab-badge"),
    );
    $("ctrl-tabs").append(button);
  }
  panel.setAttribute("aria-labelledby", button.id);
  let badgeEl = button.querySelector(".tab-badge");
  if (!badgeEl) {
    badgeEl = el("span", "tab-badge");
    button.append(badgeEl);
  }
  const entry = { id, button, pane: panel, badgeEl, renderBadge, onState };
  controlTabs.push(entry);
  button.onclick = () => selectControlTab(id);
  updateControlTabKeys();
  if (activeControlTab === null) selectControlTab(id, { remember: false });
  if (lastState) {
    entry.onState?.(lastState);
    renderControlTabBadge(entry, lastState);
  }
  return entry;
}

function updateBridgeControls(s) {
  for (const button of document.querySelectorAll(".mode-btn")) {
    button.classList.toggle("selected", button.dataset.mode === s.mode);
  }
  const fallback = $("act-fallback");
  fallback.textContent = s.fallback_passthrough ? "FB:PASS" : "FB:OFF";
  fallback.classList.toggle("selected", s.fallback_passthrough);
  $("swsim-state").replaceChildren(
    ...swsimStateParts(s).map(([className, text]) => el("span", className, text)),
  );
}

function swsimStateParts(s) {
  // One line on the swSIM link: connected, waiting for one to dial in, or offline with why.
  if (s.swsim_connected) {
    return [
      ["ok", "● ONLINE "],
      ["", s.swsim_peer],
    ];
  }
  if (s.server_running) {
    return [["warn", "○ WAITING "], ["dim", `${s.server_host}:${s.server_port}`]];
  }
  const parts = [["err", "○ OFFLINE "], ["dim", `${s.server_host}:${s.server_port}`]];
  if (s.swsim_error) parts.push(["err", ` — ${s.swsim_error}`]);
  return parts;
}

function updateAtrControls(s) {
  // The current-ATR line shows the ATR the reader last sent; a click on it copies the hex.
  const atr = s.atr ?? "";
  if (atr !== shownCurrentAtr) {
    shownCurrentAtr = atr;
    const current = $("atr-current");
    if (atr) {
      current.className = "has-atr";
      current.textContent = atr;
    } else {
      current.className = "dim";
      current.textContent = "Waiting for reader reset (ATR)";
    }
  }
  // The box shows the custom ATR in effect, and is not rewritten while one is typed.
  const customAtr = s.custom_atr ?? "";
  if (customAtr !== shownAtr) {
    shownAtr = customAtr;
    $("atr-input").value = customAtr;
  }
}

function atrTabBadge(s) {
  return s.custom_atr ? [el("span", "badge-atr", "●")] : [];
}

function updateProactiveControls(s) {
  // The proactive box shows the armed command, and the poll button the device's own answer
  // ("?" until one link has asked it).
  const proactive = s.proactive_armed ?? "";
  if (proactive !== shownProactive) {
    shownProactive = proactive;
    $("proactive-input").value = proactive;
    updateProactiveWipe(); // setting the value programmatically fires no input event
    refreshProactiveDecode(); // the pane reads what the box was rewritten to hold
  }
  const poll = $("act-pa-poll");
  poll.textContent =
    s.proactive_poll === null ? "POLL:?" : s.proactive_poll ? "POLL:ON" : "POLL:OFF";
  poll.classList.toggle("selected", s.proactive_poll === true);
}

// The box's decode: what the server read of a FETCH's answer, read of what is typed into
// the box — its ``D0`` container or the bare TLVs, whichever is in it.  The pane sits
// right under the box, and reads when the box loses focus (editing done, as it were), or
// when the armed command lands in the box with the next state.
async function refreshProactiveDecode() {
  const pane = $("pa-decode-body");
  const raw = $("proactive-input").value.trim();
  if (!raw) {
    pane.replaceChildren(el("div", "dim", "(nothing typed to read)"));
    return;
  }
  let cat;
  try {
    const answer = await request(`/api/decode_proactive?hex=${encodeURIComponent(raw)}`);
    cat = answer.proactive;
  } catch (error) {
    pane.replaceChildren(el("div", "file-note", `(${error.message})`));
    return;
  }
  if (!cat) {
    pane.replaceChildren(el("div", "file-note", "(pySim is not installed — the hex alone stands)"));
    return;
  }
  pane.replaceChildren(renderCat("PROACTIVE COMMAND", cat));
}

function proactiveTabBadge(s) {
  const parts = [];
  if (s.proactive_armed) parts.push(el("span", "badge-armed", "●"));
  if (s.proactive_poll === true) parts.push(el("span", "badge-poll", "POLL"));
  return parts;
}

function profileTabBadge(s) {
  if (!s.terminal_profile) return [];
  const label = s.terminal_profile.length ? `● ${s.terminal_profile.length}B` : "●";
  return [el("span", "badge-tp", label)];
}

function buildBitBar(rawByte, rfuMask) {
  const bar = el("span", "tp-bitbar");
  for (let bit = 8; bit >= 1; bit--) {
    const mask = 1 << (bit - 1);
    const cls = rawByte & mask ? (rfuMask & mask ? "tp-bit rfu" : "tp-bit on") : "tp-bit";
    bar.append(el("span", cls));
  }
  return bar;
}

function renderProfileCards() {
  const host = $("tp-panel");
  const filterNote = host.querySelector(".tp-active-filter");
  const cards = host.querySelector(".tp-cards");
  if (!currentTp || !cards) return;

  for (const chip of host.querySelectorAll(".tp-byte-chip")) {
    chip.classList.toggle("is-selected", Number(chip.dataset.byte) === tpSelectedByte);
  }

  if (filterNote) {
    filterNote.replaceChildren();
    if (tpSelectedByte !== null) {
      filterNote.hidden = false;
      filterNote.append(el("span", "", `Focused on Byte ${tpSelectedByte}`));
      const resetBtn = el("button", "ctrl-view-btn", "Show all bytes");
      resetBtn.type = "button";
      resetBtn.onclick = () => {
        tpSelectedByte = null;
        renderProfileCards();
      };
      filterNote.append(resetBtn);
    } else {
      filterNote.hidden = true;
    }
  }

  cards.replaceChildren();
  if (currentTp.length === 0) {
    cards.append(el("div", "tp-no-match", "Received an empty TERMINAL PROFILE (0 bytes)."));
    return;
  }
  if (!currentTp.bytes.length) {
    cards.append(
      el("div", "tp-no-match", `Received ${currentTp.length} zero bytes — no capabilities enabled.`),
    );
    return;
  }

  const needle = tpQuery.trim().toLowerCase();
  let shown = 0;

  for (const entry of currentTp.bytes) {
    if (tpSelectedByte !== null && entry.byte !== tpSelectedByte) continue;

    const byteMatches =
      !needle ||
      `byte ${entry.byte} b${entry.byte} ${entry.hex} ${entry.category}`
        .toLowerCase()
        .includes(needle);
    const items = byteMatches
      ? entry.items
      : entry.items.filter((item) =>
          `${item.bits} ${item.name} ${item.value ?? ""}`.toLowerCase().includes(needle),
        );
    if (!items.length) continue;

    shown++;
    const rawByte = parseInt(entry.hex, 16);
    const rfuMask = entry.rfu_mask ?? 0;
    const rfuOnly = rawByte !== 0 && rfuMask === rawByte;

    const card = el("div", rfuOnly ? "tp-card is-rfu-only" : "tp-card");
    const head = el("div", "tp-card-head");
    head.append(
      el("span", "tp-card-byte", `B${entry.byte}`),
      el("span", "tp-card-hex", entry.hex),
      el("span", "tp-card-cat", entry.category),
      buildBitBar(rawByte, rfuMask),
    );
    card.append(head);

    const list = el("div", "tp-card-items");
    for (const item of items) {
      const row = el("div", "tp-card-row");
      row.append(el("span", item.rfu ? "tp-bit-pill is-rfu" : "tp-bit-pill", item.bits));
      const name = el("span", item.rfu ? "tp-card-name is-rfu" : "tp-card-name", item.name);
      if (item.value !== undefined) name.append(el("span", "tp-val-pill", item.value));
      row.append(name);
      list.append(row);
    }
    card.append(list);
    cards.append(card);
  }

  if (!shown) {
    cards.append(el("div", "tp-no-match", `No capabilities match "${tpQuery.trim()}".`));
  }
}

function renderProfilePanel() {
  const host = $("tp-panel");
  if (!host) return;
  host.replaceChildren();

  if (!currentTp) {
    const empty = el("div", "tp-empty");
    empty.append(
      el("span", "tp-empty-dot", "○"),
      el("span", "tp-empty-title", "Not received yet"),
      el(
        "span",
        "dim",
        "Waiting for TERMINAL PROFILE (INS 10) from the terminal — once captured, decoded capabilities will appear here (latest shown).",
      ),
    );
    host.append(empty);
    return;
  }

  const tp = currentTp;
  const byByte = new Map(tp.bytes.map((entry) => [entry.byte, entry]));

  // 1. Summary & filter toolbar
  const toolbar = el("div", "tp-toolbar");
  toolbar.append(
    el("span", "tp-status-pill", "● RECEIVED"),
    el("span", "tp-stat-pill tone-cyan", `${tp.length}B`),
    el("span", "tp-stat-pill tone-green", `${tp.feature_count} features`),
  );
  if (tp.rfu_count) {
    toolbar.append(el("span", "tp-stat-pill tone-yellow", `${tp.rfu_count} RFU`));
  }
  if (tp.count > 1) {
    toolbar.append(el("span", "tp-stat-pill tone-magenta", `Latest #${tp.count}`));
  }
  toolbar.append(el("span", "tp-meta", `${tp.timestamp} · ${tp.kind} · SW ${tp.sw_hex}`));

  const tools = el("div", "tp-tools");
  const filterInput = el("input", "tp-filter");
  filterInput.type = "text";
  filterInput.placeholder = "Filter capabilities / byte…";
  filterInput.autocomplete = "off";
  filterInput.spellcheck = false;
  filterInput.value = tpQuery;
  const onFilterChange = (event) => {
    tpQuery = event.target.value;
    renderProfileCards();
  };
  filterInput.oninput = onFilterChange;
  filterInput.onchange = onFilterChange;
  tools.append(filterInput);

  if (tp.raw_hex) {
    const copyBtn = el("button", "ctrl-view-btn tp-copy-btn", "Copy hex");
    copyBtn.type = "button";
    copyBtn.onclick = async () => {
      try {
        await navigator.clipboard.writeText(tp.raw_hex);
        copyBtn.textContent = "Copied";
        setTimeout(() => {
          copyBtn.textContent = "Copy hex";
        }, 1200);
      } catch {
        showNotice(`TERMINAL PROFILE hex: ${tp.raw_hex}`);
      }
    };
    tools.append(copyBtn);
  }
  toolbar.append(tools);
  host.append(toolbar);

  // 2. Concise capability highlights (Proactive count, Events, Display, BIP, 5G/IMS)
  if (tp.highlights && tp.highlights.length) {
    const hlRow = el("div", "tp-highlights");
    for (const h of tp.highlights) {
      const chip = el("span", "tp-hl-chip");
      chip.append(
        el("span", "tp-hl-label", h.label),
        el("span", `tp-hl-val tone-${h.tone || "cyan"}`, h.value),
      );
      hlRow.append(chip);
    }
    host.append(hlRow);
  }

  // 2b. The classes the terminal says it supports, one chip per class: listed only once
  // there is a bit set that could support one.
  if (tp.classes && tp.classes.length && tp.bytes.length) {
    const classRow = el("div", "tp-classes");
    classRow.append(el("span", "tp-classes-label", "CLASSES"));
    for (const c of tp.classes) {
      const chip = el("span", `tp-class-chip is-${c.support}`, c.name);
      chip.title = `class "${c.name}": ${c.support}`;
      classRow.append(chip);
    }
    host.append(classRow);
  }

  // 3. Interactive per-byte visual bitmap strip (B1..BN)
  if (tp.raw_bytes && tp.raw_bytes.length) {
    const map = el("div", "tp-bytemap");
    tp.raw_bytes.forEach((hex, index) => {
      const byteNum = index + 1;
      const rawByte = parseInt(hex, 16);
      const entry = byByte.get(byteNum);
      const rfuMask = entry ? (entry.rfu_mask ?? 0) : 0;
      const isZero = rawByte === 0 || !entry;
      const isRfuOnly = !isZero && rfuMask === rawByte;

      const chip = el(
        "button",
        `ctrl-view-btn tp-byte-chip ${isZero ? "is-zero" : isRfuOnly ? "is-rfu-only" : "is-active"}`,
      );
      chip.type = "button";
      chip.dataset.byte = String(byteNum);
      chip.title = isZero
        ? `Byte ${byteNum} (00) — no bits set`
        : `Byte ${byteNum} (${hex}) — ${entry.category} (${entry.items.length} active)`;
      chip.append(
        el("span", "tp-byte-idx", `B${byteNum}`),
        el("span", "tp-byte-hex", hex),
        buildBitBar(rawByte, rfuMask),
      );
      if (!isZero) {
        chip.onclick = () => {
          tpSelectedByte = tpSelectedByte === byteNum ? null : byteNum;
          renderProfileCards();
        };
      }
      map.append(chip);
    });
    host.append(map);
  }

  // 4. Optional active byte filter pill + categorized cards grid
  const filterNote = el("div", "tp-active-filter");
  filterNote.hidden = true;
  host.append(filterNote, el("div", "tp-cards"));
  renderProfileCards();
}

function updateProfileControls(s) {
  const tp = s.terminal_profile ?? null;
  const key = tp ? `${tp.count}:${tp.timestamp}:${tp.raw_hex}` : null;
  if (key === shownTpKey) return;
  const replaced = currentTp !== null && tp !== null && tp.count !== currentTp.count;
  shownTpKey = key;
  currentTp = tp;
  if (!tp || replaced) {
    tpSelectedByte = null;
    tpQuery = "";
  }
  renderProfilePanel();
}

function initControlTabs() {
  // Discover declarative tabs in HTML order first, then attach the built-in state hooks.
  for (const button of document.querySelectorAll("#ctrl-tabs .ctrl-tab[data-tab]")) {
    registerControlTab({ id: button.dataset.tab });
  }
  registerControlTab({ id: "bridge", onState: updateBridgeControls });
  registerControlTab({ id: "atr", onState: updateAtrControls, renderBadge: atrTabBadge });
  registerControlTab({ id: "apdu" });
  registerControlTab({
    id: "proactive",
    onState: updateProactiveControls,
    renderBadge: proactiveTabBadge,
  });
  registerControlTab({
    id: "profile",
    onState: updateProfileControls,
    renderBadge: profileTabBadge,
  });
  renderProfilePanel();

  $("ctrl-tabs").addEventListener("keydown", (event) => {
    if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
    if (!controlTabs.length) return;
    event.preventDefault();
    const current = controlTabs.findIndex((tab) => tab.id === activeControlTab);
    const delta = event.key === "ArrowRight" ? 1 : -1;
    const next = controlTabs[(current + delta + controlTabs.length) % controlTabs.length];
    selectControlTab(next.id);
    next.button.focus();
  });

  let initial = controlTabs[0]?.id ?? null;
  try {
    const saved = sessionStorage.getItem(CONTROL_TAB_STORAGE);
    if (saved && findControlTab(saved)) initial = saved;
  } catch {
    // Ignore restricted storage contexts.
  }
  if (initial) selectControlTab(initial, { remember: false });
}

window.swiccControls = {
  registerTab: registerControlTab,
  selectTab: selectControlTab,
  selectTabIndex: selectControlTabIndex,
  tabs: () => controlTabs.map((tab) => tab.id),
};

function renderControls(s) {
  for (const tab of controlTabs) {
    tab.onState?.(s);
    renderControlTabBadge(tab, s);
  }
}

// -- The APDU table --------------------------------------------------------------
//
// Only the rows near the viewport are in the page.  A table element with every exchange in
// it is laid out again for each row that comes in: with 5000 of them, some 200-400 ms a row
// here, and seconds to build over again, as on a sync.  So the table shows a window of the
// view, and scrolls over the rest.  The rows are all of one height (the stylesheet's), each
// placed on its line, numbered from the top of a box as tall as the whole view.  When the
// window moves, the rows that stay in it stay in the page: only those that come in are made,
// and those that leave go.
//
// A row is placed and laid out on its own, so a row coming in is no work for the others: a
// table element, or one grid with a line for each row, lays out all of its rows again at
// every change.  The columns are the same in every row (sizeColumns).

const ROW_HEIGHT = parseFloat(getComputedStyle($("apdu-rows")).getPropertyValue("--row")) || 20;
const HEADER_HEIGHT = $("apdu-head").offsetHeight; // the column names, which stay over the rows
let shownFrom = -1; // where in the view the window of rows shown begins
let shownTo = -1;
let viewChanged = true; // the rows of the view, of those shown, since the last rendering
let lineOrigin = 0; // the view's row that line 1 stands for, less one: 0, until rows of the
// view are forgotten (forget); then the rows in the page keep their lines, and their places
let renderQueued = false;
let followPending = false; // rows came in while the latest one is followed: go to them
let ownScrollTop = null; // where the table last scrolled itself to its end, while it follows
const haystacks = new WeakMap(); // of each record: what the search goes through
const LINE_SLACK = 256; // lines are numbered from the view's first row again past this many forgotten

// -- The table's columns ------------------------------------------------------------
//
// Every row and the column names are grids of the same columns, as the stylesheet has them
// in --apdu-fixed, on the table wrap.  A column is as wide as the widest cell among the rows
// in the page, at most COLUMN_LIMITS characters and at least as wide as its name; Info has
// what is left.  The widths are not had by sizing a row by its contents (slow: every cell's
// text is gone through), but by measuring the text of a new row's cells once it is laid out
// with the columns as they are.

const COLUMNS = 8; // before Info
const COLUMN_LIMITS = [5, 12, 7, 9, 20, 15, 6, 20]; // in characters
const CH = characterWidth(); // pixels, of one character of the table's font
const CELL_PAD = parseFloat(getComputedStyle($("apdu-table-wrap")).getPropertyValue("--cell")) || 16;
const COLUMN_CAPS = COLUMN_LIMITS.map((characters) => characters * CH + CELL_PAD); // pixels
const ruler = document.createRange(); // measures a cell's text
// What the column names take: a column stays as wide as its name while its cells are short
// (Payload, over a run of commands without data).
const HEAD_WIDTHS = [...$("apdu-head").children].slice(0, COLUMNS).map((name) => {
  ruler.selectNodeContents(name);
  return Math.ceil(ruler.getBoundingClientRect().width + CELL_PAD);
});
let columnWidths = []; // px, as last given to the rows

function characterWidth() {
  const probe = el("span", "", "0".repeat(50));
  probe.style.cssText = "position: absolute; visibility: hidden";
  $("apdu-table-wrap").append(probe);
  const width = probe.getBoundingClientRect().width / 50;
  probe.remove();
  return width;
}

function giveColumns(widths) {
  columnWidths = widths;
  $("apdu-table-wrap").style.setProperty("--apdu-fixed", widths.map((width) => `${width}px`).join(" "));
}

// What the rows in the page need at the most.  A row is measured once, here, in its place:
// the text of each cell, clipped or not (it is laid out all the same), and no wider than its
// column may be.
function sizeColumns() {
  const lane = $("apdu-rows");
  const widest = HEAD_WIDTHS.slice();
  for (const row of lane.children) {
    if (!row.widths) {
      row.widths = [...row.children].slice(0, COLUMNS).map((cell, column) => {
        ruler.selectNodeContents(cell);
        return Math.ceil(Math.min(ruler.getBoundingClientRect().width + CELL_PAD, COLUMN_CAPS[column]));
      });
    }
    row.widths.forEach((width, column) => {
      widest[column] = Math.max(widest[column] || 0, width);
    });
  }
  if (widest.some((width, column) => width !== columnWidths[column])) giveColumns(widest);
}

function haystack(rec) {
  let h = haystacks.get(rec);
  if (!h) {
    // What the TUI's search goes through (ApduRecord.matches_filter).
    const text = [
      rec.kind,
      rec.cmd_name,
      rec.hdr_hex,
      rec.cmd_data,
      rec.resp_data,
      rec.sw_hex,
      rec.sw_desc,
      rec.note || "",
      rec.source,
      rec.target,
    ]
      .filter(Boolean)
      .join(" ")
      .toLowerCase();
    h = { text, squashed: text.replace(/ /g, "") };
    haystacks.set(rec, h);
  }
  return h;
}

function matches(rec) {
  if (kindFilter !== "ALL" && rec.kind !== kindFilter) return false;
  if (!query) return true;
  const needle = query.toLowerCase();
  const { text, squashed } = haystack(rec);
  // Hex is found however it is typed: `00A4` finds the header shown as `00 A4 …`.
  return text.includes(needle) || squashed.includes(needle.replace(/ /g, ""));
}

function preview(hex) {
  const bytes = hex ? hex.split(" ") : [];
  return bytes.slice(0, 8).join(" ") + (bytes.length > 8 ? ` …(${bytes.length}B)` : "");
}

// One cell of a row: what it shows goes in through textContent only.
function cell(className, ...content) {
  const node = el("span", className);
  node.setAttribute("role", "cell");
  node.append(...content);
  return node;
}

function payloadCell(rec) {
  const parts = [];
  if (rec.cmd_data) parts.push(el("span", "cmd-data", `→ ${preview(rec.cmd_data)}`));
  if (rec.resp_data) {
    if (rec.cmd_data) parts.push("  ");
    parts.push(el("span", "resp-arrow", "← "), preview(rec.resp_data));
  }
  // One line: past its column's width, the stylesheet ends it in an ellipsis.
  if (!parts.length) parts.push(el("span", "dim", "—"));
  return cell("payload", ...parts);
}

function compactFlow(rec) {
  const source = PEER_SHORT[rec.source] || rec.source;
  const target = PEER_SHORT[rec.target] || rec.target;
  return rec.source === "Reader" ? `⇄${target}` : `${source}⇄${target[0]}`;
}

function apduRow(rec, line) {
  const info = rec.sw_severity === "ok" ? "dim" : `sw-${rec.sw_severity}`;
  const row = el("div", `row ${rec.index % 2 ? "odd" : "even"}`);
  row.setAttribute("role", "row");
  row.dataset.index = rec.index;
  row.line = line;
  row.style.top = `${(line - 1) * ROW_HEIGHT}px`;
  row.append(
    cell("dim", String(rec.index)),
    cell("dim", rec.timestamp),
    cell(`kind-${rec.kind.toLowerCase()}`, rec.kind),
    cell("flow", compactFlow(rec)),
    cell("cmd", rec.cmd_name),
    cell("hdr", rec.hdr_hex),
    cell(`sw-${rec.sw_severity}`, rec.sw_hex),
    payloadCell(rec),
    cell(info, rec.note ? `${rec.sw_desc} · ${rec.note}` : rec.sw_desc),
  );
  return row;
}

// The row of the view's ``position``, on its line.
function rowAt(position) {
  return apduRow(view[position], position - lineOrigin + 1);
}

const WRAP_BORDER = (() => {
  const style = getComputedStyle($("apdu-table-wrap"));
  return parseFloat(style.borderTopWidth) + parseFloat(style.borderBottomWidth);
})();

// How tall the table's viewport is, by its outer box: a scrollbar come or gone leaves it as
// it is.  So the rows shown do not depend on whether there is one, nor (through what is
// widest among them) the columns, and a scrollbar has nothing to bounce off: with the
// viewport's inner height instead, a row at the window's edge could be what makes the table
// wider than the viewport, and the scrollbar's going would take the row out of the window.
function viewportHeight() {
  return $("apdu-table-wrap").offsetHeight - WRAP_BORDER;
}

// How many rows the window holds: those in view, and some above and below.
function windowSize() {
  return Math.ceil(viewportHeight() / ROW_HEIGHT) + 2 * OVERSCAN;
}

// Where the table's top is once it is scrolled to its end.
function topAtEnd() {
  return HEADER_HEIGHT + (view.length - lineOrigin) * ROW_HEIGHT - viewportHeight();
}

// The rows to have in the page with the table's top at ``top``: from OVERSCAN rows above the
// first in view to as many as fill the viewport and OVERSCAN below.  What is shown at the
// end is the same by this as when the scroll is heard (renderWindow): the scroll after
// scrollToEnd brings no second rendering.
function windowAt(top) {
  const first = Math.max(0, Math.floor(top / ROW_HEIGHT) + lineOrigin - OVERSCAN);
  return [first, Math.min(view.length, first + windowSize())];
}

// Line 1 stands for the view's first row again.  The rows in the page keep standing for the
// rows they do: each goes up by as many lines as were forgotten, and the scroll with it, so
// that nothing moves on the screen.
function numberFromFirst() {
  if (!lineOrigin) return;
  const wrap = $("apdu-table-wrap");
  if (!follow) wrap.scrollTop += lineOrigin * ROW_HEIGHT;
  for (const row of $("apdu-rows").children) {
    row.line += lineOrigin;
    row.style.top = `${(row.line - 1) * ROW_HEIGHT}px`;
  }
  lineOrigin = 0;
  sizeLane();
}

// Bring the rows of the view's ``first`` to ``last`` into the page.
function show(first, last) {
  const lane = $("apdu-rows");
  if (last > first && !columnWidths.length) giveColumns(COLUMN_CAPS); // as wide as may be, until measured
  // The rows above the view's first have no line to stand on, or the lines are far from the
  // view's own numbers: line 1 stands for the view's first row again.
  if (lineOrigin < 0 && (first < -lineOrigin || lineOrigin <= -LINE_SLACK)) numberFromFirst();
  if (!viewChanged && first < shownTo && last > shownFrom) {
    // The window moved a little: what is shown is still part of it.
    const firstLine = first - lineOrigin + 1;
    const lastLine = last - lineOrigin + 1;
    let row = lane.firstElementChild;
    while (row && row.line < firstLine) {
      const next = row.nextElementSibling;
      row.remove();
      row = next;
    }
    row = lane.lastElementChild;
    while (row && row.line >= lastLine) {
      const previous = row.previousElementSibling;
      row.remove();
      row = previous;
    }
    const above = document.createDocumentFragment();
    for (let line = firstLine; line < shownFrom - lineOrigin + 1; line++) above.append(rowAt(line + lineOrigin - 1));
    lane.prepend(above);
    const below = document.createDocumentFragment();
    for (let line = shownTo - lineOrigin + 1; line < lastLine; line++) below.append(rowAt(line + lineOrigin - 1));
    lane.append(below);
  } else {
    const rows = document.createDocumentFragment();
    for (let position = first; position < last; position++) rows.append(rowAt(position));
    lane.replaceChildren(rows);
  }
  viewChanged = false;
  shownFrom = first;
  shownTo = last;
  sizeLane();
  sizeColumns();
  highlight();
}

// The box as tall as the whole view, for the scroll.  Kept up as rows come in and are
// forgotten, not only when shown: the window may stand still while they do.
function sizeLane() {
  const lane = $("apdu-rows");
  const height = `${(view.length - lineOrigin) * ROW_HEIGHT}px`;
  if (lane.style.height !== height) lane.style.height = height;
}

function renderWindow() {
  const wrap = $("apdu-table-wrap");
  // Checked here, and not in show only: a row forgotten while the window stands still
  // leaves it as it is, and show is not reached.
  if (lineOrigin <= -LINE_SLACK) numberFromFirst();
  // At the end, where the table's top is does not depend on a scrollbar (windowAt).
  const [first, last] = windowAt(Math.min(wrap.scrollTop, topAtEnd()));
  if (!viewChanged && first === shownFrom && last === shownTo) return;
  show(first, last);
}

// Once a frame at the most: rendering for every row of a burst would be felt.
function requestRender(toEnd = false) {
  if (toEnd) followPending = true;
  if (renderQueued) return;
  renderQueued = true;
  requestAnimationFrame(() => {
    renderQueued = false;
    const toEnd = followPending;
    followPending = false;
    if (toEnd && follow) scrollToEnd();
    else renderWindow();
  });
}

// Whether the table is scrolled to its latest row.
function atEnd(wrap) {
  return wrap.scrollHeight - wrap.scrollTop - wrap.clientHeight < 2;
}

function scrollToEnd() {
  const wrap = $("apdu-table-wrap");
  // The rows at the end go in first, so that the end is where the latest one is when the
  // scroll comes; the scroll does not have to bring any others into the window.
  show(...windowAt(topAtEnd()));
  wrap.scrollTop = wrap.scrollHeight;
  ownScrollTop = wrap.scrollTop;
}

function setFollow(value) {
  if (follow === value) return;
  follow = value;
  const button = $("btn-follow");
  button.textContent = follow ? "Follow: ON" : "Follow: OFF";
  button.classList.toggle("on", follow);
  ownScrollTop = null;
  syncMenuChecks();
}

function toggleFollow() {
  setFollow(!follow);
  if (follow) scrollToEnd();
}

function rebuildView() {
  view = [...records.values()].filter(matches);
  if (selected !== null && !records.has(selected)) showRecord(null); // forgotten by the server
  viewChanged = true;
  lineOrigin = 0;
  if (follow) {
    scrollToEnd();
    return;
  }
  $("apdu-table-wrap").scrollTop = 0;
  renderWindow();
}

// A record the server has forgotten: it goes from the page too.
function forget(rec) {
  records.delete(rec.index);
  const position = view.indexOf(rec);
  if (position === -1) return;
  view.splice(position, 1);
  if (selected === rec.index) showRecord(null);
  if (position !== 0 || shownFrom < 0) {
    // Not the oldest row of the view: those after its place move up one, and a new
    // window puts them right.
    viewChanged = true;
    return;
  }
  // The oldest row went, and the others are one place nearer the top of the view.  Those
  // in the page keep their lines, which now stand for rows one newer: nothing moves on the
  // screen, and the scroll stays where it is.
  const oldest = $("apdu-rows").firstElementChild;
  if (oldest && oldest.line === 1 - lineOrigin) oldest.remove();
  lineOrigin -= 1;
  shownFrom = Math.max(0, shownFrom - 1);
  shownTo -= 1;
  sizeLane();
}

function addRecord(rec) {
  if (records.has(rec.index)) forget(records.get(rec.index)); // the numbering started again
  records.set(rec.index, rec);
  const shown = matches(rec);
  if (shown) {
    view.push(rec);
    sizeLane();
  }
  // Keep in step with the server, which forgets the oldest row past its limit.
  while (records.size > MAX_APDUS) forget(records.values().next().value);
  if (shown || viewChanged) requestRender(follow);
}

// -- The inspector ---------------------------------------------------------------

function highlight() {
  for (const row of $("apdu-rows").children) {
    row.classList.toggle("selected", Number(row.dataset.index) === selected);
  }
}

function count(hex) {
  return hex ? hex.split(" ").length : 0;
}

function hexDump(hex) {
  // Offset, 8 bytes of hex, and what they read as: as the TUI's inspector shows them.
  const bytes = hex.split(" ");
  const lines = [];
  for (let offset = 0; offset < bytes.length; offset += 8) {
    const chunk = bytes.slice(offset, offset + 8);
    const ascii = chunk
      .map((byte) => {
        const value = parseInt(byte, 16);
        return value >= 0x20 && value < 0x7f ? String.fromCharCode(value) : ".";
      })
      .join("");
    lines.push(
      `${offset.toString(16).toUpperCase().padStart(4, "0")}  ${chunk.join(" ").padEnd(23)}  ${ascii}`,
    );
  }
  return lines.join("\n");
}

function renderTerminalProfile(tp) {
  const section = el("div", "tp-section");
  let summary = `${tp.length}B, ${tp.feature_count} supported`;
  if (tp.rfu_count) summary += `, ${tp.rfu_count} RFU`;
  section.append(line(["label", `TERMINAL PROFILE (${summary})`]));

  if (tp.length === 0) {
    section.append(line(["dim", "  (no profile data)"]));
    return section;
  }
  if (!tp.bytes.length) {
    section.append(line(["dim", "  (no capabilities enabled)"]));
    return section;
  }

  // The classes, as the Profile tab lists them: green supported, yellow partly, dim not.
  if (tp.classes && tp.classes.length) {
    const parts = [["label", "CLASSES"]];
    for (const c of tp.classes) {
      parts.push(["dim", " "], [`tp-class is-${c.support}`, c.name]);
    }
    section.append(line(...parts));
  }

  for (const entry of tp.bytes) {
    const hdr = el("div", "tp-byte-hdr");
    hdr.append(
      el("span", "tp-byte-num", `Byte ${entry.byte}`),
      el("span", "dim", ` (${entry.hex}) `),
      el("span", "tp-byte-cat", entry.category),
    );
    section.append(hdr);

    for (const item of entry.items) {
      const row = el("div", "tp-item");
      row.append(el("span", item.rfu ? "tp-bits tp-rfu" : "tp-bits", item.bits));
      const desc = el("span", item.rfu ? "tp-name tp-rfu" : "tp-name", item.name);
      if (item.value !== undefined) {
        desc.append(el("span", "dim", ": "), el("span", "tp-val", item.value));
      }
      row.append(desc);
      section.append(row);
    }
  }
  return section;
}

// What pySim read of a proactive command or of a TERMINAL RESPONSE: the command's name,
// its fields as a file's decoded content lists them, and why nothing was read of it where
// nothing was.
function renderCat(header, cat) {
  const section = el("div", "tp-section");
  section.append(line(["label", header + (cat.name ? ` (${cat.name})` : "")]));
  if (cat.fields && cat.fields.length) section.append(fileFields(cat.fields, 1));
  if (cat.note) section.append(el("div", "file-note", `(${cat.note})`));
  return section;
}

function showRecord(rec) {
  selected = rec ? rec.index : null;
  inspectorFace = "record";
  highlight();
  const body = $("inspector-body");
  body.replaceChildren();
  if (!rec) {
    body.textContent = NO_APDU_TEXT;
    return;
  }

  const meta = line(["dim", rec.timestamp]);
  if (rec.sess_id !== null) meta.append(el("span", "dim", `  s=${rec.sess_id}`));
  if (rec.seq !== null) meta.append(el("span", "dim", `  #${rec.seq}`));
  meta.append(
    el("span", "dim", "  SW "),
    el("span", `sw-${rec.sw_severity}`, `${rec.sw_hex} (${rec.sw_desc})`),
  );

  const header = rec.hdr_hex.split(" ");
  const hdr = line(["label", "HDR  "]);
  if (header.length === 5) {
    const fields = [
      ["CLA ", "cmd"],
      ["INS ", "cmd"],
      ["P1 ", "hdr"],
      ["P2 ", "hdr"],
      ["P3 ", "hdr"],
    ];
    header.forEach((value, i) => {
      hdr.append(el("span", "dim", fields[i][0]), el("span", fields[i][1], `${value} `));
    });
  } else {
    hdr.append(el("span", "hdr", rec.hdr_hex));
  }

  body.append(
    line(["dim", `#${rec.index} `], [`kind-${rec.kind.toLowerCase()}`, `[${rec.kind}] `], ["cmd", rec.cmd_name]),
    meta,
    line(["flow", `${rec.source} -> ${rec.target}`], ["dim", " / "], ["green", `${rec.target} -> ${rec.source}`]),
  );
  // The file the exchange was on, as a link the other way: the FILES tree selects it.
  if (rec.file) {
    const entry = fileEntries.get(rec.file.join("/"));
    if (entry) {
      const ref = el("button", "file-ref");
      ref.type = "button";
      ref.textContent = `FILE ${fileDisplayPath(entry)}${entry.name ? ` ${entry.name}` : ""}`;
      ref.title = "Select this file in the FILES tree";
      ref.onclick = () => revealFile(entry);
      body.append(ref);
    }
  }
  // The command the exchange's FETCH delivered, as a link the other way: the PROACTIVE CMDS
  // pane selects it.  A FETCH that brought no command has none to go to.
  if (rec.command !== undefined && rec.command !== NO_COMMAND) {
    const entry = fetchEntries.get(String(rec.command));
    if (entry) {
      const ref = el("button", "file-ref");
      ref.type = "button";
      ref.textContent = `PROACTIVE COMMAND ${entry.name}`;
      ref.title = "Select this command in the PROACTIVE CMDS pane";
      ref.onclick = () => revealCommand(entry);
      body.append(ref);
    }
  }
  if (rec.note) body.append(line(["label", "Note: "], ["note", rec.note]));
  body.append(hdr);
  body.append(
    rec.cmd_data
      ? line(["label", `CMD DATA (${count(rec.cmd_data)}B)`])
      : line(["label", "CMD  "], ["dim", "(none)"]),
  );
  if (rec.cmd_data) body.append(el("pre", "cmd-data", hexDump(rec.cmd_data)));
  if (rec.terminal_response) body.append(renderCat("TERMINAL RESPONSE", rec.terminal_response));
  if (rec.terminal_profile) body.append(renderTerminalProfile(rec.terminal_profile));
  body.append(
    rec.resp_data
      ? line(["label", `RESP DATA (${count(rec.resp_data)}B)`])
      : line(["label", "RSP  "], ["dim", "(none)"]),
  );
  if (rec.resp_data) body.append(el("pre", "", hexDump(rec.resp_data)));
  // What a FETCH brought is a proactive command: its decode goes under the bytes.
  if (rec.proactive) body.append(renderCat("PROACTIVE COMMAND", rec.proactive));
}

// -- The card's FILES tree -------------------------------------------------------
//
// The server parses the traffic (state.py feeds it to the same CardFileTracker as the
// TUI's) and sends what each exchange touched.  A page keeps the entries by their path
// and nests them by it; the file under the tree's selection is listed in the inspector,
// each of its exchanges going back to the flow's row it was.

const FILES_MIN_WIDTH = 160; // px: a file's name and its counts
const FILE_CONTENT_CAP = 32768; // bytes: no runaway read fills the pane

function fileDisplayPath(entry) {
  return entry.path
    .map((step) => (step.startsWith("AID:") ? `AID ${step.slice(4)}` : step))
    .join("/");
}

function fileNode(entry, children, depth) {
  const key = entry.path.join("/");
  const kids = children.get(key) || [];
  const node = el("div", "file-node");
  node.dataset.path = key; // the record's FILE link scrolls the tree to it by this
  const row = el("div", "file-row");
  row.style.paddingLeft = `${depth * 14 + 4}px`;
  if (kids.length) {
    // Only what has something under it can be opened, as in the TUI's tree.
    const fold = el("button", `file-toggle${filesCollapsed.has(key) ? "" : " open"}`);
    fold.type = "button";
    fold.textContent = filesCollapsed.has(key) ? "▸" : "▾";
    fold.setAttribute("aria-label", filesCollapsed.has(key) ? "Expand" : "Fold");
    fold.onclick = () => {
      if (filesCollapsed.has(key)) filesCollapsed.delete(key);
      else filesCollapsed.add(key);
      renderFiles();
    };
    row.append(fold);
  } else {
    row.append(el("span", "file-toggle spacer", "\u00a0"));
  }
  const label = el(
    "button",
    `file-label${filesSelected === key ? " selected" : ""}${entry.found ? "" : " missing"}`,
  );
  label.type = "button";
  label.title = `${fileDisplayPath(entry)} — click to list its exchanges`;
  label.append(el("span", "file-name", entry.label + (entry.found ? "" : " ✗")));
  const counts = [];
  if (entry.read_count) counts.push(`${entry.read_count}R`);
  if (entry.write_count) counts.push(`${entry.write_count}W`);
  if (counts.length) label.append(el("span", "file-counts", ` · ${counts.join(" ")}`));
  label.onclick = () => showFile(entry);
  row.append(label);
  node.append(row);
  // A directory the user has folded stays folded when more arrives under it.
  if (kids.length && !filesCollapsed.has(key)) {
    for (const kid of kids) node.append(fileNode(kid, children, depth + 1));
  }
  return node;
}

function renderFiles() {
  const body = $("files-body");
  if (!fileEntries.size) {
    body.replaceChildren(
      el("div", "files-empty", "The card's files appear here as the reader selects them."),
    );
    return;
  }
  const children = new Map(); // a directory's path -> what sits under it
  for (const entry of fileEntries.values()) {
    const parent = entry.path.slice(0, -1).join("/");
    if (!children.has(parent)) children.set(parent, []);
    children.get(parent).push(entry);
  }
  const frag = document.createDocumentFragment();
  for (const entry of children.get("") || []) frag.append(fileNode(entry, children, 0));
  body.replaceChildren(frag);
}

// What an exchange did with its bytes, as the detail under the list says it.
const OP_VERBS = { R: "READ", W: "WROTE", S: "SEARCHED FOR" };

function fileOpRow(op) {
  // The row shows the exchange's own decode under the list when clicked; the flow's
  // number it starts with is a link apart, going to the flow's row it was.
  const row = el("div", `file-op sw-${op.sw_severity}`);
  row.title = "Click to show this exchange's own decode; the #number goes to the flow";
  row.onclick = () => toggleOpDetail(op);
  const where =
    op.mode === "bin"
      ? `bin off ${op.offset_or_record.toString(16).toUpperCase().padStart(4, "0")}`
      : `rec #${op.offset_or_record}`;
  const came = op.data ? op.data.split(" ").length : 0;
  const verb = op.op === "R" ? "green" : op.op === "S" ? "cyan" : "warn";
  const num = el("button", "file-op-num");
  num.type = "button";
  num.textContent = `#${op.index}`;
  num.title = `Go to flow #${op.index}`;
  num.onclick = (event) => {
    event.stopPropagation(); // the row's own click shows the decode; this one is the jump
    jumpToFlow(op.index);
  };
  row.append(
    num,
    el("span", "\u00a0\u00a0"),
    el("span", verb, `${op.op} `),
    el("span", "hdr", where),
    el("span", "", `  ${came || op.length}B  `),
    el("span", `sw-${op.sw_severity}`, `${op.sw_hex} ${op.sw_desc}`),
  );
  return row;
}

// The exchange picked in the list: its own bytes and their decode, under the list, for as
// long as it is picked.  The bytes the page has with the entry; what the server read of
// them is asked for and shown as it answers — a later ask supersedes an earlier one's.
function toggleOpDetail(op) {
  opDetail = opDetail === op.index ? null : op.index;
  renderOpDetail();
}

function renderOpDetail() {
  const section = $("file-op-detail");
  if (!section) return;
  section.replaceChildren();
  section.hidden = true;
  const entry = filesSelected === null ? null : fileEntries.get(filesSelected);
  if (!entry || opDetail === null) return;
  const op = entry.ops.find((candidate) => candidate.index === opDetail);
  if (!op) {
    opDetail = null; // the exchange went: cleared away with the traffic
    return;
  }
  section.hidden = false;
  const bytes = op.data ? op.data.split(" ").length : 0;
  if (!bytes) {
    section.append(el("div", "dim", "nothing carried"));
    return;
  }
  section.append(el("div", "label", `${OP_VERBS[op.op] || op.op} (${bytes}B)`));
  section.append(el("pre", "", hexDump(op.data)));
  const token = ++opDetailToken;
  const query = `path=${encodeURIComponent(entry.path.join("/"))}&index=${op.index}`;
  fetch(`/api/op?${query}`)
    .then((response) => response.json())
    .then((detail) => {
      if (token !== opDetailToken) return; // another exchange was picked while this was read
      if (detail.reading) section.append(...fileReading(detail.reading, 0));
      if (detail.note) section.append(el("div", "file-note empty", `(${detail.note})`));
    })
    .catch(() => {}); // the traffic went or the bridge stopped: the bytes stay shown
}

// The content the exchanges left of a file, read again from what they carried: reads
// and writes together, bytes no exchange spoke of as `??` — the TUI's own view of it.  A
// search says where a string was found, not what the file holds, so it is not heard from.
// What the server read of the content by its specification goes with it: a line, the fields.
function fileContentDump(entry) {
  const section = el("div", "file-content");
  const records = new Map(); // record number -> the bytes last known of it
  const known = new Map(); // offset -> byte value
  for (const op of entry.ops) {
    if (op.op === "S" || op.sw_severity === "err" || !op.data) continue;
    const bytes = op.data.split(" ");
    if (op.mode === "rec") records.set(op.offset_or_record, bytes);
    else bytes.forEach((byte, i) => known.set(op.offset_or_record + i, parseInt(byte, 16)));
  }
  const recordMode = entry.structure === "rec" || entry.ops.some((op) => op.mode === "rec");
  if (recordMode) {
    if (!records.size) return null;
    section.append(el("div", "label", "CONTENT (records)"));
    for (const number of [...records.keys()].sort((a, b) => a - b)) {
      const bytes = records.get(number);
      const recLine = el("div", "file-rec");
      recLine.append(el("span", "dim", `REC ${String(number).padStart(2, "0")} ${bytes.length}B  `));
      recLine.append(el("span", "", bytes.join(" ")));
      const decoded = entry.decoded_records[String(number)];
      if (decoded) recLine.append(el("span", "green", `  ${decoded}`));
      section.append(recLine);
      const read = entry.records && entry.records[String(number)];
      if (read) section.append(...fileReading(read, 1));
    }
    return section;
  }
  if (!known.size) return null;
  if (entry.decoded) section.append(el("div", "file-decoded", entry.decoded));
  if (entry.content) section.append(...fileReading(entry.content, 0));
  section.append(el("div", "label", "CONTENT"));
  const highest = Math.min(Math.max(...known.keys()), FILE_CONTENT_CAP);
  const lines = [];
  for (let base = 0; base <= highest; base += 8) {
    const hexes = [];
    const plain = [];
    for (let off = base; off < base + 8; off++) {
      const byte = known.get(off);
      if (byte === undefined) {
        hexes.push("??");
        plain.push(" ");
      } else {
        hexes.push(byte.toString(16).toUpperCase().padStart(2, "0"));
        plain.push(byte >= 0x20 && byte < 0x7f ? String.fromCharCode(byte) : ".");
      }
    }
    lines.push(
      `${base.toString(16).toUpperCase().padStart(4, "0")}  ${hexes.join(" ").padEnd(23)}  ${plain.join("")}`,
    );
  }
  section.append(el("pre", "", lines.join("\n")));
  return section;
}

// What the server read of the content, as the page shows it: the fields, under a heading
// of their own for a whole file (a record's sit under its line), and why it is not whole
// where it is not.
function fileReading(reading, depth) {
  const nodes = [];
  if (reading.fields.length) {
    if (depth === 0) nodes.push(el("div", "label", "DECODED"));
    nodes.push(fileFields(reading.fields, depth));
  }
  if (reading.note) nodes.push(fileNote(reading));
  return nodes;
}

// Decoded fields, field by field: a leaf its name and its value on a row, a container its
// fields under its name.  Text only ever goes in through textContent.
function fileFields(fields, depth) {
  const box = el("div", "file-fields");
  for (const field of fields) {
    const tone = field.dim ? " dim" : "";
    const row = el("div", "tp-item");
    row.style.paddingLeft = `${depth * 14}px`;
    if (field.name) row.append(el("span", `tp-name${tone}`, field.name));
    if (!field.children.length) {
      // A leaf with no value to show says so with a dash, dimmed.
      const none = field.value === null || field.value === undefined;
      row.append(el("span", none ? "tp-val dim" : `tp-val${tone}`, none ? "—" : String(field.value)));
    }
    box.append(row);
    if (field.children.length) box.append(fileFields(field.children, depth + 1));
  }
  return box;
}

function fileNote(reading) {
  // Why a reading is not whole: red where the card's bytes are at fault, dim where nothing is
  // stored in the content, yellow for the rest.
  const tone = reading.status === "error" ? " err" : reading.status === "empty" ? " empty" : "";
  return el("div", `file-note${tone}`, `(${reading.note})`);
}

function showFile(entry) {
  filesSelected = entry ? entry.path.join("/") : null;
  inspectorFace = "file";
  const body = $("inspector-body");
  body.replaceChildren();
  if (!entry) {
    opDetail = null;
    body.textContent = "No file selected.";
    return;
  }
  const title = el("div");
  title.append(el("span", "label", "FILE "), el("span", "cmd", fileDisplayPath(entry)));
  if (entry.name) title.append(el("span", "cmd", ` ${entry.name}`));
  body.append(title);
  if (entry.desc) {
    body.append(line(["dim", `${entry.kind ? `${entry.kind} · ` : ""}${entry.desc}`]));
  }

  // The select's own number goes to its exchange; the counts say what the file has seen.
  const meta = el("div");
  const jump = el("button", "file-jump");
  jump.type = "button";
  jump.textContent = `#${entry.select_index}`;
  jump.title = `Go to flow #${entry.select_index}`;
  jump.onclick = () => jumpToFlow(entry.select_index);
  meta.append(el("span", "dim", "selected at flow "), jump);
  const counts = [];
  if (entry.read_count) counts.push(`${entry.read_count} read${entry.read_count > 1 ? "s" : ""}`);
  if (entry.write_count) counts.push(`${entry.write_count} write${entry.write_count > 1 ? "s" : ""}`);
  if (counts.length) meta.append(el("span", "dim", ` · ${counts.join(" · ")}`));
  if (!entry.found) meta.append(el("span", "err", " · not found"));
  body.append(meta);

  if (entry.ops.length) {
    const ops = el("div", "file-ops");
    for (const op of [...entry.ops].reverse()) ops.append(fileOpRow(op)); // newest first
    body.append(ops);
  } else {
    body.append(el("div", "dim", "No reads or writes on this file yet."));
  }
  const detail = el("div", "file-op-detail");
  detail.id = "file-op-detail";
  detail.hidden = true;
  body.append(detail);
  renderOpDetail();
  const dump = fileContentDump(entry);
  if (dump) body.append(dump);
}

// The record's FILE link: the tree opens every folder above the file, selects it as a
// click on its label does, and is scrolled to it.
function revealFile(entry) {
  for (let i = 1; i <= entry.path.length; i++) {
    filesCollapsed.delete(entry.path.slice(0, i).join("/"));
  }
  showFile(entry);
  renderFiles();
  const key = CSS.escape(entry.path.join("/"));
  const node = $("files-body").querySelector(`[data-path="${key}"]`);
  if (node) node.scrollIntoView({ block: "nearest" });
}

// -- The proactive commands the FETCHes delivered ----------------------------------
//
// The server files every FETCH by the proactive command it delivered (state.py, by the same
// FetchLog as the TUI's) and sends what each FETCH came under.  A page keeps the commands by
// their type, the FETCHes of each newest first — the newest of them, as many as a list holds.
// The command clicked in the pane is listed in the inspector, each of its FETCHes going back to
// its row in the flow, as a file's exchanges do.

function renderProactive() {
  const body = $("proactive-body");
  if (!fetchEntries.size) {
    body.replaceChildren(
      el("div", "files-empty", "The commands the reader FETCHes appear here, each with the FETCHes that delivered it."),
    );
    return;
  }
  const frag = document.createDocumentFragment();
  for (const entry of fetchEntries.values()) frag.append(proactiveNode(entry));
  body.replaceChildren(frag);
}

// One command's row: its name, and how many FETCHes delivered it.  What a FETCH brought that
// was no command is said dim, what reads as none in red.
function proactiveNode(entry) {
  const key = String(entry.type);
  const tone = entry.type === NO_COMMAND ? " quiet" : entry.type === UNREADABLE ? " missing" : "";
  const node = el("div", "file-row");
  node.dataset.type = key; // the record's PROACTIVE COMMAND link scrolls the pane to it by this
  const label = el(
    "button",
    `file-label${proactiveSelected === key ? " selected" : ""}${tone}`,
  );
  label.type = "button";
  label.title = `${entry.name} — click to list the FETCHes that delivered it`;
  label.append(el("span", "file-name", entry.name));
  label.append(el("span", "file-counts", ` · ${entry.count}×`));
  label.onclick = () => {
    showCommand(entry);
    renderProactive(); // the selection is the row's highlight
  };
  node.append(label);
  return node;
}

function fetchRow(ref) {
  // The row shows the FETCH's own bytes and decode under the list when clicked; the flow's
  // number it starts with is a link apart, going to the flow's row it was.
  const row = el("div", `file-op sw-${ref.sw_severity}`);
  row.title = "Click to show this FETCH's own bytes and decode; the #number goes to the flow";
  row.onclick = () => {
    fetchDetail = fetchDetail === ref.index ? null : ref.index;
    renderFetchDetail();
  };
  const num = el("button", "file-op-num");
  num.type = "button";
  num.textContent = `#${ref.index}`;
  num.title = `Go to flow #${ref.index}`;
  num.onclick = (event) => {
    event.stopPropagation(); // the row's own click shows the decode; this one is the jump
    jumpToFlow(ref.index);
  };
  const came = ref.data ? ref.data.split(" ").length : 0;
  row.append(
    num,
    el("span", "\u00a0\u00a0"),
    el("span", "dim", ref.timestamp),
    el("span", "", `  ${came}B  `),
    el("span", `sw-${ref.sw_severity}`, `${ref.sw_hex} ${ref.sw_desc}`),
  );
  return row;
}

// The FETCH picked in the list: its own bytes and what the server read of them, under the
// list, for as long as it is picked.  The bytes and the reading are the page's with the FETCH.
function renderFetchDetail() {
  const section = $("file-op-detail");
  if (!section) return;
  section.replaceChildren();
  section.hidden = true;
  const entry = proactiveSelected === null ? null : fetchEntries.get(proactiveSelected);
  if (!entry || fetchDetail === null) return;
  const ref = entry.fetches.find((candidate) => candidate.index === fetchDetail);
  if (!ref) {
    fetchDetail = null; // the FETCH went: cleared away with the traffic
    return;
  }
  section.hidden = false;
  const bytes = ref.data ? ref.data.split(" ").length : 0;
  if (!bytes) {
    section.append(el("div", "dim", "nothing brought"));
    return;
  }
  section.append(el("div", "label", `FETCHED (${bytes}B)`));
  section.append(el("pre", "", hexDump(ref.data)));
  if (ref.proactive) section.append(renderCat("PROACTIVE COMMAND", ref.proactive));
}

function showCommand(entry) {
  proactiveSelected = entry ? String(entry.type) : null;
  inspectorFace = "command";
  const body = $("inspector-body");
  body.replaceChildren();
  if (!entry) {
    fetchDetail = null;
    body.textContent = "No command selected.";
    return;
  }
  const title = el("div");
  title.append(el("span", "label", "PROACTIVE COMMAND "), el("span", "cmd", entry.name));
  if (entry.type >= 0) {
    title.append(el("span", "dim", ` (type ${entry.type.toString(16).toUpperCase().padStart(2, "0")})`));
  }
  body.append(title);

  // How many FETCHes delivered it, and where in the flow the first and the last of them were:
  // numbers that go to their rows, as the ones the list starts its rows with do.
  const meta = el("div");
  meta.append(el("span", "", `fetched ${entry.count === 1 ? "once" : `${entry.count} times`}`));
  const oldest = entry.fetches[entry.fetches.length - 1];
  const newest = entry.fetches[0];
  for (const [said, ref] of [["first", oldest], ["last", newest]]) {
    if (!ref) continue;
    meta.append(el("span", "dim", ` · ${said} at flow `));
    const jump = el("button", "file-jump");
    jump.type = "button";
    jump.textContent = `#${ref.index}`;
    jump.title = `Go to flow #${ref.index}`;
    jump.onclick = () => jumpToFlow(ref.index);
    meta.append(jump);
  }
  body.append(meta);
  if (entry.count > entry.fetches.length) {
    body.append(el("div", "dim", `the newest ${entry.fetches.length} of them are listed`));
  }

  if (entry.fetches.length) {
    const fetches = el("div", "file-ops");
    for (const ref of entry.fetches) fetches.append(fetchRow(ref)); // newest first
    body.append(fetches);
  }
  const detail = el("div", "file-op-detail");
  detail.id = "file-op-detail";
  detail.hidden = true;
  body.append(detail);
  renderFetchDetail();
}

// The record's PROACTIVE COMMAND link: the pane selects the command as a click on its label
// does, and is scrolled to it.
function revealCommand(entry) {
  showCommand(entry);
  renderProactive();
  const node = $("proactive-body").querySelector(`[data-type="${entry.type}"]`);
  if (node) node.scrollIntoView({ block: "nearest" });
}

function jumpToFlow(index) {
  const position = view.findIndex((rec) => rec.index === index);
  if (position === -1) {
    showNotice(`Flow #${index} is not in the table (filtered out, or gone)`);
    return;
  }
  setFollow(false);
  selectRow(position); // the inspector comes to the exchange, as in the TUI
}

// -- Moving through the rows with the keys, as through the TUI's ------------------
//
// Nothing selected, the start is the newest row, where the TUI's cursor is while it
// follows.  On the newest row the rows are followed; off it, they are left alone.

function step(to) {
  if (!view.length) return;
  const last = view.length - 1;
  const found = selected === null ? -1 : view.findIndex((rec) => rec.index === selected);
  const current = found === -1 ? last : found;
  let position;
  if (to === "start") position = 0;
  else if (to === "end") position = last;
  else position = Math.min(last, Math.max(0, current + to));
  selectRow(position);
}

function page() {
  const shown = $("apdu-table-wrap").clientHeight - HEADER_HEIGHT;
  return Math.max(1, Math.floor(shown / ROW_HEIGHT) - 1);
}

function selectRow(position) {
  showRecord(view[position]);
  setFollow(position === view.length - 1);
  if (follow) {
    scrollToEnd();
    return;
  }
  // The row is brought into view, under the column names.  Rendered first, so that the
  // scroll reaches as far as the whole view: rows may have come in since the last rendering.
  renderWindow();
  const wrap = $("apdu-table-wrap");
  const top = HEADER_HEIGHT + (position - lineOrigin) * ROW_HEIGHT; // where the row is, as the table scrolls
  if (top < wrap.scrollTop + HEADER_HEIGHT) {
    wrap.scrollTop = top - HEADER_HEIGHT; // above the rows in view, or behind the names
  } else if (top + ROW_HEIGHT > wrap.scrollTop + wrap.clientHeight) {
    wrap.scrollTop = top + ROW_HEIGHT - wrap.clientHeight;
  }
  renderWindow();
}

// -- The event log ---------------------------------------------------------------

function logLine(rec) {
  const message =
    rec.kind === "RESET" ? "sev-reset" : rec.kind === "DEBUG" ? "sev-debug" : `sev-${rec.severity}`;
  return line(
    ["dim", rec.timestamp],
    ["", " "],
    [`badge-${rec.kind.toLowerCase()}`, `[${rec.kind.padEnd(6)}]`],
    ["", " "],
    [message, rec.message],
  );
}

function addLog(rec) {
  const log = $("event-log");
  // Stay with the end, unless the user scrolled up to read.
  const atBottom = log.scrollHeight - log.scrollTop - log.clientHeight < 24;
  log.append(logLine(rec));
  while (log.children.length > MAX_LOG_LINES) log.firstChild.remove();
  if (atBottom) log.scrollTop = log.scrollHeight;
}

function clearRecords() {
  records.clear();
  view = [];
  viewChanged = true;
  lineOrigin = 0;
  fileEntries.clear(); // what the traffic said about the card's files goes with it
  filesSelected = null;
  filesCollapsed.clear();
  renderFiles();
  fetchEntries.clear(); // and what it said about the FETCHes
  proactiveSelected = null;
  fetchDetail = null;
  renderProactive();
  showRecord(null);
  renderWindow();
}

function clearLog() {
  $("event-log").replaceChildren();
}

// -- Commands --------------------------------------------------------------------

async function request(path, body) {
  const response = await fetch(
    path,
    body === undefined
      ? {}
      : {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        },
  );
  const data = await response.json().catch(() => null);
  if (!response.ok) throw new Error((data && data.error) || `${response.status} ${response.statusText}`);
  return data;
}

function command(action, fields = {}) {
  return request("/api/command", { action, ...fields }).catch((error) => showNotice(error.message));
}

let noticeTimer = 0;

function showNotice(message) {
  const notice = $("notice");
  notice.textContent = message;
  notice.hidden = false;
  clearTimeout(noticeTimer);
  noticeTimer = setTimeout(() => {
    notice.hidden = true;
  }, 5000);
}

function ask(dialog, choices) {
  // Show the dialog until one of its buttons picks a choice; Esc picks none.
  return new Promise((resolve) => {
    let choice = null;
    dialog.addEventListener("close", () => resolve(choice), { once: true });
    for (const [button, value] of choices) {
      button.onclick = () => {
        choice = value;
        dialog.close();
      };
    }
    dialog.showModal();
    choices[0][0].focus();
  });
}

function saveDialog(capture) {
  // Resolve true once the capture is written.  An error keeps the dialog open to show it.
  const dialog = $("save-dialog");
  const input = $("save-path");
  const status = $("save-status");
  return new Promise((resolve) => {
    let saved = false;
    const showStatus = (level, message) => {
      status.className = `dialog-status status-${level}`;
      status.textContent = message;
    };
    dialog.addEventListener("close", () => resolve(saved), { once: true });
    const refresh = async () => {
      const path = input.value;
      try {
        const check = await request(`/api/capture/check?path=${encodeURIComponent(path)}`);
        if (path === input.value) showStatus(check.level, check.message);
      } catch (error) {
        if (path === input.value) showStatus("err", error.message);
      }
    };
    const confirm = async () => {
      try {
        const result = await request("/api/command", {
          action: "save_capture",
          path: input.value,
        });
        saved = true;
        showNotice(`Session capture saved to ${result.path}`);
        dialog.close();
      } catch (error) {
        showStatus("err", error.message);
      }
    };
    $("save-summary").textContent = capture.summary;
    input.value = capture.save_path;
    // Checked as the path is typed, as the TUI's dialog does.
    input.oninput = () => refresh();
    input.onkeydown = (event) => {
      if (event.key === "Enter") {
        event.preventDefault();
        confirm();
      }
    };
    $("save-confirm").onclick = confirm;
    $("save-cancel").onclick = () => dialog.close();
    dialog.showModal();
    input.focus();
    input.select();
    refresh();
  });
}

async function openSaveDialog() {
  const capture = await request("/api/capture");
  if (capture.is_live) {
    showNotice(`Capture is already recording to ${capture.path}`);
    return;
  }
  await saveDialog(capture);
}

function loadDialog(capture) {
  // Resolve true once the capture's exchanges are read in.  An error keeps the dialog
  // open to show it; the exchanges themselves arrive on the event stream, as live ones.
  const dialog = $("load-dialog");
  const input = $("load-path");
  const status = $("load-status");
  return new Promise((resolve) => {
    let loaded = false;
    const showStatus = (level, message) => {
      status.className = `dialog-status status-${level}`;
      status.textContent = message;
    };
    dialog.addEventListener("close", () => resolve(loaded), { once: true });
    const refresh = async () => {
      const path = input.value;
      try {
        const check = await request(`/api/load/check?path=${encodeURIComponent(path)}`);
        if (path === input.value) showStatus(check.level, check.message);
      } catch (error) {
        if (path === input.value) showStatus("err", error.message);
      }
    };
    const confirm = async () => {
      try {
        const result = await request("/api/command", {
          action: "load_capture",
          path: input.value,
        });
        loaded = true;
        let said = `Loaded ${result.loaded} APDUs from ${result.path}`;
        if (result.skipped) said += ` (${result.skipped} packets passed over)`;
        showNotice(said);
        dialog.close();
      } catch (error) {
        showStatus("err", error.message);
      }
    };
    $("load-summary").textContent =
      "The file's exchanges land in the flow and the FILES tree, and are kept as part " +
      "of the session; whatever follows — live traffic among it — comes after them.";
    input.value = capture.load_path || "";
    // Checked as the path is typed, as the save dialog's is.
    input.oninput = () => refresh();
    input.onkeydown = (event) => {
      if (event.key === "Enter") {
        event.preventDefault();
        confirm();
      }
    };
    $("load-confirm").onclick = confirm;
    $("load-cancel").onclick = () => dialog.close();
    dialog.showModal();
    input.focus();
    refresh();
  });
}

async function openLoadDialog() {
  const capture = await request("/api/capture");
  if (capture.is_live) {
    showNotice(`Capture is recording to ${capture.path} — live traffic only`);
    return;
  }
  await loadDialog(capture);
}

// -- The swSIM connection -----------------------------------------------------------
//
// The dialog holds the address a swSIM dials into: what the bridge listens on.  Connect
// listens on it, Disconnect stops listening (dropping a swSIM connected, whose process
// must dial in again).  An address the server cannot take — one taken, most likely —
// keeps the dialog open to show why; how the server then is arrives with the next state.

const SWSIM_DEFAULT_HOST = "127.0.0.1";
const SWSIM_DEFAULT_PORT = "37324";

function swsimSummary(s) {
  // What the link is now, as the TUI's dialog says it.
  if (!s) return "";
  if (s.swsim_connected) {
    return `swSIM connected from ${s.swsim_peer}; listening on ${s.server_host}:${s.server_port}.`;
  }
  if (s.server_running) {
    return `Listening on ${s.server_host}:${s.server_port}; no swSIM on slot ${s.slot} yet.`;
  }
  let text = `Not listening — swSIM offline on ${s.server_host}:${s.server_port}.`;
  if (s.swsim_error) text += ` Last failure: ${s.swsim_error}`;
  return text;
}

function swsimEnteredAddress() {
  // The two boxes as parsed, as far as the page can tell on its own; throws with why not.
  const host = $("swsim-host").value.trim();
  const port = $("swsim-port").value.trim();
  if (host && !/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    throw new Error(`${host} is not an IPv4 address`);
  }
  if (port) {
    const number = Number(port);
    if (!Number.isInteger(number) || number < 1 || number > 65535) {
      throw new Error(`Port must be in 1..65535, got ${port}`);
    }
  }
  return { host: host || SWSIM_DEFAULT_HOST, port: port || SWSIM_DEFAULT_PORT };
}

function swsimDialog() {
  const dialog = $("swsim-dialog");
  const host = $("swsim-host");
  const port = $("swsim-port");
  const status = $("swsim-dialog-status");
  const showStatus = (level, message) => {
    status.className = `dialog-status status-${level}`;
    status.textContent = message;
  };
  dialog.addEventListener("close", () => {
    host.oninput = null;
    port.oninput = null;
  }, { once: true });
  const refresh = () => {
    // What listening on the entered address would do, checked as it is typed.
    try {
      const address = swsimEnteredAddress();
      showStatus("dim", `Will listen on ${address.host}:${address.port} — the address a swSIM dials into`);
    } catch (error) {
      showStatus("err", error.message);
    }
  };
  const confirm = async (listen) => {
    let address;
    try {
      address = swsimEnteredAddress();
    } catch (error) {
      showStatus("err", error.message);
      return;
    }
    try {
      await request("/api/command", {
        action: "swsim_config",
        host: host.value.trim(),
        port: port.value.trim(),
        listen,
      });
      const where = `${address.host}:${address.port}`;
      showNotice(
        listen
          ? `swICC server listening on ${where}`
          : `swSIM offline — nothing listens on ${where}`,
      );
      dialog.close();
    } catch (error) {
      // The server took nothing: it is stopped, the link offline, and the error stays
      // here to be corrected.
      showStatus("err", error.message);
    }
  };
  $("swsim-summary").textContent = swsimSummary(lastState);
  host.value = lastState ? lastState.server_host : SWSIM_DEFAULT_HOST;
  port.value = lastState ? String(lastState.server_port) : SWSIM_DEFAULT_PORT;
  host.oninput = () => refresh();
  port.oninput = () => refresh();
  for (const input of [host, port]) {
    input.onkeydown = (event) => {
      if (event.key === "Enter") {
        event.preventDefault();
        confirm(true);
      }
    };
  }
  $("swsim-connect").onclick = () => confirm(true);
  $("swsim-disconnect").onclick = () => confirm(false);
  $("swsim-cancel").onclick = () => dialog.close();
  dialog.showModal();
  host.focus();
  host.select();
  refresh();
}

function timeoutDialog() {
  // Like the swSIM dialog: what is in effect is said first, and a refusal by the server
  // stays here to be corrected.
  const dialog = $("timeout-dialog");
  const input = $("timeout-ms");
  const status = $("timeout-status");
  const showStatus = (level, message) => {
    status.className = `dialog-status status-${level}`;
    status.textContent = message;
  };
  const refresh = () => {
    const text = input.value.trim();
    if (!text) {
      showStatus("dim", "Clears the timeout: the next link sets none.");
      return;
    }
    const ms = Number(text);
    if (!Number.isInteger(ms) || ms < 1000 || ms > 60000) {
      showStatus("err", `Milliseconds in 1000..60000, or empty to clear — got ${text}`);
    } else {
      showStatus("dim", "Will set on the device now, or on the next link.");
    }
  };
  const confirm = async () => {
    const text = input.value.trim();
    try {
      await request("/api/command", { action: "set_timeout", ms: text });
      showNotice(text ? `Proxy wait timeout: ${text} ms` : "Proxy wait timeout cleared");
      dialog.close();
    } catch (error) {
      showStatus("err", error.message);
    }
  };
  const set = lastState && lastState.timeout_ms != null ? lastState.timeout_ms : null;
  $("timeout-summary").textContent =
    set !== null ? `${set} ms is set; empty clears it.` : "The device's own default is in effect; empty leaves it so.";
  input.value = set !== null ? String(set) : "";
  input.oninput = () => refresh();
  input.onkeydown = (event) => {
    if (event.key === "Enter") {
      event.preventDefault();
      confirm();
    }
  };
  $("timeout-set").onclick = confirm;
  $("timeout-cancel").onclick = () => dialog.close();
  dialog.showModal();
  input.focus();
  input.select();
  refresh();
}

function openKeysDialog() {
  // The menus as the bar has them, plus the keys that no row runs.
  const groups = $("keys-groups");
  const extras = el("div", "keys-group");
  extras.append(el("h3", "", "Elsewhere"));
  const extraList = el("ul");
  for (const [key, what] of EXTRA_KEYS) {
    const li = el("li");
    li.append(el("span", "keys-what", what), el("kbd", "", key));
    extraList.append(li);
  }
  extras.append(extraList);
  groups.replaceChildren(
    ...MENUS.map((menu) => {
      const group = el("div", "keys-group");
      group.append(el("h3", "", menu.label));
      const list = el("ul");
      for (const item of menu.items) {
        if (!item) continue;
        const li = el("li");
        const what = el("span", "keys-what");
        if (item.check) what.append(el("span", "ok", "✓ "), document.createTextNode(item.label));
        else what.textContent = item.label;
        li.append(what);
        if (item.key) li.append(el("kbd", "", item.key));
        list.append(li);
      }
      group.append(list);
      return group;
    }),
    extras,
  );
  $("keys-dialog").showModal();
}

async function quit() {
  // The list of devices may have no way back (nothing to go back to trying), so it is no bar
  // to quitting: the question about the session, where one is needed, comes up over it.
  if (stopped || (dialogOpen() && !deviceListAlone())) return;
  const capture = await request("/api/capture");
  if (capture.has_unsaved) {
    $("quit-summary").textContent = capture.summary;
    const choice = await ask($("quit-dialog"), [
      [$("quit-save"), "save"],
      [$("quit-discard"), "discard"],
      [$("quit-cancel"), null],
    ]);
    if (choice === null || (choice === "save" && !(await saveDialog(capture)))) return;
  }
  await request("/api/command", { action: "quit" });
}

function onStopped() {
  stopped = true;
  events.close();
  setConnection("stopped");
  closeMenu();
  if ($("device-dialog").open) $("device-dialog").close();
  const controls =
    "#controls-panel button:not(.ctrl-tab):not(.ctrl-view-btn), #act-quit, #act-clear, #act-clear-log, #menubar button";
  for (const button of document.querySelectorAll(controls)) {
    button.disabled = true;
  }
}

function setConnection(mode) {
  const badge = $("connection");
  badge.className = `connection ${mode}`;
  badge.textContent = {
    connected: "● live",
    reconnecting: "connection lost — retrying…",
    stopped: "bridge stopped",
  }[mode];
}

// -- Choosing a BLE device ---------------------------------------------------------
//
// The dialog is up exactly while the bridge wants a choice: it says so in its state
// (`ble_choosing`) and lists what the scan found (`ble_devices`).  A row clicked is asked
// for by its address, and how that went comes back with the next state.

let shownDevices = null; // the rows as last built: which devices, in what order
let devicePicked = false; // a row was asked for; how that went is still to come

function deviceStatusParts(s) {
  // One line on what is going on: the last error, the link being made, or the scan.
  if (s.ble_error) {
    const parts = [["err", s.ble_error]];
    if (s.ble_device) {
      parts.push(["dim", ` — still trying ${s.ble_device}, or choose another`]);
    }
    return parts;
  }
  if (s.ble_state === "CONNECTED") {
    return [["dim", `Linked to ${s.ble_device}. Choose another to switch.`]];
  }
  if (s.ble_device) return [["warn", `Connecting to ${s.ble_device}…`]];
  if (!s.ble_devices.length) {
    return [["dim", "Scanning… no device found yet. Is it switched on?"]];
  }
  const count = s.ble_devices.length;
  return [["dim", `Scanning… ${count} device${count === 1 ? "" : "s"} found`]];
}

function deviceRow(d) {
  const row = el("button", d.candidate ? "device-row candidate" : "device-row");
  row.type = "button";
  row.setAttribute("role", "option");
  row.dataset.address = d.address;
  row.append(
    el("span", "device-mark", d.candidate ? "●" : ""),
    el("span", "device-name", d.name),
    el("span", "device-addr", d.address),
    el("span", "device-rssi", `${d.rssi} dBm`),
  );
  return row;
}

function renderDevices(s) {
  const dialog = $("device-dialog");
  if (!s.ble_choosing) {
    if (dialog.open) {
      dialog.close();
      shownDevices = null;
    }
    return;
  }
  if (s.ble_error || s.ble_state === "CHOOSING") devicePicked = false;
  if (!dialog.open) {
    shownDevices = null;
    dialog.showModal();
  }
  $("device-status").replaceChildren(line(...deviceStatusParts(s)));
  // Back only where there is a device to go back to trying; else a choice, Offline, or
  // `q` is the way out.
  $("device-close").hidden = !s.ble_device;
  // No link wanted: the button says which of the two it would end, and is always there.
  $("device-offline").textContent = s.ble_state === "CONNECTED" ? "Disconnect" : "Offline";
  $("device-hint").textContent = s.ble_device
    ? "Click a device to connect · ↑ ↓ move · Esc to go back"
    : "Click a device to connect · ↑ ↓ move · Offline needs no device · q to quit";

  const list = $("device-list");
  // Rows are rebuilt when what is listed or its order changes, not as the signal moves on.
  const key = s.ble_devices.map((d) => `${d.address}|${d.name}|${d.candidate}`).join("\n");
  if (key !== shownDevices) {
    shownDevices = key;
    const focused = document.activeElement?.closest?.(".device-row")?.dataset.address;
    list.replaceChildren(...s.ble_devices.map(deviceRow));
    // The arrows and Enter work from a row: one has the focus from the first moment on.
    (focused ? list.querySelector(`[data-address="${CSS.escape(focused)}"]`) : null)?.focus();
    if (!list.contains(document.activeElement)) list.querySelector(".device-row")?.focus();
  }
  for (const d of s.ble_devices) {
    const rssi = list.querySelector(`[data-address="${CSS.escape(d.address)}"] .device-rssi`);
    if (rssi) rssi.textContent = `${d.rssi} dBm`;
  }
}

async function chooseDevice(address) {
  if (devicePicked) return;
  devicePicked = true;
  try {
    await request("/api/command", { action: "choose_device", address });
  } catch (error) {
    devicePicked = false;
    showNotice(error.message);
  }
}

function putDevicesAway() {
  // Only a device to go back to lets the list go; the bridge knows, and keeps it up else.
  command("hide_devices");
}

// -- The menu bar -----------------------------------------------------------------
//
// The TUI's menu bar (tui/widgets/menu_bar.py) in a plain DOM: one dropdown per menu
// title, over the actions the keys already reach.  The rows name the action and the key
// that runs it without the menu; a row with a check says so from the state as it is
// (syncMenuChecks).  The menus are built here rather than written out in index.html, so
// the Help dialog reads the same list the bar shows.

const MENUS = [
  {
    id: "file",
    label: "File",
    items: [
      {
        label: "Save capture…",
        key: "Ctrl+S",
        run: () => openSaveDialog().catch((error) => showNotice(error.message)),
      },
      {
        label: "Load capture…",
        key: "Ctrl+O",
        run: () => openLoadDialog().catch((error) => showNotice(error.message)),
      },
      null,
      { label: "Quit", key: "q", run: () => quit().catch((error) => showNotice(error.message)) },
    ],
  },
  {
    id: "view",
    label: "View",
    items: [
      { label: "APDU Flow", key: "o", check: "apduFlow", run: () => toggleApduFlow() },
      { label: "Inspector", key: "i", check: "inspector", run: () => toggleInspector() },
      { label: "Files", key: "e", check: "files", run: () => toggleFiles() },
      {
        label: "Proactive commands",
        key: "Shift+P",
        check: "proactive",
        run: () => toggleProactive(),
      },
      { label: "Event Log", key: "l", check: "log", run: () => toggleEventLog() },
      null,
      { label: "Swap sides", key: "x", run: () => swapWorkspace() },
      { label: "Follow newest", key: "s", check: "follow", run: () => toggleFollow() },
    ],
  },
  {
    id: "bridge",
    label: "Bridge",
    items: [
      { label: "Ping", key: "p", run: () => command("ping") },
      { label: "Sync ATR", key: "a", run: () => command("sync_atr") },
      { label: "Reconnect", key: "r", run: () => command("reconnect") },
      { label: "Choose device…", key: "d", run: () => command("show_devices") },
      { label: "swSIM connection…", key: "w", run: () => swsimDialog() },
      { label: "Cycle mode", key: "m", run: () => command("cycle_mode") },
      { label: "Fallback passthrough", check: "fallback", run: () => command("toggle_fallback") },
    ],
  },
  {
    id: "settings",
    label: "Settings",
    items: [
      {
        label: "Auto-sync ATR on connect",
        check: "syncAtr",
        run: () => command("toggle_sync_atr"),
      },
      { label: "Verbose debug logging", check: "verbose", run: () => toggleVerbose() },
      { label: "Proxy wait timeout…", run: () => timeoutDialog() },
    ],
  },
  {
    id: "session",
    label: "Session",
    items: [
      { label: "Clear APDU flow", key: "c", run: () => command("clear_records") },
      { label: "Clear event log", key: "Shift+C", run: () => command("clear_log") },
    ],
  },
  {
    id: "help",
    label: "Help",
    items: [{ label: "Keyboard shortcuts", run: () => openKeysDialog() }],
  },
];

// Keys of their own that no menu row runs, for the shortcuts dialog alone.
const EXTRA_KEYS = [
  ["1–9", "Controls tab"],
  ["t", "ATR box"],
  ["Esc", "APDU table"],
];

let openMenu = null; // id of the menu that is down, if any

function initMenubar() {
  const bar = $("menubar");
  for (const menu of MENUS) {
    const wrap = el("div", "menu-wrap");
    const btn = el("button", "menu-btn", menu.label);
    btn.type = "button";
    btn.id = `menu-btn-${menu.id}`;
    btn.setAttribute("aria-haspopup", "true");
    btn.setAttribute("aria-expanded", "false");
    const list = el("div", "menu");
    list.id = `menu-${menu.id}`;
    list.setAttribute("role", "menu");
    list.setAttribute("aria-label", menu.label);
    list.hidden = true;
    for (const item of menu.items) {
      if (!item) {
        list.append(el("div", "menu-sep"));
        continue;
      }
      const row = el("button", "menu-item");
      row.type = "button";
      row.setAttribute("role", item.check ? "menuitemcheckbox" : "menuitem");
      row.append(el("span", "menu-check", ""), el("span", "menu-label", item.label));
      if (item.key) row.append(el("span", "menu-key", item.key));
      if (item.check) row.dataset.check = item.check;
      row.onclick = () => {
        closeMenu();
        item.run();
      };
      list.append(row);
    }
    btn.onclick = () => (openMenu === menu.id ? closeMenu() : openMenuId(menu.id));
    // With one menu down, pointing at another title puts it up instead, as menus do.
    btn.onmouseenter = () => {
      if (openMenu && openMenu !== menu.id) openMenuId(menu.id);
    };
    wrap.append(btn, list);
    bar.append(wrap);
  }
  document.addEventListener("click", (event) => {
    if (openMenu && !(event.target instanceof Element && event.target.closest(".menu-wrap"))) {
      closeMenu();
    }
  });
  document.addEventListener("keydown", (event) => {
    if (event.key !== "Escape" || !openMenu) return;
    const btn = $(`menu-btn-${openMenu}`);
    closeMenu();
    btn.focus();
  });
  syncMenuChecks();
}

function openMenuId(id) {
  closeMenu();
  openMenu = id;
  const btn = $(`menu-btn-${id}`);
  btn.classList.add("open");
  btn.setAttribute("aria-expanded", "true");
  $(`menu-${id}`).hidden = false;
  syncMenuChecks();
}

function closeMenu() {
  if (!openMenu) return;
  const btn = $(`menu-btn-${openMenu}`);
  btn.classList.remove("open");
  btn.setAttribute("aria-expanded", "false");
  $(`menu-${openMenu}`).hidden = true;
  openMenu = null;
}

function syncMenuChecks() {
  // What the checkable rows say, read off the page and the state as both are now.
  const on = {
    apduFlow: apduFlowVisible(),
    inspector: !$("inspector-panel").classList.contains("hidden"),
    files: filesVisible(),
    proactive: proactiveVisible(),
    log: !$("event-panel").classList.contains("hidden"),
    follow,
    fallback: !!(lastState && lastState.fallback_passthrough),
    syncAtr: !!(lastState && lastState.sync_atr),
    verbose: !!(lastState && lastState.verbose),
  };
  for (const row of document.querySelectorAll(".menu-item[data-check]")) {
    const checked = !!on[row.dataset.check];
    row.setAttribute("aria-checked", String(checked));
    row.querySelector(".menu-check").textContent = checked ? "✓" : "";
  }
}

function toggleVerbose() {
  command("set_verbose", { enabled: !(lastState && lastState.verbose) });
}

// -- The panels' sizes & workspace orientation ----------------------------------------
//
// Five splitters divide the workspace:
//   - #controls-split (x): between Controls and APDU Flow, sizing --controls-width
//   - #inspector-split (y): inside APDU Flow above the embedded Inspector, sizing --inspector-height
//   - #files-split (x): beside the side column, sizing --files-width
//   - #side-split (y): inside the side column above the PROACTIVE CMDS pane, sizing
//     --proactive-height
//   - #log-split (y): above the Event Log, sizing --log-height
// Controls is always present (default on the left, swappable with APDU Flow via `x`).
// APDU Flow can be toggled with `o`; Inspector is embedded inside it and only toggleable (`i`)
// while APDU Flow is visible; so are the FILES tree (`e`) and the proactive commands (`Shift+P`)
// in the side column beside it.

const CONTROL_SIDE_STORAGE = "swicc.controlsSide";
const CONTROLS_MIN = 300; // px: comfortable width for wrapped tabs and multi-row forms
const APDU_MIN = 360; // px: what APDU Flow keeps beside Controls
const INSPECTOR_MIN_HEIGHT = 110; // px: title + several hex dump lines
const APDU_TABLE_MIN_HEIGHT = 120; // px: header + several APDU rows
const FILES_MIN_HEIGHT = 64; // px: the FILES tree's title and two rows
const PROACTIVE_MIN_HEIGHT = 64; // px: the PROACTIVE CMDS pane's title and two rows
const LOG_MIN = 60; // px: the log's title and two lines
const WORKSPACE_MIN = 220; // px: keeps workspace usable when dragging Event Log tall

let controlsOnLeft = true;
let controlsWidth = null; // px Controls was dragged to; null while stylesheet default applies
let inspectorHeight = null; // px embedded Inspector was dragged to; null while default applies
let filesWidth = null; // px the FILES tree was dragged to; null while stylesheet default applies
let proactiveHeight = null; // px the PROACTIVE CMDS pane was dragged to; null while default applies
let logHeight = null; // px Event Log was dragged to; null while stylesheet default applies

const between = (value, low, high) => Math.max(low, Math.min(value, high));
const apduFlowVisible = () => !$("apdu-panel").classList.contains("hidden");
const filesVisible = () => !$("files-panel").classList.contains("hidden");
const proactiveVisible = () => !$("proactive-panel").classList.contains("hidden");

function controlsWidthMax() {
  const workspace = $("workspace");
  const style = getComputedStyle(workspace);
  const inner = workspace.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
  return Math.max(CONTROLS_MIN, inner - 8 - APDU_MIN);
}

function inspectorHeightMax() {
  const room = $("apdu-table-wrap").offsetHeight + $("inspector-panel").offsetHeight;
  return Math.max(INSPECTOR_MIN_HEIGHT, room - APDU_TABLE_MIN_HEIGHT);
}

function filesWidthMax() {
  // The tree never takes what the table and the inspector keep beside it.
  return Math.max(FILES_MIN_WIDTH, $("apdu-main").clientWidth - 8 - APDU_MIN);
}

function proactiveHeightMax() {
  // The commands never take what the FILES tree above them keeps.
  return Math.max(PROACTIVE_MIN_HEIGHT, $("apdu-side").clientHeight - FILES_MIN_HEIGHT);
}

function logHeightMax() {
  const room = $("event-panel").offsetHeight + $("workspace").clientHeight;
  return Math.max(LOG_MIN, room - WORKSPACE_MIN);
}

function applySizes() {
  if (controlsWidth !== null && apduFlowVisible()) {
    $("workspace").style.setProperty(
      "--controls-width",
      `${between(controlsWidth, CONTROLS_MIN, controlsWidthMax())}px`,
    );
  }
  if (
    inspectorHeight !== null &&
    apduFlowVisible() &&
    !$("inspector-panel").classList.contains("hidden")
  ) {
    $("inspector-panel").style.setProperty(
      "--inspector-height",
      `${between(inspectorHeight, INSPECTOR_MIN_HEIGHT, inspectorHeightMax())}px`,
    );
  }
  if (logHeight !== null && !$("event-panel").classList.contains("hidden")) {
    $("event-panel").style.setProperty("--log-height", `${between(logHeight, LOG_MIN, logHeightMax())}px`);
  }
  if (filesWidth !== null && apduFlowVisible() && filesVisible()) {
    $("apdu-main").style.setProperty(
      "--files-width",
      `${between(filesWidth, FILES_MIN_WIDTH, filesWidthMax())}px`,
    );
  }
  if (proactiveHeight !== null && apduFlowVisible() && proactiveVisible()) {
    $("proactive-panel").style.setProperty(
      "--proactive-height",
      `${between(proactiveHeight, PROACTIVE_MIN_HEIGHT, proactiveHeightMax())}px`,
    );
  }
}

// Dragging ``splitter`` along ``axis`` ("x", "y") gives ``panel`` the size it had where the
// drag began plus ``direction() * (pointer - origin)``: +1 when ``panel`` sits before the
// splitter (left/above), -1 when ``panel`` sits after it (right/below).
function draggable(splitter, panel, axis, resize, { direction = () => -1 } = {}) {
  const along = axis === "x" ? "clientX" : "clientY";
  const length = axis === "x" ? "width" : "height";
  let origin = 0; // where the pointer went down, along the axis
  let size = 0; // the panel's size then

  splitter.addEventListener("pointerdown", (event) => {
    if (event.button !== 0) return;
    event.preventDefault(); // the drag selects no text, and takes the focus from nothing
    splitter.setPointerCapture(event.pointerId);
    splitter.classList.add("dragging");
    origin = event[along];
    size = panel.getBoundingClientRect()[length];
  });
  splitter.addEventListener("pointermove", (event) => {
    if (!splitter.hasPointerCapture(event.pointerId)) return;
    resize(Math.round(size + direction() * (event[along] - origin)));
  });
  // Let go of, or cancelled: the capture ends with the drag.
  const end = () => splitter.classList.remove("dragging");
  splitter.addEventListener("pointerup", end);
  splitter.addEventListener("pointercancel", end);
}

draggable(
  $("controls-split"),
  $("controls-panel"),
  "x",
  (width) => {
    controlsWidth = width;
    applySizes();
  },
  { direction: () => (controlsOnLeft ? 1 : -1) },
);
$("controls-split").addEventListener("dblclick", () => {
  controlsWidth = null;
  $("workspace").style.removeProperty("--controls-width");
});
draggable($("inspector-split"), $("inspector-panel"), "y", (height) => {
  inspectorHeight = height;
  applySizes();
});
$("inspector-split").addEventListener("dblclick", () => {
  inspectorHeight = null;
  $("inspector-panel").style.removeProperty("--inspector-height");
});
// The FILES tree sits after its splitter: dragging left grows it.
draggable($("files-split"), $("files-panel"), "x", (width) => {
  filesWidth = width;
  applySizes();
});
$("files-split").addEventListener("dblclick", () => {
  filesWidth = null;
  $("apdu-main").style.removeProperty("--files-width");
});
// The PROACTIVE CMDS pane sits under its splitter: dragging up grows it.
draggable($("side-split"), $("proactive-panel"), "y", (height) => {
  proactiveHeight = height;
  applySizes();
});
$("side-split").addEventListener("dblclick", () => {
  proactiveHeight = null;
  $("proactive-panel").style.removeProperty("--proactive-height");
});
draggable($("log-split"), $("event-panel"), "y", (height) => {
  logHeight = height;
  applySizes();
});
window.addEventListener("resize", applySizes);

// -- Wiring ----------------------------------------------------------------------

for (const button of document.querySelectorAll(".filter-btn")) {
  button.onclick = () => {
    kindFilter = button.dataset.kind;
    for (const other of document.querySelectorAll(".filter-btn")) {
      other.classList.toggle("selected", other === button);
    }
    rebuildView();
  };
}

let searchTimer = 0;
$("apdu-search").oninput = (event) => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => {
    query = event.target.value.trim();
    rebuildView();
  }, 150);
};

$("apdu-rows").onclick = (event) => {
  const row = event.target.closest(".row[data-index]");
  if (row) showRecord(records.get(Number(row.dataset.index)));
};

// Scrolled away from the latest row, the table stops following it; back at the end, it
// follows again.  By where the table is once the scroll is heard, not by whose it was said
// to be: a scroll of the table's own and one of the user's in the same frame are one event,
// heard after both.  What is told apart is the table's own scroll, not moved since: the
// end may have gone from under it (the status cards filled in), and it is still following.
$("apdu-table-wrap").addEventListener("scroll", () => {
  const wrap = $("apdu-table-wrap");
  requestRender();
  if (follow && wrap.scrollTop === ownScrollTop) return;
  setFollow(atEnd(wrap));
});

new ResizeObserver(() => {
  // The window holds as many rows as fit: measured again from scratch.  By the table's outer
  // box: a scrollbar come or gone is no resize of the table, and is not one of the rows.
  viewChanged = true;
  if (follow) scrollToEnd();
  else renderWindow();
}).observe($("apdu-table-wrap"), { box: "border-box" });

$("btn-follow").onclick = toggleFollow;
$("act-clear").onclick = () => command("clear_records");
$("act-clear-log").onclick = () => command("clear_log");
$("act-ping").onclick = () => command("ping");
$("act-atr").onclick = () => command("sync_atr");
$("act-reconn").onclick = () => command("reconnect");
$("act-device").onclick = () => command("show_devices");
$("act-swsim").onclick = () => swsimDialog();
$("device-list").onclick = (event) => {
  const row = event.target.closest(".device-row");
  if (row) chooseDevice(row.dataset.address);
};
$("device-list").addEventListener("keydown", (event) => {
  if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
  const rows = [...$("device-list").querySelectorAll(".device-row")];
  if (!rows.length) return;
  event.preventDefault();
  const at = rows.indexOf(document.activeElement);
  const step = event.key === "ArrowDown" ? 1 : -1;
  rows[(at + step + rows.length) % rows.length].focus();
});
$("device-rescan").onclick = () => command("rescan_devices");
$("device-close").onclick = putDevicesAway;
$("device-offline").onclick = () => command("go_offline");
// Esc is the dialog's own to interpret: it puts the list away, where that is allowed.
$("device-dialog").addEventListener("cancel", (event) => {
  event.preventDefault();
  putDevicesAway();
});
$("act-fallback").onclick = () => command("toggle_fallback");
for (const button of document.querySelectorAll(".mode-btn")) {
  button.onclick = () => command("set_mode", { mode: button.dataset.mode });
}
// Clicking the current ATR copies it, with a word of it while it lasts.
let atrCopyTimer = 0;
async function copyCurrentAtr() {
  const atr = shownCurrentAtr;
  if (!atr) return;
  try {
    await navigator.clipboard.writeText(atr);
  } catch {
    showNotice("Could not copy the ATR: the browser refused the clipboard.");
    return;
  }
  const current = $("atr-current");
  current.textContent = "Copied ✓";
  clearTimeout(atrCopyTimer);
  atrCopyTimer = setTimeout(() => {
    current.textContent = shownCurrentAtr || "Waiting for reader reset (ATR)";
  }, 1000);
}
$("atr-current").onclick = copyCurrentAtr;
$("atr-current").addEventListener("keydown", (event) => {
  if (event.key === "Enter" || event.key === " ") {
    event.preventDefault();
    copyCurrentAtr();
  }
});
$("atr-form").onsubmit = async (event) => {
  event.preventDefault();
  const raw = $("atr-input").value.trim();
  try {
    // The box comes to show the ATR in effect with the next state, as in the TUI;
    // what the bridge will not take stays in it, and the page says why.
    await request("/api/command", { action: "set_atr", hex: raw });
  } catch (error) {
    showNotice(error.message);
  }
};
$("xfer-form").onsubmit = async (event) => {
  event.preventDefault();
  const input = $("xfer-input");
  const raw = input.value.trim();
  if (!raw) return;
  try {
    await request("/api/command", { action: "card_xfer", hex: raw });
    input.value = "";
  } catch (error) {
    // The bridge would not take the command: it stays to be sent again, as in the TUI,
    // and the page says why it was not.
    showNotice(error.message);
  }
};
$("proactive-form").onsubmit = async (event) => {
  event.preventDefault();
  const raw = $("proactive-input").value.trim();
  try {
    // The box comes to show the armed command with the next state, as in the TUI; what
    // the device refuses stays in it, and the page says why.
    await request("/api/command", { action: "proactive_arm", hex: raw });
  } catch (error) {
    showNotice(error.message);
  }
};
// The box's own wipe: what is typed goes, and the armed command stays as it is.
// The × dims while the box holds nothing to wipe, and lights up with what is typed.
function updateProactiveWipe() {
  $("act-pa-wipe").classList.toggle("dim", !$("proactive-input").value.trim());
}
$("proactive-input").addEventListener("input", updateProactiveWipe);
$("proactive-input").addEventListener("blur", () => refreshProactiveDecode());
$("act-pa-wipe").onclick = () => {
  $("proactive-input").value = "";
  updateProactiveWipe();
  refreshProactiveDecode();
};
$("act-pa-clear").onclick = () => command("proactive_clear");
$("act-pa-read").onclick = () => command("proactive_read_tr");
$("act-pa-poll").onclick = () => command("proactive_poll");

// -- The proactive builder -------------------------------------------------------
// The builder under the actions: a command of the server's catalog picked from a dropdown,
// its parameters laid out as a form with their defaults in them, and Generate, which writes
// what was filled in into the proactive box above.  Arming it stays Arm's to do.

const BUILD_HINT_IDLE = "Pick a command: its parameters come up below, their defaults filled in";
let buildCatalog = null; // the commands the server offers, each with the parameters it asks for
const buildKept = new Map(); // what the builder's forms held, by parameter name

function initProactiveBuilder() {
  const select = $("pa-build-cmd");
  select.onchange = () => renderBuilderFields(select.value);
  $("pa-build-form").onsubmit = async (event) => {
    event.preventDefault();
    await generateProactive();
  };
  // The line under the dropdown speaks of the field that has the focus, as the TUI's does.
  for (const id of ["pa-build-cmd", "pa-build-fields"]) {
    $(id).addEventListener("focusin", (event) => speakBuilderField(event.target));
    $(id).addEventListener("focusout", () => speakBuilderField(null));
  }
  stackBuilderHints(null); // the line the page came with, stacked as the ones to come are
  request("/api/proactive_commands")
    .then((answer) => {
      buildCatalog = answer.commands;
      for (const spec of buildCatalog) {
        const option = el("option", "", spec.name);
        option.value = spec.id;
        select.append(option);
      }
    })
    .catch((error) => showNotice(error.message));
}

function findBuildCommand() {
  const id = $("pa-build-cmd").value;
  return buildCatalog?.find((candidate) => candidate.id === id) ?? null;
}

function renderBuilderFields(commandId) {
  rememberBuilderValues();
  const spec = buildCatalog?.find((candidate) => candidate.id === commandId) ?? null;
  const fields = $("pa-build-fields");
  fields.replaceChildren();
  $("act-pa-build").disabled = spec === null;
  stackBuilderHints(spec);
  if (spec === null) {
    return;
  }
  for (const param of spec.params) fields.append(builderField(param));
}

// Every text the line under the dropdown can say for a command — what a parameter with a
// hint is for, and the builder's own line for the rest — stacked in one cell: the tallest
// of them sets the height, and only the one said is shown.  Were the line to grow and
// shrink with each text, the fields under it would move with every move of the focus, and
// a switch would slip from under the pointer that pressed it.
function stackBuilderHints(spec) {
  const hint = $("pa-build-hint");
  hint.replaceChildren(builderHintLine("", BUILD_HINT_IDLE));
  for (const param of spec?.params ?? []) {
    if (param.hint) {
      hint.append(builderHintLine(`pa-build-${param.name}`, `${param.label}: ${param.hint}`));
    }
  }
  speakBuilderField(null); // nothing of the form has the focus as its lines come up
}

function builderHintLine(field, text) {
  const line = el("div", "build-hint-line", text);
  line.dataset.field = field;
  return line;
}

// What a field starts out holding: what was kept for its parameter where its kind still
// takes it — a choice only among its own — else the parameter's default.
function buildInitial(param) {
  const kept = buildKept.get(param.name);
  if (param.kind === "flag" && typeof kept === "boolean") return kept;
  if (param.kind === "choice" && param.choices.some(([, value]) => value === kept)) return kept;
  if (param.kind !== "flag" && param.kind !== "choice" && typeof kept === "string") return kept;
  return param.default;
}

function builderField(param) {
  const row = el("div", "ctrl-field");
  const label = el("label", "ctrl-field-label", param.label);
  label.htmlFor = `pa-build-${param.name}`;
  let control;
  if (param.kind === "flag") {
    // A switch is its own state: the button says on or off, and wears the highlight on.
    control = el("button", "flag-btn");
    control.type = "button";
    control.onclick = () => setBuilderFlag(control, !control.classList.contains("selected"));
    setBuilderFlag(control, buildInitial(param) === true);
  } else if (param.kind === "choice") {
    control = el("select", "build-select");
    for (const [text, value] of param.choices) {
      const option = el("option", "", text);
      option.value = String(value);
      control.append(option);
    }
    control.value = String(buildInitial(param));
  } else {
    control = el("input", "build-input");
    control.type = "text";
    control.setAttribute("autocomplete", "off");
    control.setAttribute("spellcheck", "false");
    control.placeholder = param.required ? "needed" : param.hint.split("; ")[0];
    control.value = buildInitial(param);
  }
  control.id = `pa-build-${param.name}`;
  control.title = param.hint; // the whole of it, under the pointer
  row.append(label, control);
  return row;
}

function setBuilderFlag(button, on) {
  button.textContent = on ? "ON" : "OFF";
  button.classList.toggle("selected", on);
  button.setAttribute("aria-pressed", on ? "true" : "false");
}

function builderValues() {
  const values = {};
  for (const control of $("pa-build-fields").children) {
    const field = control.lastElementChild;
    const name = field.id.slice("pa-build-".length);
    if (field.classList.contains("flag-btn")) values[name] = field.classList.contains("selected");
    else if (field.tagName === "SELECT") values[name] = Number(field.value);
    else values[name] = field.value;
  }
  return values;
}

function rememberBuilderValues() {
  for (const [name, value] of Object.entries(builderValues())) buildKept.set(name, value);
}

function speakBuilderField(target) {
  const field = target?.id?.startsWith("pa-build-") ? target.id : "";
  const lines = [...$("pa-build-hint").children];
  // A field the line has nothing to say of — the dropdown, or a parameter without a hint —
  // leaves it saying what it does while nothing has the focus.
  const said = lines.find((line) => line.dataset.field === field) ?? lines[0];
  for (const line of lines) line.classList.toggle("shown", line === said);
}

async function generateProactive() {
  const commandId = findBuildCommand()?.id;
  if (!commandId) return;
  let built;
  try {
    built = await request("/api/command", {
      action: "proactive_build",
      command: commandId,
      values: builderValues(),
    });
  } catch (error) {
    // What was filled in stays to be corrected, and the page says why it would not build.
    showNotice(error.message);
    return;
  }
  // What was built goes into the box and under the DECODE pane's eye, as in the TUI.
  const box = $("proactive-input");
  box.value = built.hex;
  updateProactiveWipe(); // setting the value programmatically fires no input event
  refreshProactiveDecode();
  box.scrollIntoView({ block: "nearest" });
}

// -- The BIP RUN panel -----------------------------------------------------------
// Under the builder: an address, a port and a few choices, and a button a BIP command — Arm,
// Connect, Disconnect, Send, Receive.  A click is one exchange, run on the server from the
// arming of its command to the reading of the TERMINAL RESPONSE the reader answers with: its
// lines come on the event stream into the RUN list, where the session is listed in order, an
// exchange under the last; the end of the click comes after them, and the buttons — waiting
// meanwhile — take another.

const BIP_STEPS = ["arm", "connect", "disconnect", "send", "receive"];
const BIP_BOXES = ["host", "port", "buffer", "channel", "data", "rx-len", "wait"];
const BIP_CHOICES = ["transport", "link", "coding"];
let bipRunning = false; // a click is running on the server: the buttons wait for its end

function initBipRun() {
  for (const step of BIP_STEPS) $(`act-bip-${step}`).onclick = () => runBip(step);
  $("act-bip-wipe").onclick = () => command("bip_clear");
}

// What the boxes hold, by the names the server knows them by — and the proactive box's hex
// with them, for the click that arms it as it is.
function bipOptions() {
  const options = { box: $("proactive-input").value };
  for (const name of BIP_BOXES) options[name.replace("-", "_")] = $(`bip-${name}`).value;
  for (const name of BIP_CHOICES) options[name] = $(`bip-${name}`).value;
  return options;
}

function setBipRunning(on) {
  bipRunning = on;
  for (const step of BIP_STEPS) $(`act-bip-${step}`).disabled = on;
}

async function runBip(step) {
  if (bipRunning) return;
  // Waiting from before the request goes out: a click the server ends at once — over a box
  // holding what cannot be written — has its lines on the stream before the request's answer.
  setBipRunning(true);
  try {
    await request("/api/command", { action: "bip_run", step, options: bipOptions() });
  } catch (error) {
    // Nothing ran, so no end of a click will come: the bridge is stopping, or the step is
    // not one the server knows.
    showNotice(error.message);
    setBipRunning(false);
  }
}

// A step's title goes under an empty line; the rest of the step one column in under it.
function appendBipLine(body, entry) {
  if (entry.tone === "title" && body.children.length) body.append(el("div", "bip-gap"));
  const under = entry.tone === "title" ? "" : " ";
  body.append(el("div", `bip-line bip-${entry.tone || "plain"}`, under + entry.text));
}

function addBipEntry(entry) {
  if (entry.done) {
    // The click ended: a channel the terminal gave is the one the steps on a channel go down.
    setBipRunning(false);
    if (entry.channel) $("bip-channel").value = String(entry.channel);
    return;
  }
  const body = $("bip-run-body");
  body.querySelector(".bip-empty")?.remove();
  appendBipLine(body, entry);
  body.scrollTop = body.scrollHeight;
}

// The list comes whole on a sync — the page is new, or reconnected — and a click whose end is
// not the last entry of it is running still.
function renderBip(entries) {
  const body = $("bip-run-body");
  body.replaceChildren();
  const lines = entries.filter((entry) => !entry.done);
  if (lines.length) {
    for (const entry of lines) appendBipLine(body, entry);
  } else {
    body.append(el("div", "bip-empty dim", "(no step run yet)"));
  }
  body.scrollTop = body.scrollHeight;
  setBipRunning(entries.length > 0 && !entries.at(-1).done);
}
$("act-save").onclick = () => openSaveDialog().catch((error) => showNotice(error.message));
$("act-load").onclick = () => openLoadDialog().catch((error) => showNotice(error.message));
$("act-swap-layout").onclick = () => swapWorkspace();
$("act-toggle-apdu").onclick = () => toggleApduFlow();
$("act-toggle-files").onclick = () => toggleFiles();
$("act-toggle-proactive").onclick = () => toggleProactive();
$("act-quit").onclick = () => quit().catch((error) => showNotice(error.message));
$("keys-close").onclick = () => $("keys-dialog").close();

function applyControlsSide(onLeft, { remember = true } = {}) {
  controlsOnLeft = onLeft;
  $("workspace").classList.toggle("swapped", !onLeft);
  const btn = $("act-swap-layout");
  btn.classList.toggle("selected", !onLeft);
  btn.title = onLeft
    ? "Controls on left — click or press x to swap"
    : "Controls on right — click or press x to swap";
  if (remember) {
    try {
      sessionStorage.setItem(CONTROL_SIDE_STORAGE, onLeft ? "left" : "right");
    } catch {
      // Ignore restricted storage contexts.
    }
  }
  applySizes();
}

function swapWorkspace() {
  applyControlsSide(!controlsOnLeft);
}

function toggleApduFlow() {
  const hidden = $("apdu-panel").classList.toggle("hidden");
  $("controls-split").classList.toggle("hidden", hidden);
  $("workspace").classList.toggle("no-apdu", hidden);
  const btn = $("act-toggle-apdu");
  btn.classList.toggle("selected", !hidden);
  btn.setAttribute("aria-pressed", String(!hidden));
  if (!hidden) {
    applySizes();
    viewChanged = true;
    if (follow) scrollToEnd();
    else renderWindow();
  } else if ($("apdu-panel").contains(document.activeElement)) {
    document.activeElement.blur?.();
  }
  syncMenuChecks();
}

// Inspector is embedded inside APDU Flow and may only be toggled while APDU Flow is present.
function toggleInspector() {
  if (!apduFlowVisible()) return;
  const hidden = $("inspector-panel").classList.toggle("hidden");
  $("inspector-split").classList.toggle("hidden", hidden);
  applySizes();
  syncMenuChecks();
}

// The FILES tree is a column beside the table and the inspector; toggled with `e`, only
// while APDU Flow is present, as the inspector is.
function toggleFiles() {
  if (!apduFlowVisible()) return;
  $("files-panel").classList.toggle("hidden");
  const btn = $("act-toggle-files");
  const hidden = !filesVisible();
  btn.classList.toggle("selected", !hidden);
  btn.setAttribute("aria-pressed", String(!hidden));
  syncSide();
}

// The proactive commands sit under the FILES tree, in the same column; toggled with `Shift+P`,
// on the same terms as the tree is.
function toggleProactive() {
  if (!apduFlowVisible()) return;
  $("proactive-panel").classList.toggle("hidden");
  const btn = $("act-toggle-proactive");
  const hidden = !proactiveVisible();
  btn.classList.toggle("selected", !hidden);
  btn.setAttribute("aria-pressed", String(!hidden));
  syncSide();
}

// What the side column is, as its two panes are: gone with the pane hidden last — and its seam
// with it, as the Inspector's seam goes with the Inspector — and its own seam between the
// panes only while both are there to divide.
function syncSide() {
  const files = filesVisible();
  const proactive = proactiveVisible();
  const hidden = !files && !proactive;
  $("files-split").classList.toggle("hidden", hidden);
  $("apdu-side").classList.toggle("hidden", hidden);
  $("apdu-main").classList.toggle("no-files", hidden);
  $("side-split").classList.toggle("hidden", !files || !proactive);
  $("apdu-side").classList.toggle("no-files", !files); // alone, the commands fill the column
  applySizes();
  syncMenuChecks();
}

function toggleEventLog() {
  const hidden = $("event-panel").classList.toggle("hidden");
  $("log-split").classList.toggle("hidden", hidden);
  applySizes();
  syncMenuChecks();
}

function focusAtr() {
  selectControlTab("atr");
  $("atr-input").focus();
}

// The TUI's keys.  Not while typing, and not under a dialog: that has its own.
const KEYS = {
  p: () => command("ping"),
  a: () => command("sync_atr"),
  t: focusAtr,
  m: () => command("cycle_mode"),
  r: () => command("reconnect"),
  d: () => command("show_devices"),
  w: () => swsimDialog(),
  f: () => {
    if (apduFlowVisible()) $("apdu-search").focus();
  },
  s: () => {
    if (apduFlowVisible()) toggleFollow();
  },
  o: toggleApduFlow,
  i: toggleInspector,
  e: toggleFiles,
  P: toggleProactive,
  x: swapWorkspace,
  l: toggleEventLog,
  c: () => command("clear_records"),
  C: () => command("clear_log"),
  "?": () => openKeysDialog(),
  q: () => quit().catch((error) => showNotice(error.message)),
  arrowup: () => {
    if (apduFlowVisible()) step(-1);
  },
  arrowdown: () => {
    if (apduFlowVisible()) step(1);
  },
  pageup: () => {
    if (apduFlowVisible()) step(-page());
  },
  pagedown: () => {
    if (apduFlowVisible()) step(page());
  },
  home: () => {
    if (apduFlowVisible()) step("start");
  },
  end: () => {
    if (apduFlowVisible()) step("end");
  },
  escape: () => document.activeElement.blur?.(),
};
for (let n = 1; n <= 9; n++) {
  KEYS[String(n)] = () => selectControlTabIndex(n);
}

// A dropdown takes letters too — the builder's pick an option by its name — so it is typed in.
const isTyping = (target) =>
  target instanceof HTMLElement &&
  (target.tagName === "INPUT" ||
    target.tagName === "TEXTAREA" ||
    target.tagName === "SELECT" ||
    target.isContentEditable);
const dialogOpen = () => document.querySelector("dialog[open]") !== null;
const deviceListAlone = () => {
  // Whether the one dialog up is the list of devices.
  const open = document.querySelectorAll("dialog[open]");
  return open.length === 1 && open[0].id === "device-dialog";
};

document.addEventListener("keydown", (event) => {
  if (event.ctrlKey || event.metaKey || event.altKey) {
    const key = event.key.toLowerCase();
    if ((event.ctrlKey || event.metaKey) && !event.altKey && key === "s") {
      event.preventDefault();
      if (!dialogOpen()) openSaveDialog().catch((error) => showNotice(error.message));
    } else if ((event.ctrlKey || event.metaKey) && !event.altKey && key === "o") {
      event.preventDefault();
      if (!dialogOpen()) openLoadDialog().catch((error) => showNotice(error.message));
    }
    return;
  }
  // Esc is the way out of a text box (as it is out of the TUI's search), so it is heard there.
  const leaving = event.key === "Escape";
  // A letter typed with Shift is a key of its own, as in the TUI: C is not c.
  const pressed = event.key;
  const shifted = event.shiftKey && pressed.length === 1;
  const action = KEYS[shifted ? pressed.toUpperCase() : pressed.toLowerCase()];
  // `q` is taken from the list of devices too: it may be the only way out of it.
  const quits = action === KEYS.q && deviceListAlone();
  if (!action || (dialogOpen() && !quits) || (isTyping(event.target) && !leaving)) return;
  event.preventDefault();
  action();
});

try {
  const savedSide = sessionStorage.getItem(CONTROL_SIDE_STORAGE);
  applyControlsSide(savedSide !== "right", { remember: false });
} catch {
  applyControlsSide(true, { remember: false });
}
initControlTabs();
initProactiveBuilder();
initBipRun();
initMenubar();
renderFiles();
renderProactive();
showRecord(null);
renderWindow();
