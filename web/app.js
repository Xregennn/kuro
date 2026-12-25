"use strict";

(() => {
  // Process names, DNS names and paths come from other programs. They only
  // ever reach the page through textContent or setAttribute, never as markup.

  const LANGS = ["en", "tr", "de"];
  const LANG_STORAGE_KEY = "kuro.lang";
  const PROTOCOLS = ["TCP", "UDP", "DNS"];
  const ROW_STEP = 200;
  const ALERT_STEP = 20;
  const STALE_MIN_MS = 5000;
  const FIRST_GAP_MS = 15000;
  const BACKOFF_MIN_MS = 500;
  const BACKOFF_MAX_MS = 10000;
  const FAILURES_UNTIL_DISCONNECTED = 3;
  const ALERT_ANNOUNCE_GAP_MS = 10000;
  const BASE_SORT = { key: "process", dir: "asc" };
  const COLUMNS = {
    process: { cls: "c-process", label: "ui.table.process" },
    pid: { cls: "c-pid", label: "ui.table.pid" },
    protocol: { cls: "c-protocol", label: "ui.table.protocol" },
    local: { cls: "c-local", label: "ui.table.local" },
    remote: { cls: "c-remote", label: "ui.table.remote" },
    state: { cls: "c-state", label: "ui.table.state" },
    bytes: { cls: "c-bytes", label: "ui.table.bytes", descFirst: true },
    last_seen: { cls: "c-seen", label: "ui.table.last_seen" },
  };

  const $ = (id) => document.getElementById(id);
  const root = document.documentElement;
  const narrow = window.matchMedia("(max-width: 1099.98px)");

  const el = (tag, className, text) => {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  };
  // Writing only on change keeps text selections alive across updates.
  const setText = (node, text) => { if (node.textContent !== text) node.textContent = text; };
  const setAttr = (node, name, value) => {
    if (value === null) node.removeAttribute(name);
    else if (node.getAttribute(name) !== value) node.setAttribute(name, value);
  };
  const setHidden = (node, hidden) => { if (node.hidden !== hidden) node.hidden = hidden; };
  // An empty state is a short title and, where it helps, what to do or expect.
  const setEmpty = (node, title, hint) => {
    setText(node.firstElementChild, t(title));
    setText(node.lastElementChild, hint ? t(hint) : "");
    setHidden(node, false);
  };
  const icon = (d) => {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("class", "icon");
    svg.setAttribute("viewBox", "0 0 16 16");
    svg.setAttribute("aria-hidden", "true");
    const path = document.createElementNS(ns, "path");
    path.setAttribute("d", d);
    svg.append(path);
    return svg;
  };
  // Control and direction-override characters can disguise a name.
  const clean = (value) => String(value).replace(/[\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, "\ufffd");

  /* ---------- State ---------- */

  const state = {
    lang: "en",
    view: null, // snapshot on screen
    latest: null, // newest snapshot received
    paused: false,
    link: "connecting",
    filters: { q: "", proto: "", state: "" },
    sort: { ...BASE_SORT },
    rowLimit: ROW_STEP,
    alertLimit: ALERT_STEP,
    selectedId: null,
    selectedFlow: null,
    mode: "flows", // or "apps", "requests"
  };

  /* ---------- Language ---------- */

  const locales = new Map();
  let messages = new Map();
  let fmt = {};
  let langRequest = 0;

  const fill = (template, params) =>
    template.replace(/\{(\w+)\}/g, (match, name) => (Object.hasOwn(params, name) ? params[name] : match));
  const t = (key, params) => {
    const template = messages.get(key) ?? locales.get("en")?.get(key) ?? key;
    return params ? fill(template, params) : template;
  };

  const loadLocale = async (lang) => {
    if (!locales.has(lang)) {
      const response = await fetch(`/locales/${lang}.json`);
      if (!response.ok) throw new Error(`Locale ${lang}: HTTP ${response.status}`);
      locales.set(lang, new Map(Object.entries(await response.json())));
    }
    return locales.get(lang);
  };

  const buildFormats = (lang) => {
    const number = (options) => new Intl.NumberFormat(lang, options);
    const unit = (name, digits) => number({ style: "unit", unit: name, unitDisplay: "short", maximumFractionDigits: digits });
    fmt = {
      integer: number({ maximumFractionDigits: 0 }),
      decimal: number({ maximumFractionDigits: 1 }),
      bytes: [{ format: (value) => `${fmt.integer.format(value)}\u00a0B` }, unit("kilobyte", 1), unit("megabyte", 1), unit("gigabyte", 2), unit("terabyte", 2)],
      day: unit("day", 0),
      hour: unit("hour", 0),
      minute: unit("minute", 0),
      second: unit("second", 0),
      millisecond: unit("millisecond", 0),
      seconds: unit("second", 1),
      time: new Intl.DateTimeFormat(lang, { hour: "2-digit", minute: "2-digit", second: "2-digit" }),
      dateTime: new Intl.DateTimeFormat(lang, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit" }),
      relative: new Intl.RelativeTimeFormat(lang, { numeric: "auto", style: "short" }),
      collator: new Intl.Collator(lang, { numeric: true, sensitivity: "base" }),
    };
  };

  const formatBytes = (value) => {
    let step = 0;
    while (value >= 999.95 && step < fmt.bytes.length - 1) { value /= 1000; step += 1; }
    return fmt.bytes[step].format(value);
  };
  const formatDuration = (seconds) => {
    const d = Math.floor(seconds / 86400);
    const h = Math.floor((seconds % 86400) / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    if (d) return `${fmt.day.format(d)} ${fmt.hour.format(h)}`;
    if (h) return `${fmt.hour.format(h)} ${fmt.minute.format(m)}`;
    if (m) return fmt.minute.format(m);
    return fmt.second.format(Math.floor(seconds));
  };
  const formatMoment = (iso) => {
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return t("ui.value.unknown");
    const today = date.toDateString() === new Date().toDateString();
    return (today ? fmt.time : fmt.dateTime).format(date);
  };

  const applyStaticText = () => {
    for (const node of document.querySelectorAll("[data-i18n]")) setText(node, t(node.dataset.i18n));
    for (const attr of ["aria-label", "placeholder", "title"]) {
      for (const node of document.querySelectorAll(`[data-i18n-${attr}]`)) {
        setAttr(node, attr, t(node.getAttribute(`data-i18n-${attr}`)));
      }
    }
    for (const button of document.querySelectorAll("[data-lang]")) {
      setAttr(button, "aria-pressed", String(button.dataset.lang === state.lang));
    }
    root.lang = state.lang;
    document.title = t("ui.title");
  };

  const readStoredLang = () => {
    try {
      const value = window.localStorage.getItem(LANG_STORAGE_KEY);
      return LANGS.includes(value) ? value : null;
    } catch { return null; }
  };
  const storeLang = (lang) => {
    try { window.localStorage.setItem(LANG_STORAGE_KEY, lang); } catch { /* the choice lasts for this visit */ }
  };

  const setLanguage = async (lang) => {
    const request = ++langRequest;
    const loaded = await loadLocale(lang);
    if (request !== langRequest) return;
    state.lang = lang;
    messages = loaded;
    buildFormats(lang);
    applyStaticText();
    renderAll();
  };

  /* ---------- Filtering and sorting ---------- */

  // All four Turkish i letters fold together, so "SIGNAL", "signal" and
  // "sığnal" match in any interface language. Accents are ignored.
  const fold = (value) => value.replace(/[İIı]/g, "i").toLowerCase().normalize("NFD").replace(/\p{M}/gu, "");

  const address = (ip, port) => (ip.includes(":") ? `[${ip}]:${port}` : `${ip}:${port}`);
  const localAddress = (flow) => address(flow.local_ip, flow.local_port);
  const remoteAddress = (flow) => (flow.remote_ip === null || flow.remote_ip === undefined ? "" : address(flow.remote_ip, flow.remote_port ?? "?"));
  const known = (value) => value !== null && value !== undefined && value !== "";

  const matches = (flow, words) => {
    if (state.filters.proto && flow.protocol !== state.filters.proto) return false;
    if (state.filters.state && flow.state !== state.filters.state) return false;
    if (!words.length) return true;
    const text = fold([
      flow.process ?? "", flow.pid ?? "", localAddress(flow), remoteAddress(flow),
      flow.dns_query ?? "", flow.remote_host ?? "", flow.service ?? "", flow.exe_path ?? "", flow.state, flow.protocol,
    ].join("\n"));
    return words.every((word) => text.includes(word));
  };

  const SORT_VALUES = {
    process: (flow) => flow.process,
    pid: (flow) => flow.pid,
    protocol: (flow) => flow.protocol,
    local: localAddress,
    remote: (flow) => flow.remote_host ?? remoteAddress(flow),
    state: (flow) => flow.state,
    bytes: (flow) => flow.bytes,
    last_seen: (flow) => -ageSeconds(flow),
  };

  const ageSeconds = (flow) => {
    const age = (state.view.receivedAt - Date.parse(flow.last_seen)) / 1000;
    return age > 5 ? Math.floor(age) : 0; // anything seen in the last update counts as now
  };

  const activeSort = () => (state.sort.key === "bytes" && isSocketMode() ? BASE_SORT : state.sort);

  const compareFlows = () => {
    const { key, dir } = activeSort();
    const sign = dir === "asc" ? 1 : -1;
    const value = SORT_VALUES[key];
    const compare = (a, b) => (typeof a === "number" ? a - b : fmt.collator.compare(a, b));
    return (a, b) => {
      const x = value(a);
      const y = value(b);
      if (known(x) !== known(y)) return known(x) ? -1 : 1; // unknown values stay last
      const primary = known(x) ? sign * compare(x, y) : 0;
      return primary || fmt.collator.compare(a.process ?? "", b.process ?? "") || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
    };
  };

  /* ---------- Keyed lists ---------- */

  // Reorders children to match `wanted` without ever moving `pinned`, because
  // moving a node drops the focus and any text selection inside it.
  const reconcile = (parent, wanted, pinned) => {
    const keep = new Set(wanted);
    for (const child of [...parent.children]) if (!keep.has(child)) child.remove();
    let cursor = parent.firstElementChild;
    for (const node of wanted) {
      if (node === cursor) { cursor = cursor.nextElementSibling; continue; }
      if (node === pinned && pinned.parentNode === parent) {
        while (cursor !== pinned) {
          const next = cursor.nextElementSibling;
          parent.append(cursor);
          cursor = next;
        }
        cursor = pinned.nextElementSibling;
        continue;
      }
      parent.insertBefore(node, cursor);
    }
  };

  const childHolding = (parent, node) => {
    if (!node || !parent.contains(node)) return null;
    while (node.parentNode !== parent) node = node.parentNode;
    return node;
  };
  const pinnedChild = (parent) => {
    const selection = window.getSelection();
    const selected = selection && !selection.isCollapsed ? childHolding(parent, selection.anchorNode) : null;
    return selected ?? childHolding(parent, document.activeElement);
  };

  /* ---------- Connections table ---------- */

  const rows = new Map();
  let shownIds = [];
  let rovingId = null;

  const isSocketMode = () => state.view?.status.mode !== "PCAP";

  const addressParts = (cell) => {
    const wrap = el("span", "address");
    const ip = el("span", "address-ip");
    const port = el("span", "address-port");
    wrap.append(ip, port);
    cell.append(wrap);
    return { cell, ip, port };
  };
  const setAddress = (parts, ip, port, host) => {
    const missing = !known(ip);
    const shown = known(host) ? clean(host) : null;
    setText(parts.ip, missing ? "–" : shown ?? (ip.includes(":") ? `[${ip}]` : ip));
    setText(parts.port, missing ? "" : `:${port ?? "?"}`);
    setAttr(parts.cell, "title", missing ? null : [shown, address(ip, port ?? "?")].filter(Boolean).join("\n"));
    parts.cell.classList.toggle("is-unknown", missing);
  };

  const createRow = (id) => {
    const tr = el("tr");
    tr.dataset.id = id;
    const cells = {};
    for (const [key, column] of Object.entries(COLUMNS)) {
      cells[key] = el("td", column.cls);
      tr.append(cells[key]);
    }
    const open = el("button", "row-open");
    open.type = "button";
    open.tabIndex = -1;
    open.translate = false;
    const name = el("span");
    const service = el("span", "row-note");
    open.append(name, service);
    cells.process.append(open);
    const proto = el("span", "proto");
    proto.translate = false;
    cells.protocol.append(proto);
    return { tr, open, name, service, proto, pid: cells.pid, state: cells.state, bytes: cells.bytes, seen: cells.last_seen, local: addressParts(cells.local), remote: addressParts(cells.remote) };
  };

  const setProto = (node, protocol) => {
    setText(node, protocol);
    const className = `proto proto-${PROTOCOLS.includes(protocol) ? protocol.toLowerCase() : "other"}`;
    if (node.className !== className) node.className = className;
  };
  // The system drops the owner of a TCP connection that is closing.
  const isOwnerless = (flow) => flow.protocol === "TCP" && !known(flow.pid) && !known(flow.process);
  const processName = (flow) => {
    if (known(flow.process)) return clean(flow.process);
    return t(isOwnerless(flow) ? "ui.value.closed_connection" : "ui.value.unknown");
  };
  const serviceName = (flow) => (known(flow.service) ? clean(flow.service) : "");

  const updateRow = (row, flow) => {
    const name = processName(flow);
    const service = serviceName(flow);
    setText(row.name, name);
    setText(row.service, service);
    setAttr(row.open, "aria-label", t("ui.table.open_details", { process: name }));
    setAttr(row.open, "title", isOwnerless(flow) ? t("ui.value.closed_connection_hint") : [name, service].filter(Boolean).join("\n"));
    row.open.classList.toggle("is-unknown", !known(flow.process));
    setText(row.pid, known(flow.pid) ? String(flow.pid) : "–");
    setProto(row.proto, flow.protocol);
    setAddress(row.local, flow.local_ip, flow.local_port);
    setAddress(row.remote, flow.remote_ip, flow.remote_port, flow.remote_host);
    setText(row.state, flow.state);
    setText(row.bytes, known(flow.bytes) ? formatBytes(flow.bytes) : "–");
    setText(row.seen, fmt.relative.format(-ageSeconds(flow), "second"));
    const selected = flow.id === state.selectedId;
    row.tr.classList.toggle("is-selected", selected);
    row.tr.classList.toggle("is-ended", flow.state === "CLOSED");
    setAttr(row.open, "aria-expanded", String(selected));
  };

  const setRoving = (id) => {
    if (rovingId === id) return;
    const before = rows.get(rovingId);
    if (before) before.open.tabIndex = -1;
    rovingId = id;
    const now = rows.get(id);
    if (now) now.open.tabIndex = 0;
  };

  const renderHead = () => {
    const { key: sortKey, dir } = activeSort();
    for (const th of $("flow-head").children) {
      const key = th.dataset.sort;
      const label = t(COLUMNS[key].label);
      let button = th.firstElementChild;
      if (!button) {
        button = el("button", "sort");
        button.type = "button";
        button.append(el("span"), icon("M8 12.5v-9M4.5 7 8 3.5 11.5 7"));
        button.addEventListener("click", () => sortBy(key));
        th.append(button);
      }
      setText(button.firstElementChild, label);
      setAttr(button, "title", t("ui.table.sort", { column: label }));
      setAttr(th, "aria-sort", key === sortKey ? (dir === "asc" ? "ascending" : "descending") : null);
    }
  };

  const renderStateOptions = () => {
    const select = $("state");
    const states = new Set(state.view?.flows.map((flow) => flow.state));
    if (state.filters.state) states.add(state.filters.state);
    const wanted = [...states].sort();
    const current = [...select.options].slice(1).map((option) => option.value);
    if (wanted.join("\n") !== current.join("\n")) {
      while (select.options.length > 1) select.remove(1);
      for (const name of wanted) {
        const option = el("option", "", name);
        option.value = name;
        option.translate = false;
        select.append(option);
      }
    }
    if (select.value !== state.filters.state) select.value = state.filters.state;
  };

  const hasFilters = () => Boolean(state.filters.q.trim() || state.filters.proto || state.filters.state);

  const renderFlows = () => {
    renderHead();
    renderStateOptions();
    setHidden($("clear-filters"), !hasFilters());
    const empty = $("flow-empty");
    if (!state.view) {
      if (state.link === "connecting") setEmpty(empty, "ui.flows.loading");
      else setEmpty(empty, "ui.flows.load_failed", "ui.flows.load_failed_hint");
      return;
    }
    $("flow-table").classList.toggle("no-bytes", isSocketMode());
    const apps = state.mode === "apps";
    const reads = state.mode === "requests";
    setHidden($("flow-table"), apps || reads);
    setHidden($("app-table"), !apps);
    setHidden($("request-table"), !reads);
    setHidden($("request-bar"), !reads);
    $("filters").classList.toggle("is-requests", reads);
    setAttr($("search"), "placeholder", t(reads ? "ui.requests.search_placeholder" : "ui.filter.search_placeholder"));
    for (const button of document.querySelectorAll("[data-view]")) {
      setAttr(button, "aria-pressed", String(button.dataset.view === state.mode));
    }

    const words = fold(state.filters.q).split(/\s+/).filter(Boolean);
    setHidden($("flows-hint"), true);
    if (reads) { renderRequests(words); return; }
    const found = state.view.flows.filter((flow) => matches(flow, words)).sort(compareFlows());
    if (apps) {
      renderApps(found);
      showNoFlows(found.length);
      setHidden($("flow-more"), true);
      return;
    }
    const shown = found.slice(0, state.rowLimit);
    const body = $("flow-rows");
    const focused = document.activeElement;
    const focusedRow = childHolding(body, focused);
    const focusedIndex = focusedRow ? shownIds.indexOf(focusedRow.dataset.id) : -1;

    const wanted = shown.map((flow) => {
      let row = rows.get(flow.id);
      if (!row) { row = createRow(flow.id); rows.set(flow.id, row); }
      updateRow(row, flow);
      return row.tr;
    });
    reconcile(body, wanted, pinnedChild(body));
    shownIds = shown.map((flow) => flow.id);
    const present = new Set(shownIds);
    for (const id of rows.keys()) if (!present.has(id)) rows.delete(id);

    if (!rows.has(rovingId)) {
      const fallback = focusedIndex >= 0 ? Math.min(focusedIndex, shownIds.length - 1) : 0;
      setRoving(shownIds[fallback] ?? null);
    }
    if (focusedRow && document.activeElement !== focused) {
      // The row moved or its connection ended: keep the keyboard position.
      (rows.get(rovingId)?.open ?? $("flows-title")).focus({ preventScroll: true });
    }

    setText($("flow-count"), countText(found.length));
    showNoFlows(found.length);
    setHidden($("flows-hint"), !found.length || state.selectedId !== null);
    renderMore($("flow-more"), found.length - shown.length, ROW_STEP);
  };

  const showNoFlows = (count) => {
    if (count) setHidden($("flow-empty"), true);
    else if (state.view.flows.length) setEmpty($("flow-empty"), "ui.flows.no_match", "ui.flows.no_match_hint");
    else setEmpty($("flow-empty"), "ui.flows.empty", "ui.flows.empty_hint");
  };

  const countText = (count) =>
    t("ui.flows.count", { shown: fmt.integer.format(count), total: fmt.integer.format(state.view?.flows.length ?? 0) });

  const renderMore = (box, remaining, step) => {
    setHidden(box, remaining <= 0);
    if (remaining > 0) setText(box.firstElementChild, t("ui.action.show_more", { count: fmt.integer.format(Math.min(step, remaining)) }));
  };

  const sortBy = (key) => {
    const current = activeSort();
    const first = COLUMNS[key].descFirst ? "desc" : "asc";
    const dir = current.key === key ? (current.dir === "asc" ? "desc" : "asc") : first;
    state.sort = { key, dir };
    renderFlows();
    $("table-scroll").scrollTop = 0;
    writeUrl();
  };

  const moveRowFocus = (event) => {
    const button = event.target.closest(".row-open");
    if (!button || event.altKey || event.ctrlKey || event.metaKey) return;
    const index = shownIds.indexOf(button.closest("tr").dataset.id);
    const last = shownIds.length - 1;
    const target = {
      ArrowDown: index + 1, ArrowUp: index - 1, PageDown: index + 10, PageUp: index - 10, Home: 0, End: last,
    }[event.key];
    if (target === undefined) return;
    event.preventDefault();
    const id = shownIds[Math.max(0, Math.min(last, target))];
    setRoving(id);
    const row = rows.get(id);
    row.open.focus({ preventScroll: true });
    row.tr.scrollIntoView({ block: "nearest" });
  };

  /* ---------- Apps ---------- */

  const appRows = new Map();

  const groupByApp = (flows) => {
    const apps = new Map();
    for (const flow of flows) {
      const key = `${flow.process ?? ""}\n${flow.service ?? ""}\n${isOwnerless(flow)}`;
      let app = apps.get(key);
      if (!app) {
        app = { key, flow, count: 0, bytes: 0, rate: 0, hosts: new Map() };
        apps.set(key, app);
      }
      app.count += 1;
      app.bytes += flow.bytes ?? 0;
      app.rate += flow.byte_rate ?? 0;
      const host = flow.remote_host ?? flow.remote_ip;
      if (known(host)) app.hosts.set(host, (app.hosts.get(host) ?? 0) + (flow.bytes ?? 1));
    }
    return [...apps.values()].sort((a, b) =>
      b.bytes - a.bytes || b.count - a.count || fmt.collator.compare(a.key, b.key));
  };

  const createAppRow = (key) => {
    const tr = el("tr");
    const cells = ["a-process", "a-count", "a-hosts", "a-bytes", "a-rate"].map((name) => el("td", name));
    const open = el("button", "row-open");
    open.type = "button";
    open.translate = false;
    const name = el("span");
    const service = el("span", "row-note");
    open.append(name, service);
    cells[0].append(open);
    tr.append(...cells);
    tr.addEventListener("click", () => showApp(appRows.get(key).app));
    return { tr, open, name, service, cells, app: null };
  };

  const renderApps = (flows) => {
    const body = $("app-rows");
    const apps = groupByApp(flows);
    const socket = isSocketMode();
    $("app-table").classList.toggle("no-bytes", socket);
    const wanted = apps.map((app) => {
      let row = appRows.get(app.key);
      if (!row) { row = createAppRow(app.key); appRows.set(app.key, row); }
      row.app = app;
      const name = processName(app.flow);
      setText(row.name, name);
      setText(row.service, serviceName(app.flow));
      setAttr(row.open, "title", [name, serviceName(app.flow)].filter(Boolean).join("\n"));
      const hosts = [...app.hosts].sort((a, b) => b[1] - a[1]).map(([host]) => clean(host));
      setText(row.cells[1], fmt.integer.format(app.count));
      setText(row.cells[2], hosts.slice(0, 4).join(", ") || "–");
      setAttr(row.cells[2], "title", hosts.slice(0, 40).join("\n") || null);
      setText(row.cells[3], formatBytes(app.bytes));
      setText(row.cells[4], `${formatBytes(app.rate)}/s`);
      return row.tr;
    });
    reconcile(body, wanted, pinnedChild(body));
    const present = new Set(apps.map((app) => app.key));
    for (const key of appRows.keys()) if (!present.has(key)) appRows.delete(key);
    setText($("flow-count"), t("ui.apps.count", { count: fmt.integer.format(apps.length) }));
  };

  const setMode = (mode) => {
    state.mode = mode;
    state.rowLimit = ROW_STEP;
    renderFlows();
    $("table-scroll").scrollTop = 0;
    writeUrl();
  };

  // Lists the connections of one app.
  const showApp = (app) => {
    const { process, service } = app.flow;
    state.filters.q = [process, service].filter(known).join(" ").slice(0, 200);
    $("search").value = state.filters.q;
    state.mode = "flows";
    filtersChanged();
    $("flows-title").focus({ preventScroll: true });
  };

  /* ---------- Web requests ---------- */

  const requests = { revision: 0, all: new Map(), rows: new Map(), scope: null, loading: false, windowOpen: false, notice: "" };
  const detail = { id: null, data: null, view: "response" };

  const loadRequests = async () => {
    if (requests.loading) return;
    requests.loading = true;
    try {
      const response = await fetch(`/api/requests?after=${requests.revision}`);
      if (!response.ok) return;
      const update = await response.json();
      if (update.revision < requests.revision) {
        // KURO was started again.
        requests.all.clear();
        requests.revision = 0;
        return;
      }
      const changed = update.revision !== requests.revision || update.window !== requests.windowOpen;
      requests.revision = update.revision;
      requests.windowOpen = update.window;
      for (const request of update.requests) requests.all.set(request.id, request);
      for (const id of requests.all.keys()) if (update.first === null || id < update.first) requests.all.delete(id);
      if (!changed) return;
      if (state.mode === "requests") renderFlows();
      if (update.requests.some((request) => request.id === detail.id)) loadDetail();
    } catch { /* the connection state is shown elsewhere */ } finally {
      requests.loading = false;
    }
  };

  const requestUrl = (request) => (request.method ? `${request.scheme}://${request.host}${request.path}` : request.server);
  const requestAddress = (request) => clean(request.method ? `${request.host}${request.path}` : request.server);
  const requestType = (request) => clean((request.messages ? "websocket" : request.mime ?? "").replace(/^(application|text)\/(x-)?/, ""));
  const formatMs = (ms) => (ms < 1000 ? fmt.millisecond.format(ms) : fmt.seconds.format(ms / 1000));
  const statusLevel = (status) => (status >= 500 ? "critical" : status >= 400 ? "warning" : null);

  const inScope = (request) => {
    if (!requests.scope) return true;
    const ends = [requests.scope.local, requests.scope.remote];
    return ends.includes(request.client) && ends.includes(request.server);
  };

  const createRequestRow = (id) => {
    const tr = el("tr");
    const cells = ["r-status", "r-method", "r-url", "r-type", "r-size", "r-time", "r-process"].map((name) => el("td", name));
    for (const cell of cells) cell.translate = false;
    const open = el("button", "row-open");
    open.type = "button";
    cells[2].append(open);
    tr.append(...cells);
    tr.addEventListener("click", () => openRequest(id));
    return { tr, open, cells };
  };

  const renderRequests = (words) => {
    const { open: focused } = [...requests.rows.values()].find((row) => row.open === document.activeElement) ?? {};
    const found = [...requests.all.values()].filter(inScope).filter((request) => {
      if (!words.length) return true;
      const text = fold([requestAddress(request), request.method, request.status ?? "", request.mime ?? "", request.process ?? ""].join("\n"));
      return words.every((word) => text.includes(word));
    }).reverse();
    const shown = found.slice(0, state.rowLimit);
    const wanted = shown.map((request) => {
      let row = requests.rows.get(request.id);
      if (!row) { row = createRequestRow(request.id); requests.rows.set(request.id, row); }
      setText(row.cells[0], request.status === null ? "…" : String(request.status));
      setAttr(row.cells[0], "data-severity", statusLevel(request.status));
      setText(row.cells[1], request.method || request.protocol);
      setText(row.open, requestAddress(request));
      setAttr(row.open, "title", clean(requestUrl(request)).slice(0, 1000));
      setText(row.cells[3], requestType(request));
      setText(row.cells[4], request.size ? formatBytes(request.size) : "–");
      setText(row.cells[5], request.status === null ? "–" : formatMs(request.duration_ms));
      setText(row.cells[6], request.process ? clean(request.process) : t("ui.value.unknown"));
      return row.tr;
    });
    reconcile($("request-rows"), wanted, pinnedChild($("request-rows")));
    const present = new Set(shown.map((request) => request.id));
    for (const id of requests.rows.keys()) if (!present.has(id)) requests.rows.delete(id);
    if (focused && !focused.isConnected) $("flows-title").focus({ preventScroll: true });

    const total = requests.all.size;
    setText($("flow-count"), t("ui.requests.count", { shown: fmt.integer.format(found.length), total: fmt.integer.format(total) }));
    const socket = isSocketMode();
    const hint = requests.notice || (requests.windowOpen ? "ui.requests.window_open" : "ui.requests.hint");
    setText($("request-hint"), t(socket ? "ui.requests.needs_capture" : hint));
    setHidden($("open-browser"), socket);
    setText($("open-browser"), t(requests.windowOpen ? "ui.requests.open_another" : "ui.requests.open_browser"));
    for (const id of ["request-clear", "request-har"]) setHidden($(id), !total);
    setHidden($("request-scope"), !requests.scope);
    if (requests.scope) setText($("request-scope-text"), t("ui.requests.only", { name: requests.scope.name }));
    const empty = $("flow-empty");
    setHidden(empty, found.length > 0);
    if (!found.length) setEmpty(empty, total ? "ui.requests.no_match" : "ui.requests.empty");
    renderMore($("flow-more"), found.length - shown.length, ROW_STEP);
  };

  // Actions that change something carry a header that other sites cannot send.
  const act = (path) => fetch(path, { method: "POST", headers: { "X-Kuro": "1" } });

  const openBrowser = async () => {
    const button = $("open-browser");
    button.disabled = true;
    try {
      const { ok, status } = await act("/api/browser");
      requests.notice = ok ? "" : status === 404 ? "ui.requests.no_browser" : "ui.requests.browser_failed";
      if (ok) requests.windowOpen = true;
    } catch {
      requests.notice = "ui.requests.browser_failed";
    }
    button.disabled = false;
    renderFlows();
  };

  const clearRequests = async () => {
    await act("/api/clear").catch(() => {});
    await loadRequests();
    $("flows-title").focus({ preventScroll: true });
  };

  // Lists the requests made on one connection.
  const showRequestsOf = (flow) => {
    const remote = flow.remote_host ?? remoteAddress(flow);
    requests.scope = { local: localAddress(flow), remote: remoteAddress(flow), name: clean(remote) };
    state.filters.q = "";
    $("search").value = "";
    if ($("packets").open) $("packets").close();
    closeDrawer();
    setMode("requests");
    $("flows-title").focus({ preventScroll: true });
  };

  const openRequest = (id) => {
    Object.assign(detail, { id, data: null, view: "response" });
    renderDetail();
    $("request").showModal();
    loadDetail();
  };

  const loadDetail = async () => {
    const { id } = detail;
    if (id === null) return;
    try {
      const response = await fetch(`/api/request?id=${id}`);
      const data = response.ok ? await response.json() : null;
      if (detail.id !== id) return;
      if (data) {
        if (!detail.data && data.messages) detail.view = "messages";
        detail.data = data;
      } else if (!detail.data) detail.data = { gone: true };
    } catch { return; }
    renderDetail();
  };

  const fact = (key, value, mono) => {
    const box = el("div", "detail detail-half");
    const dd = el("dd", mono ? "mono" : "", value);
    dd.translate = false;
    box.append(el("dt", "", t(key)), dd);
    return box;
  };

  const renderDetail = () => {
    const { data, view } = detail;
    const content = $("request-content");
    setHidden($("request-body"), !data);
    if (!data) { setText($("request-title"), "…"); setText($("request-kicker"), ""); return; }
    if (data.gone) {
      $("request-facts").replaceChildren();
      $("request-headers").replaceChildren();
      content.replaceChildren(el("p", "empty", t("ui.request.gone")));
      return;
    }
    setText($("request-title"), requestAddress(data));
    setText($("request-kicker"), [data.method, data.status, data.process && clean(data.process)].filter(Boolean).join(" · "));
    for (const button of document.querySelectorAll("[data-request-view]")) {
      setAttr(button, "aria-pressed", String(button.dataset.requestView === view));
    }
    setHidden($("request-messages-tab"), !data.messages);
    setHidden($("request-curl"), !data.method);
    const part = view === "request" ? data.request : data.response;
    setHidden($("request-save"), view === "messages" || part.body.kind === "none");
    setAttr($("request-save"), "href", `/api/body?id=${data.id}&sent=${view === "request"}`);

    // Rebuilding would lose the scroll position and any selected text.
    const signature = JSON.stringify([data.id, view, state.lang, data.status, data.size, data.sent, data.messages, data.done]);
    if (content.dataset.signature === signature) return;
    const stay = view === "messages" ? content.scrollTop + content.clientHeight < content.scrollHeight - 40 : true;
    const top = content.dataset.id === String(data.id) && content.dataset.view === view ? content.scrollTop : 0;
    Object.assign(content.dataset, { signature, id: data.id, view });

    $("request-facts").replaceChildren(
      fact("ui.requests.status", data.status === null ? "–" : String(data.status), true),
      fact("ui.requests.duration", formatMs(data.duration_ms)),
      fact("ui.requests.size", view === "request" ? formatBytes(data.sent) : formatBytes(data.size)),
      fact("ui.drawer.protocol", [data.protocol, data.tls ?? t("ui.request.unencrypted")].filter((v, i, all) => all.indexOf(v) === i).join(", ")),
    );
    $("request-headers").replaceChildren(...part.headers.flatMap(([name, value]) => [el("dt", "", clean(name)), el("dd", "mono", clean(value))]));
    content.replaceChildren(...(view === "messages" ? describeMessages(data) : describeBody(data, part, view)));
    content.scrollTop = view === "messages" && !stay ? content.scrollHeight : top;
  };

  const describeMessages = (data) => {
    const list = el("ul", "messages");
    for (const frame of data.frames) {
      const li = el("li", frame.outgoing ? "message is-out" : "message is-in");
      const head = el("p", "message-head", `${frame.outgoing ? "↑" : "↓"} ${t(frame.outgoing ? "ui.packets.sent" : "ui.packets.received")} · ${fmt.time.format(new Date(frame.ts))} · ${formatBytes(frame.len)}`);
      const text = el("pre", "dump dump-text");
      text.translate = false;
      if (frame.text === null) text.textContent = t("ui.request.binary_message");
      else fillText(text, frame.text.slice(0, 20000), looksJson(frame.text));
      li.append(head, text);
      list.append(li);
    }
    return [list];
  };

  const pairs = (text) => [...new URLSearchParams(text)].slice(0, 500);

  const pairList = (title, list) => {
    const box = el("div", "pairs");
    const dl = el("dl", "headers");
    dl.translate = false;
    dl.append(...list.flatMap(([name, value]) => [el("dt", "", clean(name)), el("dd", "mono", clean(value))]));
    box.append(el("h3", "", t(title)), dl);
    return box;
  };

  const looksJson = (text) => /^\s*[[{]/.test(text);

  // Colours the parts of JSON. Everything stays plain text in the page.
  const JSON_PARTS = /("(?:\\.|[^"\\])*")(\s*:)?|\b(?:true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;
  const MAX_COLOURED = 200000;

  const fillText = (node, text, json) => {
    let shown = text;
    if (json) {
      try { shown = JSON.stringify(JSON.parse(text), null, 2); } catch { json = false; }
    }
    if (!json || shown.length > MAX_COLOURED) { node.textContent = shown; return; }
    let at = 0;
    for (const match of shown.matchAll(JSON_PARTS)) {
      if (match.index > at) node.append(shown.slice(at, match.index));
      const kind = match[2] ? "json-key" : match[1] ? "json-text" : "json-value";
      node.append(el("span", kind, match[1] ?? match[0]));
      if (match[2]) node.append(match[2]);
      at = match.index + match[0].length;
    }
    node.append(shown.slice(at));
  };

  const describeBody = (data, part, view) => {
    const { body } = part;
    const nodes = [];
    if (view === "request" && data.path.includes("?")) nodes.push(pairList("ui.request.parameters", pairs(data.path.slice(data.path.indexOf("?") + 1))));
    if (body.kind === "none") {
      if (!nodes.length || view === "response") nodes.push(el("p", "empty", t(data.done ? "ui.request.no_body" : "ui.request.waiting")));
      return nodes;
    }
    const box = el("div");
    box.append(el("h3", "", `${t("ui.request.content")} · ${formatBytes(body.len)}`));
    if (body.kind === "image") {
      const image = el("img", "body-image");
      image.alt = t("ui.request.image");
      image.src = `data:${body.mime};base64,${body.data}`;
      box.append(image);
    } else if (body.kind === "binary") {
      const text = el("pre", "dump", hexDump(body.data.match(/../g) ?? [], 16));
      text.translate = false;
      box.append(el("p", "packet-note", t("ui.request.binary")), text);
    } else if (body.mime === "application/x-www-form-urlencoded") {
      box.replaceChildren(pairList("ui.request.form", pairs(body.data)));
    } else {
      const text = el("pre", "dump dump-text");
      text.translate = false;
      fillText(text, body.data, /json/.test(body.mime ?? "") || (!body.mime && looksJson(body.data)));
      box.append(text);
    }
    if (body.cut) box.append(el("p", "packet-note", t("ui.request.cut")));
    nodes.push(box);
    return nodes;
  };

  // For a POSIX shell, where nothing inside single quotes is special.
  const curlCommand = (data) => {
    const quote = (text) => `'${text.replaceAll("'", "'\\''")}'`;
    const skip = new Set(["host", "content-length", "accept-encoding", "connection"]);
    const lines = [`curl ${quote(requestUrl(data))}`];
    if (data.method !== "GET") lines.push(`-X ${quote(data.method)}`);
    for (const [name, value] of data.request.headers) if (!skip.has(name.toLowerCase())) lines.push(`-H ${quote(`${name}: ${value}`)}`);
    if (data.request.body.kind === "text") lines.push(`--data-raw ${quote(data.request.body.data)}`);
    lines.push("--compressed");
    return lines.join(" \\\n  ");
  };

  let copyTimer = 0;
  const copyCurl = async () => {
    const button = $("request-curl");
    let key = "ui.request.copied";
    try { await navigator.clipboard.writeText(curlCommand(detail.data)); } catch { key = "ui.request.copy_failed"; }
    setText(button, t(key));
    clearTimeout(copyTimer);
    copyTimer = setTimeout(() => setText(button, t("ui.request.copy_curl")), 2000);
  };

  /* ---------- Traffic chart ---------- */

  const CHART_SPAN_MS = 300000;
  const CHART_HEIGHT = 92;
  const CHART_RIGHT = 74; // room for the scale
  const SVG_NS = "http://www.w3.org/2000/svg";
  const chart = { points: [], width: 0, hover: null, nodes: null };

  const svgNode = (tag, className) => {
    const node = document.createElementNS(SVG_NS, tag);
    node.setAttribute("class", className);
    return node;
  };

  const loadHistory = async () => {
    try {
      const response = await fetch("/api/history");
      const older = (await response.json()).map((point) => ({ at: Date.parse(point.ts), value: point.bytes_per_sec }));
      const first = chart.points[0]?.at ?? Infinity;
      chart.points = [...older.filter((point) => point.at < first - 200), ...chart.points];
      renderChart();
    } catch { /* the chart fills up from now on */ }
  };

  const addPoint = (snapshot) => {
    const at = snapshot.receivedAt;
    chart.points.push({ at, value: snapshot.status.kpis.bytes_per_sec ?? 0 });
    while (chart.points[0].at < at - CHART_SPAN_MS - 60000) chart.points.shift();
  };

  // 1, 2 or 5 times a power of ten, so that the scale reads well.
  const niceMax = (value) => {
    const base = 10 ** Math.floor(Math.log10(Math.max(value, 1000)));
    return [1, 2, 5, 10].map((step) => step * base).find((step) => step >= value);
  };

  const createChart = () => {
    const svg = svgNode("svg", "chart-svg");
    svg.setAttribute("aria-hidden", "true");
    const grid = [0, 1, 2].map(() => svgNode("line", "chart-grid"));
    const labels = [0, 1].map(() => svgNode("text", "chart-label"));
    const area = svgNode("path", "chart-area");
    const line = svgNode("path", "chart-line");
    const cross = svgNode("line", "chart-cross");
    const dot = svgNode("circle", "chart-dot");
    dot.setAttribute("r", "4");
    svg.append(...grid, ...labels, area, line, cross, dot);
    $("chart").prepend(svg);
    chart.nodes = { svg, grid, labels, area, line, cross, dot };
  };

  const renderChart = () => {
    if (!state.view) return;
    if (!chart.nodes) createChart();
    const width = $("chart").clientWidth;
    if (!width) return;
    const { svg, grid, labels, area, line, cross, dot } = chart.nodes;
    const end = state.view.receivedAt;
    const points = chart.points.filter((point) => point.at <= end && point.at >= end - CHART_SPAN_MS);
    const plot = width - CHART_RIGHT;
    const peak = Math.max(0, ...points.map((point) => point.value));
    const top = niceMax(peak);
    const x = (at) => plot - ((end - at) / CHART_SPAN_MS) * plot;
    const y = (value) => CHART_HEIGHT - 6 - (value / top) * (CHART_HEIGHT - 18);

    svg.setAttribute("viewBox", `0 0 ${width} ${CHART_HEIGHT}`);
    [0, top / 2, top].forEach((value, i) => {
      const at = y(value).toFixed(1);
      for (const [name, pos] of [["x1", 0], ["x2", plot], ["y1", at], ["y2", at]]) grid[i].setAttribute(name, pos);
      if (!i) return;
      labels[i - 1].setAttribute("x", plot + 8);
      labels[i - 1].setAttribute("y", Number(at) + 4);
      setText(labels[i - 1], `${formatBytes(value)}/s`);
    });
    const path = points.map((point) => `${x(point.at).toFixed(1)} ${y(point.value).toFixed(1)}`).join("L");
    line.setAttribute("d", points.length > 1 ? `M${path}` : "");
    area.setAttribute("d", points.length > 1 ? `M${path}L${plot} ${y(0)}L${x(points[0].at).toFixed(1)} ${y(0)}Z` : "");

    const now = `${formatBytes(state.view.status.kpis.bytes_per_sec ?? 0)}/s`;
    const peakText = t("ui.traffic.peak", { value: `${formatBytes(peak)}/s` });
    setText($("traffic-now"), now);
    setText($("traffic-peak"), peakText);
    setAttr($("chart"), "aria-label", `${t("ui.traffic.title")}: ${now}. ${peakText}`);

    const near = chart.hover === null ? null : points.reduce((best, point) =>
      (!best || Math.abs(x(point.at) - chart.hover) < Math.abs(x(best.at) - chart.hover) ? point : best), null);
    const tip = $("chart-tip");
    setHidden(tip, !near);
    const marked = near ?? points.at(-1);
    dot.setAttribute("cx", marked ? x(marked.at).toFixed(1) : -10);
    dot.setAttribute("cy", marked ? y(marked.value).toFixed(1) : -10);
    for (const [name, pos] of [["x1", near ? x(near.at) : -10], ["x2", near ? x(near.at) : -10], ["y1", 6], ["y2", CHART_HEIGHT - 6]]) cross.setAttribute(name, pos);
    if (near) {
      setText(tip, `${formatBytes(near.value)}/s · ${fmt.time.format(near.at)}`);
      tip.style.left = `${Math.min(Math.max(x(near.at), tip.offsetWidth / 2), width - tip.offsetWidth / 2)}px`;
    }
  };

  /* ---------- Packet contents ---------- */

  const PACKET_LIMIT = 1000;
  const packets = { flowId: null, flow: null, view: "story", list: [], rows: new Map(), selected: null, contents: null, loading: false, failed: false };

  const showsEmpty = () => $("packets-all").checked;
  const visiblePackets = () => packets.list.filter((packet) => showsEmpty() || packet.kind !== "empty" || packet.seq === packets.selected);

  const openPackets = () => {
    const flow = state.selectedFlow;
    Object.assign(packets, { flowId: flow.id, flow, view: "story", list: [], rows: new Map(), selected: null, contents: null, failed: false });
    $("packet-list").replaceChildren();
    const remote = flow.remote_host ?? remoteAddress(flow);
    setText($("packets-title"), [processName(flow), remote && clean(remote)].filter(Boolean).join(" → "));
    setAttr($("packets-pcap"), "href", `/api/pcap?id=${encodeURIComponent(flow.id)}`);
    $("packets").showModal();
    renderPackets();
    loadPackets();
  };

  const loadPackets = async () => {
    if (!$("packets").open || packets.loading) return;
    const { flowId } = packets;
    packets.loading = true;
    try {
      const after = packets.list.at(-1)?.seq ?? 0;
      const response = await fetch(`/api/packets?id=${encodeURIComponent(flowId)}&after=${after}`);
      // A connection that has ended is no longer known; keep what is shown.
      const added = response.ok ? await response.json() : [];
      if (packets.flowId !== flowId) return;
      packets.failed = false;
      packets.list = [...packets.list, ...added].slice(-PACKET_LIMIT);
    } catch {
      packets.failed = true;
    } finally {
      packets.loading = false;
    }
    if (packets.flowId !== flowId) { loadPackets(); return; }
    if (packets.selected === null) {
      const readable = (packet) => ["http", "text", "dns"].includes(packet.kind);
      const first = visiblePackets().find(readable) ?? visiblePackets()[0];
      if (first) selectPacket(first.seq);
    }
    renderPackets();
  };

  const selectPacket = async (seq) => {
    packets.selected = seq;
    renderPackets();
    let contents;
    try {
      const response = await fetch(`/api/packet?seq=${seq}`);
      contents = response.ok ? await response.json() : { seq, gone: true };
    } catch { contents = { seq, gone: true }; }
    if (packets.selected !== seq) return;
    packets.contents = contents;
    renderPacket();
    $("packet-view").scrollTop = 0;
  };

  // Well-known ports, to say in words what a connection is for.
  const PORT_USES = {
    443: "web_secure", 8443: "web_secure", 80: "web", 8080: "web", 53: "dns", 22: "remote", 3389: "remote",
    25: "mail", 465: "mail", 587: "mail", 143: "mail", 993: "mail", 110: "mail", 995: "mail",
  };
  const BURST_GAP_MS = 1500;
  const SMALL_BURST = 300;
  const KEEPALIVE_GAP_MS = 5000;

  // Turns packets into steps a person can follow. Packets that carry data
  // without readable meaning are summed up until the connection falls quiet.
  const tellStory = (list, server) => {
    const steps = [];
    let burst = null;
    let closed = false;
    let greeting = false; // between the request for encryption and the answer
    let lastData = -Infinity;
    let message = -Infinity; // time of the last part of an HTTP message
    const add = (packet, key, params = {}) => {
      burst = null;
      steps.push({ seq: packet.seq, at: packet.ts, key, params, outgoing: packet.outgoing });
    };
    for (const packet of list) {
      const info = clean(packet.info);
      if (packet.kind === "empty") {
        if (info === "SYN") add(packet, packet.outgoing ? "open" : "open_in");
        else if (/FIN|RST/.test(info) && !closed) { closed = true; add(packet, info.includes("RST") ? "reset" : "close"); }
      } else if (packet.kind === "dns") {
        const [question, answer] = info.split(" = ");
        const name = question.slice(question.indexOf(" ") + 1);
        if (answer === undefined) add(packet, "dns_ask", { name });
        else if (/[.:]/.test(answer)) add(packet, "dns_answer", { name, answer });
        else add(packet, "dns_empty", { name });
      } else if (packet.kind === "http") {
        const status = /^HTTP\/\S+ (.+)/.exec(info);
        message = Date.parse(packet.ts);
        lastData = message;
        add(packet, status ? "http_answer" : "http_ask", { text: status ? status[1] : info.replace(/ HTTP\/\S+$/, "") });
      } else if (packet.kind === "tls" && info.startsWith("TLS ClientHello")) {
        const name = info.slice(16);
        greeting = true;
        // Tools that get around blocking send another name ahead of the real one.
        const decoy = name && server && name !== server;
        add(packet, decoy ? "tls_decoy" : name ? "tls_ask" : "tls_ask_unnamed", { name, server });
      } else if (packet.kind === "tls" && info === "TLS ServerHello") {
        greeting = false;
        add(packet, "tls_answer");
      } else if (packet.kind !== "tls") {
        const at = Date.parse(packet.ts);
        const quiet = at - lastData > KEEPALIVE_GAP_MS;
        lastData = at;
        if (greeting && packet.outgoing) continue; // rest of the split request
        if (at - message < BURST_GAP_MS) { message = at; continue; } // rest of the HTTP message
        if (!burst || at - burst.last > BURST_GAP_MS) {
          burst = { seq: packet.seq, at: packet.ts, sent: 0, received: 0, quiet };
          steps.push(burst);
        }
        burst.last = at;
        burst[packet.outgoing ? "sent" : "received"] += packet.payload_len;
      }
    }
    return steps;
  };

  const describeStep = (step) => {
    if (step.key) return [t(`ui.story.${step.key}`, step.params), step.outgoing];
    const { sent, received } = step;
    const sizes = { sent: formatBytes(sent), received: formatBytes(received) };
    if (step.quiet && sent + received < SMALL_BURST) return [t("ui.story.small", { size: formatBytes(sent + received) }), sent >= received];
    if (!sent) return [t("ui.story.only_received", sizes), false];
    if (!received) return [t("ui.story.only_sent", sizes), true];
    if (received > sent * 3) return [t("ui.story.received", sizes), false];
    if (sent > received * 3) return [t("ui.story.sent", sizes), true];
    return [t("ui.story.both", sizes), true];
  };

  const renderStory = () => {
    const { flow, list } = packets;
    const remote = flow.remote_host ?? flow.remote_ip;
    const use = flow.protocol === "DNS" ? "dns" : PORT_USES[flow.remote_port] ?? "other";
    const names = { process: processName(flow), server: remote ? clean(remote) : t("ui.value.none") };
    setText($("story-lead"), t(flow.listening || !remote ? "ui.story.lead_listening" : `ui.story.lead_${use}`, names));
    const total = (outgoing) => formatBytes(list.reduce((sum, packet) => sum + (packet.outgoing === outgoing ? packet.payload_len : 0), 0));
    const read = state.view?.flows.find((item) => item.id === flow.id)?.requests ?? flow.requests;
    const secret = list.some((packet) => packet.kind === "encrypted" || packet.kind === "tls");
    setText($("story-note"), list.length
      ? `${t("ui.story.totals", { sent: total(true), received: total(false) })} ${secret && !read ? t("ui.story.secret") : ""}`.trim() : "");
    setText($("story-key"), secret && !read ? t("ui.story.how_to_read") : "");
    setHidden($("story-requests"), !read);
    if (read) setText($("story-requests"), t("ui.requests.of_flow", { count: fmt.integer.format(read) }));

    const steps = tellStory(list, flow.remote_host).slice(-300);
    const box = $("story-list");
    // Steps only grow at the end, so rows are reused by position.
    while (box.children.length > steps.length) box.lastElementChild.remove();
    steps.forEach((step, i) => {
      let row = box.children[i];
      if (!row) {
        row = el("li");
        const button = el("button", "step");
        button.type = "button";
        const way = el("span", "packet-way");
        way.setAttribute("aria-hidden", "true");
        button.append(way, el("span", "step-text"), el("span", "packet-time"));
        button.addEventListener("click", () => {
          setPacketsView("list");
          selectPacket(Number(row.dataset.seq));
          packets.rows.get(Number(row.dataset.seq))?.li.scrollIntoView({ block: "center" });
        });
        row.append(button);
        box.append(row);
      }
      const [text, outgoing] = describeStep(step);
      const [way, label, time] = row.firstElementChild.children;
      row.dataset.seq = step.seq;
      setText(way, outgoing ? "↑" : "↓");
      way.className = `packet-way ${outgoing ? "is-out" : "is-in"}`;
      setText(label, text);
      setText(time, fmt.time.format(new Date(step.at)));
    });
    setHidden($("story-empty"), steps.length > 0);
    setText($("story-empty"), t(packets.failed ? "ui.flows.load_failed" : list.length ? "ui.packets.only_empty" : "ui.packets.none"));
  };

  const setPacketsView = (view) => {
    packets.view = view;
    renderPackets();
  };

  const createPacketRow = (packet) => {
    const li = el("li");
    const button = el("button", "packet");
    button.type = "button";
    const way = el("span", `packet-way ${packet.outgoing ? "is-out" : "is-in"}`, packet.outgoing ? "↑" : "↓");
    way.setAttribute("aria-hidden", "true");
    const direction = el("span", "visually-hidden");
    const info = el("span", "packet-line mono");
    info.translate = false;
    const time = el("span", "packet-time");
    const size = el("span", "packet-size");
    button.append(way, direction, info, size, time);
    button.addEventListener("click", () => selectPacket(packet.seq));
    li.append(button);
    return { li, button, direction, info, time, size };
  };

  const renderPackets = () => {
    if (!$("packets").open) return;
    const story = packets.view === "story";
    setHidden($("story"), !story);
    setHidden($("packets-body"), story);
    setHidden($("packets-all-label"), story);
    for (const button of document.querySelectorAll("[data-packets-view]")) {
      setAttr(button, "aria-pressed", String(button.dataset.packetsView === packets.view));
    }
    if (story) { renderStory(); return; }
    const shown = visiblePackets();
    const list = $("packet-list");
    const wanted = shown.map((packet) => {
      let row = packets.rows.get(packet.seq);
      if (!row) { row = createPacketRow(packet); packets.rows.set(packet.seq, row); }
      setText(row.direction, t(packet.outgoing ? "ui.packets.sent" : "ui.packets.received"));
      setText(row.info, packet.info ? clean(packet.info) : t(`ui.packets.kind.${packet.kind}`));
      setText(row.time, fmt.time.format(new Date(packet.ts)));
      setText(row.size, formatBytes(packet.payload_len || packet.len));
      setAttr(row.button, "aria-current", packet.seq === packets.selected ? "true" : null);
      return row.li;
    });
    reconcile(list, wanted, pinnedChild(list));
    const known = new Set(packets.list.map((packet) => packet.seq));
    for (const seq of packets.rows.keys()) if (!known.has(seq)) packets.rows.delete(seq);
    const empty = $("packets-empty");
    setHidden(empty, shown.length > 0);
    setText(empty, t(packets.failed ? "ui.flows.load_failed" : packets.list.length ? "ui.packets.only_empty" : "ui.packets.none"));
    renderPacket();
  };

  const renderPacket = () => {
    const { contents } = packets;
    const ready = contents && contents.seq === packets.selected;
    setHidden($("packet-view"), !ready);
    if (!ready) return;
    setText($("packet-info"), contents.info ? clean(contents.info) : "");
    setText($("packet-note"), t(contents.gone ? "ui.packets.gone" : `ui.packets.note.${contents.kind}`));
    for (const id of ["packet-text-box", "packet-content-box"]) setHidden($(id), true);
    setHidden($("packet-header-title").parentElement, Boolean(contents.gone));
    if (contents.gone) return;
    const bytes = contents.hex.match(/../g) ?? [];
    const header = bytes.slice(0, contents.payload_at);
    const content = bytes.slice(contents.payload_at);
    setHidden($("packet-text-box"), !known(contents.text));
    setText($("packet-text"), contents.text ?? "");
    setHidden($("packet-content-box"), !content.length);
    setText($("packet-content-title"), t("ui.packets.content", { size: formatBytes(content.length) }));
    setText($("packet-content"), hexDump(content, 16));
    setText($("packet-header-title"), t("ui.packets.header", { size: formatBytes(header.length) }));
    setText($("packet-header"), hexDump(header, 16));
  };

  const movePacketFocus = (event) => {
    const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
    const shown = visiblePackets();
    const index = shown.findIndex((packet) => packet.seq === packets.selected);
    const next = shown[index + step];
    if (!step || !next) return;
    event.preventDefault();
    selectPacket(next.seq);
    packets.rows.get(next.seq)?.button.focus();
  };

  /* ---------- Details drawer ---------- */

  let returnFocus = null;

  const formatHex = (hex) => hexDump(hex.trim().split(/\s+/).filter((byte) => /^[0-9a-f]{2}$/i.test(byte)), 8);

  const hexDump = (bytes, perLine) => {
    const lines = [];
    for (let i = 0; i < bytes.length; i += perLine) {
      const part = bytes.slice(i, i + perLine);
      const ascii = part.map((byte) => {
        const code = parseInt(byte, 16);
        return code > 31 && code < 127 ? String.fromCharCode(code) : ".";
      }).join("");
      lines.push(`${i.toString(16).padStart(4, "0")}  ${part.join(" ").toLowerCase().padEnd(perLine * 3 - 1)}  ${ascii}`);
    }
    return lines.join("\n");
  };

  const setValue = (id, value, missingKey) => {
    const node = $(id);
    setText(node, known(value) ? value : t(missingKey));
    node.classList.toggle("is-unknown", !known(value));
  };

  const renderDrawer = () => {
    if (state.selectedId === null) return;
    const byId = (snapshot) => snapshot?.flows.find((flow) => flow.id === state.selectedId);
    const current = byId(state.view);
    if (current) state.selectedFlow = current;
    const flow = state.selectedFlow;

    setText($("drawer-title"), processName(flow));
    setText($("drawer-ended"), current && current.state !== "CLOSED" ? "" : t("ui.drawer.ended"));
    let proto = $("d-protocol").firstElementChild;
    if (!proto) { proto = el("span"); proto.translate = false; $("d-protocol").append(proto); }
    setProto(proto, flow.protocol);
    setText($("d-state"), flow.state);
    setText($("d-source"), localAddress(flow));
    setValue("d-destination", remoteAddress(flow), flow.listening ? "ui.value.listening" : "ui.value.none");
    setValue("d-pid", known(flow.pid) ? String(flow.pid) : null, "ui.value.unknown");
    setValue("d-exe", known(flow.exe_path) ? clean(flow.exe_path) : null, isOwnerless(flow) ? "ui.value.closed_connection_hint" : "ui.value.unknown");
    setHidden($("d-host-row"), !known(flow.remote_host));
    setText($("d-host"), clean(flow.remote_host ?? ""));
    setHidden($("d-service-row"), !known(flow.service));
    setText($("d-service"), serviceName(flow));
    setText($("d-first"), formatMoment(flow.first_seen));
    setText($("d-last"), formatMoment(flow.last_seen));

    const socket = isSocketMode();
    setHidden($("d-traffic"), socket);
    setHidden($("open-packets"), socket || !known(flow.packets));
    setHidden($("open-requests"), !flow.requests);
    if (flow.requests) setText($("open-requests"), t("ui.requests.of_flow", { count: fmt.integer.format(flow.requests) }));
    setHidden($("d-unavailable"), !socket);
    const reason = state.view.status.mode_note;
    setText($("d-reason"), reason ? t(reason) : "");
    if (!socket) {
      setValue("d-bytes", known(flow.bytes) ? formatBytes(flow.bytes) : null, "ui.value.no_packets");
      setValue("d-rate", known(flow.byte_rate) ? `${formatBytes(flow.byte_rate)}/s` : null, "ui.value.no_packets");
      setValue("d-packets", known(flow.packets) ? fmt.integer.format(flow.packets) : null, "ui.value.no_packets");
      setValue("d-dns", known(flow.dns_query) ? clean(flow.dns_query) : null, "ui.value.none");
      setValue("d-hex", known(flow.hex_preview) ? formatHex(flow.hex_preview) : null, "ui.value.no_packets");
    }

    // The server can only export a connection it still knows.
    setHidden($("drawer-export").parentElement, !byId(state.latest));
    const id = encodeURIComponent(flow.id);
    setAttr($("drawer-json"), "href", `/api/export?format=json&kind=flows&id=${id}`);
    setAttr($("drawer-csv"), "href", `/api/export?format=csv&kind=flows&id=${id}`);
  };

  // Below 1100px the drawer covers the page, so it behaves as a modal dialog.
  const applyDrawerMode = () => {
    const open = state.selectedId !== null;
    const modal = open && narrow.matches;
    const drawer = $("drawer");
    setAttr(drawer, "role", modal ? "dialog" : null);
    setAttr(drawer, "aria-modal", modal ? "true" : null);
    setHidden($("scrim"), !modal);
    root.classList.toggle("is-locked", modal);
    for (const node of document.querySelectorAll("[data-behind]")) node.inert = modal;
  };

  const openDrawer = (id, source, { moveFocus = true, byPointer = false } = {}) => {
    const flow = state.view?.flows.find((item) => item.id === id);
    if (!flow) return;
    const wasOpen = state.selectedId !== null;
    state.selectedId = id;
    state.selectedFlow = flow;
    returnFocus = source;
    setHidden($("drawer"), false);
    $("workspace").classList.add("has-drawer");
    if (rows.has(id)) setRoving(id);
    renderDrawer();
    renderFlows();
    applyDrawerMode();
    $("drawer-body").scrollTop = 0;
    $("drawer-title").classList.toggle("by-pointer", byPointer);
    if (moveFocus) $("drawer-title").focus({ preventScroll: !narrow.matches && wasOpen });
    writeUrl();
  };

  const closeDrawer = () => {
    if (state.selectedId === null) return;
    const id = state.selectedId;
    const hadFocus = $("drawer").contains(document.activeElement) || document.activeElement === document.body;
    state.selectedId = null;
    state.selectedFlow = null;
    applyDrawerMode();
    setHidden($("drawer"), true);
    $("workspace").classList.remove("has-drawer");
    renderFlows();
    if (hadFocus) {
      const target = returnFocus?.isConnected ? returnFocus : rows.get(id)?.open ?? rows.get(rovingId)?.open ?? $("flows-title");
      target.focus({ preventScroll: true });
      target.scrollIntoView({ block: "nearest" });
    }
    returnFocus = null;
    writeUrl();
  };

  /* ---------- Alerts ---------- */

  const alertRows = new Map();
  let seenAlerts = null;
  let pendingAlerts = [];
  let lastAnnounced = -Infinity;

  const alertMessage = (alert) => {
    const params = {};
    for (const [name, value] of Object.entries(alert.params ?? {})) {
      // Some parameters are locale keys, such as alert.reason.long_name.
      params[name] = value.startsWith("alert.") && messages.has(value) ? t(value) : clean(value);
    }
    return messages.has(alert.key) ? t(alert.key, params) : clean(alert.message);
  };

  const createAlert = () => {
    const li = el("li", "alert");
    const severity = el("span", "alert-severity");
    const body = el("div", "alert-body");
    const message = el("p", "alert-message");
    const rule = el("p", "alert-rule");
    const time = el("time", "alert-time");
    const action = el("div", "alert-action");
    body.append(message, rule);
    li.append(severity, body, time, action);
    return { li, severity, message, rule, time, action };
  };

  const renderAlerts = () => {
    const empty = $("alert-empty");
    if (!state.view) {
      if (state.link === "connecting") setEmpty(empty, "ui.alerts.loading");
      else setEmpty(empty, "ui.flows.load_failed", "ui.flows.load_failed_hint");
      return;
    }
    const alerts = state.view.alerts;
    const flowIds = new Set(state.view.flows.map((flow) => flow.id));
    const shown = alerts.slice(0, state.alertLimit);
    const list = $("alert-list");
    const wanted = shown.map((alert) => {
      let row = alertRows.get(alert.id);
      if (!row) { row = createAlert(); alertRows.set(alert.id, row); }
      setAttr(row.li, "data-severity", alert.severity);
      setText(row.severity, t(`severity.${alert.severity}`));
      setText(row.message, alertMessage(alert));
      setText(row.rule, t(`rule.${alert.rule}`));
      setAttr(row.time, "datetime", alert.ts);
      setText(row.time, formatMoment(alert.ts));
      let button = row.action.firstElementChild;
      if (alert.flow_id && flowIds.has(alert.flow_id)) {
        if (!button) {
          button = el("button", "button");
          button.type = "button";
          button.addEventListener("click", (event) => openDrawer(alert.flow_id, button, { byPointer: event.detail > 0 }));
          row.action.append(button);
        }
        setText(button, t("ui.alerts.show_flow"));
      } else if (button) {
        const focused = document.activeElement === button;
        button.remove();
        if (focused) $("alerts-title").focus({ preventScroll: true });
      }
      return row.li;
    });
    reconcile(list, wanted, pinnedChild(list));
    const present = new Set(shown.map((alert) => alert.id));
    for (const id of alertRows.keys()) if (!present.has(id)) alertRows.delete(id);
    setEmpty(empty, "ui.alerts.empty", "ui.alerts.empty_hint");
    setHidden(empty, alerts.length > 0);
    renderMore($("alert-more"), alerts.length - shown.length, ALERT_STEP);
  };

  // New alerts are read out as one summary, at most every ten seconds.
  const announceAlerts = () => {
    const alerts = state.view.alerts;
    if (seenAlerts) pendingAlerts.push(...alerts.filter((alert) => !seenAlerts.has(alert.id)));
    seenAlerts = new Set(alerts.map((alert) => alert.id));
    if (!pendingAlerts.length || performance.now() - lastAnnounced < ALERT_ANNOUNCE_GAP_MS) return;
    lastAnnounced = performance.now();
    announce(t("ui.alerts.announce", { count: fmt.integer.format(pendingAlerts.length), message: alertMessage(pendingAlerts[0]) }));
    pendingAlerts = [];
  };

  const announce = (text) => { $("announcer").textContent = text; };

  /* ---------- Status, summary and context ---------- */

  const renderStatus = () => {
    const linkUp = state.link === "live";
    const shown = linkUp && state.paused ? "paused" : state.link;
    setAttr($("connection"), "data-state", shown);
    setText($("connection-text"), t(`ui.connection.${shown}`));
    const mode = $("connection-mode");
    setHidden(mode, !state.view);
    if (state.view) {
      setText(mode, state.view.status.mode);
      setAttr($("connection"), "title", t(isSocketMode() ? "mode.socket" : "mode.pcap"));
    }

    const lost = state.link === "disconnected" || state.link === "stale";
    setText($("lost-text"), lost && state.view ? t("ui.connection.lost") : "");
    setHidden($("lost-text"), !(lost && state.view));

    $("pause").classList.toggle("is-paused", state.paused);
    root.classList.toggle("is-paused", state.paused);
    setText($("pause-text"), t(state.paused ? "ui.action.resume" : "ui.action.pause"));

    if (!state.view) return;
    const { status, receivedAt } = state.view;
    const note = state.paused ? "ui.paused_hint" : status.mode_note;
    setText($("mode-note"), note ? t(note) : "");
    setText($("updated"), t(state.paused ? "ui.paused_at" : "ui.updated", { time: fmt.time.format(receivedAt) }));
    setText($("uptime"), t("ui.uptime", { time: formatDuration(status.uptime_secs) }));
  };

  const renderKpis = () => {
    if (!state.view) return;
    const { kpis } = state.view.status;
    setText($("kpi-processes"), fmt.integer.format(kpis.active_processes));
    setText($("kpi-ports"), fmt.integer.format(kpis.locked_ports));
    setText($("kpi-packets"), (kpis.packets_per_sec < 10 ? fmt.decimal : fmt.integer).format(kpis.packets_per_sec));
    setText($("kpi-packets-hint"), t(isSocketMode() ? "ui.kpi.packets_hint_socket" : "ui.kpi.packets_hint_pcap"));
    setText($("kpi-alerts"), fmt.integer.format(kpis.active_alerts));
    const severities = state.view.alerts.map((alert) => alert.severity);
    const top = kpis.active_alerts ? ["critical", "warning"].find((level) => severities.includes(level)) : null;
    setAttr($("kpi-alerts"), "data-severity", top ?? null);
  };

  const renderAll = () => {
    renderStatus();
    renderKpis();
    renderChart();
    renderFlows();
    renderDrawer();
    renderAlerts();
    renderPackets();
    renderDetail();
  };

  /* ---------- Live updates ---------- */

  let socket = null;
  let failures = 0;
  let retryTimer = 0;
  let lastMessageAt = 0;
  let typicalGap = 0;

  const setLink = (link) => {
    if (state.link === link) return;
    state.link = link;
    renderStatus();
    if (!state.view) { renderFlows(); renderAlerts(); }
  };

  const onSnapshot = (snapshot) => {
    const now = performance.now();
    if (lastMessageAt) typicalGap = typicalGap ? typicalGap * 0.7 + (now - lastMessageAt) * 0.3 : now - lastMessageAt;
    lastMessageAt = now;
    failures = 0;
    const first = !state.view;
    state.latest = { ...snapshot, receivedAt: Date.now() };
    addPoint(state.latest);
    state.link = "live";
    if (state.paused && state.view) {
      renderStatus();
      if (state.selectedId !== null) renderDrawer();
      return;
    }
    showLatest();
    if (first) { restoreSelection(); loadHistory(); }
  };

  const showLatest = () => {
    state.view = state.latest;
    renderAll();
    announceAlerts();
    loadPackets();
    loadRequests();
  };

  const connect = () => {
    clearTimeout(retryTimer);
    retryTimer = 0;
    const scheme = window.location.protocol === "https:" ? "wss" : "ws";
    const current = new WebSocket(`${scheme}://${window.location.host}/ws`);
    socket = current;
    lastMessageAt = 0;
    typicalGap = 0;
    current.addEventListener("open", () => { if (socket === current) lastMessageAt = performance.now(); });
    current.addEventListener("message", (event) => {
      if (socket !== current) return;
      let data;
      try { data = JSON.parse(event.data); } catch { return; }
      if (data?.type === "snapshot") onSnapshot(data);
    });
    current.addEventListener("close", () => {
      if (socket !== current) return;
      socket = null;
      failures += 1;
      setLink(failures >= FAILURES_UNTIL_DISCONNECTED ? "disconnected" : "reconnecting");
      const wait = Math.min(BACKOFF_MAX_MS, BACKOFF_MIN_MS * 2 ** (failures - 1));
      retryTimer = setTimeout(connect, wait * (0.8 + Math.random() * 0.4));
    });
  };

  // An open socket that has gone quiet is not live. The limit adapts to the
  // collection interval, which the user can configure.
  const checkFreshness = () => {
    if (state.link !== "live" || !lastMessageAt) return;
    const limit = typicalGap ? Math.max(STALE_MIN_MS, typicalGap * 3) : FIRST_GAP_MS;
    if (performance.now() - lastMessageAt > limit) setLink("stale");
  };

  const togglePause = () => {
    state.paused = !state.paused;
    if (!state.paused && state.latest) showLatest();
    else renderStatus();
  };

  /* ---------- URL ---------- */

  let urlTimer = 0;
  let wantedFlow = null;

  const readUrl = () => {
    const params = new URLSearchParams(window.location.search);
    state.filters.q = (params.get("q") ?? "").slice(0, 200);
    state.filters.proto = PROTOCOLS.includes(params.get("proto")) ? params.get("proto") : "";
    state.filters.state = (params.get("state") ?? "").slice(0, 40);
    const key = params.get("sort");
    if (key && Object.hasOwn(COLUMNS, key)) state.sort = { key, dir: params.get("dir") === "desc" ? "desc" : "asc" };
    wantedFlow = params.get("flow");
    if (["apps", "requests"].includes(params.get("view"))) state.mode = params.get("view");
    $("search").value = state.filters.q;
    for (const input of $("filters").elements.proto) input.checked = input.value === state.filters.proto;
  };

  const writeUrl = () => {
    clearTimeout(urlTimer);
    urlTimer = setTimeout(() => {
      const params = new URLSearchParams();
      if (state.filters.q.trim()) params.set("q", state.filters.q.trim());
      if (state.filters.proto) params.set("proto", state.filters.proto);
      if (state.filters.state) params.set("state", state.filters.state);
      if (state.sort.key !== BASE_SORT.key || state.sort.dir !== BASE_SORT.dir) {
        params.set("sort", state.sort.key);
        params.set("dir", state.sort.dir);
      }
      if (state.mode !== "flows") params.set("view", state.mode);
      if (state.selectedId !== null) params.set("flow", state.selectedId);
      const query = params.toString();
      window.history.replaceState(null, "", query ? `?${query}` : window.location.pathname);
    }, 250);
  };

  const restoreSelection = () => {
    if (wantedFlow) openDrawer(wantedFlow, null, { moveFocus: false });
    wantedFlow = null;
    writeUrl();
  };

  /* ---------- Events ---------- */

  let countTimer = 0;

  const filtersChanged = () => {
    state.rowLimit = ROW_STEP;
    renderFlows();
    $("table-scroll").scrollTop = 0;
    writeUrl();
    clearTimeout(countTimer);
    countTimer = setTimeout(() => { if (state.view) announce($("flow-count").textContent); }, 800);
  };

  const bindEvents = () => {
    for (const button of document.querySelectorAll("[data-lang]")) {
      button.addEventListener("click", () => {
        const { lang } = button.dataset;
        setLanguage(lang).then(() => storeLang(lang), (error) => console.warn(error.message));
      });
    }
    $("pause").addEventListener("click", togglePause);

    $("filters").addEventListener("submit", (event) => event.preventDefault());
    $("search").addEventListener("input", (event) => { state.filters.q = event.target.value; filtersChanged(); });
    $("state").addEventListener("change", (event) => { state.filters.state = event.target.value; filtersChanged(); });
    for (const input of $("filters").elements.proto) {
      input.addEventListener("change", () => { state.filters.proto = input.value; filtersChanged(); });
    }
    $("clear-filters").addEventListener("click", () => {
      state.filters = { q: "", proto: "", state: "" };
      $("filters").reset();
      filtersChanged();
      $("search").focus();
    });

    for (const button of document.querySelectorAll("[data-view]")) {
      button.addEventListener("click", () => setMode(button.dataset.view));
    }

    new ResizeObserver(renderChart).observe($("chart"));
    $("chart").addEventListener("pointermove", (event) => {
      chart.hover = event.clientX - $("chart").getBoundingClientRect().left;
      renderChart();
    });
    $("chart").addEventListener("pointerleave", () => { chart.hover = null; renderChart(); });

    $("open-browser").addEventListener("click", openBrowser);
    $("request-clear").addEventListener("click", clearRequests);
    $("request-scope").addEventListener("click", () => { requests.scope = null; renderFlows(); $("flows-title").focus({ preventScroll: true }); });
    $("open-requests").addEventListener("click", () => showRequestsOf(state.selectedFlow));
    $("story-requests").addEventListener("click", () => showRequestsOf(packets.flow));
    $("request-close").addEventListener("click", () => $("request").close());
    $("request").addEventListener("click", (event) => { if (event.target === $("request")) $("request").close(); });
    $("request").addEventListener("close", () => { detail.id = null; detail.data = null; });
    $("request-curl").addEventListener("click", copyCurl);
    for (const button of document.querySelectorAll("[data-request-view]")) {
      button.addEventListener("click", () => { detail.view = button.dataset.requestView; renderDetail(); });
    }
    $("open-packets").addEventListener("click", openPackets);
    $("packets-close").addEventListener("click", () => $("packets").close());
    for (const button of document.querySelectorAll("[data-packets-view]")) {
      button.addEventListener("click", () => setPacketsView(button.dataset.packetsView));
    }
    $("packets-all").addEventListener("change", renderPackets);
    $("packet-list").addEventListener("keydown", movePacketFocus);
    $("packets").addEventListener("click", (event) => { if (event.target === $("packets")) $("packets").close(); });

    const body = $("flow-rows");
    body.addEventListener("click", (event) => {
      const row = event.target.closest("tr");
      const selection = window.getSelection();
      // Selecting text inside a row should not open it. detail 0 is the keyboard.
      if (!row || (event.detail > 0 && selection && !selection.isCollapsed && row.contains(selection.anchorNode))) return;
      openDrawer(row.dataset.id, row.querySelector(".row-open"), { byPointer: event.detail > 0 });
    });
    body.addEventListener("keydown", moveRowFocus);
    body.addEventListener("focusin", (event) => {
      const row = event.target.closest("tr");
      if (row) setRoving(row.dataset.id);
    });
    $("flow-more").firstElementChild.addEventListener("click", () => {
      const next = shownIds.length;
      state.rowLimit += ROW_STEP;
      renderFlows();
      rows.get(shownIds[next])?.open.focus({ preventScroll: true });
    });
    $("alert-more").firstElementChild.addEventListener("click", () => {
      state.alertLimit += ALERT_STEP;
      renderAlerts();
      if ($("alert-more").hidden) $("alerts-title").focus({ preventScroll: true });
    });

    $("drawer-close").addEventListener("click", closeDrawer);
    $("scrim").addEventListener("click", closeDrawer);
    document.addEventListener("keydown", (event) => {
      if (event.key !== "Escape" || event.defaultPrevented || event.isComposing || $("packets").open || $("request").open) return;
      if (event.target === $("search") && $("search").value) return; // the field clears itself first
      closeDrawer();
    });
    narrow.addEventListener("change", applyDrawerMode);
    setInterval(checkFreshness, 1000);
    // Try again at once when the user returns to a disconnected page.
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden && retryTimer) connect();
    });
  };

  const serverLang = async () => {
    try {
      const response = await fetch("/api/status");
      const { lang } = await response.json();
      return LANGS.includes(lang) ? lang : "en";
    } catch { return "en"; }
  };

  const boot = async () => {
    root.classList.add("is-booting");
    const reveal = setTimeout(() => root.classList.remove("is-booting"), 1500);
    buildFormats("en");
    readUrl();
    bindEvents();
    try {
      await setLanguage(readStoredLang() ?? (await serverLang()));
    } catch {
      await setLanguage("en").catch(() => {}); // the page ships with English text
    }
    clearTimeout(reveal);
    root.classList.remove("is-booting");
    connect();
    // Switching languages keeps working if the server goes away later.
    for (const lang of LANGS) loadLocale(lang).catch(() => {});
  };

  boot();
})();
