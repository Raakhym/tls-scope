"use strict";

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const state = {
  sessions: new Map(),
  packets: [],
  stats: {},
  capture: {},
  selectedSession: "",
  sessionRisk: "all",
  packetProtocol: "all",
  rateHistory: [],
  lastRateSecond: 0,
  flowPaths: new Map(),
  renderPending: false,
};

const escapeHtml = (value) => String(value ?? "")
  .replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")
  .replaceAll('"', "&quot;").replaceAll("'", "&#039;");

function formatBytes(value) {
  const bytes = Number(value) || 0;
  if (bytes < 1024) return `${bytes} Б`;
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(bytes > 10240 ? 0 : 1)} КБ`;
  if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(1)} МБ`;
  return `${(bytes / 1024 ** 3).toFixed(1)} ГБ`;
}

function formatRate(value) {
  const rate = Number(value) || 0;
  if (rate < 1000) return `${Math.round(rate)} бит/с`;
  if (rate < 1e6) return `${(rate / 1e3).toFixed(rate > 1e5 ? 0 : 1)} Кбит/с`;
  if (rate < 1e9) return `${(rate / 1e6).toFixed(1)} Мбит/с`;
  return `${(rate / 1e9).toFixed(2)} Гбит/с`;
}

function clockTime(timestamp, millis = false) {
  if (!timestamp) return "—";
  const options = { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false };
  const basic = new Date(timestamp * 1000).toLocaleTimeString("ru-RU", options);
  return millis ? `${basic}.${String(Math.floor((timestamp % 1) * 1000)).padStart(3, "0")}` : basic;
}

function ago(timestamp) {
  const delta = Math.max(0, Date.now() / 1000 - Number(timestamp));
  if (delta < 2) return "сейчас";
  if (delta < 60) return `${Math.floor(delta)} с`;
  if (delta < 3600) return `${Math.floor(delta / 60)} мин`;
  return clockTime(timestamp);
}

function toast(message, isError = false) {
  const node = $("#toast");
  node.textContent = message;
  node.classList.toggle("error", isError);
  node.classList.add("show");
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => node.classList.remove("show"), 3400);
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
  });
  const data = await response.json();
  if (!response.ok || data.ok === false) throw new Error(data.error || `HTTP ${response.status}`);
  return data;
}

function applySnapshot(payload) {
  state.sessions = new Map((payload.sessions || []).map((session) => [session.id, session]));
  state.packets = (payload.packets || []).slice(0, 600);
  state.stats = payload.stats || {};
  state.capture = payload.capture || state.capture;
  renderAll();
}

function connectEvents() {
  const source = new EventSource("/api/events");
  source.addEventListener("snapshot", (event) => applySnapshot(JSON.parse(event.data)));
  source.addEventListener("session", (event) => {
    const session = JSON.parse(event.data);
    state.sessions.set(session.id, session);
    scheduleRender();
  });
  source.addEventListener("packet", (event) => {
    const packet = JSON.parse(event.data);
    state.packets.unshift(packet);
    if (state.packets.length > 600) state.packets.length = 600;
    animatePacket(packet);
    scheduleRender();
  });
  source.addEventListener("stats", (event) => {
    state.stats = JSON.parse(event.data);
    const second = Math.floor(Date.now() / 1000);
    if (second !== state.lastRateSecond) {
      state.lastRateSecond = second;
      state.rateHistory.push({ up: state.stats.uplink_bps || 0, down: state.stats.downlink_bps || 0 });
      if (state.rateHistory.length > 60) state.rateHistory.shift();
    }
    scheduleRender();
  });
  source.addEventListener("capture", (event) => {
    state.capture = JSON.parse(event.data);
    renderCapture();
  });
  source.addEventListener("reset", (event) => applySnapshot(JSON.parse(event.data)));
  source.onerror = () => {
    $("#captureSubtitle").textContent = "Переподключение к локальному агенту…";
  };
}

function scheduleRender() {
  if (state.renderPending) return;
  state.renderPending = true;
  requestAnimationFrame(() => {
    state.renderPending = false;
    renderAll();
  });
}

function renderAll() {
  renderStats();
  renderCapture();
  renderOverviewSessions();
  renderSessions();
  renderPackets();
  renderFlow();
  drawRates();
  if (state.selectedSession) renderDetails(state.selectedSession);
}

function renderStats() {
  const stats = state.stats;
  $("#uplinkRate").textContent = formatRate(stats.uplink_bps);
  $("#downlinkRate").textContent = formatRate(stats.downlink_bps);
  $("#sessionCount").textContent = stats.sessions || 0;
  $("#riskCount").textContent = stats.risky_sessions || 0;
  $("#safeCount").textContent = `${stats.safe_sessions || 0} без риска`;
  $("#packetCount").textContent = stats.total_packets || 0;
  $("#corePackets").textContent = `${stats.total_packets || 0} packets`;
  const protocols = Object.entries(stats.protocols || {}).map(([key, value]) => `${key} ${value}`).join(" · ");
  $("#protocolSplit").textContent = protocols || "нет данных";
}

function renderCapture() {
  const capture = state.capture || {};
  const running = Boolean(capture.running);
  $("#captureDot").classList.toggle("running", running);
  $("#captureTitle").textContent = running
    ? capture.mode === "demo" ? "Demo-трафик активен" : "Live capture активен"
    : "Захват остановлен";
  $("#captureSubtitle").textContent = running
    ? `${capture.interface || "источник"} · ${capture.packet_count || state.stats.total_packets || 0} пакетов`
    : capture.error || "Выберите источник трафика";
  $("#stopCapture").classList.toggle("hidden", !running);
  $("#openCapture").textContent = running ? "Сменить источник" : "Настроить захват";
  const local = capture.local_addresses || [];
  $("#localIpLabel").textContent = capture.local_address || local.find((ip) => /^\d/.test(ip) && !ip.startsWith("127.")) || "local endpoint";
  $("#environmentInfo").innerHTML = [
    ["Режим", capture.active_mode || "idle"],
    ["TShark", capture.tshark_version || "not installed"],
    ["Executable", capture.tshark_path || "не найден"],
    ["Локальные IP", local.join(", ") || "автоопределение"],
  ].map(([key, value]) => `<div><small>${escapeHtml(key)}</small><b>${escapeHtml(value)}</b></div>`).join("");
}

function riskStatus(session) {
  if (session.risks?.length) return `<span class="status-pill risky">${escapeHtml(session.risk_level.toUpperCase())}</span>`;
  if (session.certificate_visibility === "parsed") return '<span class="status-pill safe">SAFE</span>';
  return '<span class="status-pill unknown">OBSERVED</span>';
}

function protoPill(protocol) {
  const value = protocol || "TLS";
  return `<span class="proto-pill ${value.toLowerCase()}">${escapeHtml(value)}</span>`;
}

function sessionRow(session, full = false) {
  const totalUp = session.bytes_up || 0;
  const totalDown = session.bytes_down || 0;
  if (!full) return `<tr data-session="${escapeHtml(session.id)}">
    <td>${riskStatus(session)}</td>
    <td class="sni-cell"><b>${escapeHtml(session.sni || session.server_ip)}</b><small>${escapeHtml(session.server_ip)}:${session.server_port}</small></td>
    <td>${protoPill(session.protocol)}</td><td class="mono">${escapeHtml(session.tls_version || "—")}</td>
    <td class="mono">${escapeHtml((session.alpn || []).join(", ") || "—")}</td>
    <td class="mono dir-up">↑ ${formatBytes(totalUp)}</td><td class="mono dir-down">↓ ${formatBytes(totalDown)}</td>
    <td class="muted">${ago(session.last_seen)}</td></tr>`;
  return `<tr data-session="${escapeHtml(session.id)}">
    <td>${riskStatus(session)}</td>
    <td class="mono"><span class="dir-up">${escapeHtml(session.client_ip)}:${session.client_port}</span><br><span class="muted">→ ${escapeHtml(session.server_ip)}:${session.server_port}/${escapeHtml(session.transport)}</span></td>
    <td class="sni-cell"><b>${escapeHtml(session.sni || "—")}</b><small>${escapeHtml(session.server_ip)}</small></td>
    <td>${protoPill(session.protocol)}</td><td class="mono">${escapeHtml(session.tls_version || session.quic_version || "—")}</td>
    <td class="mono">${escapeHtml((session.alpn || []).join(", ") || "—")}</td>
    <td class="mono">${escapeHtml(session.cipher_name || session.cipher || "—")}</td>
    <td class="mono"><span class="dir-up">↑${formatBytes(totalUp)}</span> <span class="dir-down">↓${formatBytes(totalDown)}</span></td>
    <td class="mono muted">${escapeHtml(session.state)}</td></tr>`;
}

function sortedSessions() {
  return [...state.sessions.values()].sort((a, b) => b.last_seen - a.last_seen);
}

function wireSessionClicks(root) {
  root.onclick = (event) => {
    const row = event.target.closest("tr[data-session]");
    if (row) showDetails(row.dataset.session);
  };
}

function renderOverviewSessions() {
  const sessions = sortedSessions().slice(0, 7);
  const tbody = $("#overviewSessions");
  tbody.innerHTML = sessions.map((session) => sessionRow(session)).join("");
  $("#overviewEmpty").classList.toggle("hidden", sessions.length > 0);
  tbody.closest(".table-scroll").classList.toggle("hidden", sessions.length === 0);
  wireSessionClicks(tbody);
}

function renderSessions() {
  const term = $("#sessionSearch").value.trim().toLowerCase();
  const sessions = sortedSessions().filter((session) => {
    const risky = Boolean(session.risks?.length);
    if (state.sessionRisk === "risky" && !risky) return false;
    if (state.sessionRisk === "safe" && risky) return false;
    if (!term) return true;
    return JSON.stringify(session).toLowerCase().includes(term);
  });
  const tbody = $("#sessionTable");
  tbody.innerHTML = sessions.map((session) => sessionRow(session, true)).join("");
  $("#sessionResultCount").textContent = `${sessions.length} сессий`;
  $("#sessionsEmpty").classList.toggle("hidden", sessions.length > 0);
  tbody.closest(".table-scroll").classList.toggle("hidden", sessions.length === 0);
  wireSessionClicks(tbody);
}

function renderPackets() {
  const term = $("#packetSearch").value.trim().toLowerCase();
  const sessions = state.sessions;
  const packets = state.packets.filter((packet) => {
    if (state.packetProtocol !== "all" && packet.protocol !== state.packetProtocol) return false;
    if (!term) return true;
    const session = sessions.get(packet.session_id);
    return `${JSON.stringify(packet)} ${session?.sni || ""}`.toLowerCase().includes(term);
  }).slice(0, 500);
  const tbody = $("#packetTable");
  tbody.innerHTML = packets.map((packet) => {
    const session = sessions.get(packet.session_id);
    const risky = Boolean(session?.risks?.length);
    const direction = packet.direction === "uplink" ? "↑ UP" : packet.direction === "downlink" ? "↓ DOWN" : "· ?";
    return `<tr class="${escapeHtml(packet.direction)} ${risky ? "risk-row" : ""}" data-session="${escapeHtml(packet.session_id)}">
      <td>${packet.number}</td><td>${clockTime(packet.timestamp, true)}</td><td class="${packet.direction === "uplink" ? "dir-up" : "dir-down"}">${direction}</td>
      <td>${escapeHtml(packet.src_ip)}:${packet.src_port}</td><td>${escapeHtml(packet.dst_ip)}:${packet.dst_port}</td>
      <td>${protoPill(packet.protocol)}</td><td>${packet.size}</td><td>${escapeHtml(packet.info || packet.tls_version || "Encrypted payload")}</td></tr>`;
  }).join("");
  $("#traceEmpty").classList.toggle("hidden", packets.length > 0);
  tbody.closest(".table-scroll").classList.toggle("hidden", packets.length === 0);
  wireSessionClicks(tbody);
}

function renderFlow() {
  const sessions = sortedSessions().slice(0, 4);
  const routes = $("#flowRoutes");
  const nodes = $("#remoteNodes");
  routes.textContent = "";
  nodes.textContent = "";
  state.flowPaths.clear();
  sessions.forEach((session, index) => {
    const y = 47 + index * 66;
    const targetY = y + 24;
    const path = `M 240 155 C 310 155 340 155 405 155 C 650 155 675 ${targetY} 808 ${targetY}`;
    const reverse = `M 808 ${targetY} C 675 ${targetY} 650 155 595 155 C 360 155 310 155 240 155`;
    state.flowPaths.set(session.id, { up: path, down: reverse });
    const route = document.createElementNS("http://www.w3.org/2000/svg", "path");
    route.setAttribute("d", path.replace("M 240 155 C 310 155 340 155 405 155 C", "M 595 155 C"));
    route.setAttribute("class", `route active ${session.risks?.length ? "risky" : ""}`);
    routes.append(route);

    const group = document.createElementNS("http://www.w3.org/2000/svg", "g");
    group.setAttribute("class", `remote-node ${session.risks?.length ? "risky" : ""}`);
    group.setAttribute("transform", `translate(808 ${y})`);
    const rect = document.createElementNS("http://www.w3.org/2000/svg", "rect");
    rect.setAttribute("width", "170"); rect.setAttribute("height", "49"); rect.setAttribute("rx", "8");
    const dot = document.createElementNS("http://www.w3.org/2000/svg", "circle");
    dot.setAttribute("cx", "14"); dot.setAttribute("cy", "15"); dot.setAttribute("r", "3");
    const title = document.createElementNS("http://www.w3.org/2000/svg", "text");
    title.setAttribute("x", "24"); title.setAttribute("y", "18"); title.setAttribute("class", "node-title");
    title.textContent = (session.sni || session.server_ip).slice(0, 24);
    const sub = document.createElementNS("http://www.w3.org/2000/svg", "text");
    sub.setAttribute("x", "14"); sub.setAttribute("y", "37"); sub.setAttribute("class", "node-sub");
    sub.textContent = `${session.protocol} · ${session.tls_version || session.quic_version || "observed"}`;
    group.append(rect, dot, title, sub); nodes.append(group);
  });
}

function animatePacket(packet) {
  const paths = state.flowPaths.get(packet.session_id);
  if (!paths) return;
  const pulses = $("#flowPulses");
  const circle = document.createElementNS("http://www.w3.org/2000/svg", "circle");
  circle.setAttribute("r", packet.size > 1400 ? "4" : "3");
  circle.setAttribute("class", `flow-pulse ${packet.direction === "uplink" ? "up" : "down"}`);
  const motion = document.createElementNS("http://www.w3.org/2000/svg", "animateMotion");
  motion.setAttribute("dur", `${Math.max(.65, Math.min(1.4, packet.size / 3000 + .6))}s`);
  motion.setAttribute("path", packet.direction === "downlink" ? paths.down : paths.up);
  motion.setAttribute("fill", "freeze");
  circle.append(motion); pulses.append(circle);
  setTimeout(() => circle.remove(), 1600);
}

function drawRates() {
  const canvas = $("#rateCanvas");
  const rect = canvas.getBoundingClientRect();
  if (!rect.width) return;
  const ratio = window.devicePixelRatio || 1;
  const width = Math.floor(rect.width * ratio), height = Math.floor(rect.height * ratio);
  if (canvas.width !== width || canvas.height !== height) { canvas.width = width; canvas.height = height; }
  const ctx = canvas.getContext("2d");
  ctx.clearRect(0, 0, width, height);
  const style = getComputedStyle(document.documentElement);
  ctx.strokeStyle = "rgba(118,144,157,.13)"; ctx.lineWidth = ratio;
  for (let row = 1; row < 4; row++) { const y = height * row / 4; ctx.beginPath(); ctx.moveTo(0,y); ctx.lineTo(width,y); ctx.stroke(); }
  const points = state.rateHistory.length ? state.rateHistory : [{ up: 0, down: 0 }];
  const max = Math.max(1000, ...points.flatMap((point) => [point.up, point.down]));
  const plot = (key, color) => {
    ctx.beginPath(); ctx.strokeStyle = color; ctx.lineWidth = 1.5 * ratio;
    points.forEach((point, index) => {
      const x = points.length === 1 ? 0 : index / Math.max(59, points.length - 1) * width;
      const y = height - (point[key] / max) * (height - 10 * ratio) - 4 * ratio;
      if (index === 0) ctx.moveTo(x,y); else ctx.lineTo(x,y);
    }); ctx.stroke();
  };
  plot("up", style.getPropertyValue("--cyan")); plot("down", style.getPropertyValue("--blue"));
}

function showDetails(sessionId) {
  state.selectedSession = sessionId;
  renderDetails(sessionId);
  $("#detailPanel").classList.remove("hidden");
}

function renderDetails(sessionId) {
  const session = state.sessions.get(sessionId);
  if (!session) return;
  $("#detailTitle").textContent = session.sni || `${session.server_ip}:${session.server_port}`;
  const cert = session.certificate;
  const visibility = {
    parsed: "Разобран из handshake",
    encrypted_without_keylog: "Зашифрован · нужен SSLKEYLOGFILE",
    malformed: "Получен, но не разобран",
    not_seen: "Не наблюдался в захвате",
  }[session.certificate_visibility] || session.certificate_visibility;
  const risks = session.risks?.length
    ? session.risks.map((risk) => `<div class="risk-card ${escapeHtml(risk.severity)}"><b>${escapeHtml(risk.title)}</b><span>${escapeHtml(risk.detail)}</span></div>`).join("")
    : '<div class="safe-banner">✓ Известных небезопасных признаков не найдено</div>';
  const certBlock = cert ? `<dl class="kv">
    <dt>Subject</dt><dd>${escapeHtml(cert.subject)}</dd><dt>Issuer</dt><dd>${escapeHtml(cert.issuer)}</dd>
    <dt>SAN</dt><dd>${escapeHtml((cert.sans || []).join(", ") || "—")}</dd><dt>Valid from</dt><dd>${escapeHtml(cert.not_before)}</dd>
    <dt>Valid until</dt><dd>${escapeHtml(cert.not_after)}</dd><dt>Public key</dt><dd>${escapeHtml(cert.public_key_algorithm)} ${escapeHtml(cert.public_key_bits || "")} bit</dd>
    <dt>Signature</dt><dd>${escapeHtml(cert.signature_algorithm)}</dd><dt>SHA-256</dt><dd>${escapeHtml(cert.sha256_fingerprint)}</dd></dl>`
    : `<p class="muted">${escapeHtml(visibility)}</p>`;
  $("#detailContent").innerHTML = `<section class="detail-section"><h3>CONNECTION</h3><dl class="kv">
    <dt>5-tuple</dt><dd>${escapeHtml(session.five_tuple)}</dd><dt>Direction</dt><dd>client ↔ server</dd>
    <dt>Protocol</dt><dd>${escapeHtml(session.protocol)} / ${escapeHtml(session.transport)}</dd><dt>Version</dt><dd>${escapeHtml(session.tls_version || session.quic_version || "—")}</dd>
    <dt>SNI</dt><dd>${escapeHtml(session.sni || "not present")}</dd><dt>ALPN</dt><dd>${escapeHtml((session.alpn || []).join(", ") || "not present")}</dd>
    <dt>Cipher</dt><dd>${escapeHtml(session.cipher_name || session.cipher || "not observed")}</dd><dt>State</dt><dd>${escapeHtml(session.state)}</dd></dl></section>
    <section class="detail-section"><h3>TRAFFIC</h3><dl class="kv"><dt>Uplink</dt><dd class="dir-up">${session.packets_up} packets · ${formatBytes(session.bytes_up)}</dd><dt>Downlink</dt><dd class="dir-down">${session.packets_down} packets · ${formatBytes(session.bytes_down)}</dd><dt>Started</dt><dd>${clockTime(session.started_at)}</dd><dt>Last seen</dt><dd>${ago(session.last_seen)}</dd></dl></section>
    <section class="detail-section"><h3>SECURITY FINDINGS</h3>${risks}</section>
    <section class="detail-section"><h3>SERVER CERTIFICATE · ${escapeHtml(visibility)}</h3>${certBlock}</section>`;
}

function switchTab(name) {
  $$(".rail-button[data-tab]").forEach((button) => button.classList.toggle("active", button.dataset.tab === name));
  $$(".tab-page").forEach((page) => page.classList.toggle("active", page.dataset.page === name));
  if (name === "overview") requestAnimationFrame(drawRates);
}

async function refreshInterfaces() {
  const select = $("#interfaceSelect");
  select.innerHTML = '<option value="">Поиск интерфейсов…</option>';
  try {
    const data = await api("/api/interfaces");
    select.innerHTML = data.interfaces.length
      ? data.interfaces.map((item) => `<option value="${escapeHtml(item.id)}">${escapeHtml(item.id)} · ${escapeHtml(item.label)}</option>`).join("")
      : '<option value="">TShark / Npcap не найдены</option>';
  } catch (error) {
    select.innerHTML = '<option value="">Ошибка получения интерфейсов</option>';
  }
}

function updateModeForm() {
  const live = $('input[name="mode"]:checked').value === "live";
  $("#liveSettings").classList.toggle("disabled", !live);
  $$("#liveSettings input, #liveSettings select").forEach((input) => { input.disabled = !live; });
  const warning = $("#captureWarning");
  warning.classList.toggle("hidden", !live || state.capture.live_available);
  warning.textContent = "TShark не найден. Установите Wireshark вместе с Npcap, затем перезапустите приложение. Demo работает без них.";
}

async function openCaptureDialog() {
  await refreshInterfaces();
  updateModeForm();
  $("#captureDialog").showModal();
}

async function startCapture(event) {
  event.preventDefault();
  const mode = $('input[name="mode"]:checked').value;
  const payload = {
    mode,
    interface: $("#interfaceSelect").value,
    local_address: $("#localAddress").value,
    capture_filter: $("#captureFilter").value,
    display_filter: $("#displayFilter").value,
    keylog_file: $("#keylogFile").value,
  };
  $("#startCapture").disabled = true;
  try {
    const data = await api("/api/capture/start", { method: "POST", body: JSON.stringify(payload) });
    state.capture = data.capture;
    $("#captureDialog").close();
    renderCapture();
    toast(mode === "demo" ? "Demo-поток запущен" : "Live capture запущен");
  } catch (error) {
    toast(error.message, true);
  } finally {
    $("#startCapture").disabled = false;
  }
}

async function showCaptureFiles() {
  $("#exportMenu").classList.add("hidden");
  const data = await api("/api/captures");
  $("#captureFiles").innerHTML = data.captures.length ? data.captures.map((file) => `<div class="capture-file"><div><b>${escapeHtml(file.name)}</b><small>${formatBytes(file.size)} · ${new Date(file.modified * 1000).toLocaleString("ru-RU")}</small></div><a href="/api/captures/${encodeURIComponent(file.name)}">Скачать</a></div>`).join("") : '<div class="empty-state"><span>◫</span><b>PCAPNG-файлов пока нет</b><p>Они создаются при live capture.</p></div>';
  $("#capturesDialog").showModal();
}

function bindEvents() {
  $$(".rail-button[data-tab]").forEach((button) => button.addEventListener("click", () => switchTab(button.dataset.tab)));
  $$('[data-go]').forEach((button) => button.addEventListener("click", () => switchTab(button.dataset.go)));
  $("#openCapture").addEventListener("click", openCaptureDialog);
  $("#captureForm").addEventListener("submit", startCapture);
  $("#closeCaptureDialog").addEventListener("click", () => $("#captureDialog").close());
  $("#cancelCaptureDialog").addEventListener("click", () => $("#captureDialog").close());
  $$('input[name="mode"]').forEach((radio) => radio.addEventListener("change", updateModeForm));
  $("#stopCapture").addEventListener("click", async () => {
    try { const data = await api("/api/capture/stop", { method: "POST" }); state.capture = data.capture; renderCapture(); toast("Захват остановлен"); }
    catch (error) { toast(error.message, true); }
  });
  $("#resetData").addEventListener("click", async () => {
    if (!confirm("Очистить сессии и пакетный трейс? Файл JSONL на диске сохранится.")) return;
    await api("/api/reset", { method: "POST" }); toast("Оперативные данные очищены");
  });
  $("#closeDetail").addEventListener("click", () => { $("#detailPanel").classList.add("hidden"); state.selectedSession = ""; });
  $("#sessionSearch").addEventListener("input", renderSessions);
  $("#packetSearch").addEventListener("input", renderPackets);
  $("#sessionChips").addEventListener("click", (event) => {
    const button = event.target.closest("button[data-risk]"); if (!button) return;
    state.sessionRisk = button.dataset.risk; $$("button", event.currentTarget).forEach((item) => item.classList.toggle("active", item === button)); renderSessions();
  });
  $("#protocolChips").addEventListener("click", (event) => {
    const button = event.target.closest("button[data-proto]"); if (!button) return;
    state.packetProtocol = button.dataset.proto; $$("button", event.currentTarget).forEach((item) => item.classList.toggle("active", item === button)); renderPackets();
  });
  $("#exportToggle").addEventListener("click", (event) => {
    event.stopPropagation(); const menu = $("#exportMenu"); menu.classList.toggle("hidden"); event.currentTarget.setAttribute("aria-expanded", String(!menu.classList.contains("hidden")));
  });
  document.addEventListener("click", () => $("#exportMenu").classList.add("hidden"));
  $("#showCaptures").addEventListener("click", showCaptureFiles);
  $("#closeCaptures").addEventListener("click", () => $("#capturesDialog").close());
  window.addEventListener("resize", drawRates);
}

async function init() {
  bindEvents();
  setInterval(() => { $("#liveClock").textContent = new Date().toLocaleTimeString("ru-RU", { hour12: false }); }, 1000);
  try {
    const snapshot = await api("/api/snapshot");
    applySnapshot(snapshot);
  } catch (error) {
    toast(`Локальный агент недоступен: ${error.message}`, true);
  }
  connectEvents();
}

document.addEventListener("DOMContentLoaded", init);
