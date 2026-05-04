/* ═══════════════════════════════════════════════════════════
   SmartCity IDS — Frontend Application
   ─ Runs fully standalone (JS simulation) by default
   ─ When backend toggle is on, polls a FastAPI server instead
════════════════════════════════════════════════════════════ */

'use strict';

// ─── Constants ────────────────────────────────────────────
const MAX_CHART_BARS = 40;
const MAX_FEED_ITEMS = 60;
const BACKEND_POLL_MS = 1500;

const THREAT_COLOR = {
  normal:   '#4ade80',
  low:      '#facc15',
  medium:   '#fb923c',
  high:     '#f87171',
  critical: '#ef4444',
};

const DEVICE_ICON = {
  power_meter:    '⚡',
  camera:         '📷',
  water_sensor:   '💧',
  traffic_sensor: '🚦',
  air_quality:    '🌫️',
};

const ATTACK_TARGETS = {
  'PWR-002': 'ddos',
  'CAM-001': 'botnet',
  'WTR-001': 'portscan',
  'TRF-002': 'exfil',
};

// Per-type traffic profiles (mirrors Python simulator)
const PROFILES = {
  power_meter:    { rateRange:[1,3],    sizeRange:[150,250],  entropyRange:[3,4],    extProb:.05, knownPorts:[502,1883],    normalRate:2,   normalEntropy:3.5 },
  camera:         { rateRange:[25,35],  sizeRange:[1100,1300],entropyRange:[6,7],    extProb:.1,  knownPorts:[554,8080,443],normalRate:30,  normalEntropy:6.5 },
  water_sensor:   { rateRange:[0.5,1.5],sizeRange:[120,180],  entropyRange:[2.5,3.5],extProb:.02, knownPorts:[5683,1883],   normalRate:1,   normalEntropy:3.0 },
  traffic_sensor: { rateRange:[3,7],    sizeRange:[250,350],  entropyRange:[3.5,4.5],extProb:.08, knownPorts:[1883,443],    normalRate:5,   normalEntropy:4.0 },
  air_quality:    { rateRange:[0.3,0.7],sizeRange:[80,120],   entropyRange:[2,3],    extProb:.02, knownPorts:[5683,1883],   normalRate:0.5, normalEntropy:2.5 },
};

const ATTACK_SIGNATURES = {
  ddos:     { rate:[800,2000], size:[60,150],   entropy:[7,8],   ext:true,  conns:[200,1000],bps:[50000,200000],ports:[80,443,53] },
  botnet:   { rate:[0.1,2],   size:[400,800],  entropy:[7.2,8], ext:true,  conns:[1,5],     bps:[200,1000],   ports:[6667,31337,4444] },
  portscan: { rate:[50,300],  size:[40,80],    entropy:[1,3],   ext:false, conns:[50,200],  bps:[2000,10000], ports:null },
  exfil:    { rate:[10,50],   size:[1000,1500],entropy:[7,8],   ext:true,  conns:[1,3],     bps:[8000,50000], ports:[443,21,22] },
};

const ATTACK_DESC = {
  ddos:     'DDoS flood — extreme packet rate & connections',
  botnet:   'Botnet C2 — encrypted beacon to suspicious port',
  portscan: 'Port scan — random destination ports, tiny probes',
  exfil:    'Data exfiltration — large encrypted outbound transfer',
};

const DEVICES_META = [
  { id:'PWR-001', type:'power_meter',    loc:'District-A',    ip:'192.168.10.1' },
  { id:'PWR-002', type:'power_meter',    loc:'District-B',    ip:'192.168.10.2' },
  { id:'PWR-003', type:'power_meter',    loc:'District-C',    ip:'192.168.10.3' },
  { id:'CAM-001', type:'camera',         loc:'Main Square',   ip:'192.168.20.1' },
  { id:'CAM-002', type:'camera',         loc:'North Gate',    ip:'192.168.20.2' },
  { id:'CAM-003', type:'camera',         loc:'Market St',     ip:'192.168.20.3' },
  { id:'WTR-001', type:'water_sensor',   loc:'Reservoir-1',   ip:'192.168.30.1' },
  { id:'WTR-002', type:'water_sensor',   loc:'Pipe Net-A',    ip:'192.168.30.2' },
  { id:'TRF-001', type:'traffic_sensor', loc:'Intersection',  ip:'192.168.40.1' },
  { id:'TRF-002', type:'traffic_sensor', loc:'Highway Entry', ip:'192.168.40.2' },
  { id:'AIR-001', type:'air_quality',    loc:'Park Central',  ip:'192.168.50.1' },
  { id:'AIR-002', type:'air_quality',    loc:'Industrial',    ip:'192.168.50.2' },
];

// ─── State ────────────────────────────────────────────────
let running        = false;
let simInterval    = null;
let backendPoll    = null;
let speed          = 400;
let useBackend     = false;
let backendOnline  = false;
let filterMode     = 'all';
let selectedDevice = null;

let packetCount  = 0;
let anomalyCount = 0;
let alertCount   = 0;

let chartScores  = [];    // {score, threat, device} last MAX_CHART_BARS
let feedAlerts   = [];    // displayed in right panel
let deviceAlerts = {};    // per-device alert history

// Device state map  id → {threat, score, isolated, packets, alerts}
const deviceState = {};
DEVICES_META.forEach(d => {
  deviceState[d.id] = { threat:'normal', score:0, isolated:false, packets:0, alerts:0 };
  deviceAlerts[d.id] = [];
});

// ─── Utility ──────────────────────────────────────────────
const rnd   = (a, b) => a + Math.random() * (b - a);
const irnd  = (a, b) => Math.floor(rnd(a, b + 1));
const pick  = arr => arr[Math.floor(Math.random() * arr.length)];
const clamp = (v, a, b) => Math.min(Math.max(v, a), b);
const fmt   = n => n.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');

function scoreToThreat(s) {
  if (s < 0.25) return 'normal';
  if (s < 0.45) return 'low';
  if (s < 0.65) return 'medium';
  if (s < 0.82) return 'high';
  return 'critical';
}

function threatOrder(t) {
  return { normal:0, low:1, medium:2, high:3, critical:4 }[t] ?? 0;
}

function timeStr() {
  return new Date().toLocaleTimeString('en-US', { hour12: false });
}

// ─── Packet generation (JS simulation) ────────────────────
function generatePacket(device) {
  const attackEnabled = document.getElementById('attack-toggle').checked;
  const atk = ATTACK_TARGETS[device.id];
  const doAttack = attackEnabled && atk && Math.random() < 0.40;

  if (doAttack) {
    const sig = ATTACK_SIGNATURES[atk];
    return {
      rate:      rnd(...sig.rate),
      size:      rnd(...sig.size),
      entropy:   rnd(...sig.entropy),
      ext:       sig.ext,
      conns:     irnd(...sig.conns),
      bps:       rnd(...sig.bps),
      port:      sig.ports ? pick(sig.ports) : irnd(1, 65535),
      isAttack:  true,
      attackType: atk,
    };
  }

  const p = PROFILES[device.type];
  const port = pick(p.knownPorts);
  return {
    rate:    rnd(...p.rateRange),
    size:    rnd(...p.sizeRange),
    entropy: clamp(rnd(...p.entropyRange), 0, 8),
    ext:     Math.random() < p.extProb,
    conns:   Math.max(1, Math.round(rnd(1, 3))),
    bps:     rnd(...p.sizeRange) * rnd(...p.rateRange),
    port,
    isAttack: false,
  };
}

function scorePacket(pkt, deviceType) {
  const p = PROFILES[deviceType];
  let score = 0;

  const rateNorm = Math.min(pkt.rate / 1000, 5);
  const baseRate = p.normalRate / 1000;
  score += clamp(Math.abs(rateNorm - baseRate) * 3, 0, 0.4);

  const entropyDev = Math.max(0, pkt.entropy - p.normalEntropy);
  score += clamp(entropyDev / 1.5, 0, 1) * 0.25;

  score += pkt.ext ? 0.08 : 0;
  score += pkt.conns > 50 ? clamp((pkt.conns - 50) / 200, 0, 1) * 0.3 : 0;
  score += p.knownPorts.includes(pkt.port) ? 0 : 0.12;

  return clamp(score + (Math.random() - 0.5) * 0.04, 0, 1);
}

// ─── Simulation tick (standalone mode) ────────────────────
function simulationTick() {
  const device = DEVICES_META[irnd(0, DEVICES_META.length - 1)];
  const ds     = deviceState[device.id];
  if (ds.isolated) return;

  const pkt   = generatePacket(device);
  let   score = pkt.isAttack
    ? clamp(0.50 + Math.random() * 0.45, 0, 1)
    : scorePacket(pkt, device.type);

  ds.score   = score;
  ds.packets++;
  packetCount++;

  const threat = scoreToThreat(score);
  ds.threat = threat;

  chartScores.push({ score, threat, device: device.id });
  if (chartScores.length > MAX_CHART_BARS) chartScores.shift();

  if (threat !== 'normal') {
    anomalyCount++;
    alertCount++;
    ds.alerts++;

    const desc = pkt.isAttack
      ? ATTACK_DESC[pkt.attackType]
      : `Anomalous traffic: score=${score.toFixed(3)}, entropy=${pkt.entropy.toFixed(2)}`;

    const alertObj = {
      id: crypto.randomUUID(),
      deviceId: device.id,
      threat,
      score,
      desc,
      time: timeStr(),
      action: (threat === 'high' || threat === 'critical') ? 'Isolated' : 'Logged',
    };

    if (threat === 'high' || threat === 'critical') {
      ds.isolated = true;
      toast(`🚨 ${device.id} isolated — ${threat.toUpperCase()}`, 'danger');
    }

    feedAlerts.unshift(alertObj);
    deviceAlerts[device.id].unshift(alertObj);
    if (feedAlerts.length > MAX_FEED_ITEMS) feedAlerts.pop();
    if (deviceAlerts[device.id].length > 20) deviceAlerts[device.id].pop();
  }

  renderAll();
}

// ─── Backend integration ───────────────────────────────────
function backendURL() {
  return (document.getElementById('backend-url').value || 'http://localhost:8000').replace(/\/$/, '');
}

async function checkBackend() {
  const url = backendURL();
  try {
    const res = await fetch(`${url}/health`, { signal: AbortSignal.timeout(2000) });
    if (res.ok) {
      backendOnline = true;
      setBackendBadge(true);
      toast('Backend connected ✓', 'info');
      return true;
    }
  } catch {/* fall through */}
  backendOnline = false;
  setBackendBadge(false);
  toast('Backend unreachable — using local simulation', 'warn');
  return false;
}

function setBackendBadge(online) {
  document.getElementById('backend-dot').className = 'backend-dot ' + (online ? 'online' : 'offline');
  document.getElementById('backend-label').textContent = online ? 'Online' : 'Offline';
}

async function fetchBackendData() {
  if (!backendOnline) return;
  try {
    const res = await fetch(`${backendURL()}/dashboard`, { signal: AbortSignal.timeout(2000) });
    if (!res.ok) throw new Error('bad response');
    const data = await res.json();
    applyBackendData(data);
  } catch {
    backendOnline = false;
    setBackendBadge(false);
  }
}

function applyBackendData(data) {
  const stats = data.stats || {};
  packetCount  = stats.total_packets     ?? packetCount;
  anomalyCount = stats.anomalies_detected ?? anomalyCount;
  alertCount   = (data.alerts || []).length;

  (data.devices || []).forEach(d => {
    if (!deviceState[d.device_id]) return;
    const ds = deviceState[d.device_id];
    const prevIsolated = ds.isolated;
    ds.threat    = d.threat_level;
    ds.score     = d.anomaly_score;
    ds.isolated  = d.is_isolated;
    ds.packets   = d.packet_count;
    ds.alerts    = d.alert_count;
    if (!prevIsolated && ds.isolated) toast(`🚨 ${d.device_id} isolated (backend)`, 'danger');
  });

  (data.alerts || []).slice(0, 5).forEach(a => {
    if (feedAlerts.find(x => x.id === a.alert_id)) return;
    chartScores.push({ score: a.anomaly_score, threat: a.threat_level, device: a.device_id });
    if (chartScores.length > MAX_CHART_BARS) chartScores.shift();

    const alertObj = {
      id: a.alert_id,
      deviceId: a.device_id,
      threat: a.threat_level,
      score: a.anomaly_score,
      desc: a.description,
      time: new Date(a.timestamp).toLocaleTimeString('en-US', { hour12: false }),
      action: a.action_taken,
    };
    feedAlerts.unshift(alertObj);
    if (!deviceAlerts[a.device_id]) deviceAlerts[a.device_id] = [];
    deviceAlerts[a.device_id].unshift(alertObj);
  });

  renderAll();
}

// ─── Simulation controls ───────────────────────────────────
function toggleSim() {
  running = !running;
  const btn  = document.getElementById('toggle-btn');
  const icon = document.getElementById('toggle-icon');
  const pill = document.getElementById('live-pill');
  const lbl  = document.getElementById('live-label');

  if (running) {
    btn.classList.add('running');
    btn.innerHTML = '<span id="toggle-icon">⏸</span> Pause';
    pill.classList.add('active');
    lbl.textContent = 'MONITORING';

    if (useBackend && backendOnline) {
      backendPoll = setInterval(fetchBackendData, BACKEND_POLL_MS);
    } else {
      simInterval = setInterval(simulationTick, speed);
    }
  } else {
    btn.classList.remove('running');
    btn.innerHTML = '<span id="toggle-icon">▶</span> Start Simulation';
    pill.classList.remove('active');
    lbl.textContent = 'PAUSED';
    clearInterval(simInterval);
    clearInterval(backendPoll);
  }
}

function setSpeed(v) {
  speed = parseInt(v);
  if (running && !useBackend) {
    clearInterval(simInterval);
    simInterval = setInterval(simulationTick, speed);
  }
}

function restoreAll() {
  DEVICES_META.forEach(d => {
    deviceState[d.id].isolated = false;
    deviceState[d.id].threat   = 'normal';
    deviceState[d.id].score    = 0;
  });
  renderDeviceGrid();
  toast('All devices restored', 'info');
}

function resetStats() {
  packetCount = anomalyCount = alertCount = 0;
  chartScores = [];
  feedAlerts  = [];
  DEVICES_META.forEach(d => {
    deviceAlerts[d.id] = [];
    deviceState[d.id].packets = 0;
    deviceState[d.id].alerts  = 0;
  });
  renderAll();
  toast('Stats reset', 'info');
}

async function toggleBackend() {
  useBackend = document.getElementById('backend-toggle').checked;
  if (useBackend) {
    await checkBackend();
    if (running) {
      clearInterval(simInterval);
      if (backendOnline) backendPoll = setInterval(fetchBackendData, BACKEND_POLL_MS);
    }
  } else {
    clearInterval(backendPoll);
    setBackendBadge(false);
    if (running) simInterval = setInterval(simulationTick, speed);
  }
}

// ─── Filter ───────────────────────────────────────────────
function setFilter(el, mode) {
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  el.classList.add('active');
  filterMode = mode;
  renderDeviceGrid();
}

// ─── Modal ────────────────────────────────────────────────
function openModal(id) {
  selectedDevice = id;
  const meta = DEVICES_META.find(d => d.id === id);
  const ds   = deviceState[id];

  document.getElementById('modal-title').textContent = `${DEVICE_ICON[meta.type] || '◆'} ${id}`;
  document.getElementById('modal-sub').textContent   = `${meta.type.replace('_', ' ')} · ${meta.loc}`;

  document.getElementById('md-threat').textContent   = ds.threat.toUpperCase();
  document.getElementById('md-threat').style.color   = THREAT_COLOR[ds.threat];
  document.getElementById('md-score').textContent    = ds.score.toFixed(4);
  document.getElementById('md-packets').textContent  = fmt(ds.packets);
  document.getElementById('md-alerts').textContent   = fmt(ds.alerts);
  document.getElementById('md-ip').textContent       = meta.ip;
  document.getElementById('md-lastseen').textContent = timeStr();

  const hist = deviceAlerts[id];
  const histEl = document.getElementById('modal-history');
  if (hist.length === 0) {
    histEl.innerHTML = '<span class="history-empty">No alerts for this device</span>';
  } else {
    histEl.innerHTML = hist.slice(0, 10).map(a =>
      `<div class="history-line">
        <span style="color:${THREAT_COLOR[a.threat]};font-weight:600">[${a.threat.toUpperCase()}]</span>
        <span class="mono"> ${a.score.toFixed(3)}</span>
        — ${a.desc}
        <span style="color:var(--text-dim)"> · ${a.time}</span>
      </div>`
    ).join('');
  }

  document.getElementById('modal-backdrop').classList.add('open');
  document.getElementById('device-modal').classList.add('open');
}

function closeModal() {
  document.getElementById('modal-backdrop').classList.remove('open');
  document.getElementById('device-modal').classList.remove('open');
  selectedDevice = null;
}

function modalIsolate() {
  if (!selectedDevice) return;
  deviceState[selectedDevice].isolated = true;
  deviceState[selectedDevice].threat   = 'high';
  toast(`${selectedDevice} manually isolated`, 'warn');
  closeModal();
  renderDeviceGrid();
}

function modalRestore() {
  if (!selectedDevice) return;
  deviceState[selectedDevice].isolated = false;
  deviceState[selectedDevice].threat   = 'normal';
  deviceState[selectedDevice].score    = 0;
  toast(`${selectedDevice} restored`, 'info');
  closeModal();
  renderDeviceGrid();
}

// ─── Alert feed clear ─────────────────────────────────────
function clearAlertFeed() {
  feedAlerts = [];
  renderFeed();
}

// ─── Toast ────────────────────────────────────────────────
function toast(msg, type = 'info') {
  const el = document.createElement('div');
  el.className = `toast ${type === 'warn' ? 'warn' : type === 'danger' ? 'danger' : ''}`;
  el.textContent = msg;
  document.getElementById('toast-container').appendChild(el);
  setTimeout(() => {
    el.classList.add('fade');
    setTimeout(() => el.remove(), 350);
  }, 3000);
}

// ─── Render functions ─────────────────────────────────────
function renderAll() {
  renderStats();
  renderChart();
  renderDeviceGrid();
  renderFeed();
}

function renderStats() {
  document.getElementById('s-packets').textContent  = fmt(packetCount);
  document.getElementById('s-anomalies').textContent = fmt(anomalyCount);
  document.getElementById('s-alerts').textContent   = fmt(alertCount);

  const isolated = Object.values(deviceState).filter(d => d.isolated).length;
  document.getElementById('s-isolated').textContent = isolated;

  const pct = packetCount > 0 ? Math.round((anomalyCount / packetCount) * 100) : 0;
  document.getElementById('rate-pct').textContent = `${pct}%`;
  const bar = document.getElementById('rate-bar');
  bar.style.width = `${Math.min(pct, 100)}%`;
  if (pct > 30) bar.style.background = 'linear-gradient(90deg, var(--c-medium), var(--c-high))';
  else if (pct > 10) bar.style.background = 'linear-gradient(90deg, var(--c-low), var(--c-medium))';
  else bar.style.background = 'linear-gradient(90deg, var(--c-normal), var(--c-medium))';
}

function renderChart() {
  const container = document.getElementById('chart-bars');
  const meta      = document.getElementById('chart-meta');

  meta.textContent = `${chartScores.length} events`;

  const padded = [...Array(Math.max(0, MAX_CHART_BARS - chartScores.length)).fill(null), ...chartScores];

  container.innerHTML = padded.map(s => {
    if (!s) return `<div class="chart-bar" style="height:2px;background:var(--navy-border);opacity:.3"></div>`;
    const h   = Math.max(2, Math.round(s.score * 76));
    const col = THREAT_COLOR[s.threat];
    return `<div class="chart-bar" style="height:${h}px;background:${col}" data-score="${s.score.toFixed(3)} · ${s.device}" title="${s.score.toFixed(3)}"></div>`;
  }).join('');
}

function renderDeviceGrid() {
  const grid = document.getElementById('device-grid');

  grid.innerHTML = DEVICES_META.map(d => {
    const ds    = deviceState[d.id];
    const col   = THREAT_COLOR[ds.threat];
    const pct   = Math.round(ds.score * 100);
    const icon  = DEVICE_ICON[d.type] || '◆';

    const hide = (filterMode === 'alert'    && ds.threat === 'normal' && !ds.isolated) ||
                 (filterMode === 'isolated'  && !ds.isolated);

    return `
      <div class="device-card ${ds.isolated ? 'is-isolated' : ''} ${hide ? 'hidden' : ''}"
           data-threat="${ds.threat}"
           onclick="openModal('${d.id}')">
        <span class="device-icon">${icon}</span>
        <div class="device-id">${d.id}</div>
        <div class="device-loc">${d.loc}</div>
        <span class="threat-badge tb--${ds.threat}">${ds.threat}</span>
        <div class="score-bar-wrap">
          <div class="score-bar" style="width:${pct}%;background:${col}"></div>
        </div>
      </div>`;
  }).join('');

  const visible = DEVICES_META.filter(d => {
    const ds = deviceState[d.id];
    if (filterMode === 'alert')    return ds.threat !== 'normal' || ds.isolated;
    if (filterMode === 'isolated') return ds.isolated;
    return true;
  }).length;

  document.getElementById('fleet-count').textContent = `${visible} / ${DEVICES_META.length} devices`;
}

function renderFeed() {
  const feed = document.getElementById('alert-feed');

  if (feedAlerts.length === 0) {
    feed.innerHTML = `
      <div class="feed-empty">
        <span class="feed-empty-icon">🛡</span>
        <span>System nominal — no alerts</span>
      </div>`;
    return;
  }

  feed.innerHTML = feedAlerts.slice(0, MAX_FEED_ITEMS).map(a => {
    const col = THREAT_COLOR[a.threat];
    return `
      <div class="alert-item">
        <div class="alert-dot" style="background:${col}"></div>
        <div class="alert-body">
          <div class="alert-row1">
            <span class="alert-device">${a.deviceId}</span>
            <span class="alert-badge tb--${a.threat}">${a.threat}</span>
          </div>
          <div class="alert-desc">${a.desc}</div>
          <div class="alert-time">${a.time} · ${a.action}</div>
        </div>
      </div>`;
  }).join('');
}

// ─── Clock ────────────────────────────────────────────────
setInterval(() => {
  document.getElementById('clock').textContent =
    new Date().toLocaleTimeString('en-US', { hour12: false });
}, 1000);

// ─── Boot ─────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  renderAll();

  // If simulation_results.json exists (GitHub Pages static deploy),
  // load it as seed data on first paint.
  fetch('./data/simulation_results.json')
    .then(r => r.ok ? r.json() : null)
    .then(data => {
      if (!data) return;
      applyBackendData(data);
      toast('Loaded last simulation results', 'info');
    })
    .catch(() => {/* no static file, that's fine */});
});
