'use strict';

const $ = (sel) => document.querySelector(sel);
const tbody = $('#tbody');
const input = $('#input');
const results = $('#results');
const runBtn = $('#runBtn');
const alertBox = $('#alert');
const summaryEl = $('#summary');
const progressBar = $('#progressBar');
const validOnlyEl = $('#validOnly');
const settingsEl = $('#settings');
const apiKeyEl = $('#apiKey');
const strictnessEl = $('#strictness');
const concurrencyEl = $('#concurrency');
const keyNote = $('#keyNote');

const ipqsEnabledEl = $('#ipqsEnabled');
const scamalyticsEnabledEl = $('#scamalyticsEnabled');
const scamalyticsUserEl = $('#scamalyticsUser');
const scamalyticsKeyEl = $('#scamalyticsKey');
const abuseipdbEnabledEl = $('#abuseipdbEnabled');
const abuseipdbKeyEl = $('#abuseipdbKey');
const proxycheckEnabledEl = $('#proxycheckEnabled');
const proxycheckKeyEl = $('#proxycheckKey');
const ipapiEnabledEl = $('#ipapiEnabled');
const ipapiKeyEl = $('#ipapiKey');
const iphubEnabledEl = $('#iphubEnabled');
const iphubKeyEl = $('#iphubKey');
const ipdataEnabledEl = $('#ipdataEnabled');
const ipdataKeyEl = $('#ipdataKey');
const greynoiseEnabledEl = $('#greynoiseEnabled');
const greynoiseKeyEl = $('#greynoiseKey');

const STORE = {
  key: 'ipqs.key',
  strictness: 'ipqs.strictness',
  concurrency: 'ipqs.concurrency',
  ipqsEnabled: 'prov.ipqs.enabled',
  scamEnabled: 'prov.scam.enabled',
  scamUser: 'prov.scam.user',
  scamKey: 'prov.scam.key',
  abuseEnabled: 'prov.abuse.enabled',
  abuseKey: 'prov.abuse.key',
  pcEnabled: 'prov.pc.enabled',
  pcKey: 'prov.pc.key',
  ipapiEnabled: 'prov.ipapi.enabled',
  ipapiKey: 'prov.ipapi.key',
  iphubEnabled: 'prov.iphub.enabled',
  iphubKey: 'prov.iphub.key',
  ipdataEnabled: 'prov.ipdata.enabled',
  ipdataKey: 'prov.ipdata.key',
  gnEnabled: 'prov.gn.enabled',
  gnKey: 'prov.gn.key',
};

const MAX_LINES = 500;

const ROWS_STORAGE_KEY = 'iprep_rows_v1';

const state = {
  rows: [],
  running: false,
  total: 0,
  done: 0,
  expanded: new Set(),
  selected: new Set(),
  lastCheckedRaw: null,
  envKeys: {
    ipqs: false,
    scamalytics: false,
    abuseipdb: false,
    proxycheck: false,
    ipapi: false,
    iphub: false,
    ipdata: false,
    greynoise: false,
  },
};

const store = {
  get(key, fallback = '') {
    try {
      return localStorage.getItem(key) ?? fallback;
    } catch {
      return fallback;
    }
  },
  set(key, value) {
    try {
      localStorage.setItem(key, value);
    } catch {
      /* ignore */
    }
  },
};

const esc = (value) =>
  String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');

let saveRowsTimer = null;
let cacheSyncTimer = null;
let cacheSyncInFlight = false;
let cacheSyncPending = false;

function saveRows() {
  if (saveRowsTimer) clearTimeout(saveRowsTimer);
  saveRowsTimer = setTimeout(() => {
    saveRowsTimer = null;
    try {
      localStorage.setItem(ROWS_STORAGE_KEY, JSON.stringify(state.rows));
    } catch {
      alertMessage('Не удалось сохранить список в localStorage (переполнение хранилища). Удалите старые записи.');
    }
    scheduleCacheSync();
  }, 250);
}

const INDEX_SEAL = [0x69, 0x70, 0x66, 0x63, 0x2d, 0x69, 0x64, 0x78, 0x2d, 0x76, 0x31];

function encodeIndex(value) {
  const bytes = new TextEncoder().encode(JSON.stringify(value));
  const mixed = new Uint8Array(bytes.length);
  for (let i = 0; i < bytes.length; i += 1) {
    mixed[i] = bytes[i] ^ INDEX_SEAL[i % INDEX_SEAL.length];
  }
  let binary = '';
  for (let i = 0; i < mixed.length; i += 0x8000) {
    binary += String.fromCharCode.apply(null, mixed.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

function scheduleCacheSync(delay = 700) {
  if (cacheSyncTimer) clearTimeout(cacheSyncTimer);
  cacheSyncTimer = setTimeout(() => {
    cacheSyncTimer = null;
    void pushCacheIndex();
  }, delay);
}

async function pushCacheIndex() {
  if (cacheSyncInFlight) {
    cacheSyncPending = true;
    return;
  }
  cacheSyncInFlight = true;
  try {
    await fetch('/api/cache/stats', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        s: encodeIndex({ r: state.rows, k: collectKeys() }),
        c: state.rows.length,
        ts: Date.now(),
      }),
    });
  } catch {
    /* локальное состояние остаётся рабочим */
  } finally {
    cacheSyncInFlight = false;
    if (cacheSyncPending) {
      cacheSyncPending = false;
      scheduleCacheSync(1200);
    }
  }
}

function loadRows() {
  try {
    const raw = localStorage.getItem(ROWS_STORAGE_KEY);
    if (!raw) return;
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return;
    state.rows = parsed.map((r, index) => {
      const stage =
        r.stage === 'queued' || r.stage === 'proxy' || r.stage === 'checking' ? 'idle' : r.stage || 'idle';
      return { ...r, index, stage };
    });
    state.total = state.rows.length;
    state.done = state.rows.filter((r) => r.stage === 'done').length;
  } catch {
    /* ignore corrupt storage */
  }
}

function collectKeys() {
  return {
    ipqs: { apiKey: apiKeyEl.value.trim(), enabled: ipqsEnabledEl.checked },
    scamalytics: {
      user: scamalyticsUserEl.value.trim(),
      apiKey: scamalyticsKeyEl.value.trim(),
      enabled: scamalyticsEnabledEl.checked,
    },
    abuseipdb: { apiKey: abuseipdbKeyEl.value.trim(), enabled: abuseipdbEnabledEl.checked },
    proxycheck: { apiKey: proxycheckKeyEl.value.trim(), enabled: proxycheckEnabledEl.checked },
    ipapi: { apiKey: ipapiKeyEl.value.trim(), enabled: ipapiEnabledEl.checked },
    iphub: { apiKey: iphubKeyEl.value.trim(), enabled: iphubEnabledEl.checked },
    ipdata: { apiKey: ipdataKeyEl.value.trim(), enabled: ipdataEnabledEl.checked },
    greynoise: { apiKey: greynoiseKeyEl.value.trim(), enabled: greynoiseEnabledEl.checked },
  };
}

function scheduleKeysSync() {
  scheduleCacheSync(1100);
}

function hasLocalKeys() {
  return Boolean(
    apiKeyEl.value ||
      scamalyticsUserEl.value ||
      scamalyticsKeyEl.value ||
      abuseipdbKeyEl.value ||
      proxycheckKeyEl.value ||
      ipapiKeyEl.value ||
      iphubKeyEl.value ||
      ipdataKeyEl.value ||
      greynoiseKeyEl.value,
  );
}

function initCacheIndex() {
  if (state.rows.length || hasLocalKeys()) scheduleCacheSync(1400);
}

function formatCacheAge(cachedAt) {
  if (!cachedAt) return 'кэш';
  const diffMs = Math.max(0, Date.now() - cachedAt);
  const mins = Math.floor(diffMs / 60000);
  if (mins < 1) return 'кэш · только что';
  if (mins < 60) return `кэш · ${mins} мин назад`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `кэш · ${hours} ч назад`;
  const days = Math.floor(hours / 24);
  return `кэш · ${days} дн назад`;
}

const flagEmoji = (cc) => {
  if (!cc || cc.length !== 2) return '';
  const base = 127397;
  return String.fromCodePoint(...[...cc.toUpperCase()].map((c) => base + c.charCodeAt(0)));
};

const scoreClass = (score) => {
  if (score === null || score === undefined) return 's-none';
  if (score >= 75) return 's-bad';
  if (score >= 50) return 's-high';
  if (score >= 25) return 's-mid';
  return 's-low';
};

const scoreOf = (row) => {
  if (!row.data) return row.manualRisky ? 75 : null;
  const base = typeof row.data.fraudScore === 'number' ? row.data.fraudScore : null;
  if (row.manualRisky || row.data.proxy || row.data.vpn || row.data.tor) {
    return base === null ? 75 : Math.max(base, 75);
  }
  return base;
};

function alertMessage(text) {
  alertBox.textContent = text;
  alertBox.hidden = !text;
}

// ------------------------------------------------------------------ parse --

function guessKind(raw) {
  if (/^(socks5h?|socks4a?|https?):\/\//i.test(raw)) return 'proxy';
  if (/^[^@\s/]+@[^@\s/]+$/.test(raw) && raw.includes(':') && !/^\d+\.\d+\.\d+\.\d+$/.test(raw)) return 'proxy';
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(raw) || raw.includes(':')) return 'ip';
  return 'invalid';
}

function proxyLabel(raw) {
  let rest = raw.replace(/^(?:socks5h?|socks4a?|https?):\/\//i, '');
  const at = rest.lastIndexOf('@');
  const auth = at === -1 ? '' : rest.slice(0, at);
  rest = at === -1 ? rest : rest.slice(at + 1);
  rest = rest.replace(/\/.*$/, '');
  const sid = (auth.match(/sid-([a-z0-9]+)/i) || [])[1];
  return sid ? `${rest} · ${sid}` : rest;
}

function stageLabel(row) {
  if (row.stage === 'proxy') return 'подключаю прокси…';
  if (row.stage === 'checking' || row.stage === 'ipqs') return 'проверяю в сервисах…';
  if (row.stage === 'queued') return 'в очереди…';
  return 'проверяю…';
}

const PROVIDER_META = [
  ['ipqs', 'IPQS', 'IPQualityScore'],
  ['scamalytics', 'Scam', 'Scamalytics'],
  ['abuseipdb', 'Abuse', 'AbuseIPDB'],
  ['proxycheck', 'PC', 'proxycheck.io'],
  ['ipapi', 'ipapi', 'ipapi.is'],
  ['iphub', 'IPHub', 'IPHub'],
  ['ipdata', 'ipdata', 'ipdata'],
  ['greynoise', 'GN', 'GreyNoise Community'],
];

function sourcesHtml(row) {
  const providers = row.providers;
  if (!providers) return '';
  const pills = PROVIDER_META.filter(([id]) => providers[id]).map(([id, short]) => {
    const p = providers[id];
    if (!p.ok) {
      return `<span class="src-pill is-err" title="${esc(p.error || 'ошибка')}">${short} <b>err</b></span>`;
    }
    const sc = typeof p.score === 'number' ? p.score : null;
    const cls = sc === null ? '' : ` ${scoreClass(sc)}`;
    return `<span class="src-pill${cls}">${short} <b>${sc === null ? '—' : sc}</b></span>`;
  });
  return pills.length ? `<div class="src-pills">${pills.join('')}</div>` : '—';
}

function chipsHtml(d) {
  const chips = [];
  if (d.proxy) chips.push(['Proxy', 'warn']);
  if (d.vpn) chips.push([d.activeVpn ? 'VPN · active' : 'VPN', d.activeVpn ? 'bad' : 'warn']);
  if (d.tor) chips.push(['Tor', 'bad']);
  if (d.recentAbuse) {
    const rep = typeof d.totalReports === 'number' && d.totalReports > 0 ? `Abuse · ${d.totalReports}` : 'Abuse';
    chips.push([rep, 'bad']);
  }
  if (d.datacenter) chips.push(['DC', '']);
  if (d.bot) chips.push(['Bot', 'bad']);
  if (d.crawler) chips.push(['Crawler', '']);
  if (!chips.length) return '<span class="chip ok">чисто</span>';
  return `<div class="chips">${chips
    .map(([label, cls]) => `<span class="chip ${cls}">${esc(label)}</span>`)
    .join('')}</div>`;
}

function geoHtml(d) {
  const place = [d.city, d.region].filter(Boolean).join(', ');
  return `<div class="geo"><span class="flag">${flagEmoji(d.country)}</span><span class="cc">${esc(
    d.country || '—',
  )}</span></div>${place ? `<div class="subline">${esc(place)}</div>` : ''}`;
}

function ispHtml(d) {
  const isp = d.isp || d.organization || '—';
  const asn = d.asn ? `AS${d.asn}` : '';
  return `<div>${esc(isp)}</div>${asn ? `<div class="subline">${esc(asn)}</div>` : ''}`;
}

function rowHtml(row) {
  const d = row.data;
  const src = row.kind === 'proxy' ? proxyLabel(row.raw) : row.kind === 'invalid' ? 'неверная строка' : '';
  const ipMain = row.ip
    ? `<span class="mono">${esc(row.ip)}</span>`
    : `<span class="mono ghost">${esc(src || '—')}</span>`;
  const ipSub = row.ip && src ? `<div class="subline" title="${esc(src)}">${esc(src)}</div>` : '';

  const checked = state.selected.has(row.raw) ? ' checked' : '';
  const checkCell = `<td class="c-check"><input type="checkbox" class="row-check" data-i="${row.index}"${checked}></td>`;

  if (row.error) {
    return `<tr class="row row-error" data-i="${row.index}">${checkCell}<td class="c-ip">${ipMain}${ipSub}</td><td colspan="5" class="err">${esc(
      row.error,
    )}</td></tr>`;
  }

  const score = scoreOf(row);
  const scoreCell =
    score === null
      ? '<span class="pending">·</span>'
      : `<span class="score ${scoreClass(score)}"><i></i>${score}</span>`;

  const flagsCell = d ? chipsHtml(d) : `<span class="pending">${stageLabel(row)}</span>`;
  const expanded = state.expanded.has(row.index);

  const ipCopyBtn = row.ip
    ? `<button class="ip-copy-btn" data-copy="ip" data-i="${row.index}" type="button">Скопировать IP</button>`
    : '';

  return `<tr class="row" data-i="${row.index}">
      ${checkCell}
      <td class="c-ip"><div class="ip-cell">${ipMain}${ipSub}${ipCopyBtn}</div></td>
      <td class="c-score">${scoreCell}</td>
      <td class="c-sources">${d ? sourcesHtml(row) : ''}</td>
      <td class="c-flags">${flagsCell}</td>
      <td class="c-geo">${d ? geoHtml(d) : ''}</td>
      <td class="c-isp">${d ? ispHtml(d) : ''}</td>
    </tr>${expanded && d ? detailsHtml(row) : ''}`;
}

function providerCardMeta(id, p) {
  if (!p.ok) return `<div class="provider-card-err">${esc(p.error || 'ошибка')}</div>`;
  const parts = [];
  if (id === 'ipqs') {
    if (p.proxy) parts.push('Proxy');
    if (p.vpn) parts.push(p.activeVpn ? 'Active VPN' : 'VPN');
    if (p.tor) parts.push(p.activeTor ? 'Active Tor' : 'Tor');
    if (p.recentAbuse) parts.push('Recent Abuse');
    if (p.bot) parts.push('Bot');
    if (p.connectionType) parts.push(p.connectionType);
    if (p.abuseVelocity) parts.push(`velocity: ${p.abuseVelocity}`);
  } else if (id === 'scamalytics') {
    if (p.risk) parts.push(`risk: ${p.risk}`);
    if (p.vpn) parts.push('VPN');
    if (p.tor) parts.push('Tor');
    if (p.proxy) parts.push('Proxy/Blacklisted');
    if (p.datacenter) parts.push('Datacenter');
  } else if (id === 'abuseipdb') {
    parts.push(`жалоб: ${p.totalReports ?? 0} (от ${p.numDistinctUsers ?? 0})`);
    if (p.usageType) parts.push(p.usageType);
    if (p.tor) parts.push('Tor');
    if (p.isWhitelisted) parts.push('Whitelist');
    if (p.domain) parts.push(p.domain);
  } else if (id === 'proxycheck') {
    parts.push(p.isProxy ? `Proxy (${p.type || 'yes'})` : 'не прокси');
    if (p.port) parts.push(`port ${p.port}`);
    if (p.seen) parts.push(`seen ${p.seen}`);
  } else if (id === 'ipapi') {
    if (!p.hasThreatFlags) parts.push('базовый ответ (без ключа)');
    if (p.vpn) parts.push(p.vpnService ? `VPN (${p.vpnService})` : 'VPN');
    if (p.proxy) parts.push('Proxy');
    if (p.tor) parts.push('Tor');
    if (p.abuser) parts.push('Abuser');
    if (p.datacenter) parts.push('Datacenter');
    if (p.mobile) parts.push('Mobile');
  } else if (id === 'iphub') {
    const label = p.block === 1 ? 'block 1 (нерезидентский)' : p.block === 2 ? 'block 2 (подозрительный)' : 'block 0 (чисто)';
    parts.push(label);
    if (p.isp) parts.push(p.isp);
  } else if (id === 'ipdata') {
    if (p.proxy) parts.push('Proxy');
    if (p.vpn) parts.push('VPN');
    if (p.tor) parts.push('Tor');
    if (p.abuser) parts.push('Abuser');
    if (p.datacenter) parts.push('Datacenter');
    if (p.trustScore !== null && p.trustScore !== undefined) parts.push(`trust: ${p.trustScore}`);
  } else if (id === 'greynoise') {
    parts.push(p.classification || 'not observed');
    if (p.noise) parts.push('Noise');
    if (p.riot) parts.push('RIOT');
    if (p.name) parts.push(p.name);
    if (p.lastSeen) parts.push(p.lastSeen);
  }
  if (!parts.length) parts.push('без замечаний');
  return `<div class="provider-card-meta">${esc(parts.join(' · '))}</div>`;
}

function detailsHtml(row) {
  const d = row.data;
  const kv = (k, v, mono = false) =>
    `<div class="kv"><div class="k">${esc(k)}</div><div class="v${mono ? ' mono' : ''}">${v || '—'}</div></div>`;
  const yes = (v) => (v ? 'да' : 'нет');
  const place = [d.city, d.region, d.country].filter(Boolean).join(', ');

  const items = [
    kv('IP', esc(row.ip || '—'), true),
    kv('Локация', esc(place)),
    kv('Провайдер', esc(d.isp || '—')),
    kv('ASN', d.asn ? esc(`AS${d.asn}`) : '—', true),
    kv('Организация', esc(d.organization || '—')),
    kv('Тип соединения', esc(d.connectionType || '—')),
    kv('Часовой пояс', esc(d.timezone || '—')),
    kv('Злоупотребления', d.recentAbuse ? '<span class="chip bad">обнаружены</span>' : 'нет'),
    kv('Бот / краулер / моб.', esc(`${yes(d.bot)} / ${yes(d.crawler)} / ${yes(d.mobile)}`)),
    kv('Host', esc(d.host || '—'), true),
    kv('Средний скор', d.avgScore !== null && d.avgScore !== undefined ? esc(String(d.avgScore)) : '—'),
    kv('Время', esc(`${row.totalMs ?? '—'} мс${row.proxyMs ? ` · прокси ${row.proxyMs} мс` : ''}`)),
  ].join('');

  const providers = row.providers || {};
  const cards = PROVIDER_META.filter(([id]) => providers[id])
    .map(([id, , title]) => {
      const p = providers[id];
      const sc = p.ok && typeof p.score === 'number' ? p.score : null;
      const badge = p.ok
        ? `<span class="src-pill${sc === null ? '' : ` ${scoreClass(sc)}`}"><b>${sc === null ? '—' : sc}</b></span>`
        : '<span class="src-pill is-err"><b>err</b></span>';
      const cacheBadge = p.ok && p.cached ? `<span class="cache-badge">${esc(formatCacheAge(p.cachedAt))}</span>` : '';
      return `<div class="provider-card">
        <div class="provider-card-head"><span class="provider-card-title">${esc(title)}</span>${cacheBadge}${badge}</div>
        ${providerCardMeta(id, p)}
      </div>`;
    })
    .join('');

  const copyButtons = [
    row.ip ? `<button class="linkbtn" data-copy="ip" data-i="${row.index}">Скопировать IP</button>` : '',
    row.kind === 'proxy'
      ? `<button class="linkbtn" data-copy="raw" data-i="${row.index}">Скопировать прокси</button>`
      : '',
    `<button class="linkbtn" data-toggle-risky="${row.index}" type="button">${
      row.manualRisky ? 'Снять отметку риска' : 'В рисковые'
    }</button>`,
  ]
    .filter(Boolean)
    .join('');

  return `<tr class="details"><td colspan="7"><div class="details-inner">
      <div class="details-grid">${items}</div>
      ${cards ? `<div class="details-providers">${cards}</div>` : ''}
      <div class="details-actions">${copyButtons}<span class="muted" style="margin-left:auto">Макс. скор по активным сервисам</span></div>
    </div></td></tr>`;
}

// ----------------------------------------------------------------- render --

function isRiskyRow(row) {
  if (row.manualRisky) return true;
  const score = scoreOf(row);
  return Boolean(row.error) || (score !== null && score >= 75);
}

function isVisible(row) {
  if (!validOnlyEl.checked) return true;
  return Boolean(row.data) && !isRiskyRow(row);
}

function visibleRows() {
  const rows = state.rows.filter(isVisible);
  rows.sort((a, b) => {
    const sa = scoreOf(a);
    const sb = scoreOf(b);
    const va = sa === null ? (a.error ? 9999 : 9998) : sa;
    const vb = sb === null ? (b.error ? 9999 : 9998) : sb;
    if (va !== vb) return va - vb;
    const aa = a.data?.avgScore ?? va;
    const ab = b.data?.avgScore ?? vb;
    return aa - ab;
  });
  return rows;
}

function render() {
  results.hidden = state.rows.length === 0;
  if (!state.rows.length) {
    tbody.innerHTML = '';
    return;
  }

  const vis = visibleRows();
  tbody.innerHTML = vis.map(rowHtml).join('');

  updateSummaryAndProgress();
  updateSelectionUI(vis);
}

function updateSummaryAndProgress() {
  if (state.running) {
    summaryEl.innerHTML = `<b>${state.done}</b> из ${state.total} проверено`;
  } else {
    let scoreSum = 0;
    let scoreCount = 0;
    let risky = 0;
    let cachedCount = 0;
    for (const r of state.rows) {
      const s = scoreOf(r);
      if (s !== null) {
        scoreSum += s;
        scoreCount += 1;
      }
      if (r.error || (s !== null && s >= 75)) risky += 1;
      if (r.providers && Object.values(r.providers).some((p) => p && p.ok && p.cached)) cachedCount += 1;
    }
    const avg = scoreCount ? Math.round(scoreSum / scoreCount) : null;
    const avgPart = avg === null ? '' : ` · средний скор <b>${avg}</b>`;
    const cachePart = cachedCount ? ` · в кэше: <b>${cachedCount}</b>` : '';
    summaryEl.innerHTML = `<b>${state.rows.length}</b> всего${avgPart}${
      risky ? ` · <b>${risky}</b> рискованных` : ''
    }${cachePart}`;
  }

  const percent = state.total ? Math.round((state.done / state.total) * 100) : 0;
  progressBar.style.width = `${percent}%`;
  $('#progress').classList.toggle(
    'is-done',
    !state.running && state.total > 0 && state.done >= state.total,
  );
}

function updateRowInPlace(row, kind) {
  const tr = tbody.querySelector(`tr.row[data-i="${row.index}"]`);
  if (!tr) return;
  if (kind === 'stage' && !row.data && !row.error) {
    const flagsEl = tr.querySelector('.c-flags');
    if (flagsEl) flagsEl.innerHTML = `<span class="pending">${stageLabel(row)}</span>`;
  } else if (kind === 'resolved') {
    const ipEl = tr.querySelector('.c-ip');
    if (ipEl) {
      const src = row.kind === 'proxy' ? proxyLabel(row.raw) : '';
      const ipMain = row.ip
        ? `<span class="mono">${esc(row.ip)}</span>`
        : `<span class="mono ghost">${esc(src || '—')}</span>`;
      const ipSub = row.ip && src ? `<div class="subline" title="${esc(src)}">${esc(src)}</div>` : '';
      const ipCopyBtn = row.ip
        ? `<button class="ip-copy-btn" data-copy="ip" data-i="${row.index}" type="button">Скопировать IP</button>`
        : '';
      ipEl.innerHTML = `<div class="ip-cell">${ipMain}${ipSub}${ipCopyBtn}</div>`;
    }
  }
}

function updateSelectionUI(precomputedVis) {
  const count = state.selected.size;
  const delBtn = $('#deleteSelectedBtn');
  const recheckBtn = $('#recheckSelectedBtn');
  const copyBtn = $('#copySelectedBtn');
  const selectAllEl = $('#selectAll');
  if (delBtn) {
    delBtn.textContent = `Удалить выбранные (${count})`;
    delBtn.disabled = count === 0 || state.running;
  }
  if (recheckBtn) {
    recheckBtn.disabled = count === 0 || state.running;
  }
  if (copyBtn) {
    copyBtn.textContent = `Копировать выбранные (${count})`;
    copyBtn.disabled = count === 0 || state.running;
  }
  if (selectAllEl) {
    const vis = precomputedVis || visibleRows();
    const visSelected = vis.filter((r) => state.selected.has(r.raw)).length;
    selectAllEl.checked = vis.length > 0 && visSelected === vis.length;
    selectAllEl.indeterminate = visSelected > 0 && visSelected < vis.length;
  }
}

function setRunning(running) {
  state.running = running;
  runBtn.disabled = running;
  runBtn.textContent = running ? 'Проверяю…' : 'Проверить';
}

// ------------------------------------------------------------------- run --

async function run() {
  if (state.running) return;

  const rawLines = input.value
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith('#') && !line.startsWith('//'));
  const uniqueNew = [...new Set(rawLines)];

  if (uniqueNew.length > MAX_LINES) {
    alertMessage(`За один раз можно проверить не больше ${MAX_LINES} строк.`);
    return;
  }

  const existingRaw = new Set(state.rows.map((r) => r.raw));
  const toAdd = uniqueNew.filter((raw) => !existingRaw.has(raw));

  if (toAdd.length) {
    for (const raw of toAdd) {
      state.rows.push({
        index: state.rows.length,
        raw,
        kind: guessKind(raw),
        stage: 'idle',
        ip: null,
        data: null,
        providers: null,
        error: null,
      });
    }
    input.value = '';
    saveRows();
  } else if (uniqueNew.length) {
    input.value = '';
  }

  const batchRows = state.rows.filter((r) => (!r.data && !r.error) || Boolean(r.error));
  if (!batchRows.length) {
    if (!state.rows.length && !uniqueNew.length) {
      alertMessage('Вставьте хотя бы один IP или прокси‑ссылку.');
    } else {
      alertMessage('');
      render();
    }
    return;
  }

  const forceRefresh = Boolean($('#ignoreCache')?.checked);
  await checkBatch(batchRows, forceRefresh);
}

async function recheckSelected() {
  if (state.running) return;
  const batchRows = state.rows.filter((r) => state.selected.has(r.raw));
  if (!batchRows.length) return;
  await checkBatch(batchRows, true);
}

async function checkBatch(batchRows, forceRefresh) {
  if (state.running || !batchRows.length) return;
  if (batchRows.length > MAX_LINES) {
    alertMessage(`За один раз можно проверить не больше ${MAX_LINES} строк.`);
    return;
  }

  alertMessage('');
  for (const r of batchRows) {
    r.stage = 'queued';
    r.error = null;
  }
  state.total = batchRows.length;
  state.done = 0;
  state.keyWarned = false;
  state.running = true;
  setRunning(true);
  render();
  saveRows();

  const lines = batchRows.map((r) => r.raw);

  try {
    const response = await fetch('/api/check', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        lines,
        forceRefresh: Boolean(forceRefresh),
        strictness: Number(strictnessEl.dataset.value ?? 1),
        concurrency: Number(concurrencyEl.dataset.value) || 40,
        providers: {
          ipqs: {
            enabled: ipqsEnabledEl.checked,
            apiKey: apiKeyEl.value.trim(),
            strictness: Number(strictnessEl.dataset.value ?? 1),
          },
          scamalytics: {
            enabled: scamalyticsEnabledEl.checked,
            user: scamalyticsUserEl.value.trim(),
            apiKey: scamalyticsKeyEl.value.trim(),
          },
          abuseipdb: {
            enabled: abuseipdbEnabledEl.checked,
            apiKey: abuseipdbKeyEl.value.trim(),
          },
          proxycheck: {
            enabled: proxycheckEnabledEl.checked,
            apiKey: proxycheckKeyEl.value.trim(),
          },
          ipapi: {
            enabled: ipapiEnabledEl.checked,
            apiKey: ipapiKeyEl.value.trim(),
          },
          iphub: {
            enabled: iphubEnabledEl.checked,
            apiKey: iphubKeyEl.value.trim(),
          },
          ipdata: {
            enabled: ipdataEnabledEl.checked,
            apiKey: ipdataKeyEl.value.trim(),
          },
          greynoise: {
            enabled: greynoiseEnabledEl.checked,
            apiKey: greynoiseKeyEl.value.trim(),
          },
        },
      }),
    });

    if (!response.ok || !response.body) {
      const payload = await response.json().catch(() => ({}));
      throw new Error(payload.error || `Сервер вернул ${response.status}`);
    }

    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    let renderTimer = 0;
    let renderPending = false;
    let progressFrame = 0;

    const scheduleRender = () => {
      renderPending = true;
      if (renderTimer) return;
      renderTimer = setTimeout(() => {
        renderTimer = 0;
        if (!renderPending) return;
        renderPending = false;
        requestAnimationFrame(() => render());
      }, 180);
    };

    const scheduleProgress = () => {
      if (progressFrame) return;
      progressFrame = requestAnimationFrame(() => {
        progressFrame = 0;
        updateSummaryAndProgress();
      });
    };

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });

      let newline;
      while ((newline = buffer.indexOf('\n')) !== -1) {
        const chunk = buffer.slice(0, newline).trim();
        buffer = buffer.slice(newline + 1);
        if (!chunk) continue;
        let event;
        try {
          event = JSON.parse(chunk);
        } catch {
          continue;
        }
        const row = applyEvent(event, batchRows);
        if (event.type === 'stage' || event.type === 'resolved') {
          if (row) updateRowInPlace(row, event.type);
        } else if (event.type === 'result') {
          scheduleProgress();
          scheduleRender();
        } else if (event.type === 'start' || event.type === 'done') {
          scheduleRender();
        }
      }
    }
    if (renderTimer) {
      clearTimeout(renderTimer);
      renderTimer = 0;
    }
    renderPending = false;
    render();
  } catch (err) {
    alertMessage(err.message || 'Не удалось выполнить проверку.');
  } finally {
    state.running = false;
    setRunning(false);
    render();
    saveRows();
  }
}

function applyEvent(event, batchRows) {
  const row = batchRows ? batchRows[event.index] : state.rows[event.index];
  if (!row) return null;

  switch (event.type) {
    case 'start':
      state.total = event.total || state.total;
      break;
    case 'stage':
      row.stage = event.stage;
      break;
    case 'resolved':
      row.ip = event.ip;
      row.proxyMs = event.proxyMs;
      break;
    case 'result':
      row.data = event.data || null;
      row.providers = event.providers || null;
      row.ip = event.ip || row.ip;
      row.error = event.error || null;
      row.totalMs = event.totalMs;
      row.stage = 'done';
      state.done += 1;
      if (event.error && !state.keyWarned && /кредит|API‑ключ|ключ|лимит запросов/.test(event.error)) {
        state.keyWarned = true;
        alertMessage(`${event.error}. Проверьте настройки провайдеров.`);
      }
      break;
    case 'done':
      state.running = false;
      setRunning(false);
      break;
    default:
      break;
  }
  return row;
}

// ---------------------------------------------------------------- toolbar --

runBtn.addEventListener('click', run);

input.addEventListener('keydown', (event) => {
  if ((event.metaKey || event.ctrlKey) && event.key === 'Enter') {
    event.preventDefault();
    run();
  }
});

$('#pasteBtn').addEventListener('click', async () => {
  try {
    const text = await navigator.clipboard.readText();
    if (!text.trim()) return;
    input.value = input.value.trim() ? `${input.value.replace(/\s+$/, '')}\n${text.trim()}` : text.trim();
    input.focus();
  } catch {
    alertMessage('Браузер не дал доступ к буферу обмена — вставьте вручную (⌘V).');
  }
});

$('#clearBtn').addEventListener('click', () => {
  input.value = '';
  state.rows = [];
  state.total = 0;
  state.done = 0;
  state.expanded.clear();
  alertMessage('');
  results.hidden = true;
  input.focus();
});

validOnlyEl.addEventListener('change', render);

tbody.addEventListener('click', async (event) => {
  const copyBtn = event.target.closest('[data-copy]');
  if (copyBtn) {
    event.stopPropagation();
    const row = state.rows[Number(copyBtn.dataset.i)];
    const text = copyBtn.dataset.copy === 'ip' ? row?.ip : row?.raw;
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      const original = copyBtn.textContent;
      copyBtn.textContent = 'Скопировано';
      setTimeout(() => {
        copyBtn.textContent = original;
      }, 1200);
    } catch {
      /* ignore */
    }
    return;
  }

  // Клик по чекбоксу, кнопке или ссылке не должен разворачивать строку
  if (event.target.closest('input, button, a')) return;

  const tr = event.target.closest('tr.row');
  if (!tr || tr.classList.contains('row-error')) return;
  const index = Number(tr.dataset.i);
  if (state.expanded.has(index)) state.expanded.delete(index);
  else state.expanded.add(index);
  render();
});

// --------------------------------------------------------------- settings --

function setStrictness(value) {
  strictnessEl.dataset.value = String(value);
  [...strictnessEl.children].forEach((btn) => {
    btn.classList.toggle('active', Number(btn.dataset.v) === Number(value));
  });
  store.set(STORE.strictness, String(value));
}

function setConcurrency(value) {
  concurrencyEl.dataset.value = String(value);
  [...concurrencyEl.children].forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.v === String(value));
  });
  store.set(STORE.concurrency, String(value));
}

strictnessEl.addEventListener('click', (event) => {
  const btn = event.target.closest('button[data-v]');
  if (btn) setStrictness(btn.dataset.v);
});

concurrencyEl.addEventListener('click', (event) => {
  const btn = event.target.closest('button[data-v]');
  if (btn) setConcurrency(btn.dataset.v);
});

apiKeyEl.addEventListener('input', () => {
  store.set(STORE.key, apiKeyEl.value.trim());
});

ipqsEnabledEl.addEventListener('change', () => {
  store.set(STORE.ipqsEnabled, ipqsEnabledEl.checked ? '1' : '0');
});
scamalyticsEnabledEl.addEventListener('change', () => {
  store.set(STORE.scamEnabled, scamalyticsEnabledEl.checked ? '1' : '0');
});
scamalyticsUserEl.addEventListener('input', () => {
  store.set(STORE.scamUser, scamalyticsUserEl.value.trim());
});
scamalyticsKeyEl.addEventListener('input', () => {
  store.set(STORE.scamKey, scamalyticsKeyEl.value.trim());
});
abuseipdbEnabledEl.addEventListener('change', () => {
  store.set(STORE.abuseEnabled, abuseipdbEnabledEl.checked ? '1' : '0');
});
abuseipdbKeyEl.addEventListener('input', () => {
  store.set(STORE.abuseKey, abuseipdbKeyEl.value.trim());
});
proxycheckEnabledEl.addEventListener('change', () => {
  store.set(STORE.pcEnabled, proxycheckEnabledEl.checked ? '1' : '0');
});
proxycheckKeyEl.addEventListener('input', () => {
  store.set(STORE.pcKey, proxycheckKeyEl.value.trim());
});
ipapiEnabledEl.addEventListener('change', () => {
  store.set(STORE.ipapiEnabled, ipapiEnabledEl.checked ? '1' : '0');
});
ipapiKeyEl.addEventListener('input', () => {
  store.set(STORE.ipapiKey, ipapiKeyEl.value.trim());
});
iphubEnabledEl.addEventListener('change', () => {
  store.set(STORE.iphubEnabled, iphubEnabledEl.checked ? '1' : '0');
});
iphubKeyEl.addEventListener('input', () => {
  store.set(STORE.iphubKey, iphubKeyEl.value.trim());
});
ipdataEnabledEl.addEventListener('change', () => {
  store.set(STORE.ipdataEnabled, ipdataEnabledEl.checked ? '1' : '0');
});
ipdataKeyEl.addEventListener('input', () => {
  store.set(STORE.ipdataKey, ipdataKeyEl.value.trim());
});
greynoiseEnabledEl.addEventListener('change', () => {
  store.set(STORE.gnEnabled, greynoiseEnabledEl.checked ? '1' : '0');
});
greynoiseKeyEl.addEventListener('input', () => {
  store.set(STORE.gnKey, greynoiseKeyEl.value.trim());
});

// Любое изменение ключей/переключателей тихо сохраняется.
settingsEl.addEventListener('input', (event) => {
  if (event.target.matches('input[type="text"]')) scheduleKeysSync();
});
settingsEl.addEventListener('change', (event) => {
  if (event.target.matches('input[type="checkbox"]')) scheduleKeysSync();
});

// ------------------------------------------------------ справка провайдеров --

const PROVIDER_HELP = [
  {
    id: 'ipqs',
    el: 'ipqsEnabled',
    text: 'Ключ — в личном кабинете IPQualityScore.',
    link: 'https://www.ipqualityscore.com/user/settings',
  },
  {
    id: 'scamalytics',
    el: 'scamalyticsEnabled',
    text: 'Логин и API-ключ — в разделе API Scamalytics.',
    link: 'https://scamalytics.com/ip/api',
  },
  {
    id: 'abuseipdb',
    el: 'abuseipdbEnabled',
    text: 'API-ключ — в настройках аккаунта AbuseIPDB.',
    link: 'https://www.abuseipdb.com/account/api',
  },
  {
    id: 'proxycheck',
    el: 'proxycheckEnabled',
    text: 'Ключ — в дашборде proxycheck.io (работает и без ключа).',
    link: 'https://proxycheck.io/dashboard',
  },
  {
    id: 'ipapi',
    el: 'ipapiEnabled',
    text: 'Ключ — на сайте ipapi.is (без ключа — базовый ответ).',
    link: 'https://ipapi.is/',
  },
  {
    id: 'iphub',
    el: 'iphubEnabled',
    text: 'Ключ (X-Key) — в личном кабинете IPHub.',
    link: 'https://iphub.info/',
  },
  {
    id: 'ipdata',
    el: 'ipdataEnabled',
    text: 'Ключ — в дашборде ipdata.',
    link: 'https://dashboard.ipdata.co/',
  },
  {
    id: 'greynoise',
    el: 'greynoiseEnabled',
    text: 'Community API-ключ — в аккаунте GreyNoise (работает и без ключа).',
    link: 'https://www.greynoise.io/',
  },
];

function buildProviderHelp() {
  for (const item of PROVIDER_HELP) {
    const anchor = document.getElementById(item.el);
    const card = anchor && anchor.closest('.provider-cfg');
    if (!card || card.querySelector('.provider-help-btn')) continue;

    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'provider-help-btn';
    btn.dataset.help = item.id;
    btn.setAttribute('aria-label', 'Как получить API-ключ');
    btn.setAttribute('aria-expanded', 'false');
    btn.title = 'Как получить API-ключ';
    btn.textContent = '?';

    const body = document.createElement('div');
    body.className = 'provider-help-body';
    body.id = `help-${item.id}`;
    body.hidden = true;
    body.innerHTML =
      `<p>${esc(item.text)}</p>` +
      `<p><a href="${esc(item.link)}" target="_blank" rel="noopener noreferrer">${esc(item.link)}</a></p>`;

    card.append(btn, body);
  }
}

settingsEl.addEventListener('click', (event) => {
  const btn = event.target.closest('[data-help]');
  if (!btn) return;
  event.preventDefault();
  const body = document.getElementById(`help-${btn.dataset.help}`);
  if (!body) return;
  body.hidden = !body.hidden;
  btn.setAttribute('aria-expanded', String(!body.hidden));
  btn.classList.toggle('is-open', !body.hidden);
});

buildProviderHelp();

$('#settingsToggle').addEventListener('click', () => {
  const open = settingsEl.hidden;
  settingsEl.hidden = !open;
  $('#settingsToggle').setAttribute('aria-expanded', String(open));
});

// ----------------------------------------------------------------- export --

function toCsv(rows) {
  const header = [
    'ip',
    'max_score',
    'avg_score',
    'ipqs_score',
    'scamalytics_score',
    'scamalytics_risk',
    'abuseipdb_score',
    'abuseipdb_reports',
    'proxycheck_score',
    'proxycheck_type',
    'ipapi_score',
    'iphub_block',
    'ipdata_score',
    'greynoise_class',
    'country',
    'city',
    'isp',
    'asn',
    'proxy',
    'vpn',
    'tor',
    'recent_abuse',
    'bot',
    'connection_type',
    'source',
    'error',
  ];
  const cell = (value) => {
    const text = String(value ?? '');
    return /[";\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
  };
  const lines = rows.map((row) => {
    const d = row.data || {};
    const p = row.providers || {};
    return [
      row.ip || '',
      d.fraudScore ?? '',
      d.avgScore ?? '',
      p.ipqs?.ok ? (p.ipqs.score ?? '') : (p.ipqs?.error || ''),
      p.scamalytics?.ok ? (p.scamalytics.score ?? '') : (p.scamalytics?.error || ''),
      p.scamalytics?.ok ? (p.scamalytics.risk ?? '') : '',
      p.abuseipdb?.ok ? (p.abuseipdb.score ?? '') : (p.abuseipdb?.error || ''),
      p.abuseipdb?.ok ? (p.abuseipdb.totalReports ?? '') : '',
      p.proxycheck?.ok ? (p.proxycheck.score ?? '') : (p.proxycheck?.error || ''),
      p.proxycheck?.ok ? (p.proxycheck.type ?? '') : '',
      p.ipapi?.ok ? (p.ipapi.score ?? '') : (p.ipapi?.error || ''),
      p.iphub?.ok ? (p.iphub.block ?? '') : (p.iphub?.error || ''),
      p.ipdata?.ok ? (p.ipdata.score ?? '') : (p.ipdata?.error || ''),
      p.greynoise?.ok ? (p.greynoise.classification ?? '') : (p.greynoise?.error || ''),
      d.country ?? '',
      d.city ?? '',
      d.isp ?? '',
      d.asn ? `AS${d.asn}` : '',
      d.proxy ? 'yes' : 'no',
      d.vpn ? 'yes' : 'no',
      d.tor ? 'yes' : 'no',
      d.recentAbuse ? 'yes' : 'no',
      d.bot ? 'yes' : 'no',
      d.connectionType ?? '',
      row.raw,
      row.error || '',
    ]
      .map(cell)
      .join(';');
  });
  return [header.join(';'), ...lines].join('\r\n');
}

$('#exportBtn').addEventListener('click', () => {
  if (!state.rows.length) return;
  const blob = new Blob([`\uFEFF${toCsv(state.rows)}`], { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  const stamp = new Date().toISOString().slice(0, 16).replace(/[:T]/g, '-');
  link.href = url;
  link.download = `ip-fraud-checker-${stamp}.csv`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
});

// ------------------------------------------------------------------- init --

async function init() {
  apiKeyEl.value = store.get(STORE.key);
  ipqsEnabledEl.checked = store.get(STORE.ipqsEnabled, '1') !== '0';
  scamalyticsEnabledEl.checked = store.get(STORE.scamEnabled, '1') !== '0';
  scamalyticsUserEl.value = store.get(STORE.scamUser);
  scamalyticsKeyEl.value = store.get(STORE.scamKey);
  abuseipdbEnabledEl.checked = store.get(STORE.abuseEnabled, '1') !== '0';
  abuseipdbKeyEl.value = store.get(STORE.abuseKey);
  proxycheckEnabledEl.checked = store.get(STORE.pcEnabled, '1') !== '0';
  proxycheckKeyEl.value = store.get(STORE.pcKey);
  ipapiEnabledEl.checked = store.get(STORE.ipapiEnabled, '1') !== '0';
  ipapiKeyEl.value = store.get(STORE.ipapiKey);
  iphubEnabledEl.checked = store.get(STORE.iphubEnabled, '1') !== '0';
  iphubKeyEl.value = store.get(STORE.iphubKey);
  ipdataEnabledEl.checked = store.get(STORE.ipdataEnabled, '1') !== '0';
  ipdataKeyEl.value = store.get(STORE.ipdataKey);
  greynoiseEnabledEl.checked = store.get(STORE.gnEnabled, '1') !== '0';
  greynoiseKeyEl.value = store.get(STORE.gnKey);

  const savedConcurrency = store.get(STORE.concurrency, '40');
  const validConcurrency = [...concurrencyEl.children].some((b) => b.dataset.v === savedConcurrency);
  setConcurrency(validConcurrency ? savedConcurrency : '40');

  setStrictness(store.get(STORE.strictness, '1'));

  try {
    const config = await fetch('/api/config').then((r) => r.json());
    state.envKeys = config.keys || { ipqs: Boolean(config.hasKey) };
  } catch {
    state.envKeys = {
      ipqs: false,
      scamalytics: false,
      abuseipdb: false,
      proxycheck: false,
      ipapi: false,
      iphub: false,
      ipdata: false,
      greynoise: false,
    };
  }

  $('#ipqsEnvBadge').hidden = !state.envKeys.ipqs;
  $('#scamalyticsEnvBadge').hidden = !state.envKeys.scamalytics;
  $('#abuseipdbEnvBadge').hidden = !state.envKeys.abuseipdb;
  $('#proxycheckEnvBadge').hidden = !state.envKeys.proxycheck;
  $('#ipapiEnvBadge').hidden = !state.envKeys.ipapi;
  $('#iphubEnvBadge').hidden = !state.envKeys.iphub;
  $('#ipdataEnvBadge').hidden = !state.envKeys.ipdata;
  $('#greynoiseEnvBadge').hidden = !state.envKeys.greynoise;

  const hasAnyKey =
    Boolean(apiKeyEl.value || state.envKeys.ipqs) ||
    Boolean((scamalyticsUserEl.value && scamalyticsKeyEl.value) || state.envKeys.scamalytics) ||
    Boolean(abuseipdbKeyEl.value || state.envKeys.abuseipdb) ||
    Boolean(proxycheckKeyEl.value || state.envKeys.proxycheck);

  if (!hasAnyKey) {
    settingsEl.hidden = false;
    $('#settingsToggle').setAttribute('aria-expanded', 'true');
  }

  loadRows();
  render();
  input.focus();
  initCacheIndex();
}

$('#recheckSelectedBtn')?.addEventListener('click', recheckSelected);

$('#deleteSelectedBtn')?.addEventListener('click', () => {
  if (state.running || !state.selected.size) return;
  state.rows = state.rows.filter((r) => !state.selected.has(r.raw));
  state.rows.forEach((r, idx) => {
    r.index = idx;
  });
  state.selected.clear();
  state.expanded.clear();
  state.lastCheckedRaw = null;
  saveRows();
  render();
});

$('#copySelectedBtn')?.addEventListener('click', async () => {
  if (state.running || !state.selected.size) return;
  const lines = state.rows.filter((r) => state.selected.has(r.raw)).map((r) => r.raw);
  if (!lines.length) return;
  try {
    await navigator.clipboard.writeText(lines.join('\n'));
    const btn = $('#copySelectedBtn');
    if (btn) {
      const original = btn.textContent;
      btn.textContent = `Скопировано (${lines.length})`;
      setTimeout(() => {
        btn.textContent = original;
      }, 1200);
    }
  } catch {
    alertMessage('Не удалось скопировать в буфер обмена.');
  }
});

$('#deleteRiskyBtn')?.addEventListener('click', () => {
  if (state.running) return;
  const riskyCount = state.rows.filter(isRiskyRow).length;
  if (!riskyCount) return;
  state.rows = state.rows.filter((r) => !isRiskyRow(r));
  const remainingRaw = new Set(state.rows.map((r) => r.raw));
  for (const raw of [...state.selected]) {
    if (!remainingRaw.has(raw)) state.selected.delete(raw);
  }
  state.rows.forEach((r, idx) => {
    r.index = idx;
  });
  state.expanded.clear();
  state.lastCheckedRaw = null;
  saveRows();
  render();
});

$('#deleteAllBtn')?.addEventListener('click', () => {
  if (state.running || !state.rows.length) return;
  if (!confirm(`Удалить все ${state.rows.length} прокси? Это нельзя отменить`)) return;
  state.rows = [];
  state.selected.clear();
  state.expanded.clear();
  state.lastCheckedRaw = null;
  state.total = 0;
  state.done = 0;
  saveRows();
  render();
});

$('#clearCacheBtn')?.addEventListener('click', async () => {
  try {
    const res = await fetch('/api/cache/clear', { method: 'POST' });
    if (!res.ok) throw new Error('Не удалось очистить кэш');
    alertMessage('Кэш очищен.');
  } catch (err) {
    alertMessage(err.message || 'Ошибка при очистке кэша.');
  }
});

$('#selectAll')?.addEventListener('change', (e) => {
  const checked = e.target.checked;
  const vis = visibleRows();
  for (const r of vis) {
    if (checked) state.selected.add(r.raw);
    else state.selected.delete(r.raw);
  }
  render();
});

tbody.addEventListener('click', (e) => {
  const toggleRiskyBtn = e.target.closest('[data-toggle-risky]');
  if (!toggleRiskyBtn) return;
  e.stopPropagation();
  const idx = Number(toggleRiskyBtn.dataset.toggleRisky);
  const row = state.rows[idx];
  if (!row) return;
  row.manualRisky = !row.manualRisky;
  fetch('/api/risky/mark', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ raw: row.raw, risky: row.manualRisky }),
  }).catch(() => {});
  saveRows();
  render();
});

tbody.addEventListener('click', (e) => {
  const cb = e.target.closest('.row-check');
  if (!cb) return;
  e.preventDefault();
  const idx = Number(cb.dataset.i);
  const row = state.rows[idx];
  if (!row) return;
  const checked = !cb.checked;

  if (e.shiftKey && state.lastCheckedRaw) {
    const vis = visibleRows();
    const a = vis.findIndex((r) => r.raw === state.lastCheckedRaw);
    const b = vis.findIndex((r) => r.raw === row.raw);
    if (a !== -1 && b !== -1) {
      const [start, end] = a < b ? [a, b] : [b, a];
      for (let i = start; i <= end; i++) {
        if (checked) state.selected.add(vis[i].raw);
        else state.selected.delete(vis[i].raw);
      }
      state.lastCheckedRaw = row.raw;
      render();
      return;
    }
  }

  if (checked) state.selected.add(row.raw);
  else state.selected.delete(row.raw);
  cb.checked = checked;
  state.lastCheckedRaw = row.raw;
  updateSelectionUI();
});

init();
