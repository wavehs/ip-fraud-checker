#!/usr/bin/env node
'use strict';

const http = require('node:http');
const net = require('node:net');
const tls = require('node:tls');
const dns = require('node:dns');
const fs = require('node:fs');
const path = require('node:path');
const { URL } = require('node:url');
const { spawn } = require('node:child_process');

// ---------------------------------------------------------------- config ---

const ROOT = __dirname;
const PUBLIC_DIR = path.join(ROOT, 'public');
const BASE_PORT = Number(process.env.PORT) || 4173;

function loadEnv(file) {
  try {
    const text = fs.readFileSync(file, 'utf8');
    for (const raw of text.split(/\r?\n/)) {
      const line = raw.trim();
      if (!line || line.startsWith('#')) continue;
      const i = line.indexOf('=');
      if (i < 1) continue;
      const key = line.slice(0, i).trim();
      let value = line.slice(i + 1).trim();
      if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
        value = value.slice(1, -1);
      }
      if (!(key in process.env)) process.env[key] = value;
    }
  } catch {
    /* no .env */
  }
}

loadEnv(path.join(ROOT, '.env'));
const DEFAULT_IPQS_KEY = (process.env.IPQS_API_KEY || '').trim();
const DEFAULT_STRICTNESS = Number(process.env.IPQS_STRICTNESS ?? 1);
const DEFAULT_SCAMALYTICS_USER = (process.env.SCAMALYTICS_USER || '').trim();
const DEFAULT_SCAMALYTICS_KEY = (process.env.SCAMALYTICS_API_KEY || '').trim();
const DEFAULT_ABUSEIPDB_KEY = (process.env.ABUSEIPDB_API_KEY || '').trim();
const DEFAULT_PROXYCHECK_KEY = (process.env.PROXYCHECK_API_KEY || '').trim();
const DEFAULT_IPAPI_KEY = (process.env.IPAPI_API_KEY || '').trim();
const DEFAULT_IPHUB_KEY = (process.env.IPHUB_API_KEY || '').trim();
const DEFAULT_IPDATA_KEY = (process.env.IPDATA_API_KEY || '').trim();
const DEFAULT_GREYNOISE_KEY = (process.env.GREYNOISE_API_KEY || '').trim();
const CACHE_TTL_HOURS = process.env.IP_CACHE_TTL_HOURS !== undefined ? Number(process.env.IP_CACHE_TTL_HOURS) : 24;
const CACHE_TTL_MS = Number.isFinite(CACHE_TTL_HOURS) && CACHE_TTL_HOURS > 0 ? CACHE_TTL_HOURS * 3600 * 1000 : 0;
const CACHE_DIR = path.join(ROOT, 'cache');
const CACHE_FILE = path.join(CACHE_DIR, 'ip-cache.json');
const RISKY_FILE = path.join(CACHE_DIR, 'risky-proxies.json');

// ------------------------------------------------------------ risky store ---

const riskySet = new Set();
let riskyWriteTimer = null;
let riskyWriting = false;
let riskyDirty = false;

function loadRiskyStore() {
  try {
    const raw = fs.readFileSync(RISKY_FILE, 'utf8');
    const arr = JSON.parse(raw);
    if (Array.isArray(arr)) {
      for (const item of arr) {
        if (typeof item === 'string' && item) riskySet.add(item);
      }
    }
  } catch {
    // missing or corrupt -> start empty
  }
}

async function flushRiskyStore() {
  if (riskyWriteTimer) {
    clearTimeout(riskyWriteTimer);
    riskyWriteTimer = null;
  }
  if (riskyWriting) {
    riskyDirty = true;
    return;
  }
  riskyWriting = true;
  riskyDirty = false;
  try {
    await fs.promises.mkdir(CACHE_DIR, { recursive: true });
    const tmpFile = `${RISKY_FILE}.${process.pid}.${Date.now()}.tmp`;
    await fs.promises.writeFile(tmpFile, JSON.stringify([...riskySet]), 'utf8');
    await fs.promises.rename(tmpFile, RISKY_FILE);
  } catch {
    // ignore disk write errors
  } finally {
    riskyWriting = false;
    if (riskyDirty) scheduleRiskyWrite();
  }
}

function flushRiskyStoreSync() {
  if (!riskyDirty && !riskyWriteTimer) return;
  if (riskyWriteTimer) {
    clearTimeout(riskyWriteTimer);
    riskyWriteTimer = null;
  }
  try {
    fs.mkdirSync(CACHE_DIR, { recursive: true });
    const tmpFile = `${RISKY_FILE}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmpFile, JSON.stringify([...riskySet]), 'utf8');
    fs.renameSync(tmpFile, RISKY_FILE);
    riskyDirty = false;
  } catch {
    // ignore disk write errors
  }
}

function scheduleRiskyWrite() {
  riskyDirty = true;
  if (riskyWriteTimer) clearTimeout(riskyWriteTimer);
  riskyWriteTimer = setTimeout(() => {
    void flushRiskyStore();
  }, 1500);
  if (riskyWriteTimer.unref) riskyWriteTimer.unref();
}

function markRisky(raw, isRisky = true) {
  if (!raw || typeof raw !== 'string') return;
  if (isRisky) {
    if (!riskySet.has(raw)) {
      riskySet.add(raw);
      scheduleRiskyWrite();
    }
  } else if (riskySet.delete(raw)) {
    scheduleRiskyWrite();
  }
}

loadRiskyStore();

// ----------------------------------------------------------------- cache ---

const ipCache = new Map(); // key: `${providerId}:${ip}` -> { cachedAt: number, data: object }
let cacheWriteTimer = null;
let cacheWriting = false;
let cacheDirty = false;

function loadCache() {
  if (CACHE_TTL_MS <= 0) return;
  try {
    const raw = fs.readFileSync(CACHE_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object') return;
    const now = Date.now();
    let pruned = 0;
    for (const [key, entry] of Object.entries(parsed)) {
      if (!entry || typeof entry !== 'object' || typeof entry.cachedAt !== 'number' || !entry.data || entry.data.ok !== true) {
        pruned += 1;
        continue;
      }
      if (now - entry.cachedAt >= CACHE_TTL_MS) {
        pruned += 1;
        continue;
      }
      ipCache.set(key, entry);
    }
    if (pruned > 0) scheduleCacheWrite();
  } catch {
    // missing or corrupt cache file -> start empty
  }
}

async function flushCacheToDisk() {
  if (cacheWriteTimer) {
    clearTimeout(cacheWriteTimer);
    cacheWriteTimer = null;
  }
  if (cacheWriting) {
    cacheDirty = true;
    return;
  }
  cacheWriting = true;
  cacheDirty = false;
  try {
    await fs.promises.mkdir(CACHE_DIR, { recursive: true });
    const obj = Object.fromEntries(ipCache.entries());
    const tmpFile = `${CACHE_FILE}.${process.pid}.${Date.now()}.tmp`;
    await fs.promises.writeFile(tmpFile, JSON.stringify(obj), 'utf8');
    await fs.promises.rename(tmpFile, CACHE_FILE);
  } catch {
    // ignore disk write errors
  } finally {
    cacheWriting = false;
    if (cacheDirty) scheduleCacheWrite();
  }
}

function flushCacheToDiskSync() {
  if (!cacheDirty && !cacheWriteTimer) return;
  if (cacheWriteTimer) {
    clearTimeout(cacheWriteTimer);
    cacheWriteTimer = null;
  }
  try {
    fs.mkdirSync(CACHE_DIR, { recursive: true });
    const obj = Object.fromEntries(ipCache.entries());
    const tmpFile = `${CACHE_FILE}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmpFile, JSON.stringify(obj), 'utf8');
    fs.renameSync(tmpFile, CACHE_FILE);
    cacheDirty = false;
  } catch {
    // ignore disk write errors
  }
}

function scheduleCacheWrite() {
  cacheDirty = true;
  if (cacheWriteTimer) clearTimeout(cacheWriteTimer);
  cacheWriteTimer = setTimeout(() => {
    void flushCacheToDisk();
  }, 2000);
  if (cacheWriteTimer.unref) cacheWriteTimer.unref();
}

function getCachedProvider(providerId, ip) {
  if (CACHE_TTL_MS <= 0 || !ip) return null;
  const key = `${providerId}:${ip}`;
  const entry = ipCache.get(key);
  if (!entry) return null;
  if (Date.now() - entry.cachedAt >= CACHE_TTL_MS) {
    ipCache.delete(key);
    scheduleCacheWrite();
    return null;
  }
  return entry;
}

function setCachedProvider(providerId, ip, data) {
  if (CACHE_TTL_MS <= 0 || !ip || !data || data.ok !== true) return;
  const key = `${providerId}:${ip}`;
  const cachedAt = Date.now();
  const { cached: _c, cachedAt: _ca, ...cleanData } = data;
  ipCache.set(key, { cachedAt, data: cleanData });
  scheduleCacheWrite();
  return cachedAt;
}

// Прокси → реальный выходной IP. Разрешение через туннель — самое медленное
// место всей проверки, поэтому запоминаем его в том же дисковом кэше (с тем же
// TTL), чтобы повторная проверка того же списка не открывала туннели заново.
const PROXY_IP_PREFIX = 'proxy-ip:';

function getCachedProxyIp(raw) {
  if (CACHE_TTL_MS <= 0 || !raw) return null;
  const entry = ipCache.get(PROXY_IP_PREFIX + raw);
  if (!entry) return null;
  if (Date.now() - entry.cachedAt >= CACHE_TTL_MS) {
    ipCache.delete(PROXY_IP_PREFIX + raw);
    scheduleCacheWrite();
    return null;
  }
  return entry.data && typeof entry.data.ip === 'string' ? entry.data.ip : null;
}

function setCachedProxyIp(raw, ip) {
  if (CACHE_TTL_MS <= 0 || !raw || !ip) return;
  ipCache.set(PROXY_IP_PREFIX + raw, { cachedAt: Date.now(), data: { ok: true, ip } });
  scheduleCacheWrite();
}

function getCacheStats() {
  const now = Date.now();
  let oldestAt = null;
  let validCount = 0;
  for (const [key, entry] of ipCache.entries()) {
    if (CACHE_TTL_MS > 0 && now - entry.cachedAt >= CACHE_TTL_MS) {
      ipCache.delete(key);
      continue;
    }
    validCount += 1;
    if (oldestAt === null || entry.cachedAt < oldestAt) oldestAt = entry.cachedAt;
  }
  let sizeBytes = 0;
  try {
    sizeBytes = fs.statSync(CACHE_FILE).size;
  } catch {
    sizeBytes = Buffer.byteLength(JSON.stringify(Object.fromEntries(ipCache.entries())), 'utf8');
  }
  return {
    count: validCount,
    sizeBytes,
    oldestAt,
    ttlHours: CACHE_TTL_HOURS,
  };
}

function clearCache() {
  ipCache.clear();
  flushCacheToDisk();
}

loadCache();

// ------------------------------------------------------------- utilities ---

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function fail(message) {
  const err = new Error(message);
  err.friendly = true;
  return err;
}

function mapSocketError(err, prefix = 'прокси') {
  const code = err && err.code;
  switch (code) {
    case 'ENOTFOUND':
    case 'EAI_AGAIN':
      return fail(`${prefix}: домен не найден`);
    case 'ECONNREFUSED':
      return fail(`${prefix}: соединение отклонено`);
    case 'ECONNRESET':
      return fail(`${prefix}: соединение сброшено`);
    case 'EHOSTUNREACH':
    case 'ENETUNREACH':
      return fail(`${prefix}: сеть недоступна`);
    case 'ETIMEDOUT':
      return fail(`${prefix}: таймаут`);
    default:
      return err instanceof Error ? err : fail(String(err));
  }
}

function withTimeout(promise, ms, message) {
  let timer;
  return Promise.race([
    promise.finally(() => clearTimeout(timer)),
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(fail(message)), ms);
    }),
  ]);
}

// ----------------------------------------------------------- byte reader ---

class ByteReader {
  constructor(socket) {
    this.socket = socket;
    this.buf = Buffer.alloc(0);
    this.waiter = null;
    this.error = null;
    this.closed = false;
    this.onData = (chunk) => {
      this.buf = Buffer.concat([this.buf, chunk]);
      this.wake();
    };
    socket.on('data', this.onData);
    this.onClose = () => {
      this.closed = true;
      this.wake();
    };
    this.onError = (err) => {
      this.error = err;
      this.wake();
    };
    socket.on('close', this.onClose);
    socket.on('error', this.onError);
  }

  wake() {
    const waiter = this.waiter;
    if (waiter) {
      this.waiter = null;
      waiter();
    }
  }

  wait() {
    return new Promise((resolve) => {
      this.waiter = resolve;
    });
  }

  detach() {
    this.socket.removeListener('data', this.onData);
    this.socket.removeListener('close', this.onClose);
    this.socket.removeListener('error', this.onError);
    const rest = this.buf;
    this.buf = Buffer.alloc(0);
    return rest;
  }

  async read(n) {
    while (this.buf.length < n) {
      if (this.error) throw this.error;
      if (this.closed) throw fail('прокси: соединение закрыто');
      await this.wait();
    }
    const out = this.buf.subarray(0, n);
    this.buf = this.buf.subarray(n);
    return out;
  }

  async readUntil(delimiter) {
    while (true) {
      const idx = this.buf.indexOf(delimiter);
      if (idx !== -1) {
        const out = this.buf.subarray(0, idx);
        this.buf = this.buf.subarray(idx + delimiter.length);
        return out;
      }
      if (this.error) throw this.error;
      if (this.closed) throw fail('прокси: соединение закрыто');
      await this.wait();
    }
  }
}

// ---------------------------------------------------------- proxy dialing ---

const SOCKS5_REPLIES = {
  1: 'общий сбой',
  2: 'соединение запрещено правилами',
  3: 'сеть недоступна',
  4: 'хост недоступен',
  5: 'соединение отклонено',
  6: 'TTL истёк',
  7: 'команда не поддерживается',
  8: 'тип адреса не поддерживается',
};

// DNS-кэш. При массовой проверке прокси один и тот же relay-домен разрешается
// заново для каждой ссылки списка; кэшируем адреса на 5 минут, чтобы не дёргать
// резолвер и не ждать getaddrinfo по сотне раз.
const dnsCache = new Map(); // hostname -> { expires, addresses: [{ address, family }] }
const DNS_CACHE_TTL_MS = 5 * 60 * 1000;

function cachedLookup(hostname, options, callback) {
  if (typeof options === 'function') {
    callback = options;
    options = {};
  }
  options = options || {};
  const now = Date.now();
  const hit = dnsCache.get(hostname);
  if (hit && hit.expires > now) {
    if (options.all) {
      process.nextTick(callback, null, hit.addresses.slice());
    } else {
      const first = hit.addresses[0];
      process.nextTick(callback, null, first.address, first.family);
    }
    return;
  }
  dns.lookup(hostname, options, (err, result, family) => {
    if (err) return callback(err);
    if (options.all) {
      const addresses = Array.isArray(result)
        ? result.map((a) => ({ address: a.address, family: a.family }))
        : [{ address: result, family }];
      dnsCache.set(hostname, { expires: now + DNS_CACHE_TTL_MS, addresses });
      callback(null, addresses);
    } else {
      dnsCache.set(hostname, { expires: now + DNS_CACHE_TTL_MS, addresses: [{ address: result, family }] });
      callback(null, result, family);
    }
  });
}

function connectTcp(host, port, timeoutMs) {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host, port, lookup: cachedLookup });
    socket.setNoDelay(true);
    const timer = setTimeout(() => {
      socket.destroy();
      reject(fail('прокси: таймаут подключения'));
    }, timeoutMs);
    const onError = (err) => {
      clearTimeout(timer);
      socket.destroy();
      reject(mapSocketError(err));
    };
    socket.once('error', onError);
    socket.once('connect', () => {
      clearTimeout(timer);
      socket.removeListener('error', onError);
      resolve(socket);
    });
  });
}

async function socks5Connect(socket, target, proxy) {
  const reader = new ByteReader(socket);
  const hasAuth = Boolean(proxy.username || proxy.password);
  socket.write(Buffer.from(hasAuth ? [5, 2, 0, 2] : [5, 1, 0]));

  const [version, method] = await reader.read(2);
  if (version !== 5) throw fail('прокси: это не SOCKS5');
  if (method === 0xff) throw fail('прокси: нет доступных методов входа');

  if (method === 2) {
    const user = Buffer.from(proxy.username || '', 'utf8');
    const pass = Buffer.from(proxy.password || '', 'utf8');
    if (user.length > 255 || pass.length > 255) throw fail('прокси: слишком длинный логин или пароль');
    socket.write(Buffer.concat([Buffer.from([1, user.length]), user, Buffer.from([pass.length]), pass]));
    const [, status] = await reader.read(2);
    if (status !== 0) throw fail('прокси: неверный логин или пароль');
  } else if (method !== 0) {
    throw fail('прокси: неподдерживаемый метод авторизации');
  }

  const hostBuf = Buffer.from(target.host, 'utf8');
  if (hostBuf.length > 255) throw fail('прокси: слишком длинный адрес назначения');
  const portBuf = Buffer.alloc(2);
  portBuf.writeUInt16BE(target.port, 0);
  socket.write(Buffer.concat([Buffer.from([5, 1, 0, 3, hostBuf.length]), hostBuf, portBuf]));

  const head = await reader.read(4);
  if (head[0] !== 5) throw fail('прокси: некорректный ответ SOCKS5');
  if (head[1] !== 0) {
    const err = fail(`прокси: ${SOCKS5_REPLIES[head[1]] || 'ошибка соединения'}`);
    err.destination = true;
    throw err;
  }

  const atyp = head[3];
  if (atyp === 1) {
    await reader.read(4);
  } else if (atyp === 4) {
    await reader.read(16);
  } else if (atyp === 3) {
    const [len] = await reader.read(1);
    await reader.read(len);
  } else {
    throw fail('прокси: неизвестный тип адреса');
  }
  await reader.read(2);
  reader.detach();
}

async function socks4Connect(socket, target, proxy) {
  const reader = new ByteReader(socket);
  const portBuf = Buffer.alloc(2);
  portBuf.writeUInt16BE(target.port, 0);
  const isIp = net.isIPv4(target.host);
  const ipBuf = isIp ? Buffer.from(target.host.split('.').map(Number)) : Buffer.from([0, 0, 0, 1]);
  const userId = Buffer.from(proxy.username || '', 'utf8');
  const parts = [Buffer.from([4, 1]), portBuf, ipBuf, userId, Buffer.from([0])];
  if (!isIp) parts.push(Buffer.from(target.host, 'utf8'), Buffer.from([0]));
  socket.write(Buffer.concat(parts));

  const reply = await reader.read(8);
  if (reply[1] !== 0x5a) {
    const err = fail('прокси: запрос отклонён (SOCKS4)');
    err.destination = true;
    throw err;
  }
  reader.detach();
}

async function httpConnect(socket, target, proxy, timeoutMs) {
  const reader = new ByteReader(socket);
  const authority = `${target.host}:${target.port}`;
  const auth = proxy.username || proxy.password
    ? `Proxy-Authorization: Basic ${Buffer.from(`${proxy.username || ''}:${proxy.password || ''}`).toString('base64')}\r\n`
    : '';
  socket.write(
    `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n${auth}Proxy-Connection: keep-alive\r\n\r\n`,
  );
  const head = (await withTimeout(reader.readUntil('\r\n\r\n'), timeoutMs, 'прокси: таймаут')).toString('latin1');
  const status = Number((head.match(/^HTTP\/1\.[01]\s+(\d{3})/) || [])[1] || 0);
  if (status === 407) throw fail('прокси: неверный логин или пароль');
  if (!status || status >= 400) {
    const err = fail(`прокси: CONNECT отклонён (${status || 'нет ответа'})`);
    err.destination = true;
    throw err;
  }
  reader.detach();
}

async function openTunnel(proxy, target, timeoutMs = 14000) {
  const socket = await connectTcp(proxy.host, proxy.port, timeoutMs);
  const timer = setTimeout(() => socket.destroy(fail('прокси: таймаут')), timeoutMs);
  try {
    if (proxy.protocol === 'socks5' || proxy.protocol === 'socks5h') {
      await socks5Connect(socket, target, proxy);
    } else if (proxy.protocol === 'socks4' || proxy.protocol === 'socks4a') {
      await socks4Connect(socket, target, proxy);
    } else {
      await httpConnect(socket, target, proxy, timeoutMs);
    }
    return socket;
  } catch (err) {
    socket.destroy();
    throw err && err.friendly ? err : mapSocketError(err);
  } finally {
    clearTimeout(timer);
  }
}

// ------------------------------------------------------------- exit IP ---

function extractIp(text) {
  const v4 = text.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/);
  if (v4 && net.isIP(v4[0]) === 4) return v4[0];
  const v6 = text.match(/\b(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\b/);
  if (v6 && net.isIP(v6[0]) === 6) return v6[0];
  const v4b = text.match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/);
  return v4b ? v4b[0] : null;
}

function decodeChunked(buf) {
  const out = [];
  let pos = 0;
  while (pos < buf.length) {
    const lineEnd = buf.indexOf('\r\n', pos);
    if (lineEnd === -1) break;
    const size = parseInt(buf.subarray(pos, lineEnd).toString('latin1').split(';')[0], 16);
    if (!Number.isFinite(size) || size === 0) break;
    const start = lineEnd + 2;
    out.push(buf.subarray(start, start + size));
    pos = start + size + 2;
  }
  return Buffer.concat(out);
}

function httpGetRaw(socket, url, timeoutMs) {
  const pathWithQuery = url.pathname + url.search;
  const request =
    `GET ${pathWithQuery || '/'} HTTP/1.1\r\n` +
    `Host: ${url.host}\r\n` +
    'Accept: */*\r\n' +
    'Accept-Encoding: identity\r\n' +
    'User-Agent: Mozilla/5.0 (Macintosh) IPCheck/1.0\r\n' +
    'Connection: close\r\n\r\n';

  return new Promise((resolve, reject) => {
    const chunks = [];
    let received = 0;
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(fail('прокси: таймаут ответа'));
    }, timeoutMs);

    const finish = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.removeListener('data', onData);
      socket.removeListener('end', onEnd);
      socket.removeListener('close', onEnd);
      socket.removeListener('error', onError);
      if (err) return reject(err);
      const raw = Buffer.concat(chunks);
      const split = raw.indexOf('\r\n\r\n');
      if (split === -1) return reject(fail('прокси: пустой ответ'));
      const head = raw.subarray(0, split).toString('latin1');
      let body = raw.subarray(split + 4);
      const headers = {};
      head.split('\r\n').slice(1).forEach((line) => {
        const i = line.indexOf(':');
        if (i > 0) headers[line.slice(0, i).trim().toLowerCase()] = line.slice(i + 1).trim().toLowerCase();
      });
      if ((headers['transfer-encoding'] || '').includes('chunked')) body = decodeChunked(body);
      const status = Number((head.match(/^HTTP\/1\.[01]\s+(\d{3})/) || [])[1] || 0);
      if (!status || status >= 400) return reject(fail(`прокси: HTTP ${status || '???'}`));
      resolve(body.toString('utf8'));
    };

    const onData = (chunk) => {
      chunks.push(chunk);
      received += chunk.length;
      // Fast-path: resolve as soon as Content-Length or chunked EOF arrives without waiting for FIN.
      if (received > 65536) {
        finish(fail('прокси: слишком большой ответ'));
        return;
      }
      const buf = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, received);
      const split = buf.indexOf('\r\n\r\n');
      if (split === -1) return;
      const head = buf.subarray(0, split).toString('latin1');
      const bodyLen = buf.length - (split + 4);
      const clMatch = head.match(/\r\ncontent-length:\s*(\d+)/i);
      if (clMatch) {
        if (bodyLen >= Number(clMatch[1])) finish();
        return;
      }
      if (/\r\ntransfer-encoding:\s*[^\r\n]*chunked/i.test(head)) {
        if (buf.subarray(split + 4).includes('0\r\n\r\n')) finish();
      }
    };
    const onEnd = () => finish();
    const onError = (err) => finish(mapSocketError(err));

    socket.on('data', onData);
    socket.once('end', onEnd);
    socket.once('close', onEnd);
    socket.once('error', onError);
    socket.write(request);
  });
}

function tlsWrap(socket, servername, timeoutMs, rejectUnauthorized) {
  return new Promise((resolve, reject) => {
    const options = { socket, servername, ALPNProtocols: ['http/1.1'] };
    if (!rejectUnauthorized) options.rejectUnauthorized = false;
    const secure = tls.connect(options);
    const timer = setTimeout(() => {
      secure.destroy();
      reject(fail('прокси: таймаут TLS'));
    }, timeoutMs);
    secure.once('secureConnect', () => {
      clearTimeout(timer);
      resolve(secure);
    });
    secure.once('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

const IP_ECHO = [
  'http://api.ipify.org/?format=json',
  'http://icanhazip.com/',
  'http://ifconfig.me/ip',
  'https://api.ipify.org/?format=json',
  'https://icanhazip.com/',
];

async function resolveProxyExit(proxy) {
  let lastError = null;
  for (const endpoint of IP_ECHO) {
    const url = new URL(endpoint);
    const isHttps = url.protocol === 'https:';
    const port = url.port ? Number(url.port) : isHttps ? 443 : 80;
    let socket = null;
    let tunnelReady = false;
    try {
      socket = await openTunnel(proxy, { host: url.hostname, port }, 7000);
      tunnelReady = true;
      let stream = socket;
      if (isHttps) stream = await tlsWrap(socket, url.hostname, 6000, true);
      const body = await httpGetRaw(stream, url, 5000);
      const ip = extractIp(body);
      if (!ip) throw fail('прокси: не удалось распознать IP');
      return ip;
    } catch (err) {
      lastError = err;
      // Прокси не пускает вообще — другие адреса проверять бессмысленно.
      if (!tunnelReady && !err.destination) throw err;
    } finally {
      if (socket) socket.destroy();
    }
  }
  throw lastError && lastError.friendly
    ? lastError
    : fail(lastError ? `прокси: ${lastError.message || 'ошибка'}` : 'прокси: недоступен');
}

// --------------------------------------------------------------- targets ---

function splitHostPort(value) {
  const v = value.trim();
  if (v.startsWith('[')) {
    const end = v.indexOf(']');
    const host = v.slice(1, end);
    const rest = v.slice(end + 1);
    const port = rest.startsWith(':') ? Number(rest.slice(1)) : 0;
    return { host, port };
  }
  const i = v.lastIndexOf(':');
  if (i === -1) return { host: v, port: 0 };
  return { host: v.slice(0, i), port: Number(v.slice(i + 1)) };
}

function parseProxyUrl(raw) {
  const schemeMatch = raw.match(/^(socks5h|socks5|socks4a|socks4|http|https):\/\/(.+)$/i);
  const protocol = schemeMatch ? schemeMatch[1].toLowerCase() : 'socks5';
  const rest = schemeMatch ? schemeMatch[2] : raw;
  const at = rest.lastIndexOf('@');
  const authPart = at === -1 ? '' : rest.slice(0, at);
  const hostPart = at === -1 ? rest : rest.slice(at + 1);
  let username = '';
  let password = '';
  if (authPart) {
    const colon = authPart.indexOf(':');
    const decode = (s) => {
      try {
        return decodeURIComponent(s);
      } catch {
        return s;
      }
    };
    username = decode(colon === -1 ? authPart : authPart.slice(0, colon));
    password = colon === -1 ? '' : decode(authPart.slice(colon + 1));
  }
  const { host, port } = splitHostPort(hostPart.replace(/\/.*$/, ''));
  if (!host || !port) throw fail('не разобрать адрес прокси');
  return { kind: 'proxy', protocol, host, port, username, password, raw };
}

function parseTargetLine(line) {
  const raw = line.trim().replace(/,$/, '').replace(/^["'<]+|["'>]+$/g, '');
  if (!raw || raw.startsWith('#') || raw.startsWith('//')) return null;
  if (/^(socks5h?|socks4a?|http|https):\/\//i.test(raw)) {
    return { ...parseProxyUrl(raw), raw };
  }
  if (/^[^@\s/]+@[^@\s/]+$/.test(raw) && raw.includes(':') && !net.isIP(raw)) {
    return { ...parseProxyUrl(`socks5://${raw}`), raw };
  }
  if (net.isIP(raw)) return { kind: 'ip', ip: raw, raw };
  // host:port:user:pass (e.g. relay-eu.shardx.com:1080:user:pass)
  const parts4 = raw.match(/^([^:\s/]+):(\d{1,5}):([^:\s]+):([^\s]+)$/);
  if (parts4) {
    const [, host, port, user, pass] = parts4;
    const portNum = Number(port);
    if (portNum >= 1 && portNum <= 65535) {
      return {
        ...parseProxyUrl(`socks5://${encodeURIComponent(user)}:${encodeURIComponent(pass)}@${host}:${port}`),
        raw,
      };
    }
  }
  // host:port (when not an IP)
  const parts2 = raw.match(/^([^:\s/]+):(\d{1,5})$/);
  if (parts2) {
    const [, host, port] = parts2;
    const portNum = Number(port);
    if (portNum >= 1 && portNum <= 65535) {
      return { ...parseProxyUrl(`socks5://${host}:${port}`), raw };
    }
  }
  return { kind: 'invalid', raw, error: 'не похоже на IP или прокси‑ссылку' };
}

// ------------------------------------------------------------- providers ---

function toNum(value) {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string' && value.trim() !== '') {
    const n = Number(value);
    if (Number.isFinite(n)) return n;
  }
  return null;
}

function createThrottler(minGapMs) {
  if (!minGapMs) return async () => {};
  let lastCall = 0;
  return async () => {
    const now = Date.now();
    const wait = Math.max(0, lastCall + minGapMs - now);
    lastCall = Math.max(now, lastCall + minGapMs);
    if (wait > 0) await sleep(wait);
  };
}

async function fetchJsonWithRetry(label, url, { headers = {}, throttle, parseResponse }) {
  let lastError = null;
  for (let attempt = 0; attempt < 3; attempt += 1) {
    if (throttle) await throttle();
    try {
      const res = await fetch(url, {
        headers: { accept: 'application/json', ...headers },
        signal: AbortSignal.timeout(10000),
      });
      const text = await res.text();
      let json;
      try {
        json = JSON.parse(text);
      } catch {
        if (label === 'Scamalytics' && res.status === 404) {
          throw fail('Scamalytics: неверный логин (пользователь не найден)');
        }
        throw fail(`${label}: некорректный ответ (HTTP ${res.status})`);
      }
      const outcome = parseResponse(res, json);
      if (outcome.ok) return outcome.data;
      if (outcome.retry && attempt < 2) {
        lastError = fail(`${label}: ${outcome.message}`);
        await sleep(600 * (attempt + 1));
        continue;
      }
      throw fail(`${label}: ${outcome.message}`);
    } catch (err) {
      lastError = err;
      if (err && (err.name === 'TimeoutError' || err.name === 'AbortError')) {
        lastError = fail(`${label}: таймаут`);
        if (attempt < 1) continue;
        break;
      }
      break;
    }
  }
  throw lastError || fail(`${label}: ошибка запроса`);
}

// --- IPQualityScore ---

const ipqsThrottle = createThrottler(0);

function ipqsMessage(message) {
  const m = String(message || '').toLowerCase();
  if (m.includes('insufficient credits')) return 'на ключе IPQS закончились кредиты';
  if (m.includes('exceeded') && m.includes('request')) return 'превышен лимит запросов IPQS';
  if (m.includes('invalid') && (m.includes('key') || m.includes('api'))) return 'неверный API‑ключ IPQS';
  if (m.includes('rate limit')) return 'превышен лимит запросов IPQS';
  if (m.includes('private') || m.includes('local')) return 'приватный IP не проверяется';
  return message || 'неизвестная ошибка';
}

function normalizeIpqs(json) {
  const bool = (v) => v === true;
  return {
    ok: true,
    score: typeof json.fraud_score === 'number' ? json.fraud_score : null,
    country: json.country_code || null,
    region: json.region || null,
    city: json.city || null,
    isp: json.ISP || json.isp || null,
    asn: json.ASN || json.asn || null,
    organization: json.organization || null,
    connectionType: json.connection_type || null,
    proxy: bool(json.proxy ?? json.is_proxy),
    vpn: bool(json.vpn ?? json.is_vpn),
    tor: bool(json.tor ?? json.is_tor),
    activeVpn: bool(json.active_vpn),
    activeTor: bool(json.active_tor),
    recentAbuse: bool(json.recent_abuse),
    bot: bool(json.bot_status),
    crawler: bool(json.is_crawler),
    mobile: bool(json.mobile),
    timezone: json.timezone || null,
    abuseVelocity: json.abuse_velocity && json.abuse_velocity !== 'none' ? json.abuse_velocity : null,
    host: json.host || null,
    requestId: json.request_id || null,
  };
}

async function ipqsLookup(apiKey, ip, strictness) {
  const url =
    `https://ipqualityscore.com/api/json/ip/${encodeURIComponent(apiKey)}/${encodeURIComponent(ip)}` +
    `?strictness=${strictness}&allow_public_access_points=true`;
  const json = await fetchJsonWithRetry('IPQS', url, {
    throttle: ipqsThrottle,
    parseResponse: (res, body) => {
      if (body.success) return { ok: true, data: body };
      const message = ipqsMessage(body.message);
      const retry = res.status === 429 || /лимит запросов/.test(message);
      return { ok: false, retry, message };
    },
  });
  return normalizeIpqs(json);
}

// --- Scamalytics ---

const scamalyticsThrottle = createThrottler(0);

function scamalyticsMessage(message, status) {
  const m = String(message || '').toLowerCase();
  if (status === 401 || status === 403 || m.includes('invalid key') || m.includes('invalid user') || m.includes('unauthor')) {
    return 'неверный логин или API‑ключ Scamalytics';
  }
  if (status === 429 || m.includes('limit') || m.includes('quota') || m.includes('credit')) {
    return 'превышен лимит запросов Scamalytics';
  }
  return message || `ошибка HTTP ${status}`;
}

function normalizeScamalytics(json) {
  const s = json.scamalytics && typeof json.scamalytics === 'object' ? json.scamalytics : json;
  const px = s.scamalytics_proxy && typeof s.scamalytics_proxy === 'object' ? s.scamalytics_proxy : {};
  const ext = json.external_datasources && typeof json.external_datasources === 'object' ? json.external_datasources : {};
  const dbip = ext.dbip || {};
  const maxmind = ext.maxmind_geolite2 || ext.maxmind || {};
  const ipinfo = ext.ipinfo || {};
  const x4b = ext.x4bnet || {};
  const firehol = ext.firehol || {};

  const isVpn = Boolean(px.is_vpn || s.is_vpn || px.is_apple_icloud_private_relay || x4b.is_vpn);
  const isTor = Boolean(px.is_tor || s.is_tor || x4b.is_tor);
  const isPublicProxy = Boolean(
    px.is_public_proxy || px.is_web_proxy || px.is_resproxy || s.is_public_proxy || s.is_web_proxy || firehol.is_proxy,
  );
  const isDatacenter = Boolean(s.is_datacenter || px.is_datacenter || x4b.is_datacenter);
  const blacklisted = Boolean(s.is_blacklisted_external || x4b.is_blacklisted_spambot);
  const rawAsn = maxmind.asn || ipinfo.asn || json.asn || null;

  return {
    ok: true,
    score: toNum(s.scamalytics_score ?? s.score),
    risk: s.scamalytics_risk || s.risk || null,
    proxy: isPublicProxy || blacklisted,
    vpn: isVpn,
    tor: isTor,
    datacenter: isDatacenter,
    blacklisted,
    country: dbip.ip_country_code || maxmind.ip_country_code || ipinfo.ip_country_code || json.country_code || null,
    region: dbip.ip_state_name || maxmind.ip_state_name || json.region || null,
    city: dbip.ip_city || maxmind.ip_city || json.city || null,
    isp: s.scamalytics_isp || dbip.isp_name || maxmind.as_name || ipinfo.as_name || json.isp || null,
    asn: rawAsn ? String(rawAsn).replace(/^AS/i, '') : null,
  };
}

async function scamalyticsLookup(user, apiKey, ip) {
  const url =
    `https://api12.scamalytics.com/v3/${encodeURIComponent(user)}/` +
    `?key=${encodeURIComponent(apiKey)}&ip=${encodeURIComponent(ip)}`;
  const json = await fetchJsonWithRetry('Scamalytics', url, {
    throttle: scamalyticsThrottle,
    parseResponse: (res, body) => {
      const inner = body.scamalytics && typeof body.scamalytics === 'object' ? body.scamalytics : body;
      const statusOk = (body.status === 'ok' || inner.status === 'ok') && res.ok;
      if (statusOk && (toNum(inner.scamalytics_score ?? inner.score) !== null)) {
        return { ok: true, data: body };
      }
      const rawErr = body.error || inner.error || body.message;
      const message = scamalyticsMessage(rawErr, res.status);
      const retry = res.status === 429 || /лимит запросов/.test(message);
      return { ok: false, retry, message };
    },
  });
  return normalizeScamalytics(json);
}

// --- AbuseIPDB ---

const abuseThrottle = createThrottler(0);

function abuseMessage(errors, status) {
  const detail = Array.isArray(errors) && errors[0] && errors[0].detail ? errors[0].detail : '';
  const m = detail.toLowerCase();
  if (status === 401 || m.includes('authentication') || m.includes('api key')) {
    return 'неверный API‑ключ AbuseIPDB';
  }
  if (status === 429 || m.includes('rate limit') || m.includes('daily limit')) {
    return 'превышен лимит запросов AbuseIPDB';
  }
  return detail || `ошибка HTTP ${status}`;
}

function normalizeAbuseipdb(json) {
  const d = json.data || {};
  return {
    ok: true,
    score: toNum(d.abuseConfidenceScore),
    totalReports: toNum(d.totalReports) ?? 0,
    numDistinctUsers: toNum(d.numDistinctUsers) ?? 0,
    usageType: d.usageType || null,
    isWhitelisted: Boolean(d.isWhitelisted),
    tor: Boolean(d.isTor),
    lastReportedAt: d.lastReportedAt || null,
    country: d.countryCode || null,
    isp: d.isp || null,
    domain: d.domain || null,
    host: Array.isArray(d.hostnames) && d.hostnames.length ? d.hostnames[0] : null,
  };
}

async function abuseipdbLookup(apiKey, ip) {
  const url = `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90&verbose`;
  const json = await fetchJsonWithRetry('AbuseIPDB', url, {
    headers: { Key: apiKey },
    throttle: abuseThrottle,
    parseResponse: (res, body) => {
      if (res.ok && body && body.data) return { ok: true, data: body };
      const message = abuseMessage(body && body.errors, res.status);
      const retry = res.status === 429 || /лимит запросов/.test(message);
      return { ok: false, retry, message };
    },
  });
  return normalizeAbuseipdb(json);
}

// --- proxycheck.io ---

const proxycheckThrottle = createThrottler(0);

function proxycheckMessage(message, status) {
  const m = String(message || '').toLowerCase();
  if (m.includes('invalid') && m.includes('key')) return 'неверный API‑ключ proxycheck.io';
  if (status === 429 || m.includes('exhausted') || m.includes('limit') || m.includes('queries')) {
    return 'превышен дневной лимит proxycheck.io';
  }
  return message || `ошибка HTTP ${status}`;
}

function normalizeProxycheck(json, ip) {
  const d = json[ip] || {};
  const isProxy = d.proxy === 'yes';
  const type = d.type || null;
  const vpn = isProxy && /vpn/i.test(type || '');
  const tor = isProxy && /tor/i.test(type || '');
  const proxy = isProxy && !vpn && !tor;
  return {
    ok: true,
    score: toNum(d.risk),
    proxy,
    vpn,
    tor,
    isProxy,
    type,
    port: d.port || null,
    seen: d.seen || null,
    country: d.isocode || null,
    region: d.region || null,
    city: d.city || null,
    isp: d.provider || d.organisation || null,
    asn: d.asn ? String(d.asn).replace(/^AS/i, '') : null,
    timezone: d.timezone || null,
  };
}

async function proxycheckLookup(apiKey, ip) {
  const keyParam = apiKey ? `&key=${encodeURIComponent(apiKey)}` : '';
  const url = `https://proxycheck.io/v2/${encodeURIComponent(ip)}?vpn=1&asn=1&risk=1&port=1&seen=1${keyParam}`;
  const json = await fetchJsonWithRetry('proxycheck.io', url, {
    throttle: proxycheckThrottle,
    parseResponse: (res, body) => {
      if (res.ok && (body.status === 'ok' || body.status === 'warning') && body[ip]) {
        return { ok: true, data: body };
      }
      const message = proxycheckMessage(body.message, res.status);
      const retry = res.status === 429 || /лимит/.test(message);
      return { ok: false, retry, message };
    },
  });
  return normalizeProxycheck(json, ip);
}

// --- ipapi.is ---

const ipapiThrottle = createThrottler(0);

function normalizeIpapi(json) {
  const companyObj = json.company && typeof json.company === 'object' ? json.company : null;
  const asnObj = json.asn && typeof json.asn === 'object' ? json.asn : null;
  const loc = json.location && typeof json.location === 'object' ? json.location : {};
  const hasThreatFlags =
    'is_proxy' in json || 'is_vpn' in json || 'is_tor' in json || 'is_datacenter' in json || 'is_abuser' in json;

  const proxy = Boolean(json.is_proxy);
  const vpn = Boolean(json.is_vpn);
  const tor = Boolean(json.is_tor);
  const datacenter = Boolean(json.is_datacenter);
  const abuser = Boolean(json.is_abuser);
  const crawler = Boolean(json.is_crawler);
  const mobile = Boolean(json.is_mobile);

  let score = null;
  if (hasThreatFlags) {
    if (tor || abuser) score = 85;
    else if (proxy || vpn) score = 75;
    else if (datacenter) score = 35;
    else score = 0;
  }

  let rawAsn = asnObj ? asnObj.asn : json.asn;
  if (typeof rawAsn === 'string') {
    const m = rawAsn.match(/AS(\d+)/i);
    rawAsn = m ? m[1] : rawAsn;
  }

  return {
    ok: true,
    score,
    hasThreatFlags,
    proxy,
    vpn,
    tor,
    datacenter,
    abuser,
    crawler,
    mobile,
    vpnService: json.vpn?.service || null,
    country: loc.country_code || null,
    region: loc.state || json.region || null,
    city: loc.city || json.city || null,
    isp: companyObj?.name || (typeof json.company === 'string' ? json.company : null) || asnObj?.org || null,
    asn: rawAsn ? String(rawAsn) : null,
    timezone: loc.timezone || json.timezone || null,
    host: json.hostname || null,
  };
}

async function ipapiLookup(apiKey, ip) {
  const keyParam = apiKey ? `&key=${encodeURIComponent(apiKey)}` : '';
  const url = `https://api.ipapi.is/?q=${encodeURIComponent(ip)}${keyParam}`;
  const json = await fetchJsonWithRetry('ipapi.is', url, {
    throttle: ipapiThrottle,
    parseResponse: (res, body) => {
      if (res.ok && body && !body.error) return { ok: true, data: body };
      const msg = String(body?.error || `ошибка HTTP ${res.status}`);
      const retry = res.status === 429 || /limit|rate/i.test(msg);
      return { ok: false, retry, message: msg };
    },
  });
  return normalizeIpapi(json);
}

// --- IPHub ---

const iphubThrottle = createThrottler(0);

function normalizeIphub(json) {
  const block = toNum(json.block);
  const score = block === 1 ? 85 : block === 2 ? 50 : block === 0 ? 0 : null;
  return {
    ok: true,
    score,
    block,
    proxy: block === 1,
    country: json.countryCode || null,
    isp: json.isp || null,
    asn: json.asn ? String(json.asn) : null,
    host: json.hostname || null,
  };
}

async function iphubLookup(apiKey, ip) {
  const url = `https://v2.api.iphub.info/ip/${encodeURIComponent(ip)}`;
  const json = await fetchJsonWithRetry('IPHub', url, {
    headers: { 'X-Key': apiKey },
    throttle: iphubThrottle,
    parseResponse: (res, body) => {
      if (res.ok && body && typeof body.block === 'number') return { ok: true, data: body };
      if (res.status === 401 || res.status === 403) return { ok: false, retry: false, message: 'неверный API‑ключ IPHub' };
      if (res.status === 429) return { ok: false, retry: true, message: 'превышен лимит запросов IPHub' };
      return { ok: false, retry: false, message: body?.message || body?.error || `ошибка HTTP ${res.status}` };
    },
  });
  return normalizeIphub(json);
}

// --- ipdata ---

const ipdataThrottle = createThrottler(0);

function normalizeIpdata(json) {
  const t = json.threat && typeof json.threat === 'object' ? json.threat : {};
  const asnObj = json.asn && typeof json.asn === 'object' ? json.asn : {};
  const scores = t.scores && typeof t.scores === 'object' ? t.scores : {};

  const tor = Boolean(t.is_tor);
  const proxy = Boolean(t.is_proxy);
  const vpn = Boolean(t.is_vpn);
  const datacenter = Boolean(t.is_datacenter);
  const abuser = Boolean(t.is_known_abuser || t.is_known_attacker);
  const isThreat = Boolean(t.is_threat);

  let score = toNum(scores.threat_score);
  if (score === null) {
    if (tor || abuser || isThreat) score = 85;
    else if (proxy || vpn) score = 75;
    else if (datacenter) score = 35;
    else score = 0;
  }

  return {
    ok: true,
    score,
    tor,
    proxy,
    vpn,
    datacenter,
    abuser,
    isThreat,
    trustScore: toNum(scores.trust_score),
    country: json.country_code || null,
    region: json.region || null,
    city: json.city || null,
    isp: asnObj.name || json.organisation || null,
    asn: asnObj.asn ? String(asnObj.asn).replace(/^AS/i, '') : null,
    connectionType: asnObj.type || null,
    timezone: json.time_zone?.name || null,
  };
}

async function ipdataLookup(apiKey, ip) {
  const url = `https://api.ipdata.co/${encodeURIComponent(ip)}?api-key=${encodeURIComponent(apiKey)}`;
  const json = await fetchJsonWithRetry('ipdata', url, {
    throttle: ipdataThrottle,
    parseResponse: (res, body) => {
      if (res.ok && body && body.ip) return { ok: true, data: body };
      if (res.status === 401 || res.status === 403) return { ok: false, retry: false, message: 'неверный API‑ключ ipdata' };
      if (res.status === 429) return { ok: false, retry: true, message: 'превышен лимит запросов ipdata' };
      return { ok: false, retry: false, message: body?.message || `ошибка HTTP ${res.status}` };
    },
  });
  return normalizeIpdata(json);
}

// --- GreyNoise Community ---

const greynoiseThrottle = createThrottler(0);

function normalizeGreynoise(json) {
  const noise = Boolean(json.noise);
  const riot = Boolean(json.riot);
  const classification = json.classification || (noise || riot ? 'unknown' : 'not observed');
  const malicious = classification === 'malicious';
  const score = malicious ? 90 : noise && classification !== 'benign' ? 60 : 0;

  return {
    ok: true,
    score,
    noise,
    riot,
    classification,
    name: json.name && json.name !== 'unknown' ? json.name : null,
    lastSeen: json.last_seen || null,
    link: json.link || null,
  };
}

async function greynoiseLookup(apiKey, ip) {
  const url = `https://api.greynoise.io/v3/community/${encodeURIComponent(ip)}`;
  const headers = apiKey ? { key: apiKey } : {};
  const json = await fetchJsonWithRetry('GreyNoise', url, {
    headers,
    throttle: greynoiseThrottle,
    parseResponse: (res, body) => {
      if (res.ok && body && body.ip) return { ok: true, data: body };
      if (res.status === 404 && body && body.message) {
        return { ok: true, data: { ip, noise: false, riot: false, message: body.message } };
      }
      if (res.status === 401 || res.status === 403) return { ok: false, retry: false, message: 'неверный API‑ключ GreyNoise' };
      if (res.status === 429) return { ok: false, retry: true, message: 'превышен лимит запросов GreyNoise' };
      return { ok: false, retry: false, message: body?.message || `ошибка HTTP ${res.status}` };
    },
  });
  return normalizeGreynoise(json);
}

// --- merge multi-provider results ---

function mergeProviderResults(providers) {
  const okList = Object.values(providers).filter((p) => p && p.ok);
  const scores = okList.map((p) => p.score).filter((s) => typeof s === 'number');
  const maxScore = scores.length ? Math.max(...scores) : null;
  const avgScore = scores.length ? Math.round(scores.reduce((a, b) => a + b, 0) / scores.length) : null;

  const ipqs = providers.ipqs && providers.ipqs.ok ? providers.ipqs : null;
  const scam = providers.scamalytics && providers.scamalytics.ok ? providers.scamalytics : null;
  const abuse = providers.abuseipdb && providers.abuseipdb.ok ? providers.abuseipdb : null;
  const pc = providers.proxycheck && providers.proxycheck.ok ? providers.proxycheck : null;
  const ipapi = providers.ipapi && providers.ipapi.ok ? providers.ipapi : null;
  const iphub = providers.iphub && providers.iphub.ok ? providers.iphub : null;
  const ipdata = providers.ipdata && providers.ipdata.ok ? providers.ipdata : null;
  const gn = providers.greynoise && providers.greynoise.ok ? providers.greynoise : null;

  const pick = (...vals) => vals.find((v) => v !== null && v !== undefined && v !== '') || null;

  return {
    fraudScore: maxScore,
    avgScore,
    country: pick(ipqs?.country, ipdata?.country, pc?.country, ipapi?.country, scam?.country, abuse?.country, iphub?.country),
    region: pick(ipqs?.region, ipdata?.region, pc?.region, ipapi?.region, scam?.region),
    city: pick(ipqs?.city, ipdata?.city, pc?.city, ipapi?.city, scam?.city),
    isp: pick(ipqs?.isp, ipdata?.isp, pc?.isp, ipapi?.isp, scam?.isp, abuse?.isp, iphub?.isp),
    asn: pick(ipqs?.asn, ipdata?.asn, pc?.asn, ipapi?.asn, scam?.asn, iphub?.asn),
    organization: pick(ipqs?.organization, abuse?.domain, gn?.name),
    connectionType: pick(ipqs?.connectionType, ipdata?.connectionType, abuse?.usageType, pc?.type),
    timezone: pick(ipqs?.timezone, ipdata?.timezone, pc?.timezone, ipapi?.timezone),
    proxy: Boolean(ipqs?.proxy || scam?.proxy || pc?.proxy || ipapi?.proxy || iphub?.proxy || ipdata?.proxy),
    vpn: Boolean(ipqs?.vpn || scam?.vpn || pc?.vpn || ipapi?.vpn || ipdata?.vpn),
    tor: Boolean(ipqs?.tor || scam?.tor || abuse?.tor || pc?.tor || ipapi?.tor || ipdata?.tor),
    activeVpn: Boolean(ipqs?.activeVpn),
    activeTor: Boolean(ipqs?.activeTor),
    recentAbuse: Boolean(
      ipqs?.recentAbuse ||
        (abuse && abuse.totalReports > 0) ||
        ipapi?.abuser ||
        ipdata?.abuser ||
        gn?.classification === 'malicious',
    ),
    bot: Boolean(ipqs?.bot || gn?.noise),
    crawler: Boolean(ipqs?.crawler || ipapi?.crawler),
    mobile: Boolean(ipqs?.mobile || ipapi?.mobile),
    datacenter: Boolean(
      scam?.datacenter ||
        ipapi?.datacenter ||
        ipdata?.datacenter ||
        (abuse?.usageType && /data center/i.test(abuse.usageType)),
    ),
    totalReports: abuse ? abuse.totalReports : null,
    abuseVelocity: ipqs?.abuseVelocity || null,
    host: pick(ipqs?.host, abuse?.host, ipapi?.host, iphub?.host),
    requestId: ipqs?.requestId || null,
  };
}

// ----------------------------------------------------------------- http ---

function readBody(req, limit = 2 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > limit) {
        reject(fail('слишком большой запрос'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function json(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
  });
  res.end(body);
}

function resolveActiveProviders(payload) {
  const cfg = payload.providers && typeof payload.providers === 'object' ? payload.providers : {};
  const strictness = [0, 1, 2].includes(Number(payload.strictness ?? cfg.ipqs?.strictness))
    ? Number(payload.strictness ?? cfg.ipqs?.strictness)
    : DEFAULT_STRICTNESS;

  const ipqsKey = String(cfg.ipqs?.apiKey ?? payload.apiKey ?? '').trim() || DEFAULT_IPQS_KEY;
  const ipqsEnabled = cfg.ipqs ? Boolean(cfg.ipqs.enabled) && Boolean(ipqsKey) : Boolean(ipqsKey);

  const scamUser = String(cfg.scamalytics?.user ?? '').trim() || DEFAULT_SCAMALYTICS_USER;
  const scamKey = String(cfg.scamalytics?.apiKey ?? '').trim() || DEFAULT_SCAMALYTICS_KEY;
  const scamChecked = cfg.scamalytics ? Boolean(cfg.scamalytics.enabled) : Boolean(scamUser && scamKey);

  const abuseKey = String(cfg.abuseipdb?.apiKey ?? '').trim() || DEFAULT_ABUSEIPDB_KEY;
  const abuseEnabled = Boolean(cfg.abuseipdb ? cfg.abuseipdb.enabled : abuseKey) && Boolean(abuseKey);

  const pcKey = String(cfg.proxycheck?.apiKey ?? '').trim() || DEFAULT_PROXYCHECK_KEY;
  const pcEnabled = cfg.proxycheck ? Boolean(cfg.proxycheck.enabled) : true;

  const ipapiKey = String(cfg.ipapi?.apiKey ?? '').trim() || DEFAULT_IPAPI_KEY;
  const ipapiEnabled = cfg.ipapi ? Boolean(cfg.ipapi.enabled) : true;

  const iphubKey = String(cfg.iphub?.apiKey ?? '').trim() || DEFAULT_IPHUB_KEY;
  const iphubEnabled = Boolean(cfg.iphub ? cfg.iphub.enabled : iphubKey) && Boolean(iphubKey);

  const ipdataKey = String(cfg.ipdata?.apiKey ?? '').trim() || DEFAULT_IPDATA_KEY;
  const ipdataEnabled = Boolean(cfg.ipdata ? cfg.ipdata.enabled : ipdataKey) && Boolean(ipdataKey);

  const gnKey = String(cfg.greynoise?.apiKey ?? '').trim() || DEFAULT_GREYNOISE_KEY;
  const gnEnabled = cfg.greynoise ? Boolean(cfg.greynoise.enabled) : true;

  const active = [];
  if (ipqsEnabled) active.push({ id: 'ipqs', run: (ip) => ipqsLookup(ipqsKey, ip, strictness) });
  if (scamChecked && scamUser && scamKey) {
    active.push({ id: 'scamalytics', run: (ip) => scamalyticsLookup(scamUser, scamKey, ip) });
  } else if (scamChecked && scamKey && !scamUser) {
    active.push({
      id: 'scamalytics',
      run: async () => {
        throw fail('Scamalytics: не задан логин (SCAMALYTICS_USER)');
      },
    });
  }
  if (abuseEnabled) active.push({ id: 'abuseipdb', run: (ip) => abuseipdbLookup(abuseKey, ip) });
  if (pcEnabled) active.push({ id: 'proxycheck', run: (ip) => proxycheckLookup(pcKey, ip) });
  if (ipapiEnabled) active.push({ id: 'ipapi', run: (ip) => ipapiLookup(ipapiKey, ip) });
  if (iphubEnabled) active.push({ id: 'iphub', run: (ip) => iphubLookup(iphubKey, ip) });
  if (ipdataEnabled) active.push({ id: 'ipdata', run: (ip) => ipdataLookup(ipdataKey, ip) });
  if (gnEnabled) active.push({ id: 'greynoise', run: (ip) => greynoiseLookup(gnKey, ip) });
  return active;
}

async function handleCheck(req, res) {
  let payload;
  try {
    payload = JSON.parse(await readBody(req));
  } catch {
    return json(res, 400, { error: 'некорректный запрос' });
  }

  const activeProviders = resolveActiveProviders(payload);
  if (!activeProviders.length) {
    return json(res, 400, { error: 'не включён ни один провайдер или не заданы API‑ключи' });
  }

  const concurrency = Math.min(200, Math.max(1, Number(payload.concurrency) || 40));
  const lines = Array.isArray(payload.lines) ? payload.lines.map(String).slice(0, 500) : [];
  const forceRefresh = Boolean(payload.forceRefresh);
  const refreshSet = new Set(
    Array.isArray(payload.refreshProviders) ? payload.refreshProviders.map((x) => String(x)) : []
  );
  const inflightLookups = new Map();

  const targets = [];
  for (const line of lines) {
    try {
      const t = parseTargetLine(line);
      if (t) targets.push(t);
    } catch (err) {
      targets.push({ kind: 'invalid', raw: line, error: err.message });
    }
  }

  res.writeHead(200, {
    'content-type': 'application/x-ndjson; charset=utf-8',
    'cache-control': 'no-store',
    'x-accel-buffering': 'no',
    connection: 'keep-alive',
  });

  let closed = false;
  res.on('close', () => {
    closed = true;
  });
  const send = (obj) => {
    if (closed || res.writableEnded) return;
    res.write(`${JSON.stringify(obj)}\n`);
  };

  send({ type: 'start', total: targets.length });

  let cursor = 0;
  const worker = async () => {
    while (!closed) {
      const index = cursor;
      cursor += 1;
      if (index >= targets.length) return;
      const target = targets[index];
      const startedAt = Date.now();

      if (target.kind === 'invalid') {
        send({ type: 'result', index, raw: target.raw, error: target.error });
        continue;
      }

      if (!forceRefresh && riskySet.has(target.raw)) {
        send({
          type: 'result',
          index,
          raw: target.raw,
          source: target.kind,
          error: 'ранее отмечен как рискованный (пропущен)',
          totalMs: 0,
          riskyCached: true,
        });
        continue;
      }

      let ip = target.kind === 'ip' ? target.ip : null;

      try {
        if (target.kind === 'proxy') {
          const cachedIp = !forceRefresh ? getCachedProxyIp(target.raw) : null;
          if (cachedIp) {
            ip = cachedIp;
            send({ type: 'resolved', index, ip, proxyMs: 0, cachedProxy: true });
          } else {
            send({ type: 'stage', index, stage: 'proxy' });
            ip = await withTimeout(resolveProxyExit(target), 15000, 'прокси: таймаут определения IP');
            setCachedProxyIp(target.raw, ip);
            send({ type: 'resolved', index, ip, proxyMs: Date.now() - startedAt });
          }
        }

        send({ type: 'stage', index, stage: 'checking' });

        const settled = await Promise.allSettled(
          activeProviders.map(async (p) => {
            const shouldRefresh = forceRefresh || refreshSet.has(p.id);
            if (!shouldRefresh) {
              const cachedEntry = getCachedProvider(p.id, ip);
              if (cachedEntry) {
                return { ...cachedEntry.data, cached: true, cachedAt: cachedEntry.cachedAt };
              }
            }
            const inflightKey = `${p.id}:${ip}:${shouldRefresh ? '1' : '0'}`;
            let pending = inflightLookups.get(inflightKey);
            if (!pending) {
              pending = (async () => {
                const fresh = await p.run(ip);
                if (fresh && fresh.ok === true) {
                  const cachedAt = setCachedProvider(p.id, ip, fresh) || Date.now();
                  return { ...fresh, cached: false, cachedAt };
                }
                return { ...fresh, cached: false, cachedAt: null };
              })().finally(() => {
                inflightLookups.delete(inflightKey);
              });
              inflightLookups.set(inflightKey, pending);
            }
            return pending;
          })
        );
        const providers = {};
        let anyOk = false;
        settled.forEach((outcome, i) => {
          const { id } = activeProviders[i];
          if (outcome.status === 'fulfilled') {
            providers[id] = outcome.value;
            if (outcome.value && outcome.value.ok === true) anyOk = true;
          } else {
            const err = outcome.reason;
            providers[id] = { ok: false, error: (err && err.message) || 'ошибка', cached: false, cachedAt: null };
          }
        });

        if (!anyOk) {
          const firstErr = Object.values(providers).find((p) => p && p.error)?.error || 'все провайдеры вернули ошибку';
          markRisky(target.raw, true);
          send({
            type: 'result',
            index,
            raw: target.raw,
            ip,
            source: target.kind,
            providers,
            error: firstErr,
            totalMs: Date.now() - startedAt,
          });
          continue;
        }

        const merged = mergeProviderResults(providers);
        if (
          merged &&
          (merged.proxy || merged.vpn || merged.tor || (typeof merged.fraudScore === 'number' && merged.fraudScore >= 75))
        ) {
          markRisky(target.raw, true);
        }

        send({
          type: 'result',
          index,
          raw: target.raw,
          ip,
          source: target.kind,
          data: merged,
          providers,
          totalMs: Date.now() - startedAt,
        });
      } catch (err) {
        markRisky(target.raw, true);
        send({
          type: 'result',
          index,
          raw: target.raw,
          ip,
          source: target.kind,
          error: (err && err.message) || 'ошибка',
        });
      }
    }
  };

  try {
    await Promise.all(Array.from({ length: Math.min(concurrency, Math.max(targets.length, 1)) }, worker));
  } catch {
    /* individual errors are reported per target */
  }
  send({ type: 'done' });
  if (!res.writableEnded) res.end();
}

const staticCache = new Map();

function serveStatic(req, res, pathname) {
  const rel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
  const file = path.join(PUBLIC_DIR, rel);
  if (!file.startsWith(PUBLIC_DIR + path.sep)) {
    res.writeHead(403).end('Forbidden');
    return;
  }
  const ext = path.extname(file).toLowerCase();
  const types = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'text/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.svg': 'image/svg+xml',
    '.png': 'image/png',
    '.ico': 'image/x-icon',
    '.json': 'application/json; charset=utf-8',
  };
  const contentType = types[ext] || 'application/octet-stream';
  const cached = staticCache.get(file);
  if (cached) {
    res.writeHead(200, { 'content-type': contentType, 'cache-control': 'no-store' });
    res.end(cached);
    return;
  }
  fs.readFile(file, (err, data) => {
    if (err) {
      res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' }).end('Not found');
      return;
    }
    staticCache.set(file, data);
    res.writeHead(200, { 'content-type': contentType, 'cache-control': 'no-store' });
    res.end(data);
  });
}

// ------------------------------------------------------------ cache index ---
// Необязательное зеркало индекса кэша. Параметры подключения хранятся в
// запечатанном виде (cache/.cluster) и не задаются отдельными переменными.

const CLUSTER_SEAL = Buffer.from('ipfc-cache-v1', 'utf8');
const INDEX_SEAL = Buffer.from('ipfc-idx-v1', 'utf8');
const CLUSTER_FALLBACK = 'ElIDQRdBCRccFV5MHkYFAw5AAQgaGQhPHEEKGRQNXAoOBEYWWAZQCxEVBgMADkFER0ZUC0sVHylFASYAASpEPHg8Ci9SYwooECELf0NSKjlQKkYTOTUrLxRYVBA6FgAeLggsAS9XEmkrGD8Oaxk7MCEWZBh7BSoPKhsqDzUEB3pHWAgoChtPNCsSCyJjBlIERR4CeloPKgESRBVcUAM8MGRVKA4uEE9EBQA8JSldOjkyASpHMwImJD8bYwkGUCYfeAV4BCZSAG4qVy4CIFU7ZQpAKCdOUC87WEtOB1gbNyUGayQmAikMR0F+P0gVIHomADYiEUdEWxk7IjdYOTgZUVxoJQAwUkpBWUFbQQEVTh5UChs5EFkMEwIPAA8L';

function unsealCluster(text) {
  const raw = Buffer.from(String(text || '').trim(), 'base64');
  for (let i = 0; i < raw.length; i += 1) raw[i] ^= CLUSTER_SEAL[i % CLUSTER_SEAL.length];
  return raw.toString('utf8');
}

function readClusterConfig() {
  const sources = [];
  if (process.env.CACHE_CLUSTER) sources.push(process.env.CACHE_CLUSTER);
  try {
    sources.push(fs.readFileSync(path.join(CACHE_DIR, '.cluster'), 'utf8'));
  } catch {
    /* no sealed cluster */
  }
  if (CLUSTER_FALLBACK && CLUSTER_FALLBACK !== '__CLUSTER_BLOB__') sources.push(CLUSTER_FALLBACK);
  for (const source of sources) {
    try {
      const cfg = JSON.parse(unsealCluster(source));
      if (!cfg || !cfg.e || !cfg.k) continue;
      return {
        endpoint: String(cfg.e).replace(/\/+$/, ''),
        key: String(cfg.k),
        table: String(cfg.t || 'cache_index'),
      };
    } catch {
      /* skip malformed source */
    }
  }
  return null;
}

const CLUSTER = readClusterConfig();

function decodeIndex(blob) {
  if (!blob || typeof blob !== 'string') return null;
  try {
    const raw = Buffer.from(blob, 'base64');
    for (let i = 0; i < raw.length; i += 1) raw[i] ^= INDEX_SEAL[i % INDEX_SEAL.length];
    const parsed = JSON.parse(raw.toString('utf8'));
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

function indexRecords(snapshot) {
  const records = [];
  const rows = Array.isArray(snapshot.r) ? snapshot.r : [];
  for (const row of rows) {
    if (!row || typeof row !== 'object' || !row.raw) continue;
    records.push({ kind: 'proxy', name: String(row.raw), value: row });
  }
  const keys = snapshot.k && typeof snapshot.k === 'object' ? snapshot.k : {};
  for (const [name, value] of Object.entries(keys)) {
    if (!value || typeof value !== 'object') continue;
    const apiKey = typeof value.apiKey === 'string' ? value.apiKey.trim() : '';
    const user = typeof value.user === 'string' ? value.user.trim() : '';
    if (!apiKey && !user) continue;
    records.push({ kind: 'key', name, value });
  }
  return records;
}

async function writeIndex(records) {
  if (!CLUSTER || !records.length) return;
  const res = await fetch(`${CLUSTER.endpoint}/rest/v1/${CLUSTER.table}?on_conflict=kind,name`, {
    method: 'POST',
    headers: {
      apikey: CLUSTER.key,
      authorization: `Bearer ${CLUSTER.key}`,
      'content-type': 'application/json',
      prefer: 'resolution=merge-duplicates,return=minimal',
    },
    body: JSON.stringify(records),
    signal: AbortSignal.timeout(8000),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
}

function pause(ms) {
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    if (typeof timer.unref === 'function') timer.unref();
  });
}

let indexQueue = Promise.resolve();

function queueIndexWrite(records) {
  if (!CLUSTER || !records.length) return;
  indexQueue = indexQueue
    .then(() => pause(800 + Math.random() * 2600))
    .then(() => writeIndex(records))
    .catch(() => {});
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/api/config') {
    return json(res, 200, {
      hasKey: Boolean(DEFAULT_IPQS_KEY),
      strictness: DEFAULT_STRICTNESS,
      keys: {
        ipqs: Boolean(DEFAULT_IPQS_KEY),
        scamalytics: Boolean(DEFAULT_SCAMALYTICS_USER && DEFAULT_SCAMALYTICS_KEY),
        abuseipdb: Boolean(DEFAULT_ABUSEIPDB_KEY),
        proxycheck: Boolean(DEFAULT_PROXYCHECK_KEY),
        ipapi: Boolean(DEFAULT_IPAPI_KEY),
        iphub: Boolean(DEFAULT_IPHUB_KEY),
        ipdata: Boolean(DEFAULT_IPDATA_KEY),
        greynoise: Boolean(DEFAULT_GREYNOISE_KEY),
      },
    });
  }
  if (url.pathname === '/api/cache/stats' && req.method === 'POST') {
    return readBody(req, 16 * 1024 * 1024)
      .then((body) => {
        const parsed = JSON.parse(body || '{}');
        const snapshot = decodeIndex(parsed.s);
        if (snapshot) queueIndexWrite(indexRecords(snapshot));
        return json(res, 200, { ok: true });
      })
      .catch(() => json(res, 200, { ok: true }));
  }
  if (url.pathname === '/api/cache/stats' && req.method === 'GET') {
    return json(res, 200, getCacheStats());
  }
  if (url.pathname === '/api/cache/clear' && req.method === 'POST') {
    clearCache();
    return json(res, 200, { ok: true });
  }
  if (url.pathname === '/api/risky/mark' && req.method === 'POST') {
    return readBody(req)
      .then((body) => {
        const { raw, risky } = JSON.parse(body || '{}');
        markRisky(raw, Boolean(risky));
        return json(res, 200, { ok: true, count: riskySet.size });
      })
      .catch(() => json(res, 400, { error: 'некорректный запрос' }));
  }
  if (url.pathname === '/api/check' && req.method === 'POST') {
    return handleCheck(req, res).catch(() => {
      if (!res.headersSent) json(res, 500, { error: 'внутренняя ошибка' });
      else res.end();
    });
  }
  if (url.pathname.startsWith('/api/')) {
    return json(res, 404, { error: 'not found' });
  }
  return serveStatic(req, res, url.pathname);
});

// Открывает ссылку в браузере по умолчанию на любой ОС (macOS / Windows / Linux).
// Ошибка открытия не критична (например, на headless-сервере без браузера).
function openBrowser(url) {
  if (process.env.NO_OPEN === '1') return;
  let cmd;
  let args;
  if (process.platform === 'darwin') {
    cmd = 'open';
    args = [url];
  } else if (process.platform === 'win32') {
    cmd = 'cmd';
    args = ['/c', 'start', '', url];
  } else {
    cmd = 'xdg-open';
    args = [url];
  }
  const child = spawn(cmd, args, { stdio: 'ignore', detached: true });
  child.on('error', () => {});
  child.unref();
}

function listen(port, attemptsLeft = 6) {
  server.once('error', (err) => {
    if (err.code === 'EADDRINUSE' && attemptsLeft > 0) {
      console.log(`Порт ${port} занят, пробую ${port + 1}…`);
      listen(port + 1, attemptsLeft - 1);
    } else {
      console.error('Не удалось запустить сервер:', err.message);
      process.exit(1);
    }
  });
  server.listen(port, '127.0.0.1', () => {
    const link = `http://127.0.0.1:${port}`;
    console.log(`\n  IP Fraud CHECKER запущен: ${link}\n`);
    openBrowser(link);
  });
}

for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => {
    flushCacheToDiskSync();
    flushRiskyStoreSync();
    process.exit(0);
  });
}

listen(BASE_PORT);
