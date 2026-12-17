#!/usr/bin/env node
// Буфер для агентов: MCP-сервер (stdio, JSON-RPC построчно), без зависимостей, Node 22+.
//
// Агент входит в комнату Буфера по ссылке (или создаёт новую) и обменивается с открытыми в ней
// страницами текстом и файлами. Страницу на другом компьютере можно открыть самому человеку или
// через RDC: открыть там браузер и вставить ссылку. Агент не умеет WebRTC, поэтому всё идёт через
// ретранслятор (комната на воркере), находят друг друга — через MQTT-брокеры и тот же воркер.
// Протокол и шифрование — как у страницы (public/app.js): ключ AES-GCM из кода комнаты, воркер
// и брокеры видят только шум.
//
// Если ни напрямую, ни через ретранслятор не выходит (например, без VPN), всё идёт через почтовый
// ящик на GitHub (public/gh.js): зашифрованные файлы в приватном репозитории, удаляются, как только
// их забрали. Настройка: из ссылки (#код&g=владелец/репо:токен), из BUFER_GH (владелец/репо:токен)
// или сама — токен из `gh auth token` и репозиторий <логин>/bufer-drop, если он есть.
//
// Переменные: BUFER_DIR — куда сохранять полученные файлы (по умолчанию ~/Downloads/Bufer),
// BUFER_RELAY — другой ретранслятор, BUFER_SITE — адрес страницы для ссылок, BUFER_GH.

import { webcrypto as crypto } from 'node:crypto';
import { promises as fs, createWriteStream } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { execFile } from 'node:child_process';

// Ящик на GitHub — тот же модуль, что у страницы (public/gh.js); в расширении он лежит рядом.
const { createDrop, parseGh } = await import('./gh.js').catch(() => import('../public/gh.js'));

const VERSION = '0.1.0';
const SITE = (process.env.BUFER_SITE || 'https://bufer.timoshkin.dev/').replace(/\/?$/, '/');
const RELAY = process.env.BUFER_RELAY || 'wss://bufer.timoshkin-timofey.workers.dev';
const BROKERS = ['wss://broker.emqx.io:8084/mqtt', 'wss://broker.hivemq.com:8884/mqtt'];
const DIR = process.env.BUFER_DIR || path.join(os.homedir(), 'Downloads', 'Bufer');
const CHUNK = 192 * 1024;
const WS_HIGH = 2 * 1024 * 1024;
const T_JSON = 1, T_CHUNK = 2;
const GH_PART = 8 * 1024 * 1024;

const te = new TextEncoder();
const td = new TextDecoder();
const hex = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
const idBytes = (id) => Uint8Array.from(id.match(/../g), (h) => parseInt(h, 16));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const log = (...a) => process.stderr.write('[bufer] ' + a.join(' ') + '\n');

if (typeof WebSocket !== 'function') {
  process.stderr.write('Буферу нужен Node.js 22 или новее (встроенный WebSocket).\n');
  process.exit(1);
}

// ---------------------------------------------------------------- комната

const ALPHA = 'abcdefghijkmnpqrstuvwxyz23456789';
const newCode = () => [...crypto.getRandomValues(new Uint8Array(16))].map((b) => ALPHA[b & 31]).join('');
function parseCode(text) {
  const s = String(text || '').trim();
  const m = /#([^#\s]+)$/.exec(s);
  const c = (m ? m[1] : s).split('&')[0].toLowerCase().replace(/[^a-z0-9]/g, '');
  return c.length >= 8 ? c.slice(0, 32) : '';
}

async function deriveRoom(code) {
  const ikm = await crypto.subtle.importKey('raw', te.encode(code), 'HKDF', false, ['deriveBits']);
  const bits = new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: te.encode('bufer'), info: te.encode('bufer room v1') }, ikm, 48 * 8));
  return {
    room: hex(bits.subarray(0, 16)),
    aes: await crypto.subtle.importKey('raw', bits.slice(16, 48), 'AES-GCM', false, ['encrypt', 'decrypt']),
  };
}

const me = { id: hex(crypto.getRandomValues(new Uint8Array(8))), name: `Агент · ${os.hostname().replace(/\.local$/, '')}` };
let code = '', key = null, ws = null, wsTimer = 0, wsRetry = 0, gen = 0, brokers = [];
const peers = new Map();     // id → { id, name, heard }
const inbox = [];            // полученное, ещё не отданное агенту
const incoming = new Map();  // from:id → { name, size, got, chunks, item }
let waiters = [];            // кто ждёт нового в inbox
let transferId = 0;

// ---------------------------------------------------------------- шифрование

let sealChain = Promise.resolve();
function seal(type, to, payload) {
  const k = key;
  const p = sealChain.then(async () => {
    const plain = new Uint8Array(18 + payload.length);
    plain[0] = 1; plain[1] = type;
    plain.set(idBytes(me.id), 2);
    if (to) plain.set(idBytes(to), 10);
    plain.set(payload, 18);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: te.encode('bufer') }, k.aes, plain));
    const out = new Uint8Array(12 + ct.length);
    out.set(iv); out.set(ct, 12);
    return k === key ? out : null;
  }).catch(() => null);
  sealChain = p;
  return p;
}

const wsUp = () => !!ws && ws.readyState === WebSocket.OPEN;

const hello = (extra) => ({ t: 'hello', name: me.name, rtc: false, relay: wsUp(), ...extra });

let sigN = 0;
// data — получатель: данные идут через воркер, если на нём оба, иначе через брокеры
async function sig(to, obj, data) {
  if (!key) return false;
  const bytes = await seal(T_JSON, to, te.encode(JSON.stringify({ ...obj, n: ++sigN })));
  if (!bytes) return false;
  let sent = false;
  if (wsUp() && (!data || data.relay !== false)) { ws.send(bytes); sent = true; }
  if ((!data || !sent) && bytes.length < 120 * 1024) for (const b of brokers) if (b.ready) { b.publish(bytes); sent = true; }
  return sent;
}

async function wsSend(type, to, payload) {
  if (!wsUp()) return false;
  const s = ws;
  const bytes = await seal(type, to, payload);
  if (!bytes || s !== ws || s.readyState !== WebSocket.OPEN) return false;
  s.send(bytes);
  return true;
}

const seen = new Map();
function fresh(from, num) {
  if (!Number.isSafeInteger(num) || num < 1) return false;
  let s = seen.get(from);
  if (!s) { s = { top: 0, set: new Set() }; seen.set(from, s); }
  if (num <= s.top - 2048 || s.set.has(num)) return false;
  s.set.add(num);
  if (num > s.top) s.top = num;
  if (s.set.size > 4096) for (const x of s.set) if (x <= s.top - 2048) s.set.delete(x);
  return true;
}

let rxChain = Promise.resolve();
function receive(bytes, via) {
  const k = key;
  rxChain = rxChain.then(async () => {
    if (k !== key || bytes.length < 12 + 18 + 16) return false;
    let plain;
    try {
      plain = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.subarray(0, 12), additionalData: te.encode('bufer') }, k.aes, bytes.subarray(12)));
    } catch (_) { return false; }
    if (plain[0] !== 1) return false;
    const from = hex(plain.subarray(2, 10)), to = plain.subarray(10, 18);
    if (from === me.id) return false;
    if (to.some((x) => x) && hex(to) !== me.id) return false;
    const payload = plain.subarray(18);
    if (plain[1] === T_JSON) {
      let m;
      try { m = JSON.parse(td.decode(payload)); } catch (_) { return false; }
      if (m && fresh(from, m.n)) await onMessage(from, m, via);
    } else if (plain[1] === T_CHUNK && (via === 'ws' || via === 'gh')) {
      await onChunk(from, payload);
    }
    return true;
  }).catch((e) => { log('приём:', e && e.message); return false; });
  return rxChain;
}

// ---------------------------------------------------------------- ящик на GitHub

let ghCfg = null, ghErr = '';
const ghSeenSet = new Set();
const mailbox = createDrop({
  cfg: () => ghCfg,
  myId: me.id,
  seen: { has: (x) => ghSeenSet.has(x), add: (x) => ghSeenSet.add(x) },
  onFrame: (bytes) => receive(bytes, 'gh'),
  onError: (e) => { ghErr = e; },
});

const run = (cmd, args) => new Promise((res) => execFile(cmd, args, { timeout: 5000 }, (err, out) => res(err ? '' : String(out).trim())));

// Свой gh на этом компьютере: токен оттуда, репозиторий <логин>/bufer-drop, если он есть.
async function ghAuto() {
  if (process.env.BUFER_GH) return parseGh(process.env.BUFER_GH);
  let token = '';
  for (const bin of ['gh', '/opt/homebrew/bin/gh', '/usr/local/bin/gh']) { token = await run(bin, ['auth', 'token']); if (token) break; }
  if (!token) return null;
  try {
    const h = { Authorization: `Bearer ${token}` };
    const user = await (await fetch('https://api.github.com/user', { headers: h })).json();
    if (!user.login) return null;
    const repo = `${user.login}/bufer-drop`;
    const r = await fetch(`https://api.github.com/repos/${repo}`, { headers: h });
    return r.ok ? { repo, token } : null;
  } catch (_) { return null; }
}
const ghOn = () => !!ghCfg && !!key;

async function ghFrame(type, payload) {
  const bytes = await seal(type, '', payload);
  if (!bytes) throw new Error('комната сменилась');
  return mailbox.put(bytes);
}
const ghJson = (obj) => ghFrame(T_JSON, te.encode(JSON.stringify({ ...obj, from: me.name, n: ++sigN })));

// ---------------------------------------------------------------- сеть

function wsOpen() {
  const mine = gen;
  let s;
  try { s = new WebSocket(RELAY + '/r/' + key.room); } catch (e) { log('ретранслятор:', e.message); return; }
  ws = s;
  s.binaryType = 'arraybuffer';
  s.onopen = () => { wsRetry = 0; sig('', hello({ ask: true })); };
  s.onmessage = (e) => { if (typeof e.data !== 'string') receive(new Uint8Array(e.data), 'ws'); };
  s.onerror = () => {};
  s.onclose = () => {
    if (ws !== s || mine !== gen) return;
    sig('', hello());
    wsTimer = setTimeout(wsOpen, Math.min(15000, 800 * 2 ** wsRetry++));
  };
}

function mqttPacket(first, parts) {
  const n = parts.reduce((s, p) => s + p.length, 0);
  const len = [];
  let x = n;
  do { let b = x % 128; x = Math.floor(x / 128); if (x > 0) b |= 128; len.push(b); } while (x > 0);
  const out = new Uint8Array(1 + len.length + n);
  out[0] = first; out.set(len, 1);
  let o = 1 + len.length;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
const mqttStr = (s) => { const b = te.encode(s); return Uint8Array.of(b.length >> 8, b.length & 255, ...b); };

function broker(url, topic, onPayload, onReady) {
  const b = { ready: false, closed: false };
  let sock = null, ping = 0, retry = 0, timer = 0;
  const again = () => { if (!b.closed) timer = setTimeout(open, Math.min(15000, 800 * 2 ** retry++)); };
  function open() {
    if (b.closed) return;
    let s;
    try { s = new WebSocket(url, ['mqtt']); } catch (_) { return again(); }
    sock = s;
    s.binaryType = 'arraybuffer';
    let buf = new Uint8Array(0), drop = 0;
    s.onopen = () => {
      s.send(mqttPacket(0x10, [mqttStr('MQTT'), Uint8Array.of(4, 2, 0, 60), mqttStr('bfa-' + hex(crypto.getRandomValues(new Uint8Array(6))))]));
      ping = setInterval(() => s.readyState === WebSocket.OPEN && s.send(Uint8Array.of(0xc0, 0)), 30000);
    };
    s.onerror = () => {};
    s.onmessage = (ev) => {
      let add = new Uint8Array(ev.data);
      if (drop > 0) { const d = Math.min(drop, add.length); drop -= d; add = add.subarray(d); if (!add.length) return; }
      const joined = new Uint8Array(buf.length + add.length);
      joined.set(buf); joined.set(add, buf.length);
      buf = joined;
      for (;;) {
        let i = 1, n = 0, mult = 1;
        for (; i < buf.length && i <= 4; i++) { n += (buf[i] & 127) * mult; mult *= 128; if (!(buf[i] & 128)) break; }
        if (i >= buf.length) return;
        const total = i + 1 + n;
        if (n > 1 << 18) {
          if (buf.length >= total) { buf = buf.slice(total); continue; }
          drop = total - buf.length; buf = new Uint8Array(0); return;
        }
        if (buf.length < total) return;
        const type = buf[0] >> 4, qos = (buf[0] >> 1) & 3, body = buf.subarray(i + 1, total);
        buf = buf.slice(total);
        if (type === 2 && body[1] === 0) s.send(mqttPacket(0x82, [Uint8Array.of(0, 1), mqttStr(topic), Uint8Array.of(0)]));
        else if (type === 9) { b.ready = true; retry = 0; onReady(); }
        else if (type === 3 && body.length >= 2) {
          const tl = (body[0] << 8) | body[1];
          if (td.decode(body.subarray(2, 2 + tl)) === topic) onPayload(body.slice(2 + tl + (qos ? 2 : 0)));
        }
      }
    };
    s.onclose = () => { if (sock !== s) return; b.ready = false; clearInterval(ping); again(); };
  }
  b.publish = (bytes) => { if (b.ready && sock && sock.readyState === WebSocket.OPEN) sock.send(mqttPacket(0x30, [mqttStr(topic), bytes])); };
  b.close = () => {
    b.closed = true; b.ready = false;
    clearTimeout(timer); clearInterval(ping);
    if (sock) { sock.onclose = null; try { sock.close(); } catch (_) {} }
  };
  open();
  return b;
}

// ---------------------------------------------------------------- комната: вход и выход

async function leave() {
  if (key) await sig('', { t: 'bye' }).catch(() => {});
  gen++;
  clearTimeout(wsTimer);
  if (ws) { ws.onclose = null; try { ws.close(); } catch (_) {} ws = null; }
  for (const b of brokers) b.close();
  brokers = [];
  peers.clear(); seen.clear(); incoming.clear();
  await mailbox.flush().catch(() => {});
  mailbox.stop();
  key = null; code = '';
}

async function join(c, gh) {
  await leave();
  code = c;
  key = await deriveRoom(code);
  if (gh) ghCfg = gh;
  else if (!ghCfg) ghCfg = await ghAuto();
  if (ghCfg) mailbox.start(key.room);
  const topic = 'bufer/' + key.room;
  brokers = BROKERS.map((url) => broker(url, topic, (bytes) => receive(bytes, 'mqtt'), () => sig('', hello({ ask: true }))));
  wsOpen();
  for (let i = 0; i < 40 && !wsUp(); i++) await sleep(100);
}

const link = () => SITE + '#' + code;

// ---------------------------------------------------------------- сообщения

async function onMessage(from, m, via) {
  if (typeof m.t !== 'string') return;
  let p = peers.get(from);
  if (via === 'gh' && !p) {
    // из ящика на GitHub: отправитель мог давно уйти — в устройства не записываем
    p = { id: from, name: String(m.from || 'Устройство').slice(0, 60), ghost: true };
    if (m.t !== 'text' && m.t !== 'file' && m.t !== 'cancel') return;
  }
  if (m.t === 'bye') { peers.delete(from); return; }
  if (!p) {
    if (m.t !== 'hello' && m.t !== 'text' && m.t !== 'file') return;
    p = { id: from, name: String(m.name || 'Устройство').slice(0, 60), heard: Date.now() };
    peers.set(from, p);
    sig(from, hello());
    log('в комнате:', p.name);
  }
  if (!p.ghost) p.heard = Date.now();
  if (m.t === 'hello') {
    p.relay = m.relay !== false;
    if (m.name) p.name = String(m.name).slice(0, 60);
    if (m.ask) sig(from, hello());
  } else if (m.t === 'sdp' && m.d && m.d.type === 'offer') {
    // Страница прежней версии предлагает WebRTC: агент его не умеет, идём через ретранслятор.
  } else if (m.t === 'text' && typeof m.text === 'string') {
    push({ type: 'text', from: p.name, text: m.text, at: new Date().toISOString() });
  } else if (m.t === 'file') {
    const size = Number(m.size);
    if (!Number.isSafeInteger(size) || size < 0 || !Number.isInteger(m.id)) return;
    const name = String(m.name || 'файл').replace(/[\\/\u0000-\u001f]/g, '_').replace(/^\.+/, '_').slice(0, 200) || 'файл';
    const r = { name, size, got: 0, chunks: [], from: p.name, done: false };
    incoming.set(from + ':' + m.id, r);
    if (size === 0) await completeFile(r);
  } else if (m.t === 'cancel') {
    const r = incoming.get(from + ':' + m.id);
    if (r && !r.done) { r.done = true; push({ type: 'file', from: r.from, name: r.name, size: r.size, status: 'отменено отправителем' }); }
  }
}

async function onChunk(from, bytes) {
  if (bytes.length < 8) return;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, 8);
  const r = incoming.get(from + ':' + dv.getUint32(0));
  if (!r || r.done) return;
  const seq = dv.getUint32(4);
  if (r.chunks[seq]) return;
  r.chunks[seq] = bytes.slice(8);
  r.got += bytes.length - 8;
  if (r.got >= r.size) await completeFile(r);
}

async function freePath(name) {
  await fs.mkdir(DIR, { recursive: true });
  const ext = path.extname(name), base = name.slice(0, name.length - ext.length);
  for (let i = 0; ; i++) {
    const p = path.join(DIR, i ? `${base} (${i})${ext}` : name);
    try { await fs.access(p); } catch (_) { return p; }
  }
}

async function completeFile(r) {
  r.done = true;
  const file = await freePath(r.name);
  await new Promise((res, rej) => {
    const out = createWriteStream(file);
    out.on('error', rej);
    for (const c of r.chunks) if (c) out.write(c);
    out.end(res);
  });
  r.chunks = [];
  push({ type: 'file', from: r.from, name: r.name, size: r.size, path: file, status: 'получено', at: new Date().toISOString() });
  log('получен файл:', file);
}

function push(item) {
  inbox.push(item);
  const w = waiters; waiters = [];
  for (const f of w) f();
}

// ---------------------------------------------------------------- отправка

function targets(to) {
  const list = [...peers.values()];
  if (!to) return list;
  const q = String(to).toLowerCase();
  return list.filter((p) => p.id === q || p.name.toLowerCase().includes(q));
}

async function waitPeers(seconds) {
  const end = Date.now() + seconds * 1000;
  while (!peers.size && Date.now() < end) await sleep(200);
}

async function sendFile(file, to) {
  const st = await fs.stat(file);
  if (!st.isFile()) throw new Error('Это не файл: ' + file);
  const list = targets(to);
  const name = path.basename(file);
  const results = [];
  const fh = await fs.open(file, 'r');
  try {
    for (const p of list) {
      const id = ++transferId;
      // файл идёт только через ретранслятор: ждём, пока на нём будут оба
      for (let i = 0; i < 100 && (!wsUp() || p.relay === false); i++) await sleep(200);
      if (!wsUp()) { results.push(`${p.name}: ретранслятор недоступен с этого компьютера`); continue; }
      if (p.relay === false) { results.push(`${p.name}: у получателя нет связи с ретранслятором`); continue; }
      if (!(await sig(p.id, { t: 'file', id, name, size: st.size, mime: mimeOf(name) }, p))) { results.push(`${p.name}: не отправилось`); continue; }
      let seq = 0, ok = true;
      for (let off = 0; off < st.size; off += CHUNK) {
        const n = Math.min(CHUNK, st.size - off);
        const head = new Uint8Array(8 + n);
        const dv = new DataView(head.buffer);
        dv.setUint32(0, id); dv.setUint32(4, seq++);
        await fh.read(head, 8, n, off);
        while (wsUp() && ws.bufferedAmount > WS_HIGH) await sleep(25);
        if (!peers.has(p.id) || !(await wsSend(T_CHUNK, p.id, head))) { ok = false; break; }
      }
      while (wsUp() && ws.bufferedAmount > 0) await sleep(50); // дождаться, пока всё уйдёт в сеть
      results.push(`${p.name}: ${ok ? 'отправлено' : 'оборвалось'}`);
    }
  } finally { await fh.close(); }
  return { name, size: st.size, results };
}

// Через ящик на GitHub: всем в комнате, в том числе тем, кто откроет её позже.
async function ghSendFile(file) {
  const st = await fs.stat(file);
  if (!st.isFile()) throw new Error('Это не файл: ' + file);
  const name = path.basename(file);
  const id = ++transferId;
  await ghJson({ t: 'file', id, name, size: st.size, mime: mimeOf(name) });
  const fh = await fs.open(file, 'r');
  try {
    let seq = 0;
    for (let off = 0; off < st.size; off += GH_PART) {
      const n = Math.min(GH_PART, st.size - off);
      const head = new Uint8Array(8 + n);
      const dv = new DataView(head.buffer);
      dv.setUint32(0, id); dv.setUint32(4, seq++);
      await fh.read(head, 8, n, off);
      await ghFrame(T_CHUNK, head);
    }
  } finally { await fh.close(); }
  return { name, size: st.size };
}

const reachable = (p) => wsUp() && p.relay !== false;

const MIME = { png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp', pdf: 'application/pdf', txt: 'text/plain', md: 'text/markdown', json: 'application/json', csv: 'text/csv', html: 'text/html', zip: 'application/zip', mp4: 'video/mp4', mp3: 'audio/mpeg' };
const mimeOf = (name) => MIME[(path.extname(name).slice(1) || '').toLowerCase()] || '';

const fmtSize = (n) => (n < 1024 ? n + ' Б' : n < 1024 ** 2 ? (n / 1024).toFixed(1) + ' КБ' : n < 1024 ** 3 ? (n / 1024 ** 2).toFixed(1) + ' МБ' : (n / 1024 ** 3).toFixed(2) + ' ГБ');

// ---------------------------------------------------------------- инструменты

const TOOLS = [
  {
    name: 'join',
    description: 'Войти в комнату Буфера по ссылке (https://bufer.timoshkin.dev/#код) или коду; без аргумента — создать новую комнату. Возвращает ссылку: её нужно открыть в браузере на другом компьютере (человеку или через RDC — открыть там браузер и вставить ссылку), и после этого можно обмениваться с ним файлами и текстом.',
    inputSchema: { type: 'object', properties: { link: { type: 'string', description: 'Ссылка на комнату или её код. Пусто — новая комната.' } } },
  },
  {
    name: 'devices',
    description: 'Устройства в комнате Буфера (открытые страницы и другие агенты). wait_seconds — подождать, пока кто-нибудь появится.',
    inputSchema: { type: 'object', properties: { wait_seconds: { type: 'number', description: 'Сколько ждать первого устройства, до 120. По умолчанию 0.' } } },
  },
  {
    name: 'send_file',
    description: 'Отправить файл с этого компьютера на устройства в комнате Буфера. На странице он появится с кнопкой «Скачать». Идёт через ретранслятор, сквозное шифрование, ничего не хранится.',
    inputSchema: {
      type: 'object',
      required: ['path'],
      properties: {
        path: { type: 'string', description: 'Абсолютный путь к файлу на этом компьютере.' },
        to: { type: 'string', description: 'Кому: часть имени устройства (например «Windows»). Пусто — всем.' },
        wait_seconds: { type: 'number', description: 'Если в комнате пока никого нет — сколько подождать, до 120. По умолчанию 20.' },
      },
    },
  },
  {
    name: 'send_text',
    description: 'Отправить текст на устройства в комнате Буфера; страница сразу пробует положить его в буфер обмена.',
    inputSchema: {
      type: 'object',
      required: ['text'],
      properties: {
        text: { type: 'string' },
        to: { type: 'string', description: 'Кому: часть имени устройства. Пусто — всем.' },
        wait_seconds: { type: 'number', description: 'Если в комнате пока никого нет — сколько подождать, до 120. По умолчанию 20.' },
      },
    },
  },
  {
    name: 'inbox',
    description: 'Что пришло в комнату Буфера с прошлого вызова: тексты и файлы (файлы сохранены на этом компьютере, путь в ответе). wait_seconds — подождать, если пока пусто.',
    inputSchema: { type: 'object', properties: { wait_seconds: { type: 'number', description: 'Сколько ждать, до 300. По умолчанию 0.' } } },
  },
  {
    name: 'leave',
    description: 'Выйти из комнаты Буфера.',
    inputSchema: { type: 'object', properties: {} },
  },
];

function status() {
  const lines = [];
  lines.push(code ? `Комната: ${link()}` : 'Не в комнате: вызовите join.');
  if (code) {
    lines.push(`Ретранслятор: ${wsUp() ? 'на связи' : 'недоступен'}; брокеры: ${brokers.filter((b) => b.ready).length} из ${brokers.length}.`);
    lines.push(peers.size ? 'Устройства: ' + [...peers.values()].map((p) => p.name).join(', ') : 'Устройств пока не видно: откройте ссылку на другом компьютере.');
    lines.push(ghCfg ? `Ящик на GitHub (${ghCfg.repo}): ${ghErr || 'включён'} — работает, даже если устройства не видят друг друга.` : 'Ящика на GitHub нет: без связи между устройствами передать не выйдет.');
  }
  return lines.join('\n');
}

async function call(name, a = {}) {
  const clamp = (v, max, def) => Math.max(0, Math.min(max, Number.isFinite(+v) ? +v : def));
  switch (name) {
    case 'join': {
      const c = a.link ? parseCode(a.link) : newCode();
      if (!c) throw new Error('Это не похоже на ссылку или код комнаты Буфера.');
      const g = /[#&]g=([^&#\s]+)/.exec(String(a.link || ''));
      await join(c, g ? parseGh(decodeURIComponent(g[1])) : null);
      await sleep(1500); // дать устройствам в комнате отозваться
      return `${status()}\n\nОткройте ссылку на другом компьютере в браузере — и можно слать файлы (send_file) и текст (send_text). Полученное — inbox. Файлы сохраняются в ${DIR}.`;
    }
    case 'devices':
      if (!code) return status();
      await waitPeers(clamp(a.wait_seconds, 120, 0));
      return status();
    case 'send_file': {
      if (!code) throw new Error('Сначала join.');
      const file = path.resolve(String(a.path || '').replace(/^~(?=$|\/)/, os.homedir()));
      await waitPeers(clamp(a.wait_seconds, 120, ghOn() ? 5 : 20));
      const live = targets(a.to).filter(reachable);
      if (ghOn() && (!live.length || live.length < peers.size)) {
        const r = await ghSendFile(file);
        return `${r.name} (${fmtSize(r.size)}): в ящике на GitHub — его заберёт открытая страница этой комнаты (и удалит из ящика).`;
      }
      if (!targets(a.to).length) throw new Error(peers.size ? `Нет устройства «${a.to}». ${status()}` : `В комнате никого. ${status()}`);
      const r = await sendFile(file, a.to);
      return `${r.name} (${fmtSize(r.size)}):\n` + r.results.join('\n');
    }
    case 'send_text': {
      if (!code) throw new Error('Сначала join.');
      await waitPeers(clamp(a.wait_seconds, 120, ghOn() ? 5 : 20));
      const live = targets(a.to).filter(reachable);
      if (ghOn() && (!live.length || live.length < peers.size)) {
        await ghJson({ t: 'text', text: String(a.text) });
        return 'Текст в ящике на GitHub: его заберёт открытая страница этой комнаты.';
      }
      const list = targets(a.to);
      if (!list.length) throw new Error(`Некому отправить. ${status()}`);
      for (const p of list) await sig(p.id, { t: 'text', text: String(a.text) }, p);
      return 'Отправлено: ' + list.map((p) => p.name).join(', ');
    }
    case 'inbox': {
      const wait = clamp(a.wait_seconds, 300, 0);
      if (!inbox.length && wait) await new Promise((r) => { waiters.push(r); setTimeout(r, wait * 1000); });
      const items = inbox.splice(0);
      if (!items.length) return 'Ничего нового.' + (code ? '' : ' (не в комнате)');
      return items.map((it) => it.type === 'text'
        ? `Текст от ${it.from}:\n${it.text}`
        : `Файл от ${it.from}: ${it.name} (${fmtSize(it.size)}) — ${it.status}${it.path ? `\n${it.path}` : ''}`).join('\n\n');
    }
    case 'leave':
      await leave();
      return 'Вышел из комнаты.';
    default:
      throw Object.assign(new Error('Неизвестный инструмент: ' + name), { code: -32602 });
  }
}

// ---------------------------------------------------------------- MCP по stdio

const send = (msg) => process.stdout.write(JSON.stringify(msg) + '\n');

async function handle(msg) {
  const { id, method, params } = msg;
  if (method === 'initialize') {
    return send({ jsonrpc: '2.0', id, result: {
      protocolVersion: (params && params.protocolVersion) || '2025-06-18',
      capabilities: { tools: {} },
      serverInfo: { name: 'bufer', title: 'Буфер', version: VERSION },
      instructions: 'Буфер — временный буфер обмена между компьютерами. join → ссылка; её открывают в браузере на другом компьютере (сам человек или вы через RDC), после чего send_file/send_text отправляют туда, а inbox отдаёт присланное оттуда.',
    } });
  }
  if (method === 'tools/list') return send({ jsonrpc: '2.0', id, result: { tools: TOOLS } });
  if (method === 'tools/call') {
    try {
      const text = await call(params && params.name, (params && params.arguments) || {});
      return send({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text }] } });
    } catch (e) {
      if (e.code === -32602) return send({ jsonrpc: '2.0', id, error: { code: -32602, message: e.message } });
      return send({ jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: String(e.message || e) }], isError: true } });
    }
  }
  if (method === 'ping') return send({ jsonrpc: '2.0', id, result: {} });
  if (id !== undefined && id !== null && method) send({ jsonrpc: '2.0', id, error: { code: -32601, message: 'Method not found: ' + method } });
}

const rl = readline.createInterface({ input: process.stdin });
rl.on('line', (line) => {
  if (!line.trim()) return;
  let msg;
  try { msg = JSON.parse(line); } catch (_) { return send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }); }
  for (const m of Array.isArray(msg) ? msg : [msg]) handle(m).catch((e) => log('ошибка:', e && e.message));
});
rl.on('close', async () => { await leave().catch(() => {}); process.exit(0); });

// перекличка: напоминать о себе и забывать пропавших
setInterval(() => {
  if (!key) return;
  if (wsUp()) { try { ws.send('ping'); } catch (_) {} }
  sig('', hello());
  for (const [id, p] of peers) if (Date.now() - p.heard > 50000) peers.delete(id);
}, 15000).unref();

log('готов, версия', VERSION);
