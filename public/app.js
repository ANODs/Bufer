// Буфер — временный буфер обмена между устройствами.
//
// Комната — 16 знаков после # в ссылке. Из них выводятся имя комнаты и ключ AES-GCM, а сама строка
// никуда не уходит (часть после # браузер не отправляет). Устройства находят друг друга через
// публичные MQTT-брокеры и через комнату на воркере (src/worker.js, Durable Object), договариваются
// о прямом соединении WebRTC и шлют текст и файлы по каналу данных. Не вышло напрямую — то же самое
// идёт через комнату на воркере. Каждое сообщение запечатано ключом комнаты: брокеры и воркер видят
// только шум. Страница лежит на GitHub Pages, так что открывается, даже если Cloudflare режут:
// тогда работает прямой путь, а без ретранслятора.

import { qrSvg } from './qr.js?v=3';
import { createDrop, parseGh } from './gh.js?v=3';

const BROKERS = ['wss://broker.emqx.io:8084/mqtt', 'wss://broker.hivemq.com:8884/mqtt'];
// Ретранслятор: свой адрес, если страницу отдаёт сам воркер (локально, workers.dev), иначе воркер на workers.dev.
const RELAY = /^(localhost|127\.0\.0\.1)(:\d+)?$|\.workers\.dev$/.test(location.host)
  ? (location.protocol === 'https:' ? 'wss://' : 'ws://') + location.host
  : 'wss://bufer.timoshkin-timofey.workers.dev';
const ICE = [{ urls: ['stun:stun.l.google.com:19302', 'stun:stun.cloudflare.com:3478'] }];
const DIRECT_WAIT = 9000;       // столько ждём прямого соединения, потом считаем, что идём через ретранслятор
const DC_CHUNK = 60 * 1024;     // кусок файла по прямому каналу (Safari не любит больше 64 КБ)
const WS_CHUNK = 192 * 1024;    // кусок через ретранслятор
const DC_HIGH = 4 * 1024 * 1024;
const WS_HIGH = 2 * 1024 * 1024;
const T_JSON = 1, T_CHUNK = 2;
const GH_PART = 8 * 1024 * 1024; // часть файла в одном файле ящика на GitHub

const te = new TextEncoder();
const td = new TextDecoder();
const hex = (b) => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
const idBytes = (id) => Uint8Array.from(id.match(/../g), (h) => parseInt(h, 16));
const $ = (id) => document.getElementById(id);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---------------------------------------------------------------- комната

const ALPHA = 'abcdefghijkmnpqrstuvwxyz23456789'; // без похожих l, o, 0, 1
function newCode() {
  let s = '';
  for (const b of crypto.getRandomValues(new Uint8Array(16))) s += ALPHA[b & 31];
  return s;
}
const cleanCode = (s) => String(s || '').toLowerCase().replace(/[^a-z0-9]/g, '');
function parseCode(text) {
  const s = String(text || '').trim();
  const m = /#([^#\s]+)$/.exec(s);
  const c = cleanCode((m ? m[1] : s).split('&')[0]);
  return c.length >= 8 ? c.slice(0, 32) : '';
}
const prettyCode = (c) => c.match(/.{1,4}/g).join('-');

async function deriveRoom(code) {
  const ikm = await crypto.subtle.importKey('raw', te.encode(code), 'HKDF', false, ['deriveBits']);
  const bits = new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: te.encode('bufer'), info: te.encode('bufer room v1') }, ikm, 48 * 8));
  return {
    room: hex(bits.subarray(0, 16)),
    aes: await crypto.subtle.importKey('raw', bits.slice(16, 48), 'AES-GCM', false, ['encrypt', 'decrypt']),
  };
}

// ---------------------------------------------------------------- я

function deviceName() {
  const ua = navigator.userAgent;
  let os = /iPhone/.test(ua) ? 'iPhone' : /iPad/.test(ua) ? 'iPad' : /Android/.test(ua) ? 'Android'
    : /Mac OS X/.test(ua) ? (navigator.maxTouchPoints > 1 ? 'iPad' : 'Mac') : /Windows/.test(ua) ? 'Windows'
    : /Linux/.test(ua) ? 'Linux' : 'Устройство';
  const br = /YaBrowser/.test(ua) ? 'Яндекс' : /Edg\//.test(ua) ? 'Edge' : /OPR\//.test(ua) ? 'Opera'
    : /Firefox\//.test(ua) ? 'Firefox' : /Chrome\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : '';
  return br ? `${os} · ${br}` : os;
}

const me = { id: hex(crypto.getRandomValues(new Uint8Array(8))), name: deviceName() };
let code = '', key = null, ws = null, wsRetry = 0, wsTimer = 0, pingTimer = 0, gen = 0;
const peers = new Map(); // id → { id, name, pc, dc, heard, born, cands, path }

// ---------------------------------------------------------------- шифрование

// Кадр: iv(12) | AES-GCM(1, тип, от(8), кому(8), данные). Одинаковый для брокеров и воркера.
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
const online = () => wsUp() || brokers.some((b) => b.ready);

// Кусок файла — только через воркер.
async function wsSend(type, to, payload) {
  const s = ws;
  if (!wsUp()) return false;
  const bytes = await seal(type, to, payload);
  if (!bytes || s !== ws || s.readyState !== WebSocket.OPEN) return false;
  s.send(bytes);
  return true;
}

// Сообщение комнаты. Служебные (hello, sdp, ice, bye) идут и через брокеры, и через воркер: дойдёт
// хоть каким-то путём, повторы отсеиваются по номеру. Данные (data) — через воркер, а без него —
// через брокеры, если влезают.
// hello: кто я и на связи ли с ретранслятором (relay) — по нему другие решают, куда слать данные.
const hello = (extra) => ({ t: 'hello', name: me.name, relay: wsUp(), ...extra });

let sigN = 0;
// data — получатель (данные, а не служебное): через воркер, если на нём оба, иначе через брокеры.
async function sig(to, obj, data) {
  if (!key) return false;
  const body = te.encode(JSON.stringify({ ...obj, n: ++sigN }));
  const bytes = await seal(T_JSON, to, body);
  if (!bytes) return false;
  let sent = false;
  if (wsUp() && (!data || data.relay !== false)) { ws.send(bytes); sent = true; }
  if ((!data || !sent) && bytes.length < 120 * 1024) for (const b of brokers) if (b.ready) { b.publish(bytes); sent = true; }
  return sent;
}

const seen = new Map(); // отправитель → { top, set }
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
    } catch (_) { return false; } // чужое или испорченное
    if (plain[0] !== 1) return false;
    const from = hex(plain.subarray(2, 10)), to = plain.subarray(10, 18);
    if (from === me.id) return false;
    if (to.some((x) => x) && hex(to) !== me.id) return false;
    const payload = plain.subarray(18);
    if (plain[1] === T_JSON) {
      let m;
      try { m = JSON.parse(td.decode(payload)); } catch (_) { return false; }
      if (!m || !fresh(from, m.n)) return true;
      onMessage(from, m, via === 'ws' ? 'relay' : via);
    } else if (plain[1] === T_CHUNK && (via === 'ws' || via === 'gh')) {
      onChunk(from, payload);
    }
    return true;
  }).catch((e) => { console.warn('Буфер:', e); return false; });
  return rxChain;
}

// ---------------------------------------------------------------- почтовый ящик на GitHub (gh.js)

const GH_STORE = 'bufer.gh', GH_SEEN = 'bufer.ghseen';
let ghCfg = null, ghErr = '';
try { ghCfg = parseGh(localStorage.getItem(GH_STORE)); } catch (_) {}
const ghSeen = (() => {
  let list = [];
  try { list = JSON.parse(localStorage.getItem(GH_SEEN) || '[]'); } catch (_) {}
  const set = new Set(Array.isArray(list) ? list : []);
  return {
    has: (x) => set.has(x),
    add(x) {
      set.add(x);
      const arr = [...set].slice(-1000);
      try { localStorage.setItem(GH_SEEN, JSON.stringify(arr)); } catch (_) {}
    },
  };
})();
const drop = createDrop({
  cfg: () => ghCfg,
  myId: me.id,
  seen: ghSeen,
  onFrame: (bytes) => receive(bytes, 'gh'),
  onError: (e) => { if (e !== ghErr) { ghErr = e; renderDevices(); renderGh(); } },
});

function setGh(cfg) {
  ghCfg = cfg;
  try { if (cfg) localStorage.setItem(GH_STORE, `${cfg.repo}:${cfg.token}`); else localStorage.removeItem(GH_STORE); } catch (_) {}
  ghErr = '';
  if (cfg && key) drop.start(key.room); else drop.stop();
  renderDevices();
  renderGh();
}

const ghOn = () => !!ghCfg && !!key;

async function ghFrame(type, payload) {
  const bytes = await seal(type, '', payload);
  if (!bytes) throw new Error('комната сменилась');
  return drop.put(bytes);
}
const ghJson = (obj) => ghFrame(T_JSON, te.encode(JSON.stringify({ ...obj, from: me.name, n: ++sigN })));

// ---------------------------------------------------------------- комната на воркере

function wsOpen() {
  const mine = gen;
  let s;
  try { s = new WebSocket(RELAY + '/r/' + key.room); } catch (_) { return; }
  ws = s;
  s.binaryType = 'arraybuffer';
  s.onopen = () => {
    wsRetry = 0;
    sig('', hello({ ask: true }));
    renderDevices();
  };
  s.onmessage = (e) => { if (typeof e.data !== 'string') receive(new Uint8Array(e.data), 'ws'); };
  s.onclose = () => {
    if (ws !== s || mine !== gen) return;
    sig('', hello()); // через брокеры: «меня на воркере нет»
    renderDevices();
    wsTimer = setTimeout(wsOpen, Math.min(15000, 800 * 2 ** wsRetry++));
  };
}

// ---------------------------------------------------------------- брокеры MQTT
// MQTT 3.1.1 поверх WebSocket: CONNECT, SUBSCRIBE и PUBLISH с QoS 0 (как у Звонилки).

let brokers = [];

function mqttPacket(first, parts) {
  const n = parts.reduce((s, p) => s + p.length, 0);
  const len = [];
  let x = n;
  do { let b = x % 128; x = Math.floor(x / 128); if (x > 0) b |= 128; len.push(b); } while (x > 0);
  const out = new Uint8Array(1 + len.length + n);
  out[0] = first;
  out.set(len, 1);
  let o = 1 + len.length;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

function mqttStr(s) {
  const b = te.encode(s);
  return Uint8Array.of(b.length >> 8, b.length & 255, ...b);
}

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
      s.send(mqttPacket(0x10, [mqttStr('MQTT'), Uint8Array.of(4, 2, 0, 60), mqttStr('bf-' + hex(crypto.getRandomValues(new Uint8Array(6))))]));
      ping = setInterval(() => s.readyState === WebSocket.OPEN && s.send(Uint8Array.of(0xc0, 0)), 30000);
    };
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
        if (n > 1 << 18) { // в публичную тему может написать кто угодно: лишнее пропускаем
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
    s.onclose = () => { if (sock !== s) return; b.ready = false; clearInterval(ping); renderDevices(); again(); };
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

// ---------------------------------------------------------------- устройства

function peerFor(id, name, noRtc) {
  let p = peers.get(id);
  if (p) { if (name) p.name = String(name).slice(0, 60); return p; }
  p = { id, name: String(name || 'Устройство').slice(0, 60), pc: null, dc: null, heard: Date.now(), born: Date.now(), cands: [], noRtc: !!noRtc };
  peers.set(id, p);
  sig(id, hello());
  if (me.id < id && !p.noRtc) startRtc(p, true);
  setTimeout(renderDevices, DIRECT_WAIT + 50);
  toast(`Подключилось: ${p.name}`);
  renderDevices();
  return p;
}

const direct = (p) => !!p.dc && p.dc.readyState === 'open';
const pathOf = (p) => (direct(p) ? 'p2p' : !p.noRtc && Date.now() - p.born < DIRECT_WAIT && !p.rtcFailed ? 'wait' : wsUp() ? 'relay' : 'off');

function dropPeer(p) {
  peers.delete(p.id);
  try { p.dc && p.dc.close(); } catch (_) {}
  try { p.pc && p.pc.close(); } catch (_) {}
  for (const r of incoming.values()) if (r.from === p.id && !r.done) failItem(r.item, 'устройство отключилось');
  renderDevices();
}

function onMessage(from, m, via) {
  if (!m || typeof m.t !== 'string') return;
  if (m.t === 'hello') {
    const known = peers.has(from);
    const p = peerFor(from, m.name, m.rtc === false);
    p.heard = Date.now();
    p.relay = m.relay !== false;
    if (known && m.ask) sig(from, hello());
    return;
  }
  if (via === 'gh' && !peers.has(from)) {
    // из ящика на GitHub: отправитель может быть давно не на связи — устройство не заводим
    const ghost = { id: from, name: String(m.from || 'Устройство').slice(0, 60) };
    if (m.t === 'text' && typeof m.text === 'string') addText(m.text, ghost.name, false, via);
    else if (m.t === 'file') startIncoming(ghost, m, via);
    return;
  }
  const p = peers.get(from) || (m.t === 'bye' ? null : peerFor(from));
  if (!p) return;
  p.heard = Date.now();
  switch (m.t) {
    case 'bye': dropPeer(p); break;
    case 'sdp': onSdp(p, m.d); break;
    case 'ice': onIce(p, m.c); break;
    case 'text': if (typeof m.text === 'string') addText(m.text, p.name, false, via); break;
    case 'file': startIncoming(p, m, via); break;
    case 'cancel': { const r = incoming.get(from + ':' + m.id); if (r && !r.done) failItem(r.item, 'отправка отменена'); break; }
  }
}

// ---------------------------------------------------------------- прямое соединение

function startRtc(p, offerer) {
  if (p.pc) return;
  const pc = new RTCPeerConnection({ iceServers: ICE });
  p.pc = pc;
  p.rtcFailed = false;
  pc.onicecandidate = (e) => { if (e.candidate) sig(p.id, { t: 'ice', c: e.candidate.toJSON() }); };
  pc.onconnectionstatechange = () => {
    if (pc.connectionState === 'failed') { p.rtcFailed = true; renderDevices(); }
  };
  if (offerer) {
    setupDc(p, pc.createDataChannel('bufer', { ordered: true }));
    pc.createOffer().then((o) => pc.setLocalDescription(o)).then(() => sig(p.id, { t: 'sdp', d: pc.localDescription.toJSON() })).catch(() => {});
  } else {
    pc.ondatachannel = (e) => setupDc(p, e.channel);
  }
}

function setupDc(p, dc) {
  p.dc = dc;
  dc.binaryType = 'arraybuffer';
  dc.bufferedAmountLowThreshold = 1024 * 1024;
  dc.onopen = () => { renderDevices(); };
  dc.onclose = () => { if (p.dc === dc) { p.dc = null; p.rtcFailed = true; } renderDevices(); };
  dc.onmessage = (e) => {
    p.heard = Date.now();
    if (typeof e.data === 'string') {
      let m;
      try { m = JSON.parse(e.data); } catch (_) { return; }
      onMessage(p.id, m, 'p2p');
    } else {
      onChunk(p.id, new Uint8Array(e.data));
    }
  };
}

async function onSdp(p, d) {
  if (!d || (d.type !== 'offer' && d.type !== 'answer')) return;
  try {
    if (d.type === 'offer') {
      if (p.pc && me.id < p.id) return; // встречное предложение: предлагает тот, у кого номер меньше
      if (p.pc) { try { p.pc.close(); } catch (_) {} p.pc = null; p.dc = null; }
      startRtc(p, false);
      await p.pc.setRemoteDescription(d);
      await p.pc.setLocalDescription(await p.pc.createAnswer());
      sig(p.id, { t: 'sdp', d: p.pc.localDescription.toJSON() });
    } else if (p.pc && p.pc.signalingState === 'have-local-offer') {
      await p.pc.setRemoteDescription(d);
    }
    for (const c of p.cands.splice(0)) p.pc.addIceCandidate(c).catch(() => {});
  } catch (e) { console.warn('Буфер: sdp', e); p.rtcFailed = true; renderDevices(); }
}

function onIce(p, c) {
  if (!c) return;
  if (p.pc && p.pc.remoteDescription) p.pc.addIceCandidate(c).catch(() => {});
  else p.cands.push(c);
}

// ---------------------------------------------------------------- отправка

function sendJson(p, obj, via) {
  if (via === 'p2p' && direct(p)) { try { p.dc.send(JSON.stringify(obj)); return Promise.resolve(true); } catch (_) {} }
  return sig(p.id, obj, p);
}

// Куда слать: всем напрямую или через ретранслятор, если все устройства так достижимы; иначе — через
// ящик на GitHub (его заберут все, в том числе те, кого сейчас не видно); без GitHub — кому получится.
const reachable = (p) => direct(p) || (wsUp() && p.relay !== false);
function route() {
  const list = [...peers.values()];
  if (list.length && list.every(reachable)) return 'live';
  if (ghOn()) return 'gh';
  return list.some(reachable) ? 'live' : '';
}
const NO_ROUTE = 'Нет связи с другими устройствами. Откройте ссылку на другом устройстве или включите запасной путь через GitHub.';

function sendText(text) {
  text = String(text || '');
  if (!text.trim()) return false;
  const r = route();
  if (!r) { toast(NO_ROUTE); return false; }
  if (r === 'gh') {
    ghJson({ t: 'text', text }).then(() => toast('Текст в ящике на GitHub'), (e) => toast('GitHub: ' + e.message));
    addText(text, 'Вы', true, 'gh');
    return true;
  }
  for (const p of peers.values()) if (reachable(p)) sendJson(p, { t: 'text', text }, direct(p) ? 'p2p' : 'relay');
  addText(text, 'Вы', true);
  return true;
}

async function ghSendFile(f, id, item) {
  setVia(item, 'gh');
  item.via = 'gh';
  try {
    await ghJson({ t: 'file', id, name: f.name || 'файл', size: f.size, mime: f.type || '' });
    let seq = 0;
    for (let off = 0; off < f.size; off += GH_PART) {
      if (item.cancel) return;
      const data = new Uint8Array(await f.slice(off, off + GH_PART).arrayBuffer());
      const head = new Uint8Array(8 + data.length);
      const dv = new DataView(head.buffer);
      dv.setUint32(0, id); dv.setUint32(4, seq++);
      head.set(data, 8);
      await ghFrame(T_CHUNK, head);
      setProgress(item, Math.min(f.size, off + data.length) / Math.max(1, f.size));
    }
    finishItem(item, 'в ящике на GitHub: заберёт другое устройство');
  } catch (e) {
    failItem(item, 'GitHub: ' + e.message);
  }
}

let transferId = 0;
function sendFiles(files) {
  files = [...files].filter((f) => f && f.size >= 0);
  if (!files.length) return;
  const r = route();
  if (!r) { toast(NO_ROUTE); return; }
  for (const f of files) {
    const id = ++transferId;
    const item = addFile({ name: f.name || 'файл', size: f.size, mime: f.type, who: 'Вы', mine: true });
    item.tid = id;
    showReady(item, f);
    if (r === 'gh') { ghSendFile(f, id, item); continue; }
    const targets = [...peers.values()].filter(reachable);
    const progress = new Map(targets.map((p) => [p.id, 0]));
    item.cancel = false;
    const update = () => setProgress(item, Math.min(...progress.values()) / Math.max(1, f.size));
    Promise.all(targets.map((p) => sendFileTo(p, f, id, item, (n) => { progress.set(p.id, n); update(); })))
      .then((res) => {
        const ok = res.filter(Boolean).length;
        if (item.cancel) return;
        if (ok === targets.length) finishItem(item, `отправлено${targets.length > 1 ? ` на ${ok} устр.` : ''}`);
        else failItem(item, ok ? `дошло до ${ok} из ${targets.length}` : 'не отправлено');
      });
  }
}

async function sendFileTo(p, f, id, item, onProgress) {
  const via = direct(p) ? 'p2p' : 'relay';
  if (via === 'relay') {
    // получатель ещё не подключился к ретранслятору — подождать
    for (let i = 0; i < 75 && (!wsUp() || p.relay === false) && !direct(p); i++) await sleep(200);
    if (!direct(p) && (!wsUp() || p.relay === false)) return false;
  }
  item.via = via;
  setVia(item, via);
  const ok = await sendJson(p, { t: 'file', id, name: f.name || 'файл', size: f.size, mime: f.type || '' }, via);
  if (!ok) return false;
  const chunk = via === 'p2p' ? DC_CHUNK : WS_CHUNK;
  let seq = 0;
  for (let off = 0; off < f.size; off += chunk) {
    if (item.cancel || !peers.has(p.id)) return false;
    const data = new Uint8Array(await f.slice(off, off + chunk).arrayBuffer());
    const head = new Uint8Array(8 + data.length);
    const dv = new DataView(head.buffer);
    dv.setUint32(0, id); dv.setUint32(4, seq++);
    head.set(data, 8);
    if (via === 'p2p') {
      if (!direct(p)) return false;
      while (p.dc && p.dc.bufferedAmount > DC_HIGH) await new Promise((r) => { p.dc.onbufferedamountlow = () => { p.dc.onbufferedamountlow = null; r(); }; setTimeout(r, 500); });
      try { p.dc.send(head); } catch (_) { return false; }
    } else {
      while (ws && ws.bufferedAmount > WS_HIGH) await sleep(25);
      if (!(await wsSend(T_CHUNK, p.id, head))) return false;
    }
    onProgress(Math.min(f.size, off + data.length));
  }
  if (f.size === 0) onProgress(0);
  return true;
}

// ---------------------------------------------------------------- приём файлов

const incoming = new Map(); // from:id → { from, size, got, chunks, mime, name, item, done }

function startIncoming(p, m, via) {
  const size = Number(m.size);
  if (!Number.isSafeInteger(size) || size < 0 || !Number.isInteger(m.id)) return;
  const name = String(m.name || 'файл').replace(/[\\/\u0000-\u001f]/g, '_').slice(0, 200);
  const item = addFile({ name, size, mime: String(m.mime || ''), who: p.name, mine: false });
  setVia(item, via);
  const r = { from: p.id, size, got: 0, chunks: [], mime: String(m.mime || ''), name, item, done: false };
  incoming.set(p.id + ':' + m.id, r);
  if (size === 0) completeIncoming(r);
}

function onChunk(from, bytes) {
  if (bytes.length < 8) return;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, 8);
  const r = incoming.get(from + ':' + dv.getUint32(0));
  if (!r || r.done) return;
  const seq = dv.getUint32(4);
  if (r.chunks[seq]) return;
  const data = bytes.slice(8);
  r.chunks[seq] = data;
  r.got += data.length;
  setProgress(r.item, r.got / Math.max(1, r.size));
  if (r.got >= r.size) completeIncoming(r);
}

function completeIncoming(r) {
  r.done = true;
  const blob = new Blob(r.chunks, { type: r.mime || 'application/octet-stream' });
  r.chunks = [];
  r.item.blob = blob;
  showReady(r.item, blob);
  finishItem(r.item, 'получено');
  if (document.hidden) notify(`Файл: ${r.name}`);
}

// ---------------------------------------------------------------- лента

const feed = $('feed');
function card(who, mine) {
  const el = document.createElement('article');
  el.className = 'item glass';
  const meta = document.createElement('div');
  meta.className = 'meta';
  const w = document.createElement('span');
  w.className = 'who';
  w.textContent = mine ? 'Вы' : who;
  const t = document.createElement('span');
  t.textContent = new Date().toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit' });
  const sp = document.createElement('span');
  sp.className = 'spacer';
  const via = document.createElement('span');
  via.className = 'via';
  meta.append(w, t, sp, via);
  el.append(meta);
  feed.prepend(el);
  $('empty').classList.add('hidden');
  return el;
}

function button(text, cls, fn) {
  const b = document.createElement('button');
  b.type = 'button';
  b.className = cls + ' small';
  b.textContent = text;
  b.onclick = fn;
  return b;
}

const URL_RE = /^(https?:\/\/[^\s]+)$/i;
function addText(text, who, mine, via) {
  const el = card(who, mine);
  if (via) setVia({ el }, via);
  const body = URL_RE.test(text.trim()) ? document.createElement('a') : document.createElement('pre');
  if (body.tagName === 'A') { body.href = text.trim(); body.target = '_blank'; body.rel = 'noopener noreferrer'; body.className = 'lnk'; }
  body.textContent = text;
  const actions = document.createElement('div');
  actions.className = 'actions';
  actions.append(button('Копировать', 'main', () => copyText(text)));
  el.append(body, actions);
  if (!mine) {
    // получили — пробуем сразу положить в буфер (браузер разрешит, если вкладка в фокусе)
    if (document.hasFocus() && navigator.clipboard) navigator.clipboard.writeText(text).then(() => toast('Текст получен и скопирован'), () => toast('Пришёл текст'));
    else toast('Пришёл текст');
    if (document.hidden) notify('Текст: ' + text.slice(0, 80));
  }
}

function fmtSize(n) {
  if (n < 1024) return n + ' Б';
  if (n < 1024 ** 2) return (n / 1024).toFixed(n < 10240 ? 1 : 0) + ' КБ';
  if (n < 1024 ** 3) return (n / 1024 ** 2).toFixed(1) + ' МБ';
  return (n / 1024 ** 3).toFixed(2) + ' ГБ';
}

function addFile({ name, size, mime, who, mine }) {
  const el = card(who, mine);
  const row = document.createElement('div');
  row.className = 'file';
  const ico = document.createElement('div');
  ico.className = 'ico';
  ico.textContent = (/\.([a-z0-9]{1,4})$/i.exec(name) || [, 'файл'])[1];
  const nm = document.createElement('div');
  nm.className = 'nm';
  const b = document.createElement('b');
  b.textContent = name;
  const s = document.createElement('span');
  s.textContent = fmtSize(size);
  nm.append(b, s);
  row.append(ico, nm);
  const bar = document.createElement('div');
  bar.className = 'bar';
  const fill = document.createElement('i');
  bar.append(fill);
  const actions = document.createElement('div');
  actions.className = 'actions';
  el.append(row, bar, actions);
  const item = { el, fill, status: s, actions, name, size, mime, mine, ico };
  if (mine) actions.append(item.cancelBtn = button('Отменить', 'ghost', () => {
    item.cancel = true;
    for (const p of peers.values()) sendJson(p, { t: 'cancel', id: item.tid }, item.via);
    failItem(item, 'отменено');
  }));
  return item;
}

let rafPending = new Set(), raf = 0;
function setProgress(item, frac) {
  item.frac = Math.max(0, Math.min(1, frac));
  rafPending.add(item);
  if (!raf) raf = requestAnimationFrame(() => {
    raf = 0;
    for (const it of rafPending) {
      it.fill.style.width = (it.frac * 100).toFixed(1) + '%';
      if (!it.el.classList.contains('done') && !it.el.classList.contains('failed')) it.status.textContent = `${fmtSize(Math.round(it.size * it.frac))} из ${fmtSize(it.size)}`;
    }
    rafPending.clear();
  });
}

function setVia(item, via) {
  const v = item.el.querySelector('.via');
  if (v) v.textContent = via === 'p2p' ? 'напрямую' : via === 'mqtt' ? 'через брокер' : via === 'gh' ? 'через GitHub' : 'через ретранслятор';
}

function finishItem(item, text) {
  item.el.classList.add('done');
  item.status.textContent = `${fmtSize(item.size)} · ${text}`;
  if (item.cancelBtn) item.cancelBtn.remove();
}

function failItem(item, text) {
  item.el.classList.add('failed');
  item.status.textContent = `${fmtSize(item.size)} · ${text}`;
  if (item.cancelBtn) item.cancelBtn.remove();
}

function showReady(item, blob) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = item.name;
  a.className = 'main small';
  a.textContent = 'Скачать';
  a.style.textDecoration = 'none';
  if (!item.mine) item.actions.prepend(a);
  if (/^image\/(png|jpe?g|gif|webp|avif|bmp)$/.test(blob.type) && blob.size < 40 * 1024 * 1024) {
    const img = document.createElement('img');
    img.className = 'preview';
    img.src = url;
    img.alt = item.name;
    item.el.insertBefore(img, item.actions);
    if (window.ClipboardItem && navigator.clipboard && navigator.clipboard.write) {
      item.actions.append(button('Копировать картинку', 'ghost', async () => {
        try {
          const png = blob.type === 'image/png' ? blob : await toPng(img);
          await navigator.clipboard.write([new ClipboardItem({ 'image/png': png })]);
          toast('Картинка скопирована');
        } catch (_) { toast('Браузер не дал скопировать картинку'); }
      }));
    }
  } else if (!item.mine && (/^text\//.test(blob.type) || /\.(txt|md|json|csv|log)$/i.test(item.name)) && blob.size < 2 * 1024 * 1024) {
    item.actions.append(button('Копировать текст', 'ghost', async () => copyText(await blob.text())));
  }
}

function toPng(img) {
  return new Promise((res, rej) => {
    const c = document.createElement('canvas');
    c.width = img.naturalWidth; c.height = img.naturalHeight;
    c.getContext('2d').drawImage(img, 0, 0);
    c.toBlob((b) => (b ? res(b) : rej()), 'image/png');
  });
}

async function copyText(text) {
  try { await navigator.clipboard.writeText(text); toast('Скопировано'); }
  catch (_) {
    const t = document.createElement('textarea');
    t.value = text; document.body.append(t); t.select();
    try { document.execCommand('copy'); toast('Скопировано'); } catch (_) { toast('Не вышло скопировать'); }
    t.remove();
  }
}

// ---------------------------------------------------------------- шапка, ссылка, мелочи

let toastTimer = 0;
function toast(text) {
  const t = $('toast');
  t.textContent = text;
  t.classList.add('on');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('on'), 2200);
}

function notify(text) {
  try { if (window.Notification && Notification.permission === 'granted') new Notification('Буфер', { body: text, icon: 'icon.svg' }); } catch (_) {}
}

let pairOpen = null; // null — решает число устройств
function renderDevices() {
  const box = $('devices');
  box.textContent = '';
  if (!online()) {
    const d = document.createElement('span');
    d.className = 'dev off';
    d.innerHTML = '<i></i>';
    d.append('Нет связи с сервером, переподключаюсь…');
    box.append(d);
  } else if (!peers.size && !ghCfg) {
    const d = document.createElement('span');
    d.className = 'dev wait';
    d.innerHTML = '<i></i>';
    d.append('Жду другое устройство');
    box.append(d);
  }
  if (ghCfg) {
    const d = document.createElement('span');
    d.className = 'dev ' + (ghErr ? 'off' : 'p2p');
    d.innerHTML = '<i></i>';
    const sm = document.createElement('small');
    sm.textContent = ghErr || 'работает и без связи между устройствами';
    d.append('Ящик на GitHub ', sm);
    box.append(d);
  }
  for (const p of peers.values()) {
    const path = pathOf(p);
    const d = document.createElement('span');
    d.className = 'dev ' + path;
    d.innerHTML = '<i></i>';
    const s = document.createElement('small');
    s.textContent = path === 'p2p' ? 'напрямую' : path === 'relay' ? 'через ретранслятор' : path === 'off' ? (brokers.some((b) => b.ready) ? 'только текст: напрямую не вышло, ретранслятор недоступен' : 'нет пути') : 'соединяюсь…';
    d.append(p.name, ' ', s);
    box.append(d);
  }
  const show = pairOpen === null ? peers.size === 0 : pairOpen;
  $('pair').classList.toggle('hidden', !show);
  $('pairBtn').textContent = show ? 'Скрыть' : 'Подключить устройство';
  $('pairBtn').classList.toggle('hidden', peers.size === 0 && pairOpen === null);
}

async function enter(c) {
  gen++;
  clearTimeout(wsTimer);
  if (ws) { try { ws.onclose = null; ws.close(); } catch (_) {} ws = null; }
  for (const b of brokers) b.close();
  brokers = [];
  seen.clear();
  for (const p of [...peers.values()]) dropPeer(p);
  drop.stop();
  code = c;
  key = await deriveRoom(code);
  if (ghCfg) drop.start(key.room);
  history.replaceState(null, '', '#' + code);
  const link = location.origin + location.pathname + '#' + code;
  $('link').value = link;
  $('code').textContent = prettyCode(code);
  $('qr').innerHTML = qrSvg(link);
  renderGh();
  pairOpen = null;
  const topic = 'bufer/' + key.room;
  brokers = BROKERS.map((url) => broker(url, topic, (bytes) => receive(bytes, 'mqtt'), () => {
    sig('', hello({ ask: true }));
    renderDevices();
  }));
  wsOpen();
  renderDevices();
}

function bye() {
  for (const p of peers.values()) if (direct(p)) try { p.dc.send(JSON.stringify({ t: 'bye' })); } catch (_) {}
  sig('', { t: 'bye' });
}

// ---------------------------------------------------------------- события страницы

$('copyLink').onclick = () => copyText($('link').value);
$('pairBtn').onclick = () => { pairOpen = $('pair').classList.contains('hidden'); renderDevices(); };
$('newRoom').onclick = () => { bye(); enter(newCode()); };
$('joinForm').onsubmit = (e) => {
  e.preventDefault();
  const c = parseCode($('joinInput').value);
  if (!c) { toast('Это не похоже на код комнаты'); return; }
  $('joinInput').value = '';
  if (c !== code) { bye(); enter(c); }
};

const textEl = $('text');
function sendFromBox() {
  if (sendText(textEl.value)) textEl.value = '';
}
$('sendBtn').onclick = sendFromBox;
textEl.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) { e.preventDefault(); sendFromBox(); }
});
$('hint').textContent = /Mac|iPhone|iPad/.test(navigator.platform) ? '⌘↵ — отправить' : 'Ctrl+Enter — отправить';
$('fileInput').onchange = (e) => { sendFiles(e.target.files); e.target.value = ''; };
$('pasteBtn').onclick = async () => {
  try {
    if (navigator.clipboard.read) {
      const items = await navigator.clipboard.read();
      const files = [];
      for (const it of items) {
        const img = it.types.find((t) => t.startsWith('image/'));
        if (img) { const b = await it.getType(img); files.push(new File([b], 'картинка.' + img.split('/')[1], { type: img })); }
      }
      if (files.length) { sendFiles(files); return; }
    }
    const t = await navigator.clipboard.readText();
    if (t) sendText(t); else toast('Буфер пуст');
  } catch (_) { toast('Браузер не дал прочитать буфер — вставьте вручную'); }
};

// Вставка в любом месте страницы: файлы и картинки — сразу отправить; текст вне поля — тоже.
document.addEventListener('paste', (e) => {
  const dt = e.clipboardData;
  if (!dt) return;
  const files = [...dt.files];
  if (files.length) {
    e.preventDefault();
    sendFiles(files.map((f, i) => (f.name && f.name !== 'image.png' ? f : new File([f], `картинка-${Date.now()}${i ? '-' + i : ''}.${(f.type.split('/')[1] || 'png')}`, { type: f.type }))));
    return;
  }
  if (e.target === textEl || e.target.tagName === 'INPUT') return;
  const t = dt.getData('text/plain');
  if (t) { e.preventDefault(); sendText(t); }
});

let dragDepth = 0;
addEventListener('dragenter', (e) => { if ([...(e.dataTransfer?.types || [])].includes('Files')) { dragDepth++; $('drop').classList.add('on'); } });
addEventListener('dragleave', () => { if (--dragDepth <= 0) { dragDepth = 0; $('drop').classList.remove('on'); } });
addEventListener('dragover', (e) => e.preventDefault());
addEventListener('drop', (e) => {
  e.preventDefault();
  dragDepth = 0;
  $('drop').classList.remove('on');
  if (e.dataTransfer?.files?.length) sendFiles(e.dataTransfer.files);
});

// Ссылка с настройкой GitHub: #<код>&g=<владелец/репозиторий>:<токен> — запомнить и убрать из адреса.
function takeGhFromHash() {
  const m = /[#&]g=([^&#\s]+)/.exec(location.hash);
  if (!m) return;
  const cfg = parseGh(decodeURIComponent(m[1]));
  if (cfg) { setGh(cfg); toast('Запасной путь через GitHub включён'); }
  const c = parseCode(location.hash);
  history.replaceState(null, '', c ? '#' + c : location.pathname); // токен в адресе не оставлять
}

addEventListener('hashchange', () => {
  takeGhFromHash();
  const c = parseCode(location.hash);
  if (c && c !== code) { bye(); enter(c); }
});
addEventListener('pagehide', bye);

// поддержание связи, перекличка и уборка пропавших
setInterval(() => {
  if (wsUp()) { try { ws.send('ping'); } catch (_) {} }
}, 25000);
setInterval(() => {
  sig('', hello());
  const now = Date.now();
  for (const p of [...peers.values()]) if (!direct(p) && now - p.heard > 50000) dropPeer(p);
  renderDevices();
}, 15000);

document.addEventListener('click', () => {
  if (window.Notification && Notification.permission === 'default' && peers.size) Notification.requestPermission().catch(() => {});
}, { once: true });

// ---------------------------------------------------------------- настройка GitHub

function ghLink() {
  return `${location.origin}${location.pathname}#${code}&g=${ghCfg.repo}:${ghCfg.token}`;
}

function renderGh() {
  const on = !!ghCfg;
  $('ghBtn').textContent = on ? 'GitHub ✓' : 'GitHub';
  $('ghShare').classList.toggle('hidden', !on || !code);
  $('ghForm').classList.toggle('hidden', on);
  $('ghStatus').textContent = on ? `Включено: ${ghCfg.repo}.${ghErr ? ' ' + ghErr : ''}` : '';
  if (on && code) { try { $('ghQr').innerHTML = qrSvg(ghLink()); } catch (_) { $('ghQr').textContent = ''; } }
}

$('ghBtn').onclick = () => { $('ghPanel').classList.toggle('hidden'); renderGh(); };
$('ghForm').onsubmit = async (e) => {
  e.preventDefault();
  const cfg = parseGh(`${$('ghRepo').value.trim().replace(/^https:\/\/github\.com\//, '').replace(/\/$/, '')}:${$('ghToken').value.trim()}`);
  if (!cfg) { $('ghStatus').textContent = 'Нужны репозиторий вида владелец/имя и токен.'; return; }
  $('ghStatus').textContent = 'Проверяю…';
  const old = ghCfg;
  ghCfg = cfg;
  try {
    const r = await drop.check();
    $('ghToken').value = '';
    setGh(cfg);
    toast(r === 'ok' ? 'GitHub подключён' : 'GitHub подключён: ' + r.slice(4));
  } catch (err) {
    ghCfg = old;
    $('ghStatus').textContent = 'Не вышло: ' + err.message;
  }
};
$('ghCopy').onclick = () => copyText(ghLink());
$('ghOff').onclick = () => { setGh(null); toast('GitHub отключён на этом устройстве'); };

takeGhFromHash();
renderGh();
enter(parseCode(location.hash) || newCode());
