// Буфер — временный буфер обмена между устройствами.
//
// Комната — 16 знаков после # в ссылке. Из них выводятся имя комнаты на воркере и ключ AES-GCM,
// а сама строка на сервер не уходит (часть после # браузер не отправляет). Устройства встречаются
// в комнате (WebSocket к Durable Object, src/worker.js), договариваются о прямом соединении WebRTC
// и шлют текст и файлы по каналу данных. Не вышло напрямую — то же самое идёт через комнату:
// каждое сообщение запечатано ключом комнаты, воркер передаёт его дальше, ничего не храня.

import { qrSvg } from './qr.js';

const ICE = [{ urls: ['stun:stun.l.google.com:19302', 'stun:stun.cloudflare.com:3478'] }];
const DIRECT_WAIT = 9000;       // столько ждём прямого соединения, потом считаем, что идём через ретранслятор
const DC_CHUNK = 60 * 1024;     // кусок файла по прямому каналу (Safari не любит больше 64 КБ)
const WS_CHUNK = 192 * 1024;    // кусок через ретранслятор
const DC_HIGH = 4 * 1024 * 1024;
const WS_HIGH = 2 * 1024 * 1024;
const T_JSON = 1, T_CHUNK = 2;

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
  const c = cleanCode(m ? m[1] : s);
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

// ---------------------------------------------------------------- комната на воркере

let sendChain = Promise.resolve();
function wsSend(type, to, payload) {
  const s = ws, k = key;
  if (!s || s.readyState !== WebSocket.OPEN || !k) return Promise.resolve(false);
  const p = sendChain.then(async () => {
    const plain = new Uint8Array(18 + payload.length);
    plain[0] = 1; plain[1] = type;
    plain.set(idBytes(me.id), 2);
    if (to) plain.set(idBytes(to), 10);
    plain.set(payload, 18);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: te.encode('bufer') }, k.aes, plain));
    const out = new Uint8Array(12 + ct.length);
    out.set(iv); out.set(ct, 12);
    if (s.readyState !== WebSocket.OPEN) return false;
    s.send(out);
    return true;
  }).catch(() => false);
  sendChain = p;
  return p;
}
const wsJson = (to, obj) => wsSend(T_JSON, to, te.encode(JSON.stringify(obj)));

let rxChain = Promise.resolve();
function wsReceive(bytes) {
  const k = key;
  rxChain = rxChain.then(async () => {
    if (k !== key || bytes.length < 12 + 18 + 16) return;
    let plain;
    try {
      plain = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.subarray(0, 12), additionalData: te.encode('bufer') }, k.aes, bytes.subarray(12)));
    } catch (_) { return; }
    if (plain[0] !== 1) return;
    const from = hex(plain.subarray(2, 10)), to = plain.subarray(10, 18);
    if (from === me.id) return;
    if (to.some((x) => x) && hex(to) !== me.id) return;
    const payload = plain.subarray(18);
    if (plain[1] === T_JSON) {
      let m;
      try { m = JSON.parse(td.decode(payload)); } catch (_) { return; }
      onMessage(from, m, 'relay');
    } else if (plain[1] === T_CHUNK) {
      onChunk(from, payload);
    }
  }).catch((e) => console.warn('Буфер:', e));
}

function wsOpen() {
  const mine = gen;
  const proto = location.protocol === 'https:' ? 'wss://' : 'ws://';
  const s = new WebSocket(proto + location.host + '/r/' + key.room);
  ws = s;
  s.binaryType = 'arraybuffer';
  s.onopen = () => {
    wsRetry = 0;
    wsJson('', { t: 'hello', name: me.name, ask: true });
    renderDevices();
  };
  s.onmessage = (e) => { if (typeof e.data !== 'string') wsReceive(new Uint8Array(e.data)); };
  s.onclose = () => {
    if (ws !== s || mine !== gen) return;
    renderDevices();
    wsTimer = setTimeout(wsOpen, Math.min(10000, 600 * 2 ** wsRetry++));
  };
}

// ---------------------------------------------------------------- устройства

function peerFor(id, name) {
  let p = peers.get(id);
  if (p) { if (name) p.name = String(name).slice(0, 60); return p; }
  p = { id, name: String(name || 'Устройство').slice(0, 60), pc: null, dc: null, heard: Date.now(), born: Date.now(), cands: [], transfers: 0 };
  peers.set(id, p);
  wsJson(id, { t: 'hello', name: me.name });
  if (me.id < id) startRtc(p, true);
  setTimeout(renderDevices, DIRECT_WAIT + 50);
  toast(`Подключилось: ${p.name}`);
  renderDevices();
  return p;
}

const direct = (p) => !!p.dc && p.dc.readyState === 'open';
const pathOf = (p) => (direct(p) ? 'p2p' : Date.now() - p.born < DIRECT_WAIT && !p.rtcFailed ? 'wait' : 'relay');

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
    const p = peerFor(from, m.name);
    p.heard = Date.now();
    if (known && m.ask) wsJson(from, { t: 'hello', name: me.name });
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
  pc.onicecandidate = (e) => { if (e.candidate) wsJson(p.id, { t: 'ice', c: e.candidate.toJSON() }); };
  pc.onconnectionstatechange = () => {
    if (pc.connectionState === 'failed') { p.rtcFailed = true; renderDevices(); }
  };
  if (offerer) {
    setupDc(p, pc.createDataChannel('bufer', { ordered: true }));
    pc.createOffer().then((o) => pc.setLocalDescription(o)).then(() => wsJson(p.id, { t: 'sdp', d: pc.localDescription.toJSON() })).catch(() => {});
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
      wsJson(p.id, { t: 'sdp', d: p.pc.localDescription.toJSON() });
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
  return wsJson(p.id, obj);
}

function sendText(text) {
  text = String(text || '');
  if (!text.trim()) return false;
  if (!peers.size) { toast('Сначала откройте ссылку на другом устройстве'); return false; }
  for (const p of peers.values()) sendJson(p, { t: 'text', text }, direct(p) ? 'p2p' : 'relay');
  addText(text, 'Вы', true);
  return true;
}

let transferId = 0;
function sendFiles(files) {
  files = [...files].filter((f) => f && f.size >= 0);
  if (!files.length) return;
  if (!peers.size) { toast('Сначала откройте ссылку на другом устройстве'); return; }
  for (const f of files) {
    const id = ++transferId;
    const item = addFile({ name: f.name || 'файл', size: f.size, mime: f.type, who: 'Вы', mine: true });
    item.tid = id;
    showReady(item, f);
    const targets = [...peers.values()];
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
  if (v) v.textContent = via === 'p2p' ? 'напрямую' : 'через ретранслятор';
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
  if (!ws || ws.readyState !== WebSocket.OPEN) {
    const d = document.createElement('span');
    d.className = 'dev off';
    d.innerHTML = '<i></i>';
    d.append('Нет связи с сервером, переподключаюсь…');
    box.append(d);
  } else if (!peers.size) {
    const d = document.createElement('span');
    d.className = 'dev wait';
    d.innerHTML = '<i></i>';
    d.append('Жду другое устройство');
    box.append(d);
  }
  for (const p of peers.values()) {
    const path = pathOf(p);
    const d = document.createElement('span');
    d.className = 'dev ' + path;
    d.innerHTML = '<i></i>';
    const s = document.createElement('small');
    s.textContent = path === 'p2p' ? 'напрямую' : path === 'relay' ? 'через ретранслятор' : 'соединяюсь…';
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
  for (const p of [...peers.values()]) dropPeer(p);
  code = c;
  key = await deriveRoom(code);
  history.replaceState(null, '', '#' + code);
  const link = location.origin + location.pathname + '#' + code;
  $('link').value = link;
  $('code').textContent = prettyCode(code);
  $('qr').innerHTML = qrSvg(link);
  pairOpen = null;
  wsOpen();
  renderDevices();
}

function bye() {
  if (ws && ws.readyState === WebSocket.OPEN) for (const p of peers.values()) if (direct(p)) try { p.dc.send(JSON.stringify({ t: 'bye' })); } catch (_) {}
  wsJson('', { t: 'bye' });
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

addEventListener('hashchange', () => {
  const c = parseCode(location.hash);
  if (c && c !== code) { bye(); enter(c); }
});
addEventListener('pagehide', bye);

// поддержание связи, перекличка и уборка пропавших
setInterval(() => {
  if (ws && ws.readyState === WebSocket.OPEN) { try { ws.send('ping'); } catch (_) {} }
}, 25000);
setInterval(() => {
  wsJson('', { t: 'hello', name: me.name });
  const now = Date.now();
  for (const p of [...peers.values()]) if (!direct(p) && now - p.heard > 50000) dropPeer(p);
  renderDevices();
}, 15000);

document.addEventListener('click', () => {
  if (window.Notification && Notification.permission === 'default' && peers.size) Notification.requestPermission().catch(() => {});
}, { once: true });

enter(parseCode(location.hash) || newCode());
