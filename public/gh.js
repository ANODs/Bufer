// Почтовый ящик на GitHub — третий путь Буфера, когда ни напрямую, ни через ретранслятор не выходит
// (например, без VPN, когда Cloudflare и зарубежные брокеры режут, а GitHub открывается).
//
// Каждое сообщение — уже запечатанный ключом комнаты кадр (как у ретранслятора) — ложится отдельным
// файлом в приватный репозиторий: r/<комната>/<время>-<отправитель>-<номер>. Остальные устройства
// комнаты опрашивают папку (с ETag: пока ничего нового, GitHub отвечает 304 и лимит не тратится),
// забирают новые файлы, расшифровывают и удаляют. Что никто не забрал, удаляется через TTL.
// GitHub видит только шум и имена вида «время-случайный номер».
//
// Работает и в браузере, и в Node (MCP): только fetch и таймеры.

const API = 'https://api.github.com';
const POLL = 3000;
const TTL = 30 * 60 * 1000;

function b64encode(u8) {
  if (globalThis.Buffer) return Promise.resolve(globalThis.Buffer.from(u8.buffer, u8.byteOffset, u8.byteLength).toString('base64'));
  return new Promise((res, rej) => {
    const r = new FileReader();
    r.onload = () => res(String(r.result).slice(String(r.result).indexOf(',') + 1));
    r.onerror = () => rej(r.error);
    r.readAsDataURL(new Blob([u8]));
  });
}

export function parseGh(s) {
  const m = /^([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+):([A-Za-z0-9_]{20,255})$/.exec(String(s || '').trim());
  return m ? { repo: m[1], token: m[2] } : null;
}

// cfg() → { repo, token } или null; onFrame(bytes, name) → обработать кадр; mine(name) — свой ли файл.
export function createDrop({ cfg, onFrame, myId, seen, onError }) {
  let dir = '', etag = '', timer = 0, gen = 0, busy = false, n = 0, putChain = Promise.resolve(), swept = false;
  const pending = new Set(); // удаления в пути

  const headers = (c, extra) => ({ Authorization: `Bearer ${c.token}`, 'X-GitHub-Api-Version': '2022-11-28', ...extra });

  async function api(method, path, body, extra) {
    const c = cfg();
    if (!c) throw new Error('GitHub не настроен');
    for (let attempt = 0; ; attempt++) {
      let res;
      try {
        res = await fetch(`${API}/repos/${c.repo}${path ? '/' + path : ''}`, { // без «/» в конце: GitHub перенаправит, а браузер не пустит
          method,
          headers: headers(c, body ? { 'Content-Type': 'application/json', ...extra } : extra),
          body: body ? JSON.stringify(body) : undefined,
          ...(typeof window === 'undefined' ? {} : { cache: 'no-store' }), // в Node (undici) режима кэша нет
        });
      } catch (e) {
        // сеть мигнула — повторить, но недолго
        if (attempt < 4) { await new Promise((r) => setTimeout(r, 800 * (attempt + 1))); continue; }
        throw e;
      }
      // 409/422 — в ветку одновременно пишут другие; 5xx — GitHub подустал: повторить
      if ((res.status === 409 || res.status >= 500) && attempt < 4) { await new Promise((r) => setTimeout(r, 600 * (attempt + 1))); continue; }
      return res;
    }
  }

  async function poll() {
    const mine = gen;
    if (busy || !dir || !cfg()) return schedule();
    busy = true;
    try {
      const res = await api('GET', `contents/${dir}`, null, etag ? { 'If-None-Match': etag } : {});
      if (mine !== gen) return;
      if (res.status === 304 || res.status === 404) return;
      if (!res.ok) { onError && onError(`GitHub ответил ${res.status}`); return; }
      etag = res.headers.get('ETag') || '';
      const list = (await res.json()).filter((f) => f.type === 'file').sort((a, b) => (a.name < b.name ? -1 : 1));
      const now = Date.now();
      for (const f of list) {
        if (mine !== gen) return;
        const [ts, from] = f.name.split('-');
        if (now - Number(ts) > TTL) { del(f); continue; } // никто не забрал — убрать
        if (from === myId || seen.has(f.name)) continue;
        const raw = await api('GET', `git/blobs/${f.sha}`, null, { Accept: 'application/vnd.github.raw' });
        if (!raw.ok) continue;
        const bytes = new Uint8Array(await raw.arrayBuffer());
        seen.add(f.name);
        if (await onFrame(bytes, f.name)) del(f); // своё забрали — стираем сразу
      }
      onError && onError('');
    } catch (e) {
      onError && onError('GitHub недоступен: ' + (e && e.message || e));
    } finally {
      busy = false;
      schedule();
    }
  }

  function schedule() {
    clearTimeout(timer);
    if (dir) timer = setTimeout(poll, POLL);
  }

  function del(f, path = `${dir}/${f.name}`) {
    const p = api('DELETE', `contents/${path}`, { message: 'bufer: забрано', sha: f.sha }).catch(() => {});
    pending.add(p);
    p.finally(() => pending.delete(p));
  }

  // Раз за сессию: убрать то, что никто не забрал, во всех комнатах (в брошенных их никто не опрашивает).
  async function sweep() {
    if (swept) return;
    swept = true;
    try {
      const res = await api('GET', 'contents/r');
      if (!res.ok) return;
      const rooms = (await res.json()).filter((d) => d.type === 'dir').slice(0, 30);
      for (const d of rooms) {
        const r = await api('GET', `contents/r/${d.name}`);
        if (!r.ok) continue;
        for (const f of await r.json()) {
          if (f.type === 'file' && Date.now() - Number(f.name.split('-')[0]) > TTL) del(f, `r/${d.name}/${f.name}`);
        }
      }
    } catch (_) {}
  }

  return {
    start(room) { gen++; dir = 'r/' + room; etag = ''; poll(); setTimeout(sweep, 5000); },
    // дождаться удалений (перед выходом)
    async flush() { await putChain; await Promise.all([...pending]); },
    stop() { gen++; dir = ''; clearTimeout(timer); },
    poke() { clearTimeout(timer); poll(); },
    // Положить кадр в ящик. Загрузки идут по одной: так быстрее, чем толкаться в одну ветку.
    put(bytes) {
      const d = dir;
      const p = putChain.then(async () => {
        if (!d || d !== dir) return false;
        const name = `${String(Date.now()).padStart(13, '0')}-${myId}-${String(++n).padStart(6, '0')}`;
        const res = await api('PUT', `contents/${d}/${name}`, { message: 'bufer', content: await b64encode(bytes) });
        if (!res.ok) throw new Error(`GitHub ответил ${res.status}${res.status === 401 || res.status === 403 || res.status === 404 ? ': проверьте токен и репозиторий' : ''}`);
        return true;
      });
      putChain = p.catch(() => {});
      return p;
    },
    async check() {
      const res = await api('GET', '');
      if (res.status === 401) throw new Error('токен не подходит');
      if (res.status === 404) throw new Error('репозиторий не найден или токену он не виден');
      if (!res.ok) throw new Error('GitHub ответил ' + res.status);
      const info = await res.json();
      if (info.permissions && !info.permissions.push) throw new Error('у токена нет права записи в репозиторий');
      return info.private ? 'ok' : 'ok, но репозиторий публичный — лучше сделать приватным';
    },
  };
}
