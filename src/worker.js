// Буфер — воркер: раздаёт страницу (public/) и держит комнаты.
//
// Комната, /r/<32 hex>, — Durable Object: до восьми WebSocket, каждое сообщение одного уходит
// остальным. Через комнату устройства сначала договариваются о прямом соединении (WebRTC),
// а если напрямую не вышло — через неё же идут текст и файлы. Название комнаты и ключ
// AES-GCM устройства выводят из ссылки (часть после #, на сервер она не попадает), так что
// воркер видит только случайное имя и запечатанные байты: прочитать или подменить содержимое
// он не может. Ничего не хранится: комната живёт, пока в ней кто-то есть.
import { DurableObject } from 'cloudflare:workers';

const MAX_MESSAGE = 1024 * 1024 - 1024;
const MAX_PEERS = 8;

export class Room extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    // поддержание связи без пробуждения комнаты
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong'));
  }

  async fetch() {
    if (this.ctx.getWebSockets().length >= MAX_PEERS) return new Response('Room is full', { status: 429 });
    const [client, server] = Object.values(new WebSocketPair());
    this.ctx.acceptWebSocket(server); // между сообщениями комната спит и ничего не стоит
    return new Response(null, { status: 101, webSocket: client });
  }

  webSocketMessage(ws, message) {
    if (typeof message === 'string' || message.byteLength > MAX_MESSAGE) return;
    for (const other of this.ctx.getWebSockets()) {
      if (other !== ws) { try { other.send(message); } catch (_) {} }
    }
  }

  webSocketClose(ws) { try { ws.close(1000, 'bye'); } catch (_) {} }
  webSocketError(ws) { try { ws.close(1011, 'error'); } catch (_) {} }
}

function originAllowed(origin, env, host) {
  if (!origin) return true; // не браузер (агент, MCP): ему подделывать нечего, ключа у воркера всё равно нет
  try { if (new URL(origin).host === host) return true; } catch (_) { return false; } // страница с того же адреса
  const list = (env.ORIGINS || '').split(/\s+/).filter(Boolean);
  if (list.includes(origin)) return true;
  if (/^https:\/\/bufer\.[a-z0-9-]+\.workers\.dev$/.test(origin)) return true;
  return /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const room = /^\/r\/([0-9a-f]{32})$/.exec(url.pathname);
    if (room) {
      if (request.headers.get('upgrade') !== 'websocket') return new Response('WebSocket only', { status: 426 });
      if (!originAllowed(request.headers.get('origin'), env, url.host)) return new Response('Origin not allowed', { status: 403 });
      return env.ROOMS.get(env.ROOMS.idFromName(room[1])).fetch(request);
    }
    return env.ASSETS.fetch(request);
  },
};
