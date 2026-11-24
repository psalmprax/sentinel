/* SentinelNG API client shared by the landing page and the analyst console.
 *
 * - Same-origin by default: the gateway (nginx) and the Vite dev server both
 *   proxy /v1 and /ws, so no host or port is hard-coded.
 * - The API key is entered by the analyst and kept in sessionStorage (or
 *   localStorage when "keep me signed in" is ticked). It is never baked into the bundle.
 */

const KEY_STORAGE = 'sentinel.apiKey';
const TOKEN_STORAGE = 'sentinel.ssoToken';
const BASE_STORAGE = 'sentinel.apiBase';

const envBase = (import.meta.env && import.meta.env.VITE_API_BASE) || '';
const devKey = (import.meta.env && import.meta.env.DEV && import.meta.env.VITE_SENTINEL_API_KEY) || '';

function read(key) {
  try {
    return sessionStorage.getItem(key) ?? localStorage.getItem(key);
  } catch {
    return null;
  }
}

function write(key, value, persist) {
  try {
    sessionStorage.removeItem(key);
    localStorage.removeItem(key);
    if (value) (persist ? localStorage : sessionStorage).setItem(key, value);
  } catch {
    /* storage unavailable (private mode): keep the value in memory only */
    memory[key] = value;
  }
}
const memory = {};

export const credentials = {
  get key() {
    return read(KEY_STORAGE) || memory[KEY_STORAGE] || (this.token ? '' : devKey) || '';
  },
  /** SSO access token (JWT). Kept for the browser session only. */
  get token() {
    const token = read(TOKEN_STORAGE) || memory[TOKEN_STORAGE] || '';
    if (!token) return '';
    try {
      const { exp } = JSON.parse(atob(token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')));
      if (exp && exp * 1000 < Date.now()) return '';
    } catch { /* opaque token: let the server decide */ }
    return token;
  },
  get signedIn() {
    return Boolean(this.key || this.token);
  },
  saveToken(token, base = '') {
    write(KEY_STORAGE, '', false);
    write(TOKEN_STORAGE, token, false);
    write(BASE_STORAGE, base.replace(/\/$/, ''), false);
  },
  get base() {
    return (read(BASE_STORAGE) || memory[BASE_STORAGE] || envBase || '').replace(/\/$/, '');
  },
  save({ key, base = '', persist = false }) {
    write(KEY_STORAGE, key, persist);
    write(BASE_STORAGE, base.replace(/\/$/, ''), persist);
  },
  clear() {
    write(KEY_STORAGE, '', false);
    write(TOKEN_STORAGE, '', false);
    write(BASE_STORAGE, '', false);
    delete memory[KEY_STORAGE];
    delete memory[TOKEN_STORAGE];
    delete memory[BASE_STORAGE];
  },
};

export class ApiError extends Error {
  constructor(status, detail, body) {
    super(detail || `Request failed (${status})`);
    this.status = status;
    this.body = body;
  }
}

function describe(body, status) {
  if (!body) return `Request failed (${status})`;
  if (typeof body.detail === 'string') return body.detail;
  if (Array.isArray(body.detail)) {
    // FastAPI validation errors
    return body.detail.map((d) => `${(d.loc || []).slice(1).join('.') || 'field'}: ${d.msg}`).join('; ');
  }
  if (Array.isArray(body.errors)) return body.errors.join('; ');
  return body.error || `Request failed (${status})`;
}

/**
 * Call the API. Throws ApiError with a human-readable message.
 * @param {string} path  e.g. "/v1/admin/overview"
 * @param {{method?: string, query?: object, body?: any, raw?: boolean, key?: string, base?: string, signal?: AbortSignal}} opts
 */
export async function api(path, opts = {}) {
  const { method = 'GET', query, body, raw = false, signal } = opts;
  const base = opts.base ?? credentials.base;
  const url = new URL(base + path, window.location.origin);
  if (query) {
    for (const [k, v] of Object.entries(query)) {
      if (v === undefined || v === null || v === '') continue;
      if (Array.isArray(v)) v.forEach((item) => url.searchParams.append(k, item));
      else url.searchParams.set(k, v);
    }
  }

  const headers = {};
  const key = opts.key ?? credentials.key;
  const token = opts.key ? '' : credentials.token;
  if (token) headers.Authorization = `Bearer ${token}`;
  else if (key) headers['X-Sentinel-Key'] = key;
  const isForm = typeof FormData !== 'undefined' && body instanceof FormData;
  if (body !== undefined && !isForm) headers['Content-Type'] = 'application/json';

  let response;
  try {
    response = await fetch(url, {
      method,
      headers,
      body: body === undefined ? undefined : isForm ? body : JSON.stringify(body),
      signal,
    });
  } catch (err) {
    if (err.name === 'AbortError') throw err;
    throw new ApiError(0, 'Cannot reach the SentinelNG API. Check that the backend is running.');
  }

  if (raw && response.ok) return response;

  const text = await response.text();
  let parsed = null;
  try {
    parsed = text ? JSON.parse(text) : null;
  } catch {
    if (response.ok) {
      // e.g. an HTML page from a misrouted proxy: never treat that as success
      throw new ApiError(response.status, 'The server did not return API data. Check the API address.');
    }
    parsed = { detail: text.slice(0, 300) };
  }

  if (!response.ok) {
    const error = new ApiError(response.status, describe(parsed, response.status), parsed);
    if (response.status === 401 || response.status === 403) {
      window.dispatchEvent(new CustomEvent('sentinel:unauthorized', { detail: error }));
    }
    throw error;
  }
  return parsed;
}

/** WebSocket URL for a path. The credential is not in it: URLs end up in proxy access logs. */
export function socketUrl(path) {
  const base = credentials.base || window.location.origin;
  const url = new URL(base + path, window.location.origin);
  url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
  return url.toString();
}

const base64url = (text) =>
  btoa(String.fromCharCode(...new TextEncoder().encode(text))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

/** Browsers cannot set headers on a WebSocket: the credential travels as a subprotocol instead. */
export function socketProtocols() {
  return ['sentinel.v1', credentials.token ? `token.${base64url(credentials.token)}` : `key.${base64url(credentials.key)}`];
}

/**
 * Resilient WebSocket: reconnects with backoff, keeps alive with pings.
 * @returns {{close: () => void}}
 */
export function liveSocket(path, { onMessage, onStatus }) {
  let ws;
  let closed = false;
  let attempt = 0;
  let pingTimer;

  const connect = () => {
    if (closed || !credentials.signedIn) return;
    ws = new WebSocket(socketUrl(path), socketProtocols());
    ws.onopen = () => {
      attempt = 0;
      onStatus?.('open');
      pingTimer = setInterval(() => ws.readyState === 1 && ws.send('ping'), 25000);
    };
    ws.onmessage = (event) => {
      if (event.data === 'pong') return;
      try {
        onMessage?.(JSON.parse(event.data));
      } catch {
        /* ignore non-JSON frames */
      }
    };
    ws.onclose = (event) => {
      clearInterval(pingTimer);
      onStatus?.('closed', event.code);
      if (closed || event.code === 4401) return;
      const delay = Math.min(30000, 1000 * 2 ** attempt++);
      setTimeout(connect, delay);
    };
  };
  connect();
  return {
    close() {
      closed = true;
      clearInterval(pingTimer);
      ws?.close();
    },
  };
}
