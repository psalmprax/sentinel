/* DOM helpers. Every piece of server data goes through textContent, never innerHTML. */

export function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key === 'class') el.className = value;
    else if (key === 'dataset') Object.assign(el.dataset, value);
    else if (key === 'style' && typeof value === 'object') Object.assign(el.style, value);
    else if (key.startsWith('on') && typeof value === 'function') el.addEventListener(key.slice(2), value);
    else if (value === true) el.setAttribute(key, '');
    else el.setAttribute(key, value);
  }
  append(el, children);
  return el;
}

function append(el, children) {
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
}

export function clear(el, ...children) {
  el.replaceChildren();
  append(el, children);
  return el;
}

const SVG_NS = 'http://www.w3.org/2000/svg';
export function s(tag, attrs = {}, ...children) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) if (v !== undefined && v !== null) el.setAttribute(k, v);
  for (const c of children.flat()) if (c) el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return el;
}

/* ---------- Icons (inline, stroke-based) ---------- */
const ICONS = {
  overview: 'M3 13h8V3H3zM13 21h8V11h-8zM3 21h8v-6H3zM13 3v6h8V3z',
  queue: 'M4 6h16M4 12h16M4 18h10',
  list: 'M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01',
  bolt: 'M13 2 3 14h9l-1 8 10-12h-9z',
  folder: 'M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z',
  sliders: 'M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6',
  key: 'M21 2l-2 2m-7.6 7.6a5.5 5.5 0 1 1-7.8 7.8 5.5 5.5 0 0 1 7.8-7.8zm0 0L15.5 7.5m0 0 3 3L22 7l-3-3m-3.5 3.5L19 4',
  scroll: 'M8 21h12a2 2 0 0 0 2-2v-2H10v2a2 2 0 1 1-4 0V5a2 2 0 1 0-4 0v3h4M19 17V5a2 2 0 0 0-2-2H4',
  download: 'M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3',
  refresh: 'M23 4v6h-6M1 20v-6h6M3.5 9a9 9 0 0 1 14.9-3.4L23 10M1 14l4.6 4.4A9 9 0 0 0 20.5 15',
  plus: 'M12 5v14M5 12h14',
  close: 'M18 6 6 18M6 6l12 12',
  menu: 'M3 6h18M3 12h18M3 18h18',
  copy: 'M9 9h11v11H9zM5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1',
  lock: 'M5 11h14v10H5zM8 11V7a4 4 0 0 1 8 0v4',
  home: 'M3 10.5 12 3l9 7.5V21h-6v-6H9v6H3z',
  inbox: 'M22 12h-6l-2 3h-4l-2-3H2M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z',
  network: 'M12 5a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM5 21a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM19 21a2 2 0 1 0 0-4 2 2 0 0 0 0 4zM12 5v6M12 11l-6 6M12 11l6 6',
  shieldList: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10zM9 10h6M9 14h4',
  pulse: 'M22 12h-4l-3 9L9 3l-3 9H2',
  upload: 'M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M17 8l-5-5-5 5M12 3v12',
  user: 'M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2M12 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8z',
  check: 'M20 6 9 17l-5-5',
  plug: 'M9 2v6M15 2v6M6 8h12v4a6 6 0 0 1-12 0zM12 18v4',
  login: 'M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4M10 17l5-5-5-5M15 12H3',
  badge: 'M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM19 8v4M19 16h.01',
};
export function icon(name) {
  return s('svg', { viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8',
    'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' }, s('path', { d: ICONS[name] || '' }));
}

export function shield(size = 26) {
  return s('svg', { width: size, height: size, viewBox: '0 0 32 32', 'aria-hidden': 'true' },
    s('path', { d: 'M16 2 4 6.5v8.2C4 22.3 9.2 28 16 30c6.8-2 12-7.7 12-15.3V6.5z', fill: '#0e7a5a' }),
    s('path', { d: 'M16 2v28c6.8-2 12-7.7 12-15.3V6.5z', fill: '#0a6349' }),
    s('path', { d: 'm11 16 3.5 3.5L21.5 12', fill: 'none', stroke: '#fff', 'stroke-width': '2.6',
      'stroke-linecap': 'round', 'stroke-linejoin': 'round' }));
}

/* ---------- Formatting ---------- */
// Amounts without a currency are in the deployment's reporting currency (from /v1/jurisdiction at sign-in).
let reportingCurrency = 'NGN';
export function setReportingCurrency(code) {
  if (typeof code === 'string' && /^[A-Z]{3}$/.test(code)) reportingCurrency = code;
}
export function getReportingCurrency() {
  return reportingCurrency;
}
const compact = new Intl.NumberFormat(undefined, { notation: 'compact', maximumFractionDigits: 1 });
const integer = new Intl.NumberFormat(undefined);

export function money(amount, currency) {
  if (amount === null || amount === undefined || Number.isNaN(Number(amount))) return '—';
  const code = currency || reportingCurrency;
  try {
    return new Intl.NumberFormat(undefined, { style: 'currency', currency: code, maximumFractionDigits: 0 }).format(amount);
  } catch {
    return `${integer.format(amount)} ${code}`;
  }
}
export const fmt = {
  int: (n) => (n === null || n === undefined ? '—' : integer.format(n)),
  compact: (n) => (n === null || n === undefined ? '—' : compact.format(n)),
  pct: (n) => (n === null || n === undefined ? '—' : `${Number(n).toFixed(1)}%`),
  score: (n) => (n === null || n === undefined ? '—' : Number(n).toFixed(0)),
};

export function relativeTime(value) {
  if (!value) return '—';
  // Server timestamps without an offset are UTC.
  const text = String(value);
  const date = new Date(/[zZ]|[+-]\d\d:?\d\d$/.test(text) || !text.includes('T') ? text : `${text}Z`);
  if (Number.isNaN(date.getTime())) return text;
  const diff = (Date.now() - date.getTime()) / 1000;
  if (diff < -45) {                       // future: expiries and deadlines
    const ahead = -diff;
    if (ahead < 3600) return `in ${Math.round(ahead / 60)} min`;
    if (ahead < 86400) return `in ${Math.round(ahead / 3600)} h`;
    return `on ${date.toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' })}`;
  }
  if (diff < 45) return 'just now';
  if (diff < 3600) return `${Math.round(diff / 60)} min ago`;
  if (diff < 86400) return `${Math.round(diff / 3600)} h ago`;
  return date.toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });
}

const ACRONYMS = new Set(['ussd', 'ip', 'ai', 'atm', 'pos', 'kyc', 'aml', 'mfa', 'api', 'sms', 'ngn', 'imei', 'bvn',
  'cbn', 'nibss', 'swift', 'vpn', 'pep', 'llm', 'sar', 'ato', 'id']);

export function humanize(key) {
  const text = String(key || '').replace(/_/g, ' ').toLowerCase()
    .replace(/\b[a-z]+\b/g, (w) => (ACRONYMS.has(w) ? w.toUpperCase() : w));
  return text.replace(/^\w/, (c) => c.toUpperCase());
}

export function debounce(fn, ms = 250) {
  let t;
  return (...args) => {
    clearTimeout(t);
    t = setTimeout(() => fn(...args), ms);
  };
}

/* ---------- Risk vocabulary ---------- */
export const ACTION_LABEL = {
  APPROVE: 'Approve',
  MANUAL_REVIEW: 'Manual review',
  MFA_REQUIRED: 'Step-up MFA',
  ACCOUNT_FREEZE: 'Freeze & block',
};

export function riskBadge(level) {
  const lvl = String(level || 'low').toLowerCase();
  return h('span', { class: `risk ${lvl}` }, humanize(lvl));
}

const INVESTIGATION_STATUS = {
  REVERSED_BY_ANALYST: ['reversed', 'Funds reversed'],
  DISMISSED_BY_ANALYST: ['dismissed', 'Dismissed'],
};
export function investigationStatus(status) {
  const [cls, label] = INVESTIGATION_STATUS[status] || ['pending', 'Awaiting decision'];
  return h('span', { class: `status ${cls}` }, label);
}

/**
 * The risk rail: a 0-100 track split into the live threshold bands with a marker
 * at the score. thresholds = {review, mfa, freeze}.
 */
export function riskRail(score, thresholds, { compact = false } = {}) {
  const t = { review: 30, mfa: 50, freeze: 80, ...(thresholds || {}) };
  const showMarker = score !== null && score !== undefined;
  const value = Math.max(0, Math.min(100, Number(score) || 0));
  const bands = [
    ['low', 0, t.review],
    ['medium', t.review, t.mfa],
    ['high', t.mfa, t.freeze],
    ['critical', t.freeze, 100],
  ];
  const label = showMarker ? `Risk score ${Math.round(value)} of 100`
    : `Decision bands: review from ${t.review}, step-up from ${t.mfa}, freeze from ${t.freeze}`;
  return h('div', { class: `risk-rail${compact ? ' compact' : ''}`, role: 'img', 'aria-label': label, title: label },
    h('div', { class: 'track' }, bands.map(([cls, from, to]) =>
      h('span', { class: `band ${cls}`, style: { width: `${Math.max(0, to - from)}%` } }))),
    showMarker ? h('div', { class: 'marker', style: { left: `${value}%` } },
      // Keep the number inside the track at the extremes
      h('b', { style: { transform: value > 96 ? 'translateX(-35%)' : value < 4 ? 'translateX(35%)' : 'none' } }, Math.round(value)),
      h('i')) : null,
    h('div', { class: 'ticks', 'aria-hidden': 'true' },
      [t.review, t.mfa, t.freeze].map((v) => h('span', { style: { left: `${v}%` } }, v))));
}

/** Render an LLM narrative safely: paragraphs and **bold** only. */
export function narrative(text) {
  const wrap = h('div', { class: 'narrative' });
  String(text || '').split(/\n{2,}/).forEach((raw) => {
    let para = raw.trim();
    const note = para.length > 2 && para.startsWith('_') && para.endsWith('_');
    if (note) para = para.slice(1, -1);
    const p = h('p', note ? { style: { color: 'var(--muted)', fontStyle: 'italic', fontSize: 'var(--step--1)' } } : {});
    para.split(/(\*\*[^*]+\*\*)/g).forEach((chunk) => {
      if (/^\*\*[^*]+\*\*$/.test(chunk)) p.append(h('strong', {}, chunk.slice(2, -2)));
      else if (chunk) p.append(document.createTextNode(chunk.replace(/\n/g, ' ')));
    });
    if (p.childNodes.length) wrap.append(p);
  });
  return wrap;
}

/* ---------- Feedback ---------- */
let toastHost;
export function toast(message, { error = false, timeout = 4000 } = {}) {
  if (!toastHost) {
    toastHost = h('div', { class: 'toasts', role: 'status', 'aria-live': 'polite' });
    document.body.append(toastHost);
  }
  const el = h('div', { class: `toast${error ? ' error' : ''}` }, message);
  toastHost.append(el);
  setTimeout(() => el.remove(), timeout);
}

export function emptyState(title, body, action) {
  return h('div', { class: 'empty' }, h('h3', {}, title), body ? h('p', {}, body) : null, action || null);
}

export function errorState(err, retry) {
  return h('div', { class: 'error-state', role: 'alert' },
    h('p', {}, err?.message || String(err)),
    retry ? h('button', { class: 'btn sm', style: { marginTop: '10px' }, onclick: retry }, 'Try again') : null);
}

export function skeletonRows(n = 5) {
  return h('div', { class: 'pane-body', style: { display: 'grid', gap: '12px' } },
    Array.from({ length: n }, (_, i) => h('div', { class: 'skeleton', style: { width: `${90 - i * 9}%` } })));
}

/** Mark a button busy while an async task runs. */
export async function busy(button, task) {
  const original = button.textContent;
  button.setAttribute('aria-busy', 'true');
  button.disabled = true;
  try {
    return await task();
  } finally {
    button.removeAttribute('aria-busy');
    button.disabled = false;
    if (button.textContent !== original && button.dataset.keepLabel !== 'true') button.textContent = original;
  }
}

/* ---------- Dialogs ---------- */
/**
 * Open a modal form. `fields` are DOM nodes; resolves with FormData values or null.
 * `onSubmit` may throw to keep the dialog open and show the error.
 */
export function formDialog({ title, description, fields, submitLabel = 'Save', danger = false, onSubmit, cancellable = true }) {
  return new Promise((resolve) => {
    const error = h('p', { class: 'callout', hidden: true, role: 'alert' });
    const submit = h('button', { class: `btn ${danger ? 'danger' : 'primary'}`, type: 'submit' }, submitLabel);
    const cancel = h('button', { class: 'btn', type: 'button', hidden: !cancellable }, 'Cancel');
    const form = h('form', { method: 'dialog' },
      h('div', { class: 'dialog-head' }, h('h2', {}, title), description ? h('p', {}, description) : null),
      h('div', { class: 'dialog-body' }, fields, error),
      h('div', { class: 'dialog-foot' }, cancel, submit));
    const dialog = h('dialog', { 'aria-label': title }, form);
    document.body.append(dialog);

    let result = null;
    cancel.addEventListener('click', () => dialog.close());
    dialog.addEventListener('close', () => {
      dialog.remove();
      resolve(result);
    });
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      const values = Object.fromEntries(new FormData(form).entries());
      form.querySelectorAll('input[type=checkbox]').forEach((c) => { if (c.name) values[c.name] = c.checked; });
      try {
        error.hidden = true;
        result = onSubmit ? await busy(submit, () => onSubmit(values)) : values;
        dialog.close();
      } catch (err) {
        error.textContent = err.message || String(err);
        error.hidden = false;
      }
    });
    dialog.showModal();
    form.querySelector('input, textarea, select')?.focus();
  });
}

export function confirmDialog({ title, description, confirmLabel = 'Confirm', danger = false }) {
  return formDialog({ title, description, fields: [], submitLabel: confirmLabel, danger }).then((v) => v !== null);
}

export function field(label, control, hint) {
  return h('label', { class: 'field' }, h('span', {}, label), control, hint ? h('small', {}, hint) : null);
}

/* ---------- Drawer ---------- */
const openOverlays = new Set();

/** Close drawers and dialogs, e.g. when navigating to another view. */
export function closeAllOverlays() {
  [...openOverlays].forEach((close) => close());
  document.querySelectorAll('dialog[open]').forEach((d) => d.close());
}

export function openDrawer({ title, subtitle, body, onClose }) {
  const scrim = h('div', { class: 'drawer-scrim' });
  const closeBtn = h('button', { class: 'btn ghost sm', 'aria-label': 'Close panel' }, icon('close'));
  const panel = h('aside', { class: 'drawer', role: 'dialog', 'aria-modal': 'true', 'aria-label': title },
    h('div', { class: 'drawer-head' },
      h('div', {}, h('h2', { style: { fontSize: 'var(--step-1)' } }, title),
        subtitle ? h('p', { style: { color: 'var(--muted)', fontSize: 'var(--step--1)', marginTop: '4px' } }, subtitle) : null),
      closeBtn),
    h('div', { class: 'drawer-body' }, body));
  const previous = document.activeElement;
  const close = () => {
    if (!openOverlays.has(close)) return;
    openOverlays.delete(close);
    panel.classList.remove('open');
    scrim.remove();
    document.removeEventListener('keydown', onKey);
    setTimeout(() => panel.remove(), 220);
    previous?.focus?.();
    onClose?.();
  };
  const onKey = (e) => { if (e.key === 'Escape') close(); };
  scrim.addEventListener('click', close);
  closeBtn.addEventListener('click', close);
  document.addEventListener('keydown', onKey);
  closeAllOverlays(); // one drawer at a time
  openOverlays.add(close);
  document.body.append(scrim, panel);
  requestAnimationFrame(() => panel.classList.add('open'));
  closeBtn.focus();
  return { close, panel };
}

export async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast('Copied to clipboard');
  } catch {
    toast('Copy failed. Select the text and copy it manually.', { error: true });
  }
}

/* ---------- Explainability ---------- */
/** Reason codes as a ranked list of contributions. */
export function reasonList(reasons, { limit = 8 } = {}) {
  const items = (reasons || []).filter((r) => r.points !== 0).slice(0, limit);
  if (!items.length) return h('p', { style: { color: 'var(--muted)' } }, 'No signals fired. The transaction matched the baseline.');
  const max = Math.max(...items.map((r) => Math.abs(r.points)), 1);
  return h('ul', { class: 'reasons' }, items.map((r) => h('li', { class: r.points < 0 ? 'neg' : '' },
    h('span', { class: 'pts' }, `${r.points > 0 ? '+' : ''}${Math.round(r.points)}`),
    h('div', {},
      h('strong', {}, humanize(r.code)),
      h('span', { class: 'why' }, r.description || ''),
      h('span', { class: 'bar' }, h('i', { style: { width: `${(Math.abs(r.points) / max) * 100}%` } }))))));
}

/** SLA state for an investigation. */
export function slaBadge(item) {
  if (!item?.sla_state) return null;
  if (item.sla_state === 'running') {
    const mins = Math.round((new Date(item.sla_due_at) - Date.now()) / 60000);
    return h('span', { class: `sla ${mins <= 5 ? 'soon' : ''}`, title: `Decide by ${new Date(item.sla_due_at).toLocaleTimeString()}` },
      mins <= 0 ? 'Due now' : `${mins} min left`);
  }
  if (item.sla_state === 'paused') {
    return h('span', { class: 'sla paused', title: item.paused_reason || 'Waiting on someone outside the team' }, 'Clock paused');
  }
  const label = { breached: item.escalated_at ? 'SLA breached, escalated' : 'SLA breached', met: 'Within SLA', missed: 'SLA missed' }[item.sla_state];
  return h('span', { class: `sla ${item.sla_state}` }, label);
}

export function entityLink(accountId) {
  return h('a', { href: `#/entity?id=${encodeURIComponent(accountId)}`, class: 'entity-link', title: 'Open entity profile' }, accountId);
}
