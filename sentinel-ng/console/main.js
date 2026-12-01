import './console.css';
import { api, credentials, liveSocket } from '../shared/api.js';
import { completeSso, startSso } from './sso.js';
import { onStateChange, refreshPendingCount, refreshThresholds, refreshWhoami, state } from './state.js';
import { clear, closeAllOverlays, field, h, icon, riskRail, setReportingCurrency, shield, toast } from './ui.js';

const ROUTES = {
  overview: { label: 'Overview', icon: 'overview', load: () => import('./views/overview.js') },
  investigations: { label: 'Investigations', icon: 'queue', load: () => import('./views/investigations.js'), badge: true },
  transactions: { label: 'Transactions', icon: 'list', load: () => import('./views/transactions.js') },
  score: { label: 'Score a transaction', icon: 'bolt', load: () => import('./views/score.js'), scope: 'score' },
  cases: { label: 'Cases', icon: 'folder', load: () => import('./views/cases.js') },
  claims: { label: 'Disputes', icon: 'inbox', load: () => import('./views/claims.js') },
  holds: { label: 'Held payments', icon: 'lock', load: () => import('./views/holds.js') },
  recovery: { label: 'Recovery holds', icon: 'lock', load: () => import('./views/recovery.js') },
  access: { label: 'Sign-in risk', icon: 'login', load: () => import('./views/access.js') },
  network: { label: 'Network analytics', icon: 'network', load: () => import('./views/network.js') },
  insider: { label: 'Insider leads', icon: 'badge', load: () => import('./views/insider.js'), scope: 'admin' },
  entity: { label: 'Entity profile', icon: 'network', load: () => import('./views/entity.js'), hidden: true },
  rules: { label: 'Rules & lab', icon: 'sliders', load: () => import('./views/rules.js'), group: 'Administration' },
  lists: { label: 'Lists', icon: 'shieldList', load: () => import('./views/lists.js') },
  model: { label: 'Model health', icon: 'pulse', load: () => import('./views/model.js') },
  system: { label: 'System', icon: 'plug', load: () => import('./views/system.js') },
  keys: { label: 'API keys', icon: 'key', load: () => import('./views/keys.js'), scope: 'admin' },
  audit: { label: 'Audit log', icon: 'scroll', load: () => import('./views/audit.js') },
};

const ANALYST_KEY = 'sentinel.analyst';
const app = document.getElementById('app');

function analystName() {
  try {
    return localStorage.getItem(ANALYST_KEY) || '';
  } catch {
    return '';
  }
}

/* ---------------------------------------------------------------- Sign-in */
function renderSignIn(message) {
  document.title = 'Sign in · SentinelNG Console';
  const key = h('input', { class: 'input', name: 'key', type: 'password', required: true, autocomplete: 'current-password', placeholder: 'sk_… or deployment key' });
  const name = h('input', { class: 'input', name: 'analyst', required: true, autocomplete: 'name', value: analystName(), placeholder: 'e.g. Adaeze Okafor' });
  const base = h('input', { class: 'input', name: 'base', value: credentials.base, placeholder: 'Same origin' });
  const persist = h('input', { type: 'checkbox', name: 'persist' });
  const submit = h('button', { class: 'btn primary', type: 'submit', style: { minHeight: '42px' } }, 'Sign in');
  const error = h('p', { class: 'callout', role: 'alert', hidden: !message }, message || '');

  const form = h('form', { novalidate: true },
    h('div', {}, h('h2', {}, 'Sign in to the console'),
      h('p', { class: 'hint', style: { marginTop: '6px' } }, 'Use the API key issued to you by your SentinelNG administrator.')),
    error,
    field('Your name', name, 'Recorded against every decision you make.'),
    field('API key', key),
    h('details', {}, h('summary', { style: { cursor: 'pointer', color: 'var(--muted)', fontSize: 'var(--step--1)' } }, 'Connection settings'),
      h('div', { style: { marginTop: '10px' } }, field('API address', base, 'Leave empty when the console is served by the SentinelNG gateway.'))),
    h('label', { class: 'check' }, persist, 'Keep me signed in on this device'),
    submit);

  // Offer single sign-on when the server has it configured.
  const ssoSlot = h('div', { hidden: true, style: { display: 'grid', gap: '12px' } });
  api('/v1/auth/config', { key: '' }).then(({ sso }) => {
    if (!sso?.enabled) return;
    const btn = h('button', { class: 'btn primary', type: 'button', style: { minHeight: '42px' } },
      `Sign in with ${sso.display_name || 'single sign-on'}`);
    btn.addEventListener('click', () => startSso(sso).catch((err) => { error.textContent = err.message; error.hidden = false; }));
    clear(ssoSlot, btn, h('p', { class: 'hint', style: { textAlign: 'center' } }, 'or use an API key'));
    ssoSlot.hidden = false;
    form.insertBefore(ssoSlot, form.children[2]);
  }).catch(() => {});

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (!name.value.trim() || !key.value.trim()) {
      error.textContent = 'Enter your name and API key.';
      error.hidden = false;
      return;
    }
    submit.disabled = true;
    submit.textContent = 'Checking key…';
    try {
      await api('/v1/auth/whoami', { key: key.value.trim(), base: base.value.trim().replace(/\/$/, '') });
      credentials.save({ key: key.value.trim(), base: base.value.trim(), persist: persist.checked });
      try { localStorage.setItem(ANALYST_KEY, name.value.trim()); } catch { /* ignore */ }
      boot();
    } catch (err) {
      error.textContent = err.status === 403 ? 'That API key was not accepted. Check it and try again.' : err.message;
      error.hidden = false;
      submit.disabled = false;
      submit.textContent = 'Sign in';
    }
  });

  clear(app, h('main', { class: 'signin' },
    h('section', { class: 'signin-art' },
      h('div', { class: 'wordmark', style: { padding: 0 } }, shield(30), h('div', {}, h('strong', {}, 'SentinelNG'), h('span', {}, 'Analyst console'))),
      h('div', {},
        h('h1', {}, 'Every flagged naira, in front of the right analyst.'),
        h('p', {}, 'Review AI investigations, reverse confirmed fraud, and tune the engine that scores every transfer across your channels.'),
        riskRail(86, { review: 30, mfa: 50, freeze: 80 })),
      h('p', { style: { fontSize: 'var(--step--1)', color: 'var(--ink-muted)' } }, 'Access is logged. Use only the key issued to you.')),
    h('section', { class: 'signin-form' }, form)));
  (name.value ? key : name).focus();
}

/* ---------------------------------------------------------------- Shell */
let cleanup = null;
let shell = null;

function parseHash() {
  const raw = window.location.hash.replace(/^#\/?/, '') || 'overview';
  const [path, query = ''] = raw.split('?');
  return { name: ROUTES[path] ? path : 'overview', params: new URLSearchParams(query) };
}

function buildShell() {
  const navLinks = {};
  const nav = h('nav', { class: 'nav', 'aria-label': 'Console sections' });
  for (const [name, route] of Object.entries(ROUTES)) {
    if (route.hidden || (route.scope && !state.can(route.scope))) continue;
    if (route.group) nav.append(h('div', { class: 'nav-group' }, route.group));
    const count = route.badge ? h('span', { class: 'count', hidden: true }) : null;
    const link = h('a', { href: `#/${name}` }, icon(route.icon), route.label, count);
    link.addEventListener('click', () => shellEl.classList.remove('nav-open'));
    navLinks[name] = { link, count };
    nav.append(link);
  }

  const liveDot = h('span', { class: 'dot' });
  const liveText = h('span', {}, 'Connecting…');
  const signOut = h('button', { type: 'button' }, 'Sign out');
  signOut.addEventListener('click', () => {
    socket?.close();
    shell = null;
    credentials.clear();
    renderSignIn();
  });

  const title = h('h1', {}, '');
  const sub = h('p', { class: 'sub' }, '');
  const actions = h('div', { class: 'actions' });
  const menuBtn = h('button', { class: 'btn ghost menu-btn', 'aria-label': 'Open navigation' }, icon('menu'));
  const view = h('div', { class: 'view', id: 'view', tabindex: '-1' });

  const shellEl = h('div', { class: 'shell' },
    h('aside', { class: 'rail' },
      h('a', { class: 'wordmark', href: '#/overview' }, shield(28), h('div', {}, h('strong', {}, 'SentinelNG'), h('span', {}, 'Analyst console'))),
      nav,
      h('div', { class: 'rail-foot' },
        h('div', { class: 'conn' }, liveDot, liveText),
        h('div', {}, `Signed in as ${analystName() || state.me?.name || 'analyst'}`,
          state.me?.scopes ? h('span', { style: { display: 'block', color: 'var(--ink-muted)' } },
            `Access: ${state.me.scopes.includes('*') ? 'full' : state.me.scopes.join(', ')}`) : null),
        h('a', { href: '/', style: { color: 'var(--ink-muted)' } }, 'Back to the public site'),
        signOut)),
    h('div', { class: 'main' },
      h('header', { class: 'topbar' },
        h('div', { style: { display: 'flex', gap: '10px', alignItems: 'center' } }, menuBtn, h('div', {}, title, sub)),
        actions),
      h('main', {}, view)));
  menuBtn.addEventListener('click', () => shellEl.classList.toggle('nav-open'));

  onStateChange((s) => {
    const { count } = navLinks.investigations;
    count.textContent = s.pendingCount > 99 ? '99+' : String(s.pendingCount);
    count.hidden = !s.pendingCount;
    count.setAttribute('aria-label', `${s.pendingCount} awaiting decision`);
  });

  return {
    el: shellEl,
    view,
    navLinks,
    setHeader(t, s = '', acts = []) {
      title.textContent = t;
      sub.textContent = s;
      clear(actions, acts);
      document.title = `${t} · SentinelNG Console`;
    },
    setLive(on) {
      liveDot.className = `dot ${on ? 'on' : 'off'}`;
      liveText.textContent = on ? 'Live feed connected' : 'Live feed reconnecting';
    },
  };
}

async function route() {
  if (!shell) return;
  const { name, params } = parseHash();
  const activeNav = name === 'entity' ? 'transactions' : name;
  for (const [key, { link }] of Object.entries(shell.navLinks)) {
    if (key === activeNav) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  if (typeof cleanup === 'function') cleanup();
  cleanup = null;
  closeAllOverlays();
  shell.setHeader(ROUTES[name].label);

  const ctx = {
    params,
    analyst: analystName(),
    setHeader: shell.setHeader,
    replaceParams(values) {
      const qs = new URLSearchParams(Object.entries(values).filter(([, v]) => v !== '' && v !== null && v !== undefined));
      const next = `#/${name}${qs.toString() ? `?${qs}` : ''}`;
      if (window.location.hash !== next) history.replaceState(null, '', next);
    },
  };
  if (ROUTES[name].scope && !state.can(ROUTES[name].scope)) {
    clear(shell.view, h('div', { class: 'empty' }, h('h3', {}, 'Not available with your access'),
      h('p', {}, `${ROUTES[name].label} needs the ${ROUTES[name].scope} permission. Ask your SentinelNG administrator.`)));
    return;
  }
  try {
    const mod = await ROUTES[name].load();
    cleanup = await mod.render(shell.view, ctx);
  } catch (err) {
    console.error(err);
    toast(`Could not open ${ROUTES[name].label}: ${err.message}`, { error: true });
  }
  shell.view.focus({ preventScroll: true });
}

let socket = null;
let pendingTimer;

function connectLiveFeed() {
  socket?.close();
  socket = liveSocket('/ws/dashboard', {
    onStatus: (status) => shell?.setLive(status === 'open'),
    onMessage: (event) => {
      window.dispatchEvent(new CustomEvent('sentinel:event', { detail: event }));
      if (event.type === 'INVESTIGATION_COMPLETED' || event.type === 'FRAUD_ALERT') {
        clearTimeout(pendingTimer);
        pendingTimer = setTimeout(refreshPendingCount, 800);
      }
    },
  });
}

async function boot() {
  try {
    const token = await completeSso();
    if (token) credentials.saveToken(token, credentials.base);
  } catch (err) {
    renderSignIn(err.message);
    return;
  }
  if (!credentials.signedIn) {
    renderSignIn();
    return;
  }
  await refreshWhoami();
  if (state.me?.kind === 'oidc' && state.me.name) {
    try { localStorage.setItem(ANALYST_KEY, state.me.name); } catch { /* ignore */ }
  }
  shell = buildShell();
  clear(app, shell.el);
  connectLiveFeed();
  await Promise.all([refreshThresholds(), refreshJurisdiction()]);
  refreshPendingCount();
  route();
}

async function refreshJurisdiction() {
  try {
    const info = await api('/v1/jurisdiction');
    setReportingCurrency(info.reporting_currency);
    state.jurisdiction = info;
  } catch {
    /* keep the default currency */
  }
}

window.addEventListener('hashchange', route);
window.addEventListener('sentinel:unauthorized', () => {
  if (!shell) return;
  shell = null;
  socket?.close();
  credentials.clear();
  renderSignIn('Your session has ended or the key was revoked. Sign in again.');
});
setInterval(() => shell && refreshPendingCount(), 30000);

boot();
