import { api } from '../../shared/api.js';
import { state } from '../state.js';
import { busy, clear, confirmDialog, errorState, field, fmt, formDialog, h, humanize, icon, relativeTime, skeletonRows, toast } from '../ui.js';

function modeBadge(item) {
  if (item.circuit === 'open') return h('span', { class: 'mode open' }, 'Unavailable');
  return h('span', { class: `mode ${item.mode}` }, item.mode === 'live' ? 'Live' : 'Simulated');
}

function integrationsPane(data, rerender) {
  const admin = state.can('admin');
  const rows = data.integrations.map((i) => {
    let action = null;
    if (admin && i.name === 'sms') {
      action = h('button', { class: 'btn sm', type: 'button' }, 'Send test SMS');
      action.addEventListener('click', async () => {
        const sent = await formDialog({
          title: 'Send a test SMS',
          description: i.mode === 'live' ? `Goes out through ${i.provider}.` : 'No SMS gateway is configured, so the message is only logged.',
          submitLabel: 'Send test SMS',
          fields: [field('Phone number', h('input', { class: 'input', name: 'phone', inputmode: 'tel', required: true, placeholder: '0803 123 4567' }))],
          onSubmit: (v) => api('/v1/admin/integrations/sms/test', { method: 'POST', body: { phone: v.phone } }),
        });
        if (sent) { toast(sent.simulated ? 'Logged only: no SMS gateway configured' : `Sent to ${sent.to}`); rerender(); }
      });
    }
    const health = i.last_error && (!i.last_success_at || i.last_error_at > i.last_success_at)
      ? h('span', { class: 'sub', style: { color: 'var(--risk-critical)' } }, `${relativeTime(i.last_error_at)}: ${i.last_error}`)
      : i.last_success_at ? h('span', { class: 'sub' }, `Last success ${relativeTime(i.last_success_at)}`)
        : h('span', { class: 'sub' }, i.mode === 'live' ? 'No calls yet' : 'Not connected');
    return h('tr', {},
      h('td', {}, h('span', { class: 'id' }, i.kind), h('span', { class: 'sub' }, i.detail)),
      h('td', {}, modeBadge(i), i.provider ? h('span', { class: 'sub' }, i.provider) : null),
      h('td', {}, health),
      h('td', { class: 'num' }, fmt.int(i.calls)),
      h('td', {}, h('div', { class: 'row-actions' }, action)));
  });
  const simulated = data.integrations.filter((i) => i.mode !== 'live').length;
  return h('section', { class: 'pane' },
    h('div', { class: 'pane-head' }, h('div', {}, h('h2', {}, 'Integrations'),
      h('p', { class: 'pane-sub' }, simulated
        ? `${simulated} of ${data.integrations.length} are simulated: their actions are recorded but nothing reaches the outside system. Configure them in the deployment environment.`
        : 'Every integration is live.'))),
    h('div', { class: 'table-wrap' }, h('table', { class: 'data' },
      h('thead', {}, h('tr', {}, h('th', {}, 'System'), h('th', {}, 'Mode'), h('th', {}, 'Health'), h('th', { class: 'num' }, 'Calls'), h('th', {}, ''))),
      h('tbody', {}, rows))));
}

function consortiumPane(c, rerender) {
  const admin = state.can('admin');
  const sync = admin && c.configured && c.peers.length ? h('button', { class: 'btn', type: 'button' }, icon('refresh'), 'Sync now') : null;
  sync?.addEventListener('click', () => busy(sync, async () => {
    try {
      const r = await api('/v1/admin/consortium/sync', { method: 'POST' });
      const added = r.results.reduce((n, x) => n + (x.added || 0), 0);
      const failed = r.results.filter((x) => x.error).length;
      toast(failed ? `${failed} peer(s) failed; see below` : `Synced: ${added} new indicator${added === 1 ? '' : 's'}`, { error: failed > 0 });
      rerender();
    } catch (err) { toast(err.message, { error: true }); }
  }));
  if (!c.configured) {
    return h('section', { class: 'pane' },
      h('div', { class: 'pane-head' }, h('h2', {}, 'Shared intelligence')),
      h('div', { class: 'pane-body narrative stack' },
        h('p', {}, 'Banks in a consortium warn each other about mule accounts and fraud devices. Only one-way hashes are exchanged: no account numbers, names or amounts leave the bank.'),
        h('p', { style: { color: 'var(--muted)' } }, 'Not configured. Set CONSORTIUM_MEMBER_ID, CONSORTIUM_KEY and CONSORTIUM_PEERS to join.')));
  }
  const received = Object.entries(c.received || {});
  return h('section', { class: 'pane' },
    h('div', { class: 'pane-head' }, h('div', {}, h('h2', {}, 'Shared intelligence'),
      h('p', { class: 'pane-sub' }, `Member ${c.member_id}. Using other banks' reports: ${c.using_indicators ? 'on' : 'off'}. Sharing ours: ${c.sharing ? 'on' : 'off'} (change under Rules & lab).`)), sync),
    h('div', { class: 'pane-body stack' },
      h('dl', { class: 'facts' },
        h('dt', {}, 'Indicators received'), h('dd', {}, fmt.int(c.received_total)),
        h('dt', {}, 'We contribute'), h('dd', {}, c.sharing ? `${fmt.int(c.contributing)} indicators` : 'Nothing (sharing is off)'),
        h('dt', {}, 'Feed signature'), h('dd', {}, c.signing ? 'Signed' : 'Not signed: set CONSORTIUM_SIGNING_SECRET')),
      c.peers.length
        ? h('ul', { class: 'flag-list' }, c.peers.map((p) => h('li', {},
          h('span', {}, `Bank ${p.id}`, h('span', { style: { display: 'block', color: p.last_error ? 'var(--risk-critical)' : 'var(--muted)', fontSize: '12.5px' } },
            p.last_error ? `Last sync failed: ${p.last_error}` : p.last_ingest ? `Last sync ${relativeTime(p.last_ingest)}` : 'Not synced yet')),
          h('strong', {}, fmt.int(Object.values((c.received || {})[p.id] || {}).reduce((a, b) => a + b, 0))))))
        : h('p', { style: { color: 'var(--muted)' } }, 'No peers configured.'),
      received.length ? h('p', { style: { color: 'var(--muted)', fontSize: 'var(--step--1)' } },
        received.map(([bank, cats]) => `Bank ${bank}: ${Object.entries(cats).map(([k, v]) => `${v} ${humanize(k).toLowerCase()}`).join(', ')}`).join('. ')) : null));
}

function retentionPane(r, rerender) {
  const admin = state.can('admin');
  const p = r.policy;
  const v = r.preview;
  const purge = admin && (v.transactions || v.session_signals) ? h('button', { class: 'btn danger', type: 'button' }, 'Delete expired records') : null;
  purge?.addEventListener('click', async () => {
    const ok = await confirmDialog({
      title: 'Delete expired records?',
      description: `${fmt.int(v.transactions)} transactions and ${fmt.int(v.session_signals)} session-signal batches past retention will be permanently deleted. Records under legal hold and the audit log are kept.`,
      confirmLabel: 'Delete records', danger: true,
    });
    if (!ok) return;
    await busy(purge, async () => {
      try {
        const done = await api('/v1/admin/compliance/retention/run', { method: 'POST', query: { dry_run: false } });
        toast(`Deleted ${fmt.int(done.transactions)} transactions and ${fmt.int(done.session_signals)} signal batches`);
        rerender();
      } catch (err) { toast(err.message, { error: true }); }
    });
  });
  return h('section', { class: 'pane' },
    h('div', { class: 'pane-head' }, h('div', {}, h('h2', {}, 'Data retention'),
      h('p', { class: 'pane-sub' }, 'Records are kept for five years, as the Money Laundering Act requires, then deleted, as the Nigeria Data Protection Act requires.')), purge),
    h('div', { class: 'pane-body stack' },
      h('dl', { class: 'facts' },
        h('dt', {}, 'Scoring records'), h('dd', {}, `${fmt.int(p.scoring_records_days)} days`),
        h('dt', {}, 'Session signals'), h('dd', {}, `${fmt.int(p.session_signals_days)} days`),
        h('dt', {}, 'Always kept'), h('dd', {}, [...p.legal_hold, ...p.never_purged].join('; '))),
      h('div', { class: `notice ${v.transactions || v.session_signals ? '' : 'info'}` },
        h('strong', {}, v.transactions || v.session_signals ? 'Records past retention' : 'Nothing past retention'),
        `${fmt.int(v.transactions)} transactions, ${fmt.int(v.session_signals)} session-signal batches; ${fmt.int(v.on_legal_hold)} old transactions on legal hold.`),
      h('p', { style: { color: 'var(--muted)', fontSize: 'var(--step--1)' } },
        'Data-subject requests: open the account under Entity profile and choose Export data.')));
}

const DEPENDENCY_LABEL = { redis: 'Redis (shared counters)', nats: 'NATS (events)', database: 'Database' };

/* Degraded mode: what is down, the policy applied meanwhile, and drills that rehearse an outage safely. */
function resiliencePane(d, rerender) {
  const admin = state.can('admin');
  const drill = admin ? h('button', { class: 'btn', type: 'button' }, 'Start a drill') : null;
  drill?.addEventListener('click', async () => {
    const started = await formDialog({
      title: 'Rehearse an outage',
      description: 'Scoring behaves as if the dependency were down for every bank, so the team can check holds, alerts and runbooks. The drill ends on its own.',
      submitLabel: 'Start drill',
      fields: [
        field('Dependency', h('select', { class: 'input', name: 'dependency' },
          Object.entries(DEPENDENCY_LABEL).filter(([k]) => k !== 'database').map(([k, v]) => h('option', { value: k }, v)))),
        field('Minutes', h('input', { class: 'input', name: 'minutes', type: 'number', min: 1, max: 60, value: 10, required: true })),
      ],
      onSubmit: (v) => api('/v1/admin/degraded/drills', { method: 'POST', body: { dependency: v.dependency, minutes: Number(v.minutes) } }),
    });
    if (started) { toast('Drill started'); rerender(); }
  });
  const drilling = (d.degraded || []).some((dep) => d[dep]?.drill_until);
  const stop = admin && drilling ? h('button', { class: 'btn', type: 'button' }, 'Stop drills') : null;
  stop?.addEventListener('click', () => busy(stop, async () => {
    try { await api('/v1/admin/degraded/drills', { method: 'DELETE' }); toast('Drills stopped'); rerender(); } catch (err) { toast(err.message, { error: true }); }
  }));
  const rows = Object.keys(DEPENDENCY_LABEL).map((dep) => {
    const x = d[dep] || {};
    const status = x.drill_until ? h('span', { class: 'mode open' }, `Drill until ${new Date(x.drill_until).toLocaleTimeString()}`)
      : x.up ? h('span', { class: 'mode live' }, 'Up') : h('span', { class: 'mode open' }, 'Down');
    return h('li', {}, h('span', {}, DEPENDENCY_LABEL[dep]), status);
  });
  const policy = d.policy === 'enforce'
    ? `While a dependency is down, payments above ${fmt.int(d.review_amount)} are held for review (reason Degraded shared state).`
    : 'While a dependency is down, decisions are only reported as degraded (policy "report").';
  return h('section', { class: 'pane' },
    h('div', { class: 'pane-head' }, h('div', {}, h('h2', {}, 'Resilience'), h('p', { class: 'pane-sub' }, policy)),
      h('div', { class: 'row-actions' }, stop, drill)),
    h('div', { class: 'pane-body' }, h('ul', { class: 'flag-list' }, rows)));
}

const CODE = /^[A-Z]{2}$/;
const codes = (text) => text.split(/[\s,]+/).map((c) => c.trim().toUpperCase()).filter(Boolean);

/* FATF lists used by wire scoring: their date, and an update after each plenary (February, June, October). */
function fatfPane(f, rerender) {
  const admin = state.can('admin');
  const update = admin ? h('button', { class: 'btn', type: 'button' }, 'Update lists') : null;
  update?.addEventListener('click', async () => {
    const saved = await formDialog({
      title: 'Update the FATF lists',
      description: 'Paste the country codes (ISO 3166-1, e.g. KP, IR) from the latest plenary statements. Every worker uses them within a minute.',
      submitLabel: 'Save lists',
      fields: [
        field('High-risk jurisdictions subject to a call for action', h('textarea', { class: 'textarea', name: 'cfa', required: true }, f.call_for_action.join(', '))),
        field('Jurisdictions under increased monitoring', h('textarea', { class: 'textarea', name: 'im' }, f.increased_monitoring.join(', '))),
        field('Date of the plenary statement', h('input', { class: 'input', name: 'as_of', type: 'date', required: true })),
      ],
      onSubmit: (v) => {
        const bad = [...codes(v.cfa), ...codes(v.im || '')].filter((c) => !CODE.test(c));
        if (bad.length) throw new Error(`Not two-letter country codes: ${bad.join(', ')}`);
        return api('/v1/admin/jurisdictions/fatf', { method: 'PUT', body: { call_for_action: codes(v.cfa), increased_monitoring: codes(v.im || ''), as_of: v.as_of } });
      },
    });
    if (saved) { toast('FATF lists updated'); rerender(); }
  });
  const source = { database: 'updated here', environment: 'from the deployment settings', 'built-in': 'shipped with this release' }[f.source] || f.source;
  return h('section', { class: 'pane' },
    h('div', { class: 'pane-head' }, h('div', {}, h('h2', {}, 'FATF lists'),
      h('p', { class: 'pane-sub' }, `As of ${f.as_of} (${source}). Wires to these countries add risk; a call for action blocks by default.`)), update),
    h('div', { class: 'pane-body stack' },
      f.stale ? h('div', { class: 'notice' }, h('strong', {}, 'These lists have missed a plenary'),
        `They are ${fmt.int(f.age_days)} days old. Update them from the latest FATF statements.`) : null,
      h('dl', { class: 'facts' },
        h('dt', {}, 'Call for action'), h('dd', {}, f.call_for_action.join(', ') || 'None'),
        h('dt', {}, 'Increased monitoring'), h('dd', {}, f.increased_monitoring.join(', ') || 'None'))));
}

/* Degraded mode and the FATF lists are deployment-wide: only platform operators (no bank) can see them, and
   asking without permission would end the session (a 403 signs out), so bank users never request them. */
const platformOperator = () => Boolean(state.me) && !state.me.tenant_id;

export async function render(view, ctx) {
  ctx.setHeader('System', 'What is up, what is connected, what is shared with other banks, and how long data is kept', [
    h('button', { class: 'btn', onclick: () => render(view, ctx) }, icon('refresh'), 'Refresh'),
  ]);
  clear(view, skeletonRows(8));
  const rerender = () => render(view, ctx);
  try {
    const [integrations, consortium, retention, degraded, fatf] = await Promise.all([
      api('/v1/admin/integrations'), api('/v1/admin/consortium'), api('/v1/admin/compliance/retention'),
      platformOperator() ? api('/v1/admin/degraded') : null,
      platformOperator() ? api('/v1/admin/jurisdictions/fatf') : null,
    ]);
    clear(view, h('div', { class: 'stack', style: { gap: '16px' } },
      degraded || fatf ? h('div', { class: 'overview-grid' }, degraded ? resiliencePane(degraded, rerender) : null, fatf ? fatfPane(fatf, rerender) : null) : null,
      integrationsPane(integrations, rerender),
      h('div', { class: 'overview-grid' }, consortiumPane(consortium, rerender), retentionPane(retention, rerender))));
  } catch (err) {
    clear(view, errorState(err, rerender));
  }
}
