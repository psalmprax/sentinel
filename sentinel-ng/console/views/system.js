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

export async function render(view, ctx) {
  ctx.setHeader('System', 'What is connected, what is shared with other banks, and how long data is kept', [
    h('button', { class: 'btn', onclick: () => render(view, ctx) }, icon('refresh'), 'Refresh'),
  ]);
  clear(view, skeletonRows(8));
  const rerender = () => render(view, ctx);
  try {
    const [integrations, consortium, retention] = await Promise.all([
      api('/v1/admin/integrations'), api('/v1/admin/consortium'), api('/v1/admin/compliance/retention'),
    ]);
    clear(view, h('div', { class: 'stack', style: { gap: '16px' } },
      integrationsPane(integrations, rerender),
      h('div', { class: 'overview-grid' }, consortiumPane(consortium, rerender), retentionPane(retention, rerender))));
  } catch (err) {
    clear(view, errorState(err, rerender));
  }
}
