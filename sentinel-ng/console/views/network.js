import { api } from '../../shared/api.js';
import { clear, emptyState, entityLink, errorState, fmt, h, humanize, money, skeletonRows } from '../ui.js';

/* Network analytics: laundering shapes across the bank's own payments (mule chains, rings, fan-in and fan-out,
   structuring, rapid pass-through) and tightly linked groups of accounts. */

const PATTERN = {
  fraud_rings: ['Money going round in a circle', (p) => p.ring, (p) => money(p.total_circulated)],
  mule_chains: ['Money passed along a chain', (p) => p.chain, (p) => money(p.total_amount)],
  rapid_layering: ['Received and forwarded within minutes', (p) => [p.account_id], (p) => `${money(p.incoming_amount)} in, ${p.outgoing_count} payments out`],
  smurfing: ['Many payments just under reporting limits', (p) => [p.account_id], (p) => `${p.suspicious_transaction_count} payments, ${money(p.total_structured_amount)}`],
  fan_in: ['Collecting from many senders', (p) => [p.account_id], (p) => `${p.unique_senders} senders, ${money(p.total_amount_in)}`],
  fan_out: ['Paying out to many receivers', (p) => [p.account_id], (p) => `${p.unique_receivers} receivers, ${money(p.total_amount_out)}`],
};

function accounts(ids, sep = ' → ') {
  return h('span', {}, ids.slice(0, 6).flatMap((id, i) => [i ? sep : '', entityLink(id)]), ids.length > 6 ? ` +${ids.length - 6}` : '');
}

const key = (ids) => [...ids].sort().join(',');

export async function render(view, ctx) {
  let days = Number(ctx.params.get('days')) || 30;
  const period = h('select', { class: 'input', 'aria-label': 'Period' },
    [7, 30, 90].map((d) => h('option', { value: d, selected: d === days }, `Last ${d} days`)));
  ctx.setHeader('Network analytics', 'Laundering shapes in your payments, worst first', [period]);
  const body = h('div', { class: 'stack', style: { gap: '16px' } });
  clear(view, body);

  async function load() {
    clear(body, skeletonRows(6));
    try {
      const r = await api('/v1/admin/graph/analyze', { query: { days } });
      if (!r.total_edges) {
        clear(body, emptyState('No payments in this period', 'Scored payments build the network; it appears here as they arrive.'));
        return;
      }
      // A ring is also a chain of the same accounts: show it once, as the ring.
      const rings = new Set((r.patterns.fraud_rings || []).map((p) => key(p.ring)));
      const sections = Object.entries(PATTERN).map(([kind, [title, members, detail]]) => {
        const found = [...(r.patterns[kind] || [])]
          .filter((p) => kind !== 'mule_chains' || !rings.has(key(p.chain)))
          .sort((a, b) => (b.risk_score || 0) - (a.risk_score || 0));
        if (!found.length) return null;
        return h('section', { class: 'pane' },
          h('div', { class: 'pane-head' }, h('h2', {}, title), h('span', { class: 'muted' }, fmt.int(found.length))),
          h('div', { class: 'table-wrap' }, h('table', { class: 'data' },
            h('tbody', {}, found.slice(0, 25).map((p) => h('tr', {},
              h('td', {}, accounts(members(p))),
              h('td', {}, detail(p)),
              h('td', {}, h('span', { class: `status ${p.severity === 'CRITICAL' ? 'escalated' : 'pending'}` }, humanize(p.severity || ''))),
              h('td', { class: 'num' }, String(p.risk_score))))))));
      }).filter(Boolean);
      const groups = (r.communities?.communities || []).filter((c) => c.size >= 3).slice(0, 10);
      clear(body,
        h('dl', { class: 'facts pane', style: { padding: '14px 20px', margin: 0 } },
          h('dt', {}, 'Accounts'), h('dd', {}, fmt.int(r.total_nodes)),
          h('dt', {}, 'Payment links'), h('dd', {}, fmt.int(r.total_edges)),
          h('dt', {}, 'Accounts in a pattern'), h('dd', {}, fmt.int(r.flagged_account_count))),
        sections.length ? sections : emptyState('No laundering shapes found', `${fmt.int(r.total_nodes)} accounts checked over ${days} days.`),
        groups.length ? h('section', { class: 'pane' },
          h('div', { class: 'pane-head' }, h('div', {}, h('h2', {}, 'Tightly linked groups'),
            h('p', { class: 'pane-sub' }, 'Accounts that mostly pay each other, by the value moving inside the group.'))),
          h('div', { class: 'pane-body' }, h('ul', { class: 'flag-list' },
            groups.map((g) => h('li', {}, h('span', {}, accounts(g.members, ', '), h('span', { class: 'sub' }, ` ${g.size} accounts`)), h('strong', {}, money(g.internal_value)))))))
          : null);
    } catch (err) {
      clear(body, errorState(err, load));
    }
  }
  period.addEventListener('change', () => { days = Number(period.value); ctx.replaceParams({ days }); load(); });
  await load();
}
