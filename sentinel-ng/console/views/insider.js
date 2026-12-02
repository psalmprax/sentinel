import { api } from '../../shared/api.js';
import { state } from '../state.js';
import { busy, clear, emptyState, entityLink, errorState, h, humanize, openDrawer, skeletonRows, toast } from '../ui.js';

/* Insider leads: staff whose audit trail shows the patterns behind inside jobs (accounts they touched becoming
   fraud victims, bulk exports, self-dealing...). Leads for an investigator, never an action against anyone. */

const FINDING = {
  CHANGED_THEN_DEFRAUDED: 'Changed contact details on accounts that were then defrauded',
  TOUCHED_THEN_DEFRAUDED: 'Looked up or changed accounts that were then defrauded',
  LOOKUP_VOLUME_ANOMALY: 'Far more customer lookups than peers',
  OVERRIDE_ANOMALY: 'Far more overrides than peers',
  BULK_EXPORT: 'Bulk export of customer records',
  OFF_HOURS_ACCESS: 'Much of the activity at night',
  SELF_DEALING: 'Activity on their own or a relative’s account',
  STAFF_WATCHLIST: 'On the staff watch list',
};

function evidence(f) {
  const e = f.evidence || {};
  if (e.accounts) return h('ul', { class: 'flag-list' }, e.accounts.map((a) => h('li', {},
    h('span', {}, entityLink(a.account_id), h('span', { class: 'sub' }, `${humanize(a.event_type)}, ${a.days_before_fraud} days before the fraud (event ${a.event_id})`)))));
  if (e.events) return h('p', { class: 'muted' }, e.events.map((x) => [x.account_id, x.records && `${x.records} records`, `event ${x.event_id}`].filter(Boolean).join(', ')).join('; '));
  const pairs = Object.entries(e).map(([k, v]) => `${humanize(k)}: ${v}`);
  return pairs.length ? h('p', { class: 'muted' }, pairs.join(' · ')) : null;
}

function leadDrawer(lead, reload) {
  const open = h('button', { class: 'btn primary', type: 'button' }, 'Open an investigation case');
  const drawer = openDrawer({
    title: `Staff ${lead.staff_id}`,
    subtitle: `Score ${lead.risk_score} · ${lead.events} audit events in ${lead.window_days} days`,
    body: h('div', {},
      h('div', { class: 'section' }, h('h3', {}, 'Findings'),
        lead.findings.map((f) => h('div', { class: 'section', style: { paddingLeft: 0, paddingRight: 0 } },
          h('strong', {}, FINDING[f.code] || humanize(f.code)), h('span', { class: 'sub' }, ` +${f.points}`), evidence(f)))),
      h('p', { class: 'muted', style: { margin: '12px 20px' } },
        'Check the evidence against the core-banking audit trail before acting. The case is visible to your bank’s investigators only.'),
      h('div', { class: 'section decision' }, open)),
  });
  open.addEventListener('click', () => busy(open, async () => {
    try {
      const r = await api(`/v1/insider-score/${encodeURIComponent(lead.staff_id)}/case`, { method: 'POST', query: { days: lead.window_days, tenant_id: lead.tenant_id || undefined } });
      toast(r.created ? `Case ${r.case_id} opened` : `Case ${r.case_id} is already open for this staff member`);
      drawer.close();
      window.location.hash = '#/cases';
    } catch (err) {
      toast(err.message, { error: true });
      if (err.status === 409) { drawer.close(); reload(); }
    }
  }));
}

export async function render(view, ctx) {
  let days = Number(ctx.params.get('days')) || 30;
  const period = h('select', { class: 'input', 'aria-label': 'Period' },
    [7, 30, 90].map((d) => h('option', { value: d, selected: d === days }, `Last ${d} days`)));
  ctx.setHeader('Insider leads', 'Staff whose activity matches inside-job patterns, compared with their peers', [period]);
  const pane = h('section', { class: 'pane' });
  clear(view, pane);

  async function load() {
    clear(pane, skeletonRows(5));
    try {
      const out = await api('/v1/insider-leads', { query: { days } });
      if (!out.leads.length) {
        clear(pane, emptyState(out.staff_with_activity ? 'No leads' : 'No staff activity received',
          out.staff_with_activity
            ? `${out.staff_with_activity} staff members were active in the last ${days} days; none matches an insider pattern.`
            : 'Send core-banking and back-office audit events to POST /v1/staff-activity to see leads here.'));
        return;
      }
      clear(pane, h('div', { class: 'table-wrap' }, h('table', { class: 'data' },
        h('thead', {}, h('tr', {}, ['Staff member', 'Status', 'Findings', 'Score'].map((c, i) => h('th', { scope: 'col', class: i === 3 ? 'num' : undefined }, c)))),
        h('tbody', {}, out.leads.map((lead) => {
          const tr = h('tr', { class: 'clickable', tabindex: 0 },
            h('td', {}, h('span', { class: 'id' }, lead.staff_id), h('span', { class: 'sub' }, `${lead.events} event${lead.events === 1 ? '' : 's'}`)),
            h('td', {}, h('span', { class: `status ${lead.status === 'FLAGGED' ? 'escalated' : 'pending'}` }, humanize(lead.status))),
            h('td', {}, lead.findings.map((f) => h('span', { class: 'chip' }, FINDING[f.code] || humanize(f.code)))),
            h('td', { class: 'num' }, String(lead.risk_score)));
          const show = () => leadDrawer(lead, load);
          tr.addEventListener('click', show);
          tr.addEventListener('keydown', (e) => { if (e.key === 'Enter') show(); });
          return tr;
        })))));
    } catch (err) {
      clear(pane, errorState(err, load));
    }
  }
  period.addEventListener('change', () => { days = Number(period.value); ctx.replaceParams({ days }); load(); });
  if (!state.can('admin')) return;
  await load();
}
