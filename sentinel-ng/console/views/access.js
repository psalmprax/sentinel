import { api } from '../../shared/api.js';
import { clear, emptyState, entityLink, errorState, h, humanize, relativeTime, skeletonRows } from '../ui.js';

/* Sign-in risk: logins and sensitive actions (new payee, phone change, credential reset...) checked through
   POST /v1/authorize or /v1/auth/session-check, with the decision and the reasons. */

const DECISION = { ALLOW: 'Allowed', STEP_UP: 'Extra check', DENY: 'Refused' };
const TONE = { ALLOW: 'dismissed', STEP_UP: 'pending', DENY: 'escalated' };
const EVENT = { login_failure: 'failed', login_success: 'succeeded', step_up_passed: 'extra check passed', step_up_failed: 'extra check failed' };

function what(e) {
  const action = humanize(e.action || 'login');
  return EVENT[e.event] ? h('span', {}, action, h('span', { class: 'sub' }, `Reported: ${EVENT[e.event]}`)) : action;
}

export async function render(view, ctx) {
  let decision = ctx.params.get('decision') || '';
  let account = ctx.params.get('account') || '';
  const filter = h('select', { class: 'input', 'aria-label': 'Decision' },
    [['', 'All decisions'], ['DENY', 'Refused'], ['STEP_UP', 'Extra check'], ['ALLOW', 'Allowed']]
      .map(([v, l]) => h('option', { value: v, selected: v === decision }, l)));
  const search = h('input', { class: 'input', type: 'search', placeholder: 'Account', 'aria-label': 'Account', value: account });
  ctx.setHeader('Sign-in risk', 'Logins and sensitive account changes in the last 7 days, and why they were challenged',
    [h('div', { style: { display: 'flex', gap: '8px' } }, search, filter)]);
  const pane = h('section', { class: 'pane' });
  clear(view, pane);

  async function load() {
    clear(pane, skeletonRows(6));
    try {
      const { events } = await api('/v1/access-events', { query: { decision: decision || undefined, account_id: account || undefined, days: 7 } });
      if (!events.length) {
        clear(pane, emptyState('Nothing to show', decision || account
          ? 'No checks match these filters in the last 7 days.'
          : 'Call POST /v1/authorize before logins and sensitive changes; each decision appears here with its reasons.'));
        return;
      }
      clear(pane, h('div', { class: 'table-wrap' }, h('table', { class: 'data' },
        h('thead', {}, h('tr', {}, ['When', 'Account', 'Action', 'Decision', 'Why', 'Score'].map((c, i) => h('th', { scope: 'col', class: i === 5 ? 'num' : undefined }, c)))),
        h('tbody', {}, events.map((e) => h('tr', {},
          h('td', {}, relativeTime(e.created_at)),
          h('td', {}, entityLink(e.account_id), h('span', { class: 'sub' }, [e.device_id, e.ip_address].filter(Boolean).join(' · '))),
          h('td', {}, what(e)),
          h('td', {}, h('span', { class: `status ${TONE[e.decision] || ''}` }, DECISION[e.decision] || e.decision)),
          h('td', {}, e.flags.length ? e.flags.map((f) => h('span', { class: 'chip' }, humanize(f))) : h('span', { class: 'muted' }, 'Nothing unusual')),
          h('td', { class: 'num' }, String(Math.round(e.risk_score ?? 0)))))))));
    } catch (err) {
      clear(pane, errorState(err, load));
    }
  }
  filter.addEventListener('change', () => { decision = filter.value; ctx.replaceParams({ decision, account }); load(); });
  search.addEventListener('change', () => { account = search.value.trim(); ctx.replaceParams({ decision, account }); load(); });
  await load();
}
