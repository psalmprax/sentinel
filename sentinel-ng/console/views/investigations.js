import { api } from '../../shared/api.js';
import { refreshPendingCount, state } from '../state.js';
import {
  busy, clear, confirmDialog, emptyState, entityLink, errorState, h, humanize, icon, investigationStatus, money,
  narrative, reasonList, riskBadge, riskRail, skeletonRows, slaBadge, toast,
} from '../ui.js';

const FILTERS = [
  ['pending', 'Awaiting decision'],
  ['reversed', 'Reversed'],
  ['dismissed', 'Dismissed'],
  ['', 'All'],
];
const OWNERSHIP = [['', 'Everyone'], ['me', 'Assigned to me'], ['unassigned', 'Unassigned']];

export async function render(view, ctx) {
  let filter = ctx.params.get('status') ?? 'pending';
  let ownership = ctx.params.get('assigned') ?? '';
  let selectedId = Number(ctx.params.get('id')) || null;
  let cases = [];
  let search = '';
  const picked = new Set();
  const canWrite = state.can('write');

  const exportBtn = h('button', { class: 'btn' }, icon('download'), 'Export CBN-F-102');
  exportBtn.addEventListener('click', () => busy(exportBtn, async () => {
    try {
      const res = await api('/v1/admin/reports/cbn', { raw: true });
      const url = URL.createObjectURL(await res.blob());
      const a = h('a', { href: url, download: `CBN-F-102-${new Date().toISOString().slice(0, 10)}.csv` });
      document.body.append(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      toast('CBN-F-102 report downloaded');
    } catch (err) {
      toast(err.message, { error: true });
    }
  }));
  ctx.setHeader('Investigations', 'Flagged transactions waiting for a decision, soonest deadline first', [
    exportBtn,
    h('button', { class: 'btn', onclick: () => load() }, icon('refresh'), 'Refresh'),
  ]);

  const segmented = h('div', { class: 'segmented', role: 'group', 'aria-label': 'Filter investigations' },
    FILTERS.map(([value, label]) => h('button', {
      type: 'button', 'aria-pressed': String(value === filter),
      onclick: (e) => {
        filter = value;
        segmented.querySelectorAll('button').forEach((b) => b.setAttribute('aria-pressed', String(b === e.currentTarget)));
        selectedId = null;
        picked.clear();
        load();
      },
    }, label)));
  const ownerSel = h('select', { class: 'select', style: { width: 'auto' }, 'aria-label': 'Filter by owner' },
    OWNERSHIP.map(([v, l]) => h('option', { value: v, selected: v === ownership }, l)));
  ownerSel.addEventListener('change', () => { ownership = ownerSel.value; selectedId = null; load(); });
  const searchInput = h('input', { class: 'input', type: 'search', placeholder: 'Search account or transaction', 'aria-label': 'Search investigations' });
  searchInput.addEventListener('input', () => { search = searchInput.value.trim().toLowerCase(); renderQueue(); });

  const queuePane = h('section', { class: 'pane', 'aria-label': 'Investigation queue' });
  const detailPane = h('section', { class: 'pane detail', 'aria-live': 'polite' });
  clear(view, h('div', { class: 'toolbar' }, segmented, ownerSel, searchInput),
    h('div', { class: 'split' }, queuePane, detailPane));

  function visible() {
    let list = cases;
    if (search) {
      list = list.filter((c) => [c.transaction_id, c.sender, c.receiver].some((v) => String(v || '').toLowerCase().includes(search)));
    }
    if (filter === 'pending') {
      list = [...list].sort((a, b) => String(a.sla_due_at || '9').localeCompare(String(b.sla_due_at || '9')));
    }
    return list;
  }

  function bulkBar() {
    if (!canWrite || filter !== 'pending' || !picked.size) return null;
    const dismiss = h('button', { class: 'btn sm', type: 'button' }, `Dismiss ${picked.size} as legitimate`);
    dismiss.addEventListener('click', async () => {
      const ok = await confirmDialog({
        title: `Dismiss ${picked.size} investigation${picked.size === 1 ? '' : 's'}?`,
        description: 'Each one is marked as a false positive, recorded in the audit log and fed back to the model.',
        confirmLabel: 'Dismiss all',
      });
      if (!ok) return;
      await busy(dismiss, async () => {
        try {
          const r = await api('/v1/admin/cases/bulk-resolve', {
            method: 'POST',
            body: { investigation_ids: [...picked], action: 'DISMISS', resolution_notes: 'Bulk dismissed from queue', analyst_id: ctx.analyst },
          });
          toast(`${r.resolved} dismissed`);
          picked.clear();
          refreshPendingCount();
          load();
        } catch (err) {
          toast(err.message, { error: true });
        }
      });
    });
    return h('div', { class: 'bulkbar' }, h('span', {}, `${picked.size} selected`), dismiss,
      h('button', { class: 'btn sm ghost', type: 'button', onclick: () => { picked.clear(); renderQueue(); } }, 'Clear'));
  }

  function renderQueue() {
    const list = visible();
    if (!list.length) {
      clear(queuePane, emptyState(
        filter === 'pending' ? 'Queue is clear' : 'No investigations here',
        filter === 'pending' ? 'New flagged transactions appear here automatically.' : 'Try a different filter.'));
      return;
    }
    const breached = list.filter((c) => c.sla_state === 'breached').length;
    clear(queuePane,
      h('div', { class: 'pane-head' }, h('h2', {}, `${list.length} investigation${list.length === 1 ? '' : 's'}`),
        breached ? h('span', { class: 'sla breached' }, `${breached} past SLA`) : null),
      bulkBar(),
      h('ul', { class: 'queue' }, list.map((c) => {
        const select = h('button', {
          type: 'button', 'aria-current': String(c.investigation_id === selectedId),
          onclick: () => selectCase(c.investigation_id),
        },
        h('span', { class: 'amount' }, money(c.transaction_amount, c.transaction_currency || 'NGN')),
        c.risk_level ? riskBadge(c.risk_level) : investigationStatus(c.status),
        h('span', { class: 'parties' }, `${c.sender || 'Unknown'} to ${c.receiver || 'unknown'}`),
        h('span', { class: 'meta-row' }, slaBadge(c),
          h('span', { class: 'assignee' }, c.assigned_to ? `Assigned to ${c.assigned_to}` : 'Unassigned')));
        if (!canWrite || c.is_resolved) return h('li', {}, select);
        const box = h('input', { type: 'checkbox', 'aria-label': `Select case ${c.investigation_id}`, checked: picked.has(c.investigation_id) });
        box.addEventListener('change', () => {
          if (box.checked) picked.add(c.investigation_id); else picked.delete(c.investigation_id);
          renderQueue();
        });
        return h('li', { class: 'pick' }, box, select);
      })));
  }

  function selectCase(id) {
    selectedId = id;
    ctx.replaceParams({ status: filter, assigned: ownership, id });
    renderQueue();
    renderDetail();
    if (window.matchMedia('(max-width: 960px)').matches) detailPane.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  async function assign(c, analyst) {
    try {
      const r = await api(`/v1/admin/cases/${c.investigation_id}/assign`, {
        method: 'POST', query: { analyst, analyst_id: ctx.analyst },
      });
      toast(r.assigned_to ? `Assigned to ${r.assigned_to}` : 'Released to the team queue');
      await load();
    } catch (err) {
      toast(err.message, { error: true });
    }
  }

  async function clock(c, verb) {
    try {
      const query = verb === 'pause' ? { reason: 'Waiting for the customer' } : {};
      await api(`/v1/admin/cases/${c.investigation_id}/${verb}`, { method: 'POST', query });
      toast(verb === 'pause' ? 'SLA clock paused' : 'SLA clock restarted; the deadline moved out by the paused time');
      await load();
    } catch (err) {
      toast(err.message, { error: true });
    }
  }

  /* The suspicious transaction report in goAML XML, for the MLRO to review and file (nothing is filed here). */
  function strButton(c) {
    const btn = h('button', { class: 'btn', type: 'button' }, icon('download'), 'Draft STR (goAML XML)');
    btn.addEventListener('click', () => busy(btn, async () => {
      try {
        const report = await api(`/v1/admin/investigation/${c.investigation_id}/sar`, { method: 'POST' });
        const url = URL.createObjectURL(new Blob([report.xml], { type: 'application/xml' }));
        const a = h('a', { href: url, download: `STR-${c.investigation_id}-${c.transaction_id}.xml` });
        document.body.append(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        const gaps = [...(report.missing || []), ...(report.schema_errors || [])];
        toast(report.complete ? 'STR drafted: complete, ready for the MLRO to review'
          : `STR drafted with ${gaps.length} gap${gaps.length === 1 ? '' : 's'} to fill before filing: ${gaps.slice(0, 3).join('; ')}`,
        { error: !report.complete, timeout: report.complete ? 4000 : 9000 });
      } catch (err) {
        const missing = err.body?.detail?.missing;
        toast(missing ? `goAML is not configured: ${missing.join('; ')}` : err.message, { error: true, timeout: 9000 });
      }
    }));
    return btn;
  }

  function renderDetail() {
    const c = cases.find((x) => x.investigation_id === selectedId);
    if (!c) {
      clear(detailPane, emptyState('Select an investigation', 'Pick a case from the queue to review the evidence and decide.'));
      return;
    }
    const facts = [
      ['Amount', money(c.transaction_amount, c.transaction_currency || 'NGN')],
      ['Channel', c.channel || '—'],
      ['Location', c.location || '—'],
      ['Sender', c.sender ? entityLink(c.sender) : '—'],
      ['Receiver', c.receiver ? entityLink(c.receiver) : '—'],
      ['Owner', c.assigned_to || 'Unassigned'],
    ];
    const mine = c.assigned_to && c.assigned_to === ctx.analyst;
    let ownerAction = null;
    if (canWrite && !c.is_resolved) {
      ownerAction = mine
        ? h('button', { class: 'btn sm', type: 'button', onclick: () => assign(c, '') }, 'Release')
        : h('button', { class: 'btn sm', type: 'button', onclick: () => assign(c, undefined) }, icon('user'), 'Assign to me');
    }
    let clockAction = null;
    if (canWrite && !c.is_resolved) {
      clockAction = c.paused_at
        ? h('button', { class: 'btn sm', type: 'button', onclick: () => clock(c, 'resume') }, 'Restart clock')
        : h('button', { class: 'btn sm ghost', type: 'button', title: 'Stop the SLA clock while you wait for the customer',
          onclick: () => clock(c, 'pause') }, 'Pause clock');
    }
    clear(detailPane,
      c.audit_sample ? h('div', { class: 'notice info', style: { marginBottom: '12px' } }, h('strong', {}, 'Quality-control sample'),
        'The rules did not flag this payment. It was picked at random so detection can learn what the rules miss. Decide it like any other case.') : null,
      c.paused_at ? h('div', { class: 'notice', style: { marginBottom: '12px' } }, h('strong', {}, 'SLA clock paused'),
        `${c.paused_reason || 'Waiting on someone outside the team'}, since ${new Date(c.paused_at).toLocaleTimeString()}.`) : null,
      h('div', { class: 'detail-head' },
        h('div', {}, h('h2', {}, `Case ${c.investigation_id}`), h('p', { class: 'meta' }, c.transaction_id)),
        h('div', { style: { display: 'flex', gap: '8px', alignItems: 'center', flexWrap: 'wrap', justifyContent: 'flex-end' } },
          slaBadge(c), investigationStatus(c.status), clockAction, ownerAction)),
      c.risk_score !== null ? h('div', { class: 'section' }, riskRail(c.risk_score, state.thresholds)) : null,
      h('dl', { class: 'facts', style: { margin: 0 } }, facts.map(([k, v]) => h('div', {}, h('dt', {}, k), h('dd', {}, v)))),
      h('div', { class: 'section' }, h('h3', {}, 'Why it was flagged'),
        c.reason_codes?.length ? reasonList(c.reason_codes)
          : h('div', {}, (c.flags || []).map((f) => h('span', { class: 'chip' }, humanize(f))))),
      h('div', { class: 'section' }, h('h3', {}, 'Investigation narrative'), narrative(c.narrative)),
      canWrite ? h('div', { class: 'section' }, h('h3', {}, 'Suspicious transaction report'),
        h('p', { class: 'muted', style: { margin: '0 0 10px' } }, 'Drafts the goAML XML from this case and the customer’s profile, and lists what is missing. The MLRO reviews and files it; nothing is sent from here.'),
        strButton(c)) : null,
      decision(c));
  }

  function decision(c) {
    if (c.is_resolved) {
      return h('div', { class: 'section resolved-note' }, investigationStatus(c.status),
        h('span', {}, `Decided by ${c.resolved_by || 'an analyst'}${c.resolution_notes ? `: ${c.resolution_notes}` : '.'}`));
    }
    if (!canWrite) {
      return h('div', { class: 'section resolved-note' }, 'Your access is read-only, so you can review but not decide this case.');
    }
    const notes = h('textarea', { class: 'textarea', name: 'notes', placeholder: 'What did you check? This note goes to the audit trail.', 'aria-label': 'Decision notes', maxlength: 2000 });
    const reverse = h('button', { class: 'btn danger', type: 'button' }, 'Reverse funds');
    const dismiss = h('button', { class: 'btn', type: 'button' }, 'Dismiss as legitimate');

    const resolve = async (action, button) => {
      const note = notes.value.trim();
      if (action === 'REVERSE') {
        const ok = await confirmDialog({
          title: `Reverse ${money(c.transaction_amount, c.transaction_currency || 'NGN')}?`,
          description: `This asks the core banking system to reverse ${c.transaction_id} and labels it as confirmed fraud for model training. It cannot be undone from here.`,
          confirmLabel: 'Reverse funds',
          danger: true,
        });
        if (!ok) return;
      }
      await busy(button, async () => {
        try {
          await api(`/v1/admin/cases/${c.investigation_id}/resolve`, {
            method: 'POST',
            query: {
              action,
              resolution_notes: note || (action === 'REVERSE' ? 'Analyst confirmed fraud' : 'Analyst marked as legitimate'),
              analyst_id: ctx.analyst,
            },
          });
          toast(action === 'REVERSE' ? 'Funds reversed' : 'Dismissed as legitimate');
          refreshPendingCount();
          const next = visible().find((x) => x.investigation_id !== c.investigation_id && !x.is_resolved);
          selectedId = next ? next.investigation_id : null;
          await load();
        } catch (err) {
          toast(err.message, { error: true });
          if (err.status === 409) load();
        }
      });
    };
    reverse.addEventListener('click', () => resolve('REVERSE', reverse));
    dismiss.addEventListener('click', () => resolve('DISMISS', dismiss));
    return h('div', { class: 'section decision' }, h('h3', {}, 'Your decision'), notes, h('div', { class: 'row' }, reverse, dismiss));
  }

  async function load() {
    clear(queuePane, skeletonRows(6));
    try {
      ({ cases } = await api('/v1/admin/cases', {
        query: { status: filter || undefined, assigned: ownership || undefined, analyst_id: ctx.analyst, limit: 200 },
      }));
      if (!selectedId || !cases.some((c) => c.investigation_id === selectedId)) {
        selectedId = visible()[0]?.investigation_id ?? null;
      }
      ctx.replaceParams({ status: filter, assigned: ownership, id: selectedId || '' });
      renderQueue();
      renderDetail();
    } catch (err) {
      clear(queuePane, errorState(err, load));
      clear(detailPane);
    }
  }

  // Keep SLA countdowns honest without a full reload.
  const tick = setInterval(renderQueue, 30000);
  await load();
  return () => clearInterval(tick);
}
