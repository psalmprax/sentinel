import { api } from '../../shared/api.js';
import { refreshPendingCount, state } from '../state.js';
import {
  busy, clear, confirmDialog, emptyState, errorState, h, humanize, icon, investigationStatus, money, narrative,
  riskBadge, riskRail, skeletonRows, toast,
} from '../ui.js';

const FILTERS = [
  ['pending', 'Awaiting decision'],
  ['reversed', 'Reversed'],
  ['dismissed', 'Dismissed'],
  ['', 'All'],
];

export async function render(view, ctx) {
  let filter = ctx.params.get('status') ?? 'pending';
  let selectedId = Number(ctx.params.get('id')) || null;
  let cases = [];
  let search = '';

  const exportBtn = h('button', { class: 'btn' }, icon('download'), 'Export CBN-F-102');
  exportBtn.addEventListener('click', () => busy(exportBtn, async () => {
    try {
      const res = await api('/v1/admin/reports/cbn', { raw: true });
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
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
  ctx.setHeader('Investigations', 'AI-flagged transactions waiting for an analyst decision', [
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
        load();
      },
    }, label)));
  const searchInput = h('input', { class: 'input', type: 'search', placeholder: 'Search account or transaction', 'aria-label': 'Search investigations' });
  searchInput.addEventListener('input', () => { search = searchInput.value.trim().toLowerCase(); renderQueue(); });

  const queuePane = h('section', { class: 'pane', 'aria-label': 'Investigation queue' });
  const detailPane = h('section', { class: 'pane detail', 'aria-live': 'polite' });
  clear(view, h('div', { class: 'toolbar' }, segmented, searchInput),
    h('div', { class: 'split' }, queuePane, detailPane));

  function visible() {
    if (!search) return cases;
    return cases.filter((c) => [c.transaction_id, c.sender, c.receiver].some((v) => String(v || '').toLowerCase().includes(search)));
  }

  function renderQueue() {
    const list = visible();
    if (!list.length) {
      clear(queuePane, emptyState(
        filter === 'pending' ? 'Queue is clear' : 'No investigations here',
        filter === 'pending' ? 'New AI-flagged transactions will appear as they arrive.' : 'Try a different filter.'));
      return;
    }
    clear(queuePane, h('div', { class: 'pane-head' }, h('h2', {}, `${list.length} investigation${list.length === 1 ? '' : 's'}`)),
      h('ul', { class: 'queue' }, list.map((c) => h('li', {},
        h('button', {
          type: 'button', 'aria-current': String(c.investigation_id === selectedId),
          onclick: () => select(c.investigation_id),
        },
        h('span', { class: 'amount' }, money(c.transaction_amount, c.transaction_currency || 'NGN')),
        c.risk_level ? riskBadge(c.risk_level) : investigationStatus(c.status),
        h('span', { class: 'parties' }, `${c.sender || 'Unknown'} to ${c.receiver || 'unknown'}`),
        h('span', { class: 'parties' }, `Case ${c.investigation_id}, ${c.transaction_id}`))))));
  }

  function select(id) {
    selectedId = id;
    ctx.replaceParams({ status: filter, id });
    renderQueue();
    renderDetail();
    if (window.matchMedia('(max-width: 960px)').matches) detailPane.scrollIntoView({ behavior: 'smooth', block: 'start' });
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
      ['Sender', c.sender || '—'],
      ['Receiver', c.receiver || '—'],
      ['Liability', humanize(c.liability_assignment)],
    ];
    clear(detailPane,
      h('div', { class: 'detail-head' },
        h('div', {}, h('h2', {}, `Case ${c.investigation_id}`), h('p', { class: 'meta' }, c.transaction_id)),
        investigationStatus(c.status)),
      c.risk_score !== null ? h('div', { class: 'section' }, riskRail(c.risk_score, state.thresholds)) : null,
      h('dl', { class: 'facts', style: { margin: 0 } }, facts.map(([k, v]) => h('div', {}, h('dt', {}, k), h('dd', {}, v)))),
      c.flags?.length ? h('div', { class: 'section' }, h('h3', {}, 'Rules that fired'),
        h('div', {}, c.flags.map((f) => h('span', { class: 'chip' }, humanize(f))))) : null,
      h('div', { class: 'section' }, h('h3', {}, 'AI investigation'), narrative(c.narrative)),
      decision(c));
  }

  function decision(c) {
    if (c.is_resolved) {
      return h('div', { class: 'section resolved-note' }, investigationStatus(c.status),
        h('span', {}, 'This case is closed. Decisions cannot be changed.'));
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
      ({ cases } = await api('/v1/admin/cases', { query: { status: filter || undefined, limit: 200 } }));
      if (!selectedId || !cases.some((c) => c.investigation_id === selectedId)) {
        selectedId = cases[0]?.investigation_id ?? null;
      }
      renderQueue();
      renderDetail();
    } catch (err) {
      clear(queuePane, errorState(err, load));
      clear(detailPane);
    }
  }

  await load();
}
