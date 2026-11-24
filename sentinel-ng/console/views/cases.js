import { api } from '../../shared/api.js';
import { state } from '../state.js';
import {
  busy, clear, emptyState, errorState, field, formDialog, h, humanize, icon, openDrawer, relativeTime, skeletonRows,
  toast,
} from '../ui.js';

const STATUSES = ['open', 'in_progress', 'pending', 'resolved', 'closed'];
const PRIORITIES = ['low', 'medium', 'high', 'urgent'];
const PRIORITY_CLASS = { low: 'low', medium: 'medium', high: 'high', urgent: 'critical' };

function priorityBadge(p) {
  return h('span', { class: `risk ${PRIORITY_CLASS[p] || 'low'}` }, humanize(p));
}

function select(name, options, value, label) {
  return h('select', { class: 'select', name, 'aria-label': label },
    options.map((o) => h('option', { value: o, selected: o === value }, humanize(o))));
}

async function createCase(ctx, onCreated, prefill = {}) {
  const created = await formDialog({
    title: 'Open a case',
    description: 'Group related alerts, accounts and evidence into one investigation.',
    submitLabel: 'Open case',
    fields: [
      field('Title', h('input', { class: 'input', name: 'title', required: true, minlength: 3, maxlength: 200, value: prefill.title || '' })),
      field('Description', h('textarea', { class: 'textarea', name: 'description', maxlength: 5000 })),
      h('div', { class: 'form-grid' },
        field('Priority', select('priority', PRIORITIES, 'medium', 'Priority')),
        field('Assign to', h('input', { class: 'input', name: 'assigned_to', value: ctx.analyst || '' })),
        field('Related transaction', h('input', { class: 'input', name: 'related_transaction_id', value: prefill.related_transaction_id || '' })),
        field('Related account', h('input', { class: 'input', name: 'related_account_id', value: prefill.related_account_id || '' }))),
    ],
    onSubmit: async (v) => {
      if (!v.title || v.title.trim().length < 3) throw new Error('Give the case a title of at least 3 characters.');
      const { case_id: caseId } = await api('/v1/cases/', {
        method: 'POST',
        query: {
          title: v.title.trim(), description: v.description, priority: v.priority,
          related_transaction_id: v.related_transaction_id, related_account_id: v.related_account_id, created_by: ctx.analyst,
        },
      });
      if (v.assigned_to) await api(`/v1/cases/${caseId}`, { method: 'PATCH', query: { assigned_to: v.assigned_to } });
      return caseId;
    },
  });
  if (created) {
    toast(`Case ${created} opened`);
    onCreated?.(created);
  }
}

function formatBytes(n) {
  if (!n && n !== 0) return '';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(0)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

async function caseDrawer(caseId, ctx, onChange) {
  const body = h('div', {}, skeletonRows(6));
  const drawer = openDrawer({ title: 'Case', subtitle: caseId, body });

  function exportSection(c) {
    const btn = h('button', { class: 'btn sm', type: 'button' }, icon('download'), 'Export evidence bundle');
    const note = h('p', { style: { color: 'var(--muted)', fontSize: 'var(--step--1)', marginTop: '6px' } },
      'A ZIP for police, the EFCC, a regulator or a court: the case, related payments with every decision and reason, the audit trail and the attachments, with a checksum manifest.');
    btn.addEventListener('click', () => busy(btn, async () => {
      try {
        const res = await api(`/v1/cases/${encodeURIComponent(caseId)}/export`, { raw: true });
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = h('a', { href: url, download: `evidence-${caseId}.zip` });
        document.body.append(a); a.click(); a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 2000);
        const hash = res.headers.get('X-Evidence-Manifest-SHA256');
        clear(note, `Exported. Manifest SHA-256 ${hash ? `${hash.slice(0, 16)}…` : ''} is recorded in the audit log, so the bundle can be shown to be unaltered.`);
      } catch (err) { toast(err.message, { error: true }); }
    }));
    return h('div', { class: 'section' }, h('h3', {}, 'Evidence for authorities'), btn, note);
  }

  function attachmentsSection(c) {
    const list = (c.attachments || []).map((a) => {
      const dl = h('button', { class: 'btn sm ghost', type: 'button' }, icon('download'), 'Download');
      dl.addEventListener('click', () => busy(dl, async () => {
        try {
          const res = await api(`/v1/cases/${encodeURIComponent(caseId)}/attachments/${a.id}`, { raw: true });
          const url = URL.createObjectURL(await res.blob());
          const link = h('a', { href: url, download: a.filename });
          document.body.append(link);
          link.click();
          link.remove();
          URL.revokeObjectURL(url);
        } catch (err) { toast(err.message, { error: true }); }
      }));
      return h('li', {}, h('span', {}, h('strong', {}, a.filename),
        h('span', { style: { display: 'block', color: 'var(--muted)', fontSize: '12.5px' } },
          `${formatBytes(a.size_bytes)}, ${a.uploaded_by}, ${relativeTime(a.created_at)}`)), dl);
    });
    const input = h('input', { type: 'file', hidden: true,
      accept: '.pdf,.png,.jpg,.jpeg,.csv,.txt,.eml,.msg,.mp3,.wav,.m4a,.xlsx,.docx,.json' });
    const zone = h('div', { class: 'dropzone', role: 'button', tabindex: 0 }, 'Drop evidence here or choose a file (max 10 MB)');
    const upload = async (file) => {
      if (!file) return;
      const form = new FormData();
      form.append('file', file);
      zone.textContent = `Uploading ${file.name}…`;
      try {
        await api(`/v1/cases/${encodeURIComponent(caseId)}/attachments`, { method: 'POST', body: form, query: { uploaded_by: ctx.analyst } });
        toast(`${file.name} attached`);
        load();
      } catch (err) {
        toast(err.message, { error: true });
        zone.textContent = 'Drop evidence here or choose a file (max 10 MB)';
      }
    };
    input.addEventListener('change', () => upload(input.files[0]));
    zone.addEventListener('click', () => input.click());
    zone.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); input.click(); } });
    zone.addEventListener('dragover', (e) => { e.preventDefault(); zone.classList.add('over'); });
    zone.addEventListener('dragleave', () => zone.classList.remove('over'));
    zone.addEventListener('drop', (e) => { e.preventDefault(); zone.classList.remove('over'); upload(e.dataTransfer.files[0]); });
    return h('div', { class: 'section' }, h('h3', {}, `Evidence (${list.length})`),
      list.length ? h('ul', { class: 'files' }, list) : null, zone, input);
  }

  async function load() {
    let c;
    try {
      c = await api(`/v1/cases/${encodeURIComponent(caseId)}`);
    } catch (err) {
      clear(body, errorState(err, load));
      return;
    }
    drawer.panel.querySelector('h2').textContent = c.title;

    const statusSel = select('status', STATUSES, c.status, 'Status');
    const prioritySel = select('priority', PRIORITIES, c.priority, 'Priority');
    const assignee = h('input', { class: 'input', value: c.assigned_to || '', 'aria-label': 'Assigned to' });
    const save = h('button', { class: 'btn primary sm', type: 'button' }, 'Save changes');
    save.addEventListener('click', () => busy(save, async () => {
      try {
        await api(`/v1/cases/${encodeURIComponent(caseId)}`, {
          method: 'PATCH', query: { status: statusSel.value, priority: prioritySel.value, assigned_to: assignee.value.trim() },
        });
        toast('Case updated');
        onChange?.();
        load();
      } catch (err) {
        toast(err.message, { error: true });
      }
    }));

    const resolution = h('textarea', { class: 'textarea', placeholder: 'Evidence and reasoning', 'aria-label': 'Resolution' });
    // The outcome is the label models, the consortium feed and recovery figures learn from
    const outcomeSel = h('select', { class: 'select', 'aria-label': 'Outcome' },
      h('option', { value: '' }, 'Choose the outcome'),
      h('option', { value: 'fraud_confirmed' }, 'Fraud confirmed'),
      h('option', { value: 'legitimate' }, 'Legitimate'),
      h('option', { value: 'inconclusive' }, 'Inconclusive'));
    const resolveBtn = h('button', { class: 'btn sm', type: 'button' }, 'Resolve case');
    resolveBtn.addEventListener('click', () => busy(resolveBtn, async () => {
      if (!outcomeSel.value) {
        toast('Choose the outcome before resolving', { error: true });
        return;
      }
      if (!resolution.value.trim()) {
        toast('Write the evidence before resolving', { error: true });
        return;
      }
      try {
        await api(`/v1/cases/${encodeURIComponent(caseId)}`, {
          method: 'PATCH',
          query: { resolution: resolution.value.trim(), resolved_by: ctx.analyst, outcome: outcomeSel.value },
        });
        toast('Case resolved');
        onChange?.();
        load();
      } catch (err) {
        toast(err.message, { error: true });
      }
    }));

    const comment = h('textarea', { class: 'textarea', placeholder: 'Add a note for the team', 'aria-label': 'Comment' });
    const post = h('button', { class: 'btn sm', type: 'button' }, 'Add note');
    post.addEventListener('click', () => busy(post, async () => {
      if (!comment.value.trim()) return;
      try {
        await api(`/v1/cases/${encodeURIComponent(caseId)}/comments`, {
          method: 'POST', body: { author: ctx.analyst || 'analyst', content: comment.value.trim() },
        });
        load();
      } catch (err) {
        toast(err.message, { error: true });
      }
    }));

    const resolved = ['resolved', 'closed'].includes(c.status);
    clear(body,
      c.description ? h('div', { class: 'section' }, h('p', { class: 'narrative' }, c.description)) : null,
      h('dl', { class: 'facts', style: { margin: 0 } },
        [['Opened', relativeTime(c.created_at)], ['Updated', relativeTime(c.updated_at)], ['Opened by', c.created_by || '—'],
          ['Transaction', c.related_transaction_id || '—'], ['Account', c.related_account_id || '—'],
          ['Resolved by', c.resolved_by || '—']].map(([k, v]) => h('div', {}, h('dt', {}, k), h('dd', {}, v)))),
      h('div', { class: 'section' }, h('h3', {}, 'Workflow'),
        h('div', { class: 'form-grid' }, field('Status', statusSel), field('Priority', prioritySel),
          h('div', { class: 'wide' }, field('Assigned to', assignee))),
        h('div', { style: { marginTop: '12px' } }, save)),
      resolved
        ? h('div', { class: 'section' }, h('h3', {}, 'Resolution'),
          h('p', {}, h('strong', {}, { fraud_confirmed: 'Fraud confirmed', legitimate: 'Legitimate', inconclusive: 'Inconclusive' }[c.outcome] || 'No outcome recorded')),
          h('p', { class: 'narrative' }, c.resolution || '—'))
        : h('div', { class: 'section decision' }, h('h3', {}, 'Resolve'), field('Outcome', outcomeSel), resolution, h('div', {}, resolveBtn)),
      attachmentsSection(c),
      state.can('admin') ? exportSection(c) : null,
      h('div', { class: 'section' }, h('h3', {}, `Notes (${c.comments.length})`),
        c.comments.length ? h('ul', { class: 'comments' }, c.comments.map((m) =>
          h('li', {}, h('p', { class: 'by' }, `${m.author}, ${relativeTime(m.created_at)}`), h('p', {}, m.content))))
          : h('p', { style: { color: 'var(--muted)' } }, 'No notes yet.'),
        h('div', { style: { display: 'grid', gap: '8px', marginTop: '12px' } }, comment, h('div', {}, post))));
  }
  load();
}

export async function render(view, ctx) {
  let status = ctx.params.get('status') || '';
  const newBtn = h('button', { class: 'btn primary' }, icon('plus'), 'Open a case');
  ctx.setHeader('Cases', 'Long-running investigations that span several alerts or accounts', [newBtn]);

  const stats = h('div', {});
  const statusSel = h('select', { class: 'select', style: { width: 'auto' }, 'aria-label': 'Filter by status' },
    h('option', { value: '' }, 'All statuses'), STATUSES.map((s) => h('option', { value: s, selected: s === status }, humanize(s))));
  const tablePane = h('section', { class: 'pane' });
  clear(view, stats, h('div', { class: 'toolbar' }, statusSel), tablePane);

  statusSel.addEventListener('change', () => { status = statusSel.value; ctx.replaceParams({ status }); load(); });
  newBtn.addEventListener('click', () => createCase(ctx, (id) => { load(); caseDrawer(id, ctx, load); }));

  async function load() {
    clear(tablePane, skeletonRows(6));
    try {
      const [summary, cases] = await Promise.all([
        api('/v1/cases/stats/summary'),
        api('/v1/cases/', { query: { status, limit: 200 } }),
      ]);
      clear(stats, h('section', { class: 'kpis', style: { gridTemplateColumns: 'repeat(4, 1fr)' } },
        [['Open', summary.open], ['In progress', summary.in_progress], ['Urgent', summary.urgent], ['Resolved', summary.resolved]]
          .map(([label, value]) => h('div', { class: 'kpi' }, h('div', { class: 'label' }, label), h('div', { class: 'value' }, value)))));
      if (!cases.length) {
        clear(tablePane, emptyState(status ? 'No cases with this status' : 'No cases yet',
          'Open a case to track a fraud ring or a complex dispute.',
          h('button', { class: 'btn primary', onclick: () => newBtn.click() }, 'Open a case')));
        return;
      }
      clear(tablePane, h('div', { class: 'table-wrap' }, h('table', { class: 'data' },
        h('thead', {}, h('tr', {}, ['Case', 'Priority', 'Status', 'Assigned to', 'Updated'].map((c) => h('th', { scope: 'col' }, c)))),
        h('tbody', {}, cases.map((c) => {
          const tr = h('tr', { class: 'clickable', tabindex: 0 },
            h('td', {}, h('span', { class: 'id' }, c.title), h('span', { class: 'sub' }, c.case_id)),
            h('td', {}, priorityBadge(c.priority)),
            h('td', {}, h('span', { class: 'status' }, humanize(c.status))),
            h('td', {}, c.assigned_to || h('span', { style: { color: 'var(--muted)' } }, 'Unassigned')),
            h('td', {}, relativeTime(c.updated_at)));
          const open = () => caseDrawer(c.case_id, ctx, load);
          tr.addEventListener('click', open);
          tr.addEventListener('keydown', (e) => { if (e.key === 'Enter') open(); });
          return tr;
        })))));
    } catch (err) {
      clear(tablePane, errorState(err, load));
    }
  }
  await load();
}
