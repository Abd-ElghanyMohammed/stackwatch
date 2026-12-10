// StackWatch front end. No framework, no build step: ES modules straight from the repo.
// The scan engine in ../src/core is the same code the scheduled build runs.

import { CATALOG, PRESETS, findTech, searchCatalog } from '../src/core/catalog.mjs';
import { buildDigest, buildMarkdownDigest, SEVERITY_RANK } from '../src/core/digest.mjs';
import { indexKev } from '../src/core/sources/kev.mjs';

const DATA_DIR = 'data';
const SOURCE_LABEL = { nvd: 'NVD', ghsa: 'GHSA', osv: 'OSV' };
const MATCH_LABEL = {
  package: 'exact package match',
  cpe: 'CVE configuration names this product',
  subject: 'product is the subject of the advisory',
  vendor: 'vendor wording in the advisory',
  mention: 'keyword mention only',
};

const state = {
  stack: [],
  digest: null,
  filter: 'all',
  sort: 'risk',
  view: 'digest',
  scanning: false,
  kev: null,
  openItemKey: null,
};

const $ = (id) => document.getElementById(id);
const el = (tag, className, text) => {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text != null) node.textContent = text;
  return node;
};

/* ------------------------------------------------------------------ helpers */

function formatDate(value) {
  if (!value) return 'unknown date';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return 'unknown date';
  return d.toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' });
}

function relativeDate(value) {
  if (!value) return '';
  const days = Math.round((Date.now() - new Date(value).getTime()) / 86400000);
  if (!Number.isFinite(days)) return '';
  if (days <= 0) return 'today';
  if (days === 1) return 'yesterday';
  if (days < 60) return `${days}d ago`;
  if (days < 365) return `${Math.round(days / 30)}mo ago`;
  return `${Math.round(days / 365)}y ago`;
}

function severityClass(severity) {
  return `sev sev-${['critical', 'high', 'medium', 'low'].includes(severity) ? severity : 'unknown'}`;
}

function describeRanges(item) {
  const out = [];
  for (const affected of item.affected ?? []) {
    if (affected.rangeString) out.push(affected.rangeString);
    for (const range of affected.ranges ?? []) {
      let introduced = null;
      for (const event of range.events ?? []) {
        if (event.introduced !== undefined) introduced = event.introduced;
        else if (event.fixed !== undefined) {
          out.push(`${introduced && introduced !== '0' ? `>= ${introduced} ` : ''}< ${event.fixed}`);
          introduced = null;
        } else if (event.last_affected !== undefined) {
          out.push(`>= ${introduced ?? '0'} <= ${event.last_affected}`);
          introduced = null;
        }
      }
      if (introduced && introduced !== '0') out.push(`>= ${introduced}`);
    }
    if (Array.isArray(affected.versions) && affected.versions.length) {
      out.push(`exact versions: ${affected.versions.slice(0, 6).join(', ')}${affected.versions.length > 6 ? '...' : ''}`);
    }
  }
  return [...new Set(out)].slice(0, 5);
}

function stackParam() {
  return state.stack.map((s) => (s.version ? `${s.id}@${s.version}` : s.id)).join(',');
}

function toast(message, ms = 2200) {
  const node = $('toast');
  node.textContent = message;
  node.hidden = false;
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { node.hidden = true; }, ms);
}

/* --------------------------------------------------------------- data loading */

async function loadKev() {
  try {
    const res = await fetch(`${DATA_DIR}/kev.json`);
    if (!res.ok) return null;
    return indexKev(await res.json());
  } catch {
    return null;
  }
}

async function loadPresetDigest(presetId) {
  const res = await fetch(`${DATA_DIR}/digest-${presetId}.json`);
  if (!res.ok) throw new Error(`no prebuilt digest for ${presetId}`);
  return res.json();
}

function presetForStack(stack) {
  const key = stack.map((s) => `${s.id}@${s.version ?? ''}`).sort().join(',');
  return PRESETS.find((p) => {
    const presetKey = p.stack.map((s) => {
      const [id, version] = s.split('@');
      return `${id}@${version ?? ''}`;
    }).sort().join(',');
    return presetKey === key;
  }) ?? null;
}

/* -------------------------------------------------------------------- render */

function renderStack() {
  const host = $('stack-chips');
  host.textContent = '';
  if (state.stack.length === 0) {
    host.append(el('p', 'hint', 'No technology yet. Pick one below or start from a starter stack.'));
  }
  state.stack.forEach((entry, index) => {
    const chip = el('span', 'stack-chip');
    chip.append(el('span', 'name', entry.name));
    const input = document.createElement('input');
    input.value = entry.version ?? '';
    input.placeholder = entry.sample ?? 'version';
    input.setAttribute('aria-label', `${entry.name} version`);
    input.addEventListener('change', () => {
      state.stack[index].version = input.value.trim() || null;
      syncHash();
      markStale();
    });
    chip.append(input);
    const remove = el('button', '', '×');
    remove.title = `Remove ${entry.name}`;
    remove.addEventListener('click', () => {
      state.stack.splice(index, 1);
      renderStack();
      syncHash();
      markStale();
    });
    chip.append(remove);
    host.append(chip);
  });
  $('clear-btn').hidden = state.stack.length === 0;
}

function renderSuggestions(query) {
  const host = $('suggestions');
  const results = searchCatalog(query, 7).filter((tech) => !state.stack.some((s) => s.id === tech.id));
  host.textContent = '';
  if (results.length === 0) {
    host.hidden = true;
    return;
  }
  for (const tech of results) {
    const button = el('button', 'suggestion');
    button.type = 'button';
    button.append(el('span', '', tech.name));
    button.append(el('span', 'cat', tech.category));
    button.addEventListener('click', () => {
      state.stack.push({ id: tech.id, name: tech.name, version: null, sample: tech.sample });
      $('tech-search').value = '';
      host.hidden = true;
      renderStack();
      syncHash();
      markStale();
    });
    host.append(button);
  }
  host.hidden = false;
}

function renderPresets() {
  const host = $('presets');
  host.textContent = '';
  for (const preset of PRESETS) {
    const button = el('button', 'preset', preset.name);
    button.type = 'button';
    button.addEventListener('click', async () => {
      applyPresetStack(preset);
      syncHash();
      try {
        const digest = await loadPresetDigest(preset.id);
        setDigest(digest);
        toast(`Loaded the ${preset.name} digest`);
      } catch {
        markStale();
        toast('Prebuilt digest missing, run a scan');
      }
    });
    host.append(button);
  }
}

function applyPresetStack(preset) {
  state.stack = preset.stack.map((entry) => {
    const [id, version] = entry.split('@');
    const tech = findTech(id);
    return { id: tech.id, name: tech.name, version: version || null, sample: tech.sample };
  });
  renderStack();
}

function setDigest(digest) {
  state.digest = digest;
  if (digest.stack?.length) {
    state.stack = digest.stack.map((s) => ({ id: s.id, name: s.name, version: s.version, sample: s.sample }));
    renderStack();
  }
  renderAll();
  syncHash();
}

function renderSummary() {
  const host = $('summary');
  host.textContent = '';
  const digest = state.digest;
  const stats = digest?.stats ?? { total: 0, bySeverity: {}, exploited: 0, matchesVersion: 0 };
  const cards = [
    { label: 'Advisories', value: stats.total, sub: `${digest?.window?.days ?? 120}-day window`, cls: '' },
    { label: 'Critical', value: stats.bySeverity?.critical ?? 0, sub: `${stats.bySeverity?.high ?? 0} high`, cls: 'critical' },
    { label: 'Exploited in the wild', value: stats.exploited ?? 0, sub: 'CISA KEV', cls: 'exploited' },
    { label: 'Affect your version', value: stats.matchesVersion ?? 0, sub: 'declared versions checked', cls: 'mine' },
  ];
  for (const card of cards) {
    const node = el('div', `stat ${card.cls}`.trim());
    node.append(el('div', 'label', card.label));
    node.append(el('div', 'value', String(card.value)));
    node.append(el('div', 'sub', card.sub));
    host.append(node);
  }
}

function renderCoverage() {
  const host = $('coverage');
  host.textContent = '';
  const byTech = state.digest?.stats?.byTech ?? [];
  if (byTech.length === 0) {
    host.append(el('li', '', 'Run a scan to see per-technology counts.'));
    return;
  }
  const max = Math.max(...byTech.map((t) => t.count), 1);
  for (const tech of byTech) {
    const li = document.createElement('li');
    li.append(el('span', '', tech.name));
    const bar = el('span', 'bar');
    const fill = document.createElement('span');
    fill.style.width = `${Math.round((tech.count / max) * 100)}%`;
    bar.append(fill);
    li.append(bar);
    li.append(el('span', 'count', String(tech.count)));
    host.append(li);
  }
}

function filteredItems() {
  const items = state.digest?.items ?? [];
  let list = items;
  if (state.filter === 'critical') list = list.filter((i) => i.severity === 'critical');
  if (state.filter === 'high') list = list.filter((i) => i.severity === 'high');
  if (state.filter === 'exploited') list = list.filter((i) => i.kev);
  if (state.filter === 'mine') list = list.filter((i) => i.versionMatch === true);

  const sorted = [...list];
  if (state.sort === 'newest') {
    sorted.sort((a, b) => new Date(b.published ?? 0) - new Date(a.published ?? 0));
  } else if (state.sort === 'severity') {
    sorted.sort(
      (a, b) =>
        (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0) ||
        new Date(b.published ?? 0) - new Date(a.published ?? 0),
    );
  } else {
    sorted.sort((a, b) => b.score - a.score || new Date(b.published ?? 0) - new Date(a.published ?? 0));
  }
  return sorted;
}

function renderList() {
  const host = $('list');
  host.textContent = '';
  const items = filteredItems();

  if (!state.digest) {
    host.append(el('div', 'empty', 'Loading the digest...'));
    return;
  }
  if (items.length === 0) {
    host.append(el('div', 'empty', 'Nothing matches this filter. Try All, or widen the stack.'));
    return;
  }

  for (const item of items.slice(0, 60)) {
    const button = el('button', 'item');
    button.type = 'button';
    button.append(el('span', severityClass(item.severity), item.severity === 'unknown' ? 'unscored' : item.severity));

    const main = el('div', 'item-main');
    main.append(el('div', 'item-title', item.title));
    const meta = el('div', 'item-meta');
    meta.append(el('span', 'tag tech', item.techName + (item.declaredVersion ? ` ${item.declaredVersion}` : '')));
    meta.append(el('span', 'tag mono', item.key));
    if (item.cvss) meta.append(el('span', 'tag', `CVSS ${item.cvss}`));
    if (item.kev) meta.append(el('span', 'tag kev', 'exploited in the wild'));
    if (item.versionMatch === true) meta.append(el('span', 'tag mine', 'affects your version'));
    if (item.versionMatch === false) meta.append(el('span', 'tag not-mine', 'not your version'));
    if (item.versionMatch === null && item.declaredVersion) meta.append(el('span', 'tag not-mine', 'check manually'));
    meta.append(el('span', '', item.sources.map((s) => SOURCE_LABEL[s] ?? s).join(' + ')));
    main.append(meta);
    button.append(main);

    const side = el('div', 'item-side');
    const score = el('div', 'score');
    score.append(el('b', '', String(item.score)));
    score.append(document.createTextNode(' risk'));
    side.append(score);
    side.append(el('div', 'date', `${formatDate(item.published)} · ${relativeDate(item.published)}`));
    button.append(side);

    button.addEventListener('click', () => openItem(item));
    host.append(button);
  }

  if (items.length > 60) {
    host.append(el('div', 'empty', `Showing the top 60 of ${items.length}. Narrow the filter to see more.`));
  }
}

function renderWeekly() {
  const host = $('weekly');
  host.textContent = '';
  const weeks = state.digest?.weekly ?? [];
  if (weeks.length === 0) {
    host.append(el('div', 'empty', 'No dated advisories in this window yet.'));
    return;
  }
  for (const week of weeks) {
    const card = el('div', 'week');
    const start = new Date(week.weekStart);
    const end = new Date(start.getTime() + 6 * 86400000);
    card.append(el('h3', '', `Week of ${start.toLocaleDateString('en-GB', { day: '2-digit', month: 'short' })}`));
    card.append(
      el('div', 'week-sub', `${start.toLocaleDateString('en-GB')} - ${end.toLocaleDateString('en-GB')}`),
    );
    const stats = el('div', 'week-stats');
    for (const [label, value] of [
      ['advisories', week.total],
      ['critical', week.critical],
      ['exploited', week.exploited],
      ['your version', week.matchesVersion],
    ]) {
      const span = el('span');
      span.append(el('b', '', String(value)));
      span.append(document.createTextNode(` ${label}`));
      stats.append(span);
    }
    card.append(stats);

    const list = document.createElement('ol');
    for (const key of week.top) {
      const item = state.digest.items.find((i) => i.key === key);
      if (!item) continue;
      const li = document.createElement('li');
      li.textContent = `${item.techName}: ${item.title}`;
      list.append(li);
    }
    card.append(list);
    host.append(card);
  }
}

function renderStatus() {
  const status = $('status');
  if (state.scanning) return;
  if (!state.digest) {
    status.textContent = 'No data yet';
    return;
  }
  const when = new Date(state.digest.generatedAt);
  status.textContent = `Updated ${when.toLocaleString('en-GB', { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' })}`;
  status.title = `Sources: ${Object.entries(state.digest.sources).filter(([, on]) => on).map(([k]) => k.toUpperCase()).join(', ')}`;
}

function renderAll() {
  renderSummary();
  renderList();
  renderWeekly();
  renderCoverage();
  renderStatus();
}

/* -------------------------------------------------------------------- drawer */

function openItem(item) {
  const panel = $('drawer-panel');
  panel.textContent = '';

  const head = el('div', 'drawer-head');
  const headText = el('div');
  headText.append(el('span', severityClass(item.severity), item.severity === 'unknown' ? 'unscored' : item.severity));
  const title = el('h2', '', item.title);
  title.style.marginTop = '10px';
  headText.append(title);
  head.append(headText);
  const close = el('button', 'close', 'Close');
  close.addEventListener('click', closeDrawer);
  head.append(close);
  panel.append(head);

  const meta = el('div', 'section');
  const kv = document.createElement('dl');
  kv.className = 'kv';
  const rows = [
    ['Identifier', item.key],
    ['Aliases', (item.aliases ?? []).filter((a) => a !== item.key).join(', ') || 'none'],
    ['Technology', `${item.techName}${item.declaredVersion ? ` ${item.declaredVersion}` : ''}`],
    ['Published', `${formatDate(item.published)} (${relativeDate(item.published)})`],
    ['Severity', item.cvss ? `${item.severity} - CVSS ${item.cvss}` : item.severity],
    ['Sources', item.sources.map((s) => SOURCE_LABEL[s] ?? s).join(', ')],
    ['Matched by', MATCH_LABEL[item.matchReason] ?? item.matchReason],
  ];
  if (item.kev) rows.push(['Exploited', `in CISA KEV${item.kev.dueDate ? `, patch due ${item.kev.dueDate}` : ''}`]);
  for (const [key, value] of rows) {
    kv.append(el('dt', '', key));
    kv.append(el('dd', '', value));
  }
  meta.append(kv);
  panel.append(meta);

  panel.append(section('What happened', item.details || item.summary || 'No description published.'));

  if (item.declaredVersion) {
    const verdict =
      item.versionMatch === true
        ? `Your ${item.techName} ${item.declaredVersion} is in the affected range.`
        : item.versionMatch === false
          ? `Your ${item.techName} ${item.declaredVersion} is outside the affected range.`
          : `We could not decide this from the published data. Check the advisory against your build.`;
    const basis = item.versionMatchBasis ? ` Basis: ${item.versionMatchBasis}.` : '';
    panel.append(section('Your version', verdict + basis));
  }

  const ranges = describeRanges(item);
  if (ranges.length) panel.append(section('Affected versions', ranges.join('\n')));
  if (item.fixedIn?.length) panel.append(section('Fixed in', item.fixedIn.join(', ')));
  else if (item.sources.includes('osv') || item.sources.includes('ghsa')) {
    panel.append(section('Fixed in', 'No patched version published yet. See the advisory below.'));
  }

  if (item.reasons?.length) {
    const wrap = el('div', 'section');
    wrap.append(el('h3', '', 'Why it ranks here'));
    const chips = el('div', 'reasons');
    for (const reason of item.reasons) chips.append(el('span', 'tag', reason));
    wrap.append(chips);
    panel.append(wrap);
  }

  const refs = (item.refs ?? []).filter((r) => r.url).slice(0, 8);
  if (refs.length) {
    const wrap = el('div', 'section');
    wrap.append(el('h3', '', 'Sources'));
    const list = document.createElement('ul');
    list.className = 'refs';
    for (const ref of refs) {
      const li = document.createElement('li');
      const a = document.createElement('a');
      a.href = ref.url;
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      a.textContent = ref.url;
      li.append(a);
      list.append(li);
    }
    wrap.append(list);
    panel.append(wrap);
  }

  state.openItemKey = item.key;
  syncHash();
  $('drawer').hidden = false;
  document.body.style.overflow = 'hidden';
}

function section(heading, body) {
  const wrap = el('div', 'section');
  wrap.append(el('h3', '', heading));
  const p = el('p');
  p.innerHTML = markdownish(body);
  wrap.append(p);
  return wrap;
}

/** Advisories publish Markdown. Render the small subset they use, escaped first. */
function markdownish(text) {
  const escaped = String(text ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
  const lines = escaped.split('\n');
  const out = [];
  let inList = false;
  for (const line of lines) {
    const trimmed = line.trim();
    const listMatch = trimmed.match(/^[-*]\s+(.*)$/);
    if (listMatch) {
      if (!inList) { out.push('<ul>'); inList = true; }
      out.push(`<li>${inline(listMatch[1])}</li>`);
      continue;
    }
    if (inList) { out.push('</ul>'); inList = false; }
    if (!trimmed) { out.push(''); continue; }
    const headingMatch = trimmed.match(/^#{1,6}\s+(.*)$/);
    if (headingMatch) { out.push(`<strong class="md-h">${inline(headingMatch[1])}</strong>`); continue; }
    out.push(inline(trimmed));
  }
  if (inList) out.push('</ul>');
  return out
    .join('\n')
    .replace(/\n{2,}/g, '</p><p>')
    .replace(/\n/g, ' ');
}

function inline(text) {
  return text
    .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
    .replace(/`([^`]+)`/g, '<code>$1</code>');
}

function closeDrawer() {
  $('drawer').hidden = true;
  document.body.style.overflow = '';
  state.openItemKey = null;
  syncHash();
}

/** Deep link support: #s=nginx@1.24&item=CVE-2026-1234 opens that advisory. */
function openItemByKey(key) {
  if (!key || !state.digest) return;
  const item = state.digest.items.find((i) => i.key === key || (i.aliases ?? []).includes(key));
  if (item) openItem(item);
}

/* --------------------------------------------------------------------- scan */

function markStale() {
  if (state.digest) {
    $('status').textContent = 'Stack changed, run a scan';
  }
}

async function runScan() {
  if (state.scanning) return;
  if (state.stack.length === 0) {
    toast('Add at least one technology first');
    return;
  }
  state.scanning = true;
  const button = $('scan-btn');
  button.disabled = true;
  button.textContent = 'Scanning...';

  const status = $('status');
  const progress = el('div', 'progress');
  const track = el('div', 'track');
  const fill = document.createElement('span');
  fill.style.width = '5%';
  track.append(fill);
  progress.append(track);
  const line = el('div', '', 'Contacting feeds...');
  progress.append(line);
  $('coverage-panel').append(progress);

  try {
    const digest = await buildDigest({
      stack: stackParam(),
      days: 120,
      enabled: { osv: true, nvd: true, ghsa: false },
      kev: state.kev,
      onProgress: ({ stage, source, tech, index = 0, total = 1 }) => {
        if (stage === 'fetch') {
          line.textContent = `${(SOURCE_LABEL[source] ?? source).toUpperCase()}: ${tech} (${index + 1}/${total})`;
          fill.style.width = `${Math.min(92, 8 + (index / total) * 84)}%`;
          status.textContent = `Scanning ${tech}...`;
        } else {
          line.textContent = 'Ranking and merging...';
          fill.style.width = '96%';
        }
      },
    });
    setDigest(digest);
    const errs = digest.errors?.length ? ` (${digest.errors.length} source errors)` : '';
    toast(`Scan done: ${digest.stats.total} advisories${errs}`);
    if (digest.errors?.length) {
      console.warn('Source errors', digest.errors);
    }
  } catch (error) {
    console.error(error);
    toast(`Scan failed: ${error.message}`, 4000);
    status.textContent = 'Scan failed';
  } finally {
    progress.remove();
    state.scanning = false;
    button.disabled = false;
    button.textContent = 'Run scan';
  }
}

/* --------------------------------------------------------------------- misc */

function syncHash() {
  const params = new URLSearchParams();
  const stack = stackParam();
  if (stack) params.set('s', stack);
  if (state.openItemKey) params.set('item', state.openItemKey);
  if (state.view !== 'digest') params.set('view', state.view);
  const next = params.toString() ? `#${params.toString()}` : '';
  if (location.hash !== next) history.replaceState(null, '', next || location.pathname);
}

function setView(view) {
  state.view = view;
  syncHash();
  for (const tab of document.querySelectorAll('.tab')) {
    tab.classList.toggle('is-active', tab.dataset.view === view);
  }
  for (const name of ['digest', 'weekly', 'about']) {
    $(`view-${name}`).hidden = name !== view;
  }
}

async function copyDigest() {
  if (!state.digest) return;
  const text = buildMarkdownDigest(state.digest, { limit: 15 });
  try {
    await navigator.clipboard.writeText(text);
    toast('Digest copied as Markdown');
  } catch {
    const blob = new Blob([text], { type: 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'stackwatch-digest.md';
    a.click();
    URL.revokeObjectURL(url);
    toast('Digest downloaded');
  }
}

/* --------------------------------------------------------------------- boot */

async function boot() {
  renderPresets();
  renderStack();

  $('tech-search').addEventListener('input', (event) => renderSuggestions(event.target.value));
  $('tech-search').addEventListener('focus', (event) => {
    if (event.target.value) renderSuggestions(event.target.value);
  });
  document.addEventListener('click', (event) => {
    if (!event.target.closest('.picker')) $('suggestions').hidden = true;
  });
  $('clear-btn').addEventListener('click', () => {
    state.stack = [];
    renderStack();
    syncHash();
    markStale();
  });
  $('scan-btn').addEventListener('click', runScan);
  $('refresh-btn').addEventListener('click', runScan);
  $('export-btn').addEventListener('click', copyDigest);
  for (const tab of document.querySelectorAll('.tab')) {
    tab.addEventListener('click', () => setView(tab.dataset.view));
  }
  for (const chip of document.querySelectorAll('#filters .chip')) {
    chip.addEventListener('click', () => {
      state.filter = chip.dataset.filter;
      for (const other of document.querySelectorAll('#filters .chip')) other.classList.toggle('is-active', other === chip);
      renderList();
    });
  }
  $('sort-select').addEventListener('change', (event) => {
    state.sort = event.target.value;
    renderList();
  });
  document.querySelector('[data-close]').addEventListener('click', closeDrawer);
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') closeDrawer();
  });

  state.kev = await loadKev();

  const initialView = new URLSearchParams(location.hash.replace(/^#/, '')).get('view');
  if (initialView) setView(initialView);

  const hashParams = new URLSearchParams(location.hash.replace(/^#/, ''));
  const hashStack = hashParams.get('s');
  const pendingItem = hashParams.get('item');
  if (hashStack) {
    const parsed = hashStack.split(',').map((part) => {
      const [id, version] = part.split('@');
      const tech = findTech(id);
      return tech ? { id: tech.id, name: tech.name, version: version || null, sample: tech.sample } : null;
    }).filter(Boolean);
    if (parsed.length) {
      state.stack = parsed;
      renderStack();
      const preset = presetForStack(parsed);
      if (preset) {
        try {
          setDigest(await loadPresetDigest(preset.id));
          openItemByKey(pendingItem);
          return;
        } catch { /* fall through to a live scan */ }
      }
      await runScan();
      return;
    }
  }

  const preset = PRESETS[0];
  applyPresetStack(preset);
  try {
    setDigest(await loadPresetDigest(preset.id));
    openItemByKey(pendingItem);
  } catch (error) {
    console.warn(error);
    $('status').textContent = 'No prebuilt digest found, run a scan';
  }
}

boot();
