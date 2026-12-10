import { Suspense, lazy, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { motion, AnimatePresence } from 'framer-motion';

import { PRESETS, findTech, searchCatalog, splitEntry } from '../src/core/catalog.mjs';
import { buildDigest, buildMarkdownDigest } from '../src/core/digest.mjs';
import { parseManifest, manifestToStackEntries } from '../src/core/import-stack.mjs';
import { selectItems, matchesFilter, FILTERS, SORTS } from './lib/digest-view.js';
import { buildReport, downloadReport } from './lib/report.js';
import { indexKev } from '../src/core/sources/kev.mjs';
// three.js is heavy and only the hero needs it: load the scene as its own chunk.
const ShieldScene = lazy(() => import('./components/ShieldScene.jsx'));
import { SceneBoundary, supportsWebGL } from './components/SceneBoundary.jsx';
import {
  safeHref,
  SOURCE_LABEL,
  MATCH_LABEL,
  formatDate,
  relativeDate,
  describeRanges,
  markdownish,
} from './lib/format.js';

const DATA_DIR = 'data';
const PAGE = 40;

const stackParam = (stack) => stack.map((s) => (s.version ? `${s.id}@${s.version}` : s.id)).join(',');

function presetKey(entries) {
  // Normalise both sides through the catalog: the hash carries package names
  // ("@react-three/fiber"), the stack carries catalog ids ("react-three-fiber").
  return entries
    .map((entry) => {
      const { name, version } = splitEntry(entry);
      const tech = findTech(name);
      return `${tech ? tech.id : name}@${version ?? ''}`;
    })
    .sort()
    .join(',');
}

function presetForStack(stack) {
  const key = presetKey(stack.map((s) => `${s.id}@${s.version ?? ''}`));
  return PRESETS.find((p) => presetKey(p.stack) === key) ?? null;
}

function toStack(entries) {
  return entries
    .map((entry) => {
      const { name, version } = splitEntry(entry);
      const tech = findTech(name);
      return tech ? { id: tech.id, name: tech.name, version: version || null, sample: tech.sample } : null;
    })
    .filter(Boolean);
}

/* ------------------------------------------------------------------ atoms */

function Counter({ value }) {
  // Plain value: the hero numbers are load-time facts and must be exact on first paint.
  return <>{value}</>;
}

function Severity({ severity }) {
  const known = ['critical', 'high', 'medium', 'low'].includes(severity);
  return <span className={`sev sev-${known ? severity : 'unknown'}`}>{known ? severity : 'unscored'}</span>;
}

function SceneFallback() {
  // Shown when WebGL is unavailable: a still mark instead of an empty panel.
  return (
    <div className="scene scene-fallback" aria-hidden="true">
      <svg viewBox="0 0 24 24">
        <path
          d="M12 2.5 4.5 5.6v5.6c0 4.6 3.1 8.8 7.5 10.3 4.4-1.5 7.5-5.7 7.5-10.3V5.6L12 2.5Z"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.2"
        />
        <path d="M8.4 11.8l2.5 2.6 4.7-5" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    </div>
  );
}

function Toast({ message }) {
  return (
    <AnimatePresence>
      {message ? (
        <motion.div
          className="toast"
          initial={{ opacity: 0, y: 14 }}
          animate={{ opacity: 1, y: 0 }}
          exit={{ opacity: 0, y: 10 }}
        >
          {message}
        </motion.div>
      ) : null}
    </AnimatePresence>
  );
}

/* ------------------------------------------------------------------- app */

export default function App() {
  const [stack, setStack] = useState([]);
  const [digest, setDigest] = useState(null);
  const [kev, setKev] = useState(null);
  const [view, setView] = useState('digest');
  const [filter, setFilter] = useState('all');
  const [sort, setSort] = useState('risk');
  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState(null);
  const [openItem, setOpenItem] = useState(null);
  const [toast, setToast] = useState('');
  const [query, setQuery] = useState('');
  const [search, setSearch] = useState('');
  const [techFilter, setTechFilter] = useState(null);
  const [visible, setVisible] = useState(PAGE);
  const [importOpen, setImportOpen] = useState(false);
  const [importText, setImportText] = useState('');
  const [importName, setImportName] = useState('');
  const [importNote, setImportNote] = useState('');
  const [booted, setBooted] = useState(false);
  // Resolved once: a machine without WebGL gets the static panel, not a crash.
  const [webgl] = useState(() => supportsWebGL());

  const notify = useCallback((message, ms = 2400) => {
    setToast(message);
    window.clearTimeout(notify._t);
    notify._t = window.setTimeout(() => setToast(''), ms);
  }, []);

  const loadPreset = useCallback(async (presetId) => {
    const res = await fetch(`${DATA_DIR}/digest-${presetId}.json`);
    if (!res.ok) throw new Error('no prebuilt digest');
    return res.json();
  }, []);

  const applyDigest = useCallback((next) => {
    setDigest(next);
    if (next.stack?.length) {
      setStack(next.stack.map((s) => ({ id: s.id, name: s.name, version: s.version, sample: s.sample })));
    }
  }, []);

  const runScan = useCallback(async () => {
    if (scanning) return;
    if (stack.length === 0) {
      notify('Add at least one technology first');
      return;
    }
    setScanning(true);
    setProgress({ label: 'Contacting feeds...', pct: 6 });
    try {
      const next = await buildDigest({
        stack: stackParam(stack),
        days: 120,
        enabled: { osv: true, nvd: true, ghsa: false },
        kev,
        onProgress: ({ stage, source, tech, index = 0, total = 1 }) => {
          if (stage === 'fetch') {
            setProgress({
              label: `${(SOURCE_LABEL[source] ?? source).toUpperCase()}: ${tech} (${index + 1}/${total})`,
              pct: Math.min(92, 8 + (index / total) * 84),
            });
          } else {
            setProgress({ label: 'Merging and ranking...', pct: 96 });
          }
        },
      });
      applyDigest(next);
      notify(`Scan done: ${next.stats.total} advisories`);
      if (next.errors?.length) console.warn('Source errors', next.errors);
    } catch (error) {
      console.error(error);
      notify(`Scan failed: ${error.message}`, 4000);
    } finally {
      setScanning(false);
      setProgress(null);
    }
  }, [applyDigest, kev, notify, scanning, stack]);

  /* boot ------------------------------------------------------------- */
  const initialHash = useMemo(() => new URLSearchParams(window.location.hash.replace(/^#/, '')), []);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      let kevIndex = null;
      try {
        const res = await fetch(`${DATA_DIR}/kev.json`);
        if (res.ok) kevIndex = indexKev(await res.json());
      } catch {
        /* KEV is optional: the digest still works without exploitation data */
      }
      if (cancelled) return;
      setKev(kevIndex);

      const params = initialHash;
      const hashStack = params.get('s');
      const pendingItem = params.get('item');
      const initialView = params.get('view');
      if (initialView) setView(initialView);

      const parsed = hashStack ? toStack(hashStack.split(',')) : [];
      if (parsed.length) {
        setStack(parsed);
        const preset = presetForStack(parsed);
        if (preset) {
          try {
            const next = await loadPreset(preset.id);
            if (cancelled) return;
            setDigest(next);
            if (pendingItem) {
              const hit = next.items.find((i) => i.key === pendingItem || (i.aliases ?? []).includes(pendingItem));
              if (hit) setOpenItem(hit);
            }
            return;
          } catch {
            /* fall through to a live scan */
          }
        }
        return;
      }

      const preset = PRESETS[0];
      setStack(toStack(preset.stack));
      try {
        const next = await loadPreset(preset.id);
        if (!cancelled) setDigest(next);
      } catch {
        if (!cancelled) notify('No prebuilt digest found, run a scan');
      }
    })()
      .catch((error) => console.error('boot failed', error))
      .finally(() => {
        if (!cancelled) setBooted(true);
      });
    return () => {
      cancelled = true;
    };
  }, [initialHash, loadPreset, notify]);

  /* url sync --------------------------------------------------------- */
  useEffect(() => {
    // Wait for boot: rewriting the hash earlier would drop #item= before it is read.
    if (!booted) return;
    const params = new URLSearchParams();
    const param = stackParam(stack);
    if (param) params.set('s', param);
    if (openItem) params.set('item', openItem.key);
    if (view !== 'digest') params.set('view', view);
    const next = params.toString() ? `#${params.toString()}` : '';
    if (window.location.hash !== next) window.history.replaceState(null, '', next || window.location.pathname);
  }, [booted, stack, openItem, view]);

  /* derived ---------------------------------------------------------- */
  const items = useMemo(
    () => selectItems(digest?.items, { filter, sort, query: search, techId: techFilter }),
    [digest, filter, sort, search, techFilter],
  );

  // Any change to the view starts the list again from the top.
  useEffect(() => {
    setVisible(PAGE);
  }, [filter, sort, search, techFilter, digest]);

  const countFor = useCallback(
    (key) => (digest?.items ?? []).filter((item) => matchesFilter(item, key)).length,
    [digest],
  );

  const techName = useCallback(
    (id) => digest?.stack?.find((s) => s.id === id)?.name ?? id,
    [digest],
  );

  const suggestions = useMemo(
    () => (query ? searchCatalog(query, 7).filter((t) => !stack.some((s) => s.id === t.id)) : []),
    [query, stack],
  );

  const stats = digest?.stats;
  const statusLabel = scanning
    ? 'Scanning...'
    : digest
      ? `Updated ${new Date(digest.generatedAt).toLocaleString('en-GB', {
          day: '2-digit',
          month: 'short',
          hour: '2-digit',
          minute: '2-digit',
        })}`
      : 'Loading data...';

  /* stack editing ---------------------------------------------------- */
  const addTech = (tech) => {
    setStack((current) => [...current, { id: tech.id, name: tech.name, version: null, sample: tech.sample }]);
    setQuery('');
  };
  const setVersion = (id, version) =>
    setStack((current) => current.map((s) => (s.id === id ? { ...s, version: version.trim() || null } : s)));
  const removeTech = (id) => setStack((current) => current.filter((s) => s.id !== id));
  const usePreset = async (preset) => {
    setStack(toStack(preset.stack));
    try {
      applyDigest(await loadPreset(preset.id));
      notify(`Loaded the ${preset.name} digest`);
    } catch {
      notify('Prebuilt digest missing, run a scan');
    }
  };

  const exportDigest = (format) => {
    if (!digest) return;
    try {
      const name = downloadReport(buildReport(digest, { format, limit: 40 }));
      notify(`Saved ${name}`);
    } catch (error) {
      notify(`Export failed: ${error.message}`, 4000);
    }
  };

  const applyImport = (text, filename) => {
    const result = parseManifest(text, filename ?? '');
    if (result.error) {
      setImportNote(result.error);
      notify(result.error, 4000);
      return;
    }
    const entries = manifestToStackEntries(result);
    if (!entries.length) {
      setImportNote(`Nothing in this file is in the catalog yet (${result.unmatched.slice(0, 3).map((u) => u.name).join(', ')}).`);
      return;
    }
    setStack(toStack(entries));
    const parts = [`Imported ${result.entries.length} technolog${result.entries.length === 1 ? 'y' : 'ies'}`];
    if (result.withVersion) parts.push(`${result.withVersion} with a version`);
    if (result.unmatched.length) parts.push(`${result.unmatched.length} package${result.unmatched.length === 1 ? '' : 's'} not in the catalog`);
    if (result.ignored.length) parts.push(`${result.ignored.length} ignored`);
    const note = `${parts.join(', ')}. Press Run scan to refresh the digest.`;
    setImportNote(note);
    notify(`Imported ${result.entries.length} technolog${result.entries.length === 1 ? 'y' : 'ies'}`, 3200);
  };

  const copyDigest = async () => {
    if (!digest) return;
    const text = buildMarkdownDigest(digest, { limit: 15 });
    try {
      await navigator.clipboard.writeText(text);
      notify('Digest copied as Markdown');
    } catch {
      const blob = new Blob([text], { type: 'text/markdown' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'stackwatch-digest.md';
      a.click();
      URL.revokeObjectURL(url);
      notify('Digest downloaded');
    }
  };

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand">
          <svg className="brand-mark" viewBox="0 0 24 24" aria-hidden="true">
            <path d="M12 2.5 4.5 5.6v5.6c0 4.6 3.1 8.8 7.5 10.3 4.4-1.5 7.5-5.7 7.5-10.3V5.6L12 2.5Z" fill="none" stroke="currentColor" strokeWidth="1.6" />
            <path d="M8.4 11.8l2.5 2.6 4.7-5" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          <div>
            <h1>StackWatch</h1>
            <p className="tagline">Stack-aware vulnerability digest</p>
          </div>
        </div>

        <nav className="tabs">
          {['digest', 'weekly', 'sources'].map((name) => (
            <button key={name} className={`tab ${view === name ? 'is-active' : ''}`} onClick={() => setView(name)}>
              {name === 'digest' ? 'Digest' : name === 'weekly' ? 'Weekly' : 'Sources'}
              {view === name && <motion.span className="tab-underline" layoutId="tab-underline" />}
            </button>
          ))}
        </nav>

        <div className="topbar-actions">
          <span className="status">{statusLabel}</span>
          <button className="btn btn-ghost" onClick={runScan} disabled={scanning}>
            Refresh live
          </button>
        </div>
      </header>

      <section className="hero">
        <motion.div
          className="hero-copy"
          initial={{ opacity: 0, y: 18 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.55, ease: 'easeOut' }}
        >
          <span className="eyebrow">Public CVE feeds · filtered to your stack</span>
          <h2>
            Which CVEs actually <em>hit your stack</em>?
          </h2>
          <p>
            Declare what you run. StackWatch reads NVD, GitHub advisories, OSV and CISA KEV, drops everything that is
            not yours, and ranks what is left by severity, real exploitation and recency.
          </p>
          <div className="hero-stats">
            {[
              { label: 'advisories', value: stats?.total ?? 0 },
              { label: 'critical', value: stats?.bySeverity?.critical ?? 0 },
              { label: 'exploited', value: stats?.exploited ?? 0 },
              { label: 'your version', value: stats?.matchesVersion ?? 0 },
            ].map((stat) => (
              <div className="hero-stat" key={stat.label}>
                <b>
                  <Counter value={stat.value} />
                </b>
                <span>{stat.label}</span>
              </div>
            ))}
          </div>
        </motion.div>
        <SceneBoundary fallback={<SceneFallback />}>
          <Suspense fallback={<div className="scene" />}>
            {webgl ? <ShieldScene nodes={stack.length || 5} /> : <SceneFallback />}
          </Suspense>
        </SceneBoundary>
      </section>

      <main className="layout">
        <aside className="sidebar">
          <section className="panel">
            <div className="panel-head">
              <h3>Your stack</h3>
              {stack.length > 0 && (
                <button className="link-btn" onClick={() => setStack([])}>
                  clear
                </button>
              )}
            </div>

            <div className="chips">
              <AnimatePresence initial={false}>
                {stack.map((entry) => (
                  <motion.span
                    className="stack-chip"
                    key={entry.id}
                    layout
                    initial={{ opacity: 0, scale: 0.9 }}
                    animate={{ opacity: 1, scale: 1 }}
                    exit={{ opacity: 0, scale: 0.9 }}
                  >
                    <span className="name">{entry.name}</span>
                    <input
                      value={entry.version ?? ''}
                      placeholder={entry.sample ?? 'version'}
                      aria-label={`${entry.name} version`}
                      onChange={(event) => setVersion(entry.id, event.target.value)}
                    />
                    <button onClick={() => removeTech(entry.id)} title={`Remove ${entry.name}`}>
                      ×
                    </button>
                  </motion.span>
                ))}
              </AnimatePresence>
              {stack.length === 0 && <p className="hint">No technology yet. Pick one below or start from a starter.</p>}
            </div>

            <div className="picker">
              <input
                type="search"
                value={query}
                placeholder="Add a technology (nginx, Django, React...)"
                onChange={(event) => setQuery(event.target.value)}
                onFocus={() => query && setQuery(query)}
              />
              <AnimatePresence>
                {suggestions.length > 0 && (
                  <motion.div
                    className="suggestions"
                    initial={{ opacity: 0, y: -6 }}
                    animate={{ opacity: 1, y: 0 }}
                    exit={{ opacity: 0, y: -6 }}
                  >
                    {suggestions.map((tech) => (
                      <button key={tech.id} className="suggestion" onClick={() => addTech(tech)}>
                        <span>{tech.name}</span>
                        <span className="cat">{tech.category}</span>
                      </button>
                    ))}
                  </motion.div>
                )}
              </AnimatePresence>
            </div>

            <div className="presets">
              <span className="presets-label">Starters</span>
              <div className="preset-row">
                {PRESETS.map((preset) => (
                  <button key={preset.id} className="preset" onClick={() => usePreset(preset)}>
                    {preset.name}
                  </button>
                ))}
              </div>
            </div>

            <div className="import">
              <button className="link-btn" onClick={() => setImportOpen((open) => !open)}>
                {importOpen ? 'Hide import' : 'Import from a manifest'}
              </button>
              {importOpen && (
                <div className="import-body">
                  <p className="hint">
                    package.json, requirements.txt, composer.json or Gemfile.lock. A range imports the lowest version it
                    allows, so the version check stays honest.
                  </p>
                  <input
                    className="import-file"
                    type="file"
                    accept=".json,.txt,.lock,.mod"
                    onChange={async (event) => {
                      const file = event.target.files?.[0];
                      if (!file) return;
                      setImportName(file.name);
                      setImportText(await file.text());
                      setImportNote('');
                    }}
                  />
                  <textarea
                    className="import-text"
                    rows={5}
                    value={importText}
                    placeholder="or paste the file contents here"
                    onChange={(event) => {
                      setImportText(event.target.value);
                      setImportName('');
                      setImportNote('');
                    }}
                  />
                  <button className="btn" onClick={() => applyImport(importText, importName)} disabled={!importText.trim()}>
                    Use this stack
                  </button>
                  {importNote && <p className="hint import-note">{importNote}</p>}
                </div>
              )}
            </div>

            <button className="btn btn-primary" onClick={runScan} disabled={scanning}>
              {scanning ? 'Scanning...' : 'Run scan'}
            </button>

            {progress && (
              <div className="progress">
                <div className="track">
                  <motion.span animate={{ width: `${progress.pct}%` }} transition={{ duration: 0.3 }} />
                </div>
                <span>{progress.label}</span>
              </div>
            )}

            <p className="hint">Version optional. When you give one, advisories are checked against it.</p>
          </section>

          <section className="panel">
            <div className="panel-head">
              <h3>Coverage</h3>
            </div>
            <ul className="coverage">
              {(stats?.byTech ?? []).map((tech) => {
                const max = Math.max(...(stats?.byTech ?? []).map((t) => t.count), 1);
                return (
                  <li key={tech.id} className={techFilter === tech.id ? 'is-active' : ''}>
                    <button
                      className="cov-btn"
                      onClick={() => setTechFilter((current) => (current === tech.id ? null : tech.id))}
                      title={tech.count ? `Show only ${tech.name}` : `${tech.name} has no advisories`}
                      disabled={!tech.count}
                    >
                      <span className="cov-name">{tech.name}</span>
                    <span className="bar">
                      <motion.span
                        initial={{ width: 0 }}
                        animate={{ width: `${Math.round((tech.count / max) * 100)}%` }}
                        transition={{ duration: 0.6 }}
                      />
                    </span>
                      <span className="count">{tech.count}</span>
                    </button>
                  </li>
                );
              })}
              {!stats && <li className="hint">Run a scan to see per-technology counts.</li>}
            </ul>
          </section>
        </aside>

        <section className="content">
          <div className="print-only">
            <h1>Stack vulnerability digest</h1>
            {digest ? (
              <>
                <p>
                  Stack: {digest.stack.map((s) => `${s.name}${s.version ? ` ${s.version}` : ''}`).join(', ')}
                </p>
                <p>
                  {digest.stats.total} advisories, {digest.stats.bySeverity.critical} critical, {digest.stats.exploited}{' '}
                  exploited in the wild, {digest.stats.matchesVersion} affecting the declared version. Generated{' '}
                  {formatDate(digest.generatedAt)}.
                </p>
                {(techFilter || filter !== 'all' || search) && (
                  <p>
                    Filtered view: {filter !== 'all' ? `${filter} ` : ''}
                    {techFilter ? `only ${techName(techFilter)} ` : ''}
                    {search ? `matching "${search}" ` : ''}({items.length} of {digest.stats.total} shown)
                  </p>
                )}
              </>
            ) : null}
          </div>
          <AnimatePresence mode="wait">
            {view === 'digest' && (
              <motion.div
                key="digest"
                initial={{ opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -8 }}
                transition={{ duration: 0.22 }}
              >
                <div className="toolbar">
                  <div className="toolbar-top">
                    <input
                      className="search"
                      type="search"
                      value={search}
                      placeholder="Search a CVE, a technology, or words from the title"
                      aria-label="Search the digest"
                      onChange={(event) => setSearch(event.target.value)}
                    />
                    <div className="toolbar-right">
                      <label className="sort">
                        Sort
                        <select value={sort} onChange={(event) => setSort(event.target.value)}>
                          {SORTS.map(([key, label]) => (
                            <option key={key} value={key}>
                              {label}
                            </option>
                          ))}
                        </select>
                      </label>
                      <div className="export">
                        <button className="btn btn-ghost" onClick={() => exportDigest('markdown')} disabled={!digest}>
                          Report .md
                        </button>
                        <button className="btn btn-ghost" onClick={() => exportDigest('csv')} disabled={!digest}>
                          CSV
                        </button>
                        <button className="btn btn-ghost" onClick={() => exportDigest('json')} disabled={!digest}>
                          JSON
                        </button>
                        <button className="btn btn-ghost" onClick={() => window.print()} disabled={!digest}>
                          Print
                        </button>
                      </div>
                      <button className="btn btn-ghost" onClick={copyDigest} disabled={!digest}>
                        Copy digest
                      </button>
                    </div>
                  </div>

                  <div className="filters">
                    {FILTERS.map(([key, label]) => (
                      <button
                        key={key}
                        className={`chip ${filter === key ? 'is-active' : ''}`}
                        onClick={() => setFilter(key)}
                      >
                        {label}
                        {key !== 'all' && digest ? <span className="chip-count">{countFor(key)}</span> : null}
                      </button>
                    ))}
                  </div>

                  <div className="list-status">
                    <span>
                      Showing <b>{Math.min(visible, items.length)}</b> of <b>{items.length}</b>
                      {digest && items.length !== digest.items.length ? ` matching (${digest.items.length} in the digest)` : ''}
                    </span>
                    {techFilter ? (
                      <button className="active-tech" onClick={() => setTechFilter(null)}>
                        Only {techName(techFilter)} ×
                      </button>
                    ) : null}
                    {digest?.errors?.length ? (
                      <span className="source-warning">
                        {digest.errors.length} source {digest.errors.length === 1 ? 'request' : 'requests'} failed:{' '}
                        {digest.errors.map((error) => `${SOURCE_LABEL[error.source] ?? error.source} ${error.techId}`).join(', ')}
                      </span>
                    ) : null}
                  </div>
                </div>

                <div className="list">
                  {!digest && <div className="empty">Loading the digest...</div>}
                  {digest && items.length === 0 && (
                    <div className="empty">
                      Nothing matches this {search || techFilter || filter !== 'all' ? 'search' : 'filter'}. Try All, clear
                      the search, or widen the stack.
                    </div>
                  )}
                  {items.slice(0, visible).map((item, index) => (
                    <motion.button
                      key={item.key}
                      className="item"
                      onClick={() => setOpenItem(item)}
                      initial={{ opacity: 0, y: 14 }}
                      animate={{ opacity: 1, y: 0 }}
                      transition={{ duration: 0.3, delay: Math.min(index * 0.015, 0.25) }}
                      whileHover={{ y: -2 }}
                    >
                      <Severity severity={item.severity} />
                      <div className="item-main">
                        <div className="item-title">{item.title}</div>
                        <div className="item-meta">
                          <span className="tag tech">
                            {item.techName}
                            {item.declaredVersion ? ` ${item.declaredVersion}` : ''}
                          </span>
                          <span className="tag mono">{item.key}</span>
                          {item.cvss ? <span className="tag">CVSS {item.cvss}</span> : null}
                          {item.kev ? <span className="tag kev">exploited in the wild</span> : null}
                          {item.versionMatch === true ? <span className="tag mine">affects your version</span> : null}
                          {item.versionMatch === false ? <span className="tag not-mine">not your version</span> : null}
                          {item.versionMatch === null && item.declaredVersion ? (
                            <span className="tag not-mine">check manually</span>
                          ) : null}
                          <span className="srcs">{item.sources.map((s) => SOURCE_LABEL[s] ?? s).join(' + ')}</span>
                        </div>
                      </div>
                      <div className="item-side">
                        <div className="score">
                          <b>{item.score}</b> risk
                        </div>
                        <div className="date">
                          {formatDate(item.published)} · {relativeDate(item.published)}
                        </div>
                      </div>
                    </motion.button>
                  ))}
                  {items.length > visible && (
                    <button className="btn btn-ghost loadmore" onClick={() => setVisible((current) => current + PAGE)}>
                      Show {Math.min(PAGE, items.length - visible)} more
                    </button>
                  )}
                </div>
              </motion.div>
            )}

            {view === 'weekly' && (
              <motion.div
                key="weekly"
                className="weekly"
                initial={{ opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -8 }}
                transition={{ duration: 0.22 }}
              >
                {(digest?.weekly ?? []).map((week, index) => {
                  const start = new Date(week.weekStart);
                  const end = new Date(start.getTime() + 6 * 86400000);
                  return (
                    <motion.div
                      className="week"
                      key={week.weekStart}
                      initial={{ opacity: 0, y: 16 }}
                      animate={{ opacity: 1, y: 0 }}
                      transition={{ delay: Math.min(index * 0.04, 0.3) }}
                    >
                      <h3>Week of {start.toLocaleDateString('en-GB', { day: '2-digit', month: 'short' })}</h3>
                      <div className="week-sub">
                        {start.toLocaleDateString('en-GB')} - {end.toLocaleDateString('en-GB')}
                      </div>
                      <div className="week-stats">
                        <span>
                          <b>{week.total}</b> advisories
                        </span>
                        <span>
                          <b>{week.critical}</b> critical
                        </span>
                        <span>
                          <b>{week.exploited}</b> exploited
                        </span>
                        <span>
                          <b>{week.matchesVersion}</b> your version
                        </span>
                      </div>
                      <ol>
                        {week.top.map((key) => {
                          const item = digest.items.find((i) => i.key === key);
                          return item ? <li key={key}>{`${item.techName}: ${item.title}`}</li> : null;
                        })}
                      </ol>
                    </motion.div>
                  );
                })}
                {digest && (digest.weekly ?? []).length === 0 && <div className="empty">No dated advisories yet.</div>}
              </motion.div>
            )}

            {view === 'sources' && (
              <motion.div
                key="sources"
                className="panel about"
                initial={{ opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -8 }}
                transition={{ duration: 0.22 }}
              >
                <h3>Where this comes from</h3>
                <p>
                  StackWatch reads public vulnerability data, keeps only what concerns the stack you declared, and
                  ranks what is left. Nothing is hand-curated.
                </p>
                <ul className="sources">
                  <li>
                    <strong>NVD / CVE</strong> - the CVE record of record, with CVSS v3.1 and v4 scores. Used for
                    infrastructure: servers, databases, operating systems.
                  </li>
                  <li>
                    <strong>GitHub Security Advisories</strong> - vendor advisories for open-source packages,
                    including the vulnerable version range and the first patched version.
                  </li>
                  <li>
                    <strong>OSV.dev</strong> - package advisories for npm, PyPI, Packagist, Maven, RubyGems, NuGet, Go
                    and crates.io, with machine-readable affected ranges.
                  </li>
                  <li>
                    <strong>CISA KEV</strong> - the catalog of vulnerabilities known to be exploited in the wild. A KEV
                    hit is the reason to patch today.
                  </li>
                </ul>
                <h3>How the ranking works</h3>
                <p>
                  Severity (critical 100 to low 25), a CISA KEV hit (+60), whether your declared version falls inside
                  the affected range (+45), the CVSS base score, and recency (up to +25 in the first week). Duplicates
                  across feeds merge by CVE or GHSA ID, so one bug appears once with every source attached.
                </p>
                <h3>How matching works</h3>
                <p>
                  Packages are matched by exact package name and ecosystem. Infrastructure is matched by the CVE's CPE
                  configuration where NVD publishes one, otherwise by the advisory naming the product as its subject;
                  plugin CVEs that merely mention your product are dropped. Every item shows which rule matched it.
                </p>
                <p className="fineprint">
                  Data is fetched from the public feeds above at build time. Free-tier rate limits are respected by
                  spacing requests; the scheduled build can use an API key for a wider window.
                </p>
              </motion.div>
            )}
          </AnimatePresence>
        </section>
      </main>

      <AnimatePresence>
        {openItem && <Drawer item={openItem} onClose={() => setOpenItem(null)} />}
      </AnimatePresence>

      <Toast message={toast} />
    </div>
  );
}

/* ---------------------------------------------------------------- drawer */

function Drawer({ item, onClose }) {
  useEffect(() => {
    document.body.style.overflow = 'hidden';
    const onKey = (event) => event.key === 'Escape' && onClose();
    window.addEventListener('keydown', onKey);
    return () => {
      document.body.style.overflow = '';
      window.removeEventListener('keydown', onKey);
    };
  }, [onClose]);

  const ranges = describeRanges(item);
  const verdict =
    item.versionMatch === true
      ? `Your ${item.techName} ${item.declaredVersion} is in the affected range.`
      : item.versionMatch === false
        ? `Your ${item.techName} ${item.declaredVersion} is outside the affected range.`
        : 'We could not decide this from the published data. Check the advisory against your build.';

  return (
    <>
      <motion.div
        className="drawer-backdrop"
        initial={{ opacity: 0 }}
        animate={{ opacity: 1 }}
        exit={{ opacity: 0 }}
        onClick={onClose}
      />
      <motion.aside
        className="drawer-panel"
        initial={{ x: 60, opacity: 0 }}
        animate={{ x: 0, opacity: 1 }}
        exit={{ x: 60, opacity: 0 }}
        transition={{ type: 'spring', stiffness: 320, damping: 32 }}
      >
        <div className="drawer-head">
          <div>
            <Severity severity={item.severity} />
            <h2>{item.title}</h2>
          </div>
          <button className="close" onClick={onClose}>
            Close
          </button>
        </div>

        <dl className="kv">
          <dt>Identifier</dt>
          <dd>{item.key}</dd>
          <dt>Aliases</dt>
          <dd>{(item.aliases ?? []).filter((a) => a !== item.key).join(', ') || 'none'}</dd>
          <dt>Technology</dt>
          <dd>
            {item.techName}
            {item.declaredVersion ? ` ${item.declaredVersion}` : ''}
          </dd>
          <dt>Published</dt>
          <dd>
            {formatDate(item.published)} ({relativeDate(item.published)})
          </dd>
          <dt>Severity</dt>
          <dd>{item.cvss ? `${item.severity} - CVSS ${item.cvss}` : item.severity}</dd>
          <dt>Sources</dt>
          <dd>{item.sources.map((s) => SOURCE_LABEL[s] ?? s).join(', ')}</dd>
          <dt>Matched by</dt>
          <dd>{MATCH_LABEL[item.matchReason] ?? item.matchReason}</dd>
          {item.kev ? (
            <>
              <dt>Exploited</dt>
              <dd>in CISA KEV{item.kev.dueDate ? `, patch due ${item.kev.dueDate}` : ''}</dd>
            </>
          ) : null}
        </dl>

        <section className="section">
          <h4>What happened</h4>
          <p dangerouslySetInnerHTML={{ __html: markdownish(item.details || item.summary || 'No description published.') }} />
        </section>

        {item.declaredVersion ? (
          <section className="section">
            <h4>Your version</h4>
            <p>
              {verdict}
              {item.versionMatchBasis ? ` Basis: ${item.versionMatchBasis}.` : ''}
            </p>
          </section>
        ) : null}

        {ranges.length > 0 && (
          <section className="section">
            <h4>Affected versions</h4>
            <p>{ranges.join('  ·  ')}</p>
          </section>
        )}

        <section className="section">
          <h4>Fixed in</h4>
          <p>
            {item.fixedIn?.length
              ? item.fixedIn.join(', ')
              : item.sources.includes('osv') || item.sources.includes('ghsa')
                ? 'No patched version published yet. See the advisory below.'
                : 'No machine-readable fix version. See the vendor advisory below.'}
          </p>
        </section>

        {item.reasons?.length > 0 && (
          <section className="section">
            <h4>Why it ranks here</h4>
            <div className="reasons">
              {item.reasons.map((reason) => (
                <span className="tag" key={reason}>
                  {reason}
                </span>
              ))}
            </div>
          </section>
        )}

        {(item.refs ?? []).length > 0 && (
          <section className="section">
            <h4>Sources</h4>
            <ul className="refs">
              {(item.refs ?? []).slice(0, 8).map((ref) => (
                <li key={ref.url}>
                  <a href={safeHref(ref.url) ?? '#'} target="_blank" rel="noopener noreferrer">
                    {ref.url}
                  </a>
                </li>
              ))}
            </ul>
          </section>
        )}
      </motion.aside>
    </>
  );
}
