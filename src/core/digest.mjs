// The digest engine: fetch -> normalize -> filter to the declared stack -> merge duplicates
// -> check the declared version -> rank -> group by week.
//
// Runs unchanged in Node (scheduled build, server) and in the browser (live refresh).

import { parseStack } from './catalog.mjs';
import { createLimiter } from './http.mjs';
import { fetchOsv } from './sources/osv.mjs';
import { fetchNvd } from './sources/nvd.mjs';
import { fetchGhsa } from './sources/ghsa.mjs';
import { inOsvRange, satisfiesRangeString, compareVersions } from './version.mjs';

export const SEVERITY_RANK = { critical: 5, high: 4, medium: 3, low: 2, none: 1, unknown: 0 };
const SEVERITY_WEIGHT = { critical: 100, high: 75, medium: 50, low: 25, none: 8, unknown: 30 };

const DAY_MS = 86400000;
const iso = (d) => new Date(d).toISOString();

/** Does the advisory affect the version the user declared? true / false / null (unknown). */
export function versionMatch(item, version) {
  if (!version) return null;
  let decided = null;
  for (const entry of item.affected ?? []) {
    if (entry.ranges?.length) {
      for (const range of entry.ranges) {
        if (range.type === 'SEMVER' || range.type === 'ECOSYSTEM' || range.events) {
          const hit = inOsvRange(version, range.events ?? []);
          if (hit === true) return true;
          if (hit === false) decided = false;
        }
      }
    }
    if (entry.rangeString) {
      const hit = satisfiesRangeString(version, entry.rangeString);
      if (hit === true) return true;
      if (hit === false) decided = false;
    }
  }
  if (Array.isArray(item.versions) && item.versions.length) {
    return item.versions.includes(version);
  }
  return decided;
}

// How much a match reason proves the advisory is really about that technology.
// Used to decide which technology a merged CVE belongs to.
const REASON_PRIORITY = { package: 3, cpe: 3, subject: 2, vendor: 1, mention: 1 };

export function mergeItems(items) {
  const byKey = new Map();
  for (const item of items) {
    const key = item.cve || item.key;
    const existing = byKey.get(key);
    if (!existing) {
      byKey.set(key, {
        ...item,
        // One canonical key per advisory so links, dedupe and exports agree:
        // a package advisory with a CVE alias is keyed by the CVE, not the GHSA id.
        key,
        sources: [item.source],
        aliases: [...new Set(item.aliases ?? [])],
        techs: [{ id: item.techId, name: item.techName }],
      });
      continue;
    }
    if (!existing.techs.some((t) => t.id === item.techId)) {
      existing.techs.push({ id: item.techId, name: item.techName });
    }
    // The same CVE can be reached from two technologies (a WordPress plugin bug found
    // through a WordPress search and a PHP search). Keep the attribution that best
    // proves the match, then the one whose name appears earliest in the description.
    const better = (REASON_PRIORITY[item.matchReason] ?? 0) - (REASON_PRIORITY[existing.matchReason] ?? 0);
    const earliest = (a, b) => {
      const text = (existing.details ?? '').toLowerCase();
      const ia = text.indexOf(String(a).toLowerCase());
      const ib = text.indexOf(String(b).toLowerCase());
      return (ia === -1 ? 1e9 : ia) < (ib === -1 ? 1e9 : ib);
    };
    if (better > 0 || (better === 0 && earliest(item.techName, existing.techName))) {
      existing.techId = item.techId;
      existing.techName = item.techName;
      existing.matchReason = item.matchReason;
    }
    existing.sources = [...new Set([...existing.sources, item.source])];
    existing.aliases = [...new Set([...existing.aliases, ...(item.aliases ?? []), item.id].filter(Boolean))];
    if (SEVERITY_RANK[item.severity] > SEVERITY_RANK[existing.severity]) existing.severity = item.severity;
    if ((item.cvss ?? 0) > (existing.cvss ?? 0)) {
      existing.cvss = item.cvss;
      existing.vector = item.vector ?? existing.vector;
    }
    if ((item.details?.length ?? 0) > (existing.details?.length ?? 0)) {
      existing.details = item.details;
      existing.summary = item.summary || existing.summary;
      existing.title = existing.title || item.title;
    }
    existing.affected = [...(existing.affected ?? []), ...(item.affected ?? [])];
    existing.fixedIn = [...new Set([...(existing.fixedIn ?? []), ...(item.fixedIn ?? [])])];
    if (Array.isArray(item.versions) && item.versions?.length) existing.versions = item.versions;
    const refs = [...(existing.refs ?? []), ...(item.refs ?? [])];
    const seen = new Set();
    existing.refs = refs.filter((r) => r?.url && !seen.has(r.url) && seen.add(r.url));
    if (item.matchReason === 'cpe' || item.matchReason === 'package') existing.matchReason = item.matchReason;
  }
  return [...byKey.values()];
}

/**
 * NVD does not publish machine-readable ranges for most CVEs, but the description almost
 * always states one: "before 1.25.3", "prior to 2.4.58", "through 2.16.0".
 * We read it conservatively and label the result as advisory-text derived.
 */
export function inferVersionMatch(item, version) {
  if (!version || !item.details) return null;
  const text = item.details.slice(0, 700);
  const num = '(\\d+(?:\\.\\d+){1,3})';
  const upperExclusive = new RegExp(`(?:before|prior to|earlier than|lower than)\\s+(?:version\\s+)?${num}`, 'i');
  const upperInclusive = new RegExp(`(?:through|up to|up through|including)\\s+(?:version\\s+)?${num}`, 'i');

  const exclusive = text.match(upperExclusive);
  if (exclusive) {
    const cmp = compareVersions(version, exclusive[1]);
    if (cmp !== null) return { match: cmp < 0, basis: `affected before ${exclusive[1]}` };
  }
  const inclusive = text.match(upperInclusive);
  if (inclusive) {
    const cmp = compareVersions(version, inclusive[1]);
    if (cmp !== null) return { match: cmp <= 0, basis: `affected through ${inclusive[1]}` };
  }
  return null;
}

function scoreItem(item, now) {
  let score = SEVERITY_WEIGHT[item.severity] ?? 30;
  const reasons = [`severity ${item.severity}`];

  if (item.kev) {
    score += 60;
    reasons.push('actively exploited (CISA KEV)');
  }
  if (item.versionMatch === true) {
    score += 45;
    reasons.push('affects your declared version');
  }
  if (item.cvss) {
    score += Math.min(item.cvss, 10);
    reasons.push(`CVSS ${item.cvss}`);
  }
  const ageDays = item.published ? (now - new Date(item.published).getTime()) / DAY_MS : 365;
  const recency = ageDays <= 7 ? 25 : ageDays <= 30 ? 18 : ageDays <= 90 ? 10 : ageDays <= 180 ? 5 : 0;
  score += recency;
  if (recency) reasons.push(`published ${Math.max(0, Math.round(ageDays))}d ago`);

  return { score: Math.round(score), reasons };
}

function weekStart(date) {
  const d = new Date(date);
  const day = (d.getUTCDay() + 6) % 7; // Monday = 0
  d.setUTCDate(d.getUTCDate() - day);
  d.setUTCHours(0, 0, 0, 0);
  return d;
}

export function groupByWeek(items) {
  const weeks = new Map();
  for (const item of items) {
    if (!item.published) continue;
    const start = weekStart(item.published);
    const key = iso(start).slice(0, 10);
    if (!weeks.has(key)) weeks.set(key, { weekStart: key, items: [] });
    weeks.get(key).items.push(item);
  }
  return [...weeks.values()]
    .sort((a, b) => (a.weekStart < b.weekStart ? 1 : -1))
    .slice(0, 12)
    .map((week) => ({
      weekStart: week.weekStart,
      total: week.items.length,
      critical: week.items.filter((i) => i.severity === 'critical').length,
      high: week.items.filter((i) => i.severity === 'high').length,
      exploited: week.items.filter((i) => i.kev).length,
      matchesVersion: week.items.filter((i) => i.versionMatch === true).length,
      top: week.items.slice(0, 5).map((i) => i.key),
    }));
}

/**
 * @param {object} opts
 * @param {string|string[]} opts.stack  e.g. "nginx@1.24,wordpress@6.4.2"
 * @param {number} opts.days            look-back window in days
 * @param {object} opts.enabled         { osv, nvd, ghsa } source switches
 * @param {object} opts.keys            { nvd, ghsa }
 * @param {object} opts.kev             preloaded KEV index ({map})
 * @param {Function} opts.onProgress
 */
export async function buildDigest({
  stack: stackInput,
  days = 120,
  enabled = { osv: true, nvd: true, ghsa: false },
  keys = {},
  kev = null,
  onProgress = () => {},
  now = Date.now(),
  limits = {},
  cache = null,
} = {}) {
  const { stack, unknown } = parseStack(stackInput);
  const errors = [];
  const collected = [];
  const from = new Date(now - days * DAY_MS);
  const pubStartDate = `${from.toISOString().slice(0, 19)}.000Z`;
  const pubEndDate = `${new Date(now).toISOString().slice(0, 19)}.000Z`;

  const nvdLimiter = createLimiter({ minIntervalMs: keys.nvd ? 800 : limits.nvdIntervalMs ?? 6500 });
  const ghsaLimiter = createLimiter({ minIntervalMs: 1200 });

  // A build for several stacks shares one fetch per (source, technology): the free NVD
  // tier allows 5 requests per 30 seconds, so repeat calls would dominate the run.
  const fetchCached = async (key, task) => {
    if (cache?.has(key)) return cache.get(key);
    const value = await task();
    cache?.set(key, value);
    return value;
  };

  const tasks = [];
  stack.forEach((entry, index) => {
    const { tech, version } = entry;
    if (enabled.osv && tech.osv) {
      tasks.push(async () => {
        onProgress({ stage: 'fetch', source: 'osv', tech: tech.name, index, total: stack.length });
        try {
          const items = await fetchCached(`osv:${tech.id}:${days}`, () => fetchOsv(tech));
          collected.push(...items);
        } catch (error) {
          errors.push({ source: 'osv', tech: tech.id, message: error.message });
        }
      });
    }
    if (enabled.ghsa && tech.osv) {
      tasks.push(async () => {
        onProgress({ stage: 'fetch', source: 'ghsa', tech: tech.name, index, total: stack.length });
        try {
          const items = await fetchCached(`ghsa:${tech.id}:${days}`, () =>
            ghsaLimiter(() => fetchGhsa(tech, { publishedSince: from.toISOString().slice(0, 10), token: keys.ghsa })),
          );
          collected.push(...items);
        } catch (error) {
          errors.push({ source: 'ghsa', tech: tech.id, message: error.message });
        }
      });
    }
    if (enabled.nvd && tech.nvd) {
      tasks.push(async () => {
        onProgress({ stage: 'fetch', source: 'nvd', tech: tech.name, index, total: stack.length });
        try {
          const items = await fetchCached(`nvd:${tech.id}:${days}`, () =>
            fetchNvd(tech, {
              pubStartDate,
              pubEndDate,
              apiKey: keys.nvd,
              throttle: (fn) => nvdLimiter(fn),
            }),
          );
          collected.push(...items.filter((i) => withinWindow(i, from, now)));
        } catch (error) {
          errors.push({ source: 'nvd', tech: tech.id, message: error.message });
        }
      });
    }
  });

  for (const task of tasks) await task();

  onProgress({ stage: 'rank' });
  const merged = mergeItems(collected);
  const versions = new Map(stack.map((s) => [s.tech.id, s.version]));

  const items = merged.map((item) => {
    const declared = versions.get(item.techId) ?? null;
    let match = versionMatch(item, declared);
    let matchBasis = match === null ? null : 'published range';
    if (match === null) {
      const inferred = inferVersionMatch(item, declared);
      if (inferred) {
        match = inferred.match;
        matchBasis = inferred.basis;
      }
    }
    const kevEntry = item.cve && kev?.map ? kev.map[item.cve] : null;
    const enriched = {
      ...item,
      declaredVersion: declared,
      versionMatch: match,
      versionMatchBasis: matchBasis,
      kev: kevEntry ?? null,
      sources: [...new Set(item.sources)],
    };
    const { score, reasons } = scoreItem(enriched, now);
    return { ...enriched, score, reasons };
  });

  // Package advisories are not windowed by date: an old advisory that still covers the
  // version you run is the whole point of declaring a version. Keep everything recent,
  // plus anything that demonstrably hits the declared version.
  const kept = items.filter((item) => withinWindow(item, from, now) || item.versionMatch === true);
  items.length = 0;
  items.push(...kept);

  items.sort((a, b) => b.score - a.score || (a.published < b.published ? 1 : -1));

  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, none: 0, unknown: 0 };
  for (const item of items) bySeverity[item.severity] = (bySeverity[item.severity] ?? 0) + 1;

  return {
    generatedAt: iso(now),
    window: { from: iso(from), to: iso(now), days },
    stack: stack.map(({ tech, version }) => ({
      id: tech.id,
      name: tech.name,
      category: tech.category,
      version,
    })),
    unknown,
    sources: {
      osv: Boolean(enabled.osv),
      nvd: Boolean(enabled.nvd),
      ghsa: Boolean(enabled.ghsa),
      kev: Boolean(kev?.map),
    },
    stats: {
      total: items.length,
      bySeverity,
      exploited: items.filter((i) => i.kev).length,
      matchesVersion: items.filter((i) => i.versionMatch === true).length,
      byTech: stack.map(({ tech }) => ({
        id: tech.id,
        name: tech.name,
        count: items.filter((i) => i.techId === tech.id).length,
      })),
    },
    weekly: groupByWeek(items),
    items,
    errors,
  };
}

function withinWindow(item, from, now) {
  if (!item.published) return true;
  const t = new Date(item.published).getTime();
  return Number.isFinite(t) ? t >= from.getTime() && t <= now : true;
}

/** Plain-text digest, used by the weekly job and the "copy as Markdown" button. */
export function buildMarkdownDigest(digest, { limit = 12 } = {}) {
  const lines = [];
  const date = new Date(digest.generatedAt).toISOString().slice(0, 10);
  lines.push(`# Stack vulnerability digest - ${date}`);
  lines.push('');
  lines.push(`Stack: ${digest.stack.map((s) => `${s.name}${s.version ? ` ${s.version}` : ''}`).join(', ')}`);
  lines.push(
    `Window: last ${digest.window.days} days | ${digest.stats.total} advisories | ${digest.stats.bySeverity.critical} critical | ${digest.stats.exploited} actively exploited | ${digest.stats.matchesVersion} affect your version`,
  );
  lines.push('');

  const top = digest.items.slice(0, limit);
  top.forEach((item, index) => {
    lines.push(`## ${index + 1}. [${item.severity.toUpperCase()}] ${item.title}`);
    lines.push(`- Tech: ${item.techName}${item.declaredVersion ? ` ${item.declaredVersion}` : ''}`);
    lines.push(`- ID: ${item.key}${item.aliases?.length ? ` (${item.aliases.join(', ')})` : ''}`);
    if (item.cvss) lines.push(`- CVSS: ${item.cvss}${item.kev ? ' - in CISA KEV, exploited in the wild' : ''}`);
    if (item.declaredVersion) {
      lines.push(
        `- Your version: ${item.declaredVersion} - ${
          item.versionMatch === true ? 'AFFECTED' : item.versionMatch === false ? 'not in the affected range' : 'check manually'
        }`,
      );
    }
    const fixed = item.fixedIn?.filter(Boolean).slice(0, 3).join(', ');
    if (fixed) lines.push(`- Fixed in: ${fixed}`);
    const source = item.refs?.find((r) => r.url)?.url;
    if (source) lines.push(`- Source: ${source}`);
    lines.push('');
  });

  return lines.join('\n');
}
