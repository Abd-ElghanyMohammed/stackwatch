// View logic for the digest list: which items a filter keeps, how they are ordered.
// Kept out of the React component so it can be tested without a browser.

import { SEVERITY_RANK } from '../../src/core/digest.mjs';

export const FILTERS = [
  ['all', 'All'],
  ['critical', 'Critical'],
  ['high', 'High'],
  ['exploited', 'Exploited'],
  ['mine', 'Affects my version'],
];

export const SORTS = [
  ['risk', 'Risk score'],
  ['newest', 'Newest'],
  ['severity', 'Severity'],
];

export function matchesFilter(item, filter) {
  switch (filter) {
    case 'critical':
      return item.severity === 'critical';
    case 'high':
      return item.severity === 'high';
    case 'exploited':
      return Boolean(item.kev);
    case 'mine':
      return item.versionMatch === true;
    default:
      return true;
  }
}

/** Free-text search across the fields a person would actually type. */
export function matchesQuery(item, query) {
  const needle = String(query ?? '').trim().toLowerCase();
  if (!needle) return true;
  const haystack = [
    item.title,
    item.key,
    item.cve,
    item.techName,
    item.techId,
    item.declaredVersion,
    ...(item.aliases ?? []),
    ...(item.techs ?? []).map((t) => t.name),
  ]
    .filter(Boolean)
    .join(' ')
    .toLowerCase();
  return needle.split(/\s+/).every((word) => haystack.includes(word));
}

const time = (value) => {
  const t = value ? new Date(value).getTime() : 0;
  return Number.isFinite(t) ? t : 0;
};

export function sortItems(items, sort) {
  const sorted = [...items];
  if (sort === 'newest') {
    sorted.sort((a, b) => time(b.published) - time(a.published));
  } else if (sort === 'severity') {
    sorted.sort(
      (a, b) => (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0) || time(b.published) - time(a.published),
    );
  } else {
    sorted.sort((a, b) => (b.score ?? 0) - (a.score ?? 0) || time(b.published) - time(a.published));
  }
  return sorted;
}

/**
 * @param {object[]} items
 * @param {{filter?: string, sort?: string, query?: string, techId?: string|null}} view
 */
export function selectItems(items, { filter = 'all', sort = 'risk', query = '', techId = null } = {}) {
  const kept = (items ?? []).filter(
    (item) => matchesFilter(item, filter) && matchesQuery(item, query) && (!techId || item.techId === techId),
  );
  return sortItems(kept, sort);
}
