import { test } from 'node:test';
import assert from 'node:assert/strict';

import { selectItems, matchesFilter, matchesQuery, sortItems, FILTERS, SORTS } from '../web/lib/digest-view.js';

const item = (over) => ({
  key: 'CVE-2026-0001',
  title: 'Example advisory',
  severity: 'high',
  score: 100,
  published: '2026-12-01T00:00:00Z',
  versionMatch: null,
  kev: null,
  techId: 'nginx',
  techName: 'nginx',
  aliases: [],
  ...over,
});

const items = [
  item({ key: 'A', severity: 'critical', score: 200, published: '2026-12-05T00:00:00Z', kev: { dueDate: '2026-12-30' }, versionMatch: true }),
  item({ key: 'B', severity: 'high', score: 150, published: '2026-12-09T00:00:00Z', versionMatch: false, techId: 'react', techName: 'React' }),
  item({ key: 'C', severity: 'medium', score: 90, published: '2026-11-01T00:00:00Z', versionMatch: null }),
  item({ key: 'D', severity: 'low', score: 40, published: null, techId: 'react', techName: 'React' }),
];

test('the filter chips each keep only what they promise', () => {
  assert.equal(matchesFilter(items[0], 'all'), true);
  assert.deepEqual(items.filter((i) => matchesFilter(i, 'critical')).map((i) => i.key), ['A']);
  assert.deepEqual(items.filter((i) => matchesFilter(i, 'high')).map((i) => i.key), ['B']);
  assert.deepEqual(items.filter((i) => matchesFilter(i, 'exploited')).map((i) => i.key), ['A']);
  assert.deepEqual(items.filter((i) => matchesFilter(i, 'mine')).map((i) => i.key), ['A']);
});

test('every filter and sort offered in the UI is implemented', () => {
  for (const [key] of FILTERS) {
    assert.equal(typeof selectItems(items, { filter: key }), 'object', `filter ${key}`);
  }
  for (const [key] of SORTS) {
    const sorted = selectItems(items, { sort: key });
    assert.equal(sorted.length, items.length, `sort ${key} must not drop items`);
  }
});

test('risk sort is the default and puts the worst first', () => {
  assert.deepEqual(selectItems(items).map((i) => i.key), ['A', 'B', 'C', 'D']);
});

test('newest sort handles missing dates without breaking', () => {
  assert.deepEqual(selectItems(items, { sort: 'newest' }).map((i) => i.key), ['B', 'A', 'C', 'D']);
});

test('severity sort groups by severity and breaks ties by date', () => {
  const tied = [item({ key: 'X', severity: 'high', published: '2026-11-01T00:00:00Z' }), item({ key: 'Y', severity: 'high', published: '2026-12-01T00:00:00Z' })];
  assert.deepEqual(sortItems(tied, 'severity').map((i) => i.key), ['Y', 'X']);
});

test('filters and sort compose', () => {
  const out = selectItems(items, { filter: 'mine', sort: 'newest' });
  assert.deepEqual(out.map((i) => i.key), ['A']);
});

test('search matches id, title, technology and aliases, word by word', () => {
  assert.equal(matchesQuery(item({}), 'CVE-2026-0001'), true);
  assert.equal(matchesQuery(items[0], 'example'), true);
  assert.equal(matchesQuery(items[1], 'react'), true);
  assert.equal(matchesQuery(item({ aliases: ['GHSA-abcd-efgh'] }), 'GHSA-abcd'), true);
  const realistic = item({ key: 'CVE-2026-0001', techName: 'nginx' });
  assert.equal(matchesQuery(realistic, 'cve-2026 nginx'), true, 'all words must match, in any field');
  assert.equal(matchesQuery(realistic, 'cve-2026 postgres'), false);
  assert.equal(matchesQuery(items[0], 'nginx postgres'), false);
  assert.equal(matchesQuery(items[0], '   '), true, 'an empty search keeps everything');
});

test('a technology drill-down keeps only that technology', () => {
  assert.deepEqual(selectItems(items, { techId: 'react' }).map((i) => i.key), ['B', 'D']);
  assert.equal(selectItems(items, { techId: 'nothing' }).length, 0);
});

test('selectItems never mutates the input order', () => {
  const before = items.map((i) => i.key);
  selectItems(items, { sort: 'newest' });
  assert.deepEqual(items.map((i) => i.key), before);
});

test('selectItems copes with an empty or missing list', () => {
  assert.deepEqual(selectItems([]), []);
  assert.deepEqual(selectItems(undefined), []);
  assert.deepEqual(selectItems(null, { filter: 'critical', query: 'x' }), []);
});
