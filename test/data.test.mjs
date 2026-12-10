// The shipped digests are part of the product: a preset the visitor clicks has to open a
// consistent, complete JSON file. These checks run against data/ as it exists on disk.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import { PRESETS, findTech } from '../src/core/catalog.mjs';
import { groupByWeek, buildMarkdownDigest } from '../src/core/digest.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const DATA = join(ROOT, 'data');
const SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'none', 'unknown']);

/** Monday of the week an ISO timestamp falls in, in UTC, as YYYY-MM-DD. */
function weekStartOf(value) {
  const d = new Date(value);
  const day = (d.getUTCDay() + 6) % 7;
  d.setUTCDate(d.getUTCDate() - day);
  return d.toISOString().slice(0, 10);
}

const files = readdirSync(DATA).filter((f) => /^digest-.*\.json$/.test(f));

test('every starter stack ships a digest file', () => {
  assert.ok(files.length >= PRESETS.length, `found ${files.length} digest files for ${PRESETS.length} presets`);
  for (const preset of PRESETS) {
    assert.ok(files.includes(`digest-${preset.id}.json`), `missing data/digest-${preset.id}.json`);
  }
});

for (const file of files) {
  const digest = JSON.parse(readFileSync(join(DATA, file), 'utf8'));

  test(`${file}: header, stats and items agree`, () => {
    assert.ok(!Number.isNaN(Date.parse(digest.generatedAt)), 'generatedAt must parse');
    assert.ok(digest.window.days > 0, 'window.days must be positive');
    assert.ok(!Number.isNaN(Date.parse(digest.window.from)));
    assert.ok(!Number.isNaN(Date.parse(digest.window.to)));
    assert.ok(Date.parse(digest.window.from) < Date.parse(digest.window.to));

    assert.equal(digest.stats.total, digest.items.length, 'stats.total must equal the item count');

    const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, none: 0, unknown: 0 };
    for (const item of digest.items) bySeverity[item.severity] += 1;
    assert.deepEqual(digest.stats.bySeverity, bySeverity, 'severity counts must match the items');

    assert.equal(digest.stats.exploited, digest.items.filter((i) => i.kev).length, 'exploited count must match KEV flags');
    assert.equal(
      digest.stats.matchesVersion,
      digest.items.filter((i) => i.versionMatch === true).length,
      'matchesVersion must match the flagged items',
    );

    const byTech = new Map(digest.stats.byTech.map((t) => [t.id, t.count]));
    const counted = new Map();
    for (const item of digest.items) counted.set(item.techId, (counted.get(item.techId) ?? 0) + 1);
    for (const [id, count] of counted) assert.equal(byTech.get(id), count, `byTech count for ${id}`);
    assert.equal([...byTech.values()].reduce((a, b) => a + b, 0), digest.items.length, 'byTech counts must sum to the total');
  });

  test(`${file}: every item is renderable`, () => {
    const keys = new Set();
    const stackIds = new Set(digest.stack.map((s) => s.id));
    for (const item of digest.items) {
      assert.ok(item.key, 'item needs a key');
      assert.ok(!keys.has(item.key), `duplicate key ${item.key}`);
      keys.add(item.key);
      assert.ok(item.title && item.title.trim(), `${item.key} needs a title`);
      assert.ok(SEVERITIES.has(item.severity), `${item.key} has severity ${item.severity}`);
      assert.ok(Array.isArray(item.sources) && item.sources.length, `${item.key} needs at least one source`);
      assert.ok(stackIds.has(item.techId), `${item.key} is attributed to ${item.techId}, which is not in the stack`);
      assert.ok(item.published === null || !Number.isNaN(Date.parse(item.published)), `${item.key} has an unparseable date`);
      assert.ok(Array.isArray(item.refs), `${item.key} needs a refs array`);
      for (const ref of item.refs) assert.match(ref.url, /^https?:\/\//, `${item.key} has a non-http reference`);
      assert.equal(typeof item.score, 'number', `${item.key} needs a rank score`);
      assert.ok(Array.isArray(item.reasons), `${item.key} needs rank reasons`);
      if (item.versionMatch !== null) assert.ok(item.declaredVersion, `${item.key} claims a version verdict without a declared version`);
      if (item.kev) assert.match(item.cve ?? item.key, /^CVE-\d{4}-\d+$/, 'KEV entries must be CVEs');
    }
  });

  test(`${file}: items are ranked and the weekly rollup adds up`, () => {
    for (let i = 1; i < digest.items.length; i += 1) {
      assert.ok(digest.items[i - 1].score >= digest.items[i].score, `item ${i} outranks the one before it`);
    }
    const weeks = groupByWeek(digest.items);
    assert.equal(weeks.length, digest.weekly.length, 'weekly bucket count');
    // The weekly view covers the last 12 weeks, so it accounts for the items published in
    // those weeks; older advisories kept because they still hit the declared version fall outside it.
    const covered = new Set(weeks.map((w) => w.weekStart));
    const inWeeks = digest.items.filter((i) => i.published && covered.has(weekStartOf(i.published)));
    assert.equal(weeks.reduce((sum, w) => sum + w.total, 0), inWeeks.length, 'weekly totals must add up');
    assert.ok(inWeeks.length <= digest.items.length);
    assert.ok(weeks.reduce((sum, w) => sum + w.critical, 0) === digest.items.filter((i) => i.severity === 'critical' && i.published && covered.has(weekStartOf(i.published))).length);
    for (const week of digest.weekly) {
      const day = new Date(`${week.weekStart}T00:00:00Z`).getUTCDay();
      assert.equal(day, 1, `week ${week.weekStart} should start on a Monday`);
      assert.ok(week.total > 0);
      assert.ok(week.critical <= week.total);
    }
  });

  test(`${file}: the Markdown digest renders from the same data`, () => {
    const mdPath = join(DATA, file.replace(/\.json$/, '.md'));
    const md = readFileSync(mdPath, 'utf8');
    assert.match(md, /^# Stack vulnerability digest/);
    assert.match(md, /Stack: /);
    assert.match(md, /Window: last \d+ days/);
    assert.ok(md.includes(`${digest.stats.total} advisories`), 'the header must state the advisory count');
    assert.ok(md.includes(`${digest.stats.bySeverity.critical} critical`), 'the header must state the critical count');
    assert.ok(md.includes(`${digest.stats.matchesVersion} affect your version`), 'the header must state the version hits');
    const regenerated = buildMarkdownDigest(digest, { limit: 5 });
    assert.match(regenerated, /^# Stack vulnerability digest/);
    for (const item of digest.items.slice(0, 3)) assert.ok(regenerated.includes(item.key), `top item ${item.key} missing from the regenerated digest`);
  });

  test(`${file}: the declared stack is real and versioned`, () => {
    for (const entry of digest.stack) {
      assert.ok(findTech(entry.id), `${entry.id} is not in the catalog`);
      assert.ok(entry.name && entry.version, `${entry.id} needs a name and a version`);
    }
    assert.deepEqual(digest.unknown, [], 'a shipped digest should not contain unknown technologies');
    assert.deepEqual(digest.errors, [], 'a shipped digest should not contain source errors');
  });
}
