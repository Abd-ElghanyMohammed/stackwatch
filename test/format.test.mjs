import { test } from 'node:test';
import assert from 'node:assert/strict';

import { describeRanges, relativeDate, formatDate, markdownish, safeHref, SOURCE_LABEL, MATCH_LABEL } from '../web/lib/format.js';

test('describeRanges turns OSV events into readable ranges', () => {
  const item = {
    affected: [
      { ranges: [{ events: [{ introduced: '0' }, { fixed: '1.6.0' }] }] },
      { ranges: [{ events: [{ introduced: '2.0.0' }, { last_affected: '2.4.1' }] }] },
    ],
  };
  assert.deepEqual(describeRanges(item), ['< 1.6.0', '>= 2.0.0 <= 2.4.1']);
});

test('describeRanges prefers the published range string and dedupes', () => {
  const item = { affected: [{ rangeString: '>= 1.0.0, < 1.2.0' }, { rangeString: '>= 1.0.0, < 1.2.0' }] };
  assert.deepEqual(describeRanges(item), ['>= 1.0.0, < 1.2.0']);
});

test('describeRanges copes with an item that has no ranges', () => {
  assert.deepEqual(describeRanges({}), []);
  assert.deepEqual(describeRanges({ affected: [] }), []);
});

test('relativeDate reads like a person wrote it', () => {
  const daysAgo = (n) => new Date(Date.now() - n * 86400000).toISOString();
  assert.equal(relativeDate(daysAgo(0)), 'today');
  assert.equal(relativeDate(daysAgo(1)), 'yesterday');
  assert.equal(relativeDate(daysAgo(9)), '9d ago');
  assert.equal(relativeDate(daysAgo(90)), '3mo ago');
  assert.equal(relativeDate(daysAgo(800)), '2y ago');
  assert.equal(relativeDate(null), '');
  assert.equal(relativeDate('not a date'), '');
});

test('formatDate is stable and never renders Invalid Date', () => {
  assert.equal(formatDate('2026-12-09T10:00:00Z'), '09 Dec 2026');
  assert.equal(formatDate(null), 'unknown date');
  assert.equal(formatDate('nope'), 'unknown date');
});

test('markdownish escapes HTML before rendering advisory markup', () => {
  const out = markdownish('<script>alert(1)</script> **bold** `code` [link](https://example.com)');
  assert.ok(!out.includes('<script>'), 'raw HTML must not survive');
  assert.ok(out.includes('&lt;script&gt;'));
  assert.ok(out.includes('<strong>bold</strong>'));
  assert.ok(out.includes('<code>code</code>'));
  assert.ok(out.includes('href="https://example.com"'));
  assert.equal(markdownish(null), '');
});

test('markdownish refuses javascript: links', () => {
  const out = markdownish('[click](javascript:alert(1))');
  assert.ok(!/href="javascript:/i.test(out), `unsafe href survived: ${out}`);
});

test('labels cover every source and match reason the engine emits', () => {
  assert.deepEqual(Object.keys(SOURCE_LABEL).sort(), ['ghsa', 'nvd', 'osv']);
  for (const reason of ['package', 'cpe', 'subject', 'vendor', 'mention']) {
    assert.ok(MATCH_LABEL[reason], `missing label for ${reason}`);
  }
});

test('safeHref lets http(s) through and refuses everything else', () => {
  assert.equal(safeHref('https://nginx.org/advisories'), 'https://nginx.org/advisories');
  assert.equal(safeHref('http://example.com/a?b=1'), 'http://example.com/a?b=1');
  assert.equal(safeHref('javascript:alert(1)'), null);
  assert.equal(safeHref('data:text/html,<script>alert(1)</script>'), null);
  assert.equal(safeHref('vbscript:msgbox'), null);
  assert.equal(safeHref('  HTTPS://Example.com/x  '), 'HTTPS://Example.com/x');
  assert.equal(safeHref(null), null);
  assert.equal(safeHref(undefined), null);
});
