import { test } from 'node:test';
import assert from 'node:assert/strict';

import { buildReport, buildCsvReport, buildMarkdownReport, buildJsonReport, reportFilename } from '../web/lib/report.js';

const digest = {
  generatedAt: '2026-12-10T12:00:00.000Z',
  window: { from: '2026-08-12T00:00:00.000Z', to: '2026-12-10T00:00:00.000Z', days: 120 },
  stack: [{ id: 'nginx', name: 'nginx', category: 'web server', version: '1.24.0' }],
  stats: {
    total: 2,
    bySeverity: { critical: 1, high: 1, medium: 0, low: 0, none: 0, unknown: 0 },
    exploited: 1,
    matchesVersion: 1,
    byTech: [{ id: 'nginx', name: 'nginx', count: 2 }],
  },
  items: [
    {
      key: 'CVE-2026-2222',
      cve: 'CVE-2026-2222',
      severity: 'critical',
      cvss: 9.8,
      techId: 'nginx',
      techName: 'nginx',
      declaredVersion: '1.24.0',
      versionMatch: true,
      kev: { dueDate: '2026-12-30', ransomware: true },
      fixedIn: ['1.25.3'],
      published: '2026-12-07T10:00:00.000Z',
      title: 'nginx HTTP/3 buffer overread',
      aliases: ['GHSA-aaaa-bbbb-cccc'],
      refs: [{ label: 'VENDOR', url: 'https://nginx.org/advisories' }],
    },
    {
      key: 'GHSA-dddd-eeee-ffff',
      cve: null,
      severity: 'high',
      cvss: null,
      techId: 'nginx',
      techName: 'nginx',
      declaredVersion: '1.24.0',
      versionMatch: false,
      kev: null,
      fixedIn: [],
      published: null,
      title: 'Second issue, "quoted" title',
      aliases: [],
      refs: [],
    },
  ],
};

test('the filename carries the digest date and the right extension', () => {
  assert.equal(reportFilename(digest, 'md'), 'stackwatch-digest-2026-12-10.md');
  assert.equal(buildReport(digest, { format: 'csv' }).filename, 'stackwatch-digest-2026-12-10.csv');
  assert.equal(buildReport(digest, { format: 'json' }).filename, 'stackwatch-digest-2026-12-10.json');
});

test('the Markdown report is a complete document', () => {
  const md = buildMarkdownReport(digest, { limit: 15 });
  assert.match(md, /^# Stack vulnerability digest - 2026-12-10/);
  assert.match(md, /Stack: nginx 1\.24\.0/);
  assert.ok(md.includes('2 advisories'));
  assert.match(md, /CVE-2026-2222/);
  assert.match(md, /AFFECTED/);
  assert.match(md, /## Coverage by technology/);
  assert.match(md, /- nginx: 2/);
  assert.match(md, /## About this digest/);
  assert.match(md, /CISA KEV/);
});

test('the Markdown report respects the item limit', () => {
  const md = buildMarkdownReport(digest, { limit: 1 });
  assert.match(md, /CVE-2026-2222/);
  assert.ok(!md.includes('GHSA-dddd-eeee-ffff'), 'only the requested number of items is included');
});

test('the CSV report has a header, one row per item and correct quoting', () => {
  const csv = buildCsvReport(digest);
  const lines = csv.trim().split('\n');
  assert.equal(lines.length, 3);
  assert.match(lines[0], /^key,cve,severity,cvss,technology/);
  assert.match(lines[1], /^CVE-2026-2222,CVE-2026-2222,critical,9\.8,nginx,1\.24\.0,yes,yes,2026-12-30,1\.25\.3/);
  assert.ok(lines[2].includes('"Second issue, ""quoted"" title"'), 'commas and quotes are escaped');
  assert.ok(lines[2].includes(',no,no,,'), 'missing KEV and fixed versions become empty cells');
});

test('the JSON report is the digest plus export metadata', () => {
  const parsed = JSON.parse(buildJsonReport(digest));
  assert.equal(parsed.tool, 'StackWatch');
  assert.ok(!Number.isNaN(Date.parse(parsed.exportedAt)));
  assert.equal(parsed.items.length, 2);
  assert.equal(parsed.stats.total, 2);
});

test('buildReport rejects what it cannot build', () => {
  assert.throws(() => buildReport(null), /No digest to export/);
  assert.throws(() => buildReport(digest, { format: 'xml' }), /Unknown report format/);
});

test('every report format is available from the single entry point', () => {
  for (const format of ['markdown', 'csv', 'json']) {
    const report = buildReport(digest, { format });
    assert.ok(report.body.length > 100, `${format} report should not be empty`);
    assert.ok(report.mime.length > 0);
    assert.ok(report.filename.startsWith('stackwatch-digest-'));
  }
});

test('a digest with no items still produces a usable report', () => {
  const empty = { ...digest, items: [], stats: { ...digest.stats, total: 0, byTech: [] } };
  const md = buildMarkdownReport(empty);
  assert.match(md, /No technology had a matching advisory/);
  assert.equal(buildCsvReport(empty).trim().split('\n').length, 1, 'header only');
});
