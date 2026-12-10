import { test } from 'node:test';
import assert from 'node:assert/strict';

import { normalizeGhsa } from '../src/core/sources/ghsa.mjs';
import { indexKev } from '../src/core/sources/kev.mjs';
import { fetchJson, createLimiter, HttpError } from '../src/core/http.mjs';

const react = { id: 'react', name: 'React', osv: { ecosystem: 'npm', package: 'react' } };

test('normalizeGhsa keeps the published vulnerable range and the patch version', () => {
  const item = normalizeGhsa(
    {
      ghsa_id: 'GHSA-xxxx-yyyy-zzzz',
      cve_id: 'CVE-2026-7777',
      summary: 'React XSS in server components',
      description: 'Details here.',
      severity: 'high',
      published_at: '2026-12-01T00:00:00Z',
      updated_at: '2026-12-02T00:00:00Z',
      vulnerabilities: [
        {
          package: { name: 'react', ecosystem: 'npm' },
          vulnerable_version_range: '>= 19.0.0, < 19.2.1',
          first_patched_version: '19.2.1',
        },
      ],
      references: ['https://example.com/advisory', 'https://example.com/second', null],
    },
    react,
  );
  assert.equal(item.key, 'GHSA-xxxx-yyyy-zzzz');
  assert.equal(item.cve, 'CVE-2026-7777');
  assert.equal(item.severity, 'high');
  assert.equal(item.affected[0].rangeString, '>= 19.0.0, < 19.2.1');
  assert.deepEqual(item.fixedIn, ['19.2.1']);
  assert.equal(item.refs.length, 2, 'null references are dropped');
  assert.equal(item.matchReason, 'package');
  assert.equal(item.techName, 'React');
});

test('normalizeGhsa scores a vector when the feed gives no numeric score', () => {
  const item = normalizeGhsa(
    {
      ghsa_id: 'GHSA-vector-only',
      summary: 'Critical issue',
      severity: 'critical',
      cvss: { score: null, vector_string: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H' },
      vulnerabilities: [{ package: { name: 'react', ecosystem: 'npm' }, vulnerable_version_range: '< 19.0.0' }],
      references: [],
    },
    react,
  );
  assert.equal(item.cvss, 10);
  assert.equal(item.severity, 'critical');
});

test('indexKev keys the catalog by CVE and flags ransomware use', () => {
  const index = indexKev({
    catalogVersion: '2026.12.09',
    dateReleased: '2026-12-09T00:00:00Z',
    vulnerabilities: [
      { cveID: 'CVE-2026-0001', dateAdded: '2026-12-01', dueDate: '2026-12-22', knownRansomwareCampaignUse: 'Known', vulnerabilityName: 'Example' },
      { cveID: 'CVE-2026-0002', dateAdded: '2026-11-01', dueDate: '2026-11-22', knownRansomwareCampaignUse: 'Unknown' },
      { dateAdded: '2026-11-01' },
    ],
  });
  assert.equal(index.catalogVersion, '2026.12.09');
  assert.deepEqual(Object.keys(index.map).sort(), ['CVE-2026-0001', 'CVE-2026-0002']);
  assert.equal(index.map['CVE-2026-0001'].ransomware, true);
  assert.equal(index.map['CVE-2026-0002'].ransomware, false);
  assert.equal(index.map['CVE-2026-0001'].dueDate, '2026-12-22');
  assert.deepEqual(indexKev({}).map, {});
});

test('fetchJson retries a 5xx and then succeeds', async () => {
  let calls = 0;
  const original = globalThis.fetch;
  globalThis.fetch = async () => {
    calls += 1;
    if (calls < 3) return { ok: false, status: 503, headers: { get: () => null }, text: async () => 'unavailable' };
    return { ok: true, status: 200, headers: { get: () => null }, json: async () => ({ ok: true }), text: async () => '{"ok":true}' };
  };
  try {
    const data = await fetchJson('https://example.invalid/api', { retries: 2, timeoutMs: 2000, backoffMs: 1 });
    assert.deepEqual(data, { ok: true });
    assert.equal(calls, 3);
  } finally {
    globalThis.fetch = original;
  }
});

test('fetchJson gives up after the last retry with a useful error', async () => {
  const original = globalThis.fetch;
  globalThis.fetch = async () => ({ ok: false, status: 404, headers: { get: () => null }, text: async () => 'not found' });
  try {
    await assert.rejects(() => fetchJson('https://example.invalid/missing', { retries: 0, timeoutMs: 2000 }), (error) => {
      assert.ok(error instanceof HttpError);
      assert.match(error.message, /404/);
      return true;
    });
  } finally {
    globalThis.fetch = original;
  }
});

test('createLimiter spaces calls at least minIntervalMs apart', async () => {
  const limiter = createLimiter({ minIntervalMs: 30 });
  const stamps = [];
  const run = () => limiter(async () => stamps.push(Date.now()));
  await Promise.all([run(), run(), run()]);
  assert.equal(stamps.length, 3);
  const gaps = stamps.slice(1).map((t, i) => t - stamps[i]);
  for (const gap of gaps) assert.ok(gap >= 25, `calls were ${gap}ms apart, expected >= 30ms`);
});

test('createLimiter passes through a rejection without wedging the queue', async () => {
  const limiter = createLimiter({ minIntervalMs: 1 });
  await assert.rejects(() => limiter(async () => { throw new Error('boom'); }), /boom/);
  assert.equal(await limiter(async () => 'still works'), 'still works');
});
