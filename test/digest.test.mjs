import { test } from 'node:test';
import assert from 'node:assert/strict';

import { buildDigest, buildMarkdownDigest, groupByWeek, versionMatch, inferVersionMatch, mergeItems } from '../src/core/digest.mjs';
import { indexKev } from '../src/core/sources/kev.mjs';

const NOW = Date.parse('2026-12-10T12:00:00Z');
const daysAgo = (n) => new Date(NOW - n * 86400000).toISOString();

/* ---------------------------------------------------------------- fixtures */

const osvPayload = {
  vulns: [
    {
      id: 'GHSA-recent-react',
      aliases: ['CVE-2026-1111'],
      summary: 'React server renderer denial of service',
      details: 'A crafted payload makes the renderer loop.',
      published: daysAgo(5),
      modified: daysAgo(5),
      severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H' }],
      affected: [
        {
          package: { name: 'react', ecosystem: 'npm' },
          ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '18.3.0' }] }],
        },
      ],
      references: [{ type: 'ADVISORY', url: 'https://github.com/facebook/react/security/advisories/GHSA-recent-react' }],
    },
    {
      id: 'GHSA-ancient-react',
      aliases: ['CVE-2013-0001'],
      summary: 'Ancient react XSS',
      details: 'Old issue still affecting the declared version.',
      published: daysAgo(3000),
      modified: daysAgo(3000),
      severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N' }],
      affected: [
        {
          package: { name: 'react', ecosystem: 'npm' },
          ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '19.0.0' }] }],
        },
      ],
      references: [],
    },
    {
      id: 'GHSA-irrelevant-old-react',
      aliases: [],
      summary: 'Old react bug already fixed long before the declared version',
      details: 'Does not affect what we run.',
      published: daysAgo(3000),
      modified: daysAgo(3000),
      affected: [
        {
          package: { name: 'react', ecosystem: 'npm' },
          ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.0.0' }] }],
        },
      ],
      references: [],
    },
  ],
};

const nvdPayload = {
  vulnerabilities: [
    {
      cve: {
        id: 'CVE-2026-2222',
        published: daysAgo(3),
        lastModified: daysAgo(3),
        descriptions: [{ lang: 'en', value: 'NGINX Open Source before 1.25.3 allows a buffer overread in the HTTP/3 module.' }],
        metrics: {
          cvssMetricV31: [
            { cvssData: { baseScore: 9.8, baseSeverity: 'CRITICAL', vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' } },
          ],
        },
        references: [{ url: 'https://nginx.org/en/security_advisories.html', tags: ['Vendor Advisory'] }],
        configurations: [],
      },
    },
    {
      cve: {
        id: 'CVE-2026-3333',
        published: daysAgo(4),
        lastModified: daysAgo(4),
        descriptions: [{ lang: 'en', value: 'Vouch Proxy is an SSO solution for Nginx using the auth_request module.' }],
        metrics: {},
        references: [],
        configurations: [],
      },
    },
  ],
};

const kevIndex = indexKev({
  catalogVersion: 'test',
  vulnerabilities: [{ cveID: 'CVE-2026-2222', dateAdded: '2026-12-09', dueDate: '2026-12-30', knownRansomwareCampaignUse: 'Known' }],
});

/* --------------------------------------------------------------- the stub */

function stubFetch(calls = []) {
  globalThis.fetch = async (url, options = {}) => {
    const target = String(url);
    calls.push({ url: target, method: options.method ?? 'GET' });
    const body = target.includes('api.osv.dev')
      ? osvPayload
      : target.includes('services.nvd.nist.gov')
        ? nvdPayload
        : {};
    return {
      ok: true,
      status: 200,
      json: async () => body,
      text: async () => JSON.stringify(body),
    };
  };
}

/* ------------------------------------------------------------------- tests */

test('buildDigest filters, merges, checks versions and ranks', async () => {
  stubFetch();
  const digest = await buildDigest({
    stack: 'react@18.2.0,nginx@1.24.0',
    days: 120,
    enabled: { osv: true, nvd: true, ghsa: false },
    kev: kevIndex,
    now: NOW,
    limits: { nvdIntervalMs: 1 },
  });

  const keys = digest.items.map((i) => i.key);
  assert.ok(keys.includes('CVE-2026-1111'), 'OSV advisory should be keyed by its CVE alias');
  assert.ok(keys.includes('CVE-2026-2222'), 'NVD CVE should be present');
  assert.ok(!keys.includes('CVE-2026-3333'), 'off-topic mention of nginx must be dropped');
  assert.ok(
    !digest.items.some((i) => i.key === 'GHSA-irrelevant-old-react'),
    'an old advisory that does not cover the declared version must be dropped',
  );
  assert.ok(
    digest.items.some((i) => i.key === 'CVE-2013-0001'),
    'an old advisory that still covers the declared version must be kept',
  );

  const react = digest.items.find((i) => i.key === 'CVE-2026-1111');
  assert.equal(react.techName, 'React');
  assert.equal(react.versionMatch, true);
  assert.equal(react.severity, 'high');

  const nginx = digest.items.find((i) => i.key === 'CVE-2026-2222');
  assert.equal(nginx.techName, 'nginx');
  assert.equal(nginx.severity, 'critical');
  assert.equal(nginx.kev?.ransomware, true, 'KEV data should attach to the item');
  assert.equal(nginx.versionMatch, true, 'declared 1.24.0 is before the fixed 1.25.3');

  // KEV + critical outranks a high without KEV.
  assert.equal(digest.items[0].key, 'CVE-2026-2222');

  assert.equal(digest.stats.total, digest.items.length);
  assert.equal(digest.stats.exploited, 1);
  assert.ok(digest.stats.matchesVersion >= 2);
  assert.deepEqual(digest.errors, []);
  assert.deepEqual(
    digest.stack.map((s) => `${s.id}@${s.version}`),
    ['react@18.2.0', 'nginx@1.24.0'],
  );
});

test('buildDigest reports a failing source without losing the others', async () => {
  globalThis.fetch = async (url) => {
    if (String(url).includes('services.nvd.nist.gov')) throw new Error('NVD is down');
    const body = osvPayload;
    return { ok: true, status: 200, json: async () => body, text: async () => '' };
  };
  const digest = await buildDigest({
    stack: 'react@18.2.0,nginx@1.24.0',
    days: 120,
    enabled: { osv: true, nvd: true, ghsa: false },
    kev: null,
    now: NOW,
    limits: { nvdIntervalMs: 1 },
  });
  assert.equal(digest.errors.length, 1);
  assert.equal(digest.errors[0].source, 'nvd');
  assert.ok(digest.items.length > 0, 'OSV results survive an NVD outage');
});

test('buildDigest ignores an unknown technology and says so', async () => {
  stubFetch();
  const digest = await buildDigest({
    stack: 'react@18.2.0,not-a-real-thing@1.0',
    days: 30,
    enabled: { osv: true, nvd: true, ghsa: false },
    now: NOW,
    limits: { nvdIntervalMs: 1 },
  });
  assert.deepEqual(digest.unknown, ['not-a-real-thing@1.0']);
  assert.equal(digest.stack.length, 1);
});

test('versionMatch uses published ranges and returns null when undecidable', () => {
  const withRange = {
    affected: [{ ranges: [{ type: 'SEMVER', events: [{ introduced: '1.0.0' }, { fixed: '1.5.0' }] }] }],
  };
  assert.equal(versionMatch(withRange, '1.2.0'), true);
  assert.equal(versionMatch(withRange, '1.5.0'), false);
  assert.equal(versionMatch(withRange, null), null);
  assert.equal(versionMatch({ affected: [] }, '1.2.0'), null);

  const withString = { affected: [{ rangeString: '< 2.0.0' }] };
  assert.equal(versionMatch(withString, '1.9.9'), true);
  assert.equal(versionMatch(withString, '2.0.0'), false);
});

test('inferVersionMatch reads a range out of advisory prose', () => {
  const before = { details: 'NGINX Open Source before 1.25.3 allows a buffer overread.' };
  assert.deepEqual(inferVersionMatch(before, '1.24.0'), { match: true, basis: 'affected before 1.25.3' });
  assert.deepEqual(inferVersionMatch(before, '1.25.3'), { match: false, basis: 'affected before 1.25.3' });

  const through = { details: 'A flaw in Apache HTTP Server through 2.4.68 allows request smuggling.' };
  assert.equal(inferVersionMatch(through, '2.4.68').match, true);
  assert.equal(inferVersionMatch(through, '2.4.69').match, false);

  assert.equal(inferVersionMatch({ details: 'No version here.' }, '1.0.0'), null);
  assert.equal(inferVersionMatch(before, null), null);
});

test('groupByWeek buckets by Monday and counts severity', () => {
  const items = [
    { key: 'a', published: '2026-12-09T10:00:00Z', severity: 'critical', kev: null, versionMatch: true },
    { key: 'b', published: '2026-12-08T10:00:00Z', severity: 'high', kev: {}, versionMatch: false },
    { key: 'c', published: '2026-11-30T10:00:00Z', severity: 'low', kev: null, versionMatch: null },
  ];
  const weeks = groupByWeek(items);
  assert.equal(weeks.length, 2);
  assert.equal(weeks[0].weekStart, '2026-12-07');
  assert.equal(weeks[0].total, 2);
  assert.equal(weeks[0].critical, 1);
  assert.equal(weeks[0].exploited, 1);
  assert.equal(weeks[0].matchesVersion, 1);
  assert.equal(weeks[1].weekStart, '2026-11-30');
});

test('markdown digest carries the stack, the counts and the fix', async () => {
  stubFetch();
  const digest = await buildDigest({
    stack: 'react@18.2.0,nginx@1.24.0',
    days: 120,
    enabled: { osv: true, nvd: true, ghsa: false },
    kev: kevIndex,
    now: NOW,
    limits: { nvdIntervalMs: 1 },
  });
  const md = buildMarkdownDigest(digest, { limit: 5 });
  assert.match(md, /^# Stack vulnerability digest - 2026-12-10/);
  assert.match(md, /Stack: React 18\.2\.0, nginx 1\.24\.0/);
  assert.match(md, /CVE-2026-2222/);
  assert.match(md, /Fixed in: 18\.3\.0/);
  assert.match(md, /Source: https:\/\//);
});

test('digest window keeps a future-dated advisory only when it hits the declared version', async () => {
  // The date window is a recency filter, not a safety filter: an advisory that demonstrably
  // covers the version you run is kept even if its timestamp falls outside the window.
  globalThis.fetch = async () => ({
    ok: true,
    status: 200,
    json: async () => ({
      vulns: [
        {
          id: 'GHSA-future-hits',
          summary: 'Future-dated but covers 18.2.0',
          published: '2027-01-01T00:00:00Z',
          affected: [{ package: { name: 'react', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '99.0.0' }] }] }],
        },
        {
          id: 'GHSA-future-miss',
          summary: 'Future-dated and fixed long before 18.2.0',
          published: '2027-01-01T00:00:00Z',
          affected: [{ package: { name: 'react', ecosystem: 'npm' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.0.0' }] }] }],
        },
      ],
    }),
    text: async () => '',
  });
  const digest = await buildDigest({
    stack: 'react@18.2.0',
    days: 30,
    enabled: { osv: true, nvd: false, ghsa: false },
    now: NOW,
  });
  assert.deepEqual(digest.items.map((i) => i.key), ['GHSA-future-hits']);
});

test('the same CVE from two sources merges into one item with both sources', () => {
  // In practice this happens when a package advisory (OSV) and a keyword advisory (NVD)
  // describe the same CVE. mergeItems is the function that has to fold them together.
  const fromOsv = {
    key: 'GHSA-merge-me',
    id: 'GHSA-merge-me',
    cve: 'CVE-2026-4444',
    aliases: ['GHSA-merge-me'],
    source: 'osv',
    techId: 'react',
    techName: 'React',
    matchReason: 'package',
    title: 'React denial of service',
    summary: 'React denial of service',
    details: 'Short note.',
    severity: 'medium',
    cvss: 5.3,
    published: daysAgo(4),
    affected: [{ package: 'react', ecosystem: 'npm', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '18.3.0' }] }] }],
    fixedIn: ['18.3.0'],
    refs: [{ label: 'ADVISORY', url: 'https://github.com/facebook/react/security/advisories/GHSA-merge-me' }],
  };
  const fromNvd = {
    key: 'CVE-2026-4444',
    id: 'CVE-2026-4444',
    cve: 'CVE-2026-4444',
    aliases: [],
    source: 'nvd',
    techId: 'nginx',
    techName: 'nginx',
    matchReason: 'subject',
    title: 'CVE-2026-4444',
    summary: '',
    details: 'React denial of service through crafted payloads, a longer description than the GHSA one.',
    severity: 'critical',
    cvss: 9.1,
    published: daysAgo(4),
    affected: [],
    fixedIn: [],
    refs: [{ label: 'NVD', url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-4444' }],
  };

  const merged = mergeItems([fromOsv, fromNvd]);
  assert.equal(merged.length, 1, 'one row per advisory, not one per source');
  const item = merged[0];
  assert.equal(item.key, 'CVE-2026-4444', 'the CVE is the canonical key');
  assert.deepEqual(item.sources.sort(), ['nvd', 'osv']);
  assert.equal(item.severity, 'critical', 'the worse severity wins');
  assert.equal(item.cvss, 9.1, 'the higher score wins');
  assert.ok(item.fixedIn.includes('18.3.0'), 'the package range from OSV survives');
  assert.ok(item.refs.length === 2, 'references from both sources are kept');
  assert.ok(item.details.length > fromOsv.details.length, 'the fuller description wins');
  assert.equal(item.matchReason, 'package', 'a package match outranks a keyword match');
});

test('mergeItems keeps two different advisories apart', () => {
  const a = { key: 'GHSA-a', id: 'GHSA-a', cve: null, source: 'osv', techId: 'react', techName: 'React', severity: 'high', affected: [], refs: [] };
  const b = { key: 'GHSA-b', id: 'GHSA-b', cve: null, source: 'osv', techId: 'react', techName: 'React', severity: 'low', affected: [], refs: [] };
  assert.equal(mergeItems([a, b]).length, 2);
});

test('mergeItems records every technology a CVE touches', () => {
  const one = { key: 'CVE-2026-5555', id: 'CVE-2026-5555', cve: 'CVE-2026-5555', source: 'nvd', techId: 'nginx', techName: 'nginx', matchReason: 'subject', severity: 'high', details: 'nginx and openssl share this flaw', affected: [], refs: [] };
  const two = { ...one, techId: 'openssl', techName: 'OpenSSL', matchReason: 'subject' };
  const merged = mergeItems([one, two]);
  assert.equal(merged.length, 1);
  assert.deepEqual(merged[0].techs.map((t) => t.id).sort(), ['nginx', 'openssl']);
});
