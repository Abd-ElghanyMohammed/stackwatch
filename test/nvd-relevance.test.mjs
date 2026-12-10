import { test } from 'node:test';
import assert from 'node:assert/strict';

import { nvdRelevance, normalizeNvdCve } from '../src/core/sources/nvd.mjs';

const nginx = { id: 'nginx', name: 'nginx', nvd: { keyword: 'nginx', cpe: { vendor: 'nginx', product: 'nginx' }, requireSubject: ['nginx'] } };
const wordpress = { id: 'wordpress', name: 'WordPress', nvd: { keyword: 'WordPress', cpe: { vendor: 'wordpress', product: 'wordpress' }, requireSubject: ['wordpress'] } };
const apache = { id: 'apache-httpd', name: 'Apache HTTP Server', nvd: { keyword: 'Apache HTTP Server', cpe: { vendor: 'apache', product: 'http_server' }, requireSubject: ['apache http server', 'httpd'] } };

const cve = (desc, cpes = []) => ({
  descriptions: [{ lang: 'en', value: desc }],
  configurations: cpes.length ? [{ nodes: [{ cpeMatch: cpes.map((c) => ({ criteria: c })) }] }] : [],
});

test('keeps the product when it is the subject of the advisory', () => {
  assert.equal(nvdRelevance(cve('NGINX Open Source has a vulnerability in the ngx_http_v3_module module'), nginx).reason, 'subject');
  assert.equal(nvdRelevance(cve('WordPress 6.4.2 is vulnerable to cross-site scripting'), wordpress).reason, 'subject');
  assert.equal(nvdRelevance(cve('Apache HTTP Server before 2.4.58 allows request smuggling'), apache).reason, 'subject');
});

test('keeps a CVE whose CPE configuration names the product', () => {
  const result = nvdRelevance(
    cve('Some unrelated prose about a load balancer.', ['cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*']),
    nginx,
  );
  assert.equal(result.relevant, true);
  assert.equal(result.reason, 'cpe');
});

test('keeps vendor phrasing that states an affected range', () => {
  assert.equal(nvdRelevance(cve('A flaw was found in nginx before 1.25.3 that allows overreads'), nginx).reason, 'vendor');
});

test('drops plugin and add-on CVEs that only mention the platform', () => {
  assert.equal(nvdRelevance(cve('The Infocob CRM Forms plugin for WordPress is vulnerable to arbitrary file upload'), wordpress).relevant, false);
  assert.equal(nvdRelevance(cve('WordPress Ultimate Addons for Beaver Builder 1.2.4.1 contains an authentication bypass'), wordpress).relevant, false);
});

test('drops lookalike products whose name starts with the keyword', () => {
  assert.equal(nvdRelevance(cve('Nginx Proxy Manager through 2.16.0 lacks rate limiting on authentication'), nginx).relevant, false);
  assert.equal(nvdRelevance(cve('nginx-http-flv-module is a media streaming server based on nginx-rtmp-module'), nginx).relevant, false);
  assert.equal(nvdRelevance(cve('Nginx UI is a web user interface for the Nginx web server'), nginx).relevant, false);
});

test('drops CVEs that merely mention the technology later in the text', () => {
  assert.equal(
    nvdRelevance(cve('Vouch Proxy is an SSO and OAuth login solution for Nginx using the auth_request module'), nginx).relevant,
    false,
  );
});

test('normalises a CVE into the digest shape', () => {
  const item = normalizeNvdCve(
    {
      id: 'CVE-2026-0001',
      published: '2026-12-01T10:00:00.000',
      lastModified: '2026-12-02T10:00:00.000',
      descriptions: [{ lang: 'en', value: 'NGINX Open Source before 1.25.3 allows a buffer overread. More text here.' }],
      metrics: {
        cvssMetricV31: [{ cvssData: { baseScore: 7.5, baseSeverity: 'HIGH', vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N' } }],
      },
      references: [{ url: 'https://nginx.org/advisory', tags: ['Vendor Advisory'] }],
    },
    nginx,
    'subject',
  );
  assert.equal(item.key, 'CVE-2026-0001');
  assert.equal(item.cve, 'CVE-2026-0001');
  assert.equal(item.severity, 'high');
  assert.equal(item.cvss, 7.5);
  assert.equal(item.source, 'nvd');
  assert.equal(item.techId, 'nginx');
  assert.equal(item.matchReason, 'subject');
  assert.equal(item.refs[0].url, 'https://nginx.org/advisory');
});
