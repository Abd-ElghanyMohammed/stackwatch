// NVD / CVE: the record of record for infrastructure software (servers, databases,
// operating systems) that package advisory databases do not cover.
//
// NVD keyword search has recall but poor precision: a search for "nginx" returns
// CVEs that merely mention nginx. We keep a CVE only when the product is the subject
// of the description or when the CVE's CPE configuration names it.

import { fetchJson } from '../http.mjs';
import { normalizeSeverityWord } from '../cvss.mjs';

const NVD_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
// The NVD API rejects windows longer than 120 days with a 404, so long look-backs are chunked.
const MAX_WINDOW_DAYS = 118;

function chunkWindows(startIso, endIso) {
  const start = new Date(startIso);
  const end = new Date(endIso);
  const windows = [];
  let cursor = start;
  while (cursor < end) {
    const next = new Date(Math.min(cursor.getTime() + MAX_WINDOW_DAYS * 86400000, end.getTime()));
    windows.push([cursor, next]);
    cursor = next;
  }
  return windows.length ? windows : [[start, end]];
}

const nvdStamp = (date) => `${date.toISOString().slice(0, 19)}.000Z`;

const escapeRegex = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * Relevance gate. NVD keyword search returns every CVE that mentions a word, so a
 * search for "WordPress" also returns WooCommerce plugin bugs and a search for
 * "nginx" returns unrelated tools that happen to ship an nginx config.
 *
 * We keep a CVE only when the technology is the subject of the description:
 *   cpe     - the CVE's configuration names the product (strongest)
 *   subject - the description opens with the product name
 *   vendor  - "in <product> before <version>" phrasing
 * `reason` is surfaced in the UI so a reader knows how sure we are.
 */
export function nvdRelevance(cve, entry) {
  const desc = (cve.descriptions ?? []).find((d) => d.lang === 'en')?.value ?? '';
  const names = (entry.nvd?.requireSubject ?? [entry.nvd?.keyword ?? entry.name]).map(escapeRegex);
  const nameGroup = names.join('|');

  const cpeTokens = (cve.configurations ?? [])
    .flatMap((c) => c.nodes ?? [])
    .flatMap((n) => n.cpeMatch ?? [])
    .map((m) => m.criteria ?? '');
  const cpe = entry.nvd?.cpe;
  if (cpe) {
    const needle = `:${cpe.vendor}:${cpe.product}:`.toLowerCase();
    if (cpeTokens.some((t) => t.toLowerCase().includes(needle))) {
      return { relevant: true, reason: 'cpe' };
    }
  }

  const trimmed = desc.trim();
  const verdict = subjectVerdict(trimmed, names);
  if (verdict === 'subject') return { relevant: true, reason: 'subject' };

  const vendorPhrasing = new RegExp(
    `\\b(?:in|of|affects|for)\\s+(?:${nameGroup})\\s+(?:before|prior to|through|up to|versions?|\\d)`,
    'i',
  );
  if (vendorPhrasing.test(trimmed.slice(0, 240))) return { relevant: true, reason: 'vendor' };

  return { relevant: false, reason: 'off-topic' };
}

// Words that can follow a product name without meaning it is a different product.
const PRODUCT_SUFFIXES = new Set([
  'plus', 'open', 'source', 'server', 'enterprise', 'core', 'engine', 'http', 'cms', 'community',
  'linux', 'edge', 'runtime', 'standard', 'framework', 'database', 'browser', 'desktop', 'lts',
]);
// Words that turn "WordPress ..." into a different product (a plugin, theme, add-on, wrapper).
const CONNECTORS = new Set([
  'is', 'are', 'was', 'were', 'has', 'have', 'had', 'does', 'do', 'allows', 'allow', 'contains',
  'contain', 'before', 'prior', 'through', 'up', 'to', 'versions', 'version', 'between', 'includes',
  'include', 'suffers', 'fails', 'permits', 'improperly', 'may', 'might', 'can', 'will', 'would',
  'in', 'on', 'and', 'or', 'exposes', 'leaks', 'doesn',
]);
const OTHER_PRODUCT_WORDS = new Set([
  'plugin', 'plugins', 'theme', 'themes', 'module', 'modules', 'addon', 'addons', 'add-on',
  'extension', 'extensions', 'widget', 'widgets', 'component', 'components', 'app', 'application',
  'tool', 'tools', 'package', 'packages', 'library', 'libraries', 'sdk', 'integration',
  'connector', 'driver', 'dashboard', 'panel', 'ui', 'builder', 'fork', 'wrapper', 'proxy',
  'manager', 'admin', 'cli', 'api', 'client', 'agent', 'gateway', 'adapter', 'middleware',
]);

/**
 * "NGINX Plus and NGINX Open Source have a vulnerability" is about nginx.
 * "Nginx Proxy Manager through 2.16.0 lacks ..." is about a different product.
 * "WordPress Ultimate Addons ... contains ..." is a plugin.
 * This tells those apart without a CPE.
 */
function subjectVerdict(desc, escapedNames) {
  for (const name of escapedNames) {
    const match = new RegExp(`^(?:the |a |an |multiple |vulnerabilities? in )?${name}(?![\\w-])`, 'i').exec(desc);
    if (!match) continue;
    const rest = desc.slice(match[0].length);
    const firstWord = rest.match(/^\s*([A-Za-z][\w.+-]*)/)?.[1];
    if (!firstWord) return 'subject'; // "nginx 1.25.3 ..." or end of sentence
    const lower = firstWord.toLowerCase();
    if (OTHER_PRODUCT_WORDS.has(lower)) return 'other-product';
    if (/^\d/.test(firstWord)) return 'subject'; // "nginx 1.25.3"
    if (CONNECTORS.has(lower)) return 'subject'; // "WordPress is vulnerable to ..."
    if (PRODUCT_SUFFIXES.has(lower)) return 'subject'; // "NGINX Open Source", "Apache HTTP Server"
    // Anything else after the product name is a different product:
    // "nginx ignition is a UI for ...", "WordPress Ultimate Addons ...".
    return 'other-product';
  }
  return 'no-match';
}

export async function fetchNvd(entry, { pubStartDate, pubEndDate, apiKey, limit = 120, throttle = (fn) => fn() } = {}) {
  if (!entry.nvd) return [];
  const windows = chunkWindows(pubStartDate, pubEndDate);
  const out = [];
  const seen = new Set();

  for (const [from, to] of windows) {
    const params = new URLSearchParams({
      keywordSearch: entry.nvd.keyword,
      resultsPerPage: String(Math.min(limit, 2000)),
      pubStartDate: nvdStamp(from),
      pubEndDate: nvdStamp(to),
    });
    const headers = {};
    if (apiKey) headers.apiKey = apiKey;

    const data = await throttle(() =>
      fetchJson(`${NVD_URL}?${params.toString()}`, { headers, timeoutMs: 40000, retries: 2 }),
    );
    for (const wrapper of data.vulnerabilities ?? []) {
      const cve = wrapper.cve;
      if (!cve?.id || seen.has(cve.id)) continue;
      seen.add(cve.id);
      const relevance = nvdRelevance(cve, entry);
      if (!relevance.relevant) continue;
      out.push(normalizeNvdCve(cve, entry, relevance.reason));
    }
  }
  return out;
}

export function normalizeNvdCve(cve, entry, matchReason = 'mention') {
  const desc = (cve.descriptions ?? []).find((d) => d.lang === 'en')?.value ?? '';
  const metrics = cve.metrics ?? {};
  const v40 = metrics.cvssMetricV40?.[0]?.cvssData;
  const v31 = metrics.cvssMetricV31?.[0]?.cvssData ?? metrics.cvssMetricV30?.[0]?.cvssData;
  const v2 = metrics.cvssMetricV2?.[0]?.cvssData;

  let severity = 'unknown';
  let cvss = null;
  let vector = null;
  if (v40) {
    cvss = v40.baseScore ?? null;
    vector = v40.vectorString ?? null;
    severity = normalizeSeverityWord(v40.baseSeverity);
  } else if (v31) {
    cvss = v31.baseScore ?? null;
    vector = v31.vectorString ?? null;
    severity = normalizeSeverityWord(v31.baseSeverity);
  } else if (v2) {
    cvss = v2.baseScore ?? null;
    vector = v2.vectorString ?? null;
    severity = normalizeSeverityWord(v2.baseSeverity);
  }

  const references = (cve.references ?? [])
    .map((r) => ({ label: (r.tags ?? []).join(', ') || 'REFERENCE', url: r.url }))
    .filter((r) => r.url)
    .slice(0, 8);

  return {
    key: cve.id,
    id: cve.id,
    cve: cve.id,
    aliases: [],
    source: 'nvd',
    techId: entry.id,
    techName: entry.name,
    title: desc.split('. ')[0]?.slice(0, 220) || cve.id,
    summary: desc.slice(0, 600),
    details: desc,
    severity,
    cvss,
    vector,
    published: cve.published ?? null,
    modified: cve.lastModified ?? null,
    affected: [],
    fixedIn: [],
    versions: null,
    refs: references,
    matchReason,
  };
}
