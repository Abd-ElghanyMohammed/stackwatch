// OSV.dev: exact package lookups across npm, PyPI, Packagist, Maven, RubyGems, NuGet, Go, crates.io.
// This is the highest-precision source in the tool: it returns the vulnerable ranges
// and the fixed versions, so we can tell the user whether their declared version is hit.

import { fetchJson } from '../http.mjs';
import { scoreFromVector, normalizeSeverityWord } from '../cvss.mjs';

const OSV_QUERY_URL = 'https://api.osv.dev/v1/query';

export async function fetchOsv(entry, { signal } = {}) {
  if (!entry.osv) return [];
  const payload = { package: { name: entry.osv.package, ecosystem: entry.osv.ecosystem } };
  const data = await fetchJson(OSV_QUERY_URL, {
    method: 'POST',
    body: JSON.stringify(payload),
    timeoutMs: 25000,
    retries: 2,
    signal,
  });
  return (data.vulns ?? []).map((vuln) => normalizeOsvVuln(vuln, entry));
}

export function normalizeOsvVuln(vuln, entry) {
  const affectedEntry =
    (vuln.affected ?? []).find(
      (a) => a.package?.name === entry.osv?.package && a.package?.ecosystem === entry.osv?.ecosystem,
    ) ?? (vuln.affected ?? [])[0];

  const ranges = [];
  const fixed = new Set();
  for (const range of affectedEntry?.ranges ?? []) {
    const events = range.events ?? [];
    ranges.push({ type: range.type ?? 'ECOSYSTEM', events });
    for (const event of events) if (event.fixed) fixed.add(event.fixed);
  }

  let severity = 'unknown';
  let cvss = null;
  let vector = null;
  for (const sev of vuln.severity ?? []) {
    if (String(sev.type).startsWith('CVSS_V3')) {
      const scored = scoreFromVector(sev.score);
      if (scored) {
        severity = scored.severity;
        cvss = scored.score;
        vector = sev.score;
        break;
      }
    }
  }
  if (severity === 'unknown') {
    severity = normalizeSeverityWord(vuln.database_specific?.severity);
  }

  const references = (vuln.references ?? [])
    .filter((r) => r?.url)
    .map((r) => ({ label: r.type ?? 'REFERENCE', url: r.url }));

  return {
    key: vuln.id,
    id: vuln.id,
    cve: (vuln.aliases ?? []).find((a) => a.startsWith('CVE-')) ?? (vuln.id.startsWith('CVE-') ? vuln.id : null),
    aliases: vuln.aliases ?? [],
    source: 'osv',
    techId: entry.id,
    techName: entry.name,
    title: vuln.summary || firstLine(vuln.details) || vuln.id,
    summary: vuln.summary || firstLine(vuln.details) || '',
    details: vuln.details ?? '',
    severity,
    cvss,
    vector,
    published: vuln.published ?? null,
    modified: vuln.modified ?? null,
    affected: ranges.length
      ? [{ package: affectedEntry?.package?.name ?? entry.osv?.package, ecosystem: affectedEntry?.package?.ecosystem ?? entry.osv?.ecosystem, ranges }]
      : [],
    fixedIn: [...fixed],
    versions: affectedEntry?.versions ?? null,
    refs: references,
    matchReason: 'package',
  };
}

function firstLine(text) {
  if (!text) return '';
  return String(text).split('\n').find((line) => line.trim().length > 0)?.slice(0, 300) ?? '';
}
