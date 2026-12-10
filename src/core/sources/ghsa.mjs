// GitHub Security Advisories: the vendor advisories for open-source packages.
// Same ecosystems as OSV (OSV mirrors GHSA), so results are merged by CVE/GHSA alias;
// what GHSA adds is the human-written vulnerable_version_range and first patched version.

import { fetchJson } from '../http.mjs';
import { scoreFromVector, normalizeSeverityWord } from '../cvss.mjs';

const GHSA_URL = 'https://api.github.com/advisories';

export async function fetchGhsa(entry, { publishedSince, token, perPage = 60 } = {}) {
  if (!entry.osv) return [];
  const params = new URLSearchParams({
    ecosystem: entry.osv.ecosystem,
    affects: entry.osv.package,
    per_page: String(perPage),
    direction: 'desc',
  });
  if (publishedSince) params.set('published', `>=${publishedSince}`);

  const headers = { accept: 'application/vnd.github+json' };
  if (token) headers.authorization = `Bearer ${token}`;

  const data = await fetchJson(`${GHSA_URL}?${params.toString()}`, { headers, timeoutMs: 25000, retries: 1 });
  if (!Array.isArray(data)) return [];

  return data
    .filter((adv) => !adv.withdrawn_at && !/^withdrawn advisory/i.test(adv.summary ?? ''))
    .map((adv) => normalizeGhsa(adv, entry));
}

export function normalizeGhsa(adv, entry) {
  const vuln =
    (adv.vulnerabilities ?? []).find(
      (v) => v.package?.name === entry.osv?.package && v.package?.ecosystem === entry.osv?.ecosystem,
    ) ?? (adv.vulnerabilities ?? [])[0];

  let severity = normalizeSeverityWord(adv.severity);
  let cvss = adv.cvss?.score ?? null;
  let vector = adv.cvss?.vector_string ?? null;
  if (cvss == null && vector) {
    const scored = scoreFromVector(vector);
    if (scored) {
      cvss = scored.score;
      if (severity === 'unknown') severity = scored.severity;
    }
  }

  return {
    key: adv.ghsa_id,
    id: adv.ghsa_id,
    cve: adv.cve_id ?? null,
    aliases: [adv.cve_id].filter(Boolean),
    source: 'ghsa',
    techId: entry.id,
    techName: entry.name,
    title: adv.summary || adv.ghsa_id,
    summary: adv.summary || '',
    details: adv.description ?? '',
    severity,
    cvss,
    vector,
    published: adv.published_at ?? null,
    modified: adv.updated_at ?? null,
    affected: vuln
      ? [
          {
            package: vuln.package?.name ?? entry.osv?.package,
            ecosystem: vuln.package?.ecosystem ?? entry.osv?.ecosystem,
            rangeString: vuln.vulnerable_version_range ?? null,
          },
        ]
      : [],
    fixedIn: vuln?.first_patched_version ? [vuln.first_patched_version] : [],
    versions: null,
    refs: (adv.references ?? [])
      .filter((url) => typeof url === 'string' && /^https?:\/\//.test(url))
      .slice(0, 6)
      .map((url) => ({ label: 'ADVISORY', url })),
    matchReason: 'package',
  };
}
