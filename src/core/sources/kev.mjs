// CISA Known Exploited Vulnerabilities catalog.
// This is the "is anyone actually attacking this?" signal, and it is the single
// strongest reason to patch today rather than next sprint.
//
// The KEV feed does not send CORS headers, so the browser cannot read it directly.
// The scheduled pipeline (or the Node server) downloads it and ships it as a static
// JSON file next to the digest.

const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';

export async function fetchKev() {
  const res = await fetch(KEV_URL, { headers: { accept: 'application/json' } });
  if (!res.ok) throw new Error(`KEV feed returned HTTP ${res.status}`);
  const data = await res.json();
  return indexKev(data);
}

export function indexKev(data) {
  const map = {};
  for (const v of data?.vulnerabilities ?? []) {
    if (!v.cveID) continue;
    map[v.cveID] = {
      dateAdded: v.dateAdded ?? null,
      dueDate: v.dueDate ?? null,
      ransomware: String(v.knownRansomwareCampaignUse ?? '').toLowerCase() === 'known',
      name: v.vulnerabilityName ?? null,
    };
  }
  return { catalogVersion: data?.catalogVersion ?? null, released: data?.dateReleased ?? null, map };
}
