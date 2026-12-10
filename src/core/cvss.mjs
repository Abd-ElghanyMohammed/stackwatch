// Minimal CVSS v3.0/v3.1 base score calculator.
// Public advisory feeds hand out vectors far more often than numbers (OSV, GHSA),
// so we compute the base score locally instead of trusting a missing field.

const AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const AC = { L: 0.77, H: 0.44 };
const PR_UNCHANGED = { N: 0.85, L: 0.62, H: 0.27 };
const PR_CHANGED = { N: 0.85, L: 0.68, H: 0.5 };
const UI = { N: 0.85, R: 0.62 };
const CIA = { H: 0.56, L: 0.22, N: 0 };

export function parseVector(vector) {
  if (!vector || typeof vector !== 'string') return null;
  const parts = vector.trim().split('/');
  if (!parts[0]?.startsWith('CVSS:3')) return null;
  const metrics = {};
  for (const part of parts.slice(1)) {
    const [key, value] = part.split(':');
    if (key && value) metrics[key] = value;
  }
  return metrics;
}

const roundUp = (value) => Math.ceil(value * 10) / 10;

/** Returns { score, severity } or null when the vector is not CVSS v3 base-scorable. */
export function scoreFromVector(vector) {
  const m = parseVector(vector);
  if (!m) return null;
  const { AV: av, AC: ac, PR: pr, UI: ui, S: scope, C: c, I: i, A: a } = m;
  if (![av, ac, pr, ui, scope, c, i, a].every(Boolean)) return null;

  const changed = scope === 'C';
  const iss = 1 - (1 - (CIA[c] ?? 0)) * (1 - (CIA[i] ?? 0)) * (1 - (CIA[a] ?? 0));
  const impact = changed
    ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
    : 6.42 * iss;
  const exploitability =
    8.22 * (AV[av] ?? 0) * (AC[ac] ?? 0) * ((changed ? PR_CHANGED : PR_UNCHANGED)[pr] ?? 0) * (UI[ui] ?? 0);

  const score = impact <= 0 ? 0 : roundUp(Math.min(impact + exploitability, 10));
  return { score, severity: severityFromScore(score) };
}

export function severityFromScore(score) {
  if (score == null || Number.isNaN(score)) return 'unknown';
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  if (score > 0) return 'low';
  return 'none';
}

const WORD_SEVERITY = {
  critical: 'critical',
  high: 'high',
  important: 'high',
  moderate: 'medium',
  medium: 'medium',
  low: 'low',
  minor: 'low',
  none: 'none',
  unknown: 'unknown',
};

export function normalizeSeverityWord(word) {
  if (!word) return 'unknown';
  return WORD_SEVERITY[String(word).trim().toLowerCase()] ?? 'unknown';
}
