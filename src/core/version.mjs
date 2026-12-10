// Version comparison and range checks.
// Covers the two shapes our feeds use: OSV `events` arrays (introduced/fixed/last_affected)
// and the range strings GitHub advisories publish (">= 1.0.0, < 1.2.3", "<= 2.4.1", "^1.2.3").

export function parseVersion(input) {
  if (input == null) return null;
  const raw = String(input).trim().replace(/^v/i, '');
  if (!raw) return null;
  const match = raw.match(/^(\d+(?:\.\d+)*)(?:[-+~]?([0-9A-Za-z.\-+]+))?$/);
  if (!match) return null;
  const nums = match[1].split('.').map((n) => Number.parseInt(n, 10));
  const prerelease = match[2] ?? null;
  return { nums, prerelease };
}

/** -1 / 0 / 1 comparison. Returns null when either side is unparseable. */
export function compareVersions(a, b) {
  const left = typeof a === 'string' ? parseVersion(a) : a;
  const right = typeof b === 'string' ? parseVersion(b) : b;
  if (!left || !right) return null;
  const len = Math.max(left.nums.length, right.nums.length);
  for (let i = 0; i < len; i += 1) {
    const l = left.nums[i] ?? 0;
    const r = right.nums[i] ?? 0;
    if (l !== r) return l < r ? -1 : 1;
  }
  // A release outranks its own prerelease: 1.2.3 > 1.2.3-rc1
  if (left.prerelease && !right.prerelease) return -1;
  if (!left.prerelease && right.prerelease) return 1;
  if (left.prerelease && right.prerelease && left.prerelease !== right.prerelease) {
    return left.prerelease < right.prerelease ? -1 : 1;
  }
  return 0;
}

/** True when `version` falls inside an OSV affected range. */
export function inOsvRange(version, events = []) {
  const parsed = parseVersion(version);
  if (!parsed) return null;
  let vulnerable = false;
  for (const event of events) {
    if (event.introduced !== undefined) {
      if (event.introduced === '0') vulnerable = true;
      else {
        const cmp = compareVersions(parsed, event.introduced);
        if (cmp !== null && cmp >= 0) vulnerable = true;
      }
    } else if (event.fixed !== undefined) {
      const cmp = compareVersions(parsed, event.fixed);
      if (cmp !== null && cmp >= 0) vulnerable = false;
    } else if (event.last_affected !== undefined) {
      const cmp = compareVersions(parsed, event.last_affected);
      if (cmp !== null && cmp > 0) vulnerable = false;
    }
  }
  return vulnerable;
}

function parseConstraint(token) {
  const t = token.trim();
  if (!t) return null;
  const caret = t.match(/^\^(.+)$/);
  if (caret) {
    const base = parseVersion(caret[1]);
    if (!base) return null;
    const upper = [...base.nums];
    const idx = upper.findIndex((n) => n > 0);
    if (idx === -1) return null;
    upper[idx] += 1;
    for (let i = idx + 1; i < upper.length; i += 1) upper[i] = 0;
    return { op: 'range', min: caret[1], max: upper.join('.') };
  }
  const tilde = t.match(/^~(.+)$/);
  if (tilde) {
    const base = parseVersion(tilde[1]);
    if (!base) return null;
    const upper = [...base.nums];
    upper[1] = (upper[1] ?? 0) + 1;
    return { op: 'range', min: tilde[1], max: upper.slice(0, 2).join('.') };
  }
  const m = t.match(/^(>=|<=|==|=|>|<)\s*(.+)$/);
  if (m) return { op: m[1] === '==' ? '=' : m[1], version: m[2].trim() };
  return { op: '=', version: t };
}

/** True when `version` satisfies a GitHub-style range string. Null when undecidable. */
export function satisfiesRangeString(version, range) {
  const parsed = parseVersion(version);
  if (!parsed || !range) return null;
  const constraints = String(range)
    .split(',')
    .map(parseConstraint)
    .filter(Boolean);
  if (constraints.length === 0) return null;

  for (const c of constraints) {
    if (c.op === 'range') {
      const lo = compareVersions(parsed, c.min);
      const hi = compareVersions(parsed, c.max);
      if (lo === null || hi === null) return null;
      if (lo < 0 || hi >= 0) return false;
      continue;
    }
    const cmp = compareVersions(parsed, c.version);
    if (cmp === null) return null;
    if (c.op === '>=' && cmp < 0) return false;
    if (c.op === '<=' && cmp > 0) return false;
    if (c.op === '>' && cmp <= 0) return false;
    if (c.op === '<' && cmp >= 0) return false;
    if (c.op === '=' && cmp !== 0) return false;
  }
  return true;
}

/** Highest version string in a list, for "fixed in" summaries. */
export function highestVersion(list = []) {
  return list
    .filter(Boolean)
    .sort((a, b) => {
      const cmp = compareVersions(a, b);
      return cmp === null ? 0 : cmp;
    })
    .at(-1);
}
