// Import a declared stack from the manifest a project already has, instead of asking
// someone to retype package names. Every format here is a plain text file, so this runs
// in the browser and in Node without a dependency.

import { CATALOG } from './catalog.mjs';

const BY_PACKAGE = new Map(
  CATALOG.filter((tech) => tech.osv).map((tech) => [`${tech.osv.ecosystem}:${tech.osv.package.toLowerCase()}`, tech]),
);

const FORMAT_ECOSYSTEM = {
  npm: 'npm',
  pypi: 'PyPI',
  packagist: 'Packagist',
  rubygems: 'RubyGems',
  go: 'Go',
  maven: 'Maven',
};

/** Strip the operator noise around a version and return the lowest concrete version. */
export function lowestVersion(spec) {
  const raw = String(spec ?? '').trim();
  if (!raw) return null;
  // "npm:alias@1.2.3" -> 1.2.3 (an alias still names a real published version)
  const aliased = raw.match(/^npm:[^@]+@(.+)$/);
  const body = aliased ? aliased[1] : raw;
  if (!aliased && (/^(workspace|file|link|portal|git|github|https?):/i.test(raw) || raw === '*' || raw === 'latest')) return null;

  // ">= 1.2.3 < 2.0.0" and "1.2.3 - 2.0.0" style ranges: take the first comparator.
  const first = body.split(/\s+/).find((part) => /\d/.test(part)) ?? body;
  const cleaned = first.replace(/^[\^~>=<v\s]+/, '').replace(/,+$/, '').trim();
  const match = cleaned.match(/^(\d+(?:\.\d+)*)(?:-[0-9A-Za-z.-]+)?/);
  if (!match) return null;
  return match[1];
}

function techFor(name, ecosystem) {
  return BY_PACKAGE.get(`${ecosystem}:${String(name).toLowerCase()}`) ?? null;
}

/** Guess the format from the filename first, then from the content. */
export function detectManifestFormat(text, filename = '') {
  const file = String(filename ?? '').toLowerCase();
  if (file.endsWith('package.json')) return 'npm';
  if (file.endsWith('requirements.txt') || file.endsWith('requirements-dev.txt') || file.endsWith('pipfile')) return 'pypi';
  if (file.endsWith('composer.json')) return 'packagist';
  if (file.endsWith('gemfile.lock')) return 'rubygems';
  if (file.endsWith('go.mod')) return 'go';
  if (file.endsWith('pom.xml')) return 'maven';

  const trimmed = String(text ?? '').trim();
  if (trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed.require || parsed['require-dev']) return 'packagist';
      if (parsed.dependencies || parsed.devDependencies || parsed.name) return 'npm';
    } catch {
      return null;
    }
  }
  if (/^GEM\b/m.test(trimmed) || /^\s{4}\S+ \(\d/m.test(trimmed)) return 'rubygems';
  if (/^module\s+\S+/m.test(trimmed) || /^require\s*\(/m.test(trimmed)) return 'go';
  if (/<project[\s>]/.test(trimmed)) return 'maven';
  if (/^[\w.-]+\[?[\w,-]*\]?\s*(==|>=|~=|<=)\s*[\w.*]+/m.test(trimmed)) return 'pypi';
  return null;
}

function push(result, name, spec, ecosystem) {
  const tech = techFor(name, ecosystem);
  const version = lowestVersion(spec);
  const raw = spec ? `${name}@${spec}` : String(name);
  if (!tech) {
    result.unmatched.push({ name: String(name), spec: spec ?? null, raw });
    return;
  }
  result.entries.push({ techId: tech.id, name: tech.name, version, raw, fromRange: Boolean(version && /[\^~><=]/.test(String(spec))) });
  if (version) result.withVersion += 1;
}

function parseNpm(text, result) {
  const pkg = JSON.parse(text);
  for (const field of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']) {
    for (const [name, spec] of Object.entries(pkg[field] ?? {})) {
      if (/^(workspace|file|link|portal|git|github|https?):/i.test(String(spec))) {
        result.ignored.push(`${name} (local or git dependency)`);
        continue;
      }
      push(result, name, spec, FORMAT_ECOSYSTEM.npm);
    }
  }
  result.project = pkg.name ?? null;
}

function parsePypi(text, result) {
  for (const line of text.split(/\r?\n/)) {
    const clean = line.replace(/#.*$/, '').trim();
    if (!clean || clean.startsWith('-')) continue;
    const withoutMarker = clean.split(';')[0].trim();
    const match = withoutMarker.match(/^([A-Za-z0-9_.\-]+)\s*(\[[^\]]*\])?\s*(.*)$/);
    if (!match) continue;
    push(result, match[1], match[3] ?? '', FORMAT_ECOSYSTEM.pypi);
  }
}

function parsePackagist(text, result) {
  const pkg = JSON.parse(text);
  for (const field of ['require', 'require-dev']) {
    for (const [name, spec] of Object.entries(pkg[field] ?? {})) {
      if (name === 'php' || name.startsWith('ext-')) {
        result.ignored.push(`${name} (platform requirement)`);
        continue;
      }
      push(result, name, spec, FORMAT_ECOSYSTEM.packagist);
    }
  }
  result.project = pkg.name ?? null;
}

function parseGemfileLock(text, result) {
  let inSpecs = false;
  for (const line of text.split(/\r?\n/)) {
    if (/^\s*specs:\s*$/.test(line)) {
      inSpecs = true;
      continue;
    }
    // A new top-level section (PLATFORMS, DEPENDENCIES, ...) ends the specs block.
    if (inSpecs && /^\S/.test(line)) {
      inSpecs = false;
      continue;
    }
    if (!inSpecs) continue;
    // Direct and transitive gems both sit at four spaces; nested requirements sit deeper.
    const match = line.match(/^ {4}([A-Za-z0-9_.\-]+)\s+\(([^)]+)\)/);
    if (match) push(result, match[1], match[2], FORMAT_ECOSYSTEM.rubygems);
  }
}

function parseGoMod(text, result) {
  const blocks = [...text.matchAll(/require\s*\(([\s\S]*?)\)/g)].map((m) => m[1]);
  const singles = [...text.matchAll(/^require\s+(\S+)\s+(\S+)$/gm)].map((m) => `${m[1]} ${m[2]}`);
  const lines = [...blocks.join('\n').split(/\r?\n/), ...singles];
  for (const line of lines) {
    const clean = line.replace(/\/\/.*$/, '').trim();
    if (!clean) continue;
    const [name, version] = clean.split(/\s+/);
    if (!name) continue;
    push(result, name, String(version ?? '').replace(/^v/, ''), FORMAT_ECOSYSTEM.go);
  }
}

function emptyResult(format) {
  return { format, entries: [], unmatched: [], ignored: [], withVersion: 0, project: null, total: 0 };
}

/**
 * @param {string} text  raw manifest contents
 * @param {string} filename  used to pick the parser, then sniffed if unknown
 */
export function parseManifest(text, filename = '') {
  const format = detectManifestFormat(text, filename);
  const result = emptyResult(format);
  if (!format) {
    result.error = 'Unrecognised file. Supported: package.json, requirements.txt, composer.json, Gemfile.lock, go.mod.';
    return result;
  }
  if (format === 'maven') {
    result.error = 'pom.xml is not supported yet. Paste a package.json or requirements.txt instead.';
    return result;
  }

  try {
    if (format === 'npm') parseNpm(text, result);
    else if (format === 'pypi') parsePypi(text, result);
    else if (format === 'packagist') parsePackagist(text, result);
    else if (format === 'rubygems') parseGemfileLock(text, result);
    else if (format === 'go') parseGoMod(text, result);
  } catch (error) {
    result.error = `Could not read this file: ${error.message}`;
    return result;
  }

  // One row per technology: a package listed in both dependencies and devDependencies
  // should not turn into two chips.
  const seen = new Set();
  result.entries = result.entries.filter((entry) => {
    if (seen.has(entry.techId)) return false;
    seen.add(entry.techId);
    return true;
  });
  result.total = result.entries.length + result.unmatched.length;
  result.withVersion = result.entries.filter((e) => e.version).length;
  if (!result.entries.length && !result.unmatched.length) {
    result.error = 'No dependencies found in this file.';
  }
  return result;
}

/** The "id@version,id@version" form the stack picker and the URL hash already use. */
export function manifestToStackEntries(result) {
  return result.entries.map((entry) => (entry.version ? `${entry.techId}@${entry.version}` : entry.techId));
}
