#!/usr/bin/env node
// Scheduled build: fetches every feed for a stack, writes the digest the web UI serves,
// plus the KEV index (the browser cannot read that feed directly - no CORS headers).

import { mkdir, writeFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { CATALOG, CATEGORY_ORDER, PRESETS, parseStack } from '../src/core/catalog.mjs';
import { buildDigest, buildMarkdownDigest } from '../src/core/digest.mjs';
import { fetchKev } from '../src/core/sources/kev.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = resolve(__dirname, '..');

function arg(name, fallback = null) {
  const hit = process.argv.find((a) => a === `--${name}` || a.startsWith(`--${name}=`));
  if (!hit) return fallback;
  const [, value] = hit.split('=');
  return value ?? process.argv[process.argv.indexOf(hit) + 1] ?? true;
}

const days = Number(arg('days', 120));
const outDir = resolve(root, arg('out-dir', 'data'));
const useGhsa = Boolean(arg('ghsa', false));
const presetsOnly = Boolean(arg('presets-only', true));
const stackArg = arg('stack', null);
const presetArg = arg('preset', null);

const keys = {
  nvd: process.env.NVD_API_KEY || null,
  ghsa: process.env.GITHUB_TOKEN || null,
};

const enabled = { osv: true, nvd: true, ghsa: useGhsa };
const log = (...args) => console.log(...args);

async function main() {
  await mkdir(outDir, { recursive: true });

  log('Fetching CISA KEV catalog...');
  let kev = null;
  try {
    kev = await fetchKev();
    await writeFile(resolve(outDir, 'kev.json'), JSON.stringify(kev));
    log(`  KEV: ${Object.keys(kev.map).length} entries (catalog ${kev.catalogVersion})`);
  } catch (error) {
    log(`  KEV failed: ${error.message} (continuing without exploitation data)`);
  }


  // One NVD/GHSA call per technology for the whole run: the free NVD tier allows
  // 5 requests per 30s, so repeated calls for shared tech (nginx, postgres) would stall.
  const cache = new Map();
  const cachedBuild = async (label, stack) => {
    const digest = await buildDigest({
      stack,
      days,
      enabled,
      keys,
      kev,
      cache,
      onProgress: ({ stage, source, tech }) => {
        if (stage === 'fetch') log(`  [${label}] ${source}: ${tech}`);
      },
    });
    return digest;
  };

  const targets = [];
  if (stackArg) {
    targets.push({ id: 'custom', name: 'Custom stack', stack: String(stackArg).split(',') });
  } else if (presetArg) {
    const preset = PRESETS.find((p) => p.id === presetArg);
    if (!preset) throw new Error(`Unknown preset "${presetArg}". Known: ${PRESETS.map((p) => p.id).join(', ')}`);
    targets.push(preset);
  } else {
    for (const preset of PRESETS) targets.push(preset);
  }

  for (const target of targets) {
    log(`Building digest for ${target.name}...`);
    const digest = await cachedBuild(target.id, target.stack);
    digest.preset = { id: target.id, name: target.name };
    const file = target.id === 'custom' ? 'digest.json' : `digest-${target.id}.json`;
    await writeFile(resolve(outDir, file), JSON.stringify(digest));
    await writeFile(resolve(outDir, file.replace('.json', '.md')), buildMarkdownDigest(digest));
    log(
      `  ${target.name}: ${digest.stats.total} advisories ` +
        `(${digest.stats.bySeverity.critical} critical, ${digest.stats.exploited} exploited, ` +
        `${digest.stats.matchesVersion} hit the declared version)` +
        (digest.errors.length ? ` - ${digest.errors.length} source errors` : ''),
    );
    for (const err of digest.errors) log(`    ! ${err.source}/${err.tech}: ${err.message}`);
  }

  if (stackArg) {
    const { stack } = parseStack(String(stackArg));
    log(`Declared stack: ${stack.map((s) => `${s.tech.id}@${s.version ?? '?'}`).join(', ')}`);
  }
  log(`Done. Files in ${outDir}`);
}

main().catch((error) => {
  console.error('Build failed:', error);
  process.exit(1);
});
