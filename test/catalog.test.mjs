import { test } from 'node:test';
import assert from 'node:assert/strict';

import { CATALOG, PRESETS, findTech, searchCatalog, parseStack, splitEntry } from '../src/core/catalog.mjs';

test('every starter stack resolves to real catalog entries', () => {
  for (const preset of PRESETS) {
    for (const entry of preset.stack) {
      const { name, version } = splitEntry(entry);
      const tech = findTech(name);
      assert.ok(tech, `preset ${preset.id}: unknown technology ${name}`);
      assert.ok(version, `preset ${preset.id}: ${name} has no version`);
    }
  }
});

test('splitEntry handles scoped package names', () => {
  assert.deepEqual(splitEntry('@react-three/fiber@9.8.2'), { name: '@react-three/fiber', version: '9.8.2' });
  assert.deepEqual(splitEntry('nginx@1.24.0'), { name: 'nginx', version: '1.24.0' });
  assert.deepEqual(splitEntry('nginx'), { name: 'nginx', version: null });
});

test('parseStack resolves names, versions and aliases', () => {
  const { stack, unknown } = parseStack('postgres@16, wp@6.4.2, r3f@9.8.2, threejs@0.187.0, nope@1.0');
  assert.deepEqual(unknown, ['nope@1.0']);
  assert.deepEqual(
    stack.map((s) => `${s.tech.id}@${s.version}`),
    ['postgresql@16', 'wordpress@6.4.2', 'react-three-fiber@9.8.2', 'three@0.187.0'],
  );
});

test('parseStack drops duplicates', () => {
  const { stack } = parseStack('nginx@1.24, nginx@1.20');
  assert.equal(stack.length, 1);
  assert.equal(stack[0].version, '1.24');
});

test('findTech falls back to prefixes and aliases', () => {
  assert.equal(findTech('Postgres').id, 'postgresql');
  assert.equal(findTech('k8s').id, 'kubernetes');
  assert.equal(findTech('next').id, 'nextjs');
  assert.equal(findTech('nothing-like-this'), null);
});

test('searchCatalog ranks an exact name first and can match a category', () => {
  assert.equal(searchCatalog('nginx')[0].id, 'nginx');
  assert.equal(searchCatalog('django')[0].id, 'django');
  const databases = searchCatalog('database', 20).map((t) => t.id);
  assert.ok(databases.includes('postgresql'), 'category search should reach databases');
});

test('catalog entries are well formed', () => {
  const ids = new Set();
  for (const tech of CATALOG) {
    assert.ok(tech.id && tech.name && tech.category && tech.sample, `incomplete entry ${tech.id}`);
    assert.ok(!ids.has(tech.id), `duplicate id ${tech.id}`);
    ids.add(tech.id);
    assert.ok(tech.osv || tech.nvd, `${tech.id} has no data source`);
  }
});
