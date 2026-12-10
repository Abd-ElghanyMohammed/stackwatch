import { test } from 'node:test';
import assert from 'node:assert/strict';

import { compareVersions, inOsvRange, satisfiesRangeString, highestVersion, parseVersion } from '../src/core/version.mjs';

test('parseVersion reads numeric and prerelease parts', () => {
  assert.deepEqual(parseVersion('v1.24.0'), { nums: [1, 24, 0], prerelease: null });
  assert.deepEqual(parseVersion('3.1.5-rc1'), { nums: [3, 1, 5], prerelease: 'rc1' });
  assert.equal(parseVersion('latest'), null);
  assert.equal(parseVersion(null), null);
});

test('compareVersions compares numerically, not as strings', () => {
  assert.equal(compareVersions('1.2.3', '1.2.10'), -1);
  assert.equal(compareVersions('1.10.0', '1.9.9'), 1);
  assert.equal(compareVersions('2.0', '2.0.0'), 0);
  assert.equal(compareVersions('1.2.3', '1.2.3-rc1'), 1, 'a release outranks its prerelease');
  assert.equal(compareVersions('nonsense', '1.0.0'), null);
});

test('inOsvRange follows introduced / fixed / last_affected events', () => {
  const events = [{ introduced: '0' }, { fixed: '1.6.0' }];
  assert.equal(inOsvRange('1.5.9', events), true);
  assert.equal(inOsvRange('1.6.0', events), false, 'fixed version is not vulnerable');
  assert.equal(inOsvRange('0.1.0', events), true);

  const ranged = [{ introduced: '2.0.0' }, { fixed: '2.4.1' }];
  assert.equal(inOsvRange('1.9.9', ranged), false);
  assert.equal(inOsvRange('2.4.0', ranged), true);

  const lastAffected = [{ introduced: '3.0.0' }, { last_affected: '3.2.0' }];
  assert.equal(inOsvRange('3.2.0', lastAffected), true);
  assert.equal(inOsvRange('3.2.1', lastAffected), false);

  assert.equal(inOsvRange('not-a-version', events), null);
});

test('satisfiesRangeString handles GitHub advisory ranges', () => {
  assert.equal(satisfiesRangeString('4.18.2', '< 4.22.0'), true);
  assert.equal(satisfiesRangeString('4.22.0', '< 4.22.0'), false);
  assert.equal(satisfiesRangeString('2.4.49', '>= 2.4.0, < 2.4.50'), true);
  assert.equal(satisfiesRangeString('2.4.50', '>= 2.4.0, < 2.4.50'), false);
  assert.equal(satisfiesRangeString('1.2.9', '^1.2.3'), true);
  assert.equal(satisfiesRangeString('2.0.0', '^1.2.3'), false);
  assert.equal(satisfiesRangeString('1.2.9', '~1.2.3'), true);
  assert.equal(satisfiesRangeString('1.3.0', '~1.2.3'), false);
  assert.equal(satisfiesRangeString('1.0.0', 'not a range'), null);
});

test('highestVersion picks the newest parseable version', () => {
  assert.equal(highestVersion(['1.2.0', '1.10.0', '1.9.9']), '1.10.0');
  assert.equal(highestVersion([]), undefined);
});
