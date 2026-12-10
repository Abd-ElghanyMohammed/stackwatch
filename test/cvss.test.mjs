import { test } from 'node:test';
import assert from 'node:assert/strict';

import { scoreFromVector, severityFromScore, normalizeSeverityWord } from '../src/core/cvss.mjs';

test('scores a full-impact network vector at 10.0 (Log4Shell shape)', () => {
  const scored = scoreFromVector('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H');
  assert.equal(scored.score, 10);
  assert.equal(scored.severity, 'critical');
});

test('scores a common high-severity vector', () => {
  // AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N is the classic 7.5
  const scored = scoreFromVector('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N');
  assert.equal(scored.score, 7.5);
  assert.equal(scored.severity, 'high');
});

test('scores a local low-privilege vector as medium', () => {
  const scored = scoreFromVector('CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:N');
  assert.ok(scored.score > 0 && scored.score < 4, `expected low range, got ${scored.score}`);
  assert.equal(scored.severity, 'low');
});

test('rejects vectors it cannot score', () => {
  assert.equal(scoreFromVector('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'), null);
  assert.equal(scoreFromVector('garbage'), null);
  assert.equal(scoreFromVector(null), null);
});

test('maps scores to severity bands at the boundaries', () => {
  assert.equal(severityFromScore(9), 'critical');
  assert.equal(severityFromScore(8.9), 'high');
  assert.equal(severityFromScore(7), 'high');
  assert.equal(severityFromScore(6.9), 'medium');
  assert.equal(severityFromScore(4), 'medium');
  assert.equal(severityFromScore(3.9), 'low');
  assert.equal(severityFromScore(0), 'none');
  assert.equal(severityFromScore(null), 'unknown');
});

test('normalises the words different feeds use', () => {
  assert.equal(normalizeSeverityWord('MODERATE'), 'medium');
  assert.equal(normalizeSeverityWord('Important'), 'high');
  assert.equal(normalizeSeverityWord('minor'), 'low');
  assert.equal(normalizeSeverityWord(undefined), 'unknown');
});
