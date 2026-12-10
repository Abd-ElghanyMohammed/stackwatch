// The reference server: status codes, HEAD, ETag revalidation, pagination, headers.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const { server } = await import(join(ROOT, 'server.mjs'));

let base;
before(async () => {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(async () => {
  await new Promise((resolve) => server.close(resolve));
});

test('serves the app shell and the digest data', async () => {
  const page = await fetch(`${base}/`);
  assert.equal(page.status, 200);
  assert.match(page.headers.get('content-type'), /text\/html/);
  assert.match(await page.text(), /<div id="root"|StackWatch/);

  const digest = await fetch(`${base}/data/digest-own-stack.json`);
  assert.equal(digest.status, 200);
  assert.match(digest.headers.get('content-type'), /application\/json/);
  const body = await digest.json();
  assert.ok(Array.isArray(body.items) && body.items.length > 0);
});

test('answers 404 for a missing file and 405 for the wrong method', async () => {
  const missing = await fetch(`${base}/nope.json`);
  assert.equal(missing.status, 404);

  const wrongMethod = await fetch(`${base}/data/digest-own-stack.json`, { method: 'POST' });
  assert.equal(wrongMethod.status, 405);
  assert.equal(wrongMethod.headers.get('allow'), 'GET, HEAD');
});

test('supports HEAD without a body', async () => {
  const head = await fetch(`${base}/data/digest-own-stack.json`, { method: 'HEAD' });
  assert.equal(head.status, 200);
  assert.ok(Number(head.headers.get('content-length')) > 1000);
  assert.equal(await head.text(), '');
});

test('revalidates with an ETag instead of resending the file', async () => {
  const first = await fetch(`${base}/data/kev.json`);
  const etag = first.headers.get('etag');
  assert.ok(etag, 'the response should carry an ETag');
  const second = await fetch(`${base}/data/kev.json`, { headers: { 'if-none-match': etag } });
  assert.equal(second.status, 304);
});

test('paginates a digest when limit and offset are asked for', async () => {
  const full = await (await fetch(`${base}/data/digest-own-stack.json`)).json();
  const page = await (await fetch(`${base}/data/digest-own-stack.json?limit=5&offset=2`)).json();
  assert.equal(page.items.length, 5);
  assert.equal(page.total, full.items.length);
  assert.equal(page.limit, 5);
  assert.equal(page.offset, 2);
  assert.equal(page.items[0].key, full.items[2].key, 'the page starts where the offset says');
  assert.deepEqual(page.stack, full.stack, 'the rest of the digest still travels with the page');

  const clamped = await (await fetch(`${base}/data/digest-own-stack.json?limit=99999`)).json();
  assert.equal(clamped.limit, 500, 'limit is clamped to a sane maximum');

  const untouched = await (await fetch(`${base}/data/digest-own-stack.json`)).json();
  assert.equal(untouched.limit, undefined, 'no parameters means no pagination envelope');
});

test('sends security headers and refuses path traversal', async () => {
  const res = await fetch(`${base}/data/kev.json`);
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(res.headers.get('x-frame-options'), 'DENY');
  assert.match(res.headers.get('referrer-policy') ?? '', /strict-origin/);

  const traversal = await fetch(`${base}/../package.json`);
  assert.ok([403, 404].includes(traversal.status), `traversal should not leak files, got ${traversal.status}`);
});
