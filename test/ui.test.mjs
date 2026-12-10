// UI-level checks: the built site, driven in a real browser. These cover the things unit
// tests cannot see - a click that does not filter, an export that downloads nothing, a
// layout that overflows on a phone.
//
// Runs against dist/, so `npm run build` first. Skips itself when Chrome is not available.

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { readFile, mkdtemp, readdir } from 'node:fs/promises';
import { createReadStream, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { extname, join, dirname, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const DIST = join(ROOT, 'dist');

const MIME = {
  '.html': 'text/html;charset=utf-8',
  '.js': 'text/javascript;charset=utf-8',
  '.css': 'text/css;charset=utf-8',
  '.json': 'application/json;charset=utf-8',
  '.png': 'image/png',
  '.svg': 'image/svg+xml',
};

let server;
let browser;
let page;
let baseUrl;
let downloads;
const consoleErrors = [];

function startServer() {
  server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://localhost');
    let path = normalize(decodeURIComponent(url.pathname)).replace(/^(\.\.[/\\])+/, '');
    if (path === '/' || path.endsWith('/')) path += 'index.html';
    const file = join(DIST, path);
    if (!file.startsWith(DIST) || !existsSync(file)) {
      res.writeHead(404, { 'content-type': 'text/plain' });
      res.end('not found');
      return;
    }
    res.writeHead(200, { 'content-type': MIME[extname(file)] ?? 'application/octet-stream' });
    createReadStream(file).pipe(res);
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve(`http://127.0.0.1:${server.address().port}/`));
  });
}

let puppeteer = null;
try {
  ({ default: puppeteer } = await import('puppeteer'));
  puppeteer.executablePath();
} catch {
  puppeteer = null;
}

const skip = !puppeteer ? 'puppeteer/Chrome not installed' : !existsSync(join(DIST, 'index.html')) ? 'dist/ not built' : false;

before(async () => {
  if (skip) return;
  baseUrl = await startServer();
  downloads = await mkdtemp(join(tmpdir(), 'stackwatch-downloads-'));
  browser = await puppeteer.launch({ args: ['--no-sandbox', '--disable-dev-shm-usage'] });
  page = await browser.newPage();
  await page.setViewport({ width: 1440, height: 900, deviceScaleFactor: 1 });
  page.on('console', (message) => {
    if (message.type() === 'error') consoleErrors.push(message.text());
  });
  page.on('pageerror', (error) => consoleErrors.push(`pageerror: ${error.message}`));
  const client = await page.createCDPSession();
  await client.send('Page.setDownloadBehavior', { behavior: 'allow', downloadPath: downloads });
  await page.goto(baseUrl, { waitUntil: 'networkidle2' });
  await page.waitForSelector('.item', { timeout: 20000 });
});

after(async () => {
  if (browser) await browser.close();
  if (server) await new Promise((resolve) => server.close(resolve));
});

const status = () => page.$eval('.list-status', (el) => el.innerText.replace(/\s+/g, ' ').trim());
const itemCount = () => page.$$eval('.item', (els) => els.length);
const shownTotal = async () => {
  const text = await status();
  const match = text.match(/of (\d+)/);
  return match ? Number(match[1]) : null;
};

/** Type like a person, after the toolbar has settled from the previous view change. */
const typeSearch = async (text) => {
  await new Promise((resolve) => setTimeout(resolve, 250));
  const input = await page.$('.search');
  await input.evaluate((el) => el.scrollIntoView({ block: 'center' }));
  await input.click();
  await input.type(text, { delay: 25 });
  await page.waitForFunction((expected) => document.querySelector('.search')?.value === expected, { timeout: 5000 }, text);
};

const clearSearch = async () => {
  await page.$eval('.search', (el) => {
    const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
    setter.call(el, '');
    el.dispatchEvent(new Event('input', { bubbles: true }));
  });
  await page.waitForFunction(() => document.querySelector('.search')?.value === '', { timeout: 5000 });
};

/** Put the digest back to its default view so each test starts from a known state. */
const resetView = async () => {
  await clearSearch();
  await page.evaluate(() => {
    const activeTech = document.querySelector('.active-tech');
    if (activeTech) activeTech.click();
    const all = [...document.querySelectorAll('.filters .chip')][0];
    if (all && !all.classList.contains('is-active')) all.click();
  });
  await page.select('.sort select', 'risk');
  await page.waitForFunction(() => {
    const active = document.querySelector('.filters .chip.is-active');
    return Boolean(active) && active.textContent.trim().startsWith('All') && !document.querySelector('.active-tech');
  }, { timeout: 5000 });
};

test('the digest view loads with real data and a capped first page', { skip }, async () => {
  const hero = await page.$$eval('.hero-stat b', (els) => els.map((el) => el.textContent.trim()));
  assert.equal(hero.length, 4);
  assert.ok(Number(hero[0]) > 10, `expected advisories in the hero, got ${hero[0]}`);
  assert.equal(await itemCount(), 40, 'the first page shows 40 items');
  assert.match(await status(), /Showing 40 of \d+/);
});

test('search narrows the list and can be cleared', { skip }, async () => {
  await resetView();
  const before = await shownTotal();
  await typeSearch('nginx');
  await page.waitForFunction((n) => {
    const text = document.querySelector('.list-status')?.innerText ?? '';
    const match = text.match(/of (\d+)/);
    return match && Number(match[1]) < n;
  }, { timeout: 5000 }, before);

  const after = await shownTotal();
  assert.ok(after < before, `search should narrow ${before} to fewer, got ${after}`);
  const tags = await page.$$eval('.item .tag.tech', (els) => els.map((el) => el.textContent.trim()));
  assert.ok(tags.length > 0);
  assert.ok(tags.every((tag) => /nginx/i.test(tag)), `every result should be nginx, saw ${[...new Set(tags)].join(', ')}`);

  await clearSearch();
  await page.waitForFunction((n) => {
    const text = document.querySelector('.list-status')?.innerText ?? '';
    const match = text.match(/of (\d+)/);
    return match && Number(match[1]) === n;
  }, { timeout: 5000 }, before);
});

test('a technology in the coverage strip drills the list down to it', { skip }, async () => {
  await resetView();
  const before = await shownTotal();
  // Pick the technology with the most advisories: its row is the busiest bar.
  const picked = await page.evaluate(() => {
    const rows = [...document.querySelectorAll('.coverage li')].filter((li) => !li.querySelector('.cov-btn')?.disabled);
    let best = null;
    for (const row of rows) {
      const count = Number(row.querySelector('.count')?.textContent ?? 0);
      if (!best || count > best.count) best = { name: row.querySelector('.cov-name').textContent.trim(), count };
    }
    if (best) [...document.querySelectorAll('.coverage .cov-name')].find((el) => el.textContent.trim() === best.name)?.closest('button')?.click();
    return best;
  });
  assert.ok(picked && picked.count > 0, 'expected at least one technology with advisories');

  await page.waitForSelector('.active-tech', { timeout: 5000 });
  const chip = await page.$eval('.active-tech', (el) => el.textContent.replace(/\s+/g, ' ').trim());
  assert.match(chip, new RegExp(`Only ${picked.name}`, 'i'));
  assert.equal(await shownTotal(), picked.count, 'the drill-down shows exactly that technology count');
  const tags = await page.$$eval('.item .tag.tech', (els) => els.map((el) => el.textContent.trim()));
  assert.ok(tags.every((tag) => tag.toLowerCase().includes(picked.name.toLowerCase())));

  await page.click('.active-tech');
  await page.waitForFunction(() => !document.querySelector('.active-tech'), { timeout: 5000 });
  assert.equal(await shownTotal(), before);
});

test('the "affects my version" filter keeps only flagged items', { skip }, async () => {
  await resetView();
  const buttons = await page.$$('.filters .chip');
  const mine = buttons[buttons.length - 1];
  await mine.click();
  await page.waitForFunction(() => {
    const active = document.querySelector('.filters .chip.is-active');
    return active && /Affects my version/.test(active.textContent);
  }, { timeout: 5000 });
  const tags = await page.$$eval('.item .item-meta', (els) => els.map((el) => el.innerText));
  assert.ok(tags.length > 0, 'the filter should still show something');
  assert.ok(tags.every((text) => /affects your version/.test(text)), 'every row must be flagged as affecting the declared version');
  await page.click('.filters .chip'); // back to All
  await page.waitForFunction(() => {
    const active = document.querySelector('.filters .chip.is-active');
    return active && active.textContent.trim().startsWith('All');
  }, { timeout: 5000 });
});

test('sorting by newest puts the most recent advisory first', { skip }, async () => {
  await resetView();
  await page.select('.sort select', 'newest');
  await page.waitForFunction(() => document.querySelector('.sort select').value === 'newest');
  const dates = await page.$$eval('.item .date', (els) =>
    els.map((el) => el.textContent.split('·')[0].trim()),
  );
  const first = new Date(dates[0]).getTime();
  const last = new Date(dates[dates.length - 1]).getTime();
  assert.ok(first >= last, `newest first: ${dates[0]} should not be older than ${dates[dates.length - 1]}`);
  await page.select('.sort select', 'risk');
});

test('the detail drawer opens on a click and closes on Escape', { skip }, async () => {
  await resetView();
  await page.click('.item');
  await page.waitForSelector('.drawer-panel', { timeout: 5000 });
  const heading = await page.$eval('.drawer-panel', (el) => el.innerText);
  assert.match(heading, /CVE-\d{4}-\d+|GHSA-/);
  assert.match(heading, /Source|Reference/i);
  await page.keyboard.press('Escape');
  await page.waitForFunction(() => !document.querySelector('.drawer-panel'), { timeout: 5000 });
});

const waitForDownload = async (before) => {
  for (let i = 0; i < 60; i += 1) {
    const files = (await readdir(downloads)).filter((f) => !f.endsWith('.crdownload') && !before.includes(f));
    if (files.length) return files[0];
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error('no download appeared');
};

test('each export downloads a real file with the right content', { skip }, async () => {
  await resetView();
  for (const [button, extension, check] of [
    ['Report .md', 'md', (body) => /^# Stack vulnerability digest/.test(body) && /## Coverage by technology/.test(body)],
    ['CSV', 'csv', (body) => /^key,cve,severity/.test(body) && body.trim().split('\n').length > 5],
    ['JSON', 'json', (body) => JSON.parse(body).tool === 'StackWatch'],
  ]) {
    const existing = await readdir(downloads);
    const label = await page.evaluate((text) => {
      const button = [...document.querySelectorAll('.export .btn')].find((el) => el.textContent.trim() === text);
      button.click();
      return button.textContent.trim();
    }, button);
    assert.equal(label, button);
    const file = await waitForDownload(existing);
    assert.ok(file.endsWith(`.${extension}`), `${button} should download a .${extension}, got ${file}`);
    const body = await readFile(join(downloads, file), 'utf8');
    assert.ok(check(body), `${button} content did not look right`);
  }
});

test('a pasted package.json becomes the declared stack', { skip }, async () => {
  await resetView();
  await page.evaluate(() => {
    const toggle = [...document.querySelectorAll('.import .link-btn')][0];
    toggle.click();
  });
  await page.waitForSelector('.import-text', { timeout: 5000 });
  const manifest = JSON.stringify({
    name: 'acme',
    dependencies: { react: '19.3.1', vite: '^8.4.2', lodash: '^4.17.21' },
  });
  await page.evaluate((text) => {
    const box = document.querySelector('.import-text');
    const setter = Object.getOwnPropertyDescriptor(window.HTMLTextAreaElement.prototype, 'value').set;
    setter.call(box, text);
    box.dispatchEvent(new Event('input', { bubbles: true }));
  }, manifest);
  await page.waitForFunction(() => document.querySelector('.import-text')?.value.includes('react'));
  await page.evaluate(() => {
    [...document.querySelectorAll('.import-body .btn')].find((el) => /Use this stack/.test(el.textContent)).click();
  });
  await page.waitForSelector('.import-note', { timeout: 5000 });
  const note = await page.$eval('.import-note', (el) => el.textContent);
  assert.match(note, /Imported 3 technologies/);
  await page.waitForFunction(() => document.querySelectorAll('.stack-chip').length === 3, { timeout: 5000 });
  const chips = await page.$$eval('.stack-chip .name', (els) => els.map((el) => el.textContent.trim()));
  assert.deepEqual(chips.map((c) => c.toLowerCase()).sort(), ['react', 'vite', 'lodash'].sort());
  const versions = await page.$$eval('.stack-chip input', (els) => els.map((el) => el.value));
  assert.ok(versions.includes('19.3.1') && versions.includes('8.4.2'), `versions should come from the file, got ${versions}`);
});

test('the page has no horizontal overflow at 390px and the controls still work', { skip }, async () => {
  await resetView();
  await page.setViewport({ width: 390, height: 844, deviceScaleFactor: 2 });
  await new Promise((resolve) => setTimeout(resolve, 400));
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  assert.ok(overflow <= 1, `horizontal overflow of ${overflow}px at 390px wide`);
  await typeSearch('CVE');
  await page.waitForFunction(() => {
    const text = document.querySelector('.list-status')?.innerText ?? '';
    return /Showing/.test(text);
  });
  await page.$eval('.search', (el) => {
    el.value = '';
    el.dispatchEvent(new Event('input', { bubbles: true }));
  });
});

test('the browser console stayed clean through the whole run', { skip }, () => {
  const meaningful = consoleErrors.filter((text) => !/favicon|ResizeObserver loop/i.test(text));
  assert.deepEqual(meaningful, []);
});
