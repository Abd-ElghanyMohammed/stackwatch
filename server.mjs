#!/usr/bin/env node
// Local dev server: serves the static app, and paginates the digest JSON on request.
//   node server.mjs            -> http://localhost:4173
//   node server.mjs --port 8080
//
// The public deployment is static (GitHub Pages): the scheduled workflow runs
// bin/build-digest.mjs and commits the JSON, so no server is needed in production.
//
// This is the reference for the house backend standard: correct status codes, HEAD
// support, ETag revalidation, security headers, and pagination on list responses.

import { createServer } from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { extname, join, normalize, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const repoRoot = resolve(fileURLToPath(new URL('.', import.meta.url)));
// Serve the built app when it exists, so source files, dotfiles and .git are never public.
const root = existsSync(join(repoRoot, 'dist')) ? join(repoRoot, 'dist') : repoRoot;
const port = Number(process.argv.find((a) => a.startsWith('--port='))?.split('=')[1] ?? 4173);

const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.md': 'text/markdown; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

const SECURITY_HEADERS = {
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'strict-origin-when-cross-origin',
  'x-frame-options': 'DENY',
};

const etagFor = (body) => `"${createHash('sha1').update(body).digest('base64url')}"`;

const positiveInt = (value, fallback) => {
  const n = Number(value);
  return Number.isInteger(n) && n >= 0 ? n : fallback;
};

/**
 * A digest file asked for with ?limit / ?offset answers with one page of items.
 * Without those parameters the file is returned untouched, so the app keeps working.
 */
export function paginateDigest(digest, params) {
  if (!params.has('limit') && !params.has('offset')) return digest;
  const limit = Math.min(Math.max(positiveInt(params.get('limit'), 40), 1), 500);
  const offset = positiveInt(params.get('offset'), 0);
  const items = Array.isArray(digest.items) ? digest.items : [];
  return { ...digest, items: items.slice(offset, offset + limit), total: items.length, limit, offset };
}

function send(res, status, body, headers = {}, method = 'GET') {
  res.writeHead(status, { 'content-length': Buffer.byteLength(body), ...headers });
  res.end(method === 'HEAD' ? undefined : body);
}

const server = createServer(async (req, res) => {
  const method = req.method ?? 'GET';
  try {
    if (method !== 'GET' && method !== 'HEAD') {
      send(res, 405, 'Method not allowed', { 'content-type': 'text/plain', allow: 'GET, HEAD', ...SECURITY_HEADERS }, method);
      return;
    }

    const url = new URL(req.url, 'http://localhost');
    const requested = decodeURIComponent(url.pathname);
    // Refuse dotfile segments outright: .git, .env and friends are never web content.
    if (requested.split('/').some((segment) => segment.startsWith('.') && segment !== '.' && segment !== '..')) {
      send(res, 404, 'Not found', { 'content-type': 'text/plain', ...SECURITY_HEADERS }, method);
      return;
    }
    let filePath = normalize(join(root, requested));
    if (!filePath.startsWith(root + '/') && filePath !== root) {
      send(res, 403, 'Forbidden', { 'content-type': 'text/plain', ...SECURITY_HEADERS }, method);
      return;
    }

    let info = await stat(filePath).catch(() => null);
    if (info?.isDirectory()) {
      filePath = join(filePath, 'index.html');
      info = await stat(filePath).catch(() => null);
    }
    if (!info?.isFile()) {
      send(res, 404, 'Not found', { 'content-type': 'text/plain', ...SECURITY_HEADERS }, method);
      return;
    }

    let body = await readFile(filePath);
    const type = TYPES[extname(filePath)] ?? 'application/octet-stream';
    if (extname(filePath) === '.json' && url.searchParams.has('limit')) {
      try {
        body = Buffer.from(JSON.stringify(paginateDigest(JSON.parse(body.toString('utf8')), url.searchParams)));
      } catch {
        /* Not a digest we can paginate: serve the file as it is. */
      }
    }

    const etag = etagFor(body);
    if (req.headers['if-none-match'] === etag) {
      send(res, 304, '', { etag, ...SECURITY_HEADERS }, method);
      return;
    }

    send(
      res,
      200,
      body,
      {
        'content-type': type,
        etag,
        'cache-control': type.startsWith('text/html') ? 'no-store' : 'public, max-age=60',
        ...SECURITY_HEADERS,
      },
      method,
    );
  } catch (error) {
    send(res, 500, `Server error: ${error.message}`, { 'content-type': 'text/plain', ...SECURITY_HEADERS }, method);
  }
});

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  server.listen(port, () => {
    console.log(`StackWatch running at http://localhost:${port}`);
  });
}

export { server };
