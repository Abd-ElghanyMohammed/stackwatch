// Shared HTTP helper. Works in Node 20+ and in the browser (fetch is global in both).

const DEFAULT_HEADERS = { accept: 'application/json' };
const IS_BROWSER = typeof window !== 'undefined';

export class HttpError extends Error {
  constructor(message, { status, url } = {}) {
    super(message);
    this.name = 'HttpError';
    this.status = status;
    this.url = url;
  }
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Fetch JSON with a timeout and a small retry budget for 429/5xx responses.
 * Never throws on the caller's behalf: callers decide whether a source is optional.
 */
export async function fetchJson(url, options = {}) {
  const { method = 'GET', body, headers = {}, timeoutMs = 25000, retries = 2, retryDelayMs = 1500 } = options;
  let lastError;

  for (let attempt = 0; attempt <= retries; attempt += 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetch(url, {
        method,
        body,
        signal: controller.signal,
        headers: {
          ...DEFAULT_HEADERS,
          ...(body ? { 'content-type': 'application/json' } : {}),
          ...headers,
        },
      });
      if (!res.ok) {
        const retryable = res.status === 429 || res.status >= 500;
        const text = await res.text().catch(() => '');
        const error = new HttpError(`HTTP ${res.status} for ${url}${text ? `: ${text.slice(0, 200)}` : ''}`, {
          status: res.status,
          url,
        });
        if (retryable && attempt < retries) {
          lastError = error;
          await sleep(retryDelayMs * (attempt + 1) * 2);
          continue;
        }
        throw error;
      }
      return await res.json();
    } catch (error) {
      lastError = error;
      const aborted = error?.name === 'AbortError';
      if (attempt < retries && (aborted || !(error instanceof HttpError) || error.status === 429 || error.status >= 500)) {
        await sleep(retryDelayMs * (attempt + 1));
        continue;
      }
      throw error;
    } finally {
      clearTimeout(timer);
    }
  }
  throw lastError;
}

/** Sequential throttle helper: keeps us inside the rate limits of free public APIs. */
export function createLimiter({ minIntervalMs = 0, concurrency = 1 } = {}) {
  let chain = Promise.resolve();
  let active = 0;
  let lastStart = 0;
  const queue = [];

  const runNext = () => {
    if (active >= concurrency || queue.length === 0) return;
    const { task, resolve, reject } = queue.shift();
    active += 1;
    const wait = Math.max(0, lastStart + minIntervalMs - Date.now());
    lastStart = Date.now() + wait;
    setTimeout(() => {
      task()
        .then(resolve, reject)
        .finally(() => {
          active -= 1;
          runNext();
        });
    }, wait);
  };

  return (task) =>
    new Promise((resolve, reject) => {
      queue.push({ task, resolve, reject });
      runNext();
    });
}

export { IS_BROWSER };
