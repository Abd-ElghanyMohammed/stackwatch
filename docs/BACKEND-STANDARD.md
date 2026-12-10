# Backend house standard

The rules below apply to any backend built for this project or the next one. StackWatch is
a static tool today, so this file records the standard and marks honestly where each rule
applies, is already met, or waits for a backend to exist.

## The standard

- Clean code, **max 500 lines per file**.
- Rate limiting per IP and per user.
- SQL injection protection (parameterised queries only, no string-built SQL).
- Database design delivered as an ERD or schema.
- Redis for caching.
- Database security (least-privilege roles, no shared superuser, encrypted at rest).
- RBAC.
- APIs, with controllers and middlewares kept separate.
- API documentation: Swagger / OpenAPI or a Postman collection.
- Cron jobs for scheduled work.
- Access token RS256, 2h lifetime, refreshed through the refresh token.
- Refresh token RS256, 7 or 30 days, then the user signs in again.
- Pagination on every list endpoint.
- i18n for user-facing strings.
- Error handling with correct HTTP status codes.
- PostgreSQL.

## Where StackWatch stands

| Rule | Status |
| --- | --- |
| Max 500 lines per file | Enforced in the engine: the largest file is `src/core/digest.mjs` at 387 lines. `web/App.jsx` is 990 lines and is the one known exception: splitting the views out of it is the next cleanup, not done tonight. |
| Rate limiting per IP / user | Met in the client of the feeds: `src/core/http.mjs` spaces NVD requests (6.5s without a key) and retries with backoff. There is no server to limit. |
| SQL injection protection | Not applicable yet: no SQL is executed. The digest is JSON on disk. |
| ERD / schema | Not applicable yet: no database. The digest shape is the schema (`data/digest-*.json`), and `test/data.test.mjs` checks every field the UI reads. |
| Redis caching | Not applicable yet. The equivalent today is the build cache in `bin/build-digest.mjs` (one feed request per technology per run) and the prebuilt JSON. |
| Database security | Not applicable yet. |
| RBAC | Not applicable yet: there are no accounts. |
| APIs, controllers, middlewares | The only server is `server.mjs`, a static file server. When an API is added it follows the controller/middleware split. |
| API documentation | `docs/API.md` documents the static data endpoints the UI consumes. |
| Cron jobs | `.github/workflows/weekly-digest.yml` rebuilds every digest weekly. It is committed but cannot be pushed by a token without `workflow` scope. |
| RS256 access + refresh tokens | Not applicable yet: no auth. |
| Pagination | The digest list pages 40 items at a time in the UI, and the export endpoints take `limit`/`offset` when served by `server.mjs`. |
| i18n | Not done: every string is English and inline. A real i18n pass is a deliberate next step, not a quick edit. |
| Error handling, status codes | Met in `server.mjs` (200/304/404/405/500) and in the feed client (typed `HttpError`, retries, surfaced as `digest.errors` in the UI). |
| PostgreSQL | Not applicable yet. |

## What this means for the next build

Anything with accounts, writes or money starts with: PostgreSQL schema + ERD first, then
controllers and middlewares, then RS256 access/refresh tokens, RBAC, per-IP and per-user
rate limits, Redis for read caching, Swagger generated from the route definitions, and
i18n keys from the first string. StackWatch's engine (`src/core/`) is already shaped for
that: the digest builder is a pure function over a declared stack, so it can be lifted
behind an API without changes.
