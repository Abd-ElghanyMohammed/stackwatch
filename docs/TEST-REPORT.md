# StackWatch v5 - test and security report

Date: 10 December 2026. Build: commit `3baed9d` plus the link-sanitising follow-up.
Live: https://abd-elghanymohammed.github.io/stackwatch/

## What was added tonight

1. **Import a stack from a manifest.** Paste or drop `package.json`, `requirements.txt`,
   `composer.json` or `Gemfile.lock`. Package names are resolved against the catalog and a
   range imports the lowest version it allows, so the version check stays honest. Unknown
   packages, local `file:` dependencies and platform requirements are listed rather than
   dropped silently. `pom.xml` is refused with a clear message.
2. **Report export.** Markdown report (with a coverage section), CSV (one row per advisory,
   properly quoted), JSON (the digest plus export metadata), and a print/PDF layout that
   puts the stack, the counts and the active filter at the top of the printed page.
3. **Search, drill-down and paging.** Free-text search across CVE ids, aliases, technology
   names and titles; click a technology in the coverage strip to see only its advisories;
   the existing "affects my version" filter now shows its count; the list pages 40 at a
   time with "Show more" instead of a hard cap.

Supporting changes: a source-failure notice in the toolbar (a feed outage is shown, not
hidden), `web/lib/digest-view.js` (view logic lifted out of the component so it can be
tested), `docs/API.md`, `docs/BACKEND-STANDARD.md`, and a hardened `server.mjs`.

## Test results

`npm test` - **122 checks, 122 pass, 0 fail.**

| Area | File | Checks | Result |
| --- | --- | --- | --- |
| Version comparison, OSV ranges, GHSA range strings | `test/version.test.mjs` | 5 | pass |
| CVSS v3 scoring and severity bands | `test/cvss.test.mjs` | 6 | pass |
| NVD relevance gate (subject, CPE, vendor, plugin, lookalike) | `test/nvd-relevance.test.mjs` | 7 | pass |
| Catalog, presets, aliases, scoped package names | `test/catalog.test.mjs` | 7 | pass |
| Digest build: merge, dedupe, version verdicts, ranking, weekly, Markdown | `test/digest.test.mjs` | 12 | pass |
| Every shipped digest file (5 presets) against its own stats and rollup | `test/data.test.mjs` | 25 | pass |
| View logic: filters, sort, search, drill-down | `test/digest-view.test.mjs` | 10 | pass |
| Formatting, Markdown-in-advisory rendering, link sanitising | `test/format.test.mjs` | 9 | pass |
| GHSA normalisation, KEV indexing, HTTP retry/limiter | `test/sources.test.mjs` | 8 | pass |
| Manifest importers (5 formats plus failure cases) | `test/import-stack.test.mjs` | 12 | pass |
| Report builders (Markdown, CSV, JSON) | `test/report.test.mjs` | 8 | pass |
| HTTP server: 200/304/404/405, HEAD, pagination, headers, traversal | `test/server.test.mjs` | 6 | pass |
| Built UI in headless Chrome: search, drill-down, filter, sort, drawer, 3 exports, import, 390px | `test/ui.test.mjs` | 10 | pass |

The UI pass runs the real built site, not a mock: it types in the search box, clicks a
coverage row, reads the filter counts, opens and closes the detail drawer, downloads all
three export formats and checks their contents, pastes a `package.json` and checks the
resulting chips and versions, then re-checks the page at 390px for overflow.

## Bugs the tests found and that are fixed

1. **A browser without WebGL got a blank page.** The 3D hero threw during render and took
   the whole React tree with it. Now a `SceneBoundary` plus a WebGL capability check
   renders a static mark instead, and the rest of the tool works. This was the most serious
   finding: any client on a GPU-blocked or older machine saw nothing.
2. **Merged CVEs kept the GHSA id as their key**, so the same advisory could appear under
   two identifiers. One canonical key now (the CVE when there is one).
3. **GHSA references could contain a null URL**, which rendered an empty link.
4. **Advisory text was escaped but Markdown links were not rendered**, and bare URLs were
   dead text. Both render now, http(s) only.
5. **`javascript:` and `data:` URLs could reach an `href`** through feed references. A
   `safeHref()` gate now refuses anything that is not http(s); covered by a test.
6. **The dev server served the repository root**, so `/package.json` and `.git` were
   reachable. It now serves `dist/` when it exists, refuses dotfile segments, and adds
   ETag revalidation, HEAD support, 405s and security headers.
7. **A focused field could land under the sticky header on mobile.** Fixed with
   `scroll-padding-top`.

## Security pass

- `npm audit` (production and full): **0 vulnerabilities**.
- No credentials, tokens or private keys in the working tree or anywhere in git history.
- Feed content is treated as untrusted: HTML escaped, only http(s) links rendered, CVSS
  vectors parsed defensively, and a failed feed shows as `digest.errors` instead of a
  silent gap.
- No user data is stored: no accounts, no cookies, no localStorage, no server state. The
  stack lives in the URL hash, which the user controls.
- Path traversal, wrong methods and dotfiles are refused by the reference server.
- **Not done:** a Content-Security-Policy header. GitHub Pages does not let us set response
  headers, and a meta-tag CSP would have to allow the inline styles the 3D scene uses. Worth
  doing if the site moves to a host with header control.

## Open items

- **BLOCKED: the weekly refresh is not running.** `.github/workflows/weekly-digest.yml` is
  committed but cannot be pushed by the current token (GitHub refuses a token without
  `workflow` scope). Until it is added through the web UI or a token with that scope, the
  data only changes when a build is run by hand. Everything else is unaffected.
- **BLOCKED: i18n.** Every string is English and inline. The house standard asks for i18n;
  this is a deliberate next step, not a quick edit.
- **Known limitation, not a failure:** for technologies matched through NVD keyword search
  (nginx, Node.js, PostgreSQL, Docker), the fetch window is the selected look-back, so an
  old CVE that still affects the declared version is not retrieved. Package technologies
  (React, Django, Laravel, ...) do keep old advisories that hit the declared version,
  because OSV returns full ranges. Fixing this means fetching a year of NVD data per
  technology, which multiplies build time; it is a decision for the next build.
- **House rule exception:** `web/App.jsx` is 990 lines against the 500-line limit. Splitting
  the views out of it is the next cleanup; every other file is under 400.
- **Not applicable yet:** PostgreSQL, Redis, RBAC, RS256 access/refresh tokens, database
  schema. There is no backend to apply them to; `docs/BACKEND-STANDARD.md` records the
  standard and where each rule stands.

## Portfolio line

StackWatch: declare the stack you run and get a ranked, explained digest of the CVEs that
actually affect it, pulled live from NVD, OSV, GitHub advisories and CISA KEV, with stack
import from your own manifest files and one-click Markdown, CSV, JSON or PDF reports.
