# StackWatch

Stack-aware vulnerability digest. You declare the technologies you actually run, and StackWatch returns the CVEs and advisories that concern them, ranked by severity, real-world exploitation and recency, with the affected versions, the fix and a source link for each one.

Built for the everyday case: a small team runs nginx, WordPress, Django, React, PostgreSQL and Ubuntu, and has no time to read every feed. StackWatch reads them, throws away everything that does not touch that stack, and shows a digest you can read in two minutes.

## What it does

- **Declare a stack** in the web UI, with optional versions (the picker covers 60+ common servers, runtimes, frameworks, CMSs, databases and operating systems).
- **Fetch from public feeds**: NVD/CVE, GitHub Security Advisories, OSV.dev, and the CISA Known Exploited Vulnerabilities catalog.
- **Filter to the declared stack.** Package technologies are matched by exact package name and ecosystem. Infrastructure technologies are matched by the CVE's CPE configuration where NVD publishes one, otherwise by the advisory naming the product as its subject. Off-topic CVEs that merely mention a keyword are dropped, and every item shows which rule matched it.
- **Rank** by severity, CISA KEV status, whether your declared version falls in the affected range, CVSS score and recency. Duplicates across feeds are merged by CVE/GHSA ID.
- **Explain** each item: what happened, affected versions, whether your version is affected, the fixed version, the sources.
- **Run on a schedule.** A GitHub Actions workflow rebuilds the digest every Monday and commits the JSON, so the site always shows a current weekly digest with no server to pay for.

## Layout

```
index.html            single-page UI (no framework, no build step)
assets/app.js         UI: stack picker, digest, weekly view, detail drawer
assets/styles.css     theme
src/core/catalog.mjs  technology catalog: how to ask each feed about each tech
src/core/digest.mjs   engine: fetch -> filter -> merge -> version check -> rank
src/core/sources/     nvd.mjs, ghsa.mjs, osv.mjs, kev.mjs
src/core/cvss.mjs     CVSS v3.1 base score from a vector (feeds often publish only the vector)
src/core/version.mjs  version comparison and OSV / GHSA range checks
bin/build-digest.mjs  scheduled build: writes data/digest-*.json and data/kev.json
server.mjs            local dev server
data/                 generated digests (committed, refreshed weekly)
```

The engine is plain ES modules with no dependencies, so the same code runs in Node (scheduled build, CLI) and in the browser (the Refresh button re-scans live).

## Run it locally

```bash
node bin/build-digest.mjs                      # build the four starter digests
node bin/build-digest.mjs --stack "nginx@1.24.0,django@4.2.10,react@18.2.0" --days 180
node server.mjs                                # http://localhost:4173
```

Environment variables:

- `NVD_API_KEY` - optional. Raises the NVD limit from 5 to 50 requests per 30 seconds; the build spaces requests to respect whichever limit applies.
- `GITHUB_TOKEN` - optional. Enables the GitHub advisories source (`--ghsa`) at 5000 requests/hour instead of 60.

## Deploy

The site is static. Push the repo to GitHub, enable Pages on the default branch, and let `.github/workflows/weekly-digest.yml` refresh `data/` every Monday. No server, no database, no card.

## Known limits

- NVD publishes machine-readable ranges for only part of its catalog. When it does not, StackWatch reads the range out of the advisory text ("before 1.25.3") and labels that item as advisory-text derived. It says "check manually" when it cannot decide.
- The free NVD tier is slow (5 requests per 30 seconds) and the build caps results per technology; a very wide stack takes a few minutes to scan.
- WordPress and similar CMS CVEs are mostly plugin CVEs. StackWatch deliberately drops advisories whose subject is a plugin rather than the core product, so plugin coverage needs its own source.
- Severity comes from CVSS v3.1/v4 where the feed provides it. Advisories without a score show as "unscored" rather than being guessed.

## License

MIT
