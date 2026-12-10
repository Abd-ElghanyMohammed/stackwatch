# Deploying StackWatch

Static site, no server, no card, no database.

1. Create the repo (private first is fine; GitHub Pages on a private repo needs a paid plan,
   so flip it public when the site should be reachable).
2. Push this folder as the repo root.
3. Settings -> Pages -> Source: "GitHub Actions" (or "Deploy from a branch: main, / (root)"
   after the first `npm run build` has committed `dist/`).
4. The workflow in `.github/workflows/weekly-digest.yml` refreshes `data/` every Monday
   05:00 UTC and commits it. Optional secrets: `NVD_API_KEY` (50 req/30s instead of 5),
   the built-in `GITHUB_TOKEN` covers the GitHub advisories source.
5. Build for Pages: `npm ci && npm run build` writes `dist/` with relative asset paths,
   so it works from a project subpath (`/stackwatch/`).

## What must be rebuilt before a public launch

```
node bin/build-digest.mjs            # all starter digests, ~5 min on the free NVD tier
npm run build                        # bundles + copies data/ into dist/
```

The digest JSON in `data/` is generated data: it is committed so the static site can serve it.
