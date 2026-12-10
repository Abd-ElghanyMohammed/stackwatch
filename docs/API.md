# StackWatch data endpoints

The site is static: the React app reads JSON files that the build step writes. These are
the endpoints it consumes, and what a hosted API would expose with the same shape.

## Static files (today)

### `GET /data/digest-<preset>.json`

One prebuilt digest per starter stack: `node-saas`, `wordpress-site`, `django-api`,
`laravel-shop`, `own-stack`.

```json
{
  "generatedAt": "2026-12-10T12:00:00.000Z",
  "window": { "from": "...", "to": "...", "days": 120 },
  "stack": [{ "id": "nginx", "name": "nginx", "category": "web server", "version": "1.24.0" }],
  "stats": {
    "total": 53,
    "bySeverity": { "critical": 1, "high": 28, "medium": 16, "low": 8, "none": 0, "unknown": 0 },
    "exploited": 0,
    "matchesVersion": 15,
    "byTech": [{ "id": "nginx", "name": "nginx", "count": 3 }]
  },
  "items": [
    {
      "key": "CVE-2026-2222",
      "cve": "CVE-2026-2222",
      "title": "nginx HTTP/3 buffer overread",
      "severity": "critical",
      "cvss": 9.8,
      "techId": "nginx",
      "techName": "nginx",
      "declaredVersion": "1.24.0",
      "versionMatch": true,
      "kev": { "dueDate": "2026-12-30", "ransomware": true },
      "fixedIn": ["1.25.3"],
      "published": "2026-12-07T10:00:00.000Z",
      "sources": ["nvd"],
      "refs": [{ "label": "VENDOR", "url": "https://nginx.org/en/security_advisories.html" }],
      "score": 205,
      "reasons": ["critical severity", "in CISA KEV", "affects your version"]
    }
  ],
  "weekly": [{ "weekStart": "2026-12-07", "total": 9, "critical": 1, "high": 5, "exploited": 0, "matchesVersion": 4, "top": ["CVE-2026-2222"] }],
  "errors": [],
  "unknown": []
}
```

Notes:

- `items` is sorted by `score` (risk), highest first.
- `versionMatch` is `true`, `false` or `null` ("check manually"), and `versionMatchBasis`
  says where the verdict came from (`published range`, `affected before 1.25.3`).
- `errors` lists feed failures as `{ source, tech, message }`. The UI shows them instead of
  pretending the digest is complete.
- `weekly` covers the last 12 weeks and is recomputed from `items`.

### `GET /data/kev.json`

The CISA KEV catalog indexed by CVE: `{ catalogVersion, released, map: { "CVE-...": { dateAdded, dueDate, ransomware, name } } }`.

### `GET /data/digest-<preset>.md`

The same digest as Markdown, for people who want the report without the app.

## Hosted API (when one exists)

| Method | Path | Notes |
| --- | --- | --- |
| `GET` | `/api/digests?stack=nginx@1.24.0&days=120` | Builds a digest on demand. Cache in Redis per stack hash. |
| `GET` | `/api/digests/:id?limit=40&offset=0` | Paginated items; returns `{ items, total, limit, offset }`. |
| `GET` | `/api/technologies?q=nginx` | Catalog search, for the picker. |
| `POST` | `/api/imports` | Body: the manifest text plus a filename; returns the parsed stack and what was not recognised. |

Status codes the static build already models: `200` success, `304` unchanged (ETag on the
JSON files), `404` unknown preset or file, `405` wrong method, `500` server error.
