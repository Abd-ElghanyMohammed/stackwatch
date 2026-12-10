// Report export: the digest as a file someone can attach to a ticket or email to a team.
// Builders are pure so they can be tested in Node; only downloadReport touches the DOM.

import { buildMarkdownDigest } from '../../src/core/digest.mjs';

const stamp = (digest) => new Date(digest?.generatedAt ?? Date.now()).toISOString().slice(0, 10);

export function reportFilename(digest, extension) {
  return `stackwatch-digest-${stamp(digest)}.${extension}`;
}

function coverageLines(digest) {
  const rows = (digest?.stats?.byTech ?? []).filter((t) => t.count > 0);
  if (!rows.length) return ['No technology had a matching advisory.'];
  return rows.map((t) => `- ${t.name}: ${t.count}`);
}

export function buildMarkdownReport(digest, { limit = 15 } = {}) {
  const body = buildMarkdownDigest(digest, { limit });
  const lines = [body, ''];
  lines.push('## Coverage by technology');
  lines.push(...coverageLines(digest));
  lines.push('');
  lines.push('## About this digest');
  lines.push(
    `Generated ${new Date(digest.generatedAt).toISOString()} by StackWatch. Sources: NVD/CVE, GitHub Security Advisories, OSV.dev, CISA KEV.`,
  );
  lines.push('Items marked AFFECTED fall inside the affected range for the version declared in the stack.');
  lines.push('');
  return lines.join('\n');
}

const CSV_COLUMNS = [
  'key',
  'cve',
  'severity',
  'cvss',
  'technology',
  'declared_version',
  'affects_declared_version',
  'exploited_in_wild',
  'kev_due_date',
  'fixed_in',
  'published',
  'title',
  'source_url',
];

const csvCell = (value) => {
  const text = value === null || value === undefined ? '' : String(value);
  return /[",\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
};

export function buildCsvReport(digest) {
  const rows = [CSV_COLUMNS.join(',')];
  for (const item of digest?.items ?? []) {
    rows.push(
      [
        item.key,
        item.cve ?? '',
        item.severity,
        item.cvss ?? '',
        item.techName,
        item.declaredVersion ?? '',
        item.versionMatch === true ? 'yes' : item.versionMatch === false ? 'no' : 'unknown',
        item.kev ? 'yes' : 'no',
        item.kev?.dueDate ?? '',
        (item.fixedIn ?? []).filter(Boolean).join(' '),
        item.published ?? '',
        item.title,
        item.refs?.find((r) => r.url)?.url ?? '',
      ]
        .map(csvCell)
        .join(','),
    );
  }
  return `${rows.join('\n')}\n`;
}

export function buildJsonReport(digest) {
  // The digest already carries everything the UI shows; the report adds where it came from.
  return `${JSON.stringify({ ...digest, exportedAt: new Date().toISOString(), tool: 'StackWatch' }, null, 2)}\n`;
}

const FORMATS = {
  markdown: { extension: 'md', mime: 'text/markdown;charset=utf-8', build: buildMarkdownReport },
  csv: { extension: 'csv', mime: 'text/csv;charset=utf-8', build: buildCsvReport },
  json: { extension: 'json', mime: 'application/json;charset=utf-8', build: buildJsonReport },
};

export function buildReport(digest, { format = 'markdown', limit = 15 } = {}) {
  const spec = FORMATS[format];
  if (!spec) throw new Error(`Unknown report format: ${format}`);
  if (!digest) throw new Error('No digest to export');
  return {
    format,
    filename: reportFilename(digest, spec.extension),
    mime: spec.mime,
    body: spec.build(digest, { limit }),
  };
}

/** Browser only: hand the report to the browser as a download. */
export function downloadReport(report) {
  const blob = new Blob([report.body], { type: report.mime });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = report.filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
  return report.filename;
}
