// Formatting helpers shared by the React views.

export const SOURCE_LABEL = { nvd: 'NVD', ghsa: 'GHSA', osv: 'OSV' };
export const MATCH_LABEL = {
  package: 'exact package match',
  cpe: 'CVE configuration names this product',
  subject: 'product is the subject of the advisory',
  vendor: 'vendor wording in the advisory',
  mention: 'keyword mention only',
};

export function formatDate(value) {
  if (!value) return 'unknown date';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return 'unknown date';
  return d.toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' });
}

export function relativeDate(value) {
  if (!value) return '';
  const days = Math.round((Date.now() - new Date(value).getTime()) / 86400000);
  if (!Number.isFinite(days)) return '';
  if (days <= 0) return 'today';
  if (days === 1) return 'yesterday';
  if (days < 60) return `${days}d ago`;
  if (days < 365) return `${Math.round(days / 30)}mo ago`;
  return `${Math.round(days / 365)}y ago`;
}

/** Only http(s) links from feed data are ever rendered as a link. */
export function safeHref(url) {
  const text = String(url ?? '').trim();
  return /^https?:\/\//i.test(text) ? text : null;
}

export function describeRanges(item) {
  const out = [];
  for (const affected of item.affected ?? []) {
    if (affected.rangeString) out.push(affected.rangeString);
    for (const range of affected.ranges ?? []) {
      let introduced = null;
      for (const event of range.events ?? []) {
        if (event.introduced !== undefined) introduced = event.introduced;
        else if (event.fixed !== undefined) {
          out.push(`${introduced && introduced !== '0' ? `>= ${introduced} ` : ''}< ${event.fixed}`);
          introduced = null;
        } else if (event.last_affected !== undefined) {
          out.push(`>= ${introduced ?? '0'} <= ${event.last_affected}`);
          introduced = null;
        }
      }
      if (introduced && introduced !== '0') out.push(`>= ${introduced}`);
    }
    if (Array.isArray(affected.versions) && affected.versions.length) {
      out.push(`exact versions: ${affected.versions.slice(0, 6).join(', ')}${affected.versions.length > 6 ? '...' : ''}`);
    }
  }
  return [...new Set(out)].slice(0, 5);
}

/** Advisories publish Markdown. Render the small subset they use, escaped first. */
export function markdownish(text) {
  const escaped = String(text ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
  const out = [];
  let inList = false;
  for (const line of escaped.split('\n')) {
    const trimmed = line.trim();
    const listMatch = trimmed.match(/^[-*]\s+(.*)$/);
    if (listMatch) {
      if (!inList) {
        out.push('<ul>');
        inList = true;
      }
      out.push(`<li>${inline(listMatch[1])}</li>`);
      continue;
    }
    if (inList) {
      out.push('</ul>');
      inList = false;
    }
    if (!trimmed) {
      out.push('');
      continue;
    }
    const heading = trimmed.match(/^#{1,6}\s+(.*)$/);
    if (heading) {
      out.push(`<strong class="md-h">${inline(heading[1])}</strong>`);
      continue;
    }
    out.push(inline(trimmed));
  }
  if (inList) out.push('</ul>');
  return out.join('\n').replace(/\n{2,}/g, '</p><p>').replace(/\n/g, ' ');
}

function inline(text) {
  return text
    .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    // Advisories link to their own references in Markdown. Only http(s) is allowed through,
    // so a javascript: or data: link in feed text can never become a clickable link.
    .replace(/\[([^\]]{1,200})\]\((https?:\/\/[^\s)]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>')
    .replace(/(^|[\s(])(https?:\/\/[^\s<)]+)/g, '$1<a href="$2" target="_blank" rel="noopener noreferrer">$2</a>');
}
