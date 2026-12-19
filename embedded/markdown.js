// /_internal/markdown.js — tiny safe Markdown → HTML renderer.
//
// A drop-in, so an app does not write its own Markdown regexes.
// Imported via:
//
//   <script type="module">
//     import { markdown } from '/_internal/markdown.js';
//     msgEl.innerHTML = markdown(rawText);
//   </script>
//
// Or via the SDK: `bm.markdown(text)` (see bm.js).
//
// Subset:
//   **bold**             → <strong>
//   *italic*  _italic_   → <em>
//   ~~strike~~           → <del>
//   `inline code`        → <code>
//   ```fenced```         → <pre><code>
//   > blockquote         → <blockquote>
//   [text](url)          → <a href> (http / https / mailto only)
//   bare URLs            → autolinked (http / https only)
//   - / * lists          → <ul><li>
//   1. lists             → <ol><li>
//   newlines             → <br>
//   blank-line breaks    → <p>
//
// HTML special chars in source text are escaped FIRST so user input
// can never inject markup. The output is safe to assign to innerHTML
// for any text agents pass in (chat messages, comments, descriptions).

const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c => ESC[c]);
}

// Allow only safe URL schemes for link href values. Pre-escape blocks
// `javascript:` / `data:` / `vbscript:` etc.
function safeURL(url) {
  const u = String(url || '').trim();
  if (/^(https?:|mailto:)/i.test(u)) return u;
  if (u.startsWith('/') || u.startsWith('#') || u.startsWith('?')) return u;
  return '#';
}

// Render inline-level markdown on already-escaped text. Order matters:
// fenced code blocks were already pulled out before we get here, but
// we still process inline `code` before bold/italic so backticks bind
// tightly. Links resolve before bare-URL autolinking so we don't
// double-wrap.
function inlineMarkdown(s) {
  // `inline code` — content is already escaped, just wrap.
  s = s.replace(/`([^`\n]+)`/g, (_, code) => `<code>${code}</code>`);

  // [text](url)
  s = s.replace(/\[([^\]]+)\]\(([^)]+)\)/g, (_, text, url) =>
    `<a href="${escapeHtml(safeURL(url))}" target="_blank" rel="noopener noreferrer">${text}</a>`);

  // Bare URL autolinking (skip URLs already inside <a> attrs by
  // matching only what's preceded by whitespace, line start, or punctuation).
  s = s.replace(/(^|[\s(])(https?:\/\/[^\s<)]+)/g, (m, lead, url) =>
    `${lead}<a href="${escapeHtml(safeURL(url))}" target="_blank" rel="noopener noreferrer">${url}</a>`);

  // **bold** — non-greedy, doesn't span newlines.
  s = s.replace(/\*\*([^*\n][^*\n]*?)\*\*/g, '<strong>$1</strong>');

  // *italic* / _italic_ — only outside word boundaries on the
  // underscore form so `var_name` doesn't trip italic.
  s = s.replace(/(^|[\s(])\*([^*\n]+?)\*/g, '$1<em>$2</em>');
  s = s.replace(/(^|[\s(])_([^_\n]+?)_/g, '$1<em>$2</em>');

  // ~~strike~~
  s = s.replace(/~~([^~\n]+?)~~/g, '<del>$1</del>');

  return s;
}

export function markdown(input) {
  if (input == null) return '';
  const src = String(input);

  // Pull fenced code blocks out first so their contents aren't touched
  // by the inline pass. Re-insert with a placeholder.
  const fences = [];
  let body = src.replace(/```([\s\S]*?)```/g, (_, code) => {
    const i = fences.push(escapeHtml(code.replace(/^\n/, ''))) - 1;
    return `\x00FENCE${i}\x00`;
  });

  // Escape everything else before any inline transforms.
  body = escapeHtml(body);

  // Block-level: lists, blockquotes, paragraphs separated by blank lines.
  const lines = body.split('\n');
  const out = [];
  let listKind = null; // 'ul' | 'ol' | null
  const closeList = () => { if (listKind) { out.push(`</${listKind}>`); listKind = null; } };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const ul = /^\s*[-*]\s+(.*)$/.exec(line);
    const ol = /^\s*\d+\.\s+(.*)$/.exec(line);
    const bq = /^&gt;\s?(.*)$/.exec(line);
    if (ul) {
      if (listKind !== 'ul') { closeList(); out.push('<ul>'); listKind = 'ul'; }
      out.push(`<li>${inlineMarkdown(ul[1])}</li>`);
    } else if (ol) {
      if (listKind !== 'ol') { closeList(); out.push('<ol>'); listKind = 'ol'; }
      out.push(`<li>${inlineMarkdown(ol[1])}</li>`);
    } else {
      closeList();
      if (bq) {
        out.push(`<blockquote>${inlineMarkdown(bq[1])}</blockquote>`);
      } else if (line.trim() === '') {
        out.push('');
      } else {
        out.push(inlineMarkdown(line));
      }
    }
  }
  closeList();

  // Collapse runs of paragraph (non-empty) lines into <p>, breaks
  // between empty lines. The chat use case (single-line messages)
  // hits the simple <br> path — paragraph wrapping is for longer
  // multi-line content.
  let html = out.join('\n');

  // Restore fenced code blocks.
  html = html.replace(/\x00FENCE(\d+)\x00/g, (_, i) => `<pre><code>${fences[+i]}</code></pre>`);

  // Single-line message: just return the inline-formatted line, no <p>.
  if (!html.includes('\n')) return html;

  // Multi-line: replace single \n with <br>, double \n with </p><p>.
  html = html
    .split(/\n\s*\n/)
    .map(chunk => chunk.trim() ? `<p>${chunk.replace(/\n/g, '<br>')}</p>` : '')
    .join('');

  return html;
}

// Default export so `import md from '/_internal/markdown.js'` also works.
export default markdown;
