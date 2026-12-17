#!/usr/bin/env python3
"""Generates the documentation pages of the website from docs/*.md.

The FerNT website (site/) is deployed by .github/workflows/pages.yml, which
runs this script before uploading the artifact, so the pages always match
the Markdown sources. The generated HTML is also committed under site/docs/
(like site/winparity.json) so the site works when served locally.

Usage: python3 scripts/gen-site-docs.py [--check]

--check only verifies that the committed pages are up to date.
Standard library only.
"""

import html
import os
import posixpath
import re
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"
SITE = ROOT / "site"
OUT = SITE / "docs"
ASSETS = SITE / "docs-assets"
GH_BLOB = "https://github.com/FerNT-OS/FerNT/blob/main/"
CACHE_VERSION = "fernt-7"

# Reading order of the main documentation (the rest follows alphabetically).
CURATED = [
    "overview", "architecture", "kernel", "boot-protocol", "storage", "memory",
    "process-memory-locks", "syscall-abi", "user-exceptions", "graphics",
    "installer", "packages", "windows-compatibility", "win-parity", "pe-loader",
    "wow64", "interrupts", "i2c-hid", "lan-sharing", "rust-std", "cpp-interop",
    "testing", "roadmap",
]

IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp"}
SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")


def slugify(text):
    """GitHub-style heading anchor."""
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = text.replace("`", "").strip().lower()
    text = re.sub(r"[^\w\s-]", "", text, flags=re.UNICODE)
    return re.sub(r"\s+", "-", text)


def plain_text(md):
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", md)
    text = text.replace("`", "").replace("*", "").replace("_", " ")
    return re.sub(r"\s+", " ", text).strip()


class Renderer:
    def __init__(self, src_dir, out_dir):
        """src_dir: repo-relative dir of the .md file ('docs' or
        'docs/research'); out_dir: site-relative dir of the .html page."""
        self.src_dir = src_dir
        self.out_dir = out_dir
        self.placeholders = []
        self.heading_counts = {}
        self.toc = []
        self.assets = set()

    # -- inline ---------------------------------------------------------
    def _hold(self, rendered):
        self.placeholders.append(rendered)
        return "\x00%d\x00" % (len(self.placeholders) - 1)

    def _emphasis(self, text):
        text = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", text, flags=re.DOTALL)
        text = re.sub(r"__(.+?)__", r"<strong>\1</strong>", text, flags=re.DOTALL)
        text = re.sub(r"~~(.+?)~~", r"<del>\1</del>", text, flags=re.DOTALL)
        text = re.sub(r"(?<![A-Za-z0-9_*])\*([^*\n]+?)\*(?![A-Za-z0-9_*])", r"<em>\1</em>", text)
        text = re.sub(r"(?<![A-Za-z0-9_])_([^_\n]+?)_(?![A-Za-z0-9_])", r"<em>\1</em>", text)
        return text

    def inline(self, text):
        # Code spans first, so their contents stay literal.
        text = re.sub(
            r"(`+)(.+?)\1",
            lambda m: self._hold("<code>" + html.escape(m.group(2)) + "</code>"),
            text,
            flags=re.DOTALL,
        )
        # Autolinks.
        text = re.sub(
            r"<((?:https?|ftp)://[^>\s]+)>",
            lambda m: self._hold('<a href="%s">%s</a>' % (html.escape(m.group(1), quote=True), html.escape(m.group(1)))),
            text,
        )
        text = re.sub(
            r"<([\w.+-]+@[\w-]+\.[\w.-]+)>",
            lambda m: self._hold('<a href="mailto:%s">%s</a>' % (html.escape(m.group(1), quote=True), html.escape(m.group(1)))),
            text,
        )
        # Images, then links.
        text = re.sub(
            r"!\[([^\]]*)\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)",
            lambda m: self._hold(self._image(m.group(1), m.group(2))),
            text,
        )
        text = re.sub(
            r"\[([^\]]+)\]\(([^)\s]+)(?:\s+\"([^\"]*)\")?\)",
            lambda m: self._hold(self._link(m.group(1), m.group(2), m.group(3))),
            text,
        )
        text = html.escape(text, quote=False)
        text = self._emphasis(text)
        for i in range(len(self.placeholders) - 1, -1, -1):
            text = text.replace("\x00%d\x00" % i, self.placeholders[i])
        self.placeholders = []
        return text

    def _image(self, alt, url):
        src = self.rewrite(url, image=True)
        return '<img src="%s" alt="%s" loading="lazy">' % (
            html.escape(src, quote=True),
            html.escape(alt, quote=True),
        )

    def _link(self, text, url, title):
        href = self.rewrite(url)
        inner = self._emphasis(html.escape(text, quote=False))
        attr = ' title="%s"' % html.escape(title, quote=True) if title else ""
        return '<a href="%s"%s>%s</a>' % (html.escape(href, quote=True), attr, inner)

    def rewrite(self, url, image=False):
        if not url or url.startswith("#") or SCHEME.match(url):
            return url
        path, _, anchor = url.partition("#")
        path = unquote(path)
        if not path:
            return url
        target = posixpath.normpath(posixpath.join(self.src_dir, path))
        suffix = "#" + anchor if anchor else ""
        if path.lower().endswith(".md"):
            generated = generated_page_for(target)
            if generated is not None:
                return rel_page(self.out_dir, generated) + suffix
            return GH_BLOB + target + suffix
        if Path(path).suffix.lower() in IMAGE_EXTS:
            asset_rel = target[len("docs/"):] if target.startswith("docs/") else target
            if (ROOT / target).is_file():
                self.assets.add((target, asset_rel))
                return rel_page(self.out_dir, "docs-assets/" + asset_rel) + suffix
            return GH_BLOB + target + suffix
        if (ROOT / target).exists():
            return GH_BLOB + target + suffix
        return url

    # -- blocks ---------------------------------------------------------
    def heading_id(self, text):
        base = slugify(text) or "section"
        count = self.heading_counts.get(base, 0)
        self.heading_counts[base] = count + 1
        return base if count == 0 else "%s-%d" % (base, count)

    def blocks(self, lines, top=True):
        out = []
        i = 0
        while i < len(lines):
            line = lines[i]
            stripped = line.strip()
            if not stripped:
                i += 1
                continue
            if stripped.startswith("<!--"):
                while i < len(lines) and "-->" not in lines[i]:
                    i += 1
                i += 1
                continue
            fence = re.match(r"^(\s{0,3})(`{3,}|~{3,})(.*)$", line)
            if fence:
                marker, info = fence.group(2), fence.group(3).strip()
                body = []
                i += 1
                while i < len(lines) and not re.match(r"^\s{0,3}%s\s*$" % re.escape(marker[0] * 3), lines[i]):
                    body.append(lines[i])
                    i += 1
                i += 1
                lang = re.split(r"\s", info)[0] if info else ""
                cls = ' class="language-%s"' % html.escape(lang, quote=True) if lang else ""
                out.append("<pre><code%s>%s</code></pre>" % (cls, html.escape("\n".join(body))))
                continue
            heading = re.match(r"^(#{1,6})\s+(.*?)\s*#*\s*$", line)
            if heading:
                level, text = len(heading.group(1)), heading.group(2)
                hid = self.heading_id(text)
                if level == 2:
                    self.toc.append((hid, plain_text(text)))
                out.append('<h%d id="%s">%s</h%d>' % (level, hid, self.inline(text), level))
                i += 1
                continue
            if re.match(r"^\s{0,3}(-{3,}|\*{3,}|_{3,})\s*$", line):
                out.append("<hr>")
                i += 1
                continue
            if "|" in line and i + 1 < len(lines) and self._is_separator(lines[i + 1]):
                table, i = self._table(lines, i)
                out.append(table)
                continue
            if re.match(r"^\s{0,3}>", line):
                quoted = []
                while i < len(lines) and re.match(r"^\s{0,3}>", lines[i]):
                    quoted.append(re.sub(r"^\s{0,3}>\s?", "", lines[i]))
                    i += 1
                out.append("<blockquote>" + self.blocks(quoted, top=False) + "</blockquote>")
                continue
            if self._list_match(line):
                block = []
                while i < len(lines):
                    cur = lines[i]
                    if self._list_match(cur) or (cur.strip() and (cur.startswith((" ", "\t")) or block and not self._starts_block(cur))):
                        block.append(cur)
                        i += 1
                    elif not cur.strip() and i + 1 < len(lines) and self._list_match(lines[i + 1]):
                        i += 1
                    else:
                        break
                out.append(self._list(block))
                continue
            if line.startswith("    ") or line.startswith("\t"):
                body = []
                while i < len(lines) and (lines[i].startswith("    ") or lines[i].startswith("\t") or not lines[i].strip()):
                    body.append(lines[i][4:] if lines[i].startswith("    ") else lines[i].lstrip("\t"))
                    i += 1
                while body and not body[-1].strip():
                    body.pop()
                out.append("<pre><code>%s</code></pre>" % html.escape("\n".join(body)))
                continue
            # Paragraph (with setext headings).
            para = [line.strip()]
            i += 1
            setext = 0
            while i < len(lines) and lines[i].strip():
                if re.match(r"^=+\s*$", lines[i]):
                    setext = 1
                    i += 1
                    break
                if re.match(r"^-+\s*$", lines[i]):
                    setext = 2
                    i += 1
                    break
                if self._starts_block(lines[i]):
                    break
                para.append(lines[i].strip())
                i += 1
            text = " ".join(para)
            if setext:
                hid = self.heading_id(text)
                if setext == 2:
                    self.toc.append((hid, plain_text(text)))
                out.append('<h%d id="%s">%s</h%d>' % (setext, hid, self.inline(text), setext))
            else:
                out.append("<p>%s</p>" % self.inline(text))
        return "".join(out)

    def _starts_block(self, line):
        return bool(
            re.match(r"^\s{0,3}(#{1,6}\s|```|~~~|>)", line)
            or self._list_match(line)
            or line.startswith("    ")
            or (re.match(r"^\s{0,3}(-{3,}|\*{3,}|_{3,})\s*$", line))
            or ("|" in line and False)
        )

    @staticmethod
    def _is_separator(line):
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        return bool(cells) and all(re.fullmatch(r":?-{3,}:?", c or "-") for c in cells)

    @staticmethod
    def _cells(line):
        parts = re.split(r"(?<!\\)\|", line.strip())
        if parts and parts[0] == "":
            parts = parts[1:]
        if parts and parts[-1] == "":
            parts = parts[:-1]
        return [c.strip().replace("\\|", "|") for c in parts]

    def _table(self, lines, i):
        aligns = []
        for cell in self._cells(lines[i + 1]):
            aligns.append(" style=\"text-align:%s\"" % ("center" if cell.startswith(":") and cell.endswith(":") else "right" if cell.endswith(":") else "left"))
        rows = [self._cells(lines[i])]
        i += 2
        while i < len(lines) and lines[i].strip() and "|" in lines[i]:
            rows.append(self._cells(lines[i]))
            i += 1
        head = "".join(
            "<th%s>%s</th>" % (aligns[j] if j < len(aligns) else "", self.inline(c))
            for j, c in enumerate(rows[0])
        )
        body_rows = []
        for row in rows[1:]:
            body_rows.append(
                "<tr>"
                + "".join(
                    "<td%s>%s</td>" % (aligns[j] if j < len(aligns) else "", self.inline(c))
                    for j, c in enumerate(row)
                )
                + "</tr>"
            )
        return "<div class=\"table-wrap\"><table><thead><tr>%s</tr></thead><tbody>%s</tbody></table></div>" % (head, "".join(body_rows)), i

    @staticmethod
    def _list_match(line):
        return re.match(r"^(\s*)([-*+]|\d{1,9}[.)])\s+(.*)$", line)

    def _list(self, block):
        first = self._list_match(next(l for l in block if self._list_match(l)))
        base_indent = len(first.group(1).expandtabs(4))
        ordered = first.group(2)[0].isdigit()
        items = []
        children = []
        current = None
        for line in block:
            m = self._list_match(line)
            if m and len(m.group(1).expandtabs(4)) == base_indent and m.group(2)[0].isdigit() == ordered:
                if current is not None:
                    items.append((current, children))
                current = m.group(3).strip()
                children = []
            elif current is None:
                continue
            elif m:
                children.append(line)
            elif line.strip():
                current = (current + " " + line.strip()).strip()
        if current is not None:
            items.append((current, children))
        tag = "ol" if ordered else "ul"
        rendered = []
        for text, kids in items:
            box = ""
            if text.startswith("[ ] "):
                box, text = "☐ ", text[4:]
            elif text.startswith("[x] ") or text.startswith("[X] "):
                box, text = "☑ ", text[4:]
            inner = self.inline(box + text) if text else ""
            if kids:
                inner += self._list(kids)
            rendered.append("<li>%s</li>" % inner)
        return "<%s>%s</%s>" % (tag, "".join(rendered), tag)


def generated_page_for(repo_md):
    """Repo-relative .md path -> site/docs-relative .html path, or None."""
    if repo_md == "docs/index.md":
        return None
    if repo_md.startswith("docs/") and repo_md.endswith(".md"):
        rel = repo_md[len("docs/"):-len(".md")]
        return "docs/" + rel + ".html"
    return None


def rel_page(from_dir, to_path):
    rel = posixpath.relpath(to_path, from_dir if from_dir else ".")
    return rel


def doc_title(lines):
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("<!--"):
            continue
        m = re.match(r"^#\s+(.*)$", stripped)
        if m:
            return plain_text(m.group(1))
        if stripped:
            break
    return ""


def first_paragraph(lines):
    para = []
    started = False
    for line in lines:
        stripped = line.strip()
        if not started:
            if stripped.startswith("#") or stripped.startswith("<!--") or not stripped:
                continue
            if stripped.startswith(("```", ">", "|")) or Renderer._list_match(line):
                break
            started = True
        if not stripped or stripped.startswith("#") or Renderer._list_match(line):
            break
        para.append(stripped)
    return plain_text(" ".join(para))


def git_date(path):
    try:
        out = subprocess.run(
            ["git", "-C", str(ROOT), "log", "-1", "--format=%cs", "--", str(path.relative_to(ROOT))],
            capture_output=True, text=True, timeout=20,
        )
        date = out.stdout.strip()
        return date if re.fullmatch(r"\d{4}-\d{2}-\d{2}", date) else ""
    except Exception:
        return ""


def collect_docs():
    docs = []
    main = []
    for path in DOCS.glob("*.md"):
        main.append(path)
    order = {name: i for i, name in enumerate(CURATED)}
    main.sort(key=lambda p: (order.get(p.stem, len(CURATED)), p.stem))
    for path in main:
        docs.append((path, "Documentation", "docs/" + path.stem + ".html", path.stem))
    for path in sorted((DOCS / "research").glob("*.md")):
        docs.append((path, "Research", "docs/research/" + path.stem + ".html", "research/" + path.stem))
    result = []
    for path, group, page, slug in docs:
        text = path.read_text(encoding="utf-8")
        lines = text.splitlines()
        result.append({
            "path": path,
            "group": group,
            "page": page,
            "slug": slug,
            "title": doc_title(lines) or path.stem,
            "summary": first_paragraph(lines),
            "lines": lines,
            "repo_rel": path.relative_to(ROOT).as_posix(),
            "updated": git_date(path),
        })
    return result


def prefix_for(page):
    depth = page.count("/")  # docs/x.html -> ../, docs/research/x.html -> ../../
    return "../" * depth


def header(prefix, docs_href):
    return """<header class="topbar-wrap">
    <div class="topbar">
      <a class="topbar-brand" href="%sindex.html" aria-label="FerNT home">
        <img src="%sassets/mark.png" alt="" width="26" height="26">
        <span>FerNT</span>
      </a>
      <button class="nav-toggle" id="nav-toggle" type="button" aria-controls="site-nav" aria-expanded="false" data-i18n="nav.menu">Menu</button>
      <nav id="site-nav" class="site-nav" aria-label="Main navigation" data-i18n-aria="a11y.nav">
        <div class="nav-primary">
          <a href="%sindex.html#about" data-i18n="nav.system">System</a>
          <a href="%sindex.html#winparity" data-i18n="nav.parity">Win Parity</a>
          <a href="%sindex.html#showcase" data-i18n="nav.showcase">Showcase</a>
          <a href="%sindex.html#download" data-i18n="nav.download">Download</a>
          <a href="%sindex.html#get-started" data-i18n="nav.start">Get started</a>
        </div>
        <div class="nav-secondary">
          <a href="%sdocs/roadmap.html" data-i18n="nav.roadmap">Roadmap</a>
          <a href="%s" aria-current="page" data-i18n="nav.docs">Docs</a>
        </div>
      </nav>
      <div class="topbar-controls">
        <label class="picker">
          <span class="visually-hidden" data-i18n="controls.theme">Theme</span>
          <select id="theme-choice" aria-label="Theme">
            <option value="system" data-i18n="theme.system">System</option>
            <option value="light" data-i18n="theme.light">Light</option>
            <option value="dark" data-i18n="theme.dark">Dark</option>
          </select>
        </label>
        <label class="picker">
          <span class="visually-hidden" data-i18n="controls.language">Language</span>
          <select id="language-choice" aria-label="Language">
            <option value="en" lang="en">EN</option>
            <option value="pl" lang="pl">PL</option>
          </select>
        </label>
      </div>
      <a class="btn topbar-cta" href="https://github.com/sponsors/v3nn7" data-i18n="nav.support">Support</a>
    </div>
  </header>""" % ((prefix,) * 8 + (docs_href,))


def footer(prefix, docs_href):
    return """<footer class="site-footer">
    <div class="site-width footer-grid">
      <div class="footer-about">
        <a class="footer-brand" href="%sindex.html"><img src="%sassets/mark.png" alt="" width="22" height="22"><span>FerNT</span></a>
        <p data-i18n="footer.tagline">An independent operating system.<br>Made for the curious.</p>
      </div>
      <div>
        <h2 data-i18n="footer.explore">Explore</h2>
        <a href="%sindex.html">FerNT</a>
        <a href="%sindex.html#download" data-i18n="footer.releases">Downloads</a>
        <a href="%sdocs/roadmap.html" data-i18n="footer.roadmap">Roadmap</a>
        <a href="%s" data-i18n="footer.docs">Documentation</a>
      </div>
      <div>
        <h2 data-i18n="footer.project">Project</h2>
        <a href="https://github.com/FerNT-OS/FerNT/blob/main/CONTRIBUTING.md" data-i18n="footer.contribute">Contribute</a>
        <a href="https://github.com/FerNT-OS/FerNT/issues" data-i18n="footer.issues">Issues</a>
        <a href="https://github.com/FerNT-OS/FerNT/blob/main/LICENSE" data-i18n="footer.license">MPL-2.0 license</a>
        <a href="https://github.com/FerNT-OS/FerNT/blob/main/TRADEMARK.md" data-i18n="footer.trademark">Trademark &amp; assets</a>
      </div>
      <div>
        <h2 data-i18n="footer.support">Support</h2>
        <a href="https://github.com/sponsors/v3nn7">GitHub Sponsors</a>
        <a href="https://ko-fi.com/v3nn7">Ko-fi</a>
        <a href="https://github.com/FerNT-OS/FerNT/blob/main/STATUS.md" data-i18n="footer.status">Project status</a>
      </div>
    </div>
    <div class="site-width footer-bottom">
      <span data-i18n="footer.copyright">© FerNT contributors · Assets All Rights Reserved</span>
      <nav class="footer-legal" aria-label="Legal">
        <a href="https://github.com/FerNT-OS/FerNT/blob/main/LICENSE">MPL-2.0</a>
        <a href="%sindex.html" data-i18n="footer.top">Back to top</a>
      </nav>
    </div>
    <div class="site-width footer-note">
      <p data-i18n="footer.microsoft">Windows is a trademark of the Microsoft group of companies. FerNT is independent and is not affiliated with or endorsed by Microsoft.</p>
    </div>
  </footer>""" % (prefix, prefix, prefix, prefix, prefix, docs_href, prefix)


def page_shell(title, prefix, docs_href, body):
    return """<!doctype html>
<html lang="en" data-theme="dark" data-bs-theme="dark">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <meta name="theme-color" content="#07111f">
  <meta name="description" content="%s — FerNT documentation">
  <title>%s · FerNT documentation</title>
  <link rel="icon" type="image/png" href="%sassets/mark.png">
  <script>
    (() => {
      const choice = localStorage.getItem('fernt.theme') || 'system';
      document.documentElement.dataset.theme = choice === 'dark' || (choice === 'system' && matchMedia('(prefers-color-scheme: dark)').matches) ? 'dark' : 'light';
      document.documentElement.dataset.bsTheme = document.documentElement.dataset.theme;
      const storedLang = localStorage.getItem('fernt.lang');
      const lang = storedLang || ((navigator.language || '').toLowerCase().startsWith('pl') ? 'pl' : 'en');
      document.documentElement.lang = lang;
    })();
  </script>
  <link rel="stylesheet" href="%sstyle.css?v=%s">
  <script src="%sscript.js?v=%s" defer></script>
</head>
<body>
  <a class="skip-link" href="#main" data-i18n="a11y.skip">Skip to content</a>
%s
  <main id="main">
%s
  </main>
%s
</body>
</html>
""" % (
        html.escape(title, quote=True),
        html.escape(title),
        prefix,
        prefix,
        CACHE_VERSION,
        prefix,
        CACHE_VERSION,
        header(prefix, docs_href),
        body,
        footer(prefix, docs_href),
    )


def sidebar(docs, current_page, from_dir):
    groups = {}
    for doc in docs:
        groups.setdefault(doc["group"], []).append(doc)
    rendered = []
    for group, items in groups.items():
        links = []
        for doc in items:
            href = rel_page(from_dir, doc["page"])
            current = ' aria-current="page"' if doc["page"] == current_page else ""
            links.append('<li><a href="%s"%s>%s</a></li>' % (html.escape(href, quote=True), current, html.escape(doc["title"])))
        key = "docs.research" if group == "Research" else "docs.contents"
        label = "Research notes" if group == "Research" else "Documentation"
        rendered.append(
            '<h2 class="docs-side-title" data-i18n="%s">%s</h2><ul class="docs-side-list">%s</ul>'
            % (key, html.escape(label), "".join(links))
        )
    return "".join(rendered)


def render_doc(doc, docs):
    slug = doc["slug"]
    out_dir = posixpath.dirname(doc["page"])
    src_dir = str(Path(doc["repo_rel"]).parent)
    renderer = Renderer(src_dir, out_dir)
    lines = list(doc["lines"])
    # Drop the first H1 / HTML comments: the page template shows the title.
    body_lines = []
    skipped_title = False
    for line in lines:
        if not skipped_title and re.match(r"^#\s+", line):
            skipped_title = True
            continue
        body_lines.append(line)
    content = renderer.blocks(body_lines)
    prefix = prefix_for(doc["page"])
    docs_href = rel_page(out_dir, "docs/index.html")
    toc = ""
    if renderer.toc:
        items = "".join(
            '<li><a href="#%s">%s</a></li>' % (html.escape(hid, quote=True), html.escape(text))
            for hid, text in renderer.toc
        )
        toc = '<nav class="doc-toc" aria-label="On this page" data-i18n-aria="docs.onThisPage"><h2 data-i18n="docs.onThisPage">On this page</h2><ul>%s</ul></nav>' % items
    updated = ""
    if doc["updated"]:
        updated = '<span data-i18n="docs.updated">Updated</span> %s · ' % html.escape(doc["updated"])
    body = """<div class="site-width docs-layout">
      <aside class="docs-sidebar" aria-label="Documentation">
        <p class="docs-crumb"><a href="%sindex.html">FerNT</a> · <a href="%s" data-i18n="nav.docs">Docs</a></p>
        %s
      </aside>
      <article class="doc-prose">
        <p class="stack-step">%s</p>
        <h1>%s</h1>
        <p class="doc-meta">%s<a href="%s%s"><span data-i18n="docs.source">Source on GitHub</span></a></p>
        %s
        %s
      </article>
    </div>""" % (
        prefix,
        docs_href,
        sidebar(docs, doc["page"], out_dir),
        html.escape(doc["group"]),
        html.escape(doc["title"]),
        updated,
        GH_BLOB,
        html.escape(doc["repo_rel"], quote=True),
        toc,
        content,
    )
    return page_shell(doc["title"], prefix, docs_href, body), renderer.assets


def render_index(docs):
    page = "docs/index.html"
    out_dir = "docs"
    prefix = prefix_for(page)
    docs_href = "index.html"
    cards = []
    for doc in docs:
        href = rel_page(out_dir, doc["page"])
        summary = html.escape(doc["summary"][:220])
        if len(doc["summary"]) > 220:
            summary += "…"
        updated = ('<span class="docs-card-date">%s</span>' % html.escape(doc["updated"])) if doc["updated"] else ""
        cards.append(
            '<a class="docs-card" href="%s"><span class="docs-card-group">%s</span><strong>%s</strong><span class="docs-card-text">%s</span>%s</a>'
            % (html.escape(href, quote=True), html.escape(doc["group"]), html.escape(doc["title"]), summary, updated)
        )
    body = """<div class="site-width docs-index">
      <p class="stack-step" data-i18n="docs.step">Documentation</p>
      <h1 data-i18n="docs.indexTitle">FerNT documentation</h1>
      <p class="docs-index-intro" data-i18n="docs.indexIntro">The system documentation, rendered from the Markdown sources in the repository (docs/). Pick a topic — every page is also available as Markdown on GitHub.</p>
      <div class="docs-cards">%s</div>
    </div>""" % "".join(cards)
    return page_shell("Documentation", prefix, docs_href, body)


def main(argv):
    check = "--check" in argv
    docs = collect_docs()
    outputs = {}
    assets = set()
    index_html = render_index(docs)
    outputs["docs/index.html"] = index_html
    for doc in docs:
        rendered, used = render_doc(doc, docs)
        outputs[doc["page"]] = rendered
        assets |= used
    problems = []
    if check:
        for page, content in outputs.items():
            target = SITE / page
            if not target.is_file() or target.read_text(encoding="utf-8") != content:
                problems.append("stale or missing: site/%s (run python3 scripts/gen-site-docs.py)" % page)
        for src, rel in sorted(assets):
            target = ASSETS / rel
            if not target.is_file():
                problems.append("missing asset: site/docs-assets/%s" % rel)
        if problems:
            print("\n".join(problems))
            return 1
        print("site docs are up to date (%d pages)" % len(outputs))
        return 0
    # Remove previously generated pages/assets that no longer have a source.
    expected = set(outputs)
    for old in OUT.rglob("*.html"):
        rel = old.relative_to(SITE).as_posix()
        if rel not in expected:
            old.unlink()
    for page, content in outputs.items():
        target = SITE / page
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    expected_assets = set()
    for src, rel in sorted(assets):
        dest = ASSETS / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / src, dest)
        expected_assets.add(rel)
    if ASSETS.is_dir():
        for old in ASSETS.rglob("*"):
            if old.is_file() and old.relative_to(ASSETS).as_posix() not in expected_assets:
                old.unlink()
    print("generated %d documentation pages and %d assets" % (len(outputs), len(assets)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
