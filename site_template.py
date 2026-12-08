"""Static-site generator for Live Preview — the "Ink & Page" novel × manga template.

Pure functions, no network. Produces ONE self-contained ``index.html`` (inline CSS,
no JavaScript, no external requests except an optional Google Fonts stylesheet), so
it is safe to publish on GitHub Pages and cannot run injected code: every piece of
repo text is HTML-escaped, and only ``http(s)``/relative links are kept.

* Prose comes from the repo README (split into chapters at ``##`` headings).
* "Manga panels" are the repo's own images (png/jpg/webp/gif); with none, built-in
  original line-art panels are used.
"""
from __future__ import annotations

import html
import re
from urllib.parse import quote

GENERATOR_MARK = "novel-manga-site"
MAX_CHAPTERS = 12
MAX_PANELS = 3
IMG_EXT = (".png", ".jpg", ".jpeg", ".webp", ".gif")
_SAFE_URL = re.compile(r"^(https?://|#|/|\./|\.\./|[A-Za-z0-9_\-./%]+$)", re.I)
_BAD_SCHEME = re.compile(r"^\s*(javascript|data|vbscript|file):", re.I)


def esc(s: str) -> str:
    return html.escape(s or "", quote=True)


def _safe_url(url: str) -> str:
    url = (url or "").strip()
    if not url or _BAD_SCHEME.match(url) or not _SAFE_URL.match(url):
        return ""
    return esc(url)


def _inline(text: str) -> str:
    """Tiny, safe inline-markdown: escape first, then add code/bold/italic/links."""
    t = esc(text)
    t = re.sub(r"`([^`]+)`", r"<code>\1</code>", t)
    t = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", t)
    t = re.sub(r"(?<![*\w])\*([^*\n]+)\*(?!\w)", r"<em>\1</em>", t)

    def link(m):
        href = _safe_url(html.unescape(m.group(2)))
        return f'<a href="{href}">{m.group(1)}</a>' if href else m.group(1)

    t = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", link, t)
    return t


def markdown_to_html(md: str) -> str:
    out: list[str] = []
    para: list[str] = []
    items: list[str] = []
    code: list[str] | None = None

    def flush():
        nonlocal para, items
        if para:
            out.append("<p>" + _inline(" ".join(para)) + "</p>")
            para = []
        if items:
            out.append("<ul>" + "".join(f"<li>{_inline(i)}</li>" for i in items) + "</ul>")
            items = []

    for raw in (md or "").splitlines():
        line = raw.rstrip()
        if line.startswith("```"):
            if code is None:
                flush(); code = []
            else:
                out.append("<pre><code>" + esc("\n".join(code)) + "</code></pre>")
                code = None
            continue
        if code is not None:
            code.append(line); continue
        if not line.strip():
            flush(); continue
        if re.match(r"^<[^>]+>", line.strip()) or re.match(r"^!\[", line.strip()):
            flush(); continue  # raw HTML and images are dropped (panels cover images)
        m = re.match(r"^(#{3,6})\s+(.*)", line)
        if m:
            flush(); out.append(f"<h3>{_inline(m.group(2))}</h3>"); continue
        m = re.match(r"^\s*[-*+]\s+(.*)", line)
        if m:
            if para:
                flush()
            items.append(m.group(1)); continue
        m = re.match(r"^>\s?(.*)", line)
        if m:
            flush(); out.append(f"<blockquote>{_inline(m.group(1))}</blockquote>"); continue
        if items:
            flush()
        para.append(line.strip())
    if code is not None:
        out.append("<pre><code>" + esc("\n".join(code)) + "</code></pre>")
    flush()
    return "\n".join(out)


def split_chapters(md: str, fallback_title: str) -> list[dict]:
    """Split README markdown into chapters at ``##`` headings (``#`` = book title)."""
    chapters: list[dict] = []
    cur: dict = {"title": "", "lines": []}
    book_title = ""
    for line in (md or "").splitlines():
        m1 = re.match(r"^#\s+(.*)", line)
        m2 = re.match(r"^##\s+(.*)", line)
        if m1 and not book_title and not cur["lines"] and not chapters:
            book_title = re.sub(r"[`*_]", "", m1.group(1)).strip(); continue
        if m2:
            if cur["lines"] or cur["title"]:
                chapters.append(cur)
            cur = {"title": re.sub(r"[`*_]", "", m2.group(1)).strip(), "lines": []}
        else:
            cur["lines"].append(line)
    if cur["lines"] or cur["title"]:
        chapters.append(cur)
    chapters = [c for c in chapters if "".join(c["lines"]).strip()]
    if not chapters:
        chapters = [{"title": "Introduction", "lines": ["This project has no README text yet."]}]
    chapters = chapters[:MAX_CHAPTERS]
    return [{"id": f"ch{i}", "title": c["title"] or f"Chapter {i}",
             "html": markdown_to_html("\n".join(c["lines"])),
             "book": book_title or fallback_title}
            for i, c in enumerate(chapters, 1)]


def pick_panel_images(paths: list[str]) -> list[str]:
    """Choose up to 3 repo images as manga panels (shallow paths, skip icons/badges)."""
    cands = [p for p in paths if p.lower().endswith(IMG_EXT)
             and not re.search(r"(favicon|icon|badge|logo|sprite|node_modules|\.github)", p, re.I)]
    cands.sort(key=lambda p: (p.count("/"), p.lower()))
    return cands[:MAX_PANELS]


_PANEL_ART = [
    # speed lines + flame
    '<svg viewBox="0 0 324 170" aria-hidden="true"><defs><pattern id="d1" width="6" height="6" patternUnits="userSpaceOnUse"><circle cx="3" cy="3" r="1.3" fill="#17161A"/></pattern></defs><rect width="324" height="170" fill="url(#d1)" opacity=".28"/><g stroke="#17161A" stroke-width="1.4" opacity=".7"><path d="M162 85 L0 40M162 85 L0 85M162 85 L0 130M162 85 L324 40M162 85 L324 85M162 85 L324 130M162 85 L120 0M162 85 L210 0M162 85 L120 170M162 85 L210 170"/></g><circle cx="162" cy="85" r="30" fill="#F4EEE1" stroke="#17161A" stroke-width="3"/><path d="M162 62 C150 78 152 96 162 106 C172 96 174 78 162 62Z" fill="var(--accent)"/></svg>',
    # moonlit hills
    '<svg viewBox="0 0 150 170" aria-hidden="true"><rect width="150" height="170" fill="#17161A"/><circle cx="105" cy="46" r="22" fill="#F4EEE1"/><path d="M0 170 L0 120 L38 96 L70 118 L110 90 L150 112 L150 170Z" fill="#2C2A31"/><rect x="62" y="108" width="14" height="30" fill="#F4EEE1"/><rect x="58" y="102" width="22" height="8" fill="var(--accent)"/></svg>',
    # eye
    '<svg viewBox="0 0 150 170" aria-hidden="true"><defs><pattern id="d2" width="5" height="5" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><line x1="0" y1="0" x2="0" y2="5" stroke="#17161A" stroke-width="1.2"/></pattern></defs><rect width="150" height="170" fill="url(#d2)" opacity=".5"/><ellipse cx="75" cy="86" rx="46" ry="30" fill="#F4EEE1" stroke="#17161A" stroke-width="3"/><circle cx="75" cy="86" r="16" fill="#17161A"/><circle cx="69" cy="80" r="5" fill="#F4EEE1"/></svg>',
]


def _panels_html(images: list[str], base: str = "") -> str:
    """Three manga panels. Real repo images fill the slots first."""
    slots = []
    for i in range(MAX_PANELS):
        if i < len(images):
            src = esc(quote(images[i], safe="/"))
            slots.append(f'<img src="{base}{src}" alt="Panel {i + 1}" loading="lazy">')
        else:
            slots.append(_PANEL_ART[i % len(_PANEL_ART)])
    return (f'<figure class="panel wide">{slots[0]}</figure>'
            f'<div class="row"><figure class="panel">{slots[1]}</figure>'
            f'<figure class="panel">{slots[2]}</figure></div>')


_FAVICON = ("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E"
            "%3Crect width='32' height='32' rx='6' fill='%2317161A'/%3E"
            "%3Cpath d='M16 6c-5 6-5 12 0 16 5-4 5-10 0-16z' fill='%23F4EEE1'/%3E%3C/svg%3E")


def _plain(html_text: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html.unescape(html_text))).strip()


def build_site(repo: str, description: str, readme_md: str, image_paths: list[str],
               owner: str = "", accent: str = "#B5301F") -> str:
    """Return the complete ``index.html`` text (one file, no JavaScript)."""
    if not re.fullmatch(r"#[0-9A-Fa-f]{6}", accent or ""):
        accent = "#B5301F"
    title = repo.replace("-", " ").replace("_", " ").strip().title() or "Untitled"
    chapters = split_chapters(readme_md, title)
    book = chapters[0].get("book") or title
    desc = (description or "").strip()
    n = len(chapters)
    summary = desc or _plain(chapters[0]["html"])[:160] or book

    toc = "".join(
        f'<li><a href="#{c["id"]}"><span class="num">{i:02d}</span>{esc(c["title"])}</a></li>'
        for i, c in enumerate(chapters, 1))
    nav = "".join(f'<a href="#{c["id"]}">{esc(c["title"])}</a>' for c in chapters)
    parts = []
    for i, c in enumerate(chapters, 1):
        mins = max(1, round(len(_plain(c["html"]).split()) / 200))
        prev_l = f'<a href="#{chapters[i - 2]["id"]}" rel="prev">&larr; Previous</a>' if i > 1 else "<span></span>"
        next_l = f'<a href="#{chapters[i]["id"]}" rel="next">Next &rarr;</a>' if i < n else '<a href="#top">Back to top &uarr;</a>'
        parts.append(
            f'<section id="{c["id"]}" aria-labelledby="{c["id"]}-h">'
            f'<div class="eyebrow">Chapter {i} &middot; {mins} min read</div>'
            f'<h2 id="{c["id"]}-h">{esc(c["title"])}</h2>{c["html"]}'
            f'<div class="pager">{prev_l}{next_l}</div></section>')
    body = "".join(parts)
    gh = f"https://github.com/{quote(owner)}/{quote(repo)}" if owner else ""
    gh_link = f'<a class="btn ghost" href="{esc(gh)}">View source</a>' if gh else ""
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="generator" content="{GENERATOR_MARK}">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="description" content="{esc(summary)}">
<meta name="theme-color" content="#F4EEE1" media="(prefers-color-scheme: light)">
<meta name="theme-color" content="#15141A" media="(prefers-color-scheme: dark)">
<meta name="color-scheme" content="light dark">
<meta property="og:type" content="website">
<meta property="og:title" content="{esc(book)}">
<meta property="og:description" content="{esc(summary)}">
<meta name="referrer" content="no-referrer">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src 'self' https: data:; style-src 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; base-uri 'none'; form-action 'none'">
<title>{esc(book)}</title>
<link rel="icon" href="{_FAVICON}">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Newsreader:ital,opsz,wght@0,6..72,400;0,6..72,600;1,6..72,400&family=Zen+Kaku+Gothic+New:wght@500;700&display=swap">
<style>
:root{{--accent:{accent};--ink:#17161A;--paper:#F4EEE1;--muted:#4A463F;--code:#E9E0CC;--card:#FBF7EE}}
@media(prefers-color-scheme:dark){{:root{{--ink:#ECE6D8;--paper:#15141A;--muted:#B5AE9E;--code:#26242D;--card:#1D1B24;--accent:color-mix(in srgb,{accent} 55%,#ffffff)}}}}
*{{box-sizing:border-box}}
html{{scroll-behavior:smooth;scroll-padding-top:72px}}
@media(prefers-reduced-motion:reduce){{html{{scroll-behavior:auto}}}}
body{{margin:0;background:var(--paper);color:var(--ink);font-family:'Newsreader',Georgia,serif;font-size:18px;line-height:1.7;-webkit-text-size-adjust:100%}}
a{{color:var(--ink);text-underline-offset:3px}}a:hover{{color:var(--accent)}}
:focus-visible{{outline:3px solid var(--accent);outline-offset:3px}}
.skip{{position:absolute;left:-999px;top:8px;background:var(--ink);color:var(--paper);padding:10px 16px;z-index:10}}.skip:focus{{left:8px}}
header.bar{{position:sticky;top:0;z-index:5;background:var(--paper);display:flex;align-items:center;gap:12px 28px;padding:12px 5vw;border-bottom:2px solid var(--ink)}}
.brand{{flex:none;font-family:'Zen Kaku Gothic New',sans-serif;font-weight:700;font-size:15px;letter-spacing:.14em;text-transform:uppercase;text-decoration:none}}
nav{{display:flex;gap:6px 22px;font-family:'Zen Kaku Gothic New',sans-serif;font-weight:500;font-size:14px;overflow-x:auto;white-space:nowrap;scrollbar-width:none}}
nav a{{text-decoration:none;padding:6px 0}}
.progress{{position:fixed;left:0;top:0;height:3px;width:100%;background:var(--accent);transform-origin:0 50%;transform:scaleX(0);z-index:9}}
@supports(animation-timeline:scroll()){{.progress{{animation:grow linear both;animation-timeline:scroll(root)}}@keyframes grow{{to{{transform:scaleX(1)}}}}}}
.wrap{{display:flex;flex-wrap:wrap;gap:40px;padding:40px 5vw;max-width:1180px;margin:0 auto}}
.text{{flex:1 1 440px;min-width:0;max-width:70ch}}
.art{{flex:0 1 340px;display:flex;flex-direction:column;gap:10px;align-self:flex-start;position:sticky;top:84px}}
.eyebrow{{font-family:'Zen Kaku Gothic New',sans-serif;font-weight:700;font-size:12px;letter-spacing:.2em;text-transform:uppercase;color:var(--accent)}}
h1{{margin:6px 0 8px;font-size:clamp(34px,6vw,56px);line-height:1.04;font-weight:600;letter-spacing:-.01em;text-wrap:balance}}
h2{{margin:4px 0 10px;font-size:32px;line-height:1.15;font-weight:600;text-wrap:balance}}
h3{{font-size:21px;margin:24px 0 4px}}
.lede{{font-style:italic;color:var(--muted);margin:0 0 16px}}
.rule{{height:2px;width:56px;background:var(--ink);margin:18px 0}}
.toc{{list-style:none;margin:0 0 36px;padding:0;background:var(--card);border:2px solid var(--ink)}}
.toc li{{margin:0;border-bottom:1px solid color-mix(in srgb,var(--ink) 20%,transparent)}}.toc li:last-child{{border:0}}
.toc a{{display:flex;gap:14px;padding:12px 16px;text-decoration:none;font-family:'Zen Kaku Gothic New',sans-serif;font-weight:500;font-size:15px;min-height:44px;align-items:center}}
.toc a:hover{{background:color-mix(in srgb,var(--accent) 12%,transparent)}}
.num{{color:var(--accent);font-weight:700}}
section{{margin:0 0 56px;scroll-margin-top:72px}}
section>p:first-of-type::first-letter{{float:left;font-size:3.6em;line-height:.8;padding:6px 10px 0 0;font-weight:600;color:var(--accent)}}
p,li{{margin:0 0 14px}}ul{{padding-left:22px}}
code{{font-family:ui-monospace,Menlo,monospace;font-size:.85em;background:var(--code);padding:1px 5px}}
pre{{background:#17161A;color:#F4EEE1;padding:14px 16px;overflow:auto;font-size:14px;line-height:1.5;border-left:4px solid var(--accent)}}pre code{{background:none;padding:0}}
blockquote{{margin:16px 0;padding:6px 0 6px 16px;border-left:3px solid var(--accent);font-style:italic}}
.pager{{display:flex;justify-content:space-between;gap:12px;margin-top:22px;padding-top:12px;border-top:1px solid color-mix(in srgb,var(--ink) 25%,transparent);font-family:'Zen Kaku Gothic New',sans-serif;font-weight:700;font-size:14px}}
.pager a{{text-decoration:none;padding:10px 0;min-height:44px}}
.btns{{display:flex;flex-wrap:wrap;gap:12px;margin-top:20px}}
.btn{{display:inline-flex;align-items:center;text-decoration:none;background:var(--ink);color:var(--paper);font-family:'Zen Kaku Gothic New',sans-serif;font-weight:700;font-size:14px;padding:0 22px;min-height:46px}}
.btn:hover{{color:var(--paper);background:var(--accent)}}
.btn.ghost{{background:none;color:var(--ink);border:2px solid var(--ink)}}
.btn.ghost:hover{{color:var(--accent);background:none;border-color:var(--accent)}}
.panel{{margin:0;border:3px solid var(--ink);background:#fff;overflow:hidden}}
.panel svg,.panel img{{display:block;width:100%;height:100%;object-fit:cover}}
.panel.wide{{height:176px}}.row{{display:flex;gap:10px}}.row .panel{{flex:1;height:176px}}
footer{{padding:24px 5vw;border-top:2px solid var(--ink);font-family:'Zen Kaku Gothic New',sans-serif;font-size:13px;color:var(--muted)}}
@media(max-width:720px){{body{{font-size:17px}}.art{{position:static;flex-basis:100%}}.panel.wide,.row .panel{{height:150px}}header.bar{{flex-wrap:wrap}}nav{{flex-basis:100%}}}}
@media print{{header.bar,.progress,.art,.pager,.btns,.skip{{display:none}}body{{background:#fff;color:#000;font-size:12pt}}a{{color:#000}}.wrap{{display:block;padding:0}}section{{break-inside:avoid-page}}}}
</style>
</head>
<body id="top">
<a class="skip" href="#main">Skip to content</a>
<div class="progress" aria-hidden="true"></div>
<header class="bar"><a class="brand" href="#top">{esc(book)}</a><nav aria-label="Chapters">{nav}</nav></header>
<main class="wrap" id="main">
<div class="text">
<div class="eyebrow">Novel with panels &middot; {n} chapter{"s" if n != 1 else ""}</div>
<h1>{esc(book)}</h1>
{f'<p class="lede">{esc(desc)}</p>' if desc else ''}
<div class="btns"><a class="btn" href="#{chapters[0]["id"]}">Start reading</a>{gh_link}</div>
<div class="rule"></div>
{f'<ol class="toc" aria-label="Table of contents">{toc}</ol>' if n > 1 else ''}
{body}
</div>
<aside class="art" aria-label="Illustrations">{_panels_html(image_paths)}</aside>
</main>
<footer>Made with Live Preview &middot; Ink &amp; Page template</footer>
</body>
</html>
"""
