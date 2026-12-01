#!/usr/bin/env python3
"""Public, passive Linka map resource and network discovery."""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import logging
import re
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlparse, urldefrag, urlunparse, parse_qsl, urlencode

import requests
from bs4 import BeautifulSoup

DEFAULT_URL = "https://linka.ir/map?coordinates"
SENSITIVE_KEYS = re.compile(r"(token|secret|password|passwd|authorization|session|api[_-]?key|access[_-]?key)", re.I)
API_PATTERNS = [
    re.compile(r"/api(?:/|$)", re.I), re.compile(r"/graphql(?:/|$)", re.I),
    re.compile(r"/(tiles?|vector|raster|geoserver|wms|wmts|ows)(?:/|$)", re.I),
    re.compile(r"\.(?:pbf|mvt|geojson|json)(?:$|\?)", re.I),
]
URL_PATTERN = re.compile(r"""https?://[^\s"'<>\\]+""", re.I)
PATH_PATTERN = re.compile(r"""["']((?:/|\.\.?/)[A-Za-z0-9_./?=&%{}-]{2,})["']""")

def safe_url(url: str) -> str:
    """Remove fragments and redact values of secret-like query parameters."""
    try:
        p = urlparse(url)
        query = [(k, "REDACTED" if SENSITIVE_KEYS.search(k) else v) for k, v in parse_qsl(p.query, keep_blank_values=True)]
        return urlunparse((p.scheme, p.netloc, p.path, p.params, urlencode(query), ""))
    except Exception:
        return url[:500]

def category(url: str, resource_type: str = "") -> str:
    p = urlparse(url)
    path = p.path.lower()
    host = p.netloc.lower()
    if resource_type == "document" or path.endswith((".html", ".htm")):
        return "صفحه HTML"
    if resource_type == "script" or path.endswith(".js"):
        return "JavaScript"
    if resource_type == "stylesheet" or path.endswith(".css"):
        return "استایل"
    if resource_type == "image" or path.endswith((".png", ".jpg", ".jpeg", ".webp", ".svg", ".gif")):
        return "تصویر"
    if any(x in path for x in ("tile", "tiles", "/{z}/", "/{x}/", "/{y}/")) or re.search(r"/\d+/\d+/\d+\.(png|jpg|webp|pbf)$", path):
        return "کاشی نقشه"
    if any(x in path for x in ("geojson", "geoserver", "wms", "wmts", "vector", "feature")) or path.endswith((".pbf", ".mvt")):
        return "داده/سرویس جغرافیایی"
    if any(pat.search(url) for pat in API_PATTERNS) or "api" in host:
        return "API یا سرویس"
    if resource_type in ("fetch", "xhr"):
        return "درخواست Fetch/XHR"
    if resource_type in ("font",) or path.endswith((".woff", ".woff2", ".ttf", ".otf")):
        return "فونت"
    return "منبع دیگر"

def same_host(url: str, root_host: str) -> bool:
    try:
        host = (urlparse(url).hostname or "").lower()
        root = (root_host or "").lower()
        return host == root or host.endswith("." + root)
    except Exception:
        return False

def add_unique(items: list, seen: set, item: dict, key: str) -> None:
    value = item.get(key)
    if value and value not in seen:
        seen.add(value)
        items.append(item)

def scan(args):
    started = time.time()
    start_url = args.url
    parsed = urlparse(start_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("URL باید با http:// یا https:// شروع شود.")
    root_host = parsed.hostname
    out_dir = Path(args.output)
    scripts_dir = out_dir / "discovered_scripts"
    scripts_dir.mkdir(parents=True, exist_ok=True)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
        handlers=[logging.FileHandler(out_dir / "run.log", encoding="utf-8"), logging.StreamHandler(sys.stdout)],
    )
    log = logging.getLogger("linka-discovery")
    session = requests.Session()
    session.headers.update({"User-Agent": "LinkaAPIDiscovery/1.0 (public-resource-audit; contact: local-user)"})

    pages, scripts, endpoints, network = [], [], [], []
    seen_pages, seen_scripts, seen_endpoints, seen_network = set(), set(), set(), set()
    errors = []

    def record_endpoint(url, source):
        clean = safe_url(url)
        if clean.startswith(("http://", "https://")):
            add_unique(endpoints, seen_endpoints, {"url": clean, "category": category(clean), "source": source}, "url")

    queue = [start_url]
    while queue and len(pages) < args.max_pages:
        current = queue.pop(0)
        current, _ = urldefrag(current)
        if current in seen_pages:
            continue
        seen_pages.add(current)
        try:
            log.info("GET %s", safe_url(current))
            response = session.get(current, timeout=args.timeout, allow_redirects=True)
            final_url = response.url
            content_type = response.headers.get("content-type", "")
            if response.status_code >= 400:
                errors.append({"url": safe_url(current), "error": f"HTTP {response.status_code}"})
                continue
            if "html" not in content_type.lower() and not current == start_url:
                continue
            soup = BeautifulSoup(response.text, "html.parser")
            pages.append({"url": safe_url(final_url), "status": response.status_code, "title": soup.title.get_text(" ", strip=True) if soup.title else "", "content_type": content_type})
            for tag in soup.find_all("script", src=True):
                src = urljoin(final_url, tag.get("src", ""))
                if same_host(src, root_host):
                    add_unique(scripts, seen_scripts, {"url": safe_url(src), "source_page": safe_url(final_url)}, "url")
            for tag in soup.find_all(["a", "area"], href=True):
                link = urljoin(final_url, tag.get("href", "").strip())
                link, _ = urldefrag(link)
                if urlparse(link).scheme in ("http", "https") and same_host(link, root_host) and link not in seen_pages and len(queue) < args.max_pages * 5:
                    if not re.search(r"\.(pdf|zip|png|jpg|jpeg|webp|svg|woff2?|ttf)$", urlparse(link).path, re.I):
                        queue.append(link)
            for tag in soup.find_all(["img", "source"], src=True):
                record_endpoint(urljoin(final_url, tag.get("src", "")), "HTML asset")
            for tag in soup.find_all("link", href=True):
                record_endpoint(urljoin(final_url, tag.get("href", "")), "HTML link")
        except Exception as exc:
            log.warning("Page failed: %s (%s)", safe_url(current), exc)
            errors.append({"url": safe_url(current), "error": str(exc)[:300]})

    # Download public same-host JavaScript and extract URL/path literals.
    for index, item in enumerate(scripts[:40], 1):
        script_url = item["url"]
        try:
            r = session.get(script_url, timeout=args.timeout)
            if r.status_code != 200 or len(r.content) > 5_000_000:
                continue
            body = r.text
            digest = hashlib.sha256(script_url.encode()).hexdigest()[:12]
            filename = scripts_dir / f"{index:02d}_{digest}.js"
            filename.write_text(body, encoding="utf-8", errors="replace")
            item["saved_as"] = str(filename).replace("\\", "/")
            item["bytes"] = len(r.content)
            item["sha256"] = hashlib.sha256(r.content).hexdigest()
            for match in URL_PATTERN.findall(body):
                candidate = match.rstrip(");,")
                if candidate.startswith(("http://", "https://")):
                    record_endpoint(candidate, "JavaScript literal")
            for match in PATH_PATTERN.findall(body):
                candidate = urljoin(start_url, match)
                if same_host(candidate, root_host):
                    record_endpoint(candidate, "JavaScript path")
        except Exception as exc:
            errors.append({"url": script_url, "error": f"JS: {str(exc)[:250]}"})

    browser_status = "skipped"
    if not args.no_browser:
        try:
            from playwright.sync_api import sync_playwright
            browser_status = "started"
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                page = browser.new_page(viewport={"width": 1440, "height": 900})
                def on_request(req):
                    clean = safe_url(req.url)
                    if clean.startswith(("http://", "https://")):
                        add_unique(network, seen_network, {
                            "url": clean, "method": req.method, "resource_type": req.resource_type,
                            "category": category(req.url, req.resource_type), "status": None,
                        }, "url")
                page.on("request", on_request)
                def on_response(resp):
                    clean = safe_url(resp.url)
                    for entry in network:
                        if entry["url"] == clean:
                            try:
                                entry["status"] = resp.status
                            except Exception:
                                pass
                            break
                page.on("response", on_response)
                log.info("Launching Chromium for network capture...")
                page.goto(start_url, wait_until="domcontentloaded", timeout=args.timeout * 1000)
                page.wait_for_timeout(7000)
                try:
                    page.wait_for_load_state("networkidle", timeout=5000)
                except Exception:
                    pass
                browser.close()
                browser_status = "completed"
        except Exception as exc:
            browser_status = "failed"
            errors.append({"url": start_url, "error": f"Browser capture: {str(exc)[:400]}"})
            log.warning("Browser capture unavailable: %s", exc)

    for entry in network:
        record_endpoint(entry["url"], "Browser network")
    counts = Counter(item["category"] for item in network)
    endpoint_counts = Counter(item["category"] for item in endpoints)
    report = {
        "tool": "Linka API Discovery",
        "version": "1.0.0",
        "target": safe_url(start_url),
        "started_at": datetime.now(timezone.utc).isoformat(),
        "duration_seconds": round(time.time() - started, 2),
        "scope": {"hostname": root_host, "max_pages": args.max_pages, "browser_capture": browser_status},
        "summary": {
            "pages": len(pages), "scripts": len(scripts), "unique_endpoints": len(endpoints),
            "network_requests": len(network), "network_categories": dict(counts),
            "endpoint_categories": dict(endpoint_counts), "errors": len(errors),
        },
        "pages": pages, "scripts": scripts, "endpoints": endpoints, "network_requests": network, "errors": errors,
    }
    (out_dir / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    write_html(report, out_dir / "report.html")
    log.info("Finished: %s pages, %s scripts, %s endpoints, %s network requests",
             len(pages), len(scripts), len(endpoints), len(network))
    return report

def write_html(data, destination: Path):
    def esc(value):
        return html.escape(str(value if value is not None else ""), quote=True)
    def table(rows, columns):
        if not rows:
            return '<p class="empty">موردی پیدا نشد.</p>'
        head = "".join(f"<th>{esc(label)}</th>" for _, label in columns)
        body = []
        for row in rows:
            cells = "".join(f"<td>{esc(row.get(key, ''))}</td>" for key, _ in columns)
            body.append(f"<tr>{cells}</tr>")
        return f"<div class='table-wrap'><table><thead><tr>{head}</tr></thead><tbody>{''.join(body)}</tbody></table></div>"
    summary = data["summary"]
    cards = [("صفحات", summary["pages"]), ("فایل‌های JS", summary["scripts"]), ("Endpointها", summary["unique_endpoints"]), ("درخواست شبکه", summary["network_requests"]), ("خطاها", summary["errors"])]
    cards_html = "".join(f"<div class='metric'><b>{esc(v)}</b><span>{esc(k)}</span></div>" for k, v in cards)
    category_rows = [{"category": k, "count": v} for k, v in summary["network_categories"].items()]
    html_doc = f"""<!doctype html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Linka API Discovery Report</title>
<style>
:root{{--bg:#101820;--panel:#192630;--line:#30434f;--text:#eaf0f2;--muted:#a9bac2;--accent:#e49a55}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--text);font:14px/1.8 Tahoma,Arial,sans-serif}}
main{{max-width:1400px;margin:auto;padding:28px}}header{{padding:24px;background:linear-gradient(120deg,#1d3440,#192630);border:1px solid var(--line);border-radius:16px}}
h1{{margin:0 0 8px;font-size:26px}}h2{{margin:28px 0 12px;font-size:19px}}p,.muted{{color:var(--muted)}}code{{direction:ltr;unicode-bidi:plaintext;overflow-wrap:anywhere;color:#f4bd83}}
.metrics{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:18px 0}}
.metric{{background:var(--panel);border:1px solid var(--line);padding:16px;border-radius:12px}}.metric b{{display:block;font-size:25px;color:var(--accent)}}.metric span{{color:var(--muted)}}
section{{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:18px;margin:14px 0}}
.table-wrap{{overflow:auto}}table{{border-collapse:collapse;width:100%;min-width:650px}}th,td{{text-align:right;padding:9px 11px;border-bottom:1px solid var(--line);vertical-align:top;max-width:650px;overflow-wrap:anywhere}}th{{color:var(--accent);position:sticky;top:0;background:var(--panel)}}
input{{width:100%;padding:12px;border-radius:9px;border:1px solid var(--line);background:#0d151b;color:var(--text);margin:12px 0}}.empty{{color:var(--muted)}}footer{{margin-top:24px;color:var(--muted);font-size:12px}}
</style></head><body><main>
<header><h1>Linka API Discovery</h1><div>گزارش تحلیل منابع عمومی و درخواست‌های شبکه نقشه</div><p>هدف: <code>{esc(data["target"])}</code></p><p>زمان اجرا: {esc(data["duration_seconds"])} ثانیه | مرورگر: {esc(data["scope"]["browser_capture"])}</p></header>
<div class="metrics">{cards_html}</div>
<input id="filter" placeholder="جست‌وجو در جدول‌های گزارش..." oninput="document.querySelectorAll('tbody tr').forEach(r=>r.style.display=r.innerText.toLowerCase().includes(this.value.toLowerCase())?'':'none')">
<section><h2>دسته‌بندی درخواست‌های شبکه</h2>{table(category_rows,[("category","نوع منبع"),("count","تعداد")])}</section>
<section><h2>درخواست‌های شبکه ثبت‌شده در مرورگر</h2>{table(data["network_requests"],[("category","دسته"),("method","Method"),("status","HTTP"),("resource_type","نوع"),("url","URL")])}</section>
<section><h2>Endpointها و مسیرهای کشف‌شده</h2>{table(data["endpoints"],[("category","دسته"),("source","منبع کشف"),("url","URL")])}</section>
<section><h2>فایل‌های JavaScript</h2>{table(data["scripts"],[("url","آدرس"),("bytes","حجم بایت"),("saved_as","فایل ذخیره‌شده")])}</section>
<section><h2>صفحات بررسی‌شده</h2>{table(data["pages"],[("status","HTTP"),("title","عنوان"),("url","آدرس")])}</section>
<section><h2>خطاها و موارد بررسی‌نشده</h2>{table(data["errors"],[("url","آدرس"),("error","شرح")])}</section>
<footer>این گزارش صرفاً منابع عمومی مشاهده‌شده را فهرست می‌کند. وجود یک URL به معنی API رسمی، پایدار یا مجاز برای استفاده نیست. پیش از اشتراک‌گذاری گزارش، URLها و مختصات احتمالی را بررسی کنید.</footer>
</main></body></html>"""
    destination.write_text(html_doc, encoding="utf-8")

def main():
    parser = argparse.ArgumentParser(description="Discover public Linka map resources and browser network requests.")
    parser.add_argument("--url", default=DEFAULT_URL, help="Starting public page URL")
    parser.add_argument("--max-pages", type=int, default=8, help="Maximum same-host HTML pages to visit")
    parser.add_argument("--timeout", type=int, default=20, help="HTTP/browser timeout in seconds")
    parser.add_argument("--no-browser", action="store_true", help="Skip Playwright network capture")
    parser.add_argument("--output", default="output", help="Output directory")
    args = parser.parse_args()
    if args.max_pages < 1 or args.max_pages > 30:
        parser.error("--max-pages must be between 1 and 30")
    if args.timeout < 5 or args.timeout > 120:
        parser.error("--timeout must be between 5 and 120")
    try:
        result = scan(args)
        print("\nگزارش آماده شد:")
        print(f"  HTML: {Path(args.output) / 'report.html'}")
        print(f"  JSON: {Path(args.output) / 'report.json'}")
        print("می‌توانی report.html را با مرورگر باز کنی.")
        if result["errors"]:
            print(f"توجه: {len(result['errors'])} مورد خطا/عدم دسترسی در گزارش ثبت شده است.")
    except KeyboardInterrupt:
        print("\nمتوقف شد.")
        raise SystemExit(130)
    except Exception as exc:
        print(f"خطا: {exc}")
        raise SystemExit(1)

if __name__ == "__main__":
    main()
