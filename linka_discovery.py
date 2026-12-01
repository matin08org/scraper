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
        return "HTML page"
    if resource_type == "script" or path.endswith(".js"):
        return "JavaScript"
    if resource_type == "stylesheet" or path.endswith(".css"):
        return "Stylesheet"
    if any(x in path for x in ("tile", "tiles", "/{z}/", "/{x}/", "/{y}/")) or re.search(r"/\d+/\d+/\d+\.(png|jpg|webp|pbf)$", path):
        return "Map tile"
    if resource_type == "image" or path.endswith((".png", ".jpg", ".jpeg", ".webp", ".svg", ".gif")):
        return "Image"
    if any(x in path for x in ("geojson", "geoserver", "wms", "wmts", "vector", "feature")) or path.endswith((".pbf", ".mvt")):
        return "Geospatial data/service"
    if any(pat.search(url) for pat in API_PATTERNS) or "api" in host:
        return "API/service"
    if resource_type in ("fetch", "xhr"):
        return "Fetch/XHR request"
    if resource_type in ("font",) or path.endswith((".woff", ".woff2", ".ttf", ".otf")):
        return "Font"
    return "Other resource"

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


def find_system_chrome() -> str | None:
    """Find an installed Google Chrome executable on Windows."""
    import os
    import shutil

    candidates = [
        shutil.which("chrome"),
        os.path.join(os.environ.get("PROGRAMFILES", r"C:\\Program Files"), "Google", "Chrome", "Application", "chrome.exe"),
        os.path.join(os.environ.get("PROGRAMFILES(X86)", r"C:\\Program Files (x86)"), "Google", "Chrome", "Application", "chrome.exe"),
        os.path.join(os.environ.get("LOCALAPPDATA", ""), "Google", "Chrome", "Application", "chrome.exe"),
    ]
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return str(Path(candidate))
    return None


def launch_capture_browser(playwright):
    """Prefer Playwright's browser; fall back to locally installed Chrome."""
    bundled = Path(playwright.chromium.executable_path)
    if bundled.is_file():
        return playwright.chromium.launch(headless=True), "Playwright Chromium"
    chrome = find_system_chrome()
    if chrome:
        return playwright.chromium.launch(headless=True, executable_path=chrome), "Google Chrome"
    raise RuntimeError(
        "No browser executable found. Install Google Chrome or run "
        "'py -m playwright install chromium' from a supported network."
    )

def scan(args):
    started = time.time()
    start_url = args.url
    parsed = urlparse(start_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("URL must start with http:// or https://.")
    root_host = parsed.hostname
    out_dir = Path(args.output)
    scripts_dir = out_dir / "discovered_scripts"
    scripts_dir.mkdir(parents=True, exist_ok=True)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
        handlers=[logging.FileHandler(out_dir / "run.log", encoding="utf-8")],
        force=True,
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
                browser, browser_name = launch_capture_browser(p)
                log.info("Using browser: %s", browser_name)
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
                log.info("Launching %s for network capture...", browser_name)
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
            return '<p class="empty">No results found.</p>'
        head = "".join(f"<th>{esc(label)}</th>" for _, label in columns)
        body = []
        for row in rows:
            cells = "".join(f"<td>{esc(row.get(key, ''))}</td>" for key, _ in columns)
            body.append(f"<tr>{cells}</tr>")
        return f"<div class='table-wrap'><table><thead><tr>{head}</tr></thead><tbody>{''.join(body)}</tbody></table></div>"
    summary = data["summary"]
    cards = [("Pages", summary["pages"]), ("JavaScript files", summary["scripts"]), ("Unique endpoints", summary["unique_endpoints"]), ("Network requests", summary["network_requests"]), ("Errors", summary["errors"])]
    cards_html = "".join(f"<div class='metric'><b>{esc(v)}</b><span>{esc(k)}</span></div>" for k, v in cards)
    category_rows = [{"category": k, "count": v} for k, v in summary["network_categories"].items()]
    html_doc = f"""<!doctype html>
<html lang="en" dir="ltr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Linka API Discovery Report</title>
<style>
:root{{--bg:#101820;--panel:#192630;--line:#30434f;--text:#eaf0f2;--muted:#a9bac2;--accent:#e49a55}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--text);font:14px/1.8 Arial,Helvetica,sans-serif}}
main{{max-width:1400px;margin:auto;padding:28px}}header{{padding:24px;background:linear-gradient(120deg,#1d3440,#192630);border:1px solid var(--line);border-radius:16px}}
h1{{margin:0 0 8px;font-size:26px}}h2{{margin:28px 0 12px;font-size:19px}}p,.muted{{color:var(--muted)}}code{{direction:ltr;unicode-bidi:plaintext;overflow-wrap:anywhere;color:#f4bd83}}
.metrics{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:18px 0}}
.metric{{background:var(--panel);border:1px solid var(--line);padding:16px;border-radius:12px}}.metric b{{display:block;font-size:25px;color:var(--accent)}}.metric span{{color:var(--muted)}}
section{{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:18px;margin:14px 0}}
.table-wrap{{overflow:auto}}table{{border-collapse:collapse;width:100%;min-width:650px}}th,td{{text-align:left;direction:ltr;padding:9px 11px;border-bottom:1px solid var(--line);vertical-align:top;max-width:650px;overflow-wrap:anywhere}}th{{color:var(--accent);position:sticky;top:0;background:var(--panel)}}
input{{direction:ltr;text-align:left;width:100%;padding:12px;border-radius:9px;border:1px solid var(--line);background:#0d151b;color:var(--text);margin:12px 0}}.empty{{color:var(--muted)}}footer{{margin-top:24px;color:var(--muted);font-size:12px}}
</style></head><body><main>
<header><h1>Linka API Discovery</h1><div>Public resource and map network analysis report</div><p>Target: <code>{esc(data["target"])}</code></p><p>Duration: {esc(data["duration_seconds"])} seconds | Browser: {esc(data["scope"]["browser_capture"])}</p></header>
<div class="metrics">{cards_html}</div>
<input id="filter" placeholder="Search report tables..." oninput="document.querySelectorAll('tbody tr').forEach(r=>r.style.display=r.innerText.toLowerCase().includes(this.value.toLowerCase())?'':'none')">
<section><h2>Network request categories</h2>{table(category_rows,[("category","Resource type"),("count","Count")])}</section>
<section><h2>Browser-captured network requests</h2>{table(data["network_requests"],[("category","Category"),("method","Method"),("status","HTTP"),("resource_type","Type"),("url","URL")])}</section>
<section><h2>Discovered endpoints and paths</h2>{table(data["endpoints"],[("category","Category"),("source","Discovery source"),("url","URL")])}</section>
<section><h2>JavaScript files</h2>{table(data["scripts"],[("url","URL"),("bytes","Bytes"),("saved_as","Saved file")])}</section>
<section><h2>Scanned pages</h2>{table(data["pages"],[("status","HTTP"),("title","Title"),("url","URL")])}</section>
<section><h2>Errors and skipped items</h2>{table(data["errors"],[("url","URL"),("error","Details")])}</section>
<footer>This report lists publicly observable resources only. A discovered URL is not necessarily an official, stable, or authorized API. Review URLs and possible coordinates before sharing this report.</footer>
</main></body></html>"""
    destination.write_text(html_doc, encoding="utf-8")

def normalize_url(value: str) -> str:
    """Accept pasted URLs; add https:// when the user omits the scheme."""
    value = value.strip().strip('"').strip("'")
    if not value:
        return DEFAULT_URL
    if "://" in value and not re.match(r"^https?://", value, re.I):
        raise ValueError("Only http and https URLs are supported.")
    if not re.match(r"^https?://", value, re.I):
        value = "https://" + value
    parsed = urlparse(value)
    if (
        parsed.scheme.lower() not in ("http", "https")
        or not parsed.hostname
        or any(char.isspace() for char in parsed.netloc)
    ):
        raise ValueError("Invalid URL. Example: https://example.com/map")
    return value


def print_report_console(report, output_dir, console):
    from rich.panel import Panel
    from rich.table import Table
    from rich import box

    summary = report["summary"]
    console.print()
    console.print(Panel.fit(
        f"[bold white]Scan complete[/bold white]\n"
        f"[cyan]URL:[/cyan] {report['target']}\n"
        f"[cyan]Duration:[/cyan] {report['duration_seconds']} sec",
        title="[bold bright_cyan]Linka API Discovery Results[/bold bright_cyan]",
        border_style="bright_cyan",
    ))

    metrics = Table(box=box.ROUNDED, show_header=True, header_style="bold bright_cyan")
    metrics.add_column("Metric", style="white")
    metrics.add_column("Count", justify="right", style="bold green")
    for label, key in [
        ("Scanned pages", "pages"),
        ("JavaScript files", "scripts"),
        ("Unique endpoints", "unique_endpoints"),
        ("Network requests", "network_requests"),
        ("Errors", "errors"),
    ]:
        metrics.add_row(label, str(summary[key]))
    console.print(metrics)

    categories = Table(title="Network request categories", box=box.SIMPLE_HEAVY)
    categories.add_column("Category")
    categories.add_column("Count", justify="right")
    for name, count in sorted(summary["network_categories"].items(), key=lambda item: (-item[1], item[0])):
        categories.add_row(name, str(count))
    if not summary["network_categories"]:
        categories.add_row("No network requests captured (browser disabled or page load failed)", "0")
    console.print(categories)

    endpoint_table = Table(title="Discovered endpoints (first 20)", box=box.SIMPLE)
    endpoint_table.add_column("#", style="dim", justify="right")
    endpoint_table.add_column("Category", style="yellow")
    endpoint_table.add_column("Source")
    endpoint_table.add_column("URL", overflow="fold", max_width=88)
    for index, item in enumerate(report["endpoints"][:20], 1):
        endpoint_table.add_row(str(index), item["category"], item["source"], item["url"])
    if not report["endpoints"]:
        endpoint_table.add_row("-", "-", "-", "No endpoints found.")
    console.print(endpoint_table)

    if report["errors"]:
        errors_table = Table(title="Recorded errors", box=box.SIMPLE)
        errors_table.add_column("URL", overflow="fold", max_width=65)
        errors_table.add_column("Details", overflow="fold", max_width=70)
        for item in report["errors"][:5]:
            errors_table.add_row(item.get("url", ""), item.get("error", ""))
        console.print(errors_table)

    console.print(Panel(
        f"[bold green]HTML:[/bold green] {Path(output_dir) / 'report.html'}\n"
        f"[bold green]JSON:[/bold green] {Path(output_dir) / 'report.json'}\n"
        f"[dim]JavaScript files are saved in discovered_scripts.[/dim]",
        title="Output files",
        border_style="green",
    ))


def interactive_mode(args):
    try:
        from rich.console import Console
        from rich.panel import Panel
        from rich.prompt import Confirm, IntPrompt, Prompt
    except ImportError:
        print("The CMD interface dependency is missing. Run this command:")
        print("py -m pip install -r requirements.txt")
        raise SystemExit(1)

    import webbrowser
    from datetime import datetime

    console = Console()
    console.clear()
    console.print(Panel.fit(
        "[bold bright_cyan]LINKA API DISCOVERY[/bold bright_cyan]\n"
        "[white]Interactive public resource and map network discovery[/white]\n\n"
        "[green]Paste a URL and press Enter.[/green]\n"
        "[dim]Enter q at any prompt to quit. Press Enter on an empty URL to use the default Linka URL.[/dim]",
        border_style="bright_cyan",
    ))

    first_scan = True
    while True:
        if not first_scan:
            console.clear()
        first_scan = False
        console.rule("[bold cyan]New scan[/bold cyan]")
        raw_url = Prompt.ask("Page URL", default="")
        if raw_url.strip().lower() in {"q", "quit", "exit"}:
            break
        try:
            target_url = normalize_url(raw_url)
        except ValueError as exc:
            console.print(f"[bold red]{exc}[/bold red]")
            continue

        max_pages = IntPrompt.ask("Max same-host pages", default=args.max_pages)
        max_pages = max(1, min(30, max_pages))
        use_browser = Confirm.ask("Capture network requests with Chromium?", default=not args.no_browser)

        host = urlparse(target_url).hostname or "website"
        slug = re.sub(r"[^a-zA-Z0-9_-]+", "_", host)[:45] or "website"
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_dir = Path(args.output) / f"{slug}_{stamp}"
        run_args = argparse.Namespace(
            url=target_url,
            max_pages=max_pages,
            timeout=args.timeout,
            no_browser=not use_browser,
            output=str(output_dir),
        )

        try:
            with console.status("[bold cyan]Scanning page, JavaScript files, and network requests...[/bold cyan]", spinner="dots"):
                report = scan(run_args)
            print_report_console(report, output_dir, console)
            action = Prompt.ask(
                "O = Open HTML report | Enter = Scan another URL | Q = Quit",
                default="",
            ).strip().lower()
            if action == "o":
                report_path = (output_dir / "report.html").resolve()
                webbrowser.open(report_path.as_uri())
                console.print("[green]Report opened in your browser.[/green]")
            elif action in {"q", "quit", "exit"}:
                break
        except KeyboardInterrupt:
            console.print("\n[yellow]Current scan stopped.[/yellow]")
            break
        except Exception as exc:
            console.print(f"[bold red]Scan error: {exc}[/bold red]")
            console.print("[dim]See run.log for details, if it was created.[/dim]")

    console.print("\n[bold bright_cyan]Finished. Goodbye![/bold bright_cyan]")


def main():
    parser = argparse.ArgumentParser(description="Discover public map resources and browser network requests.")
    parser.add_argument("--url", default=DEFAULT_URL, help="Starting public page URL")
    parser.add_argument("--max-pages", type=int, default=8, help="Maximum same-host HTML pages to visit")
    parser.add_argument("--timeout", type=int, default=20, help="HTTP/browser timeout in seconds")
    parser.add_argument("--no-browser", action="store_true", help="Skip Playwright network capture")
    parser.add_argument("--output", default="output", help="Output directory")
    parser.add_argument("--interactive", action="store_true", help="Start interactive CMD interface")
    args = parser.parse_args()
    if args.max_pages < 1 or args.max_pages > 30:
        parser.error("--max-pages must be between 1 and 30")
    if args.timeout < 5 or args.timeout > 120:
        parser.error("--timeout must be between 5 and 120")
    if args.interactive:
        interactive_mode(args)
        return
    try:
        args.url = normalize_url(args.url)
        result = scan(args)
        try:
            from rich.console import Console
            print_report_console(result, Path(args.output), Console())
        except ImportError:
            print("\nReport generated:")
            print(f"  HTML: {Path(args.output) / 'report.html'}")
            print(f"  JSON: {Path(args.output) / 'report.json'}")
        if result["errors"]:
            print(f"Note: {len(result['errors'])} error(s) or inaccessible item(s) were recorded in the report.")
    except KeyboardInterrupt:
        print("\nStopped.")
        raise SystemExit(130)
    except Exception as exc:
        print(f"Error: {exc}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
