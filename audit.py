#!/usr/bin/env python3
"""Audit links from a small approved source inventory; never discover recursively."""

import argparse
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
from html import escape
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import threading
from urllib.error import HTTPError, URLError
from urllib.parse import unquote, urldefrag, urljoin, urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

MAX_BYTES = 1024 * 1024
MAX_HOPS = 5
MAX_SOURCE_LINKS = 500
ROOT = Path(__file__).resolve().parent


def dump(path, data):
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def checked_url(value):
    if not isinstance(value, str) or not value or len(value) > 2048:
        raise ValueError("invalid_url")
    if re.search(r"[\x00-\x20\x7f\\]", value):
        raise ValueError("invalid_url")
    parts = urlsplit(value)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError("unsupported_scheme")
    if parts.username is not None or parts.password is not None:
        raise ValueError("url_credentials")
    _ = parts.port
    if parts.query:
        raise ValueError("query_not_allowed")
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", "", parts.fragment))


def origin(value):
    parts = urlsplit(checked_url(value))
    return parts.scheme, parts.hostname, parts.port or (443 if parts.scheme == "https" else 80)


def display_url(value):
    """Only validated URLs enter a report. Invalid URLs are deliberately omitted."""
    try:
        return checked_url(value)
    except (ValueError, TypeError):
        return "[omitted invalid or disallowed URL]"


class Document(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.ids = set()
        self.base = None
        self.overflow = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if attrs.get("id"):
            self.ids.add(attrs["id"])
        if tag == "a" and attrs.get("name"):
            self.ids.add(attrs["name"])
        if tag == "base" and self.base is None and "href" in attrs:
            self.base = attrs["href"]
        if tag == "a" and "href" in attrs:
            if len(self.links) < MAX_SOURCE_LINKS:
                self.links.append(attrs["href"])
            else:
                self.overflow = True

    handle_startendtag = handle_starttag


def parse_html(body):
    parser = Document()
    parser.feed(body)
    parser.close()
    return parser


def validate_config(data):
    if not isinstance(data, dict) or set(data) != {"origin", "source_urls", "max_targets", "wait_selector", "source_urls_are_final"}:
        raise ValueError("Expected origin, source_urls, max_targets, wait_selector and source_urls_are_final")
    if data["source_urls_are_final"] is not True:
        raise ValueError("Verify source URLs return directly without redirects, then set source_urls_are_final to true")
    root = checked_url(data["origin"])
    if urlsplit(root).path != "/" or urlsplit(root).fragment:
        raise ValueError("origin must have no path or fragment")
    seeds = data["source_urls"]
    if not isinstance(seeds, list) or not 1 <= len(seeds) <= 10:
        raise ValueError("source_urls must contain 1 to 10 URLs")
    seeds = [checked_url(url) for url in seeds]
    if len(set(seeds)) != len(seeds) or any(origin(url) != origin(root) or urlsplit(url).fragment for url in seeds):
        raise ValueError("Source URLs must be distinct same-origin pages without fragments")
    limit = data["max_targets"]
    if type(limit) is not int or not 1 <= limit <= 40:
        raise ValueError("max_targets must be between 1 and 40")
    selector = data["wait_selector"]
    if selector is not None and (not isinstance(selector, str) or not selector.strip() or len(selector) > 200):
        raise ValueError("wait_selector must be null or a short CSS selector")
    return dict(data, origin=root, source_urls=seeds)


def collect_page(client, url, selector=None):
    from nstdata_ai_crawl import ScrapeRequestDto, JsRenderDto
    request = ScrapeRequestDto(url=url, formats=["html"], onlyMainContent=False, timeout=60000,
                               jsRender=JsRenderDto(waitForSelector=selector) if selector else None)
    result = client.submit_scrape_task_sync(request)
    data = result.data
    if result.status != "completed" or result.success is not True or data is None:
        raise ValueError("source_task_not_accepted")
    status = data.metadata.statusCode if data.metadata else None
    if type(status) is not int or not 200 <= status < 300:
        raise ValueError("source_http_not_accepted")
    if data.truncated is not False:
        raise ValueError("source_completeness_unknown")
    body = data.get_html()
    if not isinstance(body, str) or not body.strip() or len(body.encode("utf-8")) > MAX_BYTES:
        raise ValueError("source_body_not_accepted")
    return {"url": url, "status": "accepted", "html": body}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class HTTPProbe:
    def __init__(self):
        self.opener = build_opener(NoRedirect())

    def __call__(self, url):
        response = None
        try:
            request = Request(url, headers={"User-Agent": "rendered-link-audit/1.0", "Accept": "text/html,*/*;q=0.1"})
            try:
                response = self.opener.open(request, timeout=5)
            except HTTPError as error:
                response = error
            status = response.code
            raw = response.read(MAX_BYTES + 1) if 200 <= status < 300 else b""
            charset = response.headers.get_content_charset() or "utf-8"
            try:
                body = raw[:MAX_BYTES].decode(charset, errors="strict")
            except (LookupError, UnicodeDecodeError):
                body = None
            return {"http_status": status, "location": response.headers.get("Location"), "html": body,
                    "html_type": response.headers.get_content_type() == "text/html", "partial": len(raw) > MAX_BYTES}
        except (URLError, TimeoutError, OSError, ValueError):
            return {"error": "request_failed"}
        finally:
            if response is not None:
                response.close()


def probe_target(target, allowed_origin, probe):
    current, fragment = urldefrag(target)
    chain, seen = [], set()
    for _ in range(MAX_HOPS + 1):
        if current in seen:
            return {"status": "needs_review", "reason": "redirect_loop", "redirects": chain}
        seen.add(current)
        result = probe(current)
        code = result.get("http_status")
        if result.get("error"):
            return {"status": "needs_review", "reason": "request_failed", "redirects": chain}
        if code in {301, 302, 303, 307, 308}:
            if len(chain) == MAX_HOPS:
                return {"status": "needs_review", "reason": "redirect_limit", "redirects": chain}
            location = result.get("location")
            if not location:
                return {"status": "needs_review", "reason": "redirect_without_location", "redirects": chain}
            try:
                resolved = checked_url(urljoin(current, location))
                if origin(resolved) != allowed_origin:
                    return {"status": "not_checked", "reason": "redirect_outside_origin", "http_status": code, "redirects": chain}
            except (ValueError, TypeError):
                return {"status": "not_checked", "reason": "redirect_disallowed", "http_status": code, "redirects": chain}
            next_url, next_fragment = urldefrag(resolved)
            if "#" in location:
                fragment = next_fragment
            chain.append({"url": current, "http_status": code, "to": resolved})
            current = next_url
            continue
        record = {"http_status": code, "final_url": current, "redirects": chain}
        if code in {404, 410}:
            return dict(record, status="broken", reason="http_not_found")
        if type(code) is not int or not 200 <= code < 300:
            return dict(record, status="needs_review", reason="http_not_accepted")
        if fragment:
            if result.get("partial") or not result.get("html_type") or not isinstance(result.get("html"), str):
                return dict(record, status="needs_review", reason="fragment_body_unavailable")
            if unquote(fragment) not in parse_html(result["html"]).ids:
                return dict(record, status="needs_review", reason="fragment_not_observed")
        return dict(record, status="redirect" if chain else "ok", reason="http_ok", fragment="found" if fragment else "not_requested")
    raise AssertionError("Unreachable")


def run_audit(config, sources, probe):
    records, source_records, cache = [], [], {}
    request_targets = 0
    for source in sources:
        url = source["url"]
        if source["status"] != "accepted":
            source_records.append({"url": url, "status": "needs_review", "reason": source.get("reason", "source_not_accepted")})
            continue
        document = parse_html(source["html"])
        base = url
        if document.base is not None:
            try:
                base = checked_url(urljoin(url, document.base))
                if origin(base) != origin(config["origin"]):
                    raise ValueError("external_base")
            except (ValueError, TypeError):
                source_records.append({"url": url, "status": "needs_review", "reason": "disallowed_base"})
                continue
        source_records.append({"url": url, "status": "needs_review" if document.overflow else "accepted",
                               "source_url_evidence": "requested_source_url_assumed_final",
                               "effective_link_base": base,
                               "reason": "source_link_limit" if document.overflow else "parsed",
                               "link_occurrences": len(document.links)})
        for position, href in enumerate(document.links, 1):
            item = {"source_url": url, "link_number": position}
            try:
                target = checked_url(urljoin(base, href))
                item["target_url"] = target
            except (ValueError, TypeError):
                records.append(dict(item, target_url="[omitted invalid or disallowed URL]", status="not_checked", reason="disallowed_url"))
                continue
            if origin(target) != origin(config["origin"]):
                records.append(dict(item, status="not_checked", reason="outside_origin"))
                continue
            if target not in cache:
                if request_targets >= config["max_targets"]:
                    records.append(dict(item, status="not_checked", reason="target_limit"))
                    continue
                request_targets += 1
                cache[target] = probe_target(target, origin(config["origin"]), probe)
            records.append(dict(item, **cache[target]))
    return {"schema_version": 1, "checked_at": datetime.now(timezone.utc).isoformat(), "sources": source_records,
            "source_url_policy": {"user_confirmed_final_direct_urls": config["source_urls_are_final"],
                                  "source_final_url_verified_by_tool": False,
                                  "source_redirects_supported": False},
            "limits": {"max_targets": config["max_targets"], "max_redirects_per_target": MAX_HOPS,
                       "max_links_per_source": MAX_SOURCE_LINKS}, "distinct_targets_attempted": request_targets,
            "counts": dict(sorted(Counter(item["status"] for item in records).items())), "links": records}


def write_report(output, report):
    output.mkdir(parents=True, exist_ok=False)
    dump(output / "report.json", report)
    lines = ["# Link audit report", "", "Mode: `" + report["mode"] + "`", "", "Counts: `" + json.dumps(report["counts"], sort_keys=True) + "`", "",
             "The inventory is bounded. Source URLs are assumed to be user-verified final, direct-return URLs; source redirects are unsupported. HTTP 200 is not proof of correct content; absent static anchors need browser review.", "",
             "| Source | Link | Target | Result | HTTP | Reason |", "|---|---|---|---|---|---|"]
    for row in report["links"]:
        lines.append("| " + " | ".join(escape(str(value), quote=False).replace("|", "\\|").replace("\n", " ") for value in
                                      [row["source_url"], str(row["link_number"]), row["target_url"], row["status"], row.get("http_status", ""), row["reason"]]) + " |")
    lines += ["", "Use report.json for source URLs, targets and redirect chains. Demo URLs point to an expired temporary loopback server."] if report["mode"] == "local-fixture" else ["", "Use report.json for source URLs, targets and redirect chains."]
    (output / "report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


@contextmanager
def demo_server():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            body = b""
            if self.path == "/start":
                code = 200
                body = (ROOT / "fixtures" / "start.html").read_bytes()
            elif self.path == "/guide":
                code, body = 200, (ROOT / "fixtures" / "guide.html").read_bytes()
            elif self.path == "/old-guide":
                self.send_response(302)
                self.send_header("Location", "/guide")
                self.end_headers()
                return
            elif self.path == "/restricted":
                code = 403
            else:
                code = 404
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:" + str(server.server_port)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    demo = sub.add_parser("demo")
    demo.add_argument("--out", required=True, type=Path)
    check = sub.add_parser("check")
    check.add_argument("--config", required=True, type=Path)
    check.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    if args.out.exists():
        parser.error("Output already exists; choose a new directory")
    if args.command == "demo":
        with demo_server() as root:
            config = validate_config({"origin": root, "source_urls": [root + "/start"], "max_targets": 10, "wait_selector": None, "source_urls_are_final": True})
            sources = [{"url": root + "/start", "status": "accepted", "html": (ROOT / "fixtures/start.html").read_text()}]
            report = run_audit(config, sources, HTTPProbe())
            report["mode"] = "local-fixture"
            write_report(args.out, report)
    else:
        config = validate_config(json.loads(args.config.read_text(encoding="utf-8")))
        token = os.environ.get("NSTDATA_API_TOKEN", "").strip()
        if not token:
            parser.error("Set NSTDATA_API_TOKEN in the environment")
        from nstdata_ai_crawl import NstDataClient, NstDataApiError
        sources = []
        with NstDataClient(token, max_response_bytes=2 * MAX_BYTES) as client:
            for url in config["source_urls"]:
                try:
                    sources.append(collect_page(client, url, config["wait_selector"]))
                except NstDataApiError:
                    sources.append({"url": url, "status": "needs_review", "reason": "collection_failed"})
                except ValueError as error:
                    sources.append({"url": url, "status": "needs_review", "reason": str(error)})
        report = run_audit(config, sources, HTTPProbe())
        report["mode"] = "live"
        write_report(args.out, report)
    print(json.dumps(report["counts"], sort_keys=True))
    print("Report: " + str(args.out / "report.md"))
    if args.command == "demo":
        return 0
    return 2 if any(item["status"] == "needs_review" for item in report["sources"]) or any(report["counts"].get(key) for key in ("broken", "needs_review", "not_checked")) else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError) as error:
        raise SystemExit("Could not complete audit: " + type(error).__name__) from None
