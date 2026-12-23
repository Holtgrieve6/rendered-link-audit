import importlib.util
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import audit


def response(status=200, html='<h1 id="ok">Hello</h1>', **extra):
    return dict(http_status=status, html=html, html_type=True, partial=False, **extra)


class LinkTests(unittest.TestCase):
    def setUp(self):
        self.config = audit.validate_config({"origin": "https://docs.example", "source_urls": ["https://docs.example/start"], "max_targets": 20, "wait_selector": "main", "source_urls_are_final": True})

    def run_html(self, html, probe):
        return audit.run_audit(self.config, [{"url": self.config["source_urls"][0], "status": "accepted", "html": html}], probe)

    def test_config_blocks_cross_origin_sources_and_queries(self):
        for url in ("https://elsewhere.example/", "https://docs.example/?key=private", "https://name:secret@docs.example/", "https://docs.example/#anchor"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                audit.validate_config(dict(self.config, source_urls=[url]))

    def test_limit_validation(self):
        for value in (0, 41, True, 2.5):
            with self.subTest(value=value), self.assertRaises(ValueError):
                audit.validate_config(dict(self.config, max_targets=value))

    def test_source_final_url_confirmation_required_and_reported(self):
        for value in (False, None, "true", 1):
            with self.subTest(value=value), self.assertRaises(ValueError):
                audit.validate_config(dict(self.config, source_urls_are_final=value))
        report = self.run_html('<a href="next">Next</a>', lambda _: response())
        self.assertEqual(report["sources"][0]["source_url_evidence"], "requested_source_url_assumed_final")
        self.assertFalse(report["source_url_policy"]["source_final_url_verified_by_tool"])
        self.assertFalse(report["source_url_policy"]["source_redirects_supported"])

    def test_found_and_unobserved_fragment(self):
        found = audit.probe_target("https://docs.example/guide#ok", audit.origin(self.config["origin"]), lambda _: response())
        missing = audit.probe_target("https://docs.example/guide#later", audit.origin(self.config["origin"]), lambda _: response())
        self.assertEqual(found["status"], "ok")
        self.assertEqual(missing["status"], "needs_review")
        self.assertEqual(missing["reason"], "fragment_not_observed")

    def test_encoded_fragment_and_legacy_name(self):
        item = audit.probe_target("https://docs.example/guide#hello%20world", audit.origin(self.config["origin"]), lambda _: response(html='<a name="hello world"></a>'))
        self.assertEqual(item["fragment"], "found")

    def test_http_outcomes(self):
        for code, expected in ((404, "broken"), (410, "broken"), (403, "needs_review"), (429, "needs_review"), (500, "needs_review"), (204, "ok")):
            with self.subTest(code=code):
                item = audit.probe_target("https://docs.example/guide", audit.origin(self.config["origin"]), lambda _, code=code: response(code))
                self.assertEqual(item["status"], expected)

    def test_request_failure_is_uncertain(self):
        item = audit.probe_target("https://docs.example/guide", audit.origin(self.config["origin"]), lambda _: {"error": "timeout"})
        self.assertEqual(item["status"], "needs_review")

    def test_redirect_preserves_fragment(self):
        def probe(url):
            return response(302, location="/guide") if url.endswith("/old") else response()
        item = audit.probe_target("https://docs.example/old#ok", audit.origin(self.config["origin"]), probe)
        self.assertEqual(item["status"], "redirect")
        self.assertEqual(item["fragment"], "found")
        self.assertEqual(len(item["redirects"]), 1)

    def test_redirect_outside_origin_not_requested(self):
        calls = []
        def probe(url):
            calls.append(url)
            return response(302, location="https://outside.example/")
        item = audit.probe_target("https://docs.example/old", audit.origin(self.config["origin"]), probe)
        self.assertEqual(item["reason"], "redirect_outside_origin")
        self.assertEqual(calls, ["https://docs.example/old"])

    def test_redirect_loop_bounded(self):
        calls = []
        def probe(url):
            calls.append(url)
            return response(302, location="/start")
        item = audit.probe_target("https://docs.example/start", audit.origin(self.config["origin"]), probe)
        self.assertEqual(item["reason"], "redirect_loop")
        self.assertEqual(len(calls), 1)

    def test_external_and_sensitive_query_never_requested(self):
        def forbidden(_):
            raise AssertionError("Must not request this target")
        report = self.run_html('<a href="https://outside.example/">Out</a><a href="/guide?key=PRIVATE_VALUE">Secret</a><a href="file:///etc/passwd">File</a>', forbidden)
        self.assertEqual(report["counts"], {"not_checked": 3})
        self.assertNotIn("PRIVATE_VALUE", json.dumps(report))

    def test_target_dedupe_and_limit_are_reported(self):
        self.config["max_targets"] = 1
        calls = []
        def probe(url):
            calls.append(url)
            return response()
        report = self.run_html('<a href="/a">A</a><a href="/a">A again</a><a href="/b">B</a>', probe)
        self.assertEqual(report["counts"], {"not_checked": 1, "ok": 2})
        self.assertEqual(calls, ["https://docs.example/a"])

    def test_external_base_is_source_gap(self):
        report = self.run_html('<base href="https://outside.example/"><a href="guide">x</a>', lambda _: response())
        self.assertEqual(report["sources"][0]["reason"], "disallowed_base")
        self.assertEqual(report["links"], [])

    def test_same_origin_base_resolves(self):
        calls = []
        def probe(url):
            calls.append(url)
            return response()
        self.run_html('<base href="/reference/"><a href="guide">x</a>', probe)
        self.assertEqual(calls, ["https://docs.example/reference/guide"])

    def test_missing_source_retained(self):
        report = audit.run_audit(self.config, [{"url": "https://docs.example/start", "status": "needs_review", "reason": "collection_failed"}], lambda _: response())
        self.assertEqual(report["sources"][0]["status"], "needs_review")
        self.assertEqual(report["links"], [])

    def test_partial_anchor_body_uncertain(self):
        item = audit.probe_target("https://docs.example/guide#ok", audit.origin(self.config["origin"]), lambda _: dict(response(), partial=True))
        self.assertEqual(item["reason"], "fragment_body_unavailable")

    def test_existing_output_preserved(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder)
            sentinel = output / "keep.txt"
            sentinel.write_text("keep")
            with self.assertRaises(FileExistsError):
                audit.write_report(output, {})
            self.assertEqual(sentinel.read_text(), "keep")

    def test_real_loopback_demo(self):
        with audit.demo_server() as root:
            config = dict(self.config, origin=root, source_urls=[root + "/start"])
            report = audit.run_audit(config, [{"url": root + "/start", "status": "accepted", "html": (ROOT / "fixtures/start.html").read_text()}], audit.HTTPProbe())
        self.assertEqual(report["counts"], {"broken": 1, "needs_review": 2, "not_checked": 2, "ok": 1, "redirect": 1})


@unittest.skipUnless(importlib.util.find_spec("nstdata_ai_crawl"), "Install requirements.txt to run SDK integration")
class SDKIntegrationTests(unittest.TestCase):
    def test_actual_sdk_posts_and_resolves_html_reference(self):
        from nstdata_ai_crawl import NstDataClient
        calls = []
        html = '<main><a href="/guide">Guide</a></main>'
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                calls.append((self.command, self.path, body))
                envelope = {"err": False, "code": 200, "data": {"success": True, "status": "completed", "data": {"htmlRef": "original-fixture", "truncated": False, "metadata": {"statusCode": 200}}}}
                raw = json.dumps(envelope).encode()
                self.send_response(200); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
            def do_GET(self):
                calls.append((self.command, self.path, None))
                raw = html.encode()
                self.send_response(200); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
        try:
            with NstDataClient("fixture-token", base_url="http://127.0.0.1:" + str(server.server_port)) as client:
                result = audit.collect_page(client, "https://docs.example/start", "main")
            self.assertEqual(result["html"], html)
            self.assertEqual(calls[0][0:2], ("POST", "/api/v1/crawl/scrape"))
            self.assertEqual(calls[0][2]["formats"], ["html"])
            self.assertEqual(calls[0][2]["jsRender"], {"waitForSelector": "main"})
            self.assertEqual(calls[1][1], "/api/v1/crawl/storage/read?st=original-fixture")
        finally:
            server.shutdown(); server.server_close(); thread.join(timeout=5)

    def test_unknown_truncation_not_accepted(self):
        from nstdata_ai_crawl import ScrapeDataDto, PageMetadataDto, TaskResultResponseDto
        data = ScrapeDataDto(metadata=PageMetadataDto(statusCode=200))
        data._html = "<main>Fixture</main>"
        class Client:
            def submit_scrape_task_sync(self, _):
                return TaskResultResponseDto(data=data, success=True, status="completed")
        with self.assertRaisesRegex(ValueError, "source_completeness_unknown"):
            audit.collect_page(Client(), "https://docs.example/start")


if __name__ == "__main__":
    unittest.main()
