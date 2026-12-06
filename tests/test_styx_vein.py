import csv
import http.client
import io
import json
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from demo.vulnerable_server import make_server
from styx_vein import __version__, ui
from styx_vein.cli import main
from styx_vein.crawl import Crawler
from styx_vein.engine import (
    BudgetExceeded,
    RequestBudget,
    Scanner,
    ScopeError,
    Target,
    check_scope,
    combine_results,
)
from styx_vein.report import write_csv, write_json, write_markdown, write_sarif


class _ProxyHandler(BaseHTTPRequestHandler):
    """Minimal absolute-form HTTP proxy used to exercise --proxy."""

    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):  # noqa: A002 - stdlib signature
        pass

    def do_GET(self):  # noqa: N802 - stdlib signature
        parts = urlsplit(self.path)
        target = parts.path or "/"
        if parts.query:
            target += "?" + parts.query
        conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=5)
        try:
            conn.request("GET", target)
            response = conn.getresponse()
            body = response.read()
        finally:
            conn.close()
        self.send_response(response.status)
        self.send_header("Content-Type", response.headers.get("Content-Type", "text/html"))
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class LabCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = make_server(0)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def scan(self, path, techniques, data=None, time_sec=1.0, **kwargs):
        target = Target(self.base + path, data=data)
        scanner = Scanner(
            target,
            techniques=techniques,
            threads=2,
            rate=200,
            max_requests=kwargs.pop("max_requests", 300),
            time_sec=time_sec,
            **kwargs,
        )
        return scanner.scan()


class DetectionTests(LabCase):
    def test_error_based_finding(self):
        result = self.scan("/product?id=1", "E")
        self.assertTrue(result.findings)
        finding = result.findings[0]
        self.assertEqual(finding.parameter, "id")
        self.assertEqual(finding.location, "query")
        self.assertEqual(finding.technique, "error")
        self.assertEqual(finding.confidence, "HIGH")
        self.assertIn("sqlite", finding.dbms)

    def test_boolean_based_finding(self):
        result = self.scan("/product?id=1", "B")
        self.assertTrue(result.findings)
        finding = result.findings[0]
        self.assertEqual(finding.parameter, "id")
        self.assertEqual(finding.technique, "boolean")
        self.assertIn(finding.confidence, {"MEDIUM", "HIGH"})

    def test_safe_endpoint_produces_no_finding(self):
        result = self.scan("/safe?id=1", "EB")
        self.assertEqual(result.findings, [])
        self.assertEqual(result.errors, [])

    def test_post_form_detection(self):
        result = self.scan("/login", "E", data="username=admin&password=x")
        self.assertTrue(result.findings)
        self.assertEqual({finding.location for finding in result.findings}, {"body"})

    def test_marker_detection(self):
        result = self.scan("/product?id=1*", "E")
        self.assertTrue(result.findings)
        self.assertEqual(result.findings[0].parameter, "URL*")
        self.assertEqual(result.findings[0].location, "path")

    def test_data_marker_detection(self):
        result = self.scan("/login", "E", data="username=admin*&password=x")
        self.assertTrue(result.findings)
        self.assertEqual(result.findings[0].parameter, "DATA*")
        self.assertEqual(result.findings[0].location, "body")

    def test_time_based_detection(self):
        result = self.scan("/time?id=1", "T", time_sec=0.5)
        self.assertTrue(result.findings)
        finding = result.findings[0]
        self.assertEqual(finding.technique, "time")
        self.assertEqual(finding.confidence, "HIGH")

    def test_budget_stops_the_scan(self):
        result = self.scan("/product?id=1", "E", max_requests=3)
        self.assertEqual(result.requests, 3)
        self.assertEqual(result.findings, [])
        self.assertTrue(any("budget" in error for error in result.errors))

    def test_json_and_csv_reports(self):
        result = self.scan("/product?id=1", "E")
        with tempfile.TemporaryDirectory() as directory:
            json_path = write_json(result, Path(directory) / "out.json")
            csv_path = write_csv(result, Path(directory) / "out.csv")
            payload = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["tool"], "STYX-VEIN")
            self.assertEqual(payload["version"], __version__)
            self.assertTrue(payload["findings"])
            with csv_path.open(encoding="utf-8") as handle:
                rows = list(csv.DictReader(handle))
            self.assertTrue(rows)
            self.assertEqual(rows[0]["parameter"], "id")

    def test_markdown_and_sarif_reports(self):
        result = self.scan("/product?id=1", "E")
        with tempfile.TemporaryDirectory() as directory:
            md_path = write_markdown(result, Path(directory) / "out.md")
            sarif_path = write_sarif(result, Path(directory) / "out.sarif")
            markdown = md_path.read_text(encoding="utf-8")
            self.assertIn("# STYX-VEIN scan report", markdown)
            self.assertIn(self.base + "/product?id=1", markdown)
            self.assertIn("| id |", markdown)

            sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            run = sarif["runs"][0]
            self.assertEqual(run["tool"]["driver"]["name"], "STYX-VEIN")
            self.assertEqual(run["results"][0]["ruleId"], "VEIN-ERROR")
            self.assertEqual(run["results"][0]["level"], "error")
            self.assertEqual(
                run["results"][0]["properties"]["parameter"], "id"
            )


class ProxyTests(LabCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.proxy_server = ThreadingHTTPServer(("127.0.0.1", 0), _ProxyHandler)
        cls.proxy_server.daemon_threads = True
        cls.proxy_thread = threading.Thread(
            target=cls.proxy_server.serve_forever, daemon=True
        )
        cls.proxy_thread.start()
        cls.proxy_url = f"http://127.0.0.1:{cls.proxy_server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.proxy_server.shutdown()
        cls.proxy_server.server_close()
        cls.proxy_thread.join(timeout=2)
        super().tearDownClass()

    def test_scan_through_http_proxy(self):
        result = self.scan("/product?id=1", "E", proxy=self.proxy_url)
        self.assertTrue(result.findings)
        self.assertEqual(result.findings[0].technique, "error")


class CrawlTests(LabCase):
    def test_crawler_discovers_links_and_forms(self):
        crawler = Crawler(
            self.base + "/",
            max_pages=8,
            depth=2,
            budget=RequestBudget(30),
        )
        outcome = crawler.run()
        self.assertGreaterEqual(outcome.pages, 4)
        self.assertFalse(outcome.errors)
        targets = {(target.method, target.raw_url, target.data) for target in outcome.targets}
        self.assertIn(("GET", self.base + "/product?id=1", None), targets)
        self.assertIn(("GET", self.base + "/time?id=1", None), targets)
        self.assertIn(
            ("POST", self.base + "/login", "username=admin&password=x"),
            targets,
        )

    def test_cli_crawl_finds_form_and_link_findings(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = main(
                [
                    "-u",
                    self.base + "/",
                    "--crawl",
                    "--crawl-pages",
                    "6",
                    "--crawl-depth",
                    "1",
                    "--technique",
                    "E",
                    "--max-requests",
                    "120",
                    "--quiet",
                    "--no-color",
                ]
            )
        self.assertEqual(code, 1)
        output = buffer.getvalue()
        self.assertIn("/login", output)
        self.assertIn("/product?id=1", output)

    def test_basic_auth_unlocks_endpoint(self):
        without = main(
            [
                "-u",
                self.base + "/basic?id=1",
                "--technique",
                "E",
                "--quiet",
                "--no-color",
            ]
        )
        self.assertEqual(without, 0)
        with redirect_stdout(io.StringIO()):
            with_auth = main(
                [
                    "-u",
                    self.base + "/basic?id=1",
                    "--auth",
                    "admin:s3cr3t",
                    "--technique",
                    "E",
                    "--quiet",
                    "--no-color",
                ]
            )
        self.assertEqual(with_auth, 1)

    def test_combined_reports_include_targets(self):
        first = Scanner(
            Target(self.base + "/product?id=1"),
            techniques="E",
            threads=1,
            rate=200,
            budget=RequestBudget(50),
        ).scan()
        second = Scanner(
            Target(self.base + "/login", data="username=admin&password=x"),
            techniques="E",
            threads=1,
            rate=200,
            budget=RequestBudget(50),
        ).scan()
        result = combine_results([first, second], target=self.base + "/")
        self.assertEqual(len(result.targets), 2)
        with tempfile.TemporaryDirectory() as directory:
            payload = json.loads(
                write_json(result, Path(directory) / "out.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(len(payload["targets"]), 2)
            self.assertTrue(all(finding["target"] for finding in payload["findings"]))
            markdown = write_markdown(result, Path(directory) / "out.md").read_text(
                encoding="utf-8"
            )
            self.assertIn("## Targets", markdown)
            self.assertIn("| Target |", markdown)


class ScopeAndTargetTests(unittest.TestCase):
    def test_loopback_scope_is_allowed(self):
        self.assertIn("loopback", check_scope("http://127.0.0.1:8799/?id=1"))

    def test_remote_scope_requires_authorization(self):
        with self.assertRaises(ScopeError):
            check_scope("https://example.com/?id=1", [], False)

    def test_remote_scope_requires_allow_host(self):
        with self.assertRaises(ScopeError):
            check_scope("https://example.com/?id=1", [], True)

    def test_remote_scope_matches_allowlist(self):
        scope = check_scope(
            "https://staging.example.test/?id=1",
            ["staging.example.test"],
            True,
        )
        self.assertIn("authorized host", scope)

    def test_target_builds_and_encodes_query(self):
        target = Target("http://127.0.0.1:8799/product?id=1&view=full")
        point = target.points[0]
        _, url, _ = target.build(point, "' AND 1=1")
        self.assertIn("%27", url)
        self.assertIn("view=full", url)
        self.assertNotIn("' AND", url)

    def test_target_marker_baseline_keeps_surrounding_text(self):
        target = Target("http://127.0.0.1:8799/product?id=1*")
        method, url, body = target.baseline_request()
        self.assertEqual(method, "GET")
        self.assertEqual(url, "http://127.0.0.1:8799/product?id=1")
        self.assertIsNone(body)

    def test_target_post_points(self):
        target = Target(
            "http://127.0.0.1:8799/login",
            data="username=admin&password=x",
        )
        self.assertEqual([point.name for point in target.points], ["username", "password"])
        self.assertEqual({point.location for point in target.points}, {"body"})

    def test_no_points_is_an_error(self):
        with self.assertRaises(ValueError):
            Target("http://127.0.0.1:8799/")


class UiAndCliTests(unittest.TestCase):
    def test_banner_has_name(self):
        import io
        from contextlib import redirect_stdout

        buffer = io.StringIO()
        with redirect_stdout(buffer):
            ui.banner()
        self.assertIn("STYX", buffer.getvalue())
        self.assertIn("VEIN", buffer.getvalue())

    def test_version_flag(self):
        with self.assertRaises(SystemExit) as caught:
            main(["--version"])
        self.assertEqual(caught.exception.code, 0)

    def test_help_flag(self):
        with self.assertRaises(SystemExit) as caught:
            main(["--help"])
        self.assertEqual(caught.exception.code, 0)

    def test_cli_refuses_remote_without_authorization(self):
        code = main(["-u", "https://example.com/?id=1", "--quiet", "--no-color"])
        self.assertEqual(code, 2)

    def test_budget_class(self):
        budget = RequestBudget(2)
        budget.take()
        budget.take()
        with self.assertRaises(BudgetExceeded):
            budget.take()

    def test_cli_rejects_bad_header(self):
        code = main(
            ["-u", "http://127.0.0.1:8799/?id=1", "--header", "bad", "--quiet", "--no-color"]
        )
        self.assertEqual(code, 2)

    def test_cli_rejects_non_http_proxy(self):
        with self.assertRaises(SystemExit) as caught:
            main(
                [
                    "-u",
                    "http://127.0.0.1:8799/?id=1",
                    "--proxy",
                    "socks5://127.0.0.1:9050",
                    "--quiet",
                    "--no-color",
                ]
            )
        self.assertEqual(caught.exception.code, 2)

    def test_turbo_is_loopback_only(self):
        code = main(
            [
                "-u",
                "https://example.com/?id=1",
                "--authorized",
                "--allow-host",
                "example.com",
                "--turbo",
                "--quiet",
                "--no-color",
            ]
        )
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
