import csv
import json
import tempfile
import threading
import unittest
from pathlib import Path

from demo.vulnerable_server import make_server
from styx_vein import __version__, ui
from styx_vein.cli import main
from styx_vein.engine import (
    BudgetExceeded,
    RequestBudget,
    Scanner,
    ScopeError,
    Target,
    check_scope,
)
from styx_vein.report import write_csv, write_json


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
