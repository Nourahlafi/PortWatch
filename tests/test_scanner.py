"""Run with:  python -m unittest discover -s tests -v   (pytest also works)"""
import socket
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import scanner  # noqa: E402


def free_port() -> int:
    """A port nothing is listening on."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class ParsePortsTests(unittest.TestCase):
    def test_range(self):
        self.assertEqual(scanner.parse_ports("1-5"), [1, 2, 3, 4, 5])

    def test_list_sorted_and_unique(self):
        self.assertEqual(scanner.parse_ports("443,22,80,22"), [22, 80, 443])

    def test_rejects_bad_input(self):
        for bad in ["abc", "0", "70000", "1-", ""]:
            with self.subTest(bad=bad):
                with self.assertRaises(SystemExit):
                    scanner.parse_ports(bad)


class ResolveTargetTests(unittest.TestCase):
    """The safety rules: only your own machine or private networks."""

    def test_allowed_targets(self):
        for ip in ["127.0.0.1", "192.168.1.10", "10.0.0.5"]:
            with self.subTest(ip=ip):
                self.assertEqual(scanner.resolve_target(ip), ip)

    def test_public_ips_refused(self):
        for ip in ["8.8.8.8", "1.1.1.1"]:
            with self.subTest(ip=ip):
                with self.assertRaises(SystemExit):
                    scanner.resolve_target(ip)

    def test_unresolvable_host_refused(self):
        with self.assertRaises(SystemExit):
            scanner.resolve_target("this-host-does-not-exist.invalid")


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen()
        self.open_port = self.server.getsockname()[1]

    def tearDown(self):
        self.server.close()

    def test_detects_open_port(self):
        result = scanner.scan_port("127.0.0.1", self.open_port, 0.5)
        self.assertIsNotNone(result)
        self.assertEqual(result[0], self.open_port)

    def test_detects_closed_port(self):
        self.assertIsNone(scanner.scan_port("127.0.0.1", free_port(), 0.5))

    def test_scan_returns_only_open_ports(self):
        found = scanner.scan("127.0.0.1", [self.open_port, free_port()], 0.3, 10)
        self.assertEqual([r[0] for r in found], [self.open_port])


class ReportTests(unittest.TestCase):
    DB = {
        "23": {"service": "Telnet", "risk": "high", "why": "w", "fix": "f"},
        "80": {"service": "HTTP", "risk": "low", "why": "w", "fix": "f"},
    }

    def test_sorted_by_risk_and_unknown_handled(self):
        fam = socket.AF_INET
        open_ports = [(80, fam, "127.0.0.1"), (23, fam, "127.0.0.1"), (9999, fam, "127.0.0.1")]
        with mock.patch.object(scanner, "grab_banner", return_value=""):
            report = scanner.build_report(open_ports, self.DB, 0.5)
        self.assertEqual([r["port"] for r in report], [23, 80, 9999])
        self.assertEqual(report[-1]["risk"], "unknown")

    def test_compare_scans(self):
        old = {"results": [{"port": 80}, {"port": 22}]}
        new = {"results": [{"port": 80}, {"port": 8080}]}
        self.assertEqual(scanner.compare_scans(old, new), ([8080], [22]))

    def test_html_report_escapes_text(self):
        data = {"target": "<script>x</script>", "ip": "127.0.0.1", "time": "t",
                "ports_scanned": 1,
                "results": [{"port": 1, "service": "<b>", "risk": "low",
                             "why": "<i>", "fix": "f", "banner": "<u>"}]}
        page = scanner.build_html(data)
        self.assertNotIn("<script>x</script>", page)
        self.assertIn("&lt;script&gt;", page)


if __name__ == "__main__":
    unittest.main()
