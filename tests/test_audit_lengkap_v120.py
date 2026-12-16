"""Unit test untuk modul audit tambahan ModernScanWeb v1.2.0."""

import unittest
from unittest.mock import patch

from engine.checks import (
    check_cloaking_googlebot,
    check_compliance_indicators,
    check_dnssec_caa,
    check_forms_mixed_ratelimit,
    check_search_exposure,
)
from engine.http_client import Resp


class TestAuditLengkapV120(unittest.TestCase):
    def test_forms_mixed_ratelimit_detects_issues(self):
        html = (
            '<html><head><script src="http://cdn.example.com/a.js"></script></head>'
            '<body><form method="POST" action="http://example.com/login">'
            '<input type="password" name="pw"></form></body></html>'
        )
        fake_resp = Resp(200, {}, html, "https://example.com/")
        with patch("engine.checks.forms.fetch_url", return_value=fake_resp):
            res = check_forms_mixed_ratelimit("https://example.com/")
        self.assertEqual(res["status"], "OK")
        details = " ".join(f["detail"] for f in res["findings"])
        self.assertIn("Mixed Content aktif", details)
        self.assertIn("CSRF", details)
        self.assertIn("HTTP polos", details)
        self.assertIn("Rate Limiting", details)

    def test_compliance_indicators_http_and_missing_privacy(self):
        html = '<html><body><input name="cardnumber"></body></html>'
        fake_resp = Resp(200, {"Set-Cookie": "sid=abc"}, html, "http://toko.test/")
        with patch("engine.checks.compliance.fetch_url", return_value=fake_resp):
            res = check_compliance_indicators("http://toko.test/", "http")
        self.assertEqual(res["status"], "OK")
        sevs = {f["severity"] for f in res["findings"]}
        self.assertIn("CRITICAL", sevs)
        # HTTP tanpa TLS tidak boleh dihukum dua kali: penaltinya hanya di modul TLS.
        self.assertNotIn("HIGH", sevs)
        self.assertIn("INFO", sevs)

    def test_cloaking_googlebot_detects_title_diff(self):
        r1 = Resp(200, {}, "<html><title>Toko Resmi</title><body>Normal</body></html>", "https://site.test/")
        r2 = Resp(200, {}, "<html><title>Promo Spam</title><body>Spam</body></html>", "https://site.test/")
        with patch("engine.checks.cloaking.fetch_url", side_effect=[r1, r2]):
            res = check_cloaking_googlebot("https://site.test/")
        self.assertEqual(res["status"], "OK")
        self.assertTrue(any("Judul halaman berbeda" in f["detail"] for f in res["findings"]))

    def test_search_exposure_detects_robots_leak(self):
        r_rob = Resp(200, {}, "User-agent: *\nDisallow: /admin\nDisallow: /backup\n", "https://site.test/robots.txt")
        r_map = Resp(404, {}, "", "https://site.test/sitemap.xml")
        with patch("engine.checks.seo.fetch_url", side_effect=[r_rob, r_map]):
            res = check_search_exposure("https://site.test/")
        self.assertEqual(res["status"], "OK")
        self.assertTrue(any("robots.txt mencantumkan path sensitif" in f["detail"] for f in res["findings"]))

    def test_dnssec_caa_detects_missing(self):
        with patch("engine.checks.dns_checks.doh_query", side_effect=[
            {"AD": False, "Answer": []},
            {"Answer": []},
            {"Answer": [{"type": 2, "data": "ns1.example.com."}]},
        ]):
            res = check_dnssec_caa("example.com")
        self.assertEqual(res["status"], "OK")
        details = " ".join(f["detail"] for f in res["findings"])
        self.assertIn("DNSSEC belum aktif", details)
        self.assertIn("CAA", details)
        self.assertIn("Name Server", details)



    def test_google_dork_and_directory_listing(self):
        from engine.checks import check_google_dork_exposure
        r_idx = Resp(200, {}, "<html><title>Index of /uploads/</title><body>Parent Directory</body></html>", "https://site.test/uploads/")
        r_404 = Resp(404, {}, "", "https://site.test/other/")
        with patch("engine.checks.seo.fetch_url", side_effect=[r_idx] + [r_404] * 6):
            res = check_google_dork_exposure("site.test", "https://site.test/")
        self.assertEqual(res["status"], "OK")
        details = " ".join(f["detail"] for f in res["findings"])
        self.assertIn("Directory Listing terbuka", details)
        self.assertIn("Google Dork", details)
        self.assertIn("site:site.test", res["output"])

    def test_scanner_json_deduplication(self):
        import json, tempfile
        from pathlib import Path
        # Import only the pure helper logic without requiring sqlalchemy/fastapi
        payload = {
            "findings": [{"severity": "MEDIUM", "module": "Header", "detail": "CSP hilang"}],
            "modules": [{"name": "Header", "findings": [{"severity": "MEDIUM", "module": "Header", "detail": "CSP hilang"}]}],
        }
        with tempfile.TemporaryDirectory() as td:
            jp = Path(td) / "report.json"
            jp.write_text(json.dumps(payload), encoding="utf-8")
            # Execute _extract_findings_from_json logic via AST/exec check
            src = Path("app/scanner.py").read_text(encoding="utf-8")
            ns = {"Path": Path, "json": json}
            fn_code = src[src.index("def _extract_findings_from_json"):src.index("async def run_scan_job")]
            exec(fn_code, ns)
            extracted = ns["_extract_findings_from_json"](jp)
            self.assertEqual(len(extracted), 1)


if __name__ == "__main__":
    unittest.main()
