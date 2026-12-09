import sys
import os
import unittest
from typing import List, Dict

# Ensure the src package is importable when tests are run from the repository root
repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if repo_root not in sys.path:
    sys.path.insert(0, repo_root)

from src.probe_evidence import (
    classify_evidence,
    summarize_verdicts,
    DEFAULT_CONFIG,
)

class TestClassifyEvidence(unittest.TestCase):
    def test_verified_tls(self):
        ev = {"connect_ok": True, "connect_ms": 10.0, "banner": None,
              "tls_ok": True, "error": None}
        res = classify_evidence(ev)
        self.assertEqual(res["verdict"], "verified_tls")
        self.assertEqual(res["confidence"], 1.0)
        self.assertIn("TLS handshake succeeded", res["reasons"])

    def test_verified_banner(self):
        ev = {"connect_ok": True, "connect_ms": 20.0,
              "banner": "SSH-2.0-OpenSSH_8.2", "tls_ok": None, "error": None}
        res = classify_evidence(ev)
        self.assertEqual(res["verdict"], "verified_banner")
        self.assertEqual(res["confidence"], 1.0)
        self.assertIn("Banner received", res["reasons"])

    def test_refused_error(self):
        ev = {"connect_ok": False, "connect_ms": None, "banner": None,
              "tls_ok": None, "error": "refused"}
        res = classify_evidence(ev)
        self.assertEqual(res["verdict"], "refused")
        self.assertEqual(res["confidence"], 1.0)

    def test_timeout_error(self):
        ev = {"connect_ok": False, "connect_ms": None, "banner": None,
              "tls_ok": None, "error": "timeout"}
        res = classify_evidence(ev)
        self.assertEqual(res["verdict"], "unreachable_timeout")
        self.assertEqual(res["confidence"], 1.0)

    def test_contradictory_error_and_success(self):
        ev = {"connect_ok": True, "connect_ms": 5.0,
              "banner": None, "tls_ok": None, "error": "refused"}
        res = classify_evidence(ev)
        self.assertEqual(res["verdict"], "contradictory")
        self.assertEqual(res["confidence"], 0.0)
        self.assertTrue(any("error present but connect_ok is True" in r for r in res["reasons"]))

    def test_contradictory_banner_with_error(self):
        ev = {"connect_ok": None, "connect_ms": None,
              "banner": "FTP", "tls_ok": None, "error": "reset"}
        res = classify_evidence(ev)
        self.assertEqual(res["verdict"], "contradictory")
        self.assertTrue(any("error present but banner received" in r for r in res["reasons"]))

    def test_contradictory_connect_false_but_banner(self):
        ev = {"connect_ok": False, "connect_ms": None,
              "banner": "POP3", "tls_ok": None, "error": None}
        res = classify_evidence(ev)
        self.assertEqual(res["verdict"], "contradictory")

    def test_connect_only_untrusted_normal_speed(self):
        ev = {"connect_ok": True, "connect_ms": 15.0,
              "banner": None, "tls_ok": None, "error": None}
        res = classify_evidence(ev)
        self.assertEqual(res["verdict"], "connect_only_untrusted")
        self.assertEqual(res["confidence"], 0.8)
        self.assertIn("no banner/TLS", res["reasons"][0])

    def test_connect_only_untrusted_fast(self):
        ev = {"connect_ok": True, "connect_ms": 0.5,
              "banner": None, "tls_ok": None, "error": None}
        res = classify_evidence(ev, config={"suspicious_connect_ms": 1.0})
        self.assertEqual(res["verdict"], "connect_only_untrusted")
        self.assertEqual(res["confidence"], 0.4)
        self.assertIn("suspected local intercept due to fast connect", res["reasons"])

    def test_insufficient_evidence(self):
        ev = {"connect_ok": None, "connect_ms": None,
              "banner": None, "tls_ok": None, "error": None}
        res = classify_evidence(ev)
        self.assertEqual(res["verdict"], "insufficient_evidence")
        self.assertEqual(res["confidence"], 0.0)

    def test_invalid_evidence_type(self):
        with self.assertRaises(ValueError):
            classify_evidence("not a dict")  # type: ignore

    def test_invalid_field_type(self):
        ev = {"connect_ok": "yes", "connect_ms": None,
              "banner": None, "tls_ok": None, "error": None}
        with self.assertRaises(ValueError):
            classify_evidence(ev)

    def test_negative_connect_ms(self):
        ev = {"connect_ok": True, "connect_ms": -1,
              "banner": None, "tls_ok": None, "error": None}
        with self.assertRaises(ValueError):
            classify_evidence(ev)

    def test_invalid_error_value(self):
        ev = {"connect_ok": False, "connect_ms": None,
              "banner": None, "tls_ok": None, "error": "unknown"}
        with self.assertRaises(ValueError):
            classify_evidence(ev)

    def test_custom_config_invalid(self):
        ev = {"connect_ok": True, "connect_ms": 0.5,
              "banner": None, "tls_ok": None, "error": None}
        with self.assertRaises(ValueError):
            classify_evidence(ev, config={"suspicious_connect_ms": -0.1})

    def test_summarize_basic(self):
        results = [
            {"verdict": "verified_tls"},
            {"verdict": "verified_banner"},
            {"verdict": "refused"},
            {"verdict": "connect_only_untrusted"},
        ]
        summary = summarize_verdicts(results)
        self.assertEqual(summary["total"], 4)
        self.assertEqual(summary["counts"]["verified_tls"], 1)
        self.assertEqual(summary["counts"]["verified_banner"], 1)
        self.assertEqual(summary["counts"]["refused"], 1)
        self.assertEqual(summary["counts"]["connect_only_untrusted"], 1)
        self.assertAlmostEqual(summary["verified_ratio"], 0.5)

    def test_summarize_no_results(self):
        summary = summarize_verdicts([])
        self.assertEqual(summary["total"], 0)
        self.assertEqual(summary["counts"], {})
        self.assertEqual(summary["verified_ratio"], 0.0)

    def test_summarize_invalid_input(self):
        with self.assertRaises(ValueError):
            summarize_verdicts("not a list")  # type: ignore
        with self.assertRaises(ValueError):
            summarize_verdicts([{"no_verdict": "x"}])

    def test_banner_whitespace_is_ignored(self):
        ev = {"connect_ok": True, "connect_ms": 10,
              "banner": "   \t\n  ", "tls_ok": None, "error": None}
        res = classify_evidence(ev)
        self.assertEqual(res["verdict"], "connect_only_untrusted")

    def test_tls_false_with_banner(self):
        ev = {"connect_ok": True, "connect_ms": 12,
              "banner": "SMTP", "tls_ok": False, "error": None}
        res = classify_evidence(ev)
        self.assertEqual(res["verdict"], "verified_banner")

    def test_error_none_but_tls_true(self):
        ev = {"connect_ok": None, "connect_ms": None,
              "banner": None, "tls_ok": True, "error": None}
        res = classify_evidence(ev)
        self.assertEqual(res["verdict"], "verified_tls")

    def test_error_none_but_connect_false_and_no_banner(self):
        ev = {"connect_ok": False, "connect_ms": None,
              "banner": None, "tls_ok": None, "error": None}
        res = classify_evidence(ev)
        self.assertEqual(res["verdict"], "insufficient_evidence")

    def test_error_refused_but_connect_true_is_contradictory(self):
        ev = {"connect_ok": True, "connect_ms": 5,
              "banner": None, "tls_ok": None, "error": "refused"}
        res = classify_evidence(ev)
        self.assertEqual(res["verdict"], "contradictory")

class TestStrictValidation(unittest.TestCase):
    def test_connect_ok_int_rejected(self):
        with self.assertRaises(ValueError):
            classify_evidence({"connect_ok": 1})

    def test_tls_ok_int_rejected(self):
        with self.assertRaises(ValueError):
            classify_evidence({"tls_ok": 0})

    def test_connect_ms_bool_rejected(self):
        with self.assertRaises(ValueError):
            classify_evidence({"connect_ok": True, "connect_ms": True})

    def test_config_bool_rejected(self):
        with self.assertRaises(ValueError):
            classify_evidence(
                {"connect_ok": True}, config={"suspicious_connect_ms": True}
            )

    def test_reset_error_reason_not_no_evidence(self):
        res = classify_evidence({"connect_ok": False, "error": "reset"})
        self.assertEqual(res["verdict"], "insufficient_evidence")
        self.assertIn("reset", res["reasons"][0])

    def test_summarize_non_str_verdict_rejected(self):
        with self.assertRaises(ValueError):
            summarize_verdicts([{"verdict": 42}])

    def test_connect_only_reason_present(self):
        res = classify_evidence({"connect_ok": True, "connect_ms": 25.0})
        self.assertEqual(res["verdict"], "connect_only_untrusted")
        self.assertTrue(res["reasons"])


if __name__ == "__main__":
    unittest.main()
