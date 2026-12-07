"""EU CRA (EU) 2024/2847 SBOM/VEX Conformance & Adversarial Fuzz Suite."""

from __future__ import annotations

import base64
import copy
import json
import math
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest

from adapters.eu_cra_sbom_seal import (
    ADAPTER_NAME,
    COUNTERPARTY_ROLE,
    PRIMARY_ROLE,
    build_sample_cra_package,
    evaluate_cra_package,
    parse_sbom_document,
    seal_cra_attestation,
    verify_cra_bundle,
)
from sovereign_core.attest import canonical_json, sha256_hex
from sovereign_core.cosign import (
    _counterparty_envelope_bytes,
    _primary_envelope_bytes,
    countersign_attestation,
    ensure_named_ed25519_keypair,
    initiate_cosign,
    sign_bytes_ed25519,
    verify_bytes_ed25519,
    verify_ledger_chain,
)


def _recompute_primary_sig(cert: dict, priv_key_path: Path) -> dict:
    """Helper to re-sign primary envelope with a specific private key for adversarial tests."""
    p_env = _primary_envelope_bytes(cert)
    cert["primary"]["envelope_sha256"] = sha256_hex(p_env)
    cert["primary"]["signature_b64"] = sign_bytes_ed25519(p_env, priv_key_path)
    return cert


def _recompute_counterparty_sig(cert: dict, priv_key_path: Path) -> dict:
    """Helper to re-sign counterparty envelope with a specific private key for adversarial tests."""
    cp_env = _counterparty_envelope_bytes(cert)
    cert["counterparty"]["envelope_sha256"] = sha256_hex(cp_env)
    cert["counterparty"]["signature_b64"] = sign_bytes_ed25519(cp_env, priv_key_path)
    return cert


class TestSBOMConformanceAndMalformedComponents(unittest.TestCase):
    def test_valid_cyclonedx_15_16_nested_and_spdx_22_23(self):
        pkg_cdx = build_sample_cra_package(sbom_format="cyclonedx")
        ev_cdx = evaluate_cra_package(pkg_cdx)
        self.assertTrue(ev_cdx["cra_pass"], ev_cdx["blockers"])
        self.assertEqual(ev_cdx["payload"]["sbom_format"], "CycloneDX/1.5")
        self.assertEqual(ev_cdx["payload"]["sbom_component_count"], 3)

        # CycloneDX 1.6 with nested components
        pkg_cdx16 = copy.deepcopy(pkg_cdx)
        pkg_cdx16["sbom"]["specVersion"] = "1.6"
        pkg_cdx16["sbom"]["components"][0]["components"] = [
            {"type": "library", "name": "zlib", "version": "1.3.1", "purl": "pkg:generic/zlib@1.3.1"}
        ]
        ev_16 = evaluate_cra_package(pkg_cdx16)
        self.assertTrue(ev_16["cra_pass"], ev_16["blockers"])
        self.assertEqual(ev_16["payload"]["sbom_component_count"], 4)

        # SPDX 2.3 and SPDX 2.2
        pkg_spdx23 = build_sample_cra_package(sbom_format="spdx")
        ev_spdx23 = evaluate_cra_package(pkg_spdx23)
        self.assertTrue(ev_spdx23["cra_pass"], ev_spdx23["blockers"])
        self.assertEqual(ev_spdx23["payload"]["sbom_format"], "SPDX-2.3")

        pkg_spdx22 = copy.deepcopy(pkg_spdx23)
        pkg_spdx22["sbom"]["spdxVersion"] = "SPDX-2.2"
        ev_spdx22 = evaluate_cra_package(pkg_spdx22)
        self.assertTrue(ev_spdx22["cra_pass"], ev_spdx22["blockers"])

    def test_merkle_root_order_invariance_and_tamper_sensitivity(self):
        pkg = build_sample_cra_package(sbom_format="cyclonedx")
        r1 = parse_sbom_document(pkg["sbom"])["sbom_merkle_root"]

        reordered = copy.deepcopy(pkg["sbom"])
        reordered["components"] = list(reversed(reordered["components"]))
        r2 = parse_sbom_document(reordered)["sbom_merkle_root"]
        self.assertEqual(r1, r2)

        tampered = copy.deepcopy(pkg["sbom"])
        tampered["components"][0]["version"] = "3.4.2"
        r3 = parse_sbom_document(tampered)["sbom_merkle_root"]
        self.assertNotEqual(r1, r3)

    def test_malformed_components_and_types_blocked(self):
        base = build_sample_cra_package(sbom_format="cyclonedx")

        # Non-mapping elements inside components
        for bad_elem in (None, 42, "openssl", ["list"]):
            pkg = copy.deepcopy(base)
            pkg["sbom"]["components"].append(bad_elem)
            ev = evaluate_cra_package(pkg)
            self.assertFalse(ev["cra_pass"])
            self.assertTrue(any(b.startswith("MALFORMED_SBOM_COMPONENTS:") for b in ev["blockers"]))

        # Non-list components / packages
        pkg_bad_list = copy.deepcopy(base)
        pkg_bad_list["sbom"]["components"] = {"name": "openssl"}
        ev_bad_list = evaluate_cra_package(pkg_bad_list)
        self.assertFalse(ev_bad_list["cra_pass"])
        self.assertIn("MALFORMED_SBOM_STRUCTURE:components_not_list", ev_bad_list["blockers"])

        pkg_spdx_bad = build_sample_cra_package(sbom_format="spdx")
        pkg_spdx_bad["sbom"]["packages"] = "invalid"
        ev_spdx_bad = evaluate_cra_package(pkg_spdx_bad)
        self.assertFalse(ev_spdx_bad["cra_pass"])
        self.assertIn("MALFORMED_SBOM_STRUCTURE:packages_not_list", ev_spdx_bad["blockers"])

        # Missing / empty / whitespace / control-char / non-string component names
        for bad_name in ("", "   ", "bad\x00name", "bad\nname", 123, None):
            pkg = copy.deepcopy(base)
            pkg["sbom"]["components"][0]["name"] = bad_name
            ev = evaluate_cra_package(pkg)
            self.assertFalse(ev["cra_pass"])
            self.assertTrue(any(b.startswith("MALFORMED_SBOM_COMPONENTS:") for b in ev["blockers"]))

        # Invalid or missing CycloneDX component type
        for bad_type in ("", "not-a-cdx-type", 99, None):
            pkg = copy.deepcopy(base)
            pkg["sbom"]["components"][0]["type"] = bad_type
            ev = evaluate_cra_package(pkg)
            self.assertFalse(ev["cra_pass"])
            self.assertTrue(any(b.startswith("MALFORMED_SBOM_COMPONENTS:") for b in ev["blockers"]))

    def test_unpinned_placeholder_versions_and_non_string_versions_blocked(self):
        base_cdx = build_sample_cra_package(sbom_format="cyclonedx")
        for tok in ("", "  ", None, "NOASSERTION", "NONE", "unknown", "latest", "*", "TBD", "n/a", "unpinned"):
            pkg = copy.deepcopy(base_cdx)
            pkg["sbom"]["components"][0]["version"] = tok
            ev = evaluate_cra_package(pkg)
            self.assertFalse(ev["cra_pass"], f"Expected unpinned blocker for token={tok!r}")
            self.assertTrue(any(b.startswith("UNPINNED_SBOM_VERSIONS:") for b in ev["blockers"]))

        # Non-string version & control characters
        for bad_ver in (123, ["1.0"], "1.0\x00evil"):
            pkg = copy.deepcopy(base_cdx)
            pkg["sbom"]["components"][0]["version"] = bad_ver
            ev = evaluate_cra_package(pkg)
            self.assertFalse(ev["cra_pass"])
            self.assertTrue(any(b.startswith("MALFORMED_SBOM_COMPONENTS:") for b in ev["blockers"]))

        # SPDX versionInfo placeholder
        pkg_spdx = build_sample_cra_package(sbom_format="spdx")
        pkg_spdx["sbom"]["packages"][0]["versionInfo"] = "NOASSERTION"
        ev_spdx = evaluate_cra_package(pkg_spdx)
        self.assertFalse(ev_spdx["cra_pass"])
        self.assertTrue(any(b.startswith("UNPINNED_SBOM_VERSIONS:") for b in ev_spdx["blockers"]))

    def test_malformed_purls_spdx_externalrefs_spec_versions_and_nesting_bomb(self):
        base = build_sample_cra_package(sbom_format="cyclonedx")

        for bad_purl in ("not-a-purl", "pkg:/missing-type", "pkg:generic/foo bar", "pkg:generic/foo\x07", 999):
            pkg = copy.deepcopy(base)
            pkg["sbom"]["components"][0]["purl"] = bad_purl
            ev = evaluate_cra_package(pkg)
            self.assertFalse(ev["cra_pass"])
            self.assertTrue(any(b.startswith("MALFORMED_SBOM_PURL:") for b in ev["blockers"]))

        # Malformed SPDX externalRefs
        pkg_spdx = build_sample_cra_package(sbom_format="spdx")
        pkg_spdx["sbom"]["packages"][0]["externalRefs"] = "not-a-list"
        ev_spdx = evaluate_cra_package(pkg_spdx)
        self.assertFalse(ev_spdx["cra_pass"])
        self.assertTrue(any(b.startswith("MALFORMED_SBOM_COMPONENTS:") for b in ev_spdx["blockers"]))

        # Unsupported spec versions
        for bad_spec in ("1.2", "1.4", "", None):
            pkg = copy.deepcopy(base)
            pkg["sbom"]["specVersion"] = bad_spec
            ev = evaluate_cra_package(pkg)
            self.assertFalse(ev["cra_pass"])
            self.assertTrue(any(b.startswith("UNSUPPORTED_SBOM_SPEC_VERSION:") for b in ev["blockers"]))

        for bad_spdx in ("SPDX-", "SPDX-1.0", "SPDX-9.9"):
            pkg = build_sample_cra_package(sbom_format="spdx")
            pkg["sbom"]["spdxVersion"] = bad_spdx
            ev = evaluate_cra_package(pkg)
            self.assertFalse(ev["cra_pass"])
            self.assertTrue(any(b.startswith("UNSUPPORTED_SBOM_SPEC_VERSION:") for b in ev["blockers"]))

        # Deeply nested CycloneDX components (> 16 levels)
        pkg_bomb = copy.deepcopy(base)
        cursor = pkg_bomb["sbom"]["components"][0]
        for i in range(18):
            child = {"type": "library", "name": f"nested-{i}", "version": "1.0.0", "purl": f"pkg:generic/nested-{i}@1.0.0"}
            cursor["components"] = [child]
            cursor = child
        ev_bomb = evaluate_cra_package(pkg_bomb)
        self.assertFalse(ev_bomb["cra_pass"])
        self.assertIn("MALFORMED_SBOM_STRUCTURE:max_nesting_depth_exceeded", ev_bomb["blockers"])

        # Duplicate components produce warning without false failure
        pkg_dup = copy.deepcopy(base)
        pkg_dup["sbom"]["components"].append(copy.deepcopy(pkg_dup["sbom"]["components"][0]))
        ev_dup = evaluate_cra_package(pkg_dup)
        self.assertTrue(ev_dup["cra_pass"], ev_dup["blockers"])
        self.assertIn("SBOM_DUPLICATE_COMPONENTS:1", ev_dup["warnings"])


class TestVEXAndMissingCVEStatus(unittest.TestCase):
    def test_missing_or_invalid_vex_status_blocked_across_severities(self):
        base = build_sample_cra_package()
        for cvss in (4.0, 7.5, 9.8):
            for bad_vex in (None, "", "   ", 123, "wontfix", "ignored", "waived"):
                pkg = copy.deepcopy(base)
                vuln = {"cve_id": "CVE-2026-22222", "cvss_score": cvss, "actively_exploited": False}
                if bad_vex is not None:
                    vuln["vex_status"] = bad_vex
                pkg["vulnerabilities"] = [vuln]
                ev = evaluate_cra_package(pkg)
                self.assertFalse(ev["cra_pass"], f"Expected failure for cvss={cvss}, vex={bad_vex!r}")
                self.assertIn("MISSING_OR_INVALID_VEX_STATUS:CVE-2026-22222", ev["blockers"])
                self.assertEqual(ev["payload"]["missing_vex_status_count"], 1)

    def test_not_affected_requires_justification_and_kev_requires_canonical_justification(self):
        base = build_sample_cra_package()

        # Non-KEV not_affected without justification or impact_statement -> blocked
        pkg_no_just = copy.deepcopy(base)
        pkg_no_just["vulnerabilities"] = [
            {"cve_id": "CVE-2026-30001", "cvss_score": 9.1, "actively_exploited": False, "vex_status": "not_affected"}
        ]
        ev_no_just = evaluate_cra_package(pkg_no_just)
        self.assertFalse(ev_no_just["cra_pass"])
        self.assertIn("VEX_NOT_AFFECTED_MISSING_JUSTIFICATION:CVE-2026-30001", ev_no_just["blockers"])

        # Invalid justification enum -> blocked
        pkg_bad_just = copy.deepcopy(base)
        pkg_bad_just["vulnerabilities"] = [
            {
                "cve_id": "CVE-2026-30002",
                "cvss_score": 9.1,
                "actively_exploited": False,
                "vex_status": "not_affected",
                "vex_justification": "trust_me_bro",
            }
        ]
        ev_bad_just = evaluate_cra_package(pkg_bad_just)
        self.assertFalse(ev_bad_just["cra_pass"])
        self.assertIn("INVALID_VEX_JUSTIFICATION:CVE-2026-30002", ev_bad_just["blockers"])

        # Non-KEV not_affected with impact_statement -> passes
        pkg_impact = copy.deepcopy(base)
        pkg_impact["vulnerabilities"] = [
            {
                "cve_id": "CVE-2026-30003",
                "cvss_score": 9.1,
                "actively_exploited": False,
                "vex_status": "not_affected",
                "impact_statement": "TLS PSK feature disabled at compile time",
            }
        ]
        self.assertTrue(evaluate_cra_package(pkg_impact)["cra_pass"])

        # KEV not_affected with ONLY impact_statement (no canonical justification) -> blocked
        pkg_kev_impact_only = copy.deepcopy(base)
        pkg_kev_impact_only["vulnerabilities"] = [
            {
                "cve_id": "CVE-2026-30004",
                "cvss_score": 9.8,
                "actively_exploited": True,
                "vex_status": "not_affected",
                "impact_statement": "Not reachable",
            }
        ]
        ev_kev_impact = evaluate_cra_package(pkg_kev_impact_only)
        self.assertFalse(ev_kev_impact["cra_pass"])
        self.assertIn("VEX_NOT_AFFECTED_MISSING_JUSTIFICATION:CVE-2026-30004", ev_kev_impact["blockers"])

        # KEV not_affected with canonical OpenVEX justification -> passes
        pkg_kev_canon = copy.deepcopy(base)
        pkg_kev_canon["vulnerabilities"] = [
            {
                "cve_id": "CVE-2026-30005",
                "cvss_score": 9.8,
                "actively_exploited": True,
                "vex_status": "not_affected",
                "vex_justification": "vulnerable_code_not_present",
            }
        ]
        self.assertTrue(evaluate_cra_package(pkg_kev_canon)["cra_pass"])

    def test_under_investigation_cvss_bounds_cve_ids_and_embedded_cdx_vex(self):
        base = build_sample_cra_package()

        # under_investigation on KEV or CVSS >= 9.0 -> blocked
        pkg_ui = copy.deepcopy(base)
        pkg_ui["vulnerabilities"] = [
            {"cve_id": "CVE-2026-40001", "cvss_score": 9.0, "actively_exploited": False, "vex_status": "under_investigation"}
        ]
        ev_ui = evaluate_cra_package(pkg_ui)
        self.assertFalse(ev_ui["cra_pass"])
        self.assertEqual(ev_ui["payload"]["unpatched_kev_count"], 1)

        # Adversarial CVSS scores
        for bad_cvss in (float("nan"), float("inf"), float("-inf"), -0.1, 10.1, "9.8", True, None):
            pkg = copy.deepcopy(base)
            vuln = {"cve_id": "CVE-2026-40002", "actively_exploited": False, "vex_status": "fixed"}
            if bad_cvss is not None:
                vuln["cvss_score"] = bad_cvss
            pkg["vulnerabilities"] = [vuln]
            ev = evaluate_cra_package(pkg)
            self.assertFalse(ev["cra_pass"], f"Expected failure for cvss={bad_cvss!r}")
            self.assertIn("INVALID_CVSS_SCORE:CVE-2026-40002", ev["blockers"])

        # Valid EUVD and GHSA identifiers pass; invalid identifier fails
        pkg_alt_ids = copy.deepcopy(base)
        pkg_alt_ids["vulnerabilities"] = [
            {"cve_id": "EUVD-2026-0042", "cvss_score": 8.2, "actively_exploited": False, "vex_status": "fixed"},
            {"cve_id": "GHSA-abcd-ef12-3456", "cvss_score": 6.5, "actively_exploited": False, "vex_status": "affected"},
        ]
        ev_alt = evaluate_cra_package(pkg_alt_ids)
        self.assertTrue(ev_alt["cra_pass"], ev_alt["blockers"])
        self.assertIn("VULNERABILITY_AFFECTED_NON_CRITICAL:GHSA-ABCD-EF12-3456:cvss=6.5", ev_alt["warnings"])

        pkg_bad_id = copy.deepcopy(base)
        pkg_bad_id["vulnerabilities"] = [
            {"cve_id": "NOT-A-CVE", "cvss_score": 5.0, "actively_exploited": False, "vex_status": "fixed"}
        ]
        ev_bad_id = evaluate_cra_package(pkg_bad_id)
        self.assertFalse(ev_bad_id["cra_pass"])
        self.assertIn("INVALID_VULNERABILITY_ID:index=0", ev_bad_id["blockers"])

        # Non-bool actively_exploited fails closed
        pkg_bad_kev = copy.deepcopy(base)
        pkg_bad_kev["vulnerabilities"] = [
            {"cve_id": "CVE-2026-40003", "cvss_score": 5.0, "actively_exploited": "false", "vex_status": "affected"}
        ]
        ev_bad_kev = evaluate_cra_package(pkg_bad_kev)
        self.assertFalse(ev_bad_kev["cra_pass"])
        self.assertIn("MALFORMED_VULNERABILITY_RECORD:CVE-2026-40003:invalid_actively_exploited", ev_bad_kev["blockers"])

        # Embedded CycloneDX VEX missing state -> blocked; resolved -> passes
        pkg_cdx_vex = copy.deepcopy(base)
        pkg_cdx_vex["sbom"]["vulnerabilities"] = [
            {"id": "CVE-2026-50001", "ratings": [{"score": 9.5}]}
        ]
        ev_cdx_vex_fail = evaluate_cra_package(pkg_cdx_vex)
        self.assertFalse(ev_cdx_vex_fail["cra_pass"])
        self.assertIn("MISSING_OR_INVALID_VEX_STATUS:CVE-2026-50001", ev_cdx_vex_fail["blockers"])

        pkg_cdx_vex["sbom"]["vulnerabilities"][0]["analysis"] = {"state": "resolved"}
        ev_cdx_vex_pass = evaluate_cra_package(pkg_cdx_vex)
        self.assertTrue(ev_cdx_vex_pass["cra_pass"], ev_cdx_vex_pass["blockers"])


class TestArt14SLAAndProductClassGates(unittest.TestCase):
    def test_art14_exact_boundaries_breaches_and_chronology(self):
        base = build_sample_cra_package()
        # Exact 24h, 72h, 14d boundaries pass
        pkg_exact = copy.deepcopy(base)
        pkg_exact["art14_incidents"] = [
            {
                "incident_id": "ENISA-EXACT",
                "manufacturer_aware_utc": "2026-11-01T00:00:00Z",
                "early_warning_sent_utc": "2026-11-02T00:00:00Z",
                "vulnerability_notification_sent_utc": "2026-11-04T00:00:00Z",
                "final_report_sent_utc": "2026-11-15T00:00:00Z",
            }
        ]
        self.assertTrue(evaluate_cra_package(pkg_exact)["cra_pass"])

        # +1 minute over 72h fails
        pkg_over = copy.deepcopy(pkg_exact)
        pkg_over["art14_incidents"][0]["vulnerability_notification_sent_utc"] = "2026-11-04T00:01:00Z"
        self.assertFalse(evaluate_cra_package(pkg_over)["cra_pass"])

        # Chronology inversion (72h sent before 24h) fails even if both <= 24h
        pkg_chrono = copy.deepcopy(pkg_exact)
        pkg_chrono["art14_incidents"][0]["early_warning_sent_utc"] = "2026-11-01T10:00:00Z"
        pkg_chrono["art14_incidents"][0]["vulnerability_notification_sent_utc"] = "2026-11-01T08:00:00Z"
        ev_chrono = evaluate_cra_package(pkg_chrono)
        self.assertFalse(ev_chrono["cra_pass"])
        self.assertIn("ART14_ENISA_SLA_BREACH:ENISA-EXACT:chronology_violation_72h_before_24h", ev_chrono["blockers"])

        # Malformed incidents
        pkg_mal_inc = copy.deepcopy(base)
        pkg_mal_inc["art14_incidents"] = "not-a-list"
        self.assertFalse(evaluate_cra_package(pkg_mal_inc)["cra_pass"])

    def test_product_class_support_period_and_annex_v_gates(self):
        # IMPORTANT_CLASS_II & CRITICAL require notified_body_id
        for pclass in ("IMPORTANT_CLASS_II", "CRITICAL"):
            pkg = build_sample_cra_package()
            pkg["product_class"] = pclass
            pkg["notified_body_id"] = ""
            self.assertFalse(evaluate_cra_package(pkg)["cra_pass"])
            pkg["notified_body_id"] = "NB-0123-EU"
            self.assertTrue(evaluate_cra_package(pkg)["cra_pass"])

        # Support period boundary & invalid types
        pkg_59 = build_sample_cra_package()
        pkg_59["support_period_months"] = 59
        self.assertFalse(evaluate_cra_package(pkg_59)["cra_pass"])

        pkg_60 = build_sample_cra_package()
        pkg_60["support_period_months"] = 60
        self.assertTrue(evaluate_cra_package(pkg_60)["cra_pass"])

        for bad_sup in ("abc", True, -1):
            pkg_bad = build_sample_cra_package()
            pkg_bad["support_period_months"] = bad_sup
            self.assertFalse(evaluate_cra_package(pkg_bad)["cra_pass"])

        # Missing Annex V DoC fields
        pkg_doc = build_sample_cra_package()
        pkg_doc["signatory_identity"] = ""
        ev_doc = evaluate_cra_package(pkg_doc)
        self.assertFalse(ev_doc["cra_pass"])
        self.assertIn("ANNEX_V_DOC_MISSING_FIELD:signatory_identity", ev_doc["blockers"])


class TestCryptographicSealVerification(unittest.TestCase):
    def test_bilateral_seal_ledger_chain_and_tamper_detection(self):
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            ledger = tp / "cra_ledger.jsonl"
            pkg = build_sample_cra_package()
            res = seal_cra_attestation(
                pkg,
                manufacturer_key_dir=tp / "m",
                assessor_key_dir=tp / "a",
                ledger_path=ledger,
                deterministic_tsq=True,
            )
            self.assertTrue(res["cra_pass"])
            cert = res["certificate"]
            self.assertIsNotNone(cert)
            ok, reason = verify_cra_bundle(cert, sbom=pkg["sbom"], eu_doc=res["eu_doc_annex_v"])
            self.assertTrue(ok, reason)

            ok_l, reason_l, cnt = verify_ledger_chain(ledger)
            self.assertTrue(ok_l, reason_l)
            self.assertEqual(cnt, 1)

            # Tamper ledger entry -> broken hash detected
            raw = ledger.read_text(encoding="utf-8")
            ledger.write_text(raw.replace("GRID-EDGE-GW-4200", "TAMPERED-PROD"), encoding="utf-8")
            ok_l2, _, _ = verify_ledger_chain(ledger)
            self.assertFalse(ok_l2)

            # Tamper payload -> payload_sha256_mismatch
            c_tamper = copy.deepcopy(cert)
            c_tamper["payload"]["product_version"] = "9.9.9-evil"
            ok_t, reason_t = verify_cra_bundle(c_tamper)
            self.assertFalse(ok_t)
            self.assertEqual(reason_t, "payload_sha256_mismatch")

            # Bit-flip primary signature
            c_sig = copy.deepcopy(cert)
            raw_sig = bytearray(base64.b64decode(c_sig["primary"]["signature_b64"]))
            raw_sig[0] ^= 0xFF
            c_sig["primary"]["signature_b64"] = base64.b64encode(bytes(raw_sig)).decode("ascii")
            ok_s, reason_s = verify_cra_bundle(c_sig)
            self.assertFalse(ok_s)
            self.assertEqual(reason_s, "primary_ed25519_signature_invalid")

            # Truncated signature length rejected
            c_trunc = copy.deepcopy(cert)
            c_trunc["counterparty"]["signature_b64"] = base64.b64encode(b"short").decode("ascii")
            ok_tr, reason_tr = verify_cra_bundle(c_trunc)
            self.assertFalse(ok_tr)
            self.assertEqual(reason_tr, "counterparty_invalid_signature_length")

            # Cross-binding fails on modified SBOM or Annex V DoC
            bad_sbom = copy.deepcopy(pkg["sbom"])
            bad_sbom["components"][0]["version"] = "3.4.99"
            ok_sb, reason_sb = verify_cra_bundle(cert, sbom=bad_sbom)
            self.assertFalse(ok_sb)
            self.assertEqual(reason_sb, "sbom_binding_mismatch")

            bad_doc = copy.deepcopy(res["eu_doc_annex_v"])
            bad_doc["annex_v_fields"]["product_version"] = "tampered"
            ok_dc, reason_dc = verify_cra_bundle(cert, eu_doc=bad_doc)
            self.assertFalse(ok_dc)
            self.assertEqual(reason_dc, "annex_v_doc_binding_mismatch")

    def test_same_key_self_cosign_and_pem_whitespace_bypass_blocked(self):
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            ev = evaluate_cra_package(build_sample_cra_package())
            pending = initiate_cosign(
                ADAPTER_NAME,
                ev["subject"],
                ev["payload"],
                primary_role=PRIMARY_ROLE,
                primary_key_dir=tp / "same",
                counterparty_role=COUNTERPARTY_ROLE,
                deterministic_tsq=True,
            )
            # Direct countersign with identical key dir raises ValueError
            # Ensure counterparty key file matches primary key bytes in same dir
            priv_p, pub_p, _ = ensure_named_ed25519_keypair(tp / "same", PRIMARY_ROLE)
            cp_dir = tp / "cp_clone"
            cp_dir.mkdir()
            (cp_dir / f"{COUNTERPARTY_ROLE}_ed25519.key.pem").write_bytes(priv_p.read_bytes())
            (cp_dir / f"{COUNTERPARTY_ROLE}_ed25519.pub.pem").write_bytes(pub_p.read_bytes())
            with self.assertRaises(ValueError):
                countersign_attestation(
                    pending,
                    counterparty_role=COUNTERPARTY_ROLE,
                    counterparty_key_dir=cp_dir,
                    require_distinct_keys=True,
                )

            # Adversarial PEM-whitespace self-cosign bypass:
            # Attacker uses the exact same private key as primary, appends a trailing space/newline
            # to pub_key_pem to alter key_fingerprint, and produces a genuine Ed25519 signature.
            forged = copy.deepcopy(pending)
            alt_pem = pub_p.read_text(encoding="utf-8") + "\n"
            forged["counterparty"] = {
                "role": COUNTERPARTY_ROLE,
                "key_fingerprint": sha256_hex(alt_pem.encode("utf-8"))[:16],
                "pub_key_pem": alt_pem,
                "signed_at": forged["issued_at"],
            }
            _recompute_counterparty_sig(forged, priv_p)
            forged["status"] = "BILATERAL_COSIGNED"

            ok, reason = verify_cra_bundle(forged)
            self.assertFalse(ok)
            self.assertEqual(reason, "same_key_self_cosign_forbidden")

    def test_algorithm_confusion_ed448_and_forged_payload_state_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            # Generate an Ed448 keypair via openssl
            ed448_priv = tp / "ed448.key.pem"
            ed448_pub = tp / "ed448.pub.pem"
            subprocess.run(["openssl", "genpkey", "-algorithm", "ED448", "-out", str(ed448_priv)], check=True, capture_output=True)
            subprocess.run(["openssl", "pkey", "-in", str(ed448_priv), "-pubout", "-out", str(ed448_pub)], check=True, capture_output=True)

            ok_alg, reason_alg = verify_bytes_ed25519(b"hello", base64.b64encode(b"x" * 64).decode("ascii"), ed448_pub.read_text(encoding="utf-8"))
            self.assertFalse(ok_alg)
            self.assertEqual(reason_alg, "invalid_ed25519_public_key")

            # Also verify a full certificate carrying an Ed448 counterparty public key fails
            res = seal_cra_attestation(
                build_sample_cra_package(),
                manufacturer_key_dir=tp / "m",
                assessor_key_dir=tp / "a",
                deterministic_tsq=True,
            )
            cert = copy.deepcopy(res["certificate"])
            ed448_pem = ed448_pub.read_text(encoding="utf-8")
            cert["counterparty"]["pub_key_pem"] = ed448_pem
            cert["counterparty"]["key_fingerprint"] = sha256_hex(ed448_pem.encode("utf-8"))[:16]
            _recompute_counterparty_sig(cert, ed448_priv)
            ok_c, reason_c = verify_cra_bundle(cert)
            self.assertFalse(ok_c)
            self.assertEqual(reason_c, "counterparty_invalid_ed25519_public_key")

            # Forged compliant-looking cert signed by two genuine distinct Ed25519 keys,
            # but smuggling non-compliant payload fields (e.g. unpatched_kev_count=1)
            bad_payload = copy.deepcopy(res["evaluation"]["payload"])
            bad_payload["unpatched_kev_count"] = 1
            pending_bad = initiate_cosign(
                ADAPTER_NAME,
                res["evaluation"]["subject"],
                bad_payload,
                primary_role=PRIMARY_ROLE,
                primary_key_dir=tp / "m",
                counterparty_role=COUNTERPARTY_ROLE,
                deterministic_tsq=True,
            )
            signed_bad = countersign_attestation(
                pending_bad,
                counterparty_role=COUNTERPARTY_ROLE,
                counterparty_key_dir=tp / "a",
            )
            ok_bad, reason_bad = verify_cra_bundle(signed_bad)
            self.assertFalse(ok_bad)
            self.assertEqual(reason_bad, "invalid_cra_payload_state")

            # RFC 3161 TSQ tamper & ca_file without TSR
            c_tsq = copy.deepcopy(res["certificate"])
            c_tsq["rfc3161_tsa"]["message_imprint_sha256"] = "0" * 64
            ok_tsq, reason_tsq = verify_cra_bundle(c_tsq)
            self.assertFalse(ok_tsq)
            self.assertEqual(reason_tsq, "rfc3161_digest_mismatch")

            ok_ca, reason_ca = verify_cra_bundle(res["certificate"], ca_file=tp / "nonexistent_ca.pem")
            self.assertFalse(ok_ca)
            self.assertEqual(reason_ca, "rfc3161_missing_tsr")


class TestDeterministicAdversarialFuzzSuite(unittest.TestCase):
    def test_250_seeded_adversarial_package_mutations_fail_closed(self):
        rng = random.Random(20271211)
        base = build_sample_cra_package(sbom_format="cyclonedx")

        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            m_dir = tp / "m"
            a_dir = tp / "a"
            for idx in range(250):
                pkg = copy.deepcopy(base)
                mode = idx % 6
                if mode == 0:
                    # Malformed SBOM component mutation
                    mut = rng.choice([None, 123, "str", {"type": "library"}, {"name": "x", "type": "bogus", "version": "1.0"}])
                    pkg["sbom"]["components"].append(mut)
                elif mode == 1:
                    # Unpinned / bad version mutation
                    pkg["sbom"]["components"][0]["version"] = rng.choice(["", None, "NOASSERTION", "latest", "*", 42, "1.0\x00"])
                elif mode == 2:
                    # Missing or invalid VEX status
                    pkg["vulnerabilities"] = [
                        {
                            "cve_id": "CVE-2026-99999",
                            "cvss_score": rng.choice([3.5, 7.2, 9.8]),
                            "actively_exploited": rng.choice([True, False]),
                            "vex_status": rng.choice(["", None, "ignored", "wontfix", 0]),
                        }
                    ]
                    if pkg["vulnerabilities"][0]["vex_status"] is None:
                        del pkg["vulnerabilities"][0]["vex_status"]
                elif mode == 3:
                    # Adversarial CVSS / VEX justification
                    pkg["vulnerabilities"] = [
                        {
                            "cve_id": rng.choice(["CVE-2026-88888", "BAD-ID"]),
                            "cvss_score": rng.choice([float("nan"), float("inf"), -1.0, 11.0, "9.9", True]),
                            "actively_exploited": True,
                            "vex_status": rng.choice(["not_affected", "affected", "under_investigation"]),
                        }
                    ]
                elif mode == 4:
                    # Art. 14 SLA breach or malformed incident
                    inc = pkg["art14_incidents"][0]
                    choice = rng.randrange(4)
                    if choice == 0:
                        inc["early_warning_sent_utc"] = "2026-11-12T00:00:00Z"
                    elif choice == 1:
                        inc["manufacturer_aware_utc"] = rng.choice(["not-a-date", "", 12345])
                    elif choice == 2:
                        inc["vulnerability_notification_sent_utc"] = "2026-11-10T09:00:00Z"
                    else:
                        pkg["art14_incidents"] = ["malformed"]
                else:
                    # Product class / support period / Annex V mutation
                    choice = rng.randrange(3)
                    if choice == 0:
                        pkg["support_period_months"] = rng.choice([0, 12, 59, -5, "bad", True])
                    elif choice == 1:
                        pkg["product_class"] = rng.choice(["IMPORTANT_CLASS_II", "CRITICAL", "BOGUS_CLASS"])
                        pkg["notified_body_id"] = ""
                    else:
                        pkg["manufacturer_name_and_address"] = ""

                ev = evaluate_cra_package(pkg)
                self.assertFalse(ev["cra_pass"], f"Fuzz iteration {idx} (mode={mode}) unexpectedly passed")
                self.assertEqual(ev["exit_code"], 2)
                self.assertGreater(len(ev["blockers"]), 0)

                if idx % 25 == 0:
                    res = seal_cra_attestation(pkg, manufacturer_key_dir=m_dir, assessor_key_dir=a_dir, deterministic_tsq=True)
                    self.assertFalse(res["cra_pass"])
                    self.assertIsNone(res["certificate"])

    def test_60_seeded_certificate_mutations_rejected_without_crash(self):
        rng = random.Random(20270911)
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            res = seal_cra_attestation(
                build_sample_cra_package(),
                manufacturer_key_dir=tp / "m",
                assessor_key_dir=tp / "a",
                deterministic_tsq=True,
            )
            valid_cert = res["certificate"]
            self.assertIsNotNone(valid_cert)

            for idx in range(60):
                mut = copy.deepcopy(valid_cert)
                kind = idx % 6
                if kind == 0:
                    del mut[rng.choice(["schema", "cert_id", "payload", "primary", "counterparty", "rfc3161_tsa"])]
                elif kind == 1:
                    mut["payload"][rng.choice(["cra_pass", "art14_sla_pass", "unpatched_kev_count", "support_period_months"])] = rng.choice([False, 99, "bad", None])
                elif kind == 2:
                    mut["primary"][rng.choice(["signature_b64", "pub_key_pem", "key_fingerprint", "envelope_sha256"])] = rng.choice(["", "AAAA", 123, None])
                elif kind == 3:
                    mut["counterparty"][rng.choice(["signature_b64", "pub_key_pem", "role", "envelope_sha256"])] = rng.choice(["", "bad", {}, None])
                elif kind == 4:
                    mut["rfc3161_tsa"][rng.choice(["tsq_der_b64", "tsq_sha256", "hash_algorithm", "schema"])] = rng.choice(["", "md5", "0" * 64, None])
                else:
                    mut["adapter"] = rng.choice(["other_adapter", "", None])

                ok, reason = verify_cra_bundle(mut)
                self.assertFalse(ok, f"Certificate fuzz {idx} unexpectedly verified")
                self.assertTrue(isinstance(reason, str) and len(reason) > 0)


class TestCLIEndToEnd(unittest.TestCase):
    def test_cli_seal_verify_and_fail_modes(self):
        repo_root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as td:
            tp = Path(td)
            key_dir = tp / "keys"
            cert_path = tp / "out" / "cra_cert.json"

            # 1. Seal CycloneDX PASS + write cert
            p_pass = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "adapters.eu_cra_sbom_seal.cra_seal",
                    "--key-dir",
                    str(key_dir),
                    "--output-cert",
                    str(cert_path),
                ],
                cwd=repo_root,
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_pass.returncode, 0, p_pass.stderr)
            out_pass = json.loads(p_pass.stdout)
            self.assertTrue(out_pass["cra_pass"])
            self.assertTrue(cert_path.is_file())

            # 2. Verify valid cert via CLI
            p_vfy = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "adapters.eu_cra_sbom_seal.cra_seal",
                    "--verify",
                    str(cert_path),
                ],
                cwd=repo_root,
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_vfy.returncode, 0, p_vfy.stderr)
            self.assertTrue(json.loads(p_vfy.stdout)["verified"])

            # 3. Verify tampered cert fails with exit 2
            tampered_path = tp / "tampered.json"
            tampered_obj = json.loads(cert_path.read_text(encoding="utf-8"))
            tampered_obj["payload"]["unpatched_kev_count"] = 1
            tampered_path.write_text(json.dumps(tampered_obj), encoding="utf-8")
            p_bad = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "adapters.eu_cra_sbom_seal.cra_seal",
                    "--verify",
                    str(tampered_path),
                ],
                cwd=repo_root,
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_bad.returncode, 2)
            self.assertFalse(json.loads(p_bad.stdout)["verified"])

            # 4. SPDX PASS + fail modes
            p_spdx = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "adapters.eu_cra_sbom_seal.cra_seal",
                    "--sbom-format",
                    "spdx",
                    "--key-dir",
                    str(key_dir),
                ],
                cwd=repo_root,
                capture_output=True,
                text=True,
            )
            self.assertEqual(p_spdx.returncode, 0, p_spdx.stderr)

            for fm in ("unpatched_kev", "art14_24h_breach"):
                p_fail = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "adapters.eu_cra_sbom_seal.cra_seal",
                        "--fail-mode",
                        fm,
                        "--key-dir",
                        str(key_dir),
                    ],
                    cwd=repo_root,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(p_fail.returncode, 2)
                self.assertFalse(json.loads(p_fail.stdout)["cra_pass"])


if __name__ == "__main__":
    unittest.main()
