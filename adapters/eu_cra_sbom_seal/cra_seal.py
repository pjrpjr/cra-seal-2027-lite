"""Adapter #13 (Gen-7): EU Cyber Resilience Act (EU) 2024/2847 SBOM & Art. 14 Sealer.

Zero external Python dependencies: Python 3 stdlib + OpenSSL Ed25519 / RFC 3161 TSA.
Covers:
  - CycloneDX 1.5+ and SPDX 2.3 JSON SBOM parsing & deterministic component Merkle root
  - Unpatched KEV / critical vulnerability (CVSS >= 9.0 without VEX fixed/not_affected) blocker
  - Live Article 14 ENISA/CSIRT reporting SLA engine (24h early warning / 72h notification /
    14-day final report; flags Tier-1 EUR 15M or 2.5% turnover exposure on breach)
  - Product class conformity gate (DEFAULT / IMPORTANT_CLASS_I / IMPORTANT_CLASS_II / CRITICAL)
  - Mandatory Art. 13(8) >= 60-month (5-year) security support period check
  - Annex V EU Declaration of Conformity generator + Manufacturer & Security Conformity Assessor
    bilateral distinct-key Ed25519 co-signing.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import math
from pathlib import Path
import re
import sys
from typing import Any, Mapping, Sequence

from sovereign_core.attest import canonical_json, sha256_hex, utc_now_iso
from sovereign_core.cosign import (
    DEFAULT_KEY_DIR,
    append_chained_ledger,
    cosign_attestation,
    merkle_root_hex,
    render_cosigned_dossier,
    verify_cosigned_attestation,
)

ADAPTER_NAME = "eu_cra_sbom_seal"
SCHEMA_VERSION = "eu.cra.2024_2847.sbom_doc.v1"
PRIMARY_ROLE = "product_manufacturer"
COUNTERPARTY_ROLE = "security_conformity_assessor"

ART14_EARLY_WARNING_HOURS = 24.0
ART14_NOTIFICATION_HOURS = 72.0
ART14_FINAL_REPORT_DAYS = 14.0
MIN_SUPPORT_PERIOD_MONTHS = 60
TIER1_FINE_CAP_EUR = 15_000_000
TIER1_TURNOVER_PCT = 2.5

PRODUCT_CLASSES = frozenset({"DEFAULT", "IMPORTANT_CLASS_I", "IMPORTANT_CLASS_II", "CRITICAL"})
THIRD_PARTY_REQUIRED_CLASSES = frozenset({"IMPORTANT_CLASS_II", "CRITICAL"})

VALID_VEX_STATUSES = frozenset({"not_affected", "affected", "fixed", "under_investigation"})
VALID_VEX_JUSTIFICATIONS = frozenset({
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
})
CYCLONEDX_COMPONENT_TYPES = frozenset({
    "application",
    "framework",
    "library",
    "container",
    "platform",
    "device",
    "device-driver",
    "firmware",
    "file",
    "machine-learning-model",
    "data",
    "operating-system",
})
UNPINNED_VERSION_TOKENS = frozenset({
    "noassertion",
    "none",
    "unknown",
    "latest",
    "*",
    "tbd",
    "n/a",
    "unpinned",
})
MAX_SBOM_NESTING_DEPTH = 16
_CYCLONEDX_VEX_STATE_MAP = {
    "resolved": "fixed",
    "resolved_with_pedigree": "fixed",
    "not_affected": "not_affected",
    "false_positive": "not_affected",
    "exploitable": "affected",
    "in_triage": "under_investigation",
}

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_PURL_RE = re.compile(r"^pkg:[a-zA-Z][a-zA-Z0-9.+_-]*/[^\s\x00-\x1f\x7f]+$")
_VULN_ID_RE = re.compile(
    r"^(CVE-\d{4}-\d{4,7}|EUVD-\d{4}-\d{4,7}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})$",
    re.IGNORECASE,
)
_CYCLONEDX_SPEC_RE = re.compile(r"^1\.(?:[5-9]|[1-9]\d+)$")
_SPDX_SPEC_RE = re.compile(r"^SPDX-2\.[23]$")


def _is_clean_str(val: Any) -> bool:
    """Return True if val is a non-empty string free of ASCII control characters."""
    return isinstance(val, str) and bool(val.strip()) and not _CONTROL_CHAR_RE.search(val)


def _parse_iso_utc(raw: Any) -> datetime | None:
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s or _CONTROL_CHAR_RE.search(s):
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _normalize_component_version(raw_ver: Any) -> tuple[str, bool, bool]:
    """Validate component version. Returns (version, is_missing_or_unpinned, is_malformed)."""
    if raw_ver is None:
        return "", True, False
    if not isinstance(raw_ver, str):
        return "", False, True
    stripped = raw_ver.strip()
    if not stripped or stripped.lower() in UNPINNED_VERSION_TOKENS:
        return "", True, False
    if _CONTROL_CHAR_RE.search(raw_ver):
        return "", False, True
    return stripped, False, False


def _normalize_component_purl(raw_purl: Any) -> tuple[str, bool, bool]:
    """Validate component PURL. Returns (purl, is_missing, is_malformed)."""
    if raw_purl is None:
        return "", True, False
    if not isinstance(raw_purl, str):
        return "", False, True
    stripped = raw_purl.strip()
    if not stripped:
        return "", True, False
    if _CONTROL_CHAR_RE.search(raw_purl) or not _PURL_RE.match(stripped):
        return "", False, True
    return stripped, False, False


def _normalize_cyclonedx_embedded_vex(raw_vulns: Any, sbom_errors: list[str]) -> list[Any]:
    """Extract and normalize CycloneDX embedded vulnerabilities into CRA VEX records."""
    if raw_vulns is None:
        return []
    if not isinstance(raw_vulns, (list, tuple)):
        sbom_errors.append("embedded_vulnerabilities_not_list")
        return []
    extracted: list[Any] = []
    for item in raw_vulns:
        if not isinstance(item, Mapping):
            extracted.append(item)
            continue
        analysis = item.get("analysis")
        raw_state = analysis.get("state") if isinstance(analysis, Mapping) else None
        if isinstance(raw_state, str):
            mapped_status = _CYCLONEDX_VEX_STATE_MAP.get(raw_state.strip().lower(), raw_state.strip().lower())
        else:
            mapped_status = raw_state

        max_score: Any = None
        ratings = item.get("ratings")
        if isinstance(ratings, (list, tuple)) and ratings:
            numeric_scores: list[float] = []
            for rating in ratings:
                if isinstance(rating, Mapping) and "score" in rating:
                    sc = rating["score"]
                    if isinstance(sc, (int, float)) and not isinstance(sc, bool) and math.isfinite(sc):
                        numeric_scores.append(float(sc))
                    else:
                        max_score = sc
                        break
            else:
                if numeric_scores:
                    max_score = max(numeric_scores)
        elif "cvss_score" in item:
            max_score = item.get("cvss_score")

        extracted.append({
            "cve_id": item.get("id") if "id" in item else item.get("cve_id"),
            "cvss_score": max_score,
            "actively_exploited": item.get("actively_exploited", False),
            "vex_status": mapped_status,
            "vex_justification": analysis.get("justification") if isinstance(analysis, Mapping) else None,
            "impact_statement": analysis.get("detail") if isinstance(analysis, Mapping) else None,
        })
    return extracted


def parse_sbom_document(sbom: Mapping[str, Any]) -> dict[str, Any]:
    """Parse CycloneDX 1.5+ or SPDX 2.2/2.3 JSON SBOM into canonical components + Merkle root."""
    if not isinstance(sbom, Mapping):
        return {
            "sbom_format": "INVALID",
            "component_count": 0,
            "missing_versions_count": 0,
            "missing_purls_count": 0,
            "malformed_components_count": 1,
            "malformed_purls_count": 0,
            "duplicate_components_count": 0,
            "spec_version_valid": False,
            "sbom_errors": ["sbom_not_mapping"],
            "embedded_vulnerabilities": [],
            "sbom_merkle_root": merkle_root_hex([]),
            "sbom_raw_sha256": sha256_hex(b"invalid"),
        }

    fmt = "UNKNOWN"
    spec_version_valid = False
    components: list[dict[str, str]] = []
    missing_versions = 0
    missing_purls = 0
    malformed_components = 0
    malformed_purls = 0
    sbom_errors: list[str] = []
    embedded_vulnerabilities: list[Any] = []

    bom_format_raw = sbom.get("bomFormat")
    spdx_ver_raw = sbom.get("spdxVersion")

    if isinstance(bom_format_raw, str) and bom_format_raw.strip().lower() == "cyclonedx":
        spec_raw = sbom.get("specVersion")
        if isinstance(spec_raw, str) and spec_raw.strip():
            spec_clean = spec_raw.strip()
            fmt = f"CycloneDX/{spec_clean}"
            spec_version_valid = bool(_CYCLONEDX_SPEC_RE.match(spec_clean))
        else:
            fmt = "CycloneDX/MISSING"
            spec_version_valid = False

        def _walk_cdx_components(items: Any, depth: int) -> None:
            nonlocal missing_versions, missing_purls, malformed_components, malformed_purls
            if depth > MAX_SBOM_NESTING_DEPTH:
                sbom_errors.append("max_nesting_depth_exceeded")
                malformed_components += 1
                return
            if not isinstance(items, (list, tuple)):
                sbom_errors.append("components_not_list")
                malformed_components += 1
                return
            for comp in items:
                if not isinstance(comp, Mapping):
                    malformed_components += 1
                    continue
                if not _is_clean_str(comp.get("name")):
                    malformed_components += 1
                    continue
                name = str(comp["name"]).strip()

                raw_type = comp.get("type")
                if not isinstance(raw_type, str) or raw_type.strip().lower() not in CYCLONEDX_COMPONENT_TYPES:
                    malformed_components += 1
                    comp_type = str(raw_type).strip().lower() if isinstance(raw_type, str) else "invalid"
                else:
                    comp_type = raw_type.strip().lower()

                version, miss_v, bad_v = _normalize_component_version(comp.get("version"))
                if miss_v:
                    missing_versions += 1
                if bad_v:
                    malformed_components += 1

                purl, miss_p, bad_p = _normalize_component_purl(comp.get("purl"))
                if miss_p:
                    missing_purls += 1
                if bad_p:
                    malformed_purls += 1

                components.append({
                    "name": name,
                    "version": version,
                    "purl": purl,
                    "type": comp_type,
                })
                if "components" in comp and comp["components"] is not None:
                    if not isinstance(comp["components"], (list, tuple)):
                        sbom_errors.append("nested_components_not_list")
                        malformed_components += 1
                    else:
                        _walk_cdx_components(comp["components"], depth + 1)

        if "components" not in sbom or sbom.get("components") is None:
            sbom_errors.append("missing_components_list")
        else:
            _walk_cdx_components(sbom.get("components"), 0)

        if "vulnerabilities" in sbom:
            embedded_vulnerabilities = _normalize_cyclonedx_embedded_vex(sbom.get("vulnerabilities"), sbom_errors)

    elif isinstance(spdx_ver_raw, str) and spdx_ver_raw.strip().upper().startswith("SPDX-"):
        fmt = spdx_ver_raw.strip()
        spec_version_valid = bool(_SPDX_SPEC_RE.match(fmt))
        raw_pkgs = sbom.get("packages")
        if raw_pkgs is None:
            sbom_errors.append("missing_packages_list")
        elif not isinstance(raw_pkgs, (list, tuple)):
            sbom_errors.append("packages_not_list")
            malformed_components += 1
        else:
            for pkg in raw_pkgs:
                if not isinstance(pkg, Mapping):
                    malformed_components += 1
                    continue
                if not _is_clean_str(pkg.get("name")):
                    malformed_components += 1
                    continue
                name = str(pkg["name"]).strip()

                version, miss_v, bad_v = _normalize_component_version(pkg.get("versionInfo"))
                if miss_v:
                    missing_versions += 1
                if bad_v:
                    malformed_components += 1

                raw_purl: Any = None
                ext_refs = pkg.get("externalRefs")
                if ext_refs is not None:
                    if not isinstance(ext_refs, (list, tuple)):
                        malformed_components += 1
                    else:
                        for ext in ext_refs:
                            if not isinstance(ext, Mapping):
                                malformed_components += 1
                                continue
                            if ext.get("referenceType") == "purl":
                                raw_purl = ext.get("referenceLocator")
                                break

                purl, miss_p, bad_p = _normalize_component_purl(raw_purl)
                if miss_p:
                    missing_purls += 1
                if bad_p:
                    malformed_purls += 1

                components.append({
                    "name": name,
                    "version": version,
                    "purl": purl,
                    "type": "package",
                })

    seen_keys: set[tuple[str, str, str]] = set()
    duplicate_components = 0
    for c in components:
        key = (c["name"], c["version"], c["type"])
        if key in seen_keys:
            duplicate_components += 1
        else:
            seen_keys.add(key)

    leaves = [
        (f"{c['name']}@{c['version'] or 'UNPINNED'}", sha256_hex(canonical_json(c)))
        for c in components
    ]
    try:
        sbom_raw_sha256 = sha256_hex(canonical_json(dict(sbom)))
    except (TypeError, ValueError):
        sbom_errors.append("sbom_non_serializable")
        sbom_raw_sha256 = sha256_hex(repr(sbom).encode("utf-8", errors="replace"))

    return {
        "sbom_format": fmt,
        "component_count": len(components),
        "missing_versions_count": missing_versions,
        "missing_purls_count": missing_purls,
        "malformed_components_count": malformed_components,
        "malformed_purls_count": malformed_purls,
        "duplicate_components_count": duplicate_components,
        "spec_version_valid": spec_version_valid,
        "sbom_errors": sbom_errors,
        "embedded_vulnerabilities": embedded_vulnerabilities,
        "sbom_merkle_root": merkle_root_hex(leaves),
        "sbom_raw_sha256": sbom_raw_sha256,
    }


def build_cra_doc_annex_v(package: Mapping[str, Any], *, payload: Mapping[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Generate EU CRA Regulation (EU) 2024/2847 Annex V EU Declaration of Conformity."""
    doc = {
        "schema": "eu.cra.2024_2847.annex_v.doc.v1",
        "regulation": "Regulation (EU) 2024/2847 (Cyber Resilience Act) Article 28 & Annex V",
        "generated_at_utc": utc_now_iso(),
        "annex_v_fields": {
            "product_identification": str(package.get("product_name") or "").strip(),
            "product_version": str(package.get("product_version") or "").strip(),
            "manufacturer_name_and_address": str(package.get("manufacturer_name_and_address") or "").strip(),
            "sole_responsibility_statement": "This EU Declaration of Conformity is issued under the sole responsibility of the manufacturer.",
            "object_of_declaration": str(package.get("object_of_declaration") or "").strip(),
            "applicable_union_legislation": "Regulation (EU) 2024/2847 (Cyber Resilience Act) Annex I, Art. 13-14, Art. 28",
            "harmonised_standards_or_specs": str(package.get("harmonised_standards") or "").strip(),
            "notified_body_reference": str(package.get("notified_body_reference") or "N/A (Annex VIII Module A)").strip(),
            "signatory_identity": str(package.get("signatory_identity") or "").strip(),
        },
        "cybersecurity_evidence": {
            "product_class": payload["product_class"],
            "support_period_months": payload["support_period_months"],
            "sbom_format": payload["sbom_format"],
            "sbom_component_count": payload["sbom_component_count"],
            "sbom_merkle_root": payload["sbom_merkle_root"],
            "art14_sla_pass": payload["art14_sla_pass"],
        },
    }
    required = (
        "product_identification",
        "product_version",
        "manufacturer_name_and_address",
        "object_of_declaration",
        "signatory_identity",
    )
    missing = [k for k in required if not doc["annex_v_fields"].get(k)]
    return doc, missing


def evaluate_cra_package(package: Mapping[str, Any]) -> dict[str, Any]:
    """Deterministically evaluate EU CRA (EU) 2024/2847 SBOM, KEV, Art. 14 SLA & Annex V DoC."""
    blockers: list[str] = []
    warnings: list[str] = []

    if not isinstance(package, Mapping):
        blockers.append("INVALID_PACKAGE_TYPE")
        package = {}

    product_id = str(package.get("product_id") or "CRA-PROD").strip()
    product_version = str(package.get("product_version") or "").strip()
    product_class = str(package.get("product_class") or "DEFAULT").strip().upper()

    raw_support = package.get("support_period_months")
    support_months = 0
    if isinstance(raw_support, bool):
        blockers.append("INVALID_SUPPORT_PERIOD")
    elif isinstance(raw_support, int):
        support_months = raw_support
    elif isinstance(raw_support, str) and raw_support.strip().lstrip("+-").isdigit():
        support_months = int(raw_support.strip())
    elif raw_support is not None:
        blockers.append("INVALID_SUPPORT_PERIOD")

    conformity_module = str(package.get("conformity_module") or "MODULE_A").strip().upper()
    notified_body_id = str(package.get("notified_body_id") or "").strip()

    if product_class not in PRODUCT_CLASSES:
        blockers.append(f"INVALID_PRODUCT_CLASS:{product_class}")
    if support_months < MIN_SUPPORT_PERIOD_MONTHS:
        blockers.append(f"ART13_8_SUPPORT_PERIOD_TOO_SHORT:{support_months}m<60m")
    if product_class in THIRD_PARTY_REQUIRED_CLASSES and not notified_body_id:
        blockers.append(f"MISSING_NOTIFIED_BODY_FOR_{product_class}:module={conformity_module}")

    sbom_raw = package.get("sbom")
    if not isinstance(sbom_raw, Mapping) or not sbom_raw:
        blockers.append("MISSING_ANNEX_I_MACHINE_READABLE_SBOM")
        sbom_info = {
            "sbom_format": "NONE",
            "component_count": 0,
            "missing_versions_count": 0,
            "missing_purls_count": 0,
            "malformed_components_count": 0,
            "malformed_purls_count": 0,
            "duplicate_components_count": 0,
            "spec_version_valid": False,
            "sbom_errors": [],
            "embedded_vulnerabilities": [],
            "sbom_merkle_root": sha256_hex(b"empty"),
            "sbom_raw_sha256": sha256_hex(b"empty"),
        }
    else:
        sbom_info = parse_sbom_document(sbom_raw)
        for err in sbom_info["sbom_errors"]:
            blockers.append(f"MALFORMED_SBOM_STRUCTURE:{err}")
        if not sbom_info["spec_version_valid"]:
            blockers.append(f"UNSUPPORTED_SBOM_SPEC_VERSION:{sbom_info['sbom_format']}")
        if sbom_info["malformed_components_count"] > 0:
            blockers.append(f"MALFORMED_SBOM_COMPONENTS:{sbom_info['malformed_components_count']}")
        if sbom_info["malformed_purls_count"] > 0:
            blockers.append(f"MALFORMED_SBOM_PURL:{sbom_info['malformed_purls_count']}")
        if sbom_info["sbom_format"] in ("UNKNOWN", "INVALID") or sbom_info["component_count"] == 0:
            blockers.append("INVALID_OR_EMPTY_SBOM_COMPONENTS")
        if sbom_info["missing_versions_count"] > 0:
            blockers.append(f"UNPINNED_SBOM_VERSIONS:{sbom_info['missing_versions_count']}")
        if sbom_info["missing_purls_count"] > 0:
            warnings.append(f"SBOM_COMPONENTS_MISSING_PURL:{sbom_info['missing_purls_count']}")
        if sbom_info["duplicate_components_count"] > 0:
            warnings.append(f"SBOM_DUPLICATE_COMPONENTS:{sbom_info['duplicate_components_count']}")

    # Known Exploited Vulnerabilities / Critical CVEs & VEX completeness check (Annex I Part I(2)(a))
    raw_vulns = package.get("vulnerabilities")
    pkg_vulns: list[Any]
    if raw_vulns is None:
        pkg_vulns = []
    elif not isinstance(raw_vulns, (list, tuple)):
        blockers.append("MALFORMED_VULNERABILITIES_LIST")
        pkg_vulns = []
    else:
        pkg_vulns = list(raw_vulns)

    all_vulns: list[Any] = pkg_vulns + list(sbom_info.get("embedded_vulnerabilities") or [])
    unpatched_kev_count = 0
    missing_vex_status_count = 0
    vex_records_evaluated = len(all_vulns)

    for idx, v in enumerate(all_vulns):
        if not isinstance(v, Mapping):
            blockers.append(f"MALFORMED_VULNERABILITY_RECORD:index={idx}")
            continue

        raw_cve_id = v.get("cve_id")
        if _is_clean_str(raw_cve_id) and _VULN_ID_RE.match(raw_cve_id.strip()):
            cve_id = raw_cve_id.strip().upper()
        else:
            cve_id = f"INVALID_ID_{idx}"
            blockers.append(f"INVALID_VULNERABILITY_ID:index={idx}")

        raw_kev = v.get("actively_exploited", False)
        if not isinstance(raw_kev, bool):
            blockers.append(f"MALFORMED_VULNERABILITY_RECORD:{cve_id}:invalid_actively_exploited")
            is_kev = True
        else:
            is_kev = raw_kev

        raw_cvss = v.get("cvss_score")
        if (
            isinstance(raw_cvss, (int, float))
            and not isinstance(raw_cvss, bool)
            and math.isfinite(raw_cvss)
            and 0.0 <= float(raw_cvss) <= 10.0
        ):
            cvss_valid = True
            cvss = float(raw_cvss)
        else:
            cvss_valid = False
            cvss = -1.0
            blockers.append(f"INVALID_CVSS_SCORE:{cve_id}")

        raw_vex = v.get("vex_status")
        if isinstance(raw_vex, str) and raw_vex.strip().lower() in VALID_VEX_STATUSES:
            vex_status = raw_vex.strip().lower()
        else:
            missing_vex_status_count += 1
            vex_status = "missing"
            blockers.append(f"MISSING_OR_INVALID_VEX_STATUS:{cve_id}")

        if vex_status == "not_affected":
            raw_just = v.get("vex_justification") if "vex_justification" in v else v.get("justification")
            raw_impact = v.get("impact_statement")
            has_valid_just = False
            if raw_just is not None and raw_just != "":
                if isinstance(raw_just, str) and raw_just.strip().lower() in VALID_VEX_JUSTIFICATIONS:
                    has_valid_just = True
                else:
                    blockers.append(f"INVALID_VEX_JUSTIFICATION:{cve_id}")
            has_impact = _is_clean_str(raw_impact)
            if is_kev and not has_valid_just:
                blockers.append(f"VEX_NOT_AFFECTED_MISSING_JUSTIFICATION:{cve_id}")
            elif not has_valid_just and not has_impact:
                blockers.append(f"VEX_NOT_AFFECTED_MISSING_JUSTIFICATION:{cve_id}")

        if (is_kev or (cvss_valid and cvss >= 9.0)) and vex_status not in ("fixed", "not_affected"):
            unpatched_kev_count += 1
            blockers.append(f"ANNEX_I_UNPATCHED_EXPLOITABLE_VULN:{cve_id}:cvss={cvss}:vex={vex_status}")
        elif vex_status == "affected" and not is_kev and cvss_valid and cvss < 9.0:
            warnings.append(f"VULNERABILITY_AFFECTED_NON_CRITICAL:{cve_id}:cvss={cvss}")

    # Article 14 24h / 72h / 14d SLA enforcement (LIVE since Sept 11, 2026)
    raw_incidents = package.get("art14_incidents")
    art14_breaches: list[str] = []
    incidents: list[Any]
    if raw_incidents is None:
        incidents = []
    elif not isinstance(raw_incidents, (list, tuple)):
        art14_breaches.append("malformed_incidents_list")
        incidents = []
    else:
        incidents = list(raw_incidents)

    for idx, inc in enumerate(incidents):
        if not isinstance(inc, Mapping):
            art14_breaches.append(f"incident_{idx}:malformed_incident_record")
            continue
        iid = str(inc.get("incident_id") or "INC")
        t_aware = _parse_iso_utc(inc.get("manufacturer_aware_utc"))
        t_24 = _parse_iso_utc(inc.get("early_warning_sent_utc"))
        t_72 = _parse_iso_utc(inc.get("vulnerability_notification_sent_utc"))
        t_final = _parse_iso_utc(inc.get("final_report_sent_utc"))
        if t_aware is None:
            art14_breaches.append(f"{iid}:missing_awareness_timestamp")
            continue
        if t_24 is None:
            art14_breaches.append(f"{iid}:missing_24h_early_warning")
        else:
            delta_h = (t_24 - t_aware).total_seconds() / 3600.0
            if delta_h > ART14_EARLY_WARNING_HOURS or delta_h < 0:
                art14_breaches.append(f"{iid}:early_warning_sla_breach_{delta_h:.1f}h>24h")
        if t_72 is None:
            art14_breaches.append(f"{iid}:missing_72h_notification")
        else:
            delta_72 = (t_72 - t_aware).total_seconds() / 3600.0
            if delta_72 > ART14_NOTIFICATION_HOURS or delta_72 < 0:
                art14_breaches.append(f"{iid}:notification_sla_breach_{delta_72:.1f}h>72h")
        if t_24 is not None and t_72 is not None and t_72 < t_24:
            art14_breaches.append(f"{iid}:chronology_violation_72h_before_24h")
        if t_final is not None:
            delta_d = (t_final - t_aware).total_seconds() / 86400.0
            if delta_d > ART14_FINAL_REPORT_DAYS or delta_d < 0:
                art14_breaches.append(f"{iid}:final_report_sla_breach_{delta_d:.1f}d>14d")
            if t_72 is not None and t_final < t_72:
                art14_breaches.append(f"{iid}:chronology_violation_final_before_72h")

    for br in art14_breaches:
        blockers.append(f"ART14_ENISA_SLA_BREACH:{br}")
    art14_sla_pass = len(art14_breaches) == 0

    pre_payload = {
        "schema_version": SCHEMA_VERSION,
        "regulation": "Regulation (EU) 2024/2847 (EU Cyber Resilience Act)",
        "product_id": product_id,
        "product_version": product_version,
        "product_class": product_class,
        "conformity_module": conformity_module,
        "notified_body_id": notified_body_id,
        "support_period_months": support_months,
        "sbom_format": sbom_info["sbom_format"],
        "sbom_component_count": sbom_info["component_count"],
        "sbom_merkle_root": sbom_info["sbom_merkle_root"],
        "sbom_raw_sha256": sbom_info["sbom_raw_sha256"],
        "vex_records_evaluated": vex_records_evaluated,
        "missing_vex_status_count": missing_vex_status_count,
        "unpatched_kev_count": unpatched_kev_count,
        "art14_incidents_evaluated": len(incidents),
        "art14_sla_pass": art14_sla_pass,
        "tier1_max_fine_eur": TIER1_FINE_CAP_EUR,
        "tier1_max_turnover_pct": TIER1_TURNOVER_PCT,
        "retention_years": 10,
    }
    eu_doc, missing_doc_fields = build_cra_doc_annex_v(package, payload=pre_payload)
    for mf in missing_doc_fields:
        blockers.append(f"ANNEX_V_DOC_MISSING_FIELD:{mf}")

    cra_pass = len(blockers) == 0
    payload = {
        **pre_payload,
        "annex_v_doc_sha256": sha256_hex(canonical_json(eu_doc)),
        "annex_v_missing_fields_cnt": len(missing_doc_fields),
        "cra_pass": cra_pass,
    }

    return {
        "adapter": ADAPTER_NAME,
        "subject": f"prod:{product_id}|ver:{product_version}|class:{product_class}",
        "cra_pass": cra_pass,
        "verdict": "PASS_EU_CRA_SBOM_DOC_SEALED" if cra_pass else "BLOCK_EU_CRA_NONCOMPLIANT",
        "exit_code": 0 if cra_pass else 2,
        "blockers": blockers,
        "warnings": warnings,
        "eu_doc_annex_v": eu_doc,
        "payload": payload,
    }


def seal_cra_attestation(
    package: Mapping[str, Any],
    *,
    manufacturer_key_dir: Path = DEFAULT_KEY_DIR / "cra_manufacturer",
    assessor_key_dir: Path = DEFAULT_KEY_DIR / "cra_assessor",
    ledger_path: Path | None = None,
    nonce: str = "",
    deterministic_tsq: bool = False,
) -> dict[str, Any]:
    """Evaluate EU CRA package and bilaterally dual-sign on strict PASS."""
    ev = evaluate_cra_package(package)
    cert: dict[str, Any] | None = None
    ledger_record: dict[str, Any] | None = None

    if ev["cra_pass"]:
        cert = cosign_attestation(
            ADAPTER_NAME,
            ev["subject"],
            ev["payload"],
            primary_role=PRIMARY_ROLE,
            primary_key_dir=manufacturer_key_dir,
            counterparty_role=COUNTERPARTY_ROLE,
            counterparty_key_dir=assessor_key_dir,
            nonce=nonce or f"CRA-{ev['payload']['product_id']}-{ev['payload']['product_version']}",
            deterministic_tsq=deterministic_tsq,
        )
        if ledger_path is not None:
            ledger_record = append_chained_ledger(
                {
                    "adapter": ADAPTER_NAME,
                    "cert_id": cert["cert_id"],
                    "subject": ev["subject"],
                    "sbom_merkle_root": ev["payload"]["sbom_merkle_root"],
                    "payload_sha256": cert["payload_sha256"],
                },
                ledger_path=ledger_path,
            )

    p = ev["payload"]
    md, html_doc = render_cosigned_dossier(
        cert,
        title="EU Cyber Resilience Act (EU) 2024/2847 SBOM & Art. 14 Conformity Seal",
        subject=ev["subject"],
        headline_metrics=[
            ("Verdict", ev["verdict"]),
            ("Product Class", p["product_class"]),
            ("SBOM Components", f"{p['sbom_component_count']} ({p['sbom_format']})"),
            ("Support Period", f"{p['support_period_months']} months"),
            ("Art. 14 SLA", "PASS" if p["art14_sla_pass"] else "BREACH"),
        ],
        sections=[
            (
                "Annex I / VII SBOM & Annex V DoC Binding",
                f"- SBOM Merkle Root: `{p['sbom_merkle_root']}`\n"
                f"- Annex V DoC SHA-256: `{p['annex_v_doc_sha256']}`\n"
                f"- Unpatched KEV / Critical CVEs: `{p['unpatched_kev_count']}`\n"
                f"- Statutory Exposure Guarded: Up to EUR 15,000,000 or 2.5% global annual turnover",
            ),
            (
                "Blockers",
                "\n".join(f"- BLOCKER: `{b}`" for b in ev["blockers"])
                if ev["blockers"]
                else "None — ready for Art. 14 continuous reporting & Dec 11, 2027 CE enforcement.",
            ),
        ],
        badge_text="EU CRA (EU) 2024/2847 · SBOM MERKLE + DUAL-KEY ED25519",
        status_tone="ok" if ev["cra_pass"] else "fail",
    )

    return {
        "cra_pass": ev["cra_pass"],
        "verdict": ev["verdict"],
        "exit_code": ev["exit_code"],
        "evaluation": ev,
        "eu_doc_annex_v": ev["eu_doc_annex_v"],
        "certificate": cert,
        "ledger_record": ledger_record,
        "dossier_md": md,
        "dossier_html": html_doc,
    }


def verify_cra_bundle(
    cert: Mapping[str, Any],
    *,
    ca_file: Path | None = None,
    sbom: Mapping[str, Any] | None = None,
    eu_doc: Mapping[str, Any] | None = None,
) -> tuple[bool, str]:
    """Verify bilateral Manufacturer + Security Conformity Assessor Ed25519 + RFC 3161 bundle."""
    if not isinstance(cert, Mapping):
        return False, "invalid_cert_type"

    ok, reason = verify_cosigned_attestation(
        dict(cert),
        require_distinct_keys=True,
        expected_roles=(PRIMARY_ROLE, COUNTERPARTY_ROLE),
        ca_file=ca_file,
    )
    if not ok:
        return False, reason

    if cert.get("adapter") != ADAPTER_NAME:
        return False, "invalid_cra_adapter"

    payload = cert.get("payload")
    if not isinstance(payload, Mapping):
        return False, "invalid_cra_payload_state"

    support_months = payload.get("support_period_months")
    comp_count = payload.get("sbom_component_count")
    merkle_root = payload.get("sbom_merkle_root")
    doc_sha = payload.get("annex_v_doc_sha256")
    prod_class = payload.get("product_class")

    valid_state = (
        payload.get("schema_version") == SCHEMA_VERSION
        and payload.get("cra_pass") is True
        and payload.get("unpatched_kev_count") == 0
        and payload.get("missing_vex_status_count", 0) == 0
        and payload.get("art14_sla_pass") is True
        and isinstance(support_months, int)
        and not isinstance(support_months, bool)
        and support_months >= MIN_SUPPORT_PERIOD_MONTHS
        and isinstance(comp_count, int)
        and not isinstance(comp_count, bool)
        and comp_count > 0
        and isinstance(merkle_root, str)
        and bool(_HEX64_RE.match(merkle_root))
        and isinstance(doc_sha, str)
        and bool(_HEX64_RE.match(doc_sha))
        and payload.get("annex_v_missing_fields_cnt") == 0
        and prod_class in PRODUCT_CLASSES
        and (
            prod_class not in THIRD_PARTY_REQUIRED_CLASSES
            or bool(str(payload.get("notified_body_id") or "").strip())
        )
    )
    if not valid_state:
        return False, "invalid_cra_payload_state"

    if sbom is not None:
        parsed = parse_sbom_document(sbom)
        if parsed["sbom_merkle_root"] != merkle_root or parsed["sbom_raw_sha256"] != payload.get("sbom_raw_sha256"):
            return False, "sbom_binding_mismatch"

    if eu_doc is not None:
        if not isinstance(eu_doc, Mapping) or sha256_hex(canonical_json(dict(eu_doc))) != doc_sha:
            return False, "annex_v_doc_binding_mismatch"

    return True, reason


def build_sample_cra_package(*, sbom_format: str = "cyclonedx", fail_mode: str | None = None) -> dict[str, Any]:
    """Build realistic EU CRA industrial gateway / software product compliance package."""
    if sbom_format.lower() == "spdx":
        sbom: dict[str, Any] = {
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "packages": [
                {
                    "name": "openssl",
                    "versionInfo": "3.4.1",
                    "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:generic/openssl@3.4.1"}],
                },
                {
                    "name": "libcurl",
                    "versionInfo": "8.11.1",
                    "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:generic/libcurl@8.11.1"}],
                },
            ],
        }
    else:
        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "components": [
                {"type": "library", "name": "openssl", "version": "3.4.1", "purl": "pkg:generic/openssl@3.4.1"},
                {"type": "library", "name": "mbedtls", "version": "3.6.2", "purl": "pkg:generic/mbedtls@3.6.2"},
                {"type": "firmware", "name": "grid-bms-rtos", "version": "4.2.0", "purl": "pkg:generic/grid-bms-rtos@4.2.0"},
            ],
        }

    pkg: dict[str, Any] = {
        "product_id": "GRID-EDGE-GW-4200",
        "product_name": "NordGrid Industrial Edge Gateway 4200",
        "product_version": "4.2.0-eu",
        "product_class": "IMPORTANT_CLASS_I",
        "conformity_module": "MODULE_A_HARMONISED_STD",
        "notified_body_id": "",
        "support_period_months": 72,
        "manufacturer_name_and_address": "NordGrid Systems GmbH, Siemensstr. 22, 80992 Munich, Germany",
        "object_of_declaration": "Industrial substation telemetry & battery management gateway with signed OTA firmware",
        "harmonised_standards": "EN 303 645, IEC 62443-4-2, ETSI EN 304 617",
        "signatory_identity": "Dr. Katrin Hoffmann, Chief Product Security Officer, Munich, 2026-12-06",
        "sbom": sbom,
        "vulnerabilities": [
            {"cve_id": "CVE-2026-11420", "cvss_score": 9.8, "actively_exploited": True, "vex_status": "fixed"},
        ],
        "art14_incidents": [
            {
                "incident_id": "ENISA-2026-0091",
                "manufacturer_aware_utc": "2026-11-10T08:00:00Z",
                "early_warning_sent_utc": "2026-11-10T18:30:00Z",
                "vulnerability_notification_sent_utc": "2026-11-12T14:00:00Z",
                "final_report_sent_utc": "2026-11-19T10:00:00Z",
            }
        ],
    }

    if fail_mode == "art14_24h_breach":
        pkg["art14_incidents"][0]["early_warning_sent_utc"] = "2026-11-11T16:00:00Z"  # 32h > 24h!
    elif fail_mode == "unpatched_kev":
        pkg["vulnerabilities"][0]["vex_status"] = "affected"
    elif fail_mode == "short_support":
        pkg["support_period_months"] = 36
    elif fail_mode == "class2_no_notified_body":
        pkg["product_class"] = "IMPORTANT_CLASS_II"
        pkg["notified_body_id"] = ""
    return pkg


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="EU CRA (EU) 2024/2847 SBOM & Art. 14 Sealer")
    parser.add_argument("--input", type=Path, help="Path to CRA JSON package (omit for built-in demo)")
    parser.add_argument("--sbom-format", default="cyclonedx", choices=["cyclonedx", "spdx"])
    parser.add_argument("--fail-mode", default=None)
    parser.add_argument("--key-dir", type=Path, default=None, help="Directory for manufacturer & assessor Ed25519 keys")
    parser.add_argument("--output-cert", type=Path, default=None, help="Write sealed certificate JSON on PASS")
    parser.add_argument("--verify", type=Path, default=None, help="Verify an existing CRA certificate JSON file")
    parser.add_argument("--verify-sbom", type=Path, default=None, help="Optional SBOM JSON to cross-verify against cert")
    parser.add_argument("--verify-doc", type=Path, default=None, help="Optional Annex V DoC JSON to cross-verify against cert")
    args = parser.parse_args(argv)

    if args.verify is not None:
        cert_obj = json.loads(args.verify.read_text(encoding="utf-8"))
        sbom_obj = json.loads(args.verify_sbom.read_text(encoding="utf-8")) if args.verify_sbom else None
        doc_obj = json.loads(args.verify_doc.read_text(encoding="utf-8")) if args.verify_doc else None
        ok, reason = verify_cra_bundle(cert_obj, sbom=sbom_obj, eu_doc=doc_obj)
        print(json.dumps({"verified": ok, "reason": reason}, indent=2))
        return 0 if ok else 2

    pkg = (
        json.loads(args.input.read_text(encoding="utf-8"))
        if args.input
        else build_sample_cra_package(sbom_format=args.sbom_format, fail_mode=args.fail_mode)
    )
    seal_kwargs: dict[str, Any] = {"deterministic_tsq": True}
    if args.key_dir is not None:
        seal_kwargs["manufacturer_key_dir"] = args.key_dir / "cra_manufacturer"
        seal_kwargs["assessor_key_dir"] = args.key_dir / "cra_assessor"
    res = seal_cra_attestation(pkg, **seal_kwargs)
    if args.output_cert is not None and res["certificate"] is not None:
        args.output_cert.parent.mkdir(parents=True, exist_ok=True)
        args.output_cert.write_text(json.dumps(res["certificate"], indent=2), encoding="utf-8")
    print(
        json.dumps(
            {
                "verdict": res["verdict"],
                "cra_pass": res["cra_pass"],
                "blockers": res["evaluation"]["blockers"],
                "payload": res["evaluation"]["payload"],
            },
            indent=2,
        )
    )
    return int(res["exit_code"])


if __name__ == "__main__":
    sys.exit(main())
