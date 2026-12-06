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
from pathlib import Path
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


def _parse_iso_utc(raw: str) -> datetime | None:
    s = str(raw or "").strip()
    if not s:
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


def parse_sbom_document(sbom: Mapping[str, Any]) -> dict[str, Any]:
    """Parse CycloneDX 1.5+ or SPDX 2.3 JSON SBOM into canonical components + Merkle root."""
    fmt = "UNKNOWN"
    components: list[dict[str, str]] = []
    missing_versions = 0
    missing_purls = 0

    if str(sbom.get("bomFormat") or "").strip().lower() == "cyclonedx":
        fmt = f"CycloneDX/{sbom.get('specVersion', '1.5')}"
        for comp in sbom.get("components") or []:
            if not isinstance(comp, Mapping):
                continue
            name = str(comp.get("name") or "").strip()
            version = str(comp.get("version") or "").strip()
            purl = str(comp.get("purl") or "").strip()
            if not version:
                missing_versions += 1
            if not purl:
                missing_purls += 1
            components.append({
                "name": name,
                "version": version,
                "purl": purl,
                "type": str(comp.get("type") or "library"),
            })
    elif str(sbom.get("spdxVersion") or "").strip().upper().startswith("SPDX-"):
        fmt = str(sbom.get("spdxVersion"))
        for pkg in sbom.get("packages") or []:
            if not isinstance(pkg, Mapping):
                continue
            name = str(pkg.get("name") or "").strip()
            version = str(pkg.get("versionInfo") or "").strip()
            purl = ""
            for ext in pkg.get("externalRefs") or []:
                if isinstance(ext, Mapping) and ext.get("referenceType") == "purl":
                    purl = str(ext.get("referenceLocator") or "").strip()
                    break
            if not version:
                missing_versions += 1
            if not purl:
                missing_purls += 1
            components.append({
                "name": name,
                "version": version,
                "purl": purl,
                "type": "package",
            })

    leaves = [
        (f"{c['name']}@{c['version'] or 'UNPINNED'}", sha256_hex(canonical_json(c)))
        for c in components
    ]
    return {
        "sbom_format": fmt,
        "component_count": len(components),
        "missing_versions_count": missing_versions,
        "missing_purls_count": missing_purls,
        "sbom_merkle_root": merkle_root_hex(leaves),
        "sbom_raw_sha256": sha256_hex(canonical_json(dict(sbom))),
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

    product_id = str(package.get("product_id") or "CRA-PROD").strip()
    product_version = str(package.get("product_version") or "").strip()
    product_class = str(package.get("product_class") or "DEFAULT").strip().upper()
    support_months = int(package.get("support_period_months") or 0)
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
            "sbom_merkle_root": sha256_hex(b"empty"),
            "sbom_raw_sha256": sha256_hex(b"empty"),
        }
    else:
        sbom_info = parse_sbom_document(sbom_raw)
        if sbom_info["sbom_format"] == "UNKNOWN" or sbom_info["component_count"] == 0:
            blockers.append("INVALID_OR_EMPTY_SBOM_COMPONENTS")
        if sbom_info["missing_versions_count"] > 0:
            blockers.append(f"UNPINNED_SBOM_VERSIONS:{sbom_info['missing_versions_count']}")
        if sbom_info["missing_purls_count"] > 0:
            warnings.append(f"SBOM_COMPONENTS_MISSING_PURL:{sbom_info['missing_purls_count']}")

    # Known Exploited Vulnerabilities / Critical CVEs check (Annex I Part I(2)(a): no known exploitable vulns at market release)
    vulns: Sequence[Mapping[str, Any]] = package.get("vulnerabilities") or []
    unpatched_kev_count = 0
    for v in vulns:
        cve_id = str(v.get("cve_id") or "UNKNOWN-CVE")
        is_kev = bool(v.get("actively_exploited", False))
        cvss = float(v.get("cvss_score", 0.0) or 0.0)
        vex_status = str(v.get("vex_status") or "affected").strip().lower()
        if (is_kev or cvss >= 9.0) and vex_status not in ("fixed", "not_affected"):
            unpatched_kev_count += 1
            blockers.append(f"ANNEX_I_UNPATCHED_EXPLOITABLE_VULN:{cve_id}:cvss={cvss}:vex={vex_status}")

    # Article 14 24h / 72h / 14d SLA enforcement (LIVE since Sept 11, 2026)
    incidents: Sequence[Mapping[str, Any]] = package.get("art14_incidents") or []
    art14_breaches: list[str] = []
    for inc in incidents:
        iid = str(inc.get("incident_id") or "INC")
        t_aware = _parse_iso_utc(str(inc.get("manufacturer_aware_utc") or ""))
        t_24 = _parse_iso_utc(str(inc.get("early_warning_sent_utc") or ""))
        t_72 = _parse_iso_utc(str(inc.get("vulnerability_notification_sent_utc") or ""))
        t_final = _parse_iso_utc(str(inc.get("final_report_sent_utc") or ""))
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
        if t_final is not None:
            delta_d = (t_final - t_aware).total_seconds() / 86400.0
            if delta_d > ART14_FINAL_REPORT_DAYS or delta_d < 0:
                art14_breaches.append(f"{iid}:final_report_sla_breach_{delta_d:.1f}d>14d")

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


def verify_cra_bundle(cert: Mapping[str, Any], *, ca_file: Path | None = None) -> tuple[bool, str]:
    """Verify bilateral Manufacturer + Security Conformity Assessor Ed25519 + RFC 3161 bundle."""
    ok, reason = verify_cosigned_attestation(
        dict(cert),
        require_distinct_keys=True,
        expected_roles=(PRIMARY_ROLE, COUNTERPARTY_ROLE),
        ca_file=ca_file,
    )
    if not ok:
        return False, reason
    payload = cert.get("payload") or {}
    if payload.get("schema_version") != SCHEMA_VERSION or not payload.get("cra_pass"):
        return False, "invalid_cra_payload_state"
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
    args = parser.parse_args(argv)

    pkg = (
        json.loads(args.input.read_text(encoding="utf-8"))
        if args.input
        else build_sample_cra_package(sbom_format=args.sbom_format, fail_mode=args.fail_mode)
    )
    res = seal_cra_attestation(pkg, deterministic_tsq=True)
    print(json.dumps({"verdict": res["verdict"], "cra_pass": res["cra_pass"], "payload": res["evaluation"]["payload"]}, indent=2))
    return int(res["exit_code"])


if __name__ == "__main__":
    sys.exit(main())
