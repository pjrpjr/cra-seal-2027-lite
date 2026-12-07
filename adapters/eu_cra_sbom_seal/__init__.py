"""Adapter #13 (Gen-7): EU Cyber Resilience Act (EU) 2024/2847 SBOM & Art. 14 SLA Sealer.

Statute: Regulation (EU) 2024/2847 (Cyber Resilience Act — CRA).
Cliffs : Sept 11, 2026 (LIVE Art. 14 24h/72h/14d actively exploited vulnerability reporting)
         & Dec 11, 2027 (full CE / Annex I / Annex VII SBOM conformity; fines up to EUR 15M
         or 2.5% global annual turnover).
"""

from .cra_seal import (
    ADAPTER_NAME,
    ART14_EARLY_WARNING_HOURS,
    ART14_FINAL_REPORT_DAYS,
    ART14_NOTIFICATION_HOURS,
    COUNTERPARTY_ROLE,
    CYCLONEDX_COMPONENT_TYPES,
    MIN_SUPPORT_PERIOD_MONTHS,
    PRIMARY_ROLE,
    PRODUCT_CLASSES,
    SCHEMA_VERSION,
    UNPINNED_VERSION_TOKENS,
    VALID_VEX_JUSTIFICATIONS,
    VALID_VEX_STATUSES,
    build_cra_doc_annex_v,
    build_sample_cra_package,
    evaluate_cra_package,
    parse_sbom_document,
    seal_cra_attestation,
    verify_cra_bundle,
)

__all__ = [
    "ADAPTER_NAME",
    "ART14_EARLY_WARNING_HOURS",
    "ART14_FINAL_REPORT_DAYS",
    "ART14_NOTIFICATION_HOURS",
    "COUNTERPARTY_ROLE",
    "CYCLONEDX_COMPONENT_TYPES",
    "MIN_SUPPORT_PERIOD_MONTHS",
    "PRIMARY_ROLE",
    "PRODUCT_CLASSES",
    "SCHEMA_VERSION",
    "UNPINNED_VERSION_TOKENS",
    "VALID_VEX_JUSTIFICATIONS",
    "VALID_VEX_STATUSES",
    "build_cra_doc_annex_v",
    "build_sample_cra_package",
    "evaluate_cra_package",
    "parse_sbom_document",
    "seal_cra_attestation",
    "verify_cra_bundle",
]
