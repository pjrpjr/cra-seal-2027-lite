# HANDOFF — MAINLINE-M14-CRA-SEAL-2027

- **Branch**: `cloud/mainline-m14-cra-seal-2027`
- **Verdict**: `PASS_VERIFIED`
- **External Dependencies**: `0` (Python 3.12 stdlib + OpenSSL 3.0.13)

## Files Changed / Added
- `sovereign_core/cosign.py`: Hardened Ed25519 SPKI DER validation (blocks Ed448/non-Ed25519 algorithm confusion), raw 32-byte key equality check (blocks PEM-whitespace self-cosign bypass), strict 64-byte signature length check, `cert_id` binding, and RFC 3161 `hash_algorithm`/missing-TSR checks.
- `adapters/eu_cra_sbom_seal/cra_seal.py`: Hardened CycloneDX 1.5+/SPDX 2.2-2.3 SBOM structural validation (component types, unpinned placeholder tokens like `NOASSERTION`/`latest`/`*`, PURL regex, control chars, nesting depth cap <= 16), strict VEX status/justification enforcement, embedded CycloneDX VEX extraction, CVSS `NaN`/`Inf`/range guards, Art. 14 chronological ordering checks, fail-closed `verify_cra_bundle` payload invariants + optional SBOM/Annex V DoC cross-binding, and `--key-dir`/`--output-cert`/`--verify` CLI flags.
- `adapters/eu_cra_sbom_seal/__init__.py`: Exported `CYCLONEDX_COMPONENT_TYPES`, `UNPINNED_VERSION_TOKENS`, `VALID_VEX_JUSTIFICATIONS`, `VALID_VEX_STATUSES`.
- `tests/__init__.py`, `tests/test_cra_conformance_adversarial.py`: Added 16 conformance, cryptographic attack, CLI E2E, and deterministic adversarial fuzz tests (250 package mutations + 60 certificate mutations).
- `SOTA_SCOREBOARD.json`, `HANDOFF.md`: Done-proof artifacts.

## Passing Test Command & Measured Results
- Command: `python3 -m unittest discover -v`
  - Result: **17/17 passed** in 1.563s (0 skipped, 0 failed), covering `test_standalone.py` + `tests/test_cra_conformance_adversarial.py`.
- Cross-check: `pytest -v` -> **17 passed** in 2.06s.
- Live CLI check: `python3 -m adapters.eu_cra_sbom_seal.cra_seal --key-dir <tmp> --output-cert <tmp>/cert.json` -> `PASS_EU_CRA_SBOM_DOC_SEALED`, verified via `--verify` -> `VERIFIED_BILATERAL_ED25519_RFC3161`.

## Wave+1 Follow-Up (Owning Foreman)
1. Add an offline OpenSSL TSA (`openssl ts -reply`) test fixture to exercise `verify_rfc3161_anchor(..., ca_file=...)` end-to-end against a signed `.tsr`.
2. Enforce component cryptographic hash checks (`hashes[]` / `checksums[]`) in `parse_sbom_document()` when provided by CycloneDX/SPDX producers.
