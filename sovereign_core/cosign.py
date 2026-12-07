"""Bilateral Dual-Key Ed25519 Co-Signing, RFC 3161 TSA Anchoring & Hash-Chained Ledger.

Additive Gen-5 cryptographic core layered on top of `sovereign_core/attest.py`
(without modifying or breaking `sovereign.attest.v1`).

Zero external Python dependencies: uses Python 3 stdlib + native `openssl`
(`genpkey`, `pkey`, `pkeyutl -sign/-verify -rawin`, and `ts -query/-verify`).
"""

from __future__ import annotations

import base64
import fcntl
import html
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Any, Mapping, Sequence

from sovereign_core.attest import (
    DEFAULT_KEY_DIR,
    DEFAULT_LEDGER_PATH,
    canonical_json,
    sha256_hex,
    utc_now_iso,
    verify_attestation,
)

COSIGN_SCHEMA = "sovereign.cosign.v1"
RFC3161_SCHEMA = "rfc3161.tsq.v1"
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_ROLE_SAFE_RE = re.compile(r"[^a-z0-9_-]+")
_ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def _extract_ed25519_raw_pubkey(pub_key_pem: Any) -> bytes | None:
    """Validate an Ed25519 SPKI PEM public key and return its canonical 32-byte raw key."""
    if not isinstance(pub_key_pem, str):
        return None
    lines = [line.strip() for line in pub_key_pem.strip().splitlines() if line.strip()]
    if len(lines) < 3:
        return None
    if lines[0] != "-----BEGIN PUBLIC KEY-----" or lines[-1] != "-----END PUBLIC KEY-----":
        return None
    body_lines = lines[1:-1]
    if any("-----" in line for line in body_lines):
        return None
    try:
        der = base64.b64decode("".join(body_lines), validate=True)
    except Exception:
        return None
    if len(der) != 44 or der[:12] != _ED25519_SPKI_PREFIX:
        return None
    return der[12:]


def sanitize_role(role: str) -> str:
    """Normalize a signer role identifier for filenames and envelope binding."""
    slug = _ROLE_SAFE_RE.sub("_", role.strip().lower()).strip("_")
    if not slug:
        raise ValueError("Signer role must contain at least one alphanumeric character")
    return slug


def hash_file_sha256(path: Path | str) -> str:
    """Compute SHA-256 hex digest of a file using chunked reads (zero FD leaks)."""
    h = _new_sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _new_sha256():
    import hashlib

    return hashlib.sha256()


def merkle_root_hex(leaves: Sequence[tuple[str, str]]) -> str:
    """Compute a deterministic canonical binary SHA-256 Merkle root over (label, digest) pairs."""
    if not leaves:
        return sha256_hex(b"merkle:empty")
    normalized = sorted((str(label), str(digest).lower()) for label, digest in leaves)
    level = [
        _new_sha256_bytes(f"leaf:{label}:{digest}".encode("utf-8"))
        for label, digest in normalized
    ]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: list[bytes] = []
        for idx in range(0, len(level), 2):
            next_level.append(_new_sha256_bytes(b"node:" + level[idx] + level[idx + 1]))
        level = next_level
    return level[0].hex()


def _new_sha256_bytes(data: bytes) -> bytes:
    h = _new_sha256()
    h.update(data)
    return h.digest()


def ensure_named_ed25519_keypair(
    key_dir: Path = DEFAULT_KEY_DIR,
    role: str = "primary",
) -> tuple[Path, Path, str]:
    """Create or load a role-scoped Ed25519 keypair with 0600 private-key permissions."""
    role_slug = sanitize_role(role)
    key_dir = Path(key_dir)
    key_dir.mkdir(parents=True, exist_ok=True)
    priv = key_dir / f"{role_slug}_ed25519.key.pem"
    pub = key_dir / f"{role_slug}_ed25519.pub.pem"

    if not priv.is_file() or not pub.is_file():
        lock_path = key_dir / f".{role_slug}.keygen.lock"
        with open(lock_path, "a+", encoding="utf-8") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            try:
                if not priv.is_file() or not pub.is_file():
                    subprocess.run(
                        ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)],
                        check=True,
                        capture_output=True,
                    )
                    os.chmod(priv, 0o600)
                    subprocess.run(
                        ["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
                        check=True,
                        capture_output=True,
                    )
            finally:
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)

    pub_bytes = pub.read_bytes()
    fingerprint = sha256_hex(pub_bytes)[:16]
    return priv, pub, fingerprint


def sign_bytes_ed25519(data: bytes, priv_key_path: Path) -> str:
    """Sign raw bytes with an Ed25519 PEM private key via native `openssl pkeyutl`."""
    with tempfile.TemporaryDirectory(prefix="sov_cosign_") as td:
        msg_path = Path(td) / "msg.bin"
        sig_path = Path(td) / "sig.bin"
        msg_path.write_bytes(data)
        subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-inkey",
                str(priv_key_path),
                "-rawin",
                "-in",
                str(msg_path),
                "-out",
                str(sig_path),
            ],
            check=True,
            capture_output=True,
        )
        return base64.b64encode(sig_path.read_bytes()).decode("ascii")


def verify_bytes_ed25519(data: bytes, signature_b64: str, pub_key_pem: str) -> tuple[bool, str]:
    """Verify an Ed25519 base64 signature against raw bytes and PEM public key."""
    if not isinstance(signature_b64, str) or not isinstance(pub_key_pem, str):
        return False, "invalid_signature_input"
    try:
        sig_bytes = base64.b64decode(signature_b64, validate=True)
    except Exception:
        return False, "invalid_signature_base64"
    if len(sig_bytes) != 64:
        return False, "invalid_signature_length"
    if _extract_ed25519_raw_pubkey(pub_key_pem) is None:
        return False, "invalid_ed25519_public_key"

    with tempfile.TemporaryDirectory(prefix="sov_covrfy_") as td:
        pub_path = Path(td) / "pub.pem"
        msg_path = Path(td) / "msg.bin"
        sig_path = Path(td) / "sig.bin"
        pub_path.write_bytes(pub_key_pem.encode("utf-8"))
        msg_path.write_bytes(data)
        sig_path.write_bytes(sig_bytes)
        proc = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                str(pub_path),
                "-rawin",
                "-in",
                str(msg_path),
                "-sigfile",
                str(sig_path),
            ],
            capture_output=True,
        )
        if proc.returncode != 0:
            return False, "ed25519_signature_invalid"
    return True, "VERIFIED_ED25519"


def _parse_openssl_tsq_text(text: str) -> tuple[str | None, str | None, str | None]:
    """Parse `openssl ts -query -text` output into (hash_alg, message_hex, nonce_hex)."""
    hash_alg: str | None = None
    nonce_hex: str | None = None
    hex_chunks: list[str] = []
    in_msg_data = False

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("Hash Algorithm:"):
            hash_alg = line.split(":", 1)[1].strip().lower()
            in_msg_data = False
            continue
        if line.startswith("Message data:"):
            in_msg_data = True
            continue
        if line.startswith("Nonce:"):
            in_msg_data = False
            val = line.split(":", 1)[1].strip()
            if val.lower() != "unspecified":
                nonce_hex = val
            continue
        if line.startswith("Policy OID:") or line.startswith("Certificate required:") or line.startswith("Extensions:"):
            in_msg_data = False
            continue
        if in_msg_data and " - " in line:
            # Format: "0000 - 60 d3 44 ...-67 53 ...   ascii"
            after_offset = line.split(" - ", 1)[1]
            # First 48 chars contain 16 bytes separated by spaces / hyphen
            hex_part = after_offset[:47].replace("-", " ")
            for token in hex_part.split():
                if len(token) == 2 and all(c in "0123456789abcdefABCDEF" for c in token):
                    hex_chunks.append(token.lower())

    msg_hex = "".join(hex_chunks) if hex_chunks else None
    return hash_alg, msg_hex, nonce_hex


def build_rfc3161_tsq(
    digest_hex: str,
    *,
    include_nonce: bool = True,
    include_cert: bool = True,
) -> dict[str, Any]:
    """Generate a real ASN.1 DER RFC 3161 TimeStampReq via native `openssl ts -query`."""
    norm_digest = digest_hex.strip().lower()
    if not _HEX64_RE.match(norm_digest):
        raise ValueError("digest_hex must be a 64-character lowercase SHA-256 hex digest")

    cmd = ["openssl", "ts", "-query", "-digest", norm_digest, "-sha256"]
    if include_cert:
        cmd.append("-cert")
    if not include_nonce:
        cmd.append("-no_nonce")

    with tempfile.TemporaryDirectory(prefix="sov_tsq_") as td:
        tsq_path = Path(td) / "request.tsq"
        cmd.extend(["-out", str(tsq_path)])
        subprocess.run(cmd, check=True, capture_output=True)
        tsq_bytes = tsq_path.read_bytes()
        inspect = subprocess.run(
            ["openssl", "ts", "-query", "-in", str(tsq_path), "-text"],
            check=True,
            capture_output=True,
            text=True,
        )

    hash_alg, msg_hex, nonce_hex = _parse_openssl_tsq_text(inspect.stdout)
    if hash_alg != "sha256" or msg_hex != norm_digest:
        raise RuntimeError(
            f"OpenSSL TSQ self-check failed: alg={hash_alg}, parsed_digest={msg_hex}"
        )

    return {
        "schema": RFC3161_SCHEMA,
        "hash_algorithm": "sha256",
        "message_imprint_sha256": norm_digest,
        "tsq_der_b64": base64.b64encode(tsq_bytes).decode("ascii"),
        "tsq_sha256": sha256_hex(tsq_bytes),
        "cert_req": bool(include_cert),
        "nonce_hex": nonce_hex,
        "created_at": utc_now_iso(),
        "tsr_der_b64": None,
        "tsa_url": None,
    }


def attach_rfc3161_tsr(
    anchor: dict[str, Any],
    tsr_bytes: bytes,
    *,
    tsa_url: str = "",
) -> dict[str, Any]:
    """Attach an RFC 3161 TimeStampResp (.tsr) DER blob to an existing TSQ anchor."""
    updated = dict(anchor)
    updated["tsr_der_b64"] = base64.b64encode(tsr_bytes).decode("ascii")
    updated["tsr_sha256"] = sha256_hex(tsr_bytes)
    updated["tsa_url"] = tsa_url or updated.get("tsa_url")
    return updated


def verify_rfc3161_anchor(
    anchor: dict[str, Any],
    expected_digest_hex: str,
    *,
    ca_file: Path | None = None,
) -> tuple[bool, str]:
    """Offline verify an RFC 3161 TSQ anchor (and optional TSR when CAfile is supplied)."""
    if not isinstance(anchor, Mapping):
        return False, "rfc3161_invalid_anchor_type"
    if not isinstance(expected_digest_hex, str):
        return False, "rfc3161_invalid_expected_digest"
    norm_expected = expected_digest_hex.strip().lower()
    if not _HEX64_RE.match(norm_expected):
        return False, "rfc3161_invalid_expected_digest"

    required = (
        "schema",
        "hash_algorithm",
        "message_imprint_sha256",
        "tsq_der_b64",
        "tsq_sha256",
    )
    for k in required:
        if k not in anchor:
            return False, f"rfc3161_missing_field:{k}"

    if anchor["schema"] != RFC3161_SCHEMA:
        return False, "rfc3161_unsupported_schema"

    if str(anchor["hash_algorithm"]).strip().lower() != "sha256":
        return False, f"rfc3161_unexpected_alg:{anchor['hash_algorithm']}"

    if str(anchor["message_imprint_sha256"]).lower() != norm_expected:
        return False, "rfc3161_digest_mismatch"

    if not isinstance(anchor["tsq_der_b64"], str) or not isinstance(anchor["tsq_sha256"], str):
        return False, "rfc3161_invalid_tsq_type"

    try:
        tsq_bytes = base64.b64decode(anchor["tsq_der_b64"], validate=True)
    except Exception:
        return False, "rfc3161_invalid_tsq_base64"

    if sha256_hex(tsq_bytes) != anchor["tsq_sha256"]:
        return False, "rfc3161_tsq_sha256_mismatch"

    if bytes.fromhex(norm_expected) not in tsq_bytes:
        return False, "rfc3161_der_digest_missing"

    with tempfile.TemporaryDirectory(prefix="sov_tsvrfy_") as td:
        tsq_path = Path(td) / "request.tsq"
        tsq_path.write_bytes(tsq_bytes)
        inspect = subprocess.run(
            ["openssl", "ts", "-query", "-in", str(tsq_path), "-text"],
            capture_output=True,
            text=True,
        )
        if inspect.returncode != 0:
            return False, "rfc3161_openssl_tsq_invalid"

        hash_alg, msg_hex, _ = _parse_openssl_tsq_text(inspect.stdout)
        if hash_alg != "sha256":
            return False, f"rfc3161_unexpected_alg:{hash_alg}"
        if msg_hex != norm_expected:
            return False, "rfc3161_tsq_imprint_mismatch"

        tsr_b64 = anchor.get("tsr_der_b64")
        if ca_file is not None:
            if not tsr_b64:
                return False, "rfc3161_missing_tsr"
            if not isinstance(tsr_b64, str):
                return False, "rfc3161_invalid_tsr_base64"
            try:
                tsr_bytes = base64.b64decode(tsr_b64, validate=True)
            except Exception:
                return False, "rfc3161_invalid_tsr_base64"
            if anchor.get("tsr_sha256") is not None and sha256_hex(tsr_bytes) != anchor.get("tsr_sha256"):
                return False, "rfc3161_tsr_sha256_mismatch"
            tsr_path = Path(td) / "response.tsr"
            tsr_path.write_bytes(tsr_bytes)
            verify_proc = subprocess.run(
                [
                    "openssl",
                    "ts",
                    "-verify",
                    "-in",
                    str(tsr_path),
                    "-queryfile",
                    str(tsq_path),
                    "-CAfile",
                    str(ca_file),
                ],
                capture_output=True,
                text=True,
            )
            if verify_proc.returncode != 0:
                return False, "rfc3161_tsr_verify_failed"
            return True, "VERIFIED_RFC3161_TSR"

    return True, "VERIFIED_RFC3161_TSQ_OFFLINE"


def _primary_envelope_bytes(cert: dict[str, Any]) -> bytes:
    primary = cert["primary"]
    body = {
        "schema": cert["schema"],
        "cert_id": cert["cert_id"],
        "adapter": cert["adapter"],
        "subject": cert["subject"],
        "issued_at": cert["issued_at"],
        "nonce": cert["nonce"],
        "payload_sha256": cert["payload_sha256"],
        "tsa_tsq_sha256": cert["rfc3161_tsa"]["tsq_sha256"],
        "primary_role": primary["role"],
        "primary_key_fingerprint": primary["key_fingerprint"],
        "expected_counterparty_role": cert["expected_counterparty_role"],
    }
    return canonical_json(body)


def _counterparty_envelope_bytes(cert: dict[str, Any]) -> bytes:
    primary = cert["primary"]
    cp = cert["counterparty"]
    body = {
        "schema": cert["schema"],
        "cert_id": cert["cert_id"],
        "adapter": cert["adapter"],
        "subject": cert["subject"],
        "nonce": cert["nonce"],
        "payload_sha256": cert["payload_sha256"],
        "tsa_tsq_sha256": cert["rfc3161_tsa"]["tsq_sha256"],
        "primary_envelope_sha256": primary["envelope_sha256"],
        "primary_signature_sha256": sha256_hex(str(primary["signature_b64"]).encode("ascii")),
        "counterparty_role": cp["role"],
        "counterparty_key_fingerprint": cp["key_fingerprint"],
        "countersigned_at": cp["signed_at"],
    }
    return canonical_json(body)


def initiate_cosign(
    adapter: str,
    subject: str,
    payload: dict[str, Any],
    *,
    primary_role: str,
    primary_key_dir: Path,
    counterparty_role: str,
    nonce: str = "",
    deterministic_tsq: bool = False,
) -> dict[str, Any]:
    """Stage 1 of Bilateral Co-Signing: Party 1 signs payload + RFC 3161 TSQ anchor."""
    p_role = sanitize_role(primary_role)
    cp_role = sanitize_role(counterparty_role)
    priv, pub, fp = ensure_named_ed25519_keypair(primary_key_dir, p_role)

    payload_bytes = canonical_json(payload)
    payload_hash = sha256_hex(payload_bytes)
    tsa_anchor = build_rfc3161_tsq(
        payload_hash,
        include_nonce=not deterministic_tsq,
        include_cert=True,
    )
    issued_at = utc_now_iso()
    full_nonce = f"{nonce}|{tsa_anchor['tsq_sha256']}" if nonce else tsa_anchor["tsq_sha256"]
    cert_id = f"{adapter.upper()}-{payload_hash[:12].upper()}"

    cert: dict[str, Any] = {
        "schema": COSIGN_SCHEMA,
        "status": "PENDING_COUNTERSIGN",
        "cert_id": cert_id,
        "adapter": adapter,
        "subject": subject,
        "issued_at": issued_at,
        "nonce": full_nonce,
        "payload_sha256": payload_hash,
        "expected_counterparty_role": cp_role,
        "rfc3161_tsa": tsa_anchor,
        "primary": {
            "role": p_role,
            "key_fingerprint": fp,
            "pub_key_pem": pub.read_text(encoding="utf-8"),
            "signed_at": issued_at,
        },
        "counterparty": None,
        "payload": payload,
    }
    p_env = _primary_envelope_bytes(cert)
    cert["primary"]["envelope_sha256"] = sha256_hex(p_env)
    cert["primary"]["signature_b64"] = sign_bytes_ed25519(p_env, priv)
    return cert


def _verify_primary_section(cert: dict[str, Any]) -> tuple[bool, str]:
    if not isinstance(cert, Mapping):
        return False, "invalid_cert_type"

    required_top = (
        "schema",
        "cert_id",
        "adapter",
        "subject",
        "issued_at",
        "nonce",
        "payload_sha256",
        "expected_counterparty_role",
        "rfc3161_tsa",
        "primary",
        "payload",
    )
    for k in required_top:
        if k not in cert:
            return False, f"missing_field:{k}"

    if cert["schema"] != COSIGN_SCHEMA:
        return False, "unsupported_cosign_schema"

    if not isinstance(cert["payload"], Mapping):
        return False, "invalid_payload_type"

    recomputed_payload = sha256_hex(canonical_json(cert["payload"]))
    if recomputed_payload != cert["payload_sha256"]:
        return False, "payload_sha256_mismatch"

    expected_cert_id = f"{str(cert['adapter']).upper()}-{recomputed_payload[:12].upper()}"
    if cert["cert_id"] != expected_cert_id:
        return False, "cert_id_mismatch"

    ok_tsa, reason_tsa = verify_rfc3161_anchor(cert["rfc3161_tsa"], recomputed_payload)
    if not ok_tsa:
        return False, reason_tsa

    primary = cert["primary"]
    if not isinstance(primary, dict):
        return False, "primary_missing"
    for k in ("role", "key_fingerprint", "pub_key_pem", "signed_at", "envelope_sha256", "signature_b64"):
        if k not in primary:
            return False, f"primary_missing_field:{k}"

    if not isinstance(primary["pub_key_pem"], str) or _extract_ed25519_raw_pubkey(primary["pub_key_pem"]) is None:
        return False, "primary_invalid_ed25519_public_key"

    p_pub = primary["pub_key_pem"]
    if sha256_hex(p_pub.encode("utf-8"))[:16] != primary["key_fingerprint"]:
        return False, "primary_key_fingerprint_mismatch"

    p_env = _primary_envelope_bytes(cert)
    if sha256_hex(p_env) != primary["envelope_sha256"]:
        return False, "primary_envelope_sha256_mismatch"

    if not isinstance(primary["signature_b64"], str):
        return False, "primary_invalid_signature_input"

    ok_sig, reason_sig = verify_bytes_ed25519(p_env, primary["signature_b64"], p_pub)
    if not ok_sig:
        return False, f"primary_{reason_sig}"
    return True, "PRIMARY_VERIFIED"


def countersign_attestation(
    pending_cert: dict[str, Any],
    *,
    counterparty_role: str,
    counterparty_key_dir: Path,
    require_distinct_keys: bool = True,
) -> dict[str, Any]:
    """Stage 2 of Bilateral Co-Signing: Independent Party 2 verifies Party 1 and countersigns."""
    ok_primary, reason = _verify_primary_section(pending_cert)
    if not ok_primary:
        raise ValueError(f"Cannot countersign invalid primary bundle: {reason}")

    cp_role = sanitize_role(counterparty_role)
    if cp_role != pending_cert["expected_counterparty_role"]:
        raise ValueError(
            f"Counterparty role mismatch: expected '{pending_cert['expected_counterparty_role']}', got '{cp_role}'"
        )

    priv, pub, fp = ensure_named_ed25519_keypair(counterparty_key_dir, cp_role)
    cp_pem_text = pub.read_text(encoding="utf-8")
    p_raw = _extract_ed25519_raw_pubkey(pending_cert["primary"]["pub_key_pem"])
    cp_raw = _extract_ed25519_raw_pubkey(cp_pem_text)
    if require_distinct_keys and (
        fp == pending_cert["primary"]["key_fingerprint"] or (p_raw is not None and p_raw == cp_raw)
    ):
        raise ValueError("same_key_self_cosign_forbidden: counterparty key must differ from primary key")

    cert = json.loads(json.dumps(pending_cert))
    signed_at = utc_now_iso()
    cert["counterparty"] = {
        "role": cp_role,
        "key_fingerprint": fp,
        "pub_key_pem": cp_pem_text,
        "signed_at": signed_at,
    }
    cp_env = _counterparty_envelope_bytes(cert)
    cert["counterparty"]["envelope_sha256"] = sha256_hex(cp_env)
    cert["counterparty"]["signature_b64"] = sign_bytes_ed25519(cp_env, priv)
    cert["status"] = "BILATERAL_COSIGNED"
    return cert


def cosign_attestation(
    adapter: str,
    subject: str,
    payload: dict[str, Any],
    *,
    primary_role: str,
    primary_key_dir: Path,
    counterparty_role: str,
    counterparty_key_dir: Path,
    nonce: str = "",
    deterministic_tsq: bool = False,
) -> dict[str, Any]:
    """Execute full bilateral dual-key Ed25519 + RFC 3161 TSA co-signing."""
    pending = initiate_cosign(
        adapter,
        subject,
        payload,
        primary_role=primary_role,
        primary_key_dir=primary_key_dir,
        counterparty_role=counterparty_role,
        nonce=nonce,
        deterministic_tsq=deterministic_tsq,
    )
    return countersign_attestation(
        pending,
        counterparty_role=counterparty_role,
        counterparty_key_dir=counterparty_key_dir,
        require_distinct_keys=True,
    )


def verify_cosigned_attestation(
    cert: dict[str, Any],
    *,
    require_distinct_keys: bool = True,
    expected_roles: tuple[str, str] | None = None,
    ca_file: Path | None = None,
) -> tuple[bool, str]:
    """Independently verify bilateral dual-key Ed25519 signatures and RFC 3161 TSA anchor offline."""
    ok_primary, reason = _verify_primary_section(cert)
    if not ok_primary:
        return False, reason

    if ca_file is not None:
        ok_tsa, reason_tsa = verify_rfc3161_anchor(
            cert["rfc3161_tsa"],
            cert["payload_sha256"],
            ca_file=ca_file,
        )
        if not ok_tsa:
            return False, reason_tsa

    if cert.get("status") != "BILATERAL_COSIGNED":
        return False, "not_bilateral_cosigned"

    cp = cert.get("counterparty")
    if not isinstance(cp, dict):
        return False, "counterparty_missing"

    for k in ("role", "key_fingerprint", "pub_key_pem", "signed_at", "envelope_sha256", "signature_b64"):
        if k not in cp:
            return False, f"counterparty_missing_field:{k}"

    if cp["role"] != cert["expected_counterparty_role"]:
        return False, "counterparty_role_mismatch"

    if expected_roles is not None:
        exp_p, exp_cp = sanitize_role(expected_roles[0]), sanitize_role(expected_roles[1])
        if cert["primary"]["role"] != exp_p or cp["role"] != exp_cp:
            return False, "expected_roles_mismatch"

    if not isinstance(cp["pub_key_pem"], str):
        return False, "counterparty_invalid_ed25519_public_key"
    cp_pub = cp["pub_key_pem"]
    cp_raw = _extract_ed25519_raw_pubkey(cp_pub)
    if cp_raw is None:
        return False, "counterparty_invalid_ed25519_public_key"

    if sha256_hex(cp_pub.encode("utf-8"))[:16] != cp["key_fingerprint"]:
        return False, "counterparty_key_fingerprint_mismatch"

    p_raw = _extract_ed25519_raw_pubkey(cert["primary"]["pub_key_pem"])
    if require_distinct_keys and (
        cp["key_fingerprint"] == cert["primary"]["key_fingerprint"] or cp_raw == p_raw
    ):
        return False, "same_key_self_cosign_forbidden"

    cp_env = _counterparty_envelope_bytes(cert)
    if sha256_hex(cp_env) != cp["envelope_sha256"]:
        return False, "counterparty_envelope_sha256_mismatch"

    if not isinstance(cp["signature_b64"], str):
        return False, "counterparty_invalid_signature_input"

    ok_sig, reason_sig = verify_bytes_ed25519(cp_env, cp["signature_b64"], cp_pub)
    if not ok_sig:
        return False, f"counterparty_{reason_sig}"

    return True, "VERIFIED_BILATERAL_ED25519_RFC3161"


def verify_any_attestation(cert: dict[str, Any]) -> tuple[bool, str]:
    """Dispatch verification seamlessly across `sovereign.cosign.v1` and `sovereign.attest.v1`."""
    if not isinstance(cert, Mapping):
        return False, "invalid_cert_type"
    schema = cert.get("schema")
    if schema == COSIGN_SCHEMA:
        return verify_cosigned_attestation(cert)
    return verify_attestation(cert)


def render_cosigned_dossier(
    cert: dict[str, Any] | None,
    *,
    title: str,
    subject: str,
    headline_metrics: Sequence[tuple[str, str]],
    sections: Sequence[tuple[str, str]],
    badge_text: str = "DUAL-KEY ED25519 + RFC 3161 TSA",
    status_tone: str = "ok",
    extra_html: str = "",
) -> tuple[str, str]:
    """Render a 1-page zero-CDN dark-mode HTML & Markdown bilateral attestation dossier."""
    if cert is not None:
        cert_id = str(cert.get("cert_id", "UNSEALED"))
        issued_at = str(cert.get("issued_at", utc_now_iso()))
        payload_sha = str(cert.get("payload_sha256", ""))
        p_info = cert.get("primary") or {}
        cp_info = cert.get("counterparty") or {}
        tsa = cert.get("rfc3161_tsa") or {}
        signer_summary = (
            f"{p_info.get('role', 'primary')}={p_info.get('key_fingerprint', 'N/A')} + "
            f"{cp_info.get('role', 'counterparty')}={cp_info.get('key_fingerprint', 'PENDING')}"
        )
        tsa_digest = str(tsa.get("tsq_sha256", "N/A"))
        nonce_val = str(cert.get("nonce", ""))
    else:
        cert_id = "HOLD-UNSEALED-FAIL-CLOSED"
        issued_at = utc_now_iso()
        payload_sha = "N/A"
        signer_summary = "BLOCKED (FAIL-CLOSED GATE)"
        tsa_digest = "N/A"
        nonce_val = "N/A"

    md_lines = [
        f"# {title}",
        "",
        f"- **Status**: `{badge_text}`",
        f"- **Certificate ID**: `{cert_id}`",
        f"- **Subject**: `{subject}` · **Issued**: `{issued_at}`",
        f"- **Dual-Key Signers**: `{signer_summary}`",
        f"- **RFC 3161 TSQ SHA-256**: `{tsa_digest}`",
        f"- **Payload SHA-256**: `{payload_sha}`",
        f"- **Nonce**: `{nonce_val}`",
        "",
        "## Executive Metrics",
        "| Metric | Value |",
        "|---|---|",
    ]
    for k, v in headline_metrics:
        md_lines.append(f"| {k} | **{v}** |")
    md_lines.append("")
    for heading, body in sections:
        md_lines.extend([f"## {heading}", "", body.strip(), ""])
    md_text = "\n".join(md_lines)

    badge_colors = {
        "ok": ("#0d3b2e", "#4ef2a1", "#1d6f55"),
        "warn": ("#3b2a0d", "#fcd34d", "#8a6219"),
        "fail": ("#451218", "#fca5a5", "#991b1b"),
    }
    b_bg, b_fg, b_border = badge_colors.get(status_tone, badge_colors["ok"])

    cards_html = "".join(
        f'<div class="card"><div class="k">{html.escape(k)}</div><div class="v">{html.escape(v)}</div></div>'
        for k, v in headline_metrics
    )
    sec_html = "".join(
        f'<section><h2>{html.escape(h)}</h2><pre>{html.escape(b.strip())}</pre></section>'
        for h, b in sections
    )
    html_text = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)}</title>
<style>
:root{{--bg:#080c13;--panel:#101723;--panel2:#151f30;--border:#243248;--text:#e6edf7;--muted:#8fa4c0;--cyan:#5eead4;--blue:#60a5fa}}
*{{box-sizing:border-box}}
body{{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;background:radial-gradient(circle at top right,#122038 0%,var(--bg) 55%);color:var(--text);max-width:1020px;margin:28px auto;padding:0 20px 48px;line-height:1.5}}
header{{border-bottom:1px solid var(--border);padding-bottom:14px;margin-bottom:18px}}
h1{{font-size:1.45rem;margin:0 0 8px 0;display:flex;flex-wrap:wrap;align-items:center;gap:10px}}
.badge{{display:inline-block;background:{b_bg};color:{b_fg};border:1px solid {b_border};padding:3px 10px;border-radius:6px;font-size:0.75rem;font-weight:700;font-family:ui-monospace,monospace}}
.meta{{font-size:0.8rem;color:var(--muted);font-family:ui-monospace,monospace;word-break:break-all;line-height:1.65}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px;margin:18px 0}}
.card{{background:var(--panel2);border:1px solid var(--border);border-radius:10px;padding:13px 14px}}
.k{{font-size:0.72rem;color:var(--muted);text-transform:uppercase;letter-spacing:0.04em}}
.v{{font-size:1.1rem;font-weight:700;color:#66e3ff;margin-top:5px;font-family:ui-monospace,monospace;word-break:break-word}}
section{{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:15px;margin:14px 0}}
h2{{font-size:1rem;margin:0 0 8px 0;color:#a8d1ff;letter-spacing:0.02em}}
pre{{white-space:pre-wrap;font-family:ui-monospace,monospace;font-size:0.82rem;color:#d6e0ec;margin:0;overflow-x:auto}}
footer{{margin-top:20px;font-size:0.76rem;color:var(--muted);border-top:1px solid var(--border);padding-top:10px;font-family:ui-monospace,monospace}}
</style></head><body>
<header>
<h1>{html.escape(title)} <span class="badge">{html.escape(badge_text)}</span></h1>
<div class="meta">CERT={html.escape(cert_id)} | SUBJECT={html.escape(subject)} | ISSUED={html.escape(issued_at)}<br>
SIGNERS={html.escape(signer_summary)} | RFC3161_TSQ={html.escape(tsa_digest[:32])}{'...' if len(tsa_digest) > 32 else ''}<br>
PAYLOAD_SHA256={html.escape(payload_sha)}</div>
</header>
<div class="grid">{cards_html}</div>
{sec_html}
{extra_html}
<footer>Offline verifiable via sovereign_core.cosign.verify_cosigned_attestation() · Pure Python 3 stdlib + OpenSSL Ed25519 + RFC 3161 TSQ</footer>
</body></html>"""
    return md_text, html_text


def append_chained_ledger(
    entry: dict[str, Any],
    ledger_path: Path = DEFAULT_LEDGER_PATH,
) -> dict[str, Any]:
    """Atomically append a hash-chained record (`prev_ledger_hash` + `entry_hash`) to JSONL ledger."""
    ledger_path = Path(ledger_path)
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    lock_file = ledger_path.with_suffix(".lock")

    with open(lock_file, "a+", encoding="utf-8") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            prev_hash = "GENESIS"
            if ledger_path.is_file():
                with open(ledger_path, "r", encoding="utf-8") as existing:
                    last_line = ""
                    for line in existing:
                        stripped = line.strip()
                        if stripped:
                            last_line = stripped
                    if last_line:
                        last_obj = json.loads(last_line)
                        prev_hash = str(last_obj.get("entry_hash") or sha256_hex(last_line.encode("utf-8")))

            record_body = {
                "ts_utc": utc_now_iso(),
                **entry,
                "prev_ledger_hash": prev_hash,
            }
            record_body["entry_hash"] = sha256_hex(canonical_json(record_body))

            with open(ledger_path, "a", encoding="utf-8") as out:
                out.write(json.dumps(record_body, ensure_ascii=False, sort_keys=True) + "\n")
                out.flush()
                os.fsync(out.fileno())
            return record_body
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)


def verify_ledger_chain(ledger_path: Path) -> tuple[bool, str, int]:
    """Verify hash-chain integrity across every record in a JSONL ledger."""
    ledger_path = Path(ledger_path)
    if not ledger_path.is_file():
        return False, "ledger_not_found", 0

    expected_prev = "GENESIS"
    count = 0
    with open(ledger_path, "r", encoding="utf-8") as fh:
        for idx, raw_line in enumerate(fh, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                rec = json.loads(stripped)
            except json.JSONDecodeError:
                return False, f"invalid_json_line:{idx}", count

            if rec.get("prev_ledger_hash") != expected_prev:
                return False, f"broken_prev_hash_line:{idx}", count
            stored_hash = rec.get("entry_hash")
            if not stored_hash:
                return False, f"missing_entry_hash_line:{idx}", count
            body = {k: v for k, v in rec.items() if k != "entry_hash"}
            recomputed = sha256_hex(canonical_json(body))
            if recomputed != stored_hash:
                return False, f"entry_hash_mismatch_line:{idx}", count

            expected_prev = stored_hash
            count += 1
    return True, "VERIFIED_LEDGER_CHAIN", count
