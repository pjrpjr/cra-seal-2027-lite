"""1mm Universal Cryptographic Attestation, Dossier Renderer & E[V] Ledger.

Zero external Python dependencies: uses stdlib + native `openssl` Ed25519
(`pkeyutl -sign/-verify -rawin`) to power all 4 sovereign vertical adapters:
  1. adapters/part202_radar      (28 CFR Part 202 dark-flow exposure & affidavit)
  2. adapters/gpu_carfax         (H100/A100/H200 secondary-market SPDM/HBM cert)
  3. adapters/datadog_deterrent  (1-line VPC shadow renewal deterrent dossier)
  4. adapters/nsa_idr_packer     (Post-2026.6 $15/50-item NSA IDR micro-batcher)
"""

from __future__ import annotations

import base64
import datetime as dt
import fcntl
import hashlib
import html
import json
import os
from pathlib import Path
import subprocess
import tempfile
from typing import Any, Sequence

WORKSPACE_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_KEY_DIR = WORKSPACE_ROOT / "evidence" / ".keys"
DEFAULT_LEDGER_PATH = WORKSPACE_ROOT / "evidence" / "ledger.jsonl"


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def ensure_ed25519_keypair(key_dir: Path = DEFAULT_KEY_DIR) -> tuple[Path, Path, str]:
    """Create or load a local Ed25519 signing keypair with strict 0600 permissions."""
    key_dir = Path(key_dir)
    key_dir.mkdir(parents=True, exist_ok=True)
    priv = key_dir / "sovereign_ed25519.key.pem"
    pub = key_dir / "sovereign_ed25519.pub.pem"

    if not priv.is_file() or not pub.is_file():
        lock_path = key_dir / ".keygen.lock"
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


def _envelope_for_signing(cert: dict[str, Any]) -> bytes:
    body = {
        "schema": cert["schema"],
        "cert_id": cert["cert_id"],
        "adapter": cert["adapter"],
        "subject": cert["subject"],
        "issued_at": cert["issued_at"],
        "nonce": cert["nonce"],
        "key_fingerprint": cert["key_fingerprint"],
        "payload_sha256": cert["payload_sha256"],
    }
    return canonical_json(body)


def sign_attestation(
    adapter: str,
    subject: str,
    payload: dict[str, Any],
    *,
    key_dir: Path = DEFAULT_KEY_DIR,
    nonce: str = "",
) -> dict[str, Any]:
    """Produce a tamper-evident Ed25519-signed attestation certificate."""
    priv, pub, fp = ensure_ed25519_keypair(key_dir)
    payload_bytes = canonical_json(payload)
    payload_hash = sha256_hex(payload_bytes)
    issued_at = utc_now_iso()
    cert_id = f"{adapter.upper()}-{payload_hash[:12].upper()}"

    cert: dict[str, Any] = {
        "schema": "sovereign.attest.v1",
        "cert_id": cert_id,
        "adapter": adapter,
        "subject": subject,
        "issued_at": issued_at,
        "nonce": nonce,
        "key_fingerprint": fp,
        "payload_sha256": payload_hash,
        "pub_key_pem": pub.read_text(encoding="utf-8"),
        "payload": payload,
    }
    env_bytes = _envelope_for_signing(cert)
    cert["envelope_sha256"] = sha256_hex(env_bytes)

    with tempfile.TemporaryDirectory(prefix="sov_sign_") as td:
        msg_path = Path(td) / "msg.bin"
        sig_path = Path(td) / "sig.bin"
        msg_path.write_bytes(env_bytes)
        subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-sign",
                "-inkey",
                str(priv),
                "-rawin",
                "-in",
                str(msg_path),
                "-out",
                str(sig_path),
            ],
            check=True,
            capture_output=True,
        )
        cert["signature_b64"] = base64.b64encode(sig_path.read_bytes()).decode("ascii")
    return cert


def verify_attestation(cert: dict[str, Any]) -> tuple[bool, str]:
    """Independently verify payload integrity and Ed25519 cryptographic signature."""
    required = (
        "schema",
        "cert_id",
        "adapter",
        "subject",
        "issued_at",
        "nonce",
        "key_fingerprint",
        "payload_sha256",
        "envelope_sha256",
        "pub_key_pem",
        "signature_b64",
        "payload",
    )
    for k in required:
        if k not in cert:
            return False, f"missing_field:{k}"

    recomputed_payload = sha256_hex(canonical_json(cert["payload"]))
    if recomputed_payload != cert["payload_sha256"]:
        return False, "payload_sha256_mismatch"

    pub_pem = str(cert["pub_key_pem"]).encode("utf-8")
    if sha256_hex(pub_pem)[:16] != cert["key_fingerprint"]:
        return False, "key_fingerprint_mismatch"

    env_bytes = _envelope_for_signing(cert)
    if sha256_hex(env_bytes) != cert["envelope_sha256"]:
        return False, "envelope_sha256_mismatch"

    try:
        sig_bytes = base64.b64decode(cert["signature_b64"], validate=True)
    except Exception:
        return False, "invalid_signature_base64"

    with tempfile.TemporaryDirectory(prefix="sov_vrfy_") as td:
        pub_path = Path(td) / "pub.pem"
        msg_path = Path(td) / "msg.bin"
        sig_path = Path(td) / "sig.bin"
        pub_path.write_bytes(pub_pem)
        msg_path.write_bytes(env_bytes)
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


def render_dossier(
    cert: dict[str, Any],
    *,
    title: str,
    headline_metrics: Sequence[tuple[str, str]],
    sections: Sequence[tuple[str, str]],
) -> tuple[str, str]:
    """Render a 1-page tamper-evident executive dossier in both Markdown and HTML."""
    md_lines = [
        f"# {title}",
        "",
        f"- **Certificate ID**: `{cert['cert_id']}`",
        f"- **Subject**: `{cert['subject']}` · **Issued**: `{cert['issued_at']}`",
        f"- **Ed25519 Key FP**: `{cert['key_fingerprint']}` · **Payload SHA-256**: `{cert['payload_sha256'][:24]}...`",
        "",
        "## Key Metrics",
        "| Metric | Value |",
        "|---|---|",
    ]
    for k, v in headline_metrics:
        md_lines.append(f"| {k} | **{v}** |")
    md_lines.append("")
    for heading, body in sections:
        md_lines.extend([f"## {heading}", "", body.strip(), ""])
    md_text = "\n".join(md_lines)

    cards_html = "".join(
        f'<div class="card"><div class="k">{html.escape(k)}</div><div class="v">{html.escape(v)}</div></div>'
        for k, v in headline_metrics
    )
    sec_html = "".join(
        f'<section><h2>{html.escape(h)}</h2><pre>{html.escape(b.strip())}</pre></section>'
        for h, b in sections
    )
    html_text = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{html.escape(title)}</title>
<style>
body{{font-family:-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif;background:#0b0f17;color:#e6edf3;max-width:960px;margin:28px auto;padding:0 20px;line-height:1.5}}
h1{{font-size:1.5rem;border-bottom:1px solid #263042;padding-bottom:10px}}
.meta{{font-size:0.85rem;color:#93a4bd;margin-bottom:16px;font-family:ui-monospace,monospace}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin:16px 0}}
.card{{background:#131a26;border:1px solid #243047;border-radius:8px;padding:12px}}
.k{{font-size:0.75rem;color:#8aa0bd;text-transform:uppercase}}.v{{font-size:1.15rem;font-weight:700;color:#66e3ff;margin-top:4px}}
section{{background:#111722;border:1px solid #1f2a3d;border-radius:8px;padding:14px;margin:14px 0}}
h2{{font-size:1.05rem;margin:0 0 8px 0;color:#a8d1ff}}
pre{{white-space:pre-wrap;font-family:ui-monospace,monospace;font-size:0.84rem;color:#d6e0ec;margin:0}}
.badge{{display:inline-block;background:#0d3b2e;color:#4ef2a1;padding:2px 8px;border-radius:4px;font-size:0.78rem;font-weight:600}}
</style></head><body>
<h1>{html.escape(title)} <span class="badge">ED25519 SIGNED</span></h1>
<div class="meta">CERT={html.escape(cert['cert_id'])} | SUBJECT={html.escape(cert['subject'])} | ISSUED={html.escape(cert['issued_at'])} | SHA256={html.escape(cert['payload_sha256'][:24])}...</div>
<div class="grid">{cards_html}</div>
{sec_html}
</body></html>"""
    return md_text, html_text


def append_ev_ledger(entry: dict[str, Any], ledger_path: Path = DEFAULT_LEDGER_PATH) -> None:
    ledger_path = Path(ledger_path)
    ledger_path.parent.mkdir(parents=True, exist_ok=True)
    record = {"ts": utc_now_iso(), **entry}
    lock_file = ledger_path.with_suffix(".lock")
    with open(lock_file, "a+", encoding="utf-8") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            with open(ledger_path, "a", encoding="utf-8") as out:
                out.write(json.dumps(record, ensure_ascii=False) + "\n")
                out.flush()
                os.fsync(out.fileno())
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
