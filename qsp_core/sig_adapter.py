# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional, Tuple

# Prefer liboqs-python if available:
# pip install pyoqs  (環境によりパッケージ名が異なる場合あり)
try:
    import oqs  # type: ignore
except Exception:
    oqs = None

import hmac
import hashlib
import secrets

DEFAULT_ALG = "SPHINCS+-SHA2-128s-simple"

@dataclass
class SigKeyPair:
    alg: str
    public_key: bytes
    secret_key: bytes
    mode: str  # "OQS" or "HMAC_DEMO"

def _read_file(path: str) -> Optional[bytes]:
    try:
        with open(path, "rb") as f:
            return f.read()
    except FileNotFoundError:
        return None

def _write_file(path: str, data: bytes) -> None:
    with open(path, "wb") as f:
        f.write(data)

def load_or_create_server_keypair(base_dir: str, alg: str = DEFAULT_ALG) -> SigKeyPair:
    """
    Server authority model:
    - Server holds long-term signing key.
    - Client verifies with public key.
    """
    sk_path = os.path.join(base_dir, "server_sig_sk.bin")
    pk_path = os.path.join(base_dir, "server_sig_pk.bin")

    sk = _read_file(sk_path)
    pk = _read_file(pk_path)

    if oqs is not None:
        if sk is None or pk is None:
            with oqs.Signature(alg) as s:
                pk = s.generate_keypair()
                sk = s.export_secret_key()
            _write_file(pk_path, pk)
            _write_file(sk_path, sk)
        return SigKeyPair(alg=alg, public_key=pk, secret_key=sk, mode="OQS")

    # Fallback: HMAC demo (NOT PQC, but keeps pipeline working)
    if sk is None:
        sk = secrets.token_bytes(32)
        _write_file(sk_path, sk)
    pk = b"HMAC_DEMO_NO_PUBLIC_KEY"  # placeholder
    return SigKeyPair(alg="HMAC_DEMO", public_key=pk, secret_key=sk, mode="HMAC_DEMO")

def load_client_public_key(base_dir: str) -> Optional[bytes]:
    pk_path = os.path.join(base_dir, "server_sig_pk.bin")
    return _read_file(pk_path)

def save_client_public_key(base_dir: str, pk: bytes) -> None:
    pk_path = os.path.join(base_dir, "server_sig_pk.bin")
    _write_file(pk_path, pk)

def sign_rekey(transcript: bytes, kp: SigKeyPair) -> bytes:
    if kp.mode == "OQS":
        # oqs.Signature.sign expects secret key provided at init
        with oqs.Signature(kp.alg, kp.secret_key) as s:
            return s.sign(transcript)
    # HMAC demo
    return hmac.new(kp.secret_key, transcript, hashlib.sha256).digest()

def verify_rekey(transcript: bytes, signature: bytes, alg: str, public_key: bytes, mode_hint: str = "AUTO") -> bool:
    if oqs is not None and mode_hint != "HMAC_DEMO":
        try:
            with oqs.Signature(alg) as s:
                return s.verify(transcript, signature, public_key)
        except Exception:
            return False

    # HMAC demo verify (uses "public_key" placeholder; caller must know demo mode)
    return False
