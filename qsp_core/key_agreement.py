# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

try:
    import oqs  # type: ignore
    _HAS_OQS = True
except Exception:
    oqs = None
    _HAS_OQS = False

@dataclass
class KexResult:
    algo: str
    shared_secret: bytes

def supported_algorithms() -> list[str]:
    algos = []
    if _HAS_OQS:
        # Prefer ML-KEM family (name depends on python-oqs build)
        # common ones: "ML-KEM-768", "Kyber768"
        # We'll try both by probing at runtime.
        algos.append("mlkem768")
    algos.append("x25519")
    return algos

def _oqs_pick_kem() -> Optional[str]:
    if not _HAS_OQS:
        return None
    cand = ["ML-KEM-768", "Kyber768", "Kyber768_R3"]
    for name in cand:
        try:
            _ = oqs.KeyEncapsulation(name)  # type: ignore
            return name
        except Exception:
            continue
    return None

# ---------- X25519 ----------
def x25519_make_keypair() -> tuple[bytes, x25519.X25519PrivateKey]:
    sk = x25519.X25519PrivateKey.generate()
    pk = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return pk, sk

def x25519_derive(sk: x25519.X25519PrivateKey, peer_pk_raw: bytes) -> bytes:
    peer = x25519.X25519PublicKey.from_public_bytes(peer_pk_raw)
    return sk.exchange(peer)

# ---------- OQS ML-KEM ----------
def oqs_server_keypair() -> tuple[str, bytes, object]:
    kem_name = _oqs_pick_kem()
    if kem_name is None:
        raise RuntimeError("No ML-KEM/Kyber available in python-oqs")
    kem = oqs.KeyEncapsulation(kem_name)  # type: ignore
    pk = kem.generate_keypair()
    return kem_name, pk, kem

def oqs_client_encapsulate(kem_name: str, server_pk: bytes) -> tuple[bytes, bytes]:
    kem = oqs.KeyEncapsulation(kem_name)  # type: ignore
    ct, ss = kem.encap_secret(server_pk)
    return ct, ss

def oqs_server_decapsulate(kem: object, ciphertext: bytes) -> bytes:
    # kem is oqs.KeyEncapsulation instance
    return kem.decap_secret(ciphertext)  # type: ignore
