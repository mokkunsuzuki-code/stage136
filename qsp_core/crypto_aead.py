# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import os
import struct
from dataclasses import dataclass
from typing import Tuple

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except Exception as e:  # pragma: no cover
    AESGCM = None

from qsp_core.hkdf import hkdf_sha256

def derive_aesgcm_key(key_material: bytes, info: bytes = b"QSP136-AEAD") -> bytes:
    # 32 bytes key for AES-256-GCM
    return hkdf_sha256(ikm=key_material, salt=b"", info=info, length=32)

def make_nonce(epoch: int, seq: int) -> bytes:
    # 12-byte nonce = epoch(4) + seq(8) (big endian)
    return struct.pack("!IQ", epoch & 0xFFFFFFFF, seq & 0xFFFFFFFFFFFFFFFF)

def aead_encrypt(key: bytes, epoch: int, seq: int, plaintext: bytes, aad: bytes = b"") -> bytes:
    if AESGCM is None:
        raise RuntimeError("cryptography is required for AESGCM")
    aes = AESGCM(key)
    nonce = make_nonce(epoch, seq)
    ct = aes.encrypt(nonce, plaintext, aad)
    # return nonce||ct (nonce included for clarity; nonce is deterministic here)
    return nonce + ct

def aead_decrypt(key: bytes, epoch: int, seq: int, data: bytes, aad: bytes = b"") -> bytes:
    if AESGCM is None:
        raise RuntimeError("cryptography is required for AESGCM")
    if len(data) < 12:
        raise ValueError("ciphertext too short")
    nonce = data[:12]
    expected = make_nonce(epoch, seq)
    if nonce != expected:
        raise ValueError("nonce mismatch")
    ct = data[12:]
    aes = AESGCM(key)
    return aes.decrypt(nonce, ct, aad)
