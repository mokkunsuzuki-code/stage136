# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import json
import os
from typing import Any

from transport.message_frame import QSPFrameHeader, HEADER_STRUCT
from qsp_core.crypto_aead import aesgcm_encrypt, aesgcm_decrypt
from qsp_core.key_manager import KeyManager

def _header_aad(h: QSPFrameHeader) -> bytes:
    # Associated data binds ciphertext to header fields.
    return HEADER_STRUCT.pack(
        h.magic, h.version, h.frame_type, h.flags, h.reserved,
        h.epoch, h.stream_id, h.seq, h.payload_len
    )

def protect_payload(km: KeyManager, epoch: int, plaintext: bytes, *, associated_header: QSPFrameHeader) -> bytes:
    if km.current is None or km.current.epoch != epoch:
        raise RuntimeError("epoch_keys_not_ready")
    nonce = os.urandom(12)
    # note: payload_len in header is updated after encryption. For AAD, use header with payload_len=0 or current value.
    aad = _header_aad(associated_header)
    ct = aesgcm_encrypt(km.current.aead_key, nonce, plaintext, aad)
    packet = {"n": nonce.hex(), "c": ct.hex()}
    return json.dumps(packet, separators=(",", ":")).encode("utf-8")

def unprotect_payload(km: KeyManager, epoch: int, protected: bytes, *, associated_header: QSPFrameHeader) -> bytes:
    if km.current is None or km.current.epoch != epoch:
        raise RuntimeError("epoch_keys_not_ready")
    obj = json.loads(protected.decode("utf-8"))
    nonce = bytes.fromhex(obj["n"])
    ct = bytes.fromhex(obj["c"])
    aad = _header_aad(associated_header)
    return aesgcm_decrypt(km.current.aead_key, nonce, ct, aad)
