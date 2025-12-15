# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from typing import Tuple

def choose_key_material(nbytes: int = 32) -> bytes:
    """
    Stage136: key material generator.
    (In later stages, replace with QKD-derived material.)
    """
    if nbytes < 16:
        raise ValueError("nbytes too small")
    return secrets.token_bytes(nbytes)

def rekey_transcript(sid: int, old_epoch: int, new_epoch: int, key_material: bytes) -> bytes:
    """
    Deterministic transcript for signing.
    The signature binds:
      sid, old_epoch, new_epoch, hash(key_material)
    """
    h = hashlib.sha256(key_material).digest()
    return b"|".join([
        b"QSP136-REKEY",
        str(sid).encode(),
        str(old_epoch).encode(),
        str(new_epoch).encode(),
        h,
    ])
