# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from typing import Optional

from qsp_core.key_epoch import EpochState
from qsp_core.crypto_aead import derive_aesgcm_key

@dataclass
class KeyManager:
    """
    Stage136 Key Manager:
    - Maintains current epoch and key material
    - Rekey creates a NEW epoch state
    """
    sid: int
    _state: EpochState

    @classmethod
    def new(cls, sid: int, initial_epoch: int = 1, key_material: Optional[bytes] = None) -> "KeyManager":
        if key_material is None:
            key_material = secrets.token_bytes(32)
        return cls(sid=sid, _state=EpochState(epoch=initial_epoch, key_material=key_material))

    @property
    def epoch(self) -> int:
        return self._state.epoch

    @property
    def key_material(self) -> bytes:
        return self._state.key_material

    def derive_aead_key(self) -> bytes:
        return derive_aesgcm_key(self._state.key_material)

    def rekey_to(self, new_epoch: int, new_key_material: bytes) -> None:
        if new_epoch <= self._state.epoch:
            raise ValueError("epoch must strictly increase")
        if not isinstance(new_key_material, (bytes, bytearray)) or len(new_key_material) < 16:
            raise ValueError("bad key material")
        self._state = EpochState(epoch=new_epoch, key_material=bytes(new_key_material))
