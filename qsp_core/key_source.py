# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Literal

KeySourceType = Literal["QKD", "PQC"]

@dataclass
class KeyMaterial:
    source: KeySourceType
    bytes32: bytes  # 32 bytes

def get_qkd_material() -> KeyMaterial:
    # demo: treat random 32 bytes as "QKD"
    return KeyMaterial(source="QKD", bytes32=os.urandom(32))

def get_pqc_material() -> KeyMaterial:
    # demo: treat random 32 bytes as "PQC"
    return KeyMaterial(source="PQC", bytes32=os.urandom(32))
