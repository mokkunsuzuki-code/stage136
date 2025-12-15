# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations
from dataclasses import dataclass

@dataclass(frozen=True)
class EpochState:
    epoch: int
    key_material: bytes
